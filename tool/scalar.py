#!/usr/bin/env python3
"""The integer half of an AVX2 baseline, lowered.

`/arch:AVX2`, `-march=haswell` and `-march=x86-64-v3` license more than
vectors: BMI1, BMI2, LZCNT and MOVBE come with them, and a CPU without AVX
has none of the four. Two fail quietly. `lzcnt` and `tzcnt` are `bsr` and
`bsf` with an F3 prefix an older CPU ignores, so `lzcnt` gives a different
answer for every input and `tzcnt` a different one for zero. The rest
fault. `lower` turns one such instruction into what does the same on any
x86-64, in every register and every flag the architecture defines.

**Flags are the difficulty.** `shlx`, `shrx`, `sarx`, `rorx`, `mulx`, `pdep`
and `pext` exist to leave them alone and every older instruction that can
do the work writes them, so their lowerings sit between a `pushfq` and a
`popfq` unless the caller says the flags are dead. Win64 has no red zone,
so what is below `rsp` is nobody's.

**A memory operand is read before `rsp` moves**, into the destination, so
that a fault is taken with the frame the unwinder expects. Where the
destination is also the other source there is nowhere to put it, and it is
read with one or more registers pushed: a fault there unwinds from the
wrong frame, the caveat README already states for a borrowed stack slot.

**And what a program asks the CPU, where `CLAIM` says so.** `cpuid` and
`xgetbv` are lowered to answer for AVX2 and what comes with it, so that a
program which tests for it and refuses to start goes on, into code the
rewrite has lowered. AVX-512 is never claimed.

Nothing here names `rsp` as an operand register; a site that does is
refused, and no compiler writes one.
"""

import struct

RAX, RCX, RDX, RBX, RSP = 0, 1, 2, 3, 4
# What a lowering may push and use: the volatile ones.
BORROWABLE = (0, 1, 2, 8, 9, 10, 11)

# (map, pp, opcode) of the VEX-encoded ones.
VEX_FORMS = {
	(2, 0, 0xF2): "andn", (2, 0, 0xF5): "bzhi", (2, 2, 0xF5): "pext",
	(2, 3, 0xF5): "pdep", (2, 3, 0xF6): "mulx", (2, 0, 0xF7): "bextr",
	(2, 1, 0xF7): "shlx", (2, 2, 0xF7): "sarx", (2, 3, 0xF7): "shrx",
	(3, 3, 0xF0): "rorx",
}
GROUP_17 = {1: "blsr", 2: "blsmsk", 3: "blsi"}
# Those whose answer includes the flags. The others leave them alone.
WRITES_FLAGS = frozenset(("andn", "bzhi", "bextr", "blsr", "blsmsk", "blsi",
                          "lzcnt", "tzcnt"))
MNEMONICS = frozenset(VEX_FORMS.values()) | frozenset(GROUP_17.values()) \
	| frozenset(("lzcnt", "tzcnt", "movbe"))


# **Instructions a CPU without AVX2 also lacks, and what a survivor does on
# one.** This lowers them all but the two ADX ones, which no compiler writes
# unasked; what is left is a site the rewriter could not place, and `tzcnt`
# where the image holds nothing else of the kind.
# Findings 382 and 392.
LEFT_ALONE = {
	"tzcnt": "runs as bsf: the same result unless the source is zero",
	"lzcnt": "runs as bsr: a DIFFERENT result for every input",
	"movbe": "faults", "adcx": "faults", "adox": "faults",
	"andn": "faults", "bextr": "faults", "blsi": "faults",
	"blsmsk": "faults", "blsr": "faults", "bzhi": "faults",
	"pdep": "faults", "pext": "faults", "mulx": "faults",
	"rorx": "faults", "sarx": "faults", "shlx": "faults", "shrx": "faults",
}


# Set by `--claim=avx2`. **Not in `MNEMONICS`**, which is what a baseline
# licenses: whether an image holds one of those decides `tzcnt`.
CLAIM = False
CLAIMED = {b"\x0f\xa2": "cpuid", b"\x0f\x01\xd0": "xgetbv"}
# What is or'ed into which answer. Leaf 1, ecx: FMA, MOVBE, XSAVE, OSXSAVE,
# AVX, F16C. Leaf 7 subleaf 0, ebx: BMI1, AVX2, BMI2. Leaf 0x80000001, ecx:
# LZCNT. SSE4.2 and POPCNT are the older CPU's own to state.
LEAF_1_ECX = 1 << 12 | 1 << 22 | 1 << 26 | 1 << 27 | 1 << 28 | 1 << 29
LEAF_7_EBX = 1 << 3 | 1 << 5 | 1 << 8
EXTENDED_LEAF, EXTENDED_ECX = 0x80000001, 1 << 5
# XCR0 with the x87, SSE and AVX states on, and AVX-512's three off.
CLAIMED_XCR0 = 7


class Memory:
	"""A memory operand, taken apart so it can be written anywhere."""

	def __init__(self, base, index, scale, disp, target=None):
		self.base, self.index, self.scale = base, index, scale
		self.disp, self.target = disp, target

	def registers(self):
		return {r for r in (self.base, self.index) if r is not None}


class Site:
	"""One instruction: `rm` is a register number or a `Memory`."""

	def __init__(self, name, width, reg, vvvv, rm, immediate=0, store=False):
		self.name, self.width = name, width
		self.reg, self.vvvv, self.rm = reg, vvvv, rm
		self.immediate, self.store = immediate, store


def read_rm(code, at, rex_x, rex_b, address, trailing):
	"""`(register or Memory, offset past it)` from the modrm at `at`."""
	modrm = code[at]
	mod, low = modrm >> 6, modrm & 7
	at += 1
	if mod == 3:
		return low | rex_b << 3, at
	base, index, scale, target = low | rex_b << 3, None, 0, None
	if low == 4:
		sib = code[at]
		at += 1
		scale = sib >> 6
		index = (sib >> 3 & 7) | rex_x << 3
		index = None if index == RSP else index
		base = (sib & 7) | rex_b << 3
		if mod == 0 and sib & 7 == 5:
			base = None
	elif low == 5 and mod == 0:
		disp = struct.unpack_from("<i", code, at)[0]
		at += 4
		target = address + at + trailing + disp
		return Memory(None, None, 0, 0, target), at
	disp = 0
	if mod == 1:
		disp = struct.unpack_from("<b", code, at)[0]
		at += 1
	elif mod == 2 or base is None:
		disp = struct.unpack_from("<i", code, at)[0]
		at += 4
	return Memory(base, index, scale, disp), at


def decode(code, address=0):
	"""The `Site` these bytes are, or None for anything else."""
	try:
		return decode_whole(bytes(code), address)
	except (IndexError, struct.error):
		return None


def decode_whole(code, address):
	if CLAIM and code in CLAIMED:
		return Site(CLAIMED[code], 32, None, None, None)
	if code[0] == 0xC4:
		byte1, byte2, opcode = code[1], code[2], code[3]
		if byte2 & 4:			# VEX.L: none of these has it
			return None
		key = (byte1 & 0x1F, byte2 & 3, opcode)
		if key == (2, 0, 0xF3):
			name = GROUP_17.get(code[4] >> 3 & 7)
		else:
			name = VEX_FORMS.get(key)
		if name is None:
			return None
		reg = (code[4] >> 3 & 7) | (0 if byte1 & 0x80 else 8)
		trailing = 1 if name == "rorx" else 0
		rm, at = read_rm(code, 4, 0 if byte1 & 0x40 else 1,
		                 0 if byte1 & 0x20 else 1, address, trailing)
		if at + trailing != len(code):
			return None
		return Site(name, 64 if byte2 & 0x80 else 32, reg,
		            ~(byte2 >> 3) & 15, rm, code[at] if trailing else 0)
	at, narrow, repeat = 0, False, False
	while code[at] in (0x66, 0xF3):
		narrow |= code[at] == 0x66
		repeat |= code[at] == 0xF3
		at += 1
	rex = 0
	if code[at] & 0xF0 == 0x40:
		rex = code[at] & 15
		at += 1
	if code[at] != 0x0F:
		return None
	if repeat and code[at + 1] in (0xBC, 0xBD):
		name = "lzcnt" if code[at + 1] == 0xBD else "tzcnt"
		at += 2
	elif not repeat and code[at + 1] == 0x38 and code[at + 2] in (0xF0, 0xF1):
		name = "movbe"
		at += 3
	else:
		return None
	reg = (code[at] >> 3 & 7) | (rex >> 2 & 1) << 3
	rm, end = read_rm(code, at, rex >> 1 & 1, rex & 1, address, 0)
	if end != len(code) or (name == "movbe" and not isinstance(rm, Memory)):
		return None
	return Site(name, 64 if rex & 8 else 16 if narrow else 32, reg, None, rm,
	            store=name == "movbe" and code[at - 1] == 0xF1)


class Code:
	"""Bytes being written at `at`, and how far `rsp` has been moved."""

	def __init__(self, at):
		self.at, self.out, self.depth = at, bytearray(), 0

	def op(self, opcode, reg, rm, width=64, immediate=b"", prefix=b""):
		"""One instruction with a modrm. `opcode` is bytes."""
		memory = isinstance(rm, Memory)
		index = rm.index if memory else None
		base = rm.base if memory else rm
		rex = (8 if width == 64 else 0) | (4 if reg > 7 else 0) \
			| (2 if index is not None and index > 7 else 0) \
			| (1 if base is not None and base > 7 else 0)
		out = bytearray(prefix)
		if width == 16:
			out += b"\x66"
		if rex:
			out.append(0x40 | rex)
		out += opcode
		field = (reg & 7) << 3
		if not memory:
			out.append(0xC0 | field | rm & 7)
		elif rm.target is not None:
			out.append(field | 5)
			end = self.at + len(self.out) + len(out) + 4 + len(immediate)
			out += struct.pack("<i", rm.target - end)
		else:
			out += self.address(rm, field)
		self.out += out + immediate

	def address(self, rm, field):
		"""The modrm, sib and displacement of `rm`, where `rsp` is now."""
		disp = rm.disp + (self.depth if rm.base == RSP else 0)
		if rm.base is None:
			index = 4 if rm.index is None else rm.index & 7
			return bytes((field | 4, rm.scale << 6 | index << 3 | 5)) \
				+ struct.pack("<i", disp)
		if disp == 0 and rm.base & 7 != 5:
			mod, tail = 0, b""
		elif -128 <= disp < 128:
			mod, tail = 1, struct.pack("<b", disp)
		else:
			mod, tail = 2, struct.pack("<i", disp)
		if rm.index is None and rm.base & 7 != 4:
			return bytes((mod << 6 | field | rm.base & 7,)) + tail
		index = 4 if rm.index is None else rm.index & 7
		return bytes((mod << 6 | field | 4,
		              rm.scale << 6 | index << 3 | rm.base & 7)) + tail

	def move(self, source, target, width=64):
		"""`mov source,target`, `source` a register or memory."""
		if isinstance(source, Memory) or source != target or width == 32:
			self.op(b"\x8b", target, source, width)

	def store(self, source, target, width=64):
		self.op(b"\x89", source, target, width)

	def alu(self, opcode, source, target, width):
		"""`opcode` in its `reg, r/m` form: 01 add, 21 and, 09 or, 31 xor,
		39 cmp, 85 test."""
		self.op(bytes((opcode,)), source, target, width)

	def constant(self, extension, value, target, width):
		"""An imm8 of the 83 group: 1 or, 4 and, 6 xor, 7 cmp."""
		self.op(b"\x83", extension, target, width, struct.pack("<b", value))

	def unary(self, extension, target, width):
		"""The F7 group: 2 not, 3 neg, 4 mul."""
		self.op(b"\xf7", extension, target, width)

	def shift(self, extension, target, width):
		"""By %cl: 4 shl, 5 shr, 7 sar."""
		self.op(b"\xd3", extension, target, width)

	def load_constant(self, value, target, width=32):
		if width == 16:
			self.op(b"\xc7", 0, target, 16, struct.pack("<H", value))
		else:
			self.out += (b"\x41" if target > 7 else b"") \
				+ bytes((0xB8 | target & 7,)) + struct.pack("<I", value)

	def push(self, register):
		self.out += (b"\x41" if register > 7 else b"") \
			+ bytes((0x50 | register & 7,))
		self.depth += 8

	def pop(self, register):
		self.out += (b"\x41" if register > 7 else b"") \
			+ bytes((0x58 | register & 7,))
		self.depth -= 8

	def push_flags(self, live):
		if live:
			self.out += b"\x9c"
			self.depth += 8

	def pop_flags(self, live):
		if live:
			self.out += b"\x9d"
			self.depth -= 8

	def branch(self, opcode):
		"""A forward `jcc`/`jmp rel8`; give what it returns to `land`."""
		self.out += bytes((opcode, 0))
		return len(self.out)

	def land(self, *branches):
		for at in branches:
			self.out[at - 1] = len(self.out) - at

	def back(self, opcode, to):
		self.out += struct.pack("<Bb", opcode, to - len(self.out) - 2)


JC, JAE, JZ, JNZ, JMP = 0x72, 0x73, 0x74, 0x75, 0xEB
STC = b"\xf9"
CPUID = b"\x0f\xa2"


def spare(*taken):
	"""A register to push and use: volatile, and in none of `taken`."""
	used = set()
	for one in taken:
		used |= one.registers() if isinstance(one, Memory) else {one}
	return next(r for r in BORROWABLE if r not in used)


def lower_shift(code, site, live):
	"""`shlx`, `shrx`, `sarx`: `reg = rm shifted by vvvv`."""
	extension = {"shlx": 4, "shrx": 5, "sarx": 7}[site.name]
	target, count, source, width = site.reg, site.vvvv, site.rm, site.width

	def run(register):
		code.push_flags(live)
		code.shift(extension, register, width)
		code.pop_flags(live)

	if target == RCX and count != RCX:
		# The value goes to rcx and the two change places, so `%cl` is the
		# count for one instruction and both end where they belong.
		code.move(source, RCX, width)
		code.op(b"\x87", RCX, count)
		run(count)
		code.op(b"\x87", RCX, count)
	elif target != count:
		code.move(source, target, width)
		if count != RCX:
			code.op(b"\x87", RCX, count)
		run(target)
		if count != RCX:
			code.op(b"\x87", RCX, count)
	else:
		value = spare(source, target, RCX)
		code.push(value)
		code.move(source, value, width)
		if count != RCX:
			code.op(b"\x87", RCX, count)
		run(value)
		if count != RCX:
			code.op(b"\x87", RCX, count)
		code.move(value, target, width)
		code.pop(value)


def lower_rorx(code, site, live):
	code.move(site.rm, site.reg, site.width)
	turn = site.immediate & (site.width - 1)
	if turn:
		code.push_flags(live)
		code.op(b"\xc1", 1, site.reg, site.width, bytes((turn,)))
		code.pop_flags(live)


def lower_mulx(code, site, live):
	"""`reg:vvvv = rdx * rm`. `reg` is the high half, and wins a tie."""
	high, low, source, width = site.reg, site.vvvv, site.rm, site.width
	if isinstance(source, Memory):
		early = low if low != RDX else high if high != RDX else None
		if early is not None:
			code.move(source, early, width)
			source = early
	code.push_flags(live)
	code.push(RAX)
	code.push(RDX)
	if isinstance(source, Memory):
		code.move(source, RAX, width)
		source = RAX
	if source == RAX:
		code.unary(4, RDX, width)
	else:
		code.move(RDX, RAX, width)
		code.unary(4, source, width)
	slots = {RDX: Memory(RSP, None, 0, -code.depth),
	         RAX: Memory(RSP, None, 0, 8 - code.depth)}
	for half, target in ((RAX, low), (RDX, high)):
		if target in slots:
			code.store(half, slots[target])
		else:
			code.move(half, target)
	code.pop(RDX)
	code.pop(RAX)
	code.pop_flags(live)


def lower_andn(code, site, live):
	"""`reg = ~vvvv & rm`, and the flags of the `and`."""
	target, inverted, source, width = site.reg, site.vvvv, site.rm, site.width
	if isinstance(source, Memory) and target != inverted:
		code.move(source, target, width)
		source = target
	if source == target:
		if target == inverted:
			code.alu(0x31, target, target, width)
			return
		# ~(~t | v) is t & ~v, with no register to spare; `not` writes no
		# flag and `or` the wrong ones.
		code.unary(2, target, width)
		code.alu(0x09, inverted, target, width)
		code.unary(2, target, width)
		code.alu(0x85, target, target, width)
	elif isinstance(source, Memory) and target in source.registers():
		value = spare(source, target)
		code.push(value)
		code.move(source, value, width)
		code.unary(2, target, width)
		code.alu(0x21, value, target, width)
		code.pop(value)
	else:
		code.move(inverted, target, width)
		code.unary(2, target, width)
		code.op(b"\x23", target, source, width)


def lower_lowest_bit(code, site, live):
	"""`blsr`, `blsmsk`, `blsi`: `vvvv` from `rm` and its neighbour.

	Their carry says whether the source was zero, which the last `and` or
	`xor` does not, so a zero takes a path of its own.
	"""
	target, source, width = site.vvvv, site.rm, site.width
	if isinstance(source, Memory):
		code.move(source, target, width)
		source = target
	pushed = source == target
	if pushed:
		source = spare(target)
		code.push(source)
		code.move(target, source, width)
	done = None
	if live:
		code.alu(0x85, source, source, width)
		nonzero = code.branch(JNZ)
		if site.name == "blsmsk":
			code.constant(1, -1, target, width)
		else:
			code.alu(0x31, target, target, width)
		if site.name != "blsi":
			code.out += STC
		done = code.branch(JMP)
		code.land(nonzero)
	if site.name == "blsi":
		code.move(source, target, width)
		code.unary(3, target, width)
		code.alu(0x21, source, target, width)
		if live:
			code.out += STC
	else:
		code.op(b"\x8d", target, Memory(source, None, 0, -1), width)
		code.alu(0x21 if site.name == "blsr" else 0x31, source, target,
		         width)
	if live:
		code.land(done)
	if pushed:
		code.pop(source)


def framed(code, site, extra, body):
	"""Run `body` with `rm` in rax and `vvvv` in rcx, and put rax in `reg`.

	Every register it may use is pushed, so no pairing of operands can
	collide with it. `body` leaves the flags it wants: what follows it
	moves and pops, and neither writes one.
	"""
	source, width = site.rm, site.width
	if isinstance(source, Memory) and site.reg != site.vvvv:
		code.move(source, site.reg, width)
		source = site.reg
	held = (RAX, RCX, RDX) + extra
	for register in held:
		code.push(register)
	top = code.depth
	slots = {register: Memory(RSP, None, 0, 8 * (len(held) - 1 - i) - top)
	         for i, register in enumerate(held)}
	code.move(source, RAX, width)
	code.move(slots[RAX] if site.vvvv == RAX else site.vvvv, RCX, width)
	body()
	if site.reg in slots:
		code.store(RAX, slots[site.reg])
	else:
		code.move(RAX, site.reg)
	for register in reversed(held):
		code.pop(register)


def keep_low(code, width):
	"""Clear rax from bit ecx up, with the flags of the result."""
	code.constant(7, width, RCX, 32)
	whole = code.branch(JAE)
	code.op(b"\xc7", 0, RDX, width, struct.pack("<i", -1))
	code.shift(4, RDX, width)
	code.unary(2, RDX, width)
	code.alu(0x21, RDX, RAX, width)
	return whole


def lower_bzhi(code, site, live):
	width = site.width

	def body():
		code.op(b"\x0f\xb6", RCX, RCX, 32)		# movzbl %cl,%ecx
		whole = keep_low(code, width)
		done = code.branch(JMP)
		code.land(whole)
		code.alu(0x85, RAX, RAX, width)
		code.out += STC
		code.land(done)
	framed(code, site, (), body)


def lower_bextr(code, site, live):
	width = site.width

	def body():
		code.op(b"\x0f\xb6", RDX, 5, 32)		# movzbl %ch,%edx
		code.op(b"\x0f\xb6", RCX, RCX, 32)
		code.constant(7, width, RCX, 32)
		inside = code.branch(JC)
		code.alu(0x31, RAX, RAX, 32)
		code.land(inside)
		code.shift(5, RAX, width)
		code.move(RDX, RCX, 32)
		whole = keep_low(code, width)
		done = code.branch(JMP)
		code.land(whole)
		code.alu(0x85, RAX, RAX, width)
		code.land(done)
	framed(code, site, (), body)


def lower_bits(code, site, live):
	"""`pext` and `pdep`: one turn for each bit set in the mask.

	VEX has the mask in `rm` and the source in `vvvv`, so rax holds the
	mask here, rcx the source, r8 the result and r9 the mask's lowest bit.
	"""
	width = site.width

	def body():
		code.alu(0x31, 8, 8, 32)
		if site.name == "pext":
			code.load_constant(1, RDX)
		top = len(code.out)
		code.alu(0x85, RAX, RAX, width)
		done = code.branch(JZ)
		code.move(RAX, 9, width)
		code.unary(3, 9, width)
		code.alu(0x21, RAX, 9, width)
		if site.name == "pext":
			code.alu(0x85, 9, RCX, width)
			clear = code.branch(JZ)
			code.alu(0x09, RDX, 8, width)
			code.land(clear)
			code.alu(0x01, RDX, RDX, width)
		else:
			code.op(b"\xd1", 5, RCX, width)		# shr %rcx
			clear = code.branch(JAE)
			code.alu(0x09, 9, 8, width)
			code.land(clear)
		code.alu(0x31, 9, RAX, width)
		code.back(JMP, top)
		code.land(done)
		code.move(8, RAX, width)
	if isinstance(site.rm, Memory) and site.reg != site.vvvv:
		code.move(site.rm, site.reg, width)
		site.rm = site.reg
	code.push_flags(live)
	framed(code, site, (8, 9), body)
	code.pop_flags(live)


def lower_count(code, site, live):
	"""`lzcnt` and `tzcnt`, by the scans they are read as without BMI."""
	target, width = site.reg, site.width
	leading = site.name == "lzcnt"
	code.op(b"\x0f\xbd" if leading else b"\x0f\xbc", target, site.rm, width)
	if not leading and not live:
		found = code.branch(JNZ)
		code.load_constant(width, target, width)
		code.land(found)
		return
	zero = code.branch(JZ)
	if leading:
		code.constant(6, width - 1, target, width)
	else:
		code.alu(0x85, target, target, width)
	done = code.branch(JMP)
	code.land(zero)
	code.load_constant(width, target, width)
	if live:
		# One below another: carry set, zero clear, as the count of nothing.
		code.constant(7, width + 1, target, width)
	code.land(done)


def lower_movbe(code, site, live):
	register, width = site.reg, site.width

	def swap(one):
		if width == 16:
			code.out += bytes((0x86, 0xC0 | one << 3 | one + 4))
		else:
			rex = 0x40 | (8 if width == 64 else 0) | (1 if one > 7 else 0)
			code.out += bytes((rex, 0x0F, 0xC8 | one & 7))

	if not site.store and (width != 16 or register < 4):
		code.move(site.rm, register, width)
		swap(register)
		return
	# A store must leave its register as it was, and sixteen bits swap
	# without flags only as the two low bytes of rax, rcx, rdx or rbx.
	value = next(r for r in (RAX, RCX, RDX, RBX)
	             if r != register and r not in site.rm.registers())
	code.push(value)
	code.move(register if site.store else site.rm, value, width)
	swap(value)
	if site.store:
		code.store(value, site.rm, width)
	else:
		code.move(value, register, width)
	code.pop(value)


def lower_cpuid(code, site, live):
	"""`cpuid`, and the bits an AVX2 baseline wants or'ed into its answer.

	Which leaf is asked is only known when it runs, and `cpuid` overwrites
	it, so each leaf that matters has a `cpuid` of its own. Only the flags
	are written besides, which `cpuid` leaves alone.
	"""
	code.push_flags(live)
	code.constant(7, 1, RAX, 32)
	first = code.branch(JZ)
	code.constant(7, 7, RAX, 32)
	seventh = code.branch(JZ)
	code.out += b"\x3d" + struct.pack("<I", EXTENDED_LEAF)
	extended = code.branch(JZ)
	plain = len(code.out)
	code.out += CPUID
	done = [code.branch(JMP)]
	code.land(first)
	code.out += CPUID + b"\x81\xc9" + struct.pack("<I", LEAF_1_ECX)
	done.append(code.branch(JMP))
	code.land(seventh)
	code.alu(0x85, RCX, RCX, 32)
	code.back(JNZ, plain)		# another subleaf, which says nothing of AVX2
	code.out += CPUID + b"\x81\xcb" + struct.pack("<I", LEAF_7_EBX)
	done.append(code.branch(JMP))
	code.land(extended)
	code.out += CPUID
	code.constant(1, EXTENDED_ECX, RCX, 32)
	code.land(*done)
	code.pop_flags(live)


def lower_xgetbv(code, site, live):
	"""The answer alone: an older CPU faults on the instruction."""
	code.load_constant(CLAIMED_XCR0, RAX)
	code.load_constant(0, RDX)


LOWERINGS = {
	"shlx": lower_shift, "shrx": lower_shift, "sarx": lower_shift,
	"rorx": lower_rorx, "mulx": lower_mulx, "andn": lower_andn,
	"blsr": lower_lowest_bit, "blsmsk": lower_lowest_bit,
	"blsi": lower_lowest_bit, "bzhi": lower_bzhi, "bextr": lower_bextr,
	"pext": lower_bits, "pdep": lower_bits, "lzcnt": lower_count,
	"tzcnt": lower_count, "movbe": lower_movbe,
	"cpuid": lower_cpuid, "xgetbv": lower_xgetbv,
}


def operands_of(site):
	"""The register operands, which is where `rsp` may not be."""
	return {r for r in (site.reg if site.name not in GROUP_17.values()
	                    else None, site.vvvv, site.rm) if isinstance(r, int)}


def lower(encoding, address, at, flags_live=True):
	"""The bytes that do the same at `at` on any x86-64, or None.

	`address` is where the instruction was, for a RIP-relative operand.
	`flags_live` False says nothing reads a flag this leaves behind.
	"""
	site = decode(encoding, address)
	if site is None or RSP in operands_of(site):
		return None
	code = Code(at)
	try:
		LOWERINGS[site.name](code, site, flags_live)
	except struct.error:		# a displacement that no longer reaches
		return None
	assert code.depth == 0, "a lowering left rsp moved"
	return bytes(code.out)
