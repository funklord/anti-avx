#!/usr/bin/env python3
"""Any 256-bit instruction, on values laid out in memory.

`detour` keeps a ymm register as its own xmm and a 16-byte slot, and lowers
most instructions as the SSE form twice. What has no SSE form, or reaches
across the two halves, has nothing to be done twice: AVX2's gathers,
masked moves, variable shifts and cross-lane permutes, and a dozen shapes
of ordinary instructions nobody had met. This lowers those the plain way.
The operands are written out whole to a stack frame, the result is formed
there an element at a time, and it is read back into the register and its
slot. It is slow beside a shuffle and it is right, which for an
instruction that would otherwise fault is the better end of that trade;
the ones compilers write in loops have lowerings of their own.

**Everything it uses it puts back**: up to six general registers, three
vector ones and the flags, all kept in the frame, once for a run of
neighbours. So it asks nothing of the site,
and since every one of these is a three-byte-VEX instruction, at least five
bytes long, nothing of its neighbours either.

The frame is one `lea`, which the stub's unwind record describes, so a fault
on the program's memory is dispatched from the right place. The one gap is
a pair of instructions that moves the flags by the stack and touches no
memory but its own.
"""

import re
import struct

import scalar
from scalar import JAE, JC, JMP, JNZ, JZ, RAX, RCX, RDX, RSP, Memory

R8, R9, BLOCK, R11 = 8, 9, 10, 11
# The frame: four 32-byte values, three vector saves, the general ones.
A, B, C, D, VECTORS, GENERALS, FLAGS, FRAME = 0, 32, 64, 96, 128, 176, 224, 232
SAVED = (RAX, RCX, RDX, R8, R9, BLOCK)
JGE, JLE, JG, JA, JBE, JS, JNS = 0x7D, 0x7E, 0x7F, 0x77, 0x76, 0x78, 0x79
OPEN_LENGTH = 8			# the `lea disp32` that opens the frame


def frame(at, index=None, scale=0):
	"""A place in the frame, as an operand."""
	return Memory(RSP, index, scale, at - FRAME)


class Value(scalar.Code):
	"""`scalar.Code` with the vector moves this needs.

	`fused(operation, at)` gives a call to the helper that rounds an FMA
	once, and is None where two roundings will do.
	"""

	def __init__(self, at, fused=None):
		super().__init__(at)
		self.fused = fused
		# Which of the saved registers have been named, general and vector.
		self.touched, self.vectors = set(), set()
		# Values not written to the frame because their register or slot
		# still has them, and what was last saved, from which and to where.
		self.lent, self.same = {}, None

	def op(self, opcode, reg, rm, width=64, immediate=b"", prefix=b""):
		self.touched |= {reg} | (rm.registers() if isinstance(rm, Memory)
		                         else {rm})
		super().op(opcode, reg, rm, width, immediate, prefix)

	def vector(self, opcode, register, rm, prefix=b""):
		"""A vector instruction, whose `register` is not a general one."""
		self.vectors |= {register} if isinstance(rm, Memory) \
			else {register, rm}
		if isinstance(rm, Memory):
			self.touched |= rm.registers()
		super().op(b"\x0f" + opcode, register, rm, 32, prefix=prefix)

	def branch(self, opcode):
		"""With four bytes to say how far: an element can run past 127."""
		self.out += b"\xe9" if opcode == JMP else bytes((0x0F, opcode + 16))
		self.out += bytes(4)
		return len(self.out)

	def land(self, *branches):
		for at in branches:
			struct.pack_into("<i", self.out, at - 4, len(self.out) - at)

	def load(self, register, rm):
		place = place_of(rm)
		if place is not None:
			if self.same == (register, place, len(self.out)):
				return
			rm = self.lent.get(place, rm)
		self.vector(b"\x10" if isinstance(rm, Memory) else b"\x28",
		            register, rm)			# movups, movaps

	def save(self, register, rm):
		self.vector(b"\x11", register, rm)
		self.same = register, place_of(rm), len(self.out)

	def move_stack(self, amount):
		self.out += b"\x48\x8d\xa4\x24" + struct.pack("<i", amount)
		self.depth -= amount

	def copy(self, source, target, width=32):
		"""One element, through rax."""
		self.move(source, RAX, width)
		self.store(RAX, target, width)

	def test_sign(self, rm):
		self.op(b"\x83", 7, rm, 32, b"\0")		# cmpl $0,rm


def place_of(rm):
	"""Where in the frame an operand is, or None if it is not."""
	return rm.disp + FRAME if isinstance(rm, Memory) and rm.base == RSP \
		and rm.index is None and rm.disp < 0 else None


def plus(memory, more):
	"""The operand `more` bytes on."""
	if memory.target is not None:
		return Memory(None, None, 0, 0, memory.target + more)
	return Memory(memory.base, memory.index, memory.scale,
	              memory.disp + more)


class Site:
	"""An instruction taken apart, and what its lowering has to reach."""

	def __init__(self, vex, encoding, mnemonic, address, vsib):
		at = vex["length"]
		self.vex, self.opcode, self.mnemonic = vex, encoding[at], mnemonic
		self.wide = bool(vex["L"])
		modrm = encoding[at + 1]
		self.reg = (modrm >> 3 & 7) | vex["R"] << 3
		self.vvvv = vex["vvvv"]
		self.index = None
		trailing = len(encoding) - rm_end(encoding, at + 1)
		self.rm, end = scalar.read_rm(encoding, at + 1, vex["X"], vex["B"],
		                              address, trailing)
		if vsib:
			sib = encoding[at + 2]
			self.index = (sib >> 3 & 7) | vex["X"] << 3
			self.scale = sib >> 6
			self.rm.index, self.rm.scale = None, 0
		self.immediate = encoding[end] if end < len(encoding) else None


def rm_end(encoding, at):
	"""Where a modrm at `at`, its sib and displacement stop."""
	mod, low = encoding[at] >> 6, encoding[at] & 7
	end = at + 1
	if mod == 3:
		return end
	base = low
	if low == 4:
		base = encoding[end] & 7
		end += 1
	if mod == 1:
		return end + 1
	if mod == 2 or (mod == 0 and base == 5):
		return end + 4
	return end


# -- the operations -----------------------------------------------------------
#
# Each is given the values it named already in the frame and leaves the
# result at D. rax, rcx, rdx, r8 and xmm0 to xmm2 are its own; r9 holds the
# address of a memory operand that is not simply read whole.

def each(site, size):
	return range((32 if site.wide else 16) // size)


def permute_dwords(code, site):
	for i in each(site, 4):
		code.move(frame(A + 4 * i), RAX, 32)
		code.constant(4, 7, RAX, 32)
		code.copy(frame(B, RAX, 2), frame(D + 4 * i))


def permute_quads(code, site):
	for i in range(4):
		code.copy(frame(B + 8 * (site.immediate >> 2 * i & 3)),
		          frame(D + 8 * i), 64)


def permute_in_lane(code, site):
	"""`vpermilps` and `vpermilpd`, by an immediate or by a register."""
	size = 4 if site.mnemonic.endswith("s") else 8
	if site.immediate is not None:
		for at in each(site, 16):
			code.load(0, frame(B + 16 * at))
			code.vector(b"\xc6", 0, 0,
			            prefix=b"" if size == 4 else b"\x66")	# shufps, shufpd
			code.out.append(site.immediate if size == 4
			                else site.immediate >> 2 * at & 3)
			code.save(0, frame(D + 16 * at))
		return
	for i in each(site, size):
		lane = size * i // 16 * 16
		code.move(frame(B + size * i), RAX, 32)
		# A quadword is picked by bit 1, which is already eight bytes when
		# scaled by four.
		code.constant(4, 3 if size == 4 else 2, RAX, 32)
		code.copy(frame(A + lane, RAX, 2), frame(D + size * i), 8 * size)


def blend_dwords(code, site):
	for i in each(site, 4):
		code.copy(frame((B if site.immediate >> i & 1 else A) + 4 * i),
		          frame(D + 4 * i))


def shift_each(code, site):
	size = 8 if site.vex["W"] else 4
	width = 8 * size
	extension = {"vpsll": 4, "vpsrl": 5, "vpsra": 7}[site.mnemonic[:5]]
	for i in each(site, size):
		code.move(frame(B + size * i), RCX, width)
		code.move(frame(A + size * i), RAX, width)
		code.constant(7, width, RCX, width)
		inside = code.branch(JC)
		if extension == 7:
			code.load_constant(width - 1, RCX)
		else:
			code.alu(0x31, RAX, RAX, 32)
		code.land(inside)
		code.shift(extension, RAX, width)
		code.store(RAX, frame(D + size * i), width)


def broadcast(code, site):
	size = {"b": 1, "w": 2, "d": 4, "q": 8, "s": 4}[site.mnemonic[-1]]
	if site.mnemonic == "vbroadcastsd":
		size = 8
	if size < 4:
		code.op(b"\x0f\xb6" if size == 1 else b"\x0f\xb7", RAX, frame(B), 32)
		code.op(b"\x69", RAX, RAX, 32,
		        struct.pack("<I", 0x01010101 if size == 1 else 0x00010001))
	else:
		code.move(frame(B), RAX, 8 * size)
	step = max(size, 4)
	for i in each(site, step):
		code.store(RAX, frame(D + step * i), 8 * step)


def half(code, source, target):
	if source is None:
		code.vector(b"\x57", 0, 0)			# xorps
	else:
		code.load(0, frame(source))
	code.save(0, frame(target))


def broadcast_half(code, site):
	half(code, B, D)
	half(code, B, D + 16)


def insert_half(code, site):
	half(code, A, D)
	half(code, A + 16, D + 16)
	half(code, B, D + 16 * (site.immediate & 1))


def extract_half(code, site):
	half(code, A + 16 * (site.immediate & 1), D)


def permute_halves(code, site):
	for i in (0, 1):
		pick = site.immediate >> 4 * i
		half(code, None if pick & 8 else (A, A + 16, B, B + 16)[pick & 3],
		     D + 16 * i)


def element_size(site):
	"""Of a masked move: by the W bit for integers, the name for floats."""
	if site.mnemonic.startswith("vp"):
		return 8 if site.vex["W"] else 4
	return 8 if site.mnemonic.endswith("d") else 4


def masked_load(code, site):
	size = element_size(site)
	for i in each(site, size):
		code.alu(0x31, RAX, RAX, 32)
		code.test_sign(frame(A + size * i + size - 4))
		clear = code.branch(JGE)
		code.move(Memory(R9, None, 0, size * i), RAX, 8 * size)
		code.land(clear)
		code.store(RAX, frame(D + size * i), 8 * size)


def masked_store(code, site):
	size = element_size(site)
	for i in each(site, size):
		code.test_sign(frame(A + size * i + size - 4))
		clear = code.branch(JGE)
		code.copy(frame(C + size * i), Memory(R9, None, 0, size * i),
		          8 * size)
		code.land(clear)


def gather(code, site):
	"""`reg` where `vvvv`'s sign is clear, memory where it is set.

	A holds the mask, B the indices and D the destination as it was. The
	mask ends as zero, and so does what the destination has past the last
	element.
	"""
	size = 8 if site.vex["W"] else 4
	step = 8 if site.opcode & 1 else 4
	count = (32 if site.wide else 16) // max(size, step)
	for i in range(count):
		code.test_sign(frame(A + size * i + size - 4))
		clear = code.branch(JGE)
		if step == 4:
			code.op(b"\x63", RAX, frame(B + 4 * i))		# movslq
		else:
			code.move(frame(B + 8 * i), RAX)
		code.copy(Memory(R9, RAX, site.scale, 0), frame(D + size * i),
		          8 * size)
		code.land(clear)
	for at in range(count * size, 32, 8):
		code.op(b"\xc7", 0, frame(D + at), 64, struct.pack("<i", 0))


def test_bits(code, site):
	"""`vptest`, `vtestps`, `vtestpd`: ZF from `a & b`, CF from `b & ~a`.

	The answer is put into the saved flags, so restoring them delivers it.
	"""
	code.alu(0x31, RCX, RCX, 32)
	code.alu(0x31, RDX, RDX, 32)
	for i in each(site, 8):
		code.move(frame(B + 8 * i), RAX)
		if site.mnemonic != "vptest":
			# Only the signs: of both dwords, or of the quadword.
			code.out += b"\x49\xb8" + struct.pack(
				"<Q", 0x8000000080000000 if site.mnemonic == "vtestps"
				else 0x8000000000000000)		# movabs $,%r8
			code.alu(0x21, R8, RAX, 64)
		code.move(frame(A + 8 * i), R8)
		code.alu(0x21, RAX, R8, 64)
		code.alu(0x09, R8, RCX, 64)
		code.alu(0x31, R8, RAX, 64)			# b & ~a
		code.alu(0x09, RAX, RDX, 64)
	code.touched.add(R8)
	code.op(b"\x81", 4, frame(FLAGS), 32, struct.pack("<i", ~0x8D5))
	for register, flag in ((RCX, 0x40), (RDX, 0x01)):
		code.alu(0x85, register, register, 64)
		some = code.branch(JNZ)
		code.op(b"\x83", 1, frame(FLAGS), 32, bytes((flag,)))
		code.land(some)


def fill(code, register, value):
	"""`value` in every dword of a vector register."""
	code.load_constant(value, RAX)
	code.vector(b"\x6e", register, RAX, prefix=b"\x66")		# movd
	code.touched.add(RAX)
	code.vector(b"\x70", register, register, prefix=b"\x66")	# pshufd
	code.out.append(0)


def widen_half_float(code, site):
	"""`vcvtph2ps`, four at a time and exactly, so nothing rests on MXCSR.

	A number is its bits moved up and its exponent's bias changed. One too
	small to have an exponent is its mantissa, an integer, times 2^-24, and
	the one instruction that rounds has nothing to round.
	"""
	def each_dword(opcode, register, rm):
		code.vector(opcode, register, rm, prefix=b"\x66")

	def shift(register, extension, by):
		code.vector(b"\x72", extension, register, prefix=b"\x66")
		code.out.append(by)
	left, right = 6, 2
	for at in each(site, 16):
		each_dword(b"\x38\x33", 0, frame(B + 8 * at))		# pmovzxwd
		code.save(0, frame(A))
		shift(0, left, 17)
		shift(0, right, 17)					# without the sign
		code.save(0, frame(C))
		# Infinities and NaNs, whose exponent goes up twice as far, and
		# the NaNs, which are made quiet.
		fill(code, 1, 0x7BFF)
		each_dword(b"\x6f", 2, 0)
		each_dword(b"\x66", 2, 1)				# pcmpgtd
		fill(code, 1, 112 << 23)
		each_dword(b"\xdb", 2, 1)				# pand
		each_dword(b"\xfe", 2, 1)				# paddd
		shift(0, left, 13)
		each_dword(b"\xfe", 2, 0)
		fill(code, 1, 0x7C00 << 13)
		each_dword(b"\x66", 0, 1)
		fill(code, 1, 0x400000)
		each_dword(b"\xdb", 0, 1)
		each_dword(b"\xeb", 2, 0)				# por
		# The small ones, and zero.
		code.load(0, frame(C))
		code.vector(b"\x5b", 0, 0)				# cvtdq2ps
		fill(code, 1, 0x33800000)				# 2^-24
		code.vector(b"\x59", 0, 1)				# mulps
		code.save(0, frame(C + 16))
		fill(code, 0, 0x400)
		code.load(1, frame(C))
		each_dword(b"\x66", 0, 1)				# is it small
		each_dword(b"\x6f", 1, 0)
		each_dword(b"\xdf", 0, 2)				# pandn
		code.load(2, frame(C + 16))
		each_dword(b"\xdb", 1, 2)
		each_dword(b"\xeb", 0, 1)
		code.load(1, frame(A))
		shift(1, right, 15)
		shift(1, left, 31)
		each_dword(b"\xeb", 0, 1)
		code.save(0, frame(D + 16 * at))


def narrow_to_half(code, site):
	"""`vcvtps2ph`, in integers, rounding as the immediate says.

	rax becomes the result, rdx what was cut off it as a fraction of 2^31
	in a whole unit's place -- zero, below a half, a half or above.
	"""
	for i in each(site, 4):
		code.move(frame(B + 4 * i), RAX, 32)
		code.move(RAX, R8, 32)
		code.op(b"\xc1", 5, R8, 32, b"\x1f")			# r8 = sign
		code.op(b"\x81", 4, RAX, 32, struct.pack("<I", 0x7FFFFFFF))
		code.alu(0x31, RDX, RDX, 32)
		code.op(b"\x81", 7, RAX, 32, struct.pack("<I", 0x7F800000))
		number = code.branch(JC)
		# Infinity, or a NaN made quiet that keeps its top ten bits.
		infinite = code.branch(JZ)
		code.op(b"\xc1", 5, RAX, 32, b"\x0d")
		code.op(b"\x81", 4, RAX, 32, struct.pack("<I", 0x3FF))
		code.op(b"\x81", 1, RAX, 32, struct.pack("<I", 0x7E00))
		quiet = code.branch(JMP)
		code.land(infinite)
		code.load_constant(0x7C00, RAX)
		done = code.branch(JMP)
		code.land(number)
		code.op(b"\x81", 7, RAX, 32, struct.pack("<I", 0x47800000))
		fits = code.branch(JC)
		# 65536 and up: the largest number, and more than half past it.
		code.load_constant(0x7BFF, RAX)
		code.load_constant(0xC0000000, RDX)
		huge = code.branch(JMP)
		code.land(fits)
		code.op(b"\x81", 7, RAX, 32, struct.pack("<I", 0x38800000))
		normal = code.branch(JAE)
		# Below 2^-14: the mantissa shifted to units of 2^-24.
		code.move(RAX, RCX, 32)
		code.op(b"\xc1", 5, RCX, 32, b"\x17")
		code.op(b"\x81", 4, RAX, 32, struct.pack("<I", 0x7FFFFF))
		code.alu(0x85, RCX, RCX, 32)
		subnormal = code.branch(JZ)
		code.op(b"\x81", 1, RAX, 32, struct.pack("<I", 0x800000))
		code.land(subnormal)
		code.unary(3, RCX, 32)
		code.constant(0, 126, RCX, 32)				# the shift
		code.constant(7, 31, RCX, 32)
		near = code.branch(JBE)
		code.load_constant(31, RCX)
		code.land(near)
		code.move(RAX, RDX, 32)
		code.shift(5, RAX, 32)
		# What went, moved up under bit 32, its lowest bit kept sticky.
		code.unary(3, RCX, 32)
		code.shift(4, RDX, 32)
		shifted = code.branch(JMP)
		code.land(normal)
		code.op(b"\x81", 5, RAX, 32, struct.pack("<I", 112 << 23))
		code.move(RAX, RDX, 32)
		code.op(b"\xc1", 5, RAX, 32, b"\x0d")
		code.op(b"\xc1", 4, RDX, 32, b"\x13")
		code.land(huge, shifted)
		round_half(code, site)
		code.land(quiet, done)
		code.op(b"\xc1", 4, R8, 32, b"\x0f")
		code.alu(0x09, R8, RAX, 32)
		code.store(RAX, frame(D + 2 * i), 16)


def round_half(code, site):
	"""Add one to eax where edx, the part cut off it, says to."""
	if site.immediate & 4:
		code.vector(b"\xae", 3, frame(C))			# stmxcsr
		code.move(frame(C), RCX, 32)
		code.op(b"\xc1", 5, RCX, 32, b"\x0d")
		code.constant(4, 3, RCX, 32)
	else:
		code.load_constant(site.immediate & 3, RCX)
	code.alu(0x85, RDX, RDX, 32)
	exact = code.branch(JZ)
	code.constant(7, 1, RCX, 32)
	nearest = code.branch(JC)
	down = code.branch(JZ)
	code.constant(7, 3, RCX, 32)
	toward_zero = code.branch(JZ)
	code.alu(0x85, R8, R8, 32)			# up: a positive grows
	negative = code.branch(JNZ)
	code.constant(0, 1, RAX, 32)
	up = code.branch(JMP)
	code.land(down)
	code.alu(0x01, R8, RAX, 32)			# down: a negative one does
	went_down = code.branch(JMP)
	code.land(nearest)
	code.op(b"\x81", 7, RDX, 32, struct.pack("<I", 0x80000000))
	below = code.branch(JC)
	above = code.branch(JA)
	code.move(RAX, RCX, 32)				# a tie goes to the even one
	code.constant(4, 1, RCX, 32)
	code.alu(0x01, RCX, RAX, 32)
	tied = code.branch(JMP)
	code.land(above)
	code.constant(0, 1, RAX, 32)
	code.land(exact, toward_zero, negative, up, went_down, below, tied)


def blend_by_mask(code, site):
	"""`vblendvps` and its two kin: C, named by the immediate, chooses."""
	opcode = {"s": b"\x38\x14", "d": b"\x38\x15",
	          "b": b"\x38\x10"}[site.mnemonic[-1]]
	for at in each(site, 16):
		code.load(0, frame(C + 16 * at))
		code.load(1, frame(B + 16 * at))
		code.load(2, frame(A + 16 * at))
		code.vector(opcode, 2, 1, prefix=b"\x66")
		code.save(2, frame(D + 16 * at))


PREFIXES = (b"", b"\x66", b"\xf3", b"\xf2")
MAPS = (None, b"", b"\x38", b"\x3a")


def lane_wise(code, site):
	"""An instruction that is its SSE form done to each half.

	Register to register, so that no operand has to be aligned. The upper
	half takes its own bits of an immediate where the two have their own.
	"""
	opcode = MAPS[site.vex["map"]] + bytes((site.opcode,))
	for at in each(site, 16):
		code.load(0, frame(A + 16 * at))
		code.load(1, frame(B + (0 if site.mnemonic in SHIFTS else 16 * at)))
		code.vector(opcode, 0, 1, prefix=PREFIXES[site.vex["pp"]])
		if site.immediate is not None:
			shift = UPPER_IMMEDIATE.get(site.mnemonic, 0) if at else 0
			code.out.append(site.immediate >> shift & 0xFF)
		code.save(0, frame(D + (8 if site.mnemonic in NARROWING else 16) * at))


def compare(code, site):
	"""A compare, whose predicate runs to 31 where SSE's is 7.

	Bit 4 only exchanges quiet for signalling, which with exceptions masked
	is the same answer. A scalar one answers in its lowest element and has
	the first source's others.
	"""
	opcode, prefix = bytes((site.opcode,)), PREFIXES[site.vex["pp"]]
	predicate = site.immediate & 15

	def one(which, into, left, right):
		code.load(into, frame(left))
		code.load(2, frame(right))
		code.vector(opcode, into, 2, prefix=prefix)
		code.out.append(which)
	for at in each(site, 16):
		left, right = A + 16 * at, B + 16 * at
		if predicate < 8:
			one(predicate, 0, left, right)
		elif predicate in (0xD, 0xE, 0x9, 0xA):		# ge gt nge ngt
			one({0xD: 2, 0xE: 1, 0x9: 6, 0xA: 5}[predicate], 0, right, left)
		elif predicate in (0xB, 0xF):			# false, true
			code.vector(b"\x57", 0, 0)
			if predicate == 0xF:
				code.vector(b"\x76", 0, 0, prefix=b"\x66")	# pcmpeqd
		else:
			# Equal or unordered, and unequal but ordered.
			one(0 if predicate == 8 else 4, 0, left, right)
			one(3 if predicate == 8 else 7, 1, left, right)
			code.vector(b"\x56" if predicate == 8 else b"\x54", 0, 1)
		if site.vex["pp"] & 2:
			code.load(1, frame(left))
			code.vector(b"\x10", 1, 0, prefix=prefix)	# movss, movsd
			code.vector(b"\x28", 0, 1)			# movaps
		code.save(0, frame(D + 16 * at))


def widen(code, site):
	"""`vpmovsxbw` and the rest, whose source is an xmm or less of memory."""
	opcode = MAPS[site.vex["map"]] + bytes((site.opcode,))
	for at in each(site, 16):
		code.load(1, frame(B + WIDENING[site.mnemonic] * at))
		code.vector(opcode, 0, 1, prefix=PREFIXES[site.vex["pp"]])
		code.save(0, frame(D + 16 * at))


def take_signs(code, site):
	"""`vmovmskps`, `vmovmskpd`, `vpmovmskb`: rcx gathers the halves."""
	opcode = bytes((site.opcode,))
	bits = {"s": 4, "d": 2, "b": 16}[site.mnemonic[-1]]
	code.alu(0x31, RCX, RCX, 32)
	for at in each(site, 16):
		code.load(0, frame(B + 16 * at))
		code.vector(opcode, RAX, 0, prefix=PREFIXES[site.vex["pp"]])
		code.touched.add(RAX)
		if at:
			code.op(b"\xc1", 4, RAX, 32, bytes((bits,)))
		code.alu(0x09, RAX, RCX, 32)
	if site.reg in SAVED:
		# Only what is marked is put back, and this is put back changed.
		code.touched.add(site.reg)
		code.store(RCX, frame(GENERALS + 8 * SAVED.index(site.reg)))
	else:
		code.move(RCX, site.reg)


def fuse(code, site, negated, kind, first, second, addend):
	"""A single-precision FMA through `detour`'s helpers, rounded once.

	A helper takes its three numbers in the low lanes of xmm0 and leaves
	the result in the lowest.
	"""
	half(code, C, D)
	half(code, C + 16, D + 16)
	for i in each(site, 4) if site.mnemonic.endswith("ps") else (0,):
		code.vector(b"\x10", 0, frame(first + 4 * i), prefix=b"\xf3")
		for lane, place in ((1, second), (2, addend)):
			code.op(b"\x0f\x3a\x21", 0, frame(place + 4 * i), 32,
			        bytes((lane << 4,)), prefix=b"\x66")		# insertps
		step = kind
		if kind in ("maddsub", "msubadd"):
			step = "msub" if (i % 2 == 0) == (kind == "maddsub") else "madd"
		code.out += code.fused(negated + step, code.at + len(code.out))
		code.vector(b"\x11", 0, frame(D + 4 * i), prefix=b"\xf3")


def fuse_double(code, site, negated, kind, first, second, addend):
	"""A double-precision FMA through `double_helper`, rounded once."""
	half(code, C, D)
	half(code, C + 16, D + 16)
	code.touched |= {RAX, RCX, RDX, R8}
	code.vectors |= {0, 1}
	for i in each(site, 8) if site.mnemonic.endswith("pd") else (0,):
		for place, register in ((first, RAX), (second, RCX), (addend, RDX)):
			code.move(frame(place + 8 * i), register)
		step = kind
		if kind in ("maddsub", "msubadd"):
			step = "msub" if (i % 2 == 0) == (kind == "maddsub") else "madd"
		code.out += code.fused("d" + negated + step, code.at + len(code.out))
		code.store(RAX, frame(D + 8 * i))


def double_helper(operation, frame_size):
	"""rax * rcx + rdx, doubles, to rax, rounded once: bytes of a function.

	Uses rcx, rdx, r8, xmm0, xmm1 and the flags, and nothing else it does
	not put back. `operation` says which signs are changed.

	**In integers, because no format here is wide enough to hold the
	product.** The two significands make 106 bits, the addend is lined up
	with them, and what falls off the end is kept as one sticky bit. The
	sum's top 63 bits are converted to a double, which is the one rounding,
	and in whatever direction MXCSR asks for; scaling it is exact. A result
	too small for that is first shifted until its last place is a
	double's, under a bit that is taken off again. A subnormal operand is
	scaled by the CPU, so that DAZ makes it zero here too, as the last
	multiply gives FTZ its due.
	"""
	code = Value(0)
	kept, values, sign, apart = (8, 16, 24), (32, 40, 48), 56, 64

	def local(at):
		return Memory(RSP, None, 0, at)

	def sse(opcode, register, rm, prefix=b"\xf2", width=32):
		code.op(b"\x0f" + opcode, register, rm, width, prefix=prefix)

	def to_vector(source, register):
		sse(b"\x6e", register, source, b"\x66", 64)		# movq

	def wide(value, register):
		code.out += bytes((0x49 if register > 7 else 0x48,
		                   0xB8 | register & 7)) + struct.pack("<Q", value)

	def bit(extension, number, rm):
		"""5 sets a bit, 6 clears it, 7 changes it."""
		code.op(b"\x0f\xba", extension, rm, 64, bytes((number,)))

	def add(value, register):
		code.op(b"\x81", 0, register, 32, struct.pack("<i", value))

	def shift(extension, register, by):
		code.op(b"\xc1", extension, register, 64, bytes((by,)))
	left, right = 4, 5

	def sticky_right(low, high, spare):
		"""Down by cl, 1 to 63, what falls off kept in the last bit."""
		code.move(low, spare)
		code.unary(3, RCX, 32)
		code.shift(left, spare, 64)
		code.unary(3, RCX, 32)
		if high is not None:
			code.op(b"\x0f\xad", high, low)			# shrd
			code.shift(right, high, 64)
		else:
			code.shift(right, low, 64)
		code.alu(0x85, spare, spare, 64)
		clean = code.branch(JZ)
		code.constant(1, 1, low, 64)
		code.land(clean)

	code.out += b"\x48\x8d\x64\x24" + struct.pack("<b", -frame_size)
	for at, register in zip(kept, (R9, BLOCK, R11)):
		code.store(register, local(at))
	# The first operand that is a NaN is the answer, made quiet.
	wide(0xFFE0000000000000, R9)
	ends = []
	for register in (RAX, RCX, RDX):
		code.op(b"\x8d", R8, Memory(register, register, 0, 0))	# twice it
		code.alu(0x39, R9, R8, 64)
		number = code.branch(JBE)
		code.move(register, RAX)
		bit(5, 51, RAX)
		ends.append(code.branch(JMP))
		code.land(number)
	if operation.startswith("n"):
		bit(7, 63, RAX)
	if operation.endswith("msub"):
		bit(7, 63, RDX)
	for at, register in zip(values, (RAX, RCX, RDX)):
		code.store(register, local(at))
	# A product that is nothing or infinite is exact, and so is the sum.
	plain = []
	for register in (RAX, RCX):
		code.op(b"\x8d", R8, Memory(register, register, 0, 0))
		code.alu(0x85, R8, R8, 64)
		plain.append(code.branch(JZ))
		code.alu(0x39, R9, R8, 64)
		plain.append(code.branch(JZ))
	code.move(RAX, R11)
	code.alu(0x31, RCX, R11, 64)
	code.store(R11, local(sign))
	code.alu(0x31, RDX, R11, 64)
	code.store(R11, local(apart))

	def take_apart(register, exponent):
		"""The significand, its top bit at 53, and the exponent. Gives the
		branch taken where DAZ made it zero."""
		def field():
			code.move(register, exponent)
			shift(right, exponent, 52)
			code.op(b"\x81", 4, exponent, 32, struct.pack("<i", 0x7FF))
		field()
		usual = code.branch(JNZ)
		to_vector(register, 0)
		wide((1023 + 63) << 52, R11)
		to_vector(R11, 1)
		sse(b"\x59", 0, 1)					# mulsd
		sse(b"\x7e", 0, register, b"\x66", 64)		# movq
		field()
		nothing = code.branch(JZ)
		add(-63, exponent)
		code.land(usual)
		shift(left, register, 12)
		code.out += b"\xf9"					# stc
		code.op(b"\xd1", 3, register)				# rcr
		shift(right, register, 10)
		return nothing
	plain.append(take_apart(RAX, R8))
	plain.append(take_apart(RCX, BLOCK))
	code.alu(0x01, BLOCK, R8, 32)
	# An addend of nothing leaves the product, which the CPU rounds once
	# and whose sign it keeps; an infinite one is the answer.
	code.op(b"\x8d", BLOCK, Memory(RDX, RDX, 0, 0))
	code.alu(0x85, BLOCK, BLOCK, 64)
	product = [code.branch(JZ)]
	code.alu(0x39, R9, BLOCK, 64)
	finite = code.branch(JNZ)
	code.move(RDX, RAX)
	ends.append(code.branch(JMP))
	code.land(finite)
	product.append(take_apart(RDX, R9))
	code.move(RDX, BLOCK)
	code.unary(4, RCX, 64)						# rdx:rax
	# r8 is what the product's last bit is worth, rcx how much further up
	# the addend's is.
	add(-2 * 1076, R8)
	code.move(R9, RCX, 32)
	add(-1076, RCX)
	code.alu(0x29, R8, RCX, 32)
	code.alu(0x31, R9, R9, 32)
	code.alu(0x85, RCX, RCX, 32)
	below = code.branch(JLE)
	code.constant(7, 64, RCX, 32)
	far = code.branch(JAE)
	code.op(b"\x0f\xa5", BLOCK, R9)					# shld
	code.shift(left, BLOCK, 64)
	lined = [code.branch(JMP)]
	code.land(far)
	code.alu(0x01, RCX, R8, 32)
	add(-64, R8)
	code.move(BLOCK, R9)
	code.alu(0x31, BLOCK, BLOCK, 32)
	add(-64, RCX)
	lined.append(code.branch(JZ))
	code.constant(7, 64, RCX, 32)
	some = code.branch(JC)
	code.alu(0x31, RDX, RDX, 32)
	code.load_constant(1, RAX)
	lined.append(code.branch(JMP))
	code.land(some)
	sticky_right(RAX, RDX, R11)
	lined.append(code.branch(JMP))
	code.land(below)
	lined.append(code.branch(JZ))
	code.unary(3, RCX, 32)
	code.constant(7, 64, RCX, 32)
	some = code.branch(JC)
	code.load_constant(1, BLOCK)
	lined.append(code.branch(JMP))
	code.land(some)
	sticky_right(BLOCK, None, R11)
	code.land(*lined)
	# The sum, or the difference and whose sign it has.
	code.op(b"\x83", 7, local(apart), 64, b"\0")
	differ = code.branch(JS)
	code.alu(0x01, BLOCK, RAX, 64)
	code.alu(0x11, R9, RDX, 64)					# adc
	summed = [code.branch(JMP)]
	code.land(differ)
	code.alu(0x29, BLOCK, RAX, 64)
	code.alu(0x19, R9, RDX, 64)					# sbb
	summed.append(code.branch(JNS))
	code.unary(3, RAX, 64)
	code.constant(2, 0, RDX, 64)					# adc $0
	code.unary(3, RDX, 64)
	bit(7, 63, local(sign))
	code.land(*summed)
	# Its top bit to bit 62 of rdx.
	code.alu(0x85, RDX, RDX, 64)
	low = code.branch(JZ)
	add(64, R8)
	code.op(b"\x0f\xbd", RCX, RDX)					# bsr
	code.unary(3, RCX, 32)
	add(62, RCX)
	code.op(b"\x0f\xa5", RAX, RDX)
	code.shift(left, RAX, 64)
	code.alu(0x85, RAX, RAX, 64)
	clean = code.branch(JZ)
	code.constant(1, 1, RDX, 64)
	code.land(clean)
	ready = [code.branch(JMP)]
	code.land(low)
	code.move(RAX, RDX)
	code.op(b"\x0f\xbd", RCX, RAX)
	plain.append(code.branch(JZ))			# they cancel exactly
	code.unary(3, RCX, 32)
	add(62, RCX)
	full = code.branch(JS)
	code.shift(left, RDX, 64)
	ready.append(code.branch(JMP))
	code.land(full)
	code.op(b"\xd1", 5, RDX)						# shr
	even = code.branch(JAE)
	code.constant(1, 1, RDX, 64)
	code.land(even, *ready)
	code.alu(0x29, RCX, R8, 32)

	def signed_double():
		"""rdx, with the sign, to xmm0."""
		code.op(b"\x83", 7, local(sign), 64, b"\0")
		positive = code.branch(JNS)
		code.unary(3, RDX, 64)
		code.land(positive)
		sse(b"\x2a", 0, RDX, width=64)			# cvtsi2sd

	def scale(register):
		"""xmm0 by two to what `register` says, which it uses up."""
		add(1023, register)
		shift(left, register, 52)
		to_vector(register, 1)
		sse(b"\x59", 0, 1)
	code.load_constant(-1084 & 0xFFFFFFFF, RCX)
	code.alu(0x29, R8, RCX, 32)
	small = code.branch(JG)
	signed_double()
	code.op(b"\x63", RCX, R8)					# movslq
	code.op(b"\xd1", 7, RCX)						# sar
	code.alu(0x29, RCX, R8, 32)
	scale(RCX)
	scale(R8)
	out = [code.branch(JMP)]
	code.land(small)
	code.constant(7, 64, RCX, 32)
	some = code.branch(JC)
	code.load_constant(1, RDX)
	gone = code.branch(JMP)
	code.land(some)
	sticky_right(RDX, None, R11)
	code.land(gone)
	bit(5, 62, RDX)
	signed_double()
	wide(1 << 63, RAX)
	code.op(b"\x23", RAX, local(sign))				# and
	to_vector(RAX, 1)
	wide((1023 + 62) << 52, RCX)
	code.alu(0x09, RAX, RCX, 64)
	to_vector(RCX, 1)
	sse(b"\x5c", 0, 1)						# subsd
	# What is left may be zero, whose sign is the rounding mode's.
	sse(b"\x7e", 0, RCX, b"\x66", 64)
	bit(6, 63, RCX)
	code.alu(0x09, RAX, RCX, 64)
	to_vector(RCX, 0)
	for _half in range(2):
		code.load_constant(-542 & 0xFFFFFFFF, RCX)
		scale(RCX)
	out.append(code.branch(JMP))
	code.land(*product)
	sse(b"\x10", 0, local(values[0]))				# movsd
	sse(b"\x59", 0, local(values[1]))
	out.append(code.branch(JMP))
	code.land(*plain)
	sse(b"\x10", 0, local(values[0]))
	sse(b"\x59", 0, local(values[1]))
	sse(b"\x58", 0, local(values[2]))				# addsd
	code.land(*out)
	sse(b"\x7e", 0, RAX, b"\x66", 64)
	code.land(*ends)
	for at, register in zip(kept, (R9, BLOCK, R11)):
		code.move(local(at), register)
	code.out += b"\x48\x8d\x64\x24" + struct.pack("<b", frame_size) \
		+ b"\xc3"
	return bytes(code.out)


def multiply_add(code, site):
	"""The FMA family: a multiply and an add, or one rounding where asked.

	A is the second operand, B the third and C the destination as it was;
	the digits of the name say which two are multiplied.
	"""
	negated, kind, order, form = FMA_NAME.match(site.mnemonic).groups()
	double = form[1] == "d"
	prefix = {"ps": b"", "pd": b"\x66", "ss": b"\xf3", "sd": b"\xf2"}[form]
	first, second, addend = {"132": (C, B, A), "213": (A, C, B),
	                         "231": (A, B, C)}[order]
	if code.fused is not None:
		(fuse_double if double else fuse)(
			code, site, negated, kind, first, second, addend)
		return
	for at in each(site, 16):
		code.load(0, frame(first + 16 * at))
		code.load(1, frame(second + 16 * at))
		code.vector(b"\x59", 0, 1, prefix=prefix)		# the product
		code.load(1, frame(addend + 16 * at))
		if kind == "maddsub":
			code.vector(b"\xd0", 0, 1, prefix=b"\x66" if double else b"\xf2")
		elif kind == "msubadd":
			code.vector(b"\x28", 2, 0)
			code.vector(b"\x5c", 2, 1, prefix=prefix)
			code.vector(b"\x58", 0, 1, prefix=prefix)
			code.vector(b"\x3a\x0d" if double else b"\x3a\x0c", 0, 2,
			            prefix=b"\x66")
			code.out.append(2 if double else 10)
		elif negated and kind == "madd":
			code.vector(b"\x5c", 1, 0, prefix=prefix)
			code.vector(b"\x28", 0, 1)
		else:
			if negated:
				code.vector(b"\x76", 2, 2, prefix=b"\x66")	# all ones
				code.vector(b"\x73" if double else b"\x72", 6, 2,
				            prefix=b"\x66")			# psll
				code.out.append(63 if double else 31)
				code.vector(b"\x57", 0, 2)
			code.vector(b"\x58" if kind == "madd" else b"\x5c", 0, 1,
			            prefix=prefix)
		if form[0] == "s":
			code.load(1, frame(C))
			code.vector(b"\x10", 1, 0, prefix=prefix)
			code.vector(b"\x28", 0, 1)
		code.save(0, frame(D + 16 * at))


def shift_by_immediate(code, site):
	"""The 71 to 73 group: `reg` says which shift, `vvvv` where it goes."""
	for at in each(site, 16):
		code.load(0, frame(B + 16 * at))
		code.vector(bytes((site.opcode,)), site.reg & 7, 0, prefix=b"\x66")
		code.out.append(site.immediate)
		code.save(0, frame(D + 16 * at))


def copy_value(code, site):
	"""A load that is only a load, or a move between registers."""
	half(code, B, D)
	half(code, B + 16, D + 16)


def insert_element(code, site):
	"""`vinsertps`. From a register the immediate says which element, and
	from memory there is one."""
	code.load(0, frame(A))
	code.load(1, frame(B))
	code.vector(b"\x3a\x21", 0, 1, prefix=b"\x66")
	code.out.append(site.immediate & (
		0x3F if isinstance(site.rm, Memory) else 0xFF))
	code.save(0, frame(D))


def from_general(code, site):
	"""`vmovd` and `vmovq` into a vector register, zeroes above."""
	half(code, None, D)
	code.copy(frame(B), frame(D), 64 if site.vex["W"] else 32)


def lone_element(code, site):
	"""`vmovss` and its kin from memory, and `vmovq` between registers:
	an element with zeroes above."""
	half(code, None, D)
	code.copy(frame(B), frame(D), 32 if site.mnemonic == "vmovss" else 64)


def merge_element(code, site):
	"""An element, or half a register, put into the first source."""
	code.load(0, frame(A))
	if isinstance(site.rm, Memory) or site.mnemonic in INTEGER_IN:
		source = frame(B)
	else:
		source = 1
		code.load(1, frame(B))
	code.vector(bytes((site.opcode,)), 0, source,
	            prefix=PREFIXES[site.vex["pp"]])
	code.save(0, frame(D))


def store_past_cache(code, site):
	"""`vmovntps` and its kin, as two of the SSE ones."""
	for at in each(site, 16):
		code.load(0, frame(A + 16 * at))
		code.vector(bytes((site.opcode,)), 0, Memory(R9, None, 0, 16 * at),
		            prefix=PREFIXES[site.vex["pp"]])


def store_value(code, site):
	for at in each(site, 16):
		code.load(0, frame(A + 16 * at))
		code.save(0, Memory(R9, None, 0, 16 * at)
		          if isinstance(site.rm, Memory) else frame(D + 16 * at))


CROSSING = {
	"vblendvps": blend_by_mask, "vblendvpd": blend_by_mask,
	"vpblendvb": blend_by_mask,
	"vlddqu": copy_value, "vmovntdqa": copy_value,
	"vmovntps": store_past_cache, "vmovntpd": store_past_cache,
	"vmovntdq": store_past_cache,
	"vpermd": permute_dwords, "vpermps": permute_dwords,
	"vpermq": permute_quads, "vpermpd": permute_quads,
	"vpermilps": permute_in_lane, "vpermilpd": permute_in_lane,
	"vpblendd": blend_dwords,
	"vpsllvd": shift_each, "vpsllvq": shift_each, "vpsrlvd": shift_each,
	"vpsrlvq": shift_each, "vpsravd": shift_each,
	"vpbroadcastb": broadcast, "vpbroadcastw": broadcast,
	"vpbroadcastd": broadcast, "vpbroadcastq": broadcast,
	"vbroadcastss": broadcast, "vbroadcastsd": broadcast,
	"vbroadcastf128": broadcast_half, "vbroadcasti128": broadcast_half,
	"vinsertf128": insert_half, "vinserti128": insert_half,
	"vextractf128": extract_half, "vextracti128": extract_half,
	"vperm2f128": permute_halves, "vperm2i128": permute_halves,
	"vmaskmovps": masked_load, "vmaskmovpd": masked_load,
	"vpmaskmovd": masked_load, "vpmaskmovq": masked_load,
	"vgatherdps": gather, "vgatherdpd": gather, "vgatherqps": gather,
	"vgatherqpd": gather, "vpgatherdd": gather, "vpgatherdq": gather,
	"vpgatherqd": gather, "vpgatherqq": gather,
	"vptest": test_bits, "vtestps": test_bits, "vtestpd": test_bits,
	"vcvtph2ps": widen_half_float, "vcvtps2ph": narrow_to_half,
}
FMA_NAME = re.compile(r"^vf(n?)(maddsub|msubadd|madd|msub)(132|213|231)"
                      r"([sp][sd])$")
MOVES = frozenset(("vmovups", "vmovaps", "vmovupd", "vmovapd", "vmovdqu",
                   "vmovdqa"))
# The moves that go from `reg` to `rm`.
MOVES_OUT = frozenset((0x11, 0x29, 0x7F))
# How many bytes of the source make sixteen of the result.
WIDENING = {f"vpmov{sign}x{pair}": size for sign in "sz" for pair, size in
            (("bw", 8), ("wd", 8), ("dq", 8), ("bd", 4), ("wq", 4), ("bq", 2))}
WIDENING.update(vcvtdq2pd=8, vcvtps2pd=8)
SIGNS = frozenset(("vmovmskps", "vmovmskpd", "vpmovmskb"))


def operation_of(mnemonic, encoding):
	"""What lowers this, or None."""
	at = 2 if encoding[0] == 0xC5 else 3
	opcode, wide = encoding[at], encoding[at - 1] & 4
	if is_compare(mnemonic, encoding):
		return compare
	if mnemonic in CROSSING:
		if opcode in MASKED_STORES and CROSSING[mnemonic] is masked_load:
			return masked_store
		return CROSSING[mnemonic]
	if FMA_NAME.match(mnemonic):
		return multiply_add
	if not wide and mnemonic in SCALARS:
		return lane_wise
	if mnemonic in MOVES:
		return store_value if opcode in MOVES_OUT else copy_value
	if mnemonic in WIDENING:
		return widen
	if wide and mnemonic in SIGNS:
		return take_signs
	if opcode in (0x71, 0x72, 0x73) and (
			mnemonic in SHIFTS or mnemonic in ("vpslldq", "vpsrldq")):
		return shift_by_immediate
	if mnemonic in LANE_WISE:
		return lane_wise
	if mnemonic == "vinsertps":
		return insert_element
	if mnemonic in ("vmovd", "vmovq") and opcode == 0x6E:
		return from_general
	# The four-byte ones that clear an upper half as they load, which a
	# site beside them may need to take along. Finding 426.
	if mnemonic == "vmovq" and opcode == 0x7E:
		return lone_element
	if mnemonic in ("vmovss", "vmovsd") and opcode == 0x10:
		return merge_element if encoding[at + 1] >= 0xC0 else lone_element
	if mnemonic in HALVES_IN and opcode in (0x12, 0x16) \
			or mnemonic in INTEGER_IN and not (
				encoding[0] == 0xC4 and encoding[2] & 0x80):
		return merge_element
	return None


# The scalar ones, whose other elements are the first source's: what their
# SSE form leaves in place, so that one half of `lane_wise` is all of it.
SCALARS = frozenset(f"v{name}{kind}" for kind in ("ss", "sd") for name in
                    ("add", "sub", "mul", "div", "min", "max", "sqrt",
                     "round")) | frozenset(("vcvtss2sd", "vcvtsd2ss",
                                            "vrcpss", "vrsqrtss"))


# Eight bytes of a register replaced, and an integer made its low element.
HALVES_IN = frozenset(("vmovhps", "vmovhpd", "vmovlps", "vmovlpd",
                       "vmovhlps", "vmovlhps"))
INTEGER_IN = frozenset(("vcvtsi2ss", "vcvtsi2sd", "vcvtsi2ssl", "vcvtsi2sdl"))


# Those that write no vector register.
TESTS = frozenset(("vptest", "vtestps", "vtestpd"))
PAST_CACHE = frozenset(("vmovntps", "vmovntpd", "vmovntdq"))
# The shifts whose count is one operand for both halves, sixteen bytes of it.
SHIFTS = frozenset(("vpsllw", "vpslld", "vpsllq", "vpsrlw", "vpsrld",
                    "vpsrlq", "vpsraw", "vpsrad"))
# Two quadwords of each half become two dwords, and the result is one xmm.
NARROWING = frozenset(f"v{name}{width}" for name in
                      ("cvtpd2ps", "cvtpd2dq", "cvttpd2dq")
                      for width in ("", "x", "y"))
# How far up the immediate the upper half's bits begin.
UPPER_IMMEDIATE = {"vshufpd": 2, "vblendps": 4, "vblendpd": 2, "vmpsadbw": 3,
                   "vpermilpd": 2}
# What `lane_wise` does: every one its SSE form twice over.
LANE_WISE = frozenset("""
	vaddps vaddpd vsubps vsubpd vmulps vmulpd vdivps vdivpd vminps vminpd
	vmaxps vmaxpd vaddsubps vaddsubpd vhaddps vhaddpd vhsubps vhsubpd vdpps
	vsqrtps vsqrtpd vrcpps vrsqrtps vroundps vroundpd vcvtdq2ps vcvtps2dq
	vcvttps2dq vandps vandpd vandnps vandnpd vorps vorpd vxorps vxorpd
	vunpcklps vunpckhps vunpcklpd vunpckhpd vshufps vshufpd vblendps vblendpd
	vmovsldup vmovshdup vmovddup vpaddb vpaddw vpaddd vpaddq vpaddsb vpaddsw
	vpaddusb vpaddusw vpsubb vpsubw vpsubd vpsubq vpsubsb vpsubsw vpsubusb
	vpsubusw vpmullw vpmulld vpmulhw vpmulhuw vpmulhrsw vpmuludq vpmuldq
	vpmaddwd vpmaddubsw vpsadbw vpavgb vpavgw vpminsb vpminsw vpminsd vpminub
	vpminuw vpminud vpmaxsb vpmaxsw vpmaxsd vpmaxub vpmaxuw vpmaxud vpcmpeqb
	vpcmpeqw vpcmpeqd vpcmpeqq vpcmpgtb vpcmpgtw vpcmpgtd vpcmpgtq vpand
	vpandn vpor vpxor vpunpcklbw vpunpcklwd vpunpckldq vpunpcklqdq vpunpckhbw
	vpunpckhwd vpunpckhdq vpunpckhqdq vpacksswb vpackssdw vpackuswb vpackusdw
	vpshufb vpsignb vpsignw vpsignd vphaddw vphaddd vphaddsw vphsubw vphsubd
	vphsubsw vpabsb vpabsw vpabsd vpalignr vmpsadbw vpblendw vpshufd vpshufhw
	vpshuflw
""".split()) | SHIFTS | NARROWING
# Opcodes of the masked moves that store, and of those with the result in
# the `rm` operand.
MASKED_STORES = frozenset((0x2E, 0x2F, 0x8E))
TO_RM = frozenset(("vextractf128", "vextracti128", "vcvtps2ph")) | PAST_CACHE
# How much of a memory operand is read, where it is not the whole width.
READS = {
	"vpbroadcastb": 1, "vpbroadcastw": 2, "vpbroadcastd": 4,
	"vpbroadcastq": 8, "vbroadcastss": 4, "vbroadcastsd": 8,
	"vbroadcastf128": 16, "vbroadcasti128": 16, "vinsertf128": 16,
	"vinserti128": 16,
}


def is_compare(mnemonic, encoding):
	"""A compare, whose mnemonic has its predicate in it."""
	return mnemonic.startswith("vcmp") \
		and encoding[2 if encoding[0] == 0xC5 else 3] == 0xC2


def supported(mnemonic, encoding):
	"""Whether `lower` has an operation for this."""
	return mnemonic == "vzeroall" \
		or operation_of(mnemonic, encoding) is not None


def lower(sites, at, stand_up, slot_at, fused=None):
	"""The bytes for one or more instructions at `at`, or None.

	A site is `(vex, encoding, mnemonic, address, flags_live, cleared)`, or a
	function giving the bytes of a neighbour that does not mind the frame.
	`cleared` names the registers whose upper half an earlier 128-bit
	instruction made zero without writing the slot: it is zeroed here,
	where it is first wanted.

	`stand_up(register, scratch, at)` gives the code that puts the thread's
	block pointer in a register, and `slot_at(n)` where ymm n's upper half
	is from there. `fused` is `Value`'s.
	"""
	code = Value(at, fused)
	code.move_stack(-FRAME)
	run = []
	for site in [*sites, None]:
		if site is not None and not callable(site):
			run.append(site)
			continue
		if run and not lower_run(code, run, stand_up, slot_at):
			return None
		run = []
		if site is not None:
			code.out += site(code.at + len(code.out))
	code.move_stack(FRAME)
	assert code.depth == 0, "the frame was not given back"
	return bytes(code.out)


def lower_run(code, run, stand_up, slot_at):
	"""Neighbours in the open frame, everything else left as it was.

	What they need put back is saved once for all of them, and each is
	given the saved value where it names a register another one used. Done
	twice: the first time finds out which registers those are, and whether
	anything wrote the flags.
	"""
	operations = [operation_of(mnemonic, encoding)
	              for _vex, encoding, mnemonic, *_rest in run]
	if any(operation is None and mnemonic != "vzeroall" for operation,
	       (_vex, _encoding, mnemonic, *_rest) in zip(operations, run)):
		return False
	tests = any(mnemonic in TESTS for _v, _e, mnemonic, *_rest in run)
	flags = tests or any(site[4] for site in run) and any(
		one is not None and (writes_flags(one, site) or (
			code.fused is not None and one is multiply_add))
		for one, site in zip(operations, run))
	started = len(code.out)
	general, vectors = SAVED, range(3)
	for final in (False, True):
		del code.out[started:]
		code.touched, code.vectors, code.same = set(), set(), None
		for register in general:
			code.store(register, frame(GENERALS + 8 * SAVED.index(register)))
		if flags:
			code.out += b"\x9c\x58"			# pushfq; pop %rax
			code.store(RAX, frame(FLAGS))
			code.move(frame(GENERALS), RAX)
		for register in vectors:
			code.save(register, frame(VECTORS + 16 * register))
		if not final:
			code.touched, code.vectors = {RAX} if flags else set(), set()
		# Which of the saved hold the program's value still. The block
		# stands from the first that needs it.
		kept, standing = set(general), False
		for site, operation in zip(run, operations):
			standing = lower_one(code, operation, *site, kept, standing,
			                     stand_up, slot_at)
		if not final:
			general = [one for one in SAVED if one in code.touched]
			vectors = sorted(code.vectors & {0, 1, 2})
	for register in vectors:
		code.load(register, frame(VECTORS + 16 * register))
	if flags:
		code.op(b"\xff", 6, frame(FLAGS), 32)			# pushq
		code.out += b"\x9d"
	for register in general:
		code.move(frame(GENERALS + 8 * SAVED.index(register)), register)
	return True


def lower_one(code, operation, vex, encoding, mnemonic, address, _flags_live,
              cleared, kept, standing, stand_up, slot_at):
	"""One instruction of a run. Gives whether the block pointer stands."""
	def stand():
		code.out += stand_up(BLOCK, RDX, code.at + len(code.out))
		code.touched |= {BLOCK, RDX}
		kept.difference_update((BLOCK, RDX))
	if operation is None:
		if not standing:
			stand()
		zero_all(code, slot_at)
		return True
	gathers = operation is gather
	site = Site(vex, encoding, mnemonic, address, gathers)
	storing = operation is masked_store
	wide = 2 if site.wide else 1
	memory = isinstance(site.rm, Memory)
	# What goes where: (register, place, halves).
	reads = []
	to_rm = mnemonic in TO_RM or operation is store_value
	if gathers:
		# Four quadword indices make four dwords, and eight dword ones
		# four quadwords' halves: every register is read whole.
		reads += [(site.vvvv, A, wide), (site.index, B, wide),
		          (site.reg, D, wide)]
	elif storing:
		reads += [(site.vvvv, A, wide), (site.reg, C, wide)]
	elif to_rm:
		reads += [(site.reg, B if mnemonic == "vcvtps2ph" else A, wide)]
	elif mnemonic in TESTS:
		reads += [(site.reg, A, wide)]
	elif mnemonic not in UNARY and operation not in (
			widen, take_signs, copy_value, shift_by_immediate, from_general,
			lone_element):
		reads += [(site.vvvv, A, wide)]
	if operation is multiply_add:
		reads += [(site.reg, C, wide)]
	if operation is blend_by_mask:
		reads += [(site.immediate >> 4, C, wide)]
	if (operation is from_general or mnemonic in INTEGER_IN) and not memory:
		held = site.rm
		if held in SAVED:
			code.touched.add(held)		# So that it is saved.
			if held not in kept:
				code.move(frame(GENERALS + 8 * SAVED.index(held)), RAX)
				kept.discard(RAX)
				held = RAX
		code.store(held, frame(B))
	elif not memory and not to_rm:
		reads += [(site.rm, B, 1 if mnemonic in READS
		           or (mnemonic in SHIFTS and operation is lane_wise)
		           or operation is widen
		           or mnemonic == "vcvtph2ps" else wide)]
	code.lent = {}
	lends = lends_whole(code, operation, site)

	def give(place, source):
		"""A half to the operation, where it is or in the frame."""
		if lends:
			code.lent[place] = source
			return
		if isinstance(source, Memory):
			code.load(0, source)
			source = 0
		code.save(source, frame(place))
	for register, place, _halves in reads:
		if register < 3:
			code.vectors.add(register)
			give(place, frame(VECTORS + 16 * register))
		else:
			give(place, register)
	if memory:
		# The address is made of the program's registers.
		for register in sorted(site.rm.registers() & set(SAVED)):
			code.touched.add(register)
			if register not in kept:
				code.move(frame(GENERALS + 8 * SAVED.index(register)),
				          register)
				kept.add(register)
				standing = standing and register != BLOCK
		if gathers or storing or operation is masked_load or to_rm:
			code.op(b"\x8d", R9, site.rm)			# lea
			kept.discard(R9)
		else:
			read_memory(code, site, memory_size(site, operation, wide))
	needs = cleared or any(halves == 2 for *_one, halves in reads) \
		or not (to_rm and memory or storing or mnemonic in TESTS
		        or operation is take_signs)
	if needs and not standing:
		stand()
		standing = True
	for register in sorted(cleared):
		code.vector(b"\x57", 0, 0)
		code.save(0, Memory(BLOCK, None, 0, slot_at(register)))
	for register, place, halves in reads:
		if halves == 2:
			give(place + 16, Memory(BLOCK, None, 0, slot_at(register)))
	operation(code, site)
	code.lent = {}
	if mnemonic in PAST_CACHE or operation is take_signs \
			or (operation is store_value and memory):
		pass
	elif to_rm and memory:
		size = 16 if mnemonic != "vcvtps2ph" or site.wide else 8
		for part in range(0, size, 8):
			code.copy(frame(D + part), Memory(R9, None, 0, part), 64)
	elif not storing and mnemonic not in TESTS:
		target = site.rm if to_rm else site.vvvv \
			if operation is shift_by_immediate else site.reg
		if mnemonic == "vcvtps2ph" and not site.wide:
			code.op(b"\xc7", 0, frame(D + 8), 64, struct.pack("<i", 0))
		narrow = (to_rm and operation is not store_value) or not site.wide \
			or mnemonic in NARROWING \
			or (gathers and site.opcode & 1 and not site.vex["W"])
		result(code, target, not narrow, slot_at)
	if gathers:
		half(code, None, A)
		half(code, None, A + 16)
		finish(code, site.vvvv, A, slot_at)
	# An operation writes what it likes of these.
	kept.difference_update((RAX, RCX, RDX, R8))
	return standing


# These take each half with a load of all sixteen bytes and write a register
# only when they have read them all, so an operand can stay where it is.
LENDS = frozenset((lane_wise, compare, shift_by_immediate, copy_value,
                   store_value, store_past_cache, insert_half, extract_half,
                   permute_halves, broadcast_half, blend_by_mask, take_signs))
# And these leave the flags alone, with those.
QUIET = LENDS - {take_signs} | {multiply_add, widen, permute_quads,
                                blend_dwords, widen_half_float}


def lends_whole(code, operation, site):
	return operation in LENDS \
		or (operation is permute_in_lane and site.immediate is not None) \
		or (operation is multiply_add and code.fused is None)


def writes_flags(operation, site):
	_vex, encoding, mnemonic, *_rest = site
	return operation not in QUIET \
		and not (operation is permute_in_lane
		         and encoding[2 if encoding[0] == 0xC5 else 3] in (4, 5)) \
		and not (operation is broadcast and mnemonic[-1] not in "bw")


def zero_all(code, slot_at):
	"""Every register and every slot, and nothing else changed."""
	for register in range(16):
		code.vector(b"\x57", register, register)		# xorps
	for register in range(16):
		code.save(0, Memory(BLOCK, None, 0, slot_at(register)))
	for register in range(3):
		code.save(0, frame(VECTORS + 16 * register))


UNARY = frozenset(("vpermq", "vpermpd", "vcvtph2ps", "vpbroadcastb",
                   "vpbroadcastw", "vpbroadcastd", "vpbroadcastq",
                   "vbroadcastss", "vbroadcastsd", "vbroadcastf128",
                   "vbroadcasti128"))


def memory_size(site, operation, wide):
	"""How many bytes of its memory operand an instruction reads."""
	mnemonic = site.mnemonic
	if operation is compare and site.vex["pp"] & 2:
		return 4 if site.vex["pp"] == 2 else 8
	if operation is multiply_add and mnemonic[-2] == "s":
		return 4 if mnemonic[-1] == "s" else 8
	if mnemonic in SCALARS:
		return 4 if mnemonic.endswith("ss") and mnemonic != "vcvtsd2ss" \
			or mnemonic == "vcvtss2sd" else 8
	if operation is widen:
		return WIDENING[mnemonic] * wide
	if operation is insert_element:
		return 4
	if operation is from_general:
		return 8 if site.vex["W"] else 4
	if operation in (lone_element, merge_element):
		return 4 if mnemonic == "vmovss" or mnemonic in INTEGER_IN else 8
	if mnemonic in SHIFTS:
		return 16
	return READS.get(mnemonic, (8 if mnemonic == "vcvtph2ps" else 16) * wide)


def read_memory(code, site, size):
	"""The memory operand into B, no byte past it touched."""
	if size >= 16:
		for part in range(0, size, 16):
			code.load(0, plus(site.rm, part))
			code.save(0, frame(B + part))
	elif size == 8:
		code.vector(b"\x12", 0, site.rm)			# movlps
		code.save(0, frame(B))
	elif size == 4:
		code.vector(b"\x10", 0, site.rm, prefix=b"\xf3")	# movss
		code.save(0, frame(B))
	else:
		code.op(b"\x0f\xb6" if size == 1 else b"\x0f\xb7", RAX, site.rm, 32)
		code.store(RAX, frame(B), 32)


def finish(code, register, place, slot_at):
	"""A 32-byte value of the frame into a register and its slot."""
	code.load(0, frame(place + 16))
	code.save(0, Memory(BLOCK, None, 0, slot_at(register)))
	if register < 3:
		code.vectors.add(register)
		half_at = frame(VECTORS + 16 * register)
		code.load(0, frame(place))
		code.save(0, half_at)
	else:
		code.load(register, frame(place))


def result(code, register, wide, slot_at):
	if not wide:
		half(code, None, D + 16)
	finish(code, register, D, slot_at)
