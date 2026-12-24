#!/usr/bin/env python3
"""Run every straight run of the original and of the rewrite, and compare.

`function_oracle.py` calls whole functions, and most calls fault before
they come far: 18 of the 150 functions of a Stockfish that hold a VEX site
ran to the end, and the two that computed something else were not among
them. This enters the code wherever a run begins -- after a branch, a call
or at a branch's target -- with every register set, and stops it at the
next transfer of control with an `int3` in both images. What a run needs
is read from its own operands: a register it uses as a base before writing
it is given a pointer, one it uses as an index a small number.

The upper halves of the ymm registers go in twice, in the registers and in
the slots the rewrite keeps them in (`--shadow-regs=all`), so a run that
reads one from before its start finds it in either image. A register every
way in has cleared goes in cleared, and its slot holding garbage: that is
what the original finds, and the rewrite has to use zeroes of its own. When a run has ended they are
compared like the registers, where something reads them later at 256 bits.

What is compared: that both stop at the same place, all memory written,
the flags where the run ends in a conditional jump, and the registers. A
register alone may differ, where the rewrite borrowed one whose value
nobody reads; those are followed to their next use before they count.

A difference between two NaNs may be qemu's: where both operands of an SSE
instruction are NaNs, the CPU keeps the first and qemu 10.0 the larger.

Not covered, and counted: a run whose start or end lies inside a window,
and one that faults in the original on every trial.

Usage:  block_oracle.py <original> <rewrite> <listing> [build directory]
                        [first address] [last address]
"""

import concurrent.futures
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import detour
import function_oracle
import patch as inplace

QEMU = ["qemu-x86_64", "-cpu", "max"]
SOURCE = Path(__file__).resolve().parent / "block_sweep.c"
TRIALS = 4			# to each of the five passes of block_sweep.c
SHARDS = 8
TIMEOUT = 1500
LONGEST = 4000			# instructions
SIGTRAP = 5
VERBOSE = "BLOCK_ORACLE_VERBOSE" in os.environ

ENDS = re.compile(r"(j|call|ret|loop|int|ud|hlt|syscall|xbegin|iret|sysret)")
REGISTERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
LEGACY = ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di")
NUMBER = {name: i for i, name in enumerate(REGISTERS)}
for _i, _name in enumerate(LEGACY):
	NUMBER["e" + _name] = NUMBER[_name] = _i
	NUMBER[_name[0] + "l" if _i < 4 else _name + "l"] = _i
for _i in range(8, 16):
	for _suffix in "dwb":
		NUMBER[f"r{_i}{_suffix}"] = _i
for _i, _name in enumerate(("ah", "ch", "dh", "bh")):
	NUMBER[_name] = _i
# The flags each conditional jump tests: CF 1, PF 4, ZF 40, SF 80, OF 800.
TESTED = {"o": 0x800, "b": 1, "ae": 1, "e": 0x40, "be": 0x41, "a": 0x41,
          "s": 0x80, "p": 4, "np": 4, "l": 0x880, "ge": 0x880,
          "le": 0x8c0, "g": 0x8c0, "ne": 0x40, "ns": 0x80, "no": 0x800,
          "rcxz": 0, "ecxz": 0}
MEMORY = re.compile(r"\((%\w+)?(?:,(%\w+))?(?:,\d)?\)")


def register(name):
	"""The number of the register `%name` is a part of, or None."""
	return NUMBER.get(name.lstrip("%"))


def roles(rows):
	"""(pointers, indices): masks of what a run addresses memory with
	before it has written it."""
	pointers = indices = written = 0
	for _address, _encoding, _mnemonic, operands in rows:
		for base, index in MEMORY.findall(operands):
			for name, is_index in ((base, False), (index, True)):
				number = register(name) if name else None
				if number is None or number == 4 \
						or (written | pointers) >> number & 1:
					continue
				if is_index:
					indices |= 1 << number
				else:
					pointers |= 1 << number
					indices &= ~(1 << number)
		last = operands.rsplit(",", 1)[-1].strip()
		number = register(last) if last.startswith("%") else None
		if number is not None:
			written |= 1 << number
	return pointers, indices


def cleared(rows, index, context):
	"""Two masks of registers. The upper half of the first this run reads
	and every way to it has cleared: the original always finds zeroes there,
	and a rewrite may put them there itself and not look at the slot. The
	second are those of the first whose every writer clears the slot too, as
	it does where another reader needs that: the slot holds zeroes then."""
	instructions, blocked, sources, clearing = context
	mask, zero, written = 0, 0, set()
	for _address, _encoding, mnemonic, operands in rows:
		for field in detour.upper_half_sources(mnemonic, operands):
			if field in written:
				continue
			written.add(field)
			narrow, others = detour.upper_writers(
				instructions, index, field, blocked, sources)
			if narrow and not others:
				mask |= 1 << int(field[4:])
				if all(field in clearing.get(instructions[one][0], ())
				       for one in narrow):
					zero |= 1 << int(field[4:])
		last = inplace.split_operands(operands)[-1:]
		if last and re.fullmatch(r"%[xy]mm\d+", last[0]):
			written.add("%ymm" + last[0][4:])
	return mask, zero


def runs(instructions, blocked):
	"""Lists of rows, each from a place control can arrive at to the next
	instruction that transfers it, that one last. What follows a `jmp` or a
	`ret` is one only where something names it: it may be padding."""
	at = {row[0]: i for i, row in enumerate(instructions)}
	starts = set()
	for i, (_address, _encoding, mnemonic, operands) in enumerate(
			instructions):
		if not ENDS.match(mnemonic):
			continue
		if not mnemonic.startswith(("jmp", "ret", "ud2")) \
				or i + 1 < len(instructions) \
				and instructions[i + 1][0] in blocked:
			starts.add(i + 1)
		target = operands.split()[0] if operands else ""
		if target.startswith("0x"):
			starts.add(at.get(int(target, 16), 0))
	for start in sorted(starts):
		for end in range(start, min(start + LONGEST, len(instructions))):
			mnemonic = instructions[end][2]
			if mnemonic == "(bad)":
				break
			if ENDS.match(mnemonic):
				yield instructions[start:end + 1]
				break


class Rewrite:
	"""Which addresses of the rewrite can be entered and stopped at."""

	def __init__(self, original, path, work):
		self.original = original
		self.data = Path(path).read_bytes()
		listing = work / "rewrite.asm"
		with open(listing, "w") as out:
			subprocess.run(["objdump", "-d", "-j", ".text", str(path)],
			               stdout=out, check=True)
		self.rows = {row[0]: row for row in inplace.parse_listing(listing)}
		vaddr, vsize, *_rest = detour.section_named(
			self.data, detour.SECTION_NAME)
		self.stubs = (function_oracle.BASE + vaddr,
		              function_oracle.BASE + vaddr + vsize)
		self.homes = sorted(a for a, row in self.rows.items()
		                    if self.is_home(row))

	def is_home(self, row):
		if row[2] != "jmp" or not row[3].startswith("0x"):
			return False
		target = int(row[3].split()[0], 16)
		return self.stubs[0] <= target < self.stubs[1]

	def enters(self, row):
		now = self.rows.get(row[0])
		if now is None:
			return False
		if now[1] == row[1] or self.is_home(now):
			return True
		return not now[2].startswith("nop") or row[2] == "vzeroupper"

	def changed(self, rows):
		return any(row[0] not in self.rows or self.rows[row[0]][1] != row[1]
		           for row in rows)


def sweep(binary, image, listing, uppers):
	done = subprocess.run(QEMU + [str(binary), str(image), str(listing),
	                              uppers],
	                      capture_output=True, text=True, timeout=TIMEOUT)
	if done.returncode:
		raise SystemExit(f"block_oracle: the sweep of {image} ended with "
		                 f"{done.returncode}: {done.stderr[-300:]}")
	return done.stdout.splitlines()


def read(line):
	f = line.split()
	return {"key": (f[0], f[1]), "stop": (int(f[2]), int(f[3], 16)),
	        "flags": f[4], "arena": f[5],
	        "stack": dict(word.split("=") for word in f[6].split(",")
	                      if "=" in word),
	        "gpr": f[7:23], "xmm": f[23:39], "upper": f[39:55]}


def differences(a, b, tested):
	"""What differs between the original's outcome and the rewrite's."""
	if a["stop"] != b["stop"]:
		return ["stops elsewhere"]
	out = []
	if a["arena"] != b["arena"]:
		out.append("memory")
	# A word that differs may be one the rewrite borrowed, which is right
	# where nothing reads it any more; `stack_read` is asked.
	out += [f"{word}(%rsp)" for word in sorted(set(a["stack"]) | set(b["stack"]))
	        if a["stack"].get(word) != b["stack"].get(word)]
	if (int(a["flags"], 16) ^ int(b["flags"], 16)) & tested:
		out.append("flags")
	out += ["%" + REGISTERS[i] for i in range(16)
	        if a["gpr"][i] != b["gpr"][i]]
	out += [f"%xmm{i}" for i in range(16) if a["xmm"][i] != b["xmm"][i]]
	out += [f"%ymm{i}" + (" (zero)" if not a["upper"][i].strip("0") else "")
	        for i in range(16) if a["upper"][i] != b["upper"][i]]
	return out


def next_uses(instructions, at, index):
	"""Each instruction control can reach from `index`, once, as (row,
	forget): calling `forget()` stops the walk past that row."""
	work, seen = [index], set()
	while work:
		i = work.pop()
		while i < len(instructions) and i not in seen:
			seen.add(i)
			stop = []
			row = instructions[i]
			yield row, lambda: stop.append(True)
			if stop or row[2].startswith("ret"):
				break
			if row[2].startswith("j"):
				target = row[3].split()[0] if row[3] else ""
				if target.startswith("0x") and int(target, 16) in at:
					work.append(at[int(target, 16)])
				if row[2] == "jmp":
					break
			i += 1


def takes_nothing(mnemonic, operands):
	"""Whether the result is the same whatever the register holds that both
	sources are."""
	sources = inplace.split_operands(operands)[:-1]
	return len(sources) == 2 and sources[0] == sources[1] \
		and mnemonic.startswith(("vpxor", "vxorp", "vpcmpeq", "vpcmpgt",
		                         "vpsub", "vpandn", "vandnp"))


def upper_read(digits, instructions, at, index, zero=None):
	"""Whether a 256-bit instruction reads `%ymm<digits>` from `index` on
	before something writes the register. With `zero`, the context, one that
	every way in has cleared is not counted: it does not look."""
	wide, narrow = f"%ymm{digits}", f"%xmm{digits}"
	for row, forget in next_uses(instructions, at, index):
		_address, _encoding, mnemonic, operands = row
		if wide not in operands and narrow not in operands \
				and not mnemonic.startswith("vzero"):
			continue
		if wide in detour.upper_half_sources(mnemonic, operands) \
				and not takes_nothing(mnemonic, operands):
			if zero is None:
				return True
			writes, others = detour.upper_writers(
				zero[0], at[row[0]], wide, *zero[1:3])
			if others or not writes:
				return True
		if inplace.split_operands(operands)[-1:] in ([wide], [narrow]) \
				or mnemonic.startswith("vzero"):
			forget()
	return False


def still_read(name, instructions, at, index):
	"""Whether anything reads `name` from instruction `index` on before it
	is written whole."""
	number = register(name) if not name.startswith("%xmm") else None
	digits = name[4:]
	for row, forget in next_uses(instructions, at, index):
		_address, _encoding, mnemonic, operands = row
		fields = inplace.split_operands(operands)
		if number is not None:
			used = [f for f in fields for r in re.findall(r"%\w+", f)
			        if register(r) == number]
			overwrites = used == [fields[-1]] if used else False
			overwrites = overwrites and "(" not in fields[-1] \
				and mnemonic.startswith(("mov", "lea", "pop"))
			zeroes = mnemonic.startswith("xor") and len(set(fields)) == 1
			volatile = number in (0, 1, 2, 8, 9, 10, 11)
			argument = number in (1, 2, 8, 9)
			result = number == 0
		else:
			used = [f for f in fields
			        if re.fullmatch(rf"%[xy]mm{digits}", f)]
			overwrites = used == [fields[-1]] if used else False
			overwrites = overwrites and not mnemonic.startswith("vfm") \
				and (len(fields) > 2 or any(
					part in mnemonic for part in
					("mov", "cvt", "broadcast", "extract", "sqrt")))
			zeroes = takes_nothing(mnemonic, operands)
			volatile = int(digits) < 6
			argument = int(digits) < 4
			result = digits == "0"
		if used and not (overwrites or zeroes):
			return True
		if used:
			forget()
		elif mnemonic.startswith("call") and volatile:
			if argument:
				return True
			forget()
		elif mnemonic.startswith("ret") and (result or not volatile):
			return True
		elif mnemonic == "jmp" and operands.startswith("*"):
			return True
	return False


STACK = re.compile(r"(?<!\*)(0x[0-9a-f]+)?\(%rsp\)")


def stack_read(offset, instructions, at, index):
	"""Whether anything reads the eight bytes at `offset(%rsp)` from
	instruction `index` on before they are written whole. Follows `%rsp`
	only: a frame read through another register is not seen."""
	for row, forget in next_uses(instructions, at, index):
		_address, _encoding, mnemonic, operands = row
		if mnemonic.startswith(("pop", "leave")) \
				or operands.endswith(",%rsp") and (
					mnemonic.startswith(("add", "mov")) or "(%rbp)" in operands
					or operands.startswith("$0xffffffff")):
			forget()			# the frame is being taken down
			continue
		if mnemonic.startswith("push") or operands.endswith(",%rsp"):
			return True			# or built, which this does not follow
		if mnemonic.startswith("call") and offset < detour.HOME_SPACE:
			forget()			# the callee's to write
			continue
		found = STACK.search(operands)
		if not found:
			continue
		first = int(found.group(1) or "0", 16)
		size = 32 if "%ymm" in operands else 16 if "%xmm" in operands else 8
		if mnemonic.startswith("lea"):
			size = 32
		if not first - 8 < offset < first + size:
			continue
		if operands.endswith("(%rsp)") and "mov" in mnemonic \
				and first <= offset and offset + 8 <= first + size \
				and "%" in operands.split(",")[0]:
			forget()
			continue
		return True
	return False


def matters(what, instructions, at, index, context):
	"""Whether a difference is one the code after the run would see."""
	if what.startswith("%ymm"):
		return upper_read(what.split()[0][4:], instructions, at, index,
		                  context if what.endswith("(zero)") else None)
	if what.endswith("(%rsp)"):
		return stack_read(int(what.split("(")[0], 16), instructions, at,
		                  index)
	return not what.startswith("%") \
		or still_read(what, instructions, at, index)


def main():
	if len(sys.argv) < 4:
		print("usage: block_oracle.py <original> <rewrite> <listing> "
		      "[build directory] [first] [last]", file=sys.stderr)
		return 2
	original, rewrite, listing = sys.argv[1:4]
	work = Path(sys.argv[4] if len(sys.argv) > 4 else "build") / "blockoracle"
	first = int(sys.argv[5], 16) if len(sys.argv) > 5 else 0
	last = int(sys.argv[6], 16) if len(sys.argv) > 6 else 1 << 63
	detour.require_qemu(QEMU)
	work.mkdir(parents=True, exist_ok=True)
	binary = work / "sweep"
	slots = detour.tls_slot(Path(original).read_bytes())
	if slots is None:
		raise SystemExit("block_oracle: the image has no per-thread block")
	slots = slots[1] + detour.SLOT * detour.TLS_SLOTS
	subprocess.run(["cc", "-O1", "-mno-avx", f"-DSLOTS_AT={slots:#x}", "-o",
	                str(binary), str(SOURCE)], check=True)
	image = work / "rewrite-filled.exe"
	_index, _low, _high, left = function_oracle.filled(
		original, rewrite, listing, image)
	commented, _plain, blocked, sources, *_rest = \
		detour.analysis_context(original, listing)
	context = commented, blocked, sources, detour.zeroed_uppers(
		commented, blocked, sources)[2]
	instructions = [row for row in inplace.parse_listing(listing)]
	if [row[0] for row in instructions] != [row[0] for row in commented]:
		raise SystemExit("block_oracle: the two listing parsers disagree")
	at = {row[0]: i for i, row in enumerate(instructions)}
	after = Rewrite(original, rewrite, work)
	chosen, inside, kept = {}, 0, 0
	for rows in runs(instructions, blocked):
		if not first <= rows[0][0] <= last or not after.changed(rows):
			continue
		if any(row[0] in left for row in rows):
			kept += 1
			continue
		end = after.rows.get(rows[-1][0])
		if not after.enters(rows[0]) or end is None \
				or end[1] != rows[-1][1]:
			inside += 1
			continue
		chosen[rows[0][0]] = rows
	if not chosen:
		print("block_oracle: no run of the rewrite differs from the "
		      "original, which means the images or the listing are wrong",
		      file=sys.stderr)
		return 2
	starts = sorted(chosen)
	shards = []
	for k in range(SHARDS):
		path = work / f"shard.{k}"
		with open(path, "w") as out:
			for start in starts[k::SHARDS]:
				pointers, indices = roles(chosen[start])
				clear, zero = cleared(chosen[start], at[start], context)
				out.write(f"{start:x} {chosen[start][-1][0]:x} {pointers:x} "
				          f"{indices:x} {start & 0xffff:x} "
				          f"{clear:x} {zero:x} {TRIALS}\n")
		shards.append(path)
	print(f"== {len(chosen):,} straight runs the rewrite changed, {TRIALS} "
	      f"trials each, both images under qemu ==")
	verdicts, faults, seen = {}, {}, {}
	ran = set()
	with concurrent.futures.ThreadPoolExecutor(SHARDS) as pool:
		jobs = [(pool.submit(sweep, binary, original, s, "registers"),
		         pool.submit(sweep, binary, image, s, "slots")) for s in shards]
		for one, two in jobs:
			one, two = one.result(), two.result()
			if len(one) != len(two):
				raise SystemExit(f"block_oracle: {len(one)} lines against "
				                 f"{len(two)} -- a side stopped early")
			for a, b in zip(map(read, one), map(read, two)):
				if a["key"] != b["key"]:
					raise SystemExit("block_oracle: the lines do not pair")
				start = int(a["key"][0], 16)
				end = chosen[start][-1]
				if a["stop"] != (SIGTRAP, end[0] + 1):
					faults[start] = a["stop"]
					continue
				ran.add(start)
				tested = 0 if end[2] == "jmp" or end[2][0] != "j" \
					else TESTED[end[2][1:]]
				found = differences(a, b, tested)
				hard = []
				for what in found:
					asked = what, end[0]
					if asked not in seen:
						seen[asked] = matters(what, instructions, at,
						                      at[end[0]], context)
					if seen[asked]:
						hard.append(what)
				if hard:
					verdicts.setdefault(start, []).append(
						(int(a["key"][1]), hard))
	print(f"   {len(ran):,} ran to their end at least once, "
	      f"{len(chosen) - len(ran):,} faulted in the original every time; "
	      f"{inside:,} begin or end inside a window and {kept:,} hold VEX the "
	      f"rewrite left, neither tried")
	if VERBOSE:
		for start in sorted(set(chosen) - ran):
			sig, rip = faults[start]
			print(f"   never ran: 0x{start:x}..0x{chosen[start][-1][0]:x}, "
			      f"signal {sig} at 0x{rip:x}")
	for start in sorted(verdicts)[:None if VERBOSE else 40]:
		trial, what = verdicts[start][0]
		print(f"   DIFFER 0x{start:x}..0x{chosen[start][-1][0]:x} trial "
		      f"{trial}: {', '.join(what)}", file=sys.stderr)
	if verdicts:
		print(f"block_oracle: FAILED -- {len(verdicts):,} run(s) compute "
		      f"something else after the rewrite", file=sys.stderr)
		return 1
	print("block_oracle: every run that ran computes what the original "
	      "computes")
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
