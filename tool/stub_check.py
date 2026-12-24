#!/usr/bin/env python3
"""Whether a stub left a vector register in ruins that the program still reads.

`detour` gives a stub scratch registers that `scratch` says are dead, and
twice `scratch` was wrong where nothing else looked: a 256-bit operand it
could not see (Finding 52), and a negation it took for a zeroing (Finding
395). Every check of it asked the same functions, so every check agreed.

**So this shares nothing with it.** It reads the finished stubs for what
they write and do not put back, and the original instructions for who reads
that first, with a reading of its own of what an instruction does: operand
by operand, as text, where `scratch` works from sets of the registers
named. It errs the other way too. `scratch` must never call a live
register dead, so it gives up early; this reports only a path it can follow
to a read, and counts the rest as not settled.
"""

import bisect
import re
import sys
from collections import Counter

REGISTER = re.compile(r"%[xyz]mm(\d+)$")
NAMED = re.compile(r"%[xyz]mm(\d+)")
# Vector instructions whose last operand is a register they only read.
ONLY_READ = re.compile(r"^v?(u?comis[sd]|ptest|testp[sd]|pcmp[ei]str[im])$")
# Two-operand legacy forms that write all of a register they do not read.
WHOLE_WRITE = re.compile(
	r"^(mov([au]p[sd]|dq[au]|ddup|s[hl]dup|[dq])|lddqu|pshuf(d|[lh]w)"
	r"|cvt(dq2p[sd]|t?p[sd]2dq|ps2pd|pd2ps)|sqrtp[sd]|r(cp|sqrt)ps|pabs[bwd]"
	r"|pmov[sz]x\w\w|roundp[sd])$")
# VEX forms that read their destination: the FMA family and the gathers.
ACCUMULATES = re.compile(r"^v(fn?m(add|sub)|p?gather)")
EXCLUSIVE_OR = re.compile(r"^v?(xorp[sd]|pxor)$")

# The moves the rewriter keeps a register with.
COPIES = frozenset(("movaps", "movups", "movdqa", "movdqu"))

READ, WRITTEN, NEITHER = "read", "written", "neither"
# How many instructions are followed from a window, and down how many paths.
STEPS, PATHS = 200, 64


def fields_of(operands):
	"""Split on the commas outside parentheses."""
	out, depth, begin = [], 0, 0
	for at, letter in enumerate(operands):
		depth += (letter == "(") - (letter == ")")
		if letter == "," and not depth:
			out.append(operands[begin:at].strip())
			begin = at + 1
	out.append(operands[begin:].strip())
	return [field for field in out if field]


def use_of(register, mnemonic, operands):
	"""What one instruction does to vector register `register` first."""
	fields = fields_of(operands)
	names = [REGISTER.match(field) for field in fields]
	names = [int(found[1]) if found else None for found in names]
	if mnemonic == "vzeroall":
		return WRITTEN
	if register not in names:
		# A gather names one inside its address.
		return READ if f"%xmm{register}," in operands \
			or f"%ymm{register}," in operands else NEITHER
	if EXCLUSIVE_OR.match(mnemonic) and set(names) == {register}:
		return WRITTEN			# every operand, so no memory among them
	last = names[-1] == register and not ONLY_READ.match(mnemonic)
	if not last or register in names[:-1]:
		return READ
	if mnemonic.startswith("v"):
		# VEX writes its destination whole; a masked form merges into it.
		return READ if ACCUMULATES.match(mnemonic) or "{" in operands \
			else WRITTEN
	if WHOLE_WRITE.match(mnemonic):
		return WRITTEN
	if mnemonic in ("movss", "movsd") and "(" in fields[0]:
		return WRITTEN			# from memory the rest is zeroed
	return READ


def first_reader(instructions, positions, starts, register):
	"""`(address, None)` of a read that nothing overwrites first, or
	`(None, whether every path was followed to a write)`."""
	stack, seen, settled = list(starts), set(), True
	for _path in range(PATHS):
		if not stack:
			return None, settled
		position = stack.pop()
		for _step in range(STEPS):
			if position in seen or position >= len(instructions):
				settled &= position in seen
				break
			seen.add(position)
			address, _encoding, mnemonic, operands = instructions[position][:4]
			operands = operands or ""
			if mnemonic.startswith(("j", "loop")):
				words = operands.split()
				target = positions.get(int(words[0], 16)) \
					if words and words[0].startswith("0x") else None
				if target is None:
					settled = False
					if mnemonic.startswith("jmp"):
						break
				elif mnemonic.startswith("jmp"):
					position = target
					continue
				else:
					stack.append(target)
				position += 1
				continue
			if mnemonic.startswith(("call", "ret", "int", "ud", "sys", "(bad",
			                        "rep", "hlt", "iret")):
				# What lies past is the callee's or the caller's business.
				settled = False
				break
			what = use_of(register, mnemonic, operands)
			if what is READ:
				return address, None
			if what is WRITTEN:
				break
			position += 1
		else:
			settled = False
	return None, False


def written_by(mnemonic, fields):
	"""The vector registers an instruction writes, named last or not."""
	if mnemonic == "vzeroall":
		return set(range(16))
	if re.match(r"v?pcmp[ei]strm$", mnemonic):
		return {0}
	if not fields or ONLY_READ.match(mnemonic):
		return set()
	# A gather clears its mask, which AT&T writes first.
	told = fields[-1] + (fields[0] if "gather" in mnemonic else "")
	return {int(n) for n in NAMED.findall(told)}


def ruined(body):
	"""Vector registers that do not hold at a stub's end what they held.

	The stub is run on names for values: a whole-register move carries the
	name along, to another register or to memory and back, and anything
	else that writes a register leaves it without one.
	"""
	held = {f"%xmm{n}": n for n in range(16)}
	touched = set()
	for mnemonic, operands in body:
		fields = fields_of(operands)
		if len(fields) < 2:
			continue
		into = fields[-1]
		if REGISTER.match(into) is None:
			if mnemonic in COPIES:
				held[into] = held.get(fields[0])
			continue
		if ONLY_READ.match(mnemonic):
			continue
		touched.add(int(REGISTER.match(into)[1]))
		held[into] = held.get(fields[0]) if mnemonic in COPIES else None
	return {n for n in touched if held[f"%xmm{n}"] != n}


def ruined_by_exit(rows):
	"""`{address outside: registers}`: what `ruined` says of a stub's rows
	up to each jump that leaves it, or {} where one jumps back inside and
	the order of the rows is not the order they run in."""
	out = {}
	for count, (address, mnemonic, operands) in enumerate(rows):
		words = operands.split()
		if not mnemonic.startswith(("j", "loop")) or not words \
				or not words[0].startswith("0x"):
			continue
		target = int(words[0], 16)
		if rows[0][0] <= target <= rows[-1][0]:
			if target <= address:
				return {}
			continue
		out.setdefault(target, set()).update(
			ruined([row[1:] for row in rows[:count]]))
	return out


def leaving(rows, following, positions):
	"""`(rows run through, where control goes after them)`, the second None
	where that is unknown.

	A window may hold its own branch targets, and a branch to one does not
	leave it. And its last row need not be what ends it: where the stub runs
	on over the code after a `jmp`, that code is reached by somebody else.
	"""
	inside = {row[0] for row in rows}
	leaves = []
	for count, (_address, _encoding, mnemonic, operands,
	            *_rest) in enumerate(rows, 1):
		if mnemonic.startswith(("call", "ret")):
			return rows[:count], None
		if not mnemonic.startswith(("j", "loop")):
			continue
		words = (operands or "").split()
		target = int(words[0], 16) \
			if words and words[0].startswith("0x") else None
		if target in inside:
			continue
		if target not in positions:
			return rows[:count], None
		leaves.append(positions[target])
		if mnemonic.startswith("jmp"):
			return rows[:count], leaves
	return rows, leaves + [following]


def first_use(register, rows):
	"""READ, WRITTEN or NEITHER: what comes first of `(mnemonic, operands)`
	rows, with the operands of the reading one."""
	for mnemonic, operands in rows:
		what = use_of(register, mnemonic, operands)
		if what is not NEITHER:
			return what, operands
	return NEITHER, ""


def as_done(mnemonic, operands):
	"""An instruction as the rewrite need do it: a blend of a register with
	itself is a move, whatever the mask, and the stub never reads that.
	Finding 422."""
	fields = fields_of(operands)
	if mnemonic.startswith("vblendv") and len(fields) == 4 \
			and fields[1] == fields[2]:
		return "vmovaps", ",".join(fields[2:])
	return mnemonic, operands


def stub_xmm_problems(text, placed, base, size, instructions, gaps=()):
	"""`([(site, stub, register, reader)], Counter)` over the placed stubs.

	A register is the stub's to ruin where the window's own instructions
	write it, the stub re-emitting those, or where nothing reads it before
	writing it whichever way control goes from the window's end.

	**And what the window itself reads first, the stub reads first too**, be
	it only to save it: a scratch write ahead of a neighbour the window
	took along ruins it just as surely. Asked of the 128-bit readers, since
	a 256-bit one may want only the half that is in a slot.
	"""
	rows = []
	for line in text.splitlines():
		parts = line.split("\t")
		if len(parts) < 3 or not parts[0].strip().endswith(":"):
			continue
		mnemonic, _space, operands = parts[2].split("#")[0].strip() \
			.partition(" ")
		rows.append((int(parts[0].strip()[:-1], 16), mnemonic,
		             operands.strip()))
	starts = [row[0] for row in rows]
	positions = {row[0]: at for at, row in enumerate(instructions)}
	sites = [row[0] for row in instructions]
	gap_end = dict(gaps)
	problems, told = [], Counter()
	for site, window, stub_at, length, _prologue in placed:
		if not base <= stub_at < base + size:
			continue
		low = bisect.bisect_left(starts, stub_at)
		high = bisect.bisect_left(starts, stub_at + length)
		end = gap_end.get(site + window, site + window)
		first = bisect.bisect_left(sites, site)
		after = bisect.bisect_left(sites, end)
		theirs = set()
		for row in instructions[first:after]:
			theirs |= written_by(row[2], fields_of(row[3] or ""))
		body = [row[1:] for row in rows[low:high]]
		through, starts_at = leaving(instructions[first:after], after,
		                             positions)
		window_rows = [as_done(row[2], row[3] or "")
		               for row in through]
		for register in sorted({int(n) for _m, operands in body
		                        for n in NAMED.findall(operands)}):
			what, operands = first_use(register, window_rows)
			if what is READ and "%ymm" not in operands \
					and first_use(register, body)[0] is WRITTEN:
				problems.append((site, stub_at, register, site))
		# **Each way out is asked about what is ruined by then.** The
		# first of a stub's jumps may leave before it borrows anything:
		# Opus had `ja far` and then a `vminss` that borrowed xmm13, which
		# `far` reads, and the image was refused for it. Finding 413.
		by_exit = ruined_by_exit(rows[low:high])
		whole = ruined(body)
		for register in sorted(whole - theirs):
			told["scratch registers"] += 1
			reader, settled = (None, False) if starts_at is None else \
				first_reader(instructions, positions, [
					at for at in starts_at if at >= len(instructions)
					or register in by_exit.get(instructions[at][0], whole)],
					register)
			if reader is not None:
				problems.append((site, stub_at, register, reader))
			elif settled:
				told["overwritten on every path"] += 1
			else:
				told["not read on any path followed"] += 1
	return problems, told


def selftest():
	"""The failures: one stub that leaves for `far` before it borrows xmm13
	and one after, `far` being what reads it."""
	program = [
		(0x100, b"", "ja", "0x140"),
		(0x102, b"", "vminss", "%xmm0,%xmm3,%xmm0"),
		(0x106, b"", "vxorps", "%xmm13,%xmm13,%xmm13"),
		(0x10b, b"", "ret", ""),
		(0x140, b"", "vmovaps", "%xmm13,%xmm0"),
		(0x145, b"", "ret", "")]
	leave = "ja     0x140"
	borrow = ["movaps %xmm0,%xmm13", "movaps %xmm3,%xmm0",
	          "minss  %xmm13,%xmm0"]
	failures = 0
	for what, lines, wanted in (
			("leaves before it borrows", [leave] + borrow, []),
			("leaves after it borrowed", borrow[:1] + [leave] + borrow[1:],
			 [(0x100, 0x1000, 13, 0x140)])):
		text = "".join(f" {0x1000 + 8 * at:x}:\t90\t{line}\n" for at, line in
		               enumerate(lines + ["jmp    0x106"]))
		found, _told = stub_xmm_problems(
			text, [(0x100, 6, 0x1000, 0x28, 0)], 0x1000, 0x28, program)
		if found != wanted:
			print(f"selftest: a stub that {what}: {found}", file=sys.stderr)
			failures += 1
	for operands, wanted in (
			("%xmm8,%xmm6,%xmm6,%xmm8", ("vmovaps", "%xmm6,%xmm8")),
			("%xmm8,%xmm5,%xmm6,%xmm8", ("vblendvps",
			                             "%xmm8,%xmm5,%xmm6,%xmm8"))):
		if as_done("vblendvps", operands) != wanted:
			print(f"selftest: as_done of {operands}", file=sys.stderr)
			failures += 1
	if not failures:
		print("selftest: a stub's exit is asked about what is borrowed by "
		      "then, and refused where it is")
	return failures
