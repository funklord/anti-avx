#!/usr/bin/env python3
"""Hold `scalar.py`'s lowerings to the instructions they replace.

`qemu-x86_64` runs the original -- it translates, so it has BMI whatever
the host -- and the host runs the lowering. Both start from the same
registers, flags and memory and must end with the same: every general
register, the memory around the operand, the four flags an instruction
defines, and for one that defines none all six it must not touch.

**The cases are operand patterns, because that is where these go wrong.**
A lowering moves values through registers the original never mentioned, so
each form is run with its operands in every arrangement of same and
different, over `rax`, `rcx`, `rdx` and a register past `r8`, with memory
operands addressed through each of them, through `rsp`, and by RIP.

	scalar_oracle.py BUILD_DIR

Termination: two static programs, each one pass over a fixed table, under
a timeout.
"""

import itertools
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scalar				# noqa: E402 -- the path is set just above

ROUNDS = 48
NAMES = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi") \
	+ tuple(f"r{n}" for n in range(8, 16))
NARROW = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi") \
	+ tuple(f"r{n}d" for n in range(8, 16))
SHORT = ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di") \
	+ tuple(f"r{n}w" for n in range(8, 16))
# rbx is in no lowering's list, r9 is in two, and r13 needs a displacement.
REGISTERS = (0, 1, 2, 3, 9, 13)
CF, PF, AF, ZF, SF, OF = 1, 4, 16, 64, 128, 2048
EVERY = CF | PF | AF | ZF | SF | OF
# What the SDM defines, where it is not everything.
DEFINED = {"andn": CF | ZF | SF | OF, "bzhi": CF | ZF | SF | OF,
           "bextr": CF | ZF | OF, "blsr": CF | ZF | SF | OF,
           "blsmsk": CF | ZF | SF | OF, "blsi": CF | ZF | SF | OF,
           "lzcnt": CF | ZF, "tzcnt": CF | ZF}


def register(number, width):
	return "%" + {64: NAMES, 32: NARROW, 16: SHORT}[width][number]


def memories(named):
	"""Operand texts: each register as base, then index, `rsp`, RIP. The three
	a lowering borrows first are always among the bases.

	A base register is loaded with the operand's address by the harness, so
	the text only has to say which; `SET` names it for that.
	"""
	for base in sorted(set(named) | {0, 1, 2, 6}):
		yield f"0x10(%{NAMES[base]})", base
	index = named[0]
	yield f"0x10(%rsi,%{NAMES[index]},1)", (6, index)
	yield "0x28(%rsp)", 4
	yield "operand(%rip)", None


def cases():
	"""(text, base register to aim) for every form and arrangement."""
	for width in (32, 64):
		def r(number, width=width):
			return register(number, width)
		for name in ("shlx", "shrx", "sarx", "bzhi", "bextr"):
			for d, s, c in itertools.product(REGISTERS, repeat=3):
				yield f"{name} {r(c)},{r(s)},{r(d)}", None
			for d, c in itertools.product(REGISTERS, repeat=2):
				for text, base in memories((d, c)):
					yield f"{name} {r(c)},{text},{r(d)}", base
		for name in ("andn", "pdep", "pext", "mulx"):
			for d, v, s in itertools.product(REGISTERS, repeat=3):
				yield f"{name} {r(s)},{r(v)},{r(d)}", None
			for d, v in itertools.product(REGISTERS, repeat=2):
				for text, base in memories((d, v)):
					yield f"{name} {text},{r(v)},{r(d)}", base
		for name in ("blsr", "blsmsk", "blsi", "lzcnt", "tzcnt"):
			for d, s in itertools.product(REGISTERS, repeat=2):
				yield f"{name} {r(s)},{r(d)}", None
			for d in REGISTERS:
				for text, base in memories((d,)):
					yield f"{name} {text},{r(d)}", base
		for turn in (0, 1, 7, 31, width - 1):
			for d, s in itertools.product(REGISTERS, repeat=2):
				yield f"rorx ${turn},{r(s)},{r(d)}", None
			for text, base in memories((1,)):
				yield f"rorx ${turn},{text},{r(1)}", base
	for width in (16, 32, 64):
		for d in REGISTERS:
			one = register(d, width)
			for text, base in memories((d,)):
				yield f"movbe {text},{one}", base
				yield f"movbe {one},{text}", base
			if width == 16:
				for s in REGISTERS:
					yield f"lzcnt {register(s, 16)},{one}", None
					yield f"tzcnt {register(s, 16)},{one}", None


# One case at a time: load the state, run, store the state. `rsp` points at
# a frame of the harness's own for the length of it, with room below for a
# lowering to push into.
#
# `.fixed` is linked at one address in both programs, so that a register
# holding the operand's address holds the same one.
HARNESS = """
	.section .fixed,"aw"
	.p2align 4
	.space 4096
frame:	.space 256
	.globl state, operand, frame
state:	.space 136
keep:	.quad 0
	.p2align 4
	.space 64
operand: .space 128
	.text
	.globl run_case
run_case:
	push %rbx ; push %rbp ; push %r12 ; push %r13 ; push %r14 ; push %r15
	mov %rsp,keep(%rip)
	lea frame(%rip),%rsp
	mov %rdi,-4096(%rsp)
	pushq state+128(%rip)
	popfq
"""
for _i, _name in enumerate(NAMES):
	if _name != "rsp":
		HARNESS += f"\tmov state+{8 * _i}(%rip),%{_name}\n"
HARNESS += "\tcall *frame-4096(%rip)\n"
for _i, _name in enumerate(NAMES):
	if _name != "rsp":
		HARNESS += f"\tmov %{_name},state+{8 * _i}(%rip)\n"
HARNESS += """	mov %rsp,state+32(%rip)
	pushfq
	popq state+128(%rip)
	cld
	mov keep(%rip),%rsp
	pop %r15 ; pop %r14 ; pop %r13 ; pop %r12 ; pop %rbp ; pop %rbx
	ret
"""

MAIN = """
#include <stdint.h>
#include <stdio.h>
#include <string.h>
extern uint64_t state[17];
extern unsigned char operand[128], frame[256];
extern void run_case(void (*)(void));
extern void (*const table[])(void);
extern const int aim[][2];
extern const int count;
static uint64_t seed = 0x9E3779B97F4A7C15u;
static uint64_t next(void)
{
	seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
	return seed;
}
static uint64_t value(int round)
{
	uint64_t v = next();
	switch (next() % 10) {
	case 0: return 0;
	case 1: return ~0ull;
	case 2: return v & 127;
	case 3: return 1ull << (v & 63);
	case 4: return (v & 63) << 32;
	case 5: return (v & 0x7f7f) | (round & 1 ? v << 32 : 0);
	case 6: return 0xffffffff00000000ull | (v & 255);
	default: return v;
	}
}
int main(void)
{
	for (int c = 0; c < count; c++)
		for (int round = 0; round < ROUNDS; round++) {
			for (int i = 0; i < 16; i++)
				state[i] = value(round);
			state[16] = 2 | (next() & 0x8d5);
			for (int i = 0; i < 16; i++) {
				uint64_t v = value(round);
				memcpy(operand + 8 * i, &v, 8);
				v = value(round);
				memcpy(frame + 8 * i, &v, 8);
			}
			int base = aim[c][0], index = aim[c][1];
			if (index >= 0) {
				state[index] &= 15;
				state[base] = (uint64_t)operand + 16;
			} else if (base >= 0 && base != 4)
				state[base] = (uint64_t)operand + 16;
			uint64_t before[17];
			memcpy(before, state, sizeof before);
			run_case(table[c]);
			fwrite(before, 8, 17, stdout);
			fwrite(state, 8, 17, stdout);
			fwrite(operand, 1, 128, stdout);
			fwrite(frame, 1, 128, stdout);
		}
	return 0;
}
"""
RECORD = 17 * 8 * 2 + 256


def assembled(lines, directory):
	"""The encoding of each line, read back from the assembler."""
	source, built = directory / "scalar_one.s", directory / "scalar_one.o"
	source.write_text("".join(f"c{i}:\t{line}\n" for i, line in
	                          enumerate(lines)) + "cend:\n")
	subprocess.run(["as", "-o", built, source], check=True)
	text = directory / "scalar_one.bin"
	subprocess.run(["objcopy", "-O", "binary", "-j", ".text", built, text],
	               check=True)
	names = subprocess.run(["nm", built], capture_output=True, text=True,
	                       check=True).stdout
	at = {m[2]: int(m[1], 16) for m in
	      re.finditer(r"^(\w+) t (c\w+)$", names, re.M)}
	blob = text.read_bytes()
	order = [at[f"c{i}"] for i in range(len(lines))] + [at["cend"]]
	return [blob[a:b] for a, b in zip(order, order[1:])]


def build(directory, name, bodies, aims):
	"""One static program whose table is `bodies`, as assembler text."""
	lines = [HARNESS, "\t.section .rodata\n\t.globl table, aim, count\n",
	         f"count:\t.long {len(bodies)}\n\t.p2align 3\ntable:\n"]
	lines += [f"\t.quad case_{i}\n" for i in range(len(bodies))]
	lines.append("aim:\n")
	lines += [f"\t.long {a},{b}\n" for a, b in aims]
	lines.append("\t.text\n")
	lines += [f"case_{i}:\n{body}\tret\n" for i, body in enumerate(bodies)]
	lines.append("\t.section .note.GNU-stack,\"\",@progbits\n")
	source = directory / f"scalar_{name}.s"
	source.write_text("".join(lines))
	(directory / "scalar_main.c").write_text(MAIN)
	out = directory / f"scalar_{name}"
	subprocess.run(["cc", "-O1", "-static", "-no-pie",
	                "-Wl,--section-start=.fixed=0x10000000", f"-DROUNDS={ROUNDS}",
	                "-o", out, directory / "scalar_main.c", source],
	               check=True)
	return out


def lowered_text(encoding, flags_live):
	"""A lowering as `.byte`s, its RIP operand handed to the linker.

	Lowered with the operand where RIP would put it for address 0, so each
	RIP displacement in the output is `operand`'s from a known place.
	"""
	out = scalar.lower(encoding, 0, 0, flags_live)
	if out is None:
		return None
	site = scalar.decode(encoding, 0)
	target = getattr(site.rm, "target", None)
	if target is None:
		return "\t.byte " + ",".join(map(str, out)) + "\n"
	for at in range(len(out) - 3):
		rest = len(out) - at - 4
		value = struct.unpack_from("<i", out, at)[0]
		for after in range(min(rest, 4) + 1):
			if value + at + 4 + after == target and out[at - 1] & 0xC7 == 5:
				return ("\t.byte " + ",".join(map(str, out[:at])) + "\n"
				        f"\t.long operand-.-{4 + after}\n"
				        + ("\t.byte " + ",".join(map(str, out[at + 4:]))
				           + "\n" if rest else ""))
	raise SystemExit("scalar_oracle: no RIP field found in a lowering")


def compare(texts, original, lowered, flags_live, tell=True):
	"""The cases that disagree, the first few printed if `tell`."""
	bad = {}
	for at in range(0, len(original), RECORD):
		a, b = original[at:at + RECORD], lowered[at:at + RECORD]
		text = texts[at // RECORD // ROUNDS]
		name = text.split()[0]
		mask = DEFINED.get(name, EVERY) if flags_live else 0
		x, y = struct.unpack("<34Q", a[:272]), struct.unpack("<34Q", b[:272])
		assert x[:17] == y[:17], "the two programs started apart"
		wrong = [f"{NAMES[i]} {y[17 + i]:#x}, not {x[17 + i]:#x}"
		         for i in range(16) if x[17 + i] != y[17 + i]]
		if (x[33] ^ y[33]) & mask:
			wrong.append(f"flags {y[33] & mask:#x}, not {x[33] & mask:#x}")
		if a[272:] != b[272:]:
			wrong.append("memory")
		if wrong:
			bad.setdefault(text, []).append(wrong)
	for text, seen in list(bad.items())[:12 if tell else 0]:
		print(f"scalar_oracle: {text}: {len(seen)} of {ROUNDS}: "
		      f"{'; '.join(seen[0][:3])}", file=sys.stderr)
	return set(bad)


def main(argv):
	directory = Path(argv[0])
	qemu = shutil.which("qemu-x86_64")
	if qemu is None:
		print("scalar_oracle: SKIPPED -- no qemu-x86_64, so no lowering was "
		      "checked; install qemu-user")
		return 0
	table = list(cases())
	texts = [text for text, _aim in table]
	aims = [aim if isinstance(aim, tuple) else (-1 if aim is None else aim, -1)
	        for _text, aim in table]
	encodings = assembled([t.replace("operand(%rip)", "0x40(%rip)")
	                       for t in texts], directory)
	original = build(directory, "original",
	                 ["\t" + text + "\n" for text in texts], aims)
	expected = subprocess.run([qemu, "-cpu", "max", original], timeout=600,
	                          capture_output=True, check=True).stdout
	assert len(expected) == len(table) * ROUNDS * RECORD, "a short run"
	failed = 0
	for flags_live in (True, False):
		bodies = [lowered_text(e, flags_live) for e in encodings]
		refused = [t for t, body in zip(texts, bodies) if body is None]
		if refused:
			print(f"scalar_oracle: {len(refused)} refused, "
			      f"{refused[0]} among them", file=sys.stderr)
			return 1
		program = build(directory, "lowered", bodies, aims)
		ran = subprocess.run([program], timeout=600, capture_output=True)
		if ran.returncode:
			print(f"scalar_oracle: the lowerings died with "
			      f"{ran.returncode}, {len(ran.stdout) // RECORD // ROUNDS} "
			      f"case(s) in: "
			      f"{texts[len(ran.stdout) // RECORD // ROUNDS]}",
			      file=sys.stderr)
			return 1
		failed += len(compare(texts, expected, ran.stdout, flags_live))
		print(f"scalar_oracle: {len(table):,} operand arrangements of "
		      f"{len({t.split()[0] for t in texts})} instructions, {ROUNDS} "
		      f"inputs each, flags {'kept' if flags_live else 'dead'}: "
		      f"{failed or 'none'} differ{'' if failed else ' from qemu'}")
	# **The control**: the lowerings that let the flags go, held to keeping
	# them. Every instruction but `movbe` and the ones whose shorter form
	# happens to leave the same flags has to be caught at it.
	caught = {text.split()[0] for text in
	          compare(texts, expected, ran.stdout, True, tell=False)}
	wanted = {"shlx", "shrx", "sarx", "rorx", "mulx", "pdep", "pext", "blsr",
	          "blsi", "blsmsk", "tzcnt", "lzcnt"}
	if not wanted <= caught:
		print(f"scalar_oracle: the control was not caught at "
		      f"{sorted(wanted - caught)}", file=sys.stderr)
		return 1
	print("scalar_oracle: control: lowered as if the flags were dead, "
	      f"{len(caught)} instructions are caught changing them")
	return 1 if failed else 0


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
