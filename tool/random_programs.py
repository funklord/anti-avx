#!/usr/bin/env python3
"""Random programs that pass 256-bit values about, rewritten and run.

Every other check has one instruction, one fixture somebody thought of, or a
program nobody can vary. What went wrong in between was how a value travels:
back from a call in ymm0, into a `switch` case, through a pointer, past the
end of a frame. `verify` could not say so, since it asks the same walk.
Findings 418 and 419.

A program is a few functions of random signatures, each calling the ones
before it directly and through pointers, with branches, loops, switches and
stores to a common array. clang builds it for Windows with `__vectorcall`,
or mingw's gcc without, at one of four levels; the rewrite of that has to
print, under wine, what the same compiler's Linux build of the same source
prints under qemu. **The same compiler, because C leaves the order of two
calls in one expression open** and these calls store to a common array: gcc
and clang disagree on seed 724, and both are right. A NaN is printed as one
value: which one comes out is not compared.

    random_programs.py FIRST END [DIRECTORY]

A seed is a program, always the same one. What fails is kept in DIRECTORY,
by its seed: the source, both builds and the rewrite. The rest is removed.

It ends when its seeds do: each process has a limit of its own.
"""
import os
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECONDS = 120
LEVELS = ("-O1", "-O2", "-O2", "-O3", "-Os")
TYPES = {"F": "F", "I": "I", "X": "X", "Y": "Y", "f": "float", "i": "int"}
NOTHING = {"F": "_mm256_setzero_ps()", "I": "_mm256_setzero_si256()",
           "X": "_mm_setzero_ps()", "Y": "_mm_setzero_si128()",
           "f": "3.0f", "i": "5"}
ARGUMENT = {"F": "_mm256_loadu_ps(mem+{})",
            "I": "_mm256_cvttps_epi32(_mm256_loadu_ps(mem+{}))",
            "X": "_mm_loadu_ps(mem+{})",
            "Y": "_mm_cvttps_epi32(_mm_loadu_ps(mem+{}))",
            "f": "mem[{}]", "i": "(int)mem[{}]"}
SHOWN = {"F": "{}", "I": "_mm256_castsi256_ps({})",
         "X": "_mm256_zextps128_ps256({})",
         "Y": "_mm256_zextps128_ps256(_mm_castsi128_ps({}))",
         "f": "_mm256_set1_ps({})",
         "i": "_mm256_castsi256_ps(_mm256_set1_epi32({}))"}
# What makes a value of each type: a letter in brackets is a value of that
# type, `[8]` a number below eight, `[1|2|4]` one of them.
MADE = {
	"F": ("_mm256_add_ps([F],[F])", "_mm256_max_ps([F],[F])",
	      "fix(_mm256_mul_ps([F],[F]))", "_mm256_zextps128_ps256([X])",
	      "_mm256_insertf128_ps([F],[X],[2])",
	      "_mm256_permute2f128_ps([F],[F],[1|8|32|33|49|128])",
	      "_mm256_set1_ps([f])", "_mm256_loadu_ps(mem+([i]&127))",
	      "_mm256_cvtepi32_ps(_mm256_srai_epi32([I],20))",
	      "_mm256_setzero_ps()", "_mm256_shuffle_ps([F],[F],[256])",
	      "_mm256_blendv_ps([F],[F],_mm256_cmp_ps([F],[F],[1|2|4]))"),
	"I": ("_mm256_add_epi32([I],[I])", "_mm256_xor_si256([I],[I])",
	      "_mm256_zextsi128_si256([Y])",
	      "_mm256_permutevar8x32_epi32([I],[I])",
	      "_mm256_cvttps_epi32([F])", "_mm256_cvtepi16_epi32([Y])",
	      "_mm256_set1_epi32([i])", "_mm256_unpacklo_epi16([I],[I])",
	      "_mm256_shuffle_epi8([I],[I])", "_mm256_maddubs_epi16([I],[I])"),
	"X": ("_mm256_castps256_ps128([F])", "_mm256_extractf128_ps([F],1)",
	      "_mm_add_ps([X],[X])", "_mm_set_ss([f])",
	      "_mm_shuffle_ps([X],[X],[256])"),
	"Y": ("_mm256_extracti128_si256([I],1)", "_mm256_castsi256_si128([I])",
	      "_mm_cvtsi32_si128([i])", "_mm_add_epi32([Y],[Y])"),
	"f": ("_mm_cvtss_f32([X])", "(float)([i]&1023)", "([f]+[f])"),
	"i": ("_mm256_movemask_ps([F])", "_mm_cvtsi128_si32([Y])",
	      "([i]+[9])", "([i]^[i])"),
}
HEAD = """#include <immintrin.h>
#include <stdio.h>
#ifdef _WIN32
#define V CONVENTION
#else
#define V
#endif
#define N __attribute__((noinline))
typedef __m256 F; typedef __m256i I; typedef __m128 X; typedef __m128i Y;
static float mem[256] __attribute__((aligned(32)));

/* A small whole number out of any, so that values neither overflow nor wear
 * away, which leaves nothing to compare. */
static inline F fix(F a)
{
	I whole = _mm256_slli_epi32(_mm256_cvttps_epi32(a), 20);
	return _mm256_cvtepi32_ps(_mm256_srai_epi32(whole, 20));
}

N static void show(F v)
{
	unsigned u[8];
	_mm256_storeu_ps((float *)u, v);
	for (int i = 0; i < 8; i++)
		printf("%08x ", (u[i] & 0x7fffffff) > 0x7f800000 ? 0x7fc00000 : u[i]);
	puts("");
}
"""


class Program:
	"""The C source of one seed, in `text`."""

	def __init__(self, seed):
		self.random = random.Random(seed)
		self.signatures = []
		parts = [HEAD]
		for _ in range(self.random.randrange(5, 11)):
			parts.append(self.function())
		parts.append(self.main())
		self.text = "\n".join(parts)

	def value(self, kind, known, depth):
		"""An expression of type `kind` out of the names in `known`."""
		pick = self.random
		names = [name for name, one in known if one == kind]
		if depth <= 0:
			return pick.choice(names) if names else NOTHING[kind]
		callable_ = [k for k, (result, _) in enumerate(self.signatures)
		             if result == kind]
		if callable_ and pick.random() < .4:
			k = pick.choice(callable_)
			how = "f" if pick.random() < .65 else "p"
			given = ",".join(self.value(one, known, depth - 1)
			                 for one in self.signatures[k][1])
			return f"{how}{k}({given})"
		out = []
		for piece in pick.choice(MADE[kind]).replace("]", "[").split("["):
			if len(out) % 2 == 0:
				out.append(piece)
			elif piece in TYPES:
				out.append(self.value(piece, known, depth - 1))
			elif "|" in piece:
				out.append(pick.choice(piece.split("|")))
			else:
				out.append(str(pick.randrange(int(piece))))
		return "".join(out)

	def function(self):
		pick, k = self.random, len(self.signatures)
		result = pick.choice("FFFFIIXYfi")
		given = [pick.choice("FFFIIXYfi") for _ in range(pick.randrange(1, 5))]
		known = [(f"a{i}", one) for i, one in enumerate(given)]
		lines = []
		for i in range(pick.randrange(2, 6)):
			kind = pick.choice("FFFIIXYfi")
			lines.append(f"{TYPES[kind]} v{i} = "
			             f"{self.value(kind, known, 2)};")
			known.append((f"v{i}", kind))
			lines += self.statement(result, known)
		lines.append(f"return {self.value(result, known, 2)};")
		self.signatures.append((result, given))
		types = [TYPES[one] for one in given]
		named = ", ".join(f"{one} a{i}" for i, one in enumerate(types))
		return (f"N static {TYPES[result]} V f{k}({named})\n{{\n\t"
		        + "\n\t".join(lines) + "\n}\n"
		        f"typedef {TYPES[result]} (V *t{k})({', '.join(types)});\n"
		        f"static t{k} volatile p{k} = f{k};\n")

	def statement(self, result, known):
		pick = self.random

		def number():
			return self.value("i", known, 1)

		def assign(name_and_kind):
			name, kind = name_and_kind
			return f"{name} = {self.value(kind, known, 1)};"

		one, other, kind = pick.choice(known), pick.choice(known), pick.random()
		if kind < .2:
			return [f"if ({number()} & {pick.choice([1, 2, 4])})",
			        f"\t{assign(one)}", "else", f"\t{assign(other)}"]
		if kind < .35:
			return [f"for (int j = 0; j < {pick.randrange(2, 4)}; j++) {{",
			        f"\t{assign(one)}", f"\tif (({number()} + j) & 1)",
			        f"\t\t{assign(other)}", "}"]
		if kind < .5:
			return [f"switch ({number()} & 7) {{"] + [
				f"case {case}: {assign(one)} {assign(other)} break;"
				for case in range(6)] + ["}"]
		if kind < .6:
			return [f"_mm256_storeu_ps(mem + ({number()} & 127), "
			        f"{self.value('F', known, 1)});"]
		if kind < .7:
			return [f"if ({number()} & 1)",
			        f"\treturn {self.value(result, known, 1)};"]
		return []

	def main(self):
		lines = ["for (int i = 0; i < 256; i++)",
		         "\tmem[i] = (float)((i * 37) % 101 - 40);"]
		for _ in range(3):
			for k, (result, given) in enumerate(self.signatures):
				call = ",".join(ARGUMENT[one].format(self.random.randrange(100))
				                for one in given)
				lines.append(f"show({SHOWN[result].format(f'f{k}({call})')});")
		return "int main(void)\n{\n\t" + "\n\t".join(lines) + "\n}\n"


def run(command):
	return subprocess.run(["timeout", str(SECONDS), *map(str, command)],
	                      capture_output=True, text=True)


def left(told):
	"""What the rewriter said it left, in one line."""
	return " ".join(line for line in told.splitlines() if "LEFT" in line)


def judge(seed, where):
	"""What is wrong with the rewrite of this seed's program, or None."""
	source, original, rewritten, native = (
		where / f"{seed}{end}" for end in (".c", ".exe", "-sse.exe", ".elf"))
	source.write_text(Program(seed).text)
	flags = [LEVELS[seed % 5], "-mavx2", "-ffp-contract=off", "-w", "-static"]
	linux = "clang" if seed % 4 else "gcc"
	if seed % 4:
		windows = ["clang", "--target=x86_64-w64-mingw32",
		           "-DCONVENTION=__vectorcall"]
	else:
		# gcc keeps no 32-byte alignment on a Windows stack.
		windows = ["x86_64-w64-mingw32-gcc", "-DCONVENTION=",
		           "-Wa,-muse-unaligned-vector-move"]
	for command in ([*windows, *flags, source, "-o", original],
	                [linux, *flags, source, "-o", native]):
		built = run(command)
		if built.returncode:
			return "does not build: " + built.stderr[:300]
	want = run(["qemu-x86_64", "-cpu", "max", native])
	if want.returncode or not want.stdout:
		return f"qemu exited {want.returncode}"
	made = run([ROOT / "anti-avx", original, rewritten])
	if made.returncode:
		return "refused: " + (made.stdout + made.stderr)[-300:]
	got = run(["wine", rewritten])
	lines = got.stdout.replace("\r", "").splitlines()
	if got.returncode:
		return f"exited {got.returncode}. {left(made.stdout + made.stderr)}"
	wrong = [i for i, line in enumerate(want.stdout.splitlines())
	         if i >= len(lines) or lines[i] != line]
	if wrong or len(lines) != len(want.stdout.splitlines()):
		return f"WRONG in {len(wrong)} of {len(lines)} values, first {wrong[:1]}"
	for one in (source, original, rewritten, native):
		one.unlink()
	return None


def main(argv):
	if len(argv) not in (2, 3) or argv[0] in ("-h", "--help"):
		print(__doc__.strip())
		return 0 if argv and argv[0] in ("-h", "--help") else 2
	first, end = int(argv[0]), int(argv[1])
	where = Path(argv[2] if len(argv) > 2 else ROOT / "build" / "random")
	where.mkdir(parents=True, exist_ok=True)
	bad = 0
	with ThreadPoolExecutor(min(12, os.cpu_count() or 1)) as pool:
		seeds = range(first, end)
		for seed, wrong in zip(seeds, pool.map(
				lambda one: judge(one, where), seeds)):
			if wrong is not None:
				bad += 1
				print(f"random_programs: {seed}: {wrong}", flush=True)
	if bad or first >= end:
		print(f"random_programs: FAILED -- {bad} of {len(seeds)}, kept in "
		      f"{where}", file=sys.stderr)
		return 1
	if not any(where.iterdir()):
		where.rmdir()
	print(f"random_programs: {len(seeds)} programs print under wine, "
	      f"rewritten, what their source prints with AVX2")
	return 0


if __name__ == "__main__":
	raise SystemExit(main(sys.argv[1:]))
