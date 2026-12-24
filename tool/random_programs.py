#!/usr/bin/env python3
"""Random programs that pass 256-bit values about, rewritten and run.

Every other check has one instruction, one fixture somebody thought of, or a
program nobody can vary. What went wrong in between was how a value travels:
back from a call in ymm0, into a `switch` case, through a pointer, past the
end of a frame. `verify` could not say so, since it asks the same walk.
Findings 418 to 423.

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
    random_programs.py microsoft SOURCE IMAGE [FLAG]...

The second builds a C++ source with Microsoft's exceptions, for a fixture.

A seed is a program, always the same one. What fails is kept in DIRECTORY,
by its seed: the source, both builds and the rewrite. The rest is removed.

It ends when its seeds do: each process has a limit of its own.
"""
import os
import random
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECONDS = 400		# A C++ runtime takes a minute on a busy machine.
LEVELS = ("-O1", "-O2", "-O2", "-O3", "-Os")
TYPES = {"F": "F", "I": "I", "X": "X", "Y": "Y", "f": "float", "i": "int",
         "l": "L"}
NOTHING = {"F": "_mm256_setzero_ps()", "I": "_mm256_setzero_si256()",
           "X": "_mm_setzero_ps()", "Y": "_mm_setzero_si128()",
           "f": "3.0f", "i": "5", "l": "7ull"}
ARGUMENT = {"F": "_mm256_loadu_ps(mem+{})",
            "I": "_mm256_cvttps_epi32(_mm256_loadu_ps(mem+{}))",
            "X": "_mm_loadu_ps(mem+{})",
            "Y": "_mm_cvttps_epi32(_mm_loadu_ps(mem+{}))",
            "f": "mem[{}]", "i": "(int)mem[{}]",
            "l": "big[{}&15]"}
SHOWN = {"F": "{}", "I": "_mm256_castsi256_ps({})",
         "X": "_mm256_zextps128_ps256({})",
         "Y": "_mm256_zextps128_ps256(_mm_castsi128_ps({}))",
         "f": "_mm256_set1_ps({})",
         "i": "_mm256_castsi256_ps(_mm256_set1_epi32({}))",
         "l": "_mm256_castsi256_ps(_mm256_set1_epi64x({}))"}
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
# **What seeds from `WIDER` on have besides**: more kinds of operation, and a
# last expression that names every value, so that all are live to the end
# and the compiler reaches for xmm8 and above, and for the stack. The
# earlier seeds are the programs they were.
WIDER = 10000
MORE = {
	"F": ("_mm256_sub_ps([F],[F])", "_mm256_min_ps([F],[F])",
	      "_mm256_unpackhi_ps([F],[F])", "_mm256_blend_ps([F],[F],[256])",
	      "_mm256_permute_ps([F],[256])", "_mm256_hadd_ps([F],[F])",
	      "_mm256_addsub_ps([F],[F])", "_mm256_moveldup_ps([F])",
	      "_mm256_permutevar8x32_ps([F],[I])", "_mm256_round_ps([F],[4])",
	      "_mm256_permutevar_ps([F],[I])", "_mm256_xor_ps(fix([F]),fix([F]))",
	      "fix(_mm256_fmadd_ps([F],[F],[F]))",
	      "fix(_mm256_fnmsub_ps([F],[F],[F]))",
	      "_mm256_andnot_ps(fix([F]),fix([F]))",
	      "_mm256_dp_ps(fix([F]),fix([F]),[256])",
	      "_mm256_maskload_ps(mem+([i]&127),[I])",
	      "_mm256_i32gather_ps(mem,_mm256_and_si256([I],"
	      "_mm256_set1_epi32(127)),4)",
	      "_mm256_castpd_ps(_mm256_unpacklo_pd(_mm256_castps_pd([F]),"
	      "_mm256_castps_pd([F])))",
	      "_mm256_castpd_ps(_mm256_cvtepi32_pd([Y]))",
	      "_mm256_castpd_ps(_mm256_permute4x64_pd(_mm256_castps_pd([F]),"
	      "[256]))",
	      "_mm256_castpd_ps(_mm256_shuffle_pd(_mm256_castps_pd([F]),"
	      "_mm256_castps_pd([F]),[16]))"),
	"I": ("_mm256_sub_epi16([I],[I])", "_mm256_mullo_epi32([I],[I])",
	      "_mm256_mulhi_epi16([I],[I])", "_mm256_madd_epi16([I],[I])",
	      "_mm256_sad_epu8([I],[I])", "_mm256_packs_epi32([I],[I])",
	      "_mm256_packus_epi16([I],[I])", "_mm256_slli_epi16([I],[16])",
	      "_mm256_srl_epi32([I],[Y])", "_mm256_sllv_epi32([I],[I])",
	      "_mm256_srav_epi32([I],[I])", "_mm256_srlv_epi64([I],[I])",
	      "_mm256_alignr_epi8([I],[I],[32])", "_mm256_abs_epi8([I])",
	      "_mm256_bsrli_epi128([I],[16])", "_mm256_mul_epu32([I],[I])",
	      "_mm256_cmpgt_epi32([I],[I])", "_mm256_cmpeq_epi8([I],[I])",
	      "_mm256_blendv_epi8([I],[I],[I])", "_mm256_min_epu8([I],[I])",
	      "_mm256_permute4x64_epi64([I],[256])",
	      "_mm256_permute2x128_si256([I],[I],[1|8|32|33|49|128])",
	      "_mm256_inserti128_si256([I],[Y],[2])",
	      "_mm256_cvtepu8_epi32([Y])", "_mm256_broadcastb_epi8([Y])",
	      "_mm256_shufflehi_epi16([I],[256])", "_mm256_sign_epi16([I],[I])",
	      "_mm256_blend_epi16([I],[I],[256])",
	      "_mm256_insert_epi32([I],[i],[8])"),
	"X": ("_mm_max_ps([X],[X])", "_mm_movehl_ps([X],[X])",
	      "_mm_move_ss([X],[X])", "_mm_insert_ps([X],[X],[256])",
	      "_mm_permutevar_ps([X],[Y])", "_mm_broadcastss_ps([X])",
	      "_mm_cvtepi32_ps(_mm_srai_epi32([Y],20))",
	      "_mm256_cvtpd_ps(_mm256_cvtps_pd([X]))",
	      "_mm_blendv_ps([X],[X],[X])"),
	"Y": ("_mm_sub_epi16([Y],[Y])", "_mm_shuffle_epi8([Y],[Y])",
	      "_mm_insert_epi16([Y],[i],[8])", "_mm_sllv_epi32([Y],[Y])",
	      "_mm_cvttps_epi32([X])", "_mm_unpacklo_epi8([Y],[Y])",
	      "_mm_alignr_epi8([Y],[Y],[16])", "_mm_broadcastw_epi16([Y])"),
	"f": ("([f]-[f])", "([i]&[1|2|4]?[f]:[f])",
	      "_mm_cvtss_f32(_mm_min_ss([X],[X]))"),
	"i": ("_mm256_movemask_epi8([I])", "_mm_extract_epi16([Y],[8])",
	      "_mm256_testz_si256([I],[I])", "_mm256_extract_epi32([I],[8])",
	      "_mm_popcnt_u32([i])", "(_mm_comilt_ss([X],[X])?[i]:[i])",
	      "_mm_movemask_ps([X])", "(int)((unsigned)[i]*[i])"),
}
# **Seeds from `SCALAR` on have the rest an AVX2 baseline licenses**: BMI,
# LZCNT, MOVBE and F16C, and 64-bit numbers, `l`, so that general registers
# are as short as vector ones. Finding 421.
SCALAR = 20000
# And from here on C++ whose functions throw and catch: gcc's and clang's
# exceptions, and Microsoft's for a quarter of them. Finding 423.
THROWN = 30000
# What clang needs of a C runtime it has no headers for: `_mm_malloc` is
# wanted by nobody, and a thrown `int` names the vtable of a type that is
# compared by its name.
MICROSOFT = """#define _MM_MALLOC_H_INCLUDED
#define __MM_MALLOC_H
extern "C" int printf(const char *, ...);
extern "C" int puts(const char *);
extern "C" int _fltused = 0;
"""
STARTUP = """	.globl "??_7type_info@@6B@", __chkstk, _start
	.data
"??_7type_info@@6B@":
	.quad 0
	.text
__chkstk:
	jmp ___chkstk_ms
_start:
	subq $40, %rsp
	call main
	movl %eax, %ecx
	call exit
"""
RUNTIME = """LIBRARY vcruntime140.dll
EXPORTS
__CxxFrameHandler3
_CxxThrowException
"""
WHOLE = {
	"F": ("_mm256_cvtph_ps([Y])", "_mm256_set1_ps((float)([l]&4095))",
	      "_mm256_castpd_ps(_mm256_cvtps_pd([X]))"),
	"I": ("_mm256_set1_epi64x([l])", "_mm256_insert_epi64([I],[l],[4])"),
	"X": ("_mm_cvtph_ps([Y])", "_mm_cvtsi64_ss([X],[l]&65535)",
	      "_mm_fmadd_ss([X],_mm_set_ss([f]),[X])"),
	"Y": ("_mm256_cvtps_ph(fix([F]),[4])", "_mm_cvtsi64_si128([l])",
	      "_mm_insert_epi64([Y],[l],[2])"),
	"f": ("(float)([l]&8191)", "__builtin_fmaf([f],[f],[f])"),
	"i": ("(int)_lzcnt_u32([i])", "(int)_tzcnt_u32([i])",
	      "(int)_pdep_u32([i],[i])", "(int)_pext_u32([i],[i])",
	      "(int)_bzhi_u32([i],[i])", "(int)_bextr_u32([i],[32],[32])",
	      "(int)_blsr_u32([i])", "(int)_blsi_u32([i])",
	      "(int)_blsmsk_u32([i])", "(int)_andn_u32([i],[i])",
	      "([i]>>([i]&31))", "([i]<<([i]&31))", "turned([i],[32])",
	      "swapped([i])", "(int)[l]", "(int)([l]>>32)",
	      "([l]<[l]?[i]:[i])"),
	"l": ("(L)_lzcnt_u64([l])", "(L)_tzcnt_u64([l])",
	      "_pdep_u64([l],[l])", "_pext_u64([l],[l])", "_bzhi_u64([l],[i])",
	      "_bextr_u64([l],[64],[64])", "_blsr_u64([l])", "_blsi_u64([l])",
	      "_blsmsk_u64([l])", "_andn_u64([l],[l])", "([l]>>([i]&63))",
	      "([l]<<([l]&63))", "(L)((long long)[l]>>([i]&63))",
	      "(L)(((unsigned __int128)[l]*[l])>>64)", "([l]*[l])",
	      "([l]+[l])", "([l]^[l])", "(L)(long long)[i]",
	      "(L)_mm256_extract_epi64([I],[4])", "(L)_mm_cvtsi128_si64([Y])",
	      "([l]>>[64]|1)", "swapped_long([i])",
	      "([i]&[1|2|4]?[l]:[l])"),
}
# What takes a value of each type into a `__m256i` that holds them all. A
# conversion for the floats: which NaN an addition gives is the operands'
# order, which is the compiler's, and converted they are all one number.
TAKEN = {"F": "_mm256_cvttps_epi32({})", "I": "{}",
         "X": "_mm256_cvttps_epi32(_mm256_zextps128_ps256({}))",
         "Y": "_mm256_zextsi128_si256({})",
         "f": "_mm256_cvttps_epi32(_mm256_set1_ps({}))",
         "i": "_mm256_set1_epi32({})",
         "l": "_mm256_set1_epi64x({})"}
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
# What the seeds from `SCALAR` on have before their functions.
NUMBERS = """typedef unsigned long long L;
static L big[16];
static unsigned small[16];
static inline int turned(unsigned a, int n)
{
	return (int)(a << (n & 31) | a >> (-n & 31));
}
static inline int swapped(unsigned a)
{
	small[a & 15] = __builtin_bswap32(a);
	return (int)__builtin_bswap32(small[(a >> 4) & 15]);
}
static inline L swapped_long(int a)
{
	return __builtin_bswap64(big[a & 15]);
}
"""


class Program:
	"""The C source of one seed, in `text`."""

	def __init__(self, seed):
		self.random = random.Random(seed)
		self.wider = seed >= WIDER
		self.made = {kind: MADE[kind] + (MORE[kind] if self.wider else ())
		             for kind in MADE}
		self.scalar = seed >= SCALAR
		self.throws = seed >= THROWN
		# **Microsoft's C++ has its arguments evaluated from the right**, and
		# the reference has not: an expression there gets one piece whose
		# order against another could be seen, a call or a use of an array.
		self.ordered = self.throws and seed % 4 == 1
		self.inside = self.placed = 0
		if self.scalar:
			self.made = {kind: self.made.get(kind, ()) + WHOLE[kind]
			             for kind in WHOLE}
		self.signatures = []
		parts = [HEAD, NUMBERS] if self.scalar else [HEAD]
		if self.throws:
			parts.append("static int caught;\n")
		for _ in range(self.random.randrange(5, 11)):
			parts.append(self.function())
		parts.append(self.main())
		self.text = "\n".join(parts)

	def value(self, kind, known, depth):
		"""An expression of type `kind` out of the names in `known`."""
		if not self.inside:
			self.placed = False
		self.inside += 1
		made = self.piece(kind, known, depth)
		self.inside -= 1
		return made

	def piece(self, kind, known, depth):
		pick = self.random
		names = [name for name, one in known if one == kind]
		if depth <= 0:
			return pick.choice(names) if names else NOTHING[kind]
		callable_ = [k for k, (result, _) in enumerate(self.signatures)
		             if result == kind and not self.placed]
		if callable_ and pick.random() < .4:
			self.placed = self.ordered
			k = pick.choice(callable_)
			how = "f" if pick.random() < .65 else "p"
			given = ",".join(self.value(one, known, depth - 1)
			                 for one in self.signatures[k][1])
			return f"{how}{k}({given})"
		out, made = [], self.made[kind]
		if self.placed:
			made = [one for one in made if not SEEN.search(one)]
		made = pick.choice(made)
		self.placed |= self.ordered and bool(SEEN.search(made))
		for piece in made.replace("]", "[").split("["):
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
		result = pick.choice("FFFFIIXYfi" + "ll" * self.scalar)
		given = [pick.choice("FFFIIXYfi" + "ll" * self.scalar)
		         for _ in range(pick.randrange(1, 5))]
		known = [(f"a{i}", one) for i, one in enumerate(given)]
		lines = []
		for i in range(pick.randrange(2, 12 if self.wider else 6)):
			kind = pick.choice("FFFIIXYfi" + "lli" * self.scalar)
			lines.append(f"{TYPES[kind]} v{i} = "
			             f"{self.value(kind, known, 2)};")
			known.append((f"v{i}", kind))
			lines += self.statement(result, known)
		if self.wider:
			lines += self.keep(known)
		lines.append(f"return {self.value(result, known, 2)};")
		self.signatures.append((result, given))
		types = [TYPES[one] for one in given]
		named = ", ".join(f"{one} a{i}" for i, one in enumerate(types))
		return (f"N static {TYPES[result]} V f{k}({named})\n{{\n\t"
		        + "\n\t".join(lines) + "\n}\n"
		        f"typedef {TYPES[result]} (V *t{k})({', '.join(types)});\n"
		        f"static t{k} volatile p{k} = f{k};\n")

	@staticmethod
	def keep(known):
		"""Every value of the function, stored where `main` prints it."""
		held = "_mm256_setzero_si256()"
		for name, kind in known:
			held = f"_mm256_xor_si256({held},{TAKEN[kind].format(name)})"
		return [f"_mm256_storeu_ps(mem + 96, _mm256_cvtepi32_ps("
		        f"_mm256_srai_epi32({held}, 20)));"]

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
		if kind < .6 and self.ordered:
			return [f"{{ int at = {number()} & 127; F it = "
			        f"{self.value('F', known, 1)};"
			        " _mm256_storeu_ps(mem + at, it); }"]
		if kind < .6:
			return [f"_mm256_storeu_ps(mem + ({number()} & 127), "
			        f"{self.value('F', known, 1)});"]
		if kind < .7:
			return [f"if ({number()} & 1)",
			        f"\treturn {self.value(result, known, 1)};"]
		if self.throws and kind < .78:
			return [f"if (({number()} & 7) == {pick.randrange(8)})",
			        f"\tthrow {number()};"]
		if self.throws and kind < .95:
			return [f"try {{ {assign(one)} {assign(other)} }}",
			        f"catch (int e) {{ caught += e; {assign(one)} }}"]
		return []

	def main(self):
		lines = ["for (int i = 0; i < 256; i++)",
		         "\tmem[i] = (float)((i * 37) % 101 - 40);"]
		if self.scalar:
			lines += ["for (int i = 0; i < 16; i++)",
			          "\tbig[i] = 0x9e3779b97f4a7c15ull * i ^ (L)i << 60,"
			          " small[i] = 0x9e3779b9u * i;"]
		for _ in range(3):
			for k, (result, given) in enumerate(self.signatures):
				call = ",".join(ARGUMENT[one].format(self.random.randrange(100))
				                for one in given)
				shown = f"show({SHOWN[result].format(f'f{k}({call})')});"
				lines.append(shown if not self.throws else f"try {{ {shown} }}"
				             " catch (int e) { printf(\"%d %d\\n\", e, caught); }")
				if self.wider:
					lines.append("show(_mm256_loadu_ps(mem + 96));")
		return "int main(void)\n{\n\t" + "\n\t".join(lines) + "\n}\n"


# What of `MADE` and the rest uses an array.
SEEN = re.compile(r"\bmem\b|swapped")


def microsoft(flags, source, original, where):
	"""The commands that build `source` with Microsoft's exceptions."""
	stem = where / source.stem
	shim, start, names, told = (Path(f"{stem}{end}") for end in (
		"-ms.cpp", "-start.s", "-names.def", "-names.a"))
	text = source.read_text().replace("#include <stdio.h>\n", "")
	shim.write_text(MICROSOFT + text)
	start.write_text(STARTUP)
	names.write_text(RUNTIME)
	made = [Path(f"{stem}-ms.o"), Path(f"{stem}-start.o")]
	tool = "x86_64-w64-mingw32-"
	return [
		["clang++", "--target=x86_64-pc-windows-msvc",
		 "-DCONVENTION=__vectorcall", "-D_WIN32",
		 *(flag for flag in flags if flag != "-static"),
		 "-c", shim, "-o", made[0]],
		[tool + "gcc", "-c", start, "-o", made[1]],
		[tool + "dlltool", "-d", names, "-l", told],
		[tool + "gcc", "-nostdlib", "-Wl,-e,_start", *made, told,
		 "-lmsvcrt", "-lgcc", "-lkernel32", "-o", original],
	], [shim, start, names, told, *made]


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
	exact = []
	if seed >= WIDER:
		flags += ["-mfma", "-mpopcnt", "-fwrapv"]
		exact = ["--fma=exact"]
	if seed >= SCALAR:
		flags += ["-mbmi", "-mbmi2", "-mlzcnt", "-mmovbe", "-mf16c"]
	compilers = "clang", "gcc"
	if seed >= THROWN:
		flags += ["-x", "c++"]
		compilers = "clang++", "g++"
	linux = compilers[0] if seed % 4 else compilers[1]
	if seed % 4:
		windows = [compilers[0], "--target=x86_64-w64-mingw32",
		           "-DCONVENTION=__vectorcall"]
	else:
		# gcc keeps no 32-byte alignment on a Windows stack.
		windows = ["x86_64-w64-mingw32-" + compilers[1], "-DCONVENTION=",
		           "-Wa,-muse-unaligned-vector-move"]
	builds, extra = [[*windows, *flags, source, "-o", original]], []
	if seed >= THROWN and seed % 4 == 1:
		builds, extra = microsoft(flags, source, original, where)
	for command in (*builds, [linux, *flags, source, "-o", native]):
		built = run(command)
		if built.returncode:
			return "does not build: " + built.stderr[:300]
	want = run(["qemu-x86_64", "-cpu", "max", native])
	if want.returncode or not want.stdout:
		return f"qemu exited {want.returncode}"
	made = run([ROOT / "anti-avx", *exact, original, rewritten])
	if made.returncode == 124:
		return f"not rewritten within {SECONDS} seconds"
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
	for one in (source, original, rewritten, native, *extra):
		one.unlink()
	return None


def main(argv):
	if argv[:1] == ["microsoft"]:
		image = Path(argv[2])
		commands, extra = microsoft(argv[3:], Path(argv[1]), image,
		                            image.parent)
		for command in commands:
			built = run(command)
			if built.returncode:
				print(built.stderr, file=sys.stderr)
				return 1
		for one in extra:
			one.unlink()
		return 0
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
