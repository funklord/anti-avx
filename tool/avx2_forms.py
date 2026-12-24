#!/usr/bin/env python3
"""Every AVX and AVX2 form, through the whole rewriter, against qemu.

`check-vex` holds one lowering at a time to the instruction it replaces,
and the fixtures hold the shapes somebody met. This asks the question a
user's program asks: is there any instruction `/arch:AVX2` licenses that
the rewriter leaves in place, or gets wrong? One small function per form
and operand arrangement, compiled twice from the same text -- as a static
ELF, which qemu runs as written, and as a Windows program, which `anti-avx`
rewrites and wine runs on this CPU. Both are given the same inputs and
print a digest per form.

	avx2_forms.py BUILD_DIR [--list]

`--list` stops after naming what survives the rewrite, which needs no wine.
Exit 1 if anything survives, differs or was not run.

The FMA family is given finite numbers whose products are exact, so that the two
roundings of the default lowering and the one of the hardware agree; what
they do where they differ is `check-fma`'s and `check-mingw`'s. The `rcp`
and `rsqrt` approximations are rewritten but not compared, each CPU having
its own.

All of it is done twice, as a user's program would be and with
`--whole=first`, which sends every form to `whole.py`, the lowering that
otherwise sees only what nothing cheaper took. The FMAs are then done both ways again under `--fma=exact`, on numbers that round.

Termination: one pass over a fixed table in each program, under a timeout,
four programs at a time.
"""

import itertools
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROUNDS = 24
# How many forms go in one program, which the rewriter's time grows with.
PIECE = 640
# A form's inputs: random bits, numbers of either width, or a few values
# chosen so that equal, unordered and signed-zero pairs are common, with or
# without the NaNs and infinities. `QWORDS` asks for quadword gather offsets.
BITS, SINGLE, DOUBLE, SINGLES, DOUBLES, EXACT_SINGLES, EXACT_DOUBLES = range(7)
QWORDS = 8
PREDICATES = """eq lt le unord neq nlt nle ord eq_uq nge ngt false neq_oq ge
	gt true eq_os lt_oq le_oq unord_s neq_us nlt_uq nle_uq ord_s eq_us nge_uq
	ngt_uq false_os neq_os ge_oq gt_oq true_us""".split()
APPROXIMATE = ("vrcpps", "vrsqrtps", "vrcpss", "vrsqrtss")


def arrangements(kind, width=256):
	"""The operand texts of `op src2,src1,dst`, one per way they coincide."""
	r = "%ymm" if width == 256 else "%xmm"
	if kind == 3:
		return (f"{r}1,{r}2,{r}0", f"{r}0,{r}1,{r}0", f"{r}1,{r}0,{r}0",
		        f"{r}1,{r}1,{r}0", f"(%rax),{r}1,{r}0", f"(%rax),{r}0,{r}0",
		        f"memory+32(%rip),{r}1,{r}0")
	return (f"{r}1,{r}0", f"{r}0,{r}0", f"(%rax),{r}0")


def forms():
	"""(instruction text, kind of input) for each case."""
	integer = """vpaddb vpaddw vpaddd vpaddq vpaddsb vpaddsw vpaddusb vpaddusw
		vpsubb vpsubw vpsubd vpsubq vpsubsb vpsubsw vpsubusb vpsubusw
		vpmullw vpmulld vpmulhw vpmulhuw vpmulhrsw vpmuludq vpmuldq
		vpmaddwd vpmaddubsw vpsadbw vpavgb vpavgw vpminsb vpminsw vpminsd
		vpminub vpminuw vpminud vpmaxsb vpmaxsw vpmaxsd vpmaxub vpmaxuw
		vpmaxud vpcmpeqb vpcmpeqw vpcmpeqd vpcmpeqq vpcmpgtb vpcmpgtw
		vpcmpgtd vpcmpgtq vpand vpandn vpor vpxor vpunpcklbw vpunpcklwd
		vpunpckldq vpunpcklqdq vpunpckhbw vpunpckhwd vpunpckhdq
		vpunpckhqdq vpacksswb vpackssdw vpackuswb vpackusdw vpshufb
		vpsignb vpsignw vpsignd vphaddw vphaddd vphaddsw vphsubw vphsubd
		vphsubsw vandps vandpd vandnps vandnpd vorps vorpd vxorps vxorpd
		vunpcklps vunpckhps vunpcklpd vunpckhpd""".split()
	for name, width in itertools.product(integer, (256, 128)):
		for text in arrangements(3, width):
			yield f"{name} {text}", BITS
	for name in "add sub mul div min max addsub hadd hsub".split():
		for suffix, kind in (("ps", SINGLE), ("pd", DOUBLE)):
			for text in arrangements(3) + arrangements(3, 128):
				yield f"v{name}{suffix} {text}", kind
				yield f"v{name}{suffix} {text}", \
					SINGLES if suffix == "ps" else DOUBLES
	for name in "add sub mul div min max sqrt".split():
		for suffix, kind in (("ss", SINGLES), ("sd", DOUBLES)):
			for text in arrangements(3, 128):
				yield f"v{name}{suffix} {text}", kind
	for text in arrangements(3, 128):
		yield f"vcvtss2sd {text}", SINGLE
		yield f"vcvtsd2ss {text}", DOUBLE
		yield f"vroundss $1,{text}", SINGLE
		yield f"vroundsd $4,{text}", DOUBLE
		yield f"vinsertps $0x1C,{text}", BITS
		yield f"vdppd $0x31,{text}", DOUBLE
		for name in ("vaesenc", "vaesenclast", "vaesdec", "vaesdeclast"):
			yield f"{name} {text}", BITS
		yield f"vrcpss {text}", SINGLE
		yield f"vrsqrtss {text}", SINGLE
		for which in ("0x00", "0x11", "0x10"):
			yield f"vpclmulqdq ${which},{text}", BITS
	for predicate in PREDICATES:
		for suffix, kind in (("ps", SINGLES), ("pd", DOUBLES)):
			for width in (256, 128):
				for text in arrangements(3, width):
					yield f"vcmp{predicate}{suffix} {text}", kind
		for suffix, kind in (("ss", SINGLES), ("sd", DOUBLES)):
			for text in arrangements(3, 128):
				yield f"vcmp{predicate}{suffix} {text}", kind
	for order in ("132", "213", "231"):
		for kind in ("madd", "msub", "nmadd", "nmsub", "maddsub", "msubadd"):
			for suffix, numbers in (("ps", EXACT_SINGLES),
			                        ("pd", EXACT_DOUBLES)):
				for width in (256, 128):
					for text in arrangements(3, width):
						yield f"vf{kind}{order}{suffix} {text}", numbers
			if "sub" in kind[1:] and kind.startswith("m") and kind != "msub":
				continue
			for suffix, numbers in (("ss", EXACT_SINGLES),
			                        ("sd", EXACT_DOUBLES)):
				for text in arrangements(3, 128):
					yield f"vf{kind}{order}{suffix} {text}", numbers
	for name, immediates in (
			("vpalignr", (0, 5, 16, 21, 32)), ("vmpsadbw", (0, 0x2B, 0x3F)),
			("vpblendw", (0xA6,)), ("vpblendd", (0, 0x10, 0xC0, 0xA5, 0xFF)),
			("vshufps", (0x1B, 0xE4)), ("vshufpd", (0x5, 0xA, 0x6)),
			("vblendps", (0x10, 0xA5)), ("vblendpd", (0x5, 0xC)),
			("vperm2f128", (0x20, 0x31, 0x21, 0x01, 0x08, 0x83)),
			("vperm2i128", (0x20, 0x31, 0x13, 0x80))):
		for immediate in immediates:
			narrow = () if name.startswith("vperm2") \
				else arrangements(3, 128)
			for text in arrangements(3) + narrow:
				yield f"{name} ${immediate},{text}", BITS
	for text in arrangements(3) + arrangements(3, 128):
		yield f"vdpps $0xF1,{text}", SINGLE
	for name in ("vpabsb", "vpabsw", "vpabsd", "vmovsldup", "vmovshdup",
	             "vmovddup", "vmovups", "vmovaps", "vmovdqu", "vmovdqa",
	             "vmovupd"):
		for text in arrangements(2) + arrangements(2, 128):
			yield f"{name} {text}", BITS
	for name in ("vcvtps2dq", "vcvttps2dq", "vsqrtps", "vrcpps", "vrsqrtps"):
		for text in arrangements(2) + arrangements(2, 128):
			yield f"{name} {text}", SINGLE
	for text in arrangements(2) + arrangements(2, 128):
		yield f"vcvtdq2ps {text}", BITS
		yield f"vsqrtpd {text}", DOUBLE
		for turn in (0, 1, 2, 3, 4):
			yield f"vroundps ${turn},{text}", SINGLE
			yield f"vroundpd ${turn},{text}", DOUBLE
	for width in ("%ymm", "%xmm"):
		for name in "bw bd bq wd wq dq".split():
			for sign in "sz":
				if width == "%ymm":
					yield f"vpmov{sign}x{name} %xmm1,%ymm0", BITS
					yield f"vpmov{sign}x{name} %xmm0,%ymm0", BITS
				yield f"vpmov{sign}x{name} (%rax),{width}0", BITS
	for source in ("%xmm1,", "%xmm0,", "(%rax),"):
		yield f"vcvtdq2pd {source}%ymm0", BITS
		yield f"vcvtps2pd {source}%ymm0", SINGLE
		yield f"vcvtph2ps {source}%ymm0", BITS
		yield f"vcvtph2ps {source}%xmm0", BITS
		for name in "bwdq":
			yield f"vpbroadcast{name} {source}%ymm0", BITS
			yield f"vpbroadcast{name} {source}%xmm0", BITS
		yield f"vbroadcastss {source}%ymm0", BITS
		yield f"vbroadcastss {source}%xmm0", BITS
		yield f"vbroadcastsd {source}%ymm0", BITS
	for name in ("vbroadcastf128", "vbroadcasti128"):
		yield f"{name} (%rax),%ymm0", BITS
		yield f"{name} memory+16(%rip),%ymm0", BITS
	for name in ("vcvtpd2ps", "vcvtpd2dq", "vcvttpd2dq"):
		yield f"{name} %ymm1,%xmm0", DOUBLE
		yield f"{name} %ymm0,%xmm0", DOUBLE
		yield f"{name}y (%rax),%xmm0", DOUBLE
	for turn in (0, 3, 4):
		yield f"vcvtps2ph ${turn},%ymm1,%xmm0", SINGLE
		yield f"vcvtps2ph ${turn},%ymm1,(%rax)", SINGLE
		yield f"vcvtps2ph ${turn},%xmm1,%xmm0", SINGLE
	for name in ("vmovups", "vmovaps", "vmovdqu", "vmovntps", "vmovntdq",
	             "vmovntpd", "vmovupd", "vmovapd", "vmovdqa"):
		yield f"{name} %ymm1,(%rax)", BITS
		yield f"{name} %xmm1,(%rax)", BITS
	for r in ("%ymm0", "%xmm0"):
		yield f"vlddqu (%rax),{r}", BITS
		yield f"vmovntdqa (%rax),{r}", BITS
	for text in arrangements(2, 128):
		yield f"vaesimc {text}", BITS
		yield f"vaeskeygenassist $0x1B,{text}", BITS
		yield f"vphminposuw {text}", BITS
		yield f"vpcmpistrm $0x40,{text}", BITS
		yield f"vpcmpistri $0x0C,{text}", BITS
		yield f"vpcmpestrm $0x40,{text}", BITS
		yield f"vpcmpestri $0x0C,{text}", BITS
	for name in ("vmovss", "vmovsd"):
		yield f"{name} (%rax),%xmm0", BITS
		yield f"{name} %xmm1,(%rax)", BITS
		for text in arrangements(3, 128)[:4]:
			yield f"{name} {text}", BITS
	for name in ("vmovhps", "vmovlps", "vmovhpd", "vmovlpd"):
		yield f"{name} (%rax),%xmm1,%xmm0", BITS
		yield f"{name} (%rax),%xmm0,%xmm0", BITS
		yield f"{name} %xmm1,(%rax)", BITS
	for name in ("vmovhlps", "vmovlhps"):
		for text in arrangements(3, 128)[:4]:
			yield f"{name} {text}", BITS
	for text in ("%xmm1,%ecx", "%ecx,%xmm0", "(%rax),%xmm0", "%xmm1,(%rax)"):
		yield f"vmovd {text}", BITS
		yield f"vmovq {text.replace('ecx', 'rcx')}", BITS
	yield "vmovq %xmm1,%xmm0", BITS
	for element, name in (("b", "ecx"), ("w", "ecx"), ("d", "ecx"),
	                      ("q", "rcx")):
		for place in (0, 1):
			yield f"vpextr{element} ${place},%xmm1,%{name}", BITS
			yield f"vpextr{element} ${place},%xmm1,(%rax)", BITS
			for source in (f"%{name}", "(%rax)"):
				for first in (0, 1):
					yield (f"vpinsr{element} ${place},{source},%xmm{first},"
					       f"%xmm0"), BITS
	yield "vextractps $2,%xmm1,%ecx", BITS
	for suffix, kind in (("ss", SINGLE), ("sd", DOUBLE)):
		for name in ("vcvt", "vcvtt"):
			for target in ("ecx", "rcx"):
				yield f"{name}{suffix}2si %xmm1,%{target}", kind
				yield f"{name}{suffix}2si (%rax),%{target}", kind
		for first in (0, 1):
			yield f"vcvtsi2{suffix}l %ecx,%xmm{first},%xmm0", BITS
			yield f"vcvtsi2{suffix}q %rcx,%xmm{first},%xmm0", BITS
			yield f"vcvtsi2{suffix}l (%rax),%xmm{first},%xmm0", BITS
		for name in ("vcomi", "vucomi"):
			special = SINGLES if suffix == "ss" else DOUBLES
			yield f"{name}{suffix} %xmm1,%xmm0", special
			yield f"{name}{suffix} (%rax),%xmm0", special
	for text in arrangements(2):
		for name, immediate in (("vpshufd", 0x1B), ("vpshuflw", 0x2D),
		                        ("vpshufhw", 0xC6), ("vpermilps", 0x93),
		                        ("vpermilpd", 0x6), ("vpermq", 0xD8),
		                        ("vpermq", 0x4E), ("vpermq", 0x00),
		                        ("vpermpd", 0x1B), ("vpermpd", 0x39)):
			yield f"{name} ${immediate},{text}", BITS
	for width in (256, 128):
		for text in arrangements(3, width):
			for name in ("vpermilps", "vpermilpd", "vpsllvd", "vpsllvq",
			             "vpsrlvd", "vpsrlvq", "vpsravd"):
				yield f"{name} {text}", BITS
	for text in arrangements(3):
		yield f"vpermd {text}", BITS
		yield f"vpermps {text}", BITS
	for name in ("vpsllw", "vpslld", "vpsllq", "vpsrlw", "vpsrld", "vpsrlq",
	             "vpsraw", "vpsrad"):
		for r in ("%ymm", "%xmm"):
			for amount in (1, 13, 40, 70):
				yield f"{name} ${amount},{r}1,{r}0", BITS
				yield f"{name} ${amount},{r}0,{r}0", BITS
			for count in ("%xmm3", "%xmm0", "count(%rip)"):
				yield f"{name} {count},{r}1,{r}0", BITS
	for name in ("vpslldq", "vpsrldq"):
		for amount in (3, 16):
			yield f"{name} ${amount},%ymm1,%ymm0", BITS
			yield f"{name} ${amount},%ymm0,%ymm0", BITS
	for name in ("vblendvps", "vblendvpd", "vpblendvb"):
		for text in ("%ymm3,%ymm2,%ymm1,%ymm0", "%ymm0,%ymm2,%ymm1,%ymm0",
		             "%ymm3,%ymm0,%ymm1,%ymm0", "%ymm3,%ymm2,%ymm0,%ymm0",
		             "%ymm3,(%rax),%ymm1,%ymm0", "%ymm0,%ymm1,%ymm0,%ymm2"):
			yield f"{name} {text}", BITS
			yield f"{name} {text.replace('ymm', 'xmm')}", BITS
	for r in ("%ymm", "%xmm"):
		for name in ("vmaskmovps", "vmaskmovpd", "vpmaskmovd", "vpmaskmovq"):
			yield f"{name} (%rax),{r}1,{r}0", BITS
			yield f"{name} (%rax),{r}0,{r}0", BITS
			yield f"{name} {r}1,{r}2,(%rax)", BITS
			yield f"{name} {r}1,{r}1,32(%rax)", BITS
		for name in ("vptest", "vtestps", "vtestpd"):
			yield f"{name} {r}1,{r}0", BITS
			yield f"{name} {r}1,{r}1", BITS
			yield f"{name} (%rax),{r}0", BITS
	for name in ("vgatherdps", "vpgatherdd", "vgatherdpd", "vpgatherdq",
	             "vgatherqps", "vpgatherqd", "vgatherqpd", "vpgatherqq"):
		for wide in (True, False):
			value = "%ymm" if wide else "%xmm"
			index = value
			if name in ("vgatherdpd", "vpgatherdq"):
				index = "%xmm"
			if name in ("vgatherqps", "vpgatherqd"):
				value = "%xmm"
			for scale in (1, 4):
				yield f"{name} {value}3,64(%rax,{index}4,{scale}),{value}0", BITS
			yield f"{name} {value}0,64(%rax,{index}4,8),{value}2", BITS
	for text in ("$0xDC,%xmm1,%xmm2,%xmm0", "$0x80,%xmm3,%xmm2,%xmm3",
	             "$0x62,(%rax),%xmm1,%xmm0", "$0xC0,(%rax),%xmm0,%xmm0"):
		yield f"vinsertps {text}", BITS
	for source, name in (("%ecx", "vmovd"), ("%edx", "vmovd"),
	                     ("(%rax)", "vmovd"), ("%rcx", "vmovq"),
	                     ("%rax", "vmovq"), ("%r11", "vmovq")):
		# The address in %rax differs from one program to the next.
		first = "movl $77,%eax; movl $78,%r11d; " if source in (
			"%rax", "%r11") else ""
		for number in (0, 3):
			yield f"{first}{name} {source},%xmm{number}", BITS
	for name in ("vmovmskps", "vmovmskpd", "vpmovmskb"):
		yield f"{name} %ymm1,%ecx", BITS
		# And what `whole` has no use for itself, which it did not restore.
		for number in ("%eax", "%edx", "%r8d", "%r9d", "%r10d", "%r11d"):
			yield f"{name} %ymm1,{number}; movl {number},%ecx", BITS
	for name in ("vextractf128", "vextracti128"):
		for half in (0, 1):
			for target in ("%xmm0", "%xmm1", "(%rax)"):
				yield f"{name} ${half},%ymm1,{target}", BITS
	for name in ("vinsertf128", "vinserti128"):
		for half in (0, 1):
			for text in ("%xmm2,%ymm1,%ymm0", "%xmm0,%ymm1,%ymm0",
			             "%xmm0,%ymm0,%ymm0", "(%rax),%ymm1,%ymm0"):
				yield f"{name} ${half},{text}", BITS
	yield "vzeroall", BITS
	yield "vzeroupper", BITS


# `offsets` holds small offsets for the gathers, `count` a shift count, and
# `memory` is where every memory operand points. All five registers, what
# `%rcx` and the flags became, and the memory are written to `result`.
PROLOGUE = """	vmovdqu inputs(%rip),%ymm0
	vmovdqu inputs+32(%rip),%ymm1
	vmovdqu inputs+64(%rip),%ymm2
	vmovdqu inputs+96(%rip),%ymm3
	vmovdqu offsets(%rip),%ymm4
	leaq memory(%rip),%rax
	movl $11,%ecx
	movl $9,%edx
	cmpl %ecx,%ecx
"""
EPILOGUE = """	setz flags(%rip)
	setc flags+1(%rip)
	setp flags+2(%rip)
	movq %rcx,flags+8(%rip)
	vmovdqu %ymm0,result(%rip)
	vmovdqu %ymm1,result+32(%rip)
	vmovdqu %ymm2,result+64(%rip)
	vmovdqu %ymm3,result+96(%rip)
	vmovdqu %ymm4,result+128(%rip)
	vzeroupper
	ret
"""

MAIN = """
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define ALIGNED __attribute__((aligned(32)))
ALIGNED unsigned char inputs[128], offsets[32], memory[320], count[32];
ALIGNED unsigned char result[160], flags[16];
extern void (*const table[])(void);
extern const int kinds[], cases;
static uint32_t seed;
static uint32_t next(void)
{
	seed = seed * 1664525u + 1013904223u;
	return seed >> 8 ^ seed << 13;
}
static void fill(unsigned char *to, int bytes, int kind)
{
	for (int i = 0; i < bytes; i += 8) {
		uint32_t a = next(), b = next();
		float f[2] = {((int)(a % 400001) - 200000) / 64.0f,
		              ((int)(b % 4001) - 2000) / 7.0f};
		double d = ((int)(a % 2000001) - 1000000) / 13.0;
		static const float few[8] = {0, -0.0f, 1, 1, -1, 2.5f, 1024, -7};
		uint32_t nan = 0x7fc00000, inf = 0x7f800000;
		if (kind == 3 || kind == 5) {
			f[0] = few[a & 7], f[1] = few[b & 7];
			if (kind == 3 && a % 11 == 0) memcpy(f, &nan, 4);
			if (kind == 3 && b % 13 == 0)
				memcpy(f + 1, a & 1 ? &nan : &inf, 4);
		}
		if (kind == 4 || kind == 6) {
			d = few[a & 7];
			if (kind == 4 && a % 7 == 0) d = __builtin_nan("");
			if (kind == 4 && a % 11 == 0) d = -__builtin_inf();
		}
		uint32_t whole[2] = {a % 5 ? a : a % 80, b % 5 ? b : 0};
		memcpy(to + i, kind == 1 || kind == 3 || kind == 5 ? (void *)f
		       : kind != 0 ? (void *)&d
		       : (void *)whole, 8);
	}
}
int main(int argc, char **argv)
{
	for (int c = 0, skip = 1; c < cases; c++) {
		if (skip < argc && atoi(argv[skip]) == c) {
			skip++;
			continue;
		}
		uint64_t digest = 14695981039346656037ull;
		for (int round = 0; round < ROUNDS; round++) {
			seed = c * 977 + round * 31 + 5;
			fill(inputs, 128, kinds[c] & 7);
			fill(memory, 320, kinds[c] & 7);
			memset(count, 0, 32);
			count[0] = round * 3;
			if (round & 1)
				memcpy(inputs + 96, count, 16);
			for (int i = 0; i < 8; i++) {
				int32_t v = (int)(next() % 13) - 4;
				memcpy(offsets + 4 * i, &v, 4);
			}
			if (kinds[c] & 8)
				for (int i = 0; i < 4; i++) {
					int64_t v = (int)(next() % 13) - 4;
					memcpy(offsets + 8 * i, &v, 8);
				}
			memset(flags, 0, 16);
			table[c]();
			unsigned char *seen[] = {result, flags, memory};
			int size[] = {160, 16, 320};
			for (int s = 0; s < 3; s++)
				for (int i = 0; i < size[s]; i++)
					digest = (digest ^ seen[s][i]) * 1099511628211ull;
		}
		printf("%d %016llx\\n", c, (unsigned long long)digest);
	}
	return 0;
}
"""
WIDE_INDEX = re.compile(r"^vp?gatherq")


def source(table, windows):
	"""The forms as assembler, each named to Windows' unwinder in its copy,
	which is how the rewriter knows code from data."""
	lines = ["\t.text\n"]
	for i, (text, _kind) in enumerate(table):
		opened = f"\t.seh_proc form_{i}\n\t.seh_endprologue\n"
		lines.append(f"\t.globl form_{i}\nform_{i}:\n"
		             f"{opened if windows else ''}{PROLOGUE}\t{text}\n"
		             f"{EPILOGUE}{chr(9) + '.seh_endproc' if windows else ''}"
		             f"\n")
	lines.append("\t.data\n\t.globl table, kinds, cases\n\t.p2align 3\n"
	             "table:\n")
	lines += [f"\t.quad form_{i}\n" for i in range(len(table))]
	lines.append("kinds:\n")
	lines += [f"\t.long {kind | (QWORDS if WIDE_INDEX.match(text) else 0)}\n"
	          for text, kind in table]
	lines.append(f"cases:\t.long {len(table)}\n")
	return "".join(lines)


def survivors(image, unstripped, table):
	"""{case: instruction} for each form with VEX left in it."""
	names = subprocess.run(["nm", unstripped], capture_output=True,
	                       text=True, check=True).stdout
	starts = sorted((int(m[1], 16), int(m[2])) for m in
	                re.finditer(r"^(\w+) T form_(\d+)$", names, re.M))
	assert len(starts) == len(table), "nm did not name every form"
	listing = subprocess.run(["objdump", "-d", "-j", ".text", image],
	                         capture_output=True, text=True).stdout
	left, at = {}, 0
	for line in listing.splitlines():
		parts = line.split("\t")
		if len(parts) < 3 or parts[1][:2] not in ("c4", "c5"):
			continue
		address = int(parts[0].strip()[:-1], 16)
		while at + 1 < len(starts) and starts[at + 1][0] <= address:
			at += 1
		if starts[at][0] <= address:
			left.setdefault(starts[at][1], parts[2].strip())
	return left


def digests(command, env=None):
	ran = subprocess.run(command, capture_output=True, text=True, env=env,
	                     timeout=900)
	found = dict(line.split() for line in ran.stdout.splitlines()
	             if re.match(r"^\d+ [0-9a-f]{16}$", line))
	return {int(case): value for case, value in found.items()}, ran


def main(argv):
	directory = Path(argv[0])
	table = list(forms())
	# The FMAs again, on numbers two roundings get wrong.
	fused = [(text, SINGLE if kind == EXACT_SINGLES else DOUBLE)
	         for text, kind in table if kind in (EXACT_SINGLES, EXACT_DOUBLES)]
	pieces = [table[at:at + PIECE] for at in range(0, len(table), PIECE)]
	fused_pieces = [fused[at:at + PIECE] for at in range(0, len(fused), PIECE)]
	listing = "--list" in argv
	if not listing and (shutil.which("qemu-x86_64") is None
	                    or shutil.which("wine") is None):
		print("avx2_forms: SKIPPED the comparison -- it needs qemu-x86_64 "
		      "and wine")
		listing = True
	with ThreadPoolExecutor(4) as pool:
		built = list(pool.map(lambda numbered: build(
			directory, *numbered, listing), enumerate(pieces + fused_pieces)))
		failed = False
		ordinary, fused_built = built[:len(pieces)], built[len(pieces):]
		for option, programs in (
				((), ordinary), (("--whole=first",), ordinary),
				(("--fma=exact",), fused_built),
				(("--fma=exact", "--whole=first"), fused_built)):
			told = list(pool.map(lambda one: rewrite(directory, *one, option),
			                     programs))
			left, wrong, missing = (sum(len(t[i]) for t in told)
			                        for i in range(3))
			for kind, at in (("LEFT", 0), ("WRONG", 1), ("DID NOT RUN", 2)):
				for text in [text for t in told for text in t[at]][:40]:
					print(f"avx2_forms: {kind}: {text}")
			print(f"avx2_forms: {' '.join(option) or 'by default'}: "
			      f"{sum(len(one[1]) for one in programs):,} forms, "
			      f"{left} left in VEX, "
			      + ("not run" if listing else
			         f"{wrong} wrong, {missing} did not run"))
			failed |= bool(left or wrong or missing)
	return 1 if failed else 0


def build(directory, number, table, listing):
	"""One piece of the table: (name, forms, what qemu says each gives)."""
	name = f"avx2_forms-{number}"
	program = directory / f"{name}.c"
	program.write_text(MAIN)
	flags = ["-O1", "-static", f"-DROUNDS={ROUNDS}", str(program)]
	assembler = directory / f"{name}-pe.s"
	assembler.write_text(source(table, True))
	subprocess.run([os.environ.get("MINGW_CC", "x86_64-w64-mingw32-gcc"),
	                "-o", directory / f"{name}.exe", *flags, str(assembler)],
	               check=True)
	if listing:
		return name, table, None
	assembler = directory / f"{name}-elf.s"
	assembler.write_text(source(table, False))
	native = directory / f"{name}-elf"
	subprocess.run(["cc", "-no-pie", "-z", "noexecstack", "-o", native,
	                *flags, str(assembler)], check=True)
	want, ran = digests(["qemu-x86_64", "-cpu", "max", str(native)])
	if len(want) != len(table):
		raise SystemExit(f"avx2_forms: the originals died under qemu: "
		                 f"{ran.returncode}")
	return name, table, want


def rewrite(directory, name, table, want, option):
	"""(left, wrong, missing) forms of one piece rewritten with `option`."""
	windows = directory / f"{name}.exe"
	rewritten = directory / f"{name}-sse.exe"
	done = subprocess.run([sys.executable, HERE.parent / "anti-avx", *option,
	                       windows, rewritten], capture_output=True, text=True)
	if done.returncode:
		print(done.stdout + done.stderr, file=sys.stderr)
		return [text for text, _kind in table], [], []
	left = survivors(rewritten, windows, table)
	if want is None:
		return [table[case][0] for case in sorted(left)], [], []
	got, _ran = digests(["wine", str(rewritten)]
	                    + [str(case) for case in sorted(left)])
	wrong = [case for case, value in sorted(got.items())
	         if value != want[case]
	         and not table[case][0].startswith(APPROXIMATE)]
	missing = set(range(len(table))) - set(got) - set(left)
	return [[table[case][0] for case in cases]
	        for cases in (sorted(left), wrong, sorted(missing))]


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
