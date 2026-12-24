#!/usr/bin/env python3
"""Build a small x86-64 PE that uses AVX, so the rewriter has a target it owns.

Milestone 2. Everything the rewriter does to Starfield is checked
structurally, because Starfield cannot be run here: it is a Windows binary
and this is Linux, and it wants AVX from a CPU that has none. A PE this
project builds itself is small enough to reason about completely and, under
wine, small enough to *run* -- and the same CPU that cannot execute the
input can execute the output.

That asymmetry is the test. The original must fail with an illegal
instruction, because the very first thing it does is an AVX instruction this
Westmere does not implement. The rewritten one must run and return the right
answer. Neither result is interesting alone; together they are the end-to-end
claim the whole project rests on.

There is no mingw here, so the PE is assembled with `as` and wrapped by
hand. That is less of a detour than it sounds: the file format work already
exists in tool/detour.py, which appends a section to a 102 MB PE without
disturbing it, and the headers below are the same fields read from the other
side.

**No imports and no relocations.** The entry point computes a number and
returns it, and returning from the entry of a PE terminates the thread with
that value as the exit code, so nothing needs `ExitProcess` and nothing
needs a CRT. DllCharacteristics is left at zero so the image is loaded at
its preferred base and no `.reloc` is required.

The layout is deliberately the shape the rewriter expects to find:

  * `.text` holds the code and, past it, the constants it loads
    RIP-relatively. A linear disassembly walks into those constants and
    decodes nonsense, which is exactly the situation `.pdata` exists to
    resolve -- and `.pdata` here covers the function only. If the rewriter
    patches a constant, the test says so.
  * `.pdata` and `.xdata` give the function the unwind data a non-leaf
    function must have, so `patch.function_ranges` sees it.

  names                    list the programs and their expected exit codes
  sample <name> <out.exe>  build one
"""

import struct
import subprocess
import sys
import tempfile
from pathlib import Path

IMAGE_BASE = 0x140000000
SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200
HEADER_SIZE = 0x400

# WRITE is here so that a program can store into its own data, which sits
# after `func_end` in `.text` because `objcopy --only-section=.text` is what
# extracts the assembled program and a symbol in another section would have
# no address at assembly time. A RIP-relative 256-bit store cannot be tested
# at all without somewhere legal to land, and the displacement arithmetic
# does not care which section the target is in -- Starfield's own are into
# `.data`, and its `.text` is not writable.
# How many bytes the loader zeroes per thread after the raw template. The
# real binary's directory asks for 0; raising it is the whole mechanism.
TLS_ZERO_FILL = 32
CODE = 0xE0000020		# CODE | EXECUTE | READ | WRITE
CODE_READONLY = 0x60000020	# CODE | EXECUTE | READ
DATA = 0x40000040		# INITIALIZED_DATA | READ

# The programs. Each exists to exercise a piece of the REWRITER, not to
# vary the arithmetic -- test/lowering_test.c already executes the lowerings
# themselves across 37 mnemonics. What only a whole binary can test is the
# machinery around them: windows, branch targets, RIP displacements moved
# into a stub, and the code oracle deciding what is code.
#
# Every one begins with `vzeroupper`, which is Class Z and must be erased
# rather than lowered: it has no SSE form and this CPU faults on it, so a
# program that runs at all proves it was removed.
#
# Exit codes are small and far apart on purpose. A wrong lowering should not
# be able to look like a rounding difference.

class _Programs(dict):
	"""A dict that refuses a second assignment to the same name.

	**A duplicate key silently replaces a fixture**, and every gate naming
	it keeps passing while testing something else. That nearly happened
	here: `lanemem` was reused for a second shape, both entries expected
	77, and `check-shadow-pe` would have gone on reporting a `vperm2f128`
	result while running an arithmetic one. The collision was found by an
	unrelated edit failing to match its anchor.

	Refusing at definition time is the only place it can be caught for
	free -- once the dict is built the two are indistinguishable.
	Finding 257.
	"""

	def __setitem__(self, name, value):
		if name in self:
			raise SystemExit(f"pe_build.py: {name!r} is defined twice; a "
			                 f"second definition would silently replace the "
			                 f"first and every gate naming it would keep "
			                 f"passing")
		super().__setitem__(name, value)


PROGRAMS = _Programs()

# 1. The aliasing case, and the reason this file exists.
#
#     vsubss %xmm0,%xmm1,%xmm0   is dst = src1 - src2 with dst AND src2 both
#                                %xmm0 -- Finding 25.
#
# Lowered correctly that is 10 - 3 = 7 and the answer is 169. Lowered the way
# the bug did it -- movaps %xmm1,%xmm0 then subss %xmm0,%xmm0 -- it is 0 and
# the answer is 36.
PROGRAMS["aliasing"] = (169, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vxorps	%xmm3, %xmm3, %xmm3
	vmovss	three(%rip), %xmm0
	vmovss	ten(%rip), %xmm1
	vsubss	%xmm0, %xmm1, %xmm0	/* dst == src2: 10 - 3 = 7 */
	vmovss	six(%rip), %xmm2
	vaddss	%xmm2, %xmm0, %xmm0	/* 7 + 6 = 13 */
	vmulss	%xmm0, %xmm0, %xmm0	/* 169 */
	vaddss	%xmm3, %xmm0, %xmm0	/* + 0, so the zeroing idiom is used */
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
six:	.float 6.0
""")

# 2. A site whose own operand is memory, detoured. The stub executes at an
# address 12 KB from where the instruction was, so the RIP displacement has
# to be recomputed or the load reads the wrong bytes -- and reading the wrong
# bytes here gives an answer, not a crash, which is why it is worth a test.
PROGRAMS["memory"] = (16, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	ten(%rip), %xmm1
	vaddss	six(%rip), %xmm1, %xmm0	/* Class C, src2 in memory: 10 + 6 */
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
ten:	.float 10.0
six:	.float 6.0
""")

# 3. A four-byte site with a branch target immediately after it, which is
# the case forward widening MUST refuse: swallowing that instruction would
# leave the jump landing in the middle of the five-byte jump that replaced
# it. Backward widening takes it instead, over the `nop` in front.
#
# The branch is taken at run time, so the target really is entered. If the
# rewriter swallowed it anyway the program does not merely compute the wrong
# number, it jumps into the middle of an instruction.
PROGRAMS["branch"] = (6, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	three(%rip), %xmm0
	vmovss	ten(%rip), %xmm1
	xorl	%ecx, %ecx
	cmpl	$0, %ecx
	je	skip			/* taken */
	nop				/* what the window widens backwards over */
	vsubss	%xmm0, %xmm1, %xmm0	/* four bytes, and skipped at run time */
skip:
	vaddss	%xmm0, %xmm0, %xmm0	/* 3 + 3 = 6; this is the branch target */
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
""")


# 4. A 256-bit copy, and a read back from the UPPER half of it. This is the
# Y1 case, and the only thing that can prove it: if the pair is lowered as
# two 128-bit moves the top sixteen bytes are never written, and the read at
# offset 16 returns whatever was on the stack instead of 91.
#
# It also proves the ORDER inside the lowering. Emitting the low half last
# is what leaves the register holding the low sixteen bytes; get it backwards
# and this still copies correctly, so the program is deliberately not the
# whole test -- test/lowering_test.c cannot reach ymm at all, and the
# ordering argument is carried by lower_ymm_pair's comment and Finding 38.
PROGRAMS["ymm"] = (91, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm0		/* 32 bytes in ... */
	vmovups	%ymm0, (%rdi)		/* ... and back out: the Y1 pair */
	movl	16(%rdi), %eax		/* from the upper half */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 91, 6, 7, 8
""")



# **A 256-bit FMA whose second source is memory**, which is the shape
# `lanemem` classifies and the one Finding 263 refuses. 205 of the 208
# sites the frontier declines `no SSE form at any register` look exactly
# like this -- `vfmadd213ps (%rdx),%ymm4,%ymm3` -- and there was no
# fixture for any of them, only a scalar `vfmadd213ss`.
#
# 213 means `dst = src1 * dst + src2`, so ymm0 = ymm1 * ymm0 + mem. With
# ymm1 = 2.0 in every lane, ymm0 = {1..8} and mem = {1,1,...}, the result
# is {3,5,7,...,17} and three lanes are read back: lane 0 from the low
# half, lanes 4 and 7 from the upper. 3 + 11 + 17 is 31, and the program
# adds 46 to reach 77 -- an upper half left stale or zeroed misses it.
#
# **The addend is read from the upper half deliberately.** A fixture that
# only checked lane 0 would pass on a lowering that narrowed the low half
# correctly and dropped the high one, which is the failure this shape is
# most likely to have. Finding 300.
PROGRAMS["fma231"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vfmadd231ps (%rax), %ymm1, %ymm0	/* ymm0 = ymm1*ymm0 + mem */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 1*2+1 = 3 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 5*2+1 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 8*2+1 = 17 */
	addl	%ecx, %eax		/* 3 + 11 + 17 = 31 */
	addl	$45, %eax		/* 31 + 46 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["fma132"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vfmadd132ps (%rax), %ymm1, %ymm0	/* ymm0 = ymm1*ymm0 + mem */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 1*2+1 = 3 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 5*2+1 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 8*2+1 = 17 */
	addl	%ecx, %eax		/* 3 + 11 + 17 = 31 */
	addl	$29, %eax		/* 31 + 46 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **The register-only FMA**, which is the other 71 of the 205 and a
# different shape: `lanereg3`, three ymm operands and no memory at all.
# Its upper half has three slots in play where the memory form had two,
# and two of the three are read as addresses rather than loaded -- so it
# wants ONE helper, not the two its shape ordinarily forces.
#
# 231 is `D = S1*S2 + D`, so ymm0 = ymm1*ymm2 + ymm0 with ymm1 = 2.0,
# ymm2 = 3.0 and ymm0 = {1..8} gives {7,8,9,...,14}. Lanes 0, 4 and 7
# are 7, 11 and 14 -- 32, and the program adds 45. The upper lanes are
# read for the reason the memory fixtures read them: a lowering that
# gets the low half right and drops the high one must miss.
# Finding 301.
PROGRAMS["fmareg213"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vmovups	(%rax), %ymm2		/* 3.0 in every lane */
	vfmadd213ps %ymm2, %ymm1, %ymm0	/* ymm0 = ymm1*ymm2 + ymm0 */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 2*3+1 = 7 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 2*3+5 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 2*3+8 = 14 */
	addl	%ecx, %eax		/* 7 + 11 + 14 = 32 */
	addl	$40, %eax		/* 32 + 45 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["fmareg132"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vmovups	(%rax), %ymm2		/* 3.0 in every lane */
	vfmadd132ps %ymm2, %ymm1, %ymm0	/* ymm0 = ymm1*ymm2 + ymm0 */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 2*3+1 = 7 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 2*3+5 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 2*3+8 = 14 */
	addl	%ecx, %eax		/* 7 + 11 + 14 = 32 */
	addl	$29, %eax		/* 32 + 45 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["fmasub"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vmovups	(%rax), %ymm2		/* 3.0 in every lane */
	vfmsub231ps %ymm2, %ymm1, %ymm0	/* ymm0 = ymm1*ymm2 + ymm0 */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 2*3+1 = 7 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 2*3+5 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 2*3+8 = 14 */
	addl	%ecx, %eax		/* 7 + 11 + 14 = 32 */
	addl	$73, %eax		/* 32 + 45 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["fmasa"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vmovups	(%rax), %ymm2		/* 3.0 in every lane */
	vfmsubadd231ps %ymm2, %ymm1, %ymm0	/* ymm0 = ymm1*ymm2 + ymm0 */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 2*3+1 = 7 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 2*3+5 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 2*3+8 = 14 */
	addl	%ecx, %eax		/* 7 + 11 + 14 = 32 */
	addl	$61, %eax		/* 32 + 45 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["fmaas"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vmovups	(%rax), %ymm2		/* 3.0 in every lane */
	vfmaddsub231ps %ymm2, %ymm1, %ymm0	/* ymm0 = ymm1*ymm2 + ymm0 */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 2*3+1 = 7 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 2*3+5 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 2*3+8 = 14 */
	addl	%ecx, %eax		/* 7 + 11 + 14 = 32 */
	addl	$57, %eax		/* 32 + 45 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A 256-bit compare against a RIP-relative constant**, which carries a
# predicate in an imm8 after the displacement. `rip_target` refused any
# tail longer than six bytes -- "an immediate would follow the
# displacement" -- and that is arithmetic which does not apply: the
# displacement is measured from the end of the instruction and `length`
# already counts the immediate. What the refusal protected was
# `narrow_piece`'s reconstruction, which rebuilt opcode, modrm and a new
# displacement and DROPPED the immediate, turning `cmpps $1` into
# `cmpps` with whatever byte followed.
#
# The mask is read back from three lanes, one of them in the upper half
# and TRUE while its neighbours are false: the constant is
# {5,5,5,5,0,0,0,9} against {1..8}, so lanes 0-3 and 7 compare less-than
# and lanes 4-6 do not. A dropped predicate gives a different comparison
# and a dropped upper half gives zero there, and each misses.
# Finding 303.
PROGRAMS["cmpconst"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vcmpltps bound(%rip), %ymm0, %ymm1
	movq	%rsp, %rdi
	vmovups	%ymm1, (%rdi)
	movl	(%rdi), %eax		/* lane 0: 1 < 5  -> -1 */
	addl	16(%rdi), %eax		/* lane 4: 5 < 0  ->  0 */
	addl	28(%rdi), %eax		/* lane 7: 8 < 9  -> -1 */
	addl	$79, %eax		/* -2 + 79 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
bound:	.float 5.0, 5.0, 5.0, 5.0
	.float 0.0, 0.0, 0.0, 9.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **The same compare with both sources in registers**, which is the
# `lanereg3` shape rather than `lanemem`: three ymm operands and no `$`,
# because objdump folds the predicate into the mnemonic. The slot paths
# rebuilt the tail as opcode and modrm and dropped the imm8 after it, so
# `cmpps` took the next instruction's first byte as its predicate and that
# instruction lost it. Same lanes and same answer as `cmpconst`.
# Finding 334.
PROGRAMS["cmpreg"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	32(%rsi), %ymm2		/* {5,5,5,5,0,0,0,9} */
	vcmpltps %ymm2, %ymm0, %ymm1
	movq	%rsp, %rdi
	vmovups	%ymm1, (%rdi)
	movl	(%rdi), %eax		/* lane 0: 1 < 5  -> -1 */
	addl	16(%rdi), %eax		/* lane 4: 5 < 0  ->  0 */
	addl	28(%rdi), %eax		/* lane 7: 8 < 9  -> -1 */
	addl	$79, %eax		/* -2 + 79 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.float 5.0, 5.0, 5.0, 5.0
	.float 0.0, 0.0, 0.0, 9.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A variable blend**, whose mask is a REGISTER and whose SSE form reads
# that mask only from the implicit `xmm0`. Starfield's fourteen all look
# like `%ymm4,%ymm1,%ymm0,%ymm1` -- mask, src2, src1, dst -- so `ymm0` is
# SRC1 and refusing whenever `xmm0` is involved would refuse every one.
# This fixture reproduces that aliasing deliberately: src1 is ymm0 and
# the destination aliases src2. **The mask is ymm2 and not the sites' own
# ymm4**, because with ymm4 taken the emitter is left one free helper and
# refuses -- which is a fact about register pressure rather than about
# the lowering, and is measured separately on the real sites.
#
# The mask is {-,+,-,+,...} by sign: lanes 0,2,4,6 negative and 1,3,5,7
# positive. `blendvps` takes the source where the mask's sign bit is SET,
# so the result is src2 on the even lanes and src1 on the odd. src1 is
# {1..8} and src2 is 100.0 throughout, giving {100,2,100,4,100,6,100,8}.
#
# Lanes 0, 5 and 7 are read -- 100 + 6 + 8 = 114 -- and the program
# subtracts 37. Reading one even and two odd lanes, with one of each in
# the upper half, is the point: a blend that takes the wrong side scores
# 1 + 100 + 100, a dropped upper half scores 100 + 0 + 0, and a mask left
# in the wrong register scores neither. Finding 307.
PROGRAMS["blendv0"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	hundred(%rip), %rdx
	leaq	mask(%rip), %rax
	vmovups	(%rsi), %ymm0		/* src1 = {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* src2 = 100.0, and the dst */
	vmovups	(%rax), %ymm2		/* mask, alternating by sign */
	vblendvps %ymm2, %ymm1, %ymm0, %ymm0
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0, even: src2 = 100 */
	cvttss2si 20(%rdi), %ecx	/* lane 5, odd:  src1 = 6 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7, odd:  src1 = 8 */
	addl	%ecx, %eax		/* 100 + 6 + 8 = 114 */
	subl	$37, %eax		/* 114 - 37 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
hundred:
	.float 100.0, 100.0, 100.0, 100.0
	.float 100.0, 100.0, 100.0, 100.0
	.p2align 5
mask:	.float -1.0, 1.0, -1.0, 1.0
	.float -1.0, 1.0, -1.0, 1.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A variable blend that leaves `xmm0` alone**, which is Starfield's last
# one: `vblendvpd %ymm2,%ymm1,%ymm3,%ymm3` at 0x14374ecee, reproduced
# register for register. Nothing here names `ymm0`. **The function names
# xmm4 and xmm5**, so neither is free by the whole-function rule and the
# helpers come from the stash: every volatile xmm the window does not
# name, saved in a block scratch slot and given back, handed out lowest
# first -- `xmm0` first, as at the real site. The emitter refused that as
# `blendv cannot borrow xmm0 as a helper`; a stashed `xmm0` is where the
# mask can go with nothing to save.
#
# The `pd` form, because the other two fixtures are both `ps` and the
# opcode differs. src1 is {1,2,3,4}, src2 100.0 throughout, the mask
# {-,+,-,+} by sign, so the blend is {100,2,100,4}. Lanes 0, 1 and 3 are
# read: 100 + 2 + 4 = 106, less 29. The wrong side scores 1 + 100 + 100,
# a dropped upper half 100 + 2 + 0. Finding 324.
PROGRAMS["blendvx0"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	xorps	%xmm4, %xmm4		/* named, so not free by */
	xorps	%xmm5, %xmm5		/* the whole-function rule */
	leaq	source(%rip), %rsi
	leaq	hundred(%rip), %rdx
	leaq	mask(%rip), %rax
	vmovupd	(%rsi), %ymm3		/* src1 = {1,2,3,4}, and the dst */
	vmovupd	(%rdx), %ymm1		/* src2 = 100.0 */
	vmovupd	(%rax), %ymm2		/* mask, alternating by sign */
	vblendvpd %ymm2, %ymm1, %ymm3, %ymm3
	movq	%rsp, %rdi
	vmovupd	%ymm3, (%rdi)
	cvttsd2si (%rdi), %eax		/* lane 0, even: src2 = 100 */
	cvttsd2si 8(%rdi), %ecx		/* lane 1, odd:  src1 = 2 */
	addl	%ecx, %eax
	cvttsd2si 24(%rdi), %ecx	/* lane 3, odd:  src1 = 4 */
	addl	%ecx, %eax		/* 100 + 2 + 4 = 106 */
	subl	$29, %eax		/* 106 - 29 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.double 1.0, 2.0, 3.0, 4.0
	.p2align 5
hundred:
	.double 100.0, 100.0, 100.0, 100.0
	.p2align 5
mask:	.double -1.0, 1.0, -1.0, 1.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A three-operand lane op with one helper**, Starfield's `vpshufb
# %ymm4,%ymm1,%ymm3` at 0x14365ca76. Every VOLATILE xmm but `xmm5` is
# named and read after the window, so exactly one is free across it and
# the window gets one helper -- where the upper half used to load both
# sources and refused `lanereg3 wants a second helper`. The control is
# read out of its slot instead. Only xmm0-xmm5 count: leaving a
# non-volatile one unnamed gives no helper at all, the stash takes two,
# and the fixture's first version passed with the refusal reinstated.
# The sources are loaded above a branch target, as in `crossregion`, so
# the shuffle reads them from permanent slots: without that a frame span
# lowers the whole run with two helpers and `off` answers 77 too.
#
# The source is bytes 0..31 and the control reverses each lane, so the
# result is 15..0 then 31..16: bytes 0, 16 and 31 are 15 + 31 + 16 = 62,
# plus 15. A dropped upper half scores 15 + 0 + 0, and an upper half
# shuffled from the low lane 15 + 15 + 0. Finding 326.
PROGRAMS["pshufb1"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	xorps	%xmm0, %xmm0		/* xmm0-xmm4 named and read after */
	xorps	%xmm2, %xmm2		/* the window: xmm5 is the one free */
	leaq	source(%rip), %rsi
	leaq	control(%rip), %rdx
	vmovdqu	(%rsi), %ymm1		/* bytes 0..31 */
	vmovdqu	(%rdx), %ymm4		/* reverse each lane */
	movl	$1, %ecx
	testl	%ecx, %ecx
	jne	here			/* always taken; `here` is a target */
here:
	vpshufb	%ymm4, %ymm1, %ymm3	/* both sources defined above it */
	movq	%rsp, %rdi
	vmovdqu	%ymm3, (%rdi)
	orps	%xmm0, %xmm2		/* read, so live across the window */
	movd	%xmm2, %ecx		/* zero, unless a helper leaked */
	movzbl	(%rdi), %eax		/* byte 0:  15 */
	addl	%ecx, %eax
	movzbl	16(%rdi), %ecx		/* byte 16: 31 */
	addl	%ecx, %eax
	movzbl	31(%rdi), %ecx		/* byte 31: 16 */
	addl	%ecx, %eax		/* 15 + 31 + 16 = 62 */
	addl	$15, %eax		/* 62 + 15 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.byte	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
	.byte	16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
	.p2align 5
control:
	.byte	15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
	.byte	15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A VEX.128 zeroing idiom patched in place, then a 256-bit store read
# through the slot**, Starfield's `vpxor %xmm0,%xmm0,%xmm0` and `vmovdqu
# %ymm0,-0x51(%rbp)` at 0x1422d2bf4, in the allocator the original dies
# in. `vpxor` zeroes bits 255:128 too, so the store writes 32 zero bytes.
# Patched in place it becomes `pxor`, which leaves ymm0's permanent slot
# holding whatever the last 256-bit write put there -- here a poisoned
# load above a branch target -- and the store's lowering reads the slot.
# Read back as `zerofill` does: only 32 zero bytes give 77.
PROGRAMS["staleslot"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	poison(%rip), %rsi
	vmovdqu	(%rsi), %ymm0		/* the slot now holds poison */
	movl	$1, %ecx
	testl	%ecx, %ecx
	jne	here			/* always taken; `here` is a target */
here:
	movq	%rsp, %rdi
	vpxor	%xmm0, %xmm0, %xmm0	/* all 256 bits of ymm0 */
	vmovdqu	%ymm0, 8(%rdi)		/* 32 zero bytes */
	movl	8(%rdi), %eax
	orl	24(%rdi), %eax		/* the high half */
	orl	36(%rdi), %eax		/* its last dword */
	addl	$77, %eax
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
poison:	.long	0x5a5a5a5a, 0x5a5a5a5a, 0x5a5a5a5a, 0x5a5a5a5a
	.long	0x5a5a5a5a, 0x5a5a5a5a, 0x5a5a5a5a, 0x5a5a5a5a
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **The same store with the zeroing on ONE path only**, Starfield's
# 0x1424e3b5f: a 256-bit load reaches it round the zeroing and the
# zeroing reaches it straight. No constant at the store is right, so
# Finding 333 refused it, the repair then kept the `vxorps` as VEX, and
# the game faulted on that. The zeroing has to clear the slot itself.
# The branch is not taken, so the zeroing runs: 32 zero bytes give 77,
# the poison gives something else, and a site left as VEX faults.
# Finding 335.
PROGRAMS["partslot"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	poison(%rip), %rsi
	vmovdqu	(%rsi), %ymm0		/* the slot now holds poison */
	movq	%rsp, %rdi
	xorl	%ecx, %ecx
	testl	%ecx, %ecx
	jne	store			/* never taken: the zeroing runs */
	movl	$5, %edx		/* the game's `mov 0x70(%rsp),%edx` */
	vpxor	%xmm0, %xmm0, %xmm0	/* all 256 bits of ymm0 */
store:
	vmovdqu	%ymm0, 8(%rdi)		/* 32 zero bytes */
	movl	8(%rdi), %eax
	orl	24(%rdi), %eax		/* the high half */
	orl	36(%rdi), %eax		/* its last dword */
	addl	$77, %eax
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
poison:	.long	0x5a5a5a5a, 0x5a5a5a5a, 0x5a5a5a5a, 0x5a5a5a5a
	.long	0x5a5a5a5a, 0x5a5a5a5a, 0x5a5a5a5a, 0x5a5a5a5a
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A negated FMA with one helper**, Starfield's `vfnmadd231ps
# 0xcc4447(%rip),%ymm4,%ymm0` at 0x142dcfd70: the 231 order, the
# multiplier from memory. `xmm0`-`xmm4` are named and read after the
# window so `xmm5` is the one helper, and the sources are loaded above a
# branch target so the FMA reads them from permanent slots, as `pshufb1`
# had to. With one register the product goes to a block scratch slot
# while the addend is loaded, and is subtracted from it as an operand;
# it used to refuse `negated FMA wants a second helper`.
#
# ymm0 = ymm0 - 3 * 2, so lanes 0, 4 and 7 are -5, -1 and 2: -4, plus
# 81. The un-negated sequence scores 113, a dropped upper half 76.
# Finding 329.
PROGRAMS["fnm1"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	xorps	%xmm2, %xmm2		/* xmm0-xmm4 named and read after */
	xorps	%xmm3, %xmm3		/* the window: xmm5 is the one free */
	xorps	%xmm4, %xmm4
	leaq	source(%rip), %rsi
	leaq	threes(%rip), %rdx
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8}, the addend */
	vmovups	(%rdx), %ymm1		/* 3.0 in every lane */
	movl	$1, %ecx
	testl	%ecx, %ecx
	jne	here			/* always taken; `here` is a target */
here:
	vfnmadd231ps twos(%rip), %ymm1, %ymm0	/* ymm0 -= ymm1 * 2 */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	orps	%xmm2, %xmm3		/* read, so live across the window */
	orps	%xmm4, %xmm3
	movd	%xmm3, %ecx		/* zero, unless a helper leaked */
	cvttss2si (%rdi), %eax		/* lane 0: 1 - 6 = -5 */
	addl	%ecx, %eax
	cvttss2si 16(%rdi), %ecx	/* lane 4: 5 - 6 = -1 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 8 - 6 = 2 */
	addl	%ecx, %eax		/* -5 - 1 + 2 = -4 */
	addl	$81, %eax		/* -4 + 81 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
threes:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A variable-count shift, which is NOT the immediate form.** Both wear
# the mnemonic `vpsllq` and they are different encodings: `0F 73 /6` is
# the immediate group, where ModRM.reg is an opcode extension and `vvvv`
# carries the destination, while `0F F3` is an ordinary NDS three-operand
# instruction whose count is a register. `DESTINATION_IN_VVVV` is a set of
# MNEMONICS, so both were routed to a lowering written for the first and
# the second refused.
#
#     c5 e1 f3 c8      vpsllq %xmm0,%xmm3,%xmm1   variable
#     c5 f1 73 f1 02   vpsllq $0x2,%xmm1,%xmm1    immediate
#
# Both are here: the variable form is the one that was broken and the
# immediate form is the one that worked, because the risk in a routing
# change is breaking the case that already passed.
#
# The variable form has three aliasing cases and the fixture carries all
# three, because Starfield holds 22 of them and all 22 are the distinct
# case -- so the other two cells are empty there, and an empty cell is
# asserted rather than assumed:
#
#     all distinct       xmm1 <- xmm3 << xmm0   movaps then shift
#     src == dst         xmm4 <- xmm4 << xmm5   patches in place
#     count == dst       xmm5 <- xmm3 << xmm5   needs a scratch, because
#                                               the movaps that sets up
#                                               the destination would
#                                               destroy the count first
#
# Every shift contributes to the sum, so a lowering that writes the wrong
# register or shifts by the wrong count changes the answer rather than
# merely assembling. {1,2} shifted left by 4 gives {16,32}, read back as
# dwords 0 and 2 for 48; {3,0} left by 1 gives 6; the two shifts by one of
# {1,2} give 2 each. 48 + 6 + 2 + 2 + 19 = 77. Finding 311.
PROGRAMS["varshift"] = (77, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	count(%rip), %rdx
	vmovups	(%rsi), %xmm3		/* {1, 2} as quadwords */
	vmovups	16(%rsi), %xmm4		/* {3, 0} */
	vmovups	(%rdx), %xmm0		/* shift count 4 */
	vmovups	16(%rdx), %xmm5		/* shift count 1 */
	vpsllq	%xmm0, %xmm3, %xmm1	/* variable, all distinct */
	vpsllq	%xmm5, %xmm4, %xmm4	/* variable, src == dst */
	vpsllq	%xmm5, %xmm3, %xmm5	/* variable, count == dst */
	vpsllq	$1, %xmm3, %xmm2	/* and the immediate form */
	movq	%rsp, %rdi
	vmovups	%xmm1, (%rdi)
	vmovups	%xmm2, 16(%rdi)
	vmovups	%xmm4, 32(%rdi)
	vmovups	%xmm5, 48(%rdi)
	movl	(%rdi), %eax		/* 1 << 4 = 16 */
	addl	8(%rdi), %eax		/* 2 << 4 = 32 */
	addl	32(%rdi), %eax		/* 3 << 1 = 6 */
	addl	48(%rdi), %eax		/* 1 << 1 = 2 */
	addl	16(%rdi), %eax		/* 1 << 1 = 2 */
	addl	$19, %eax		/* 58 + 19 = 77 */
	addq	$136, %rsp
	ret
func_end:
	.p2align 5
source:	.quad 1, 2
	.quad 3, 0
	.p2align 5
count:	.quad 4, 0
	.quad 1, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")



# **`op %ymmD,%ymmS,%ymmD` where the operation does not commute.** The
# commuting route exchanges the sources, which `vpaddd` permits and `vpsubd`
# does not; FP add and multiply are arithmetically commutable and still not
# exchanged here, because exchanging them changes which NaN payload
# propagates. So the order is kept and the destination's value is moved aside
# into the helper the span already owns.
#
# Both families are here because they fail differently. `vpsubd` is exact, so
# a commuted lowering shows up as a sign flip; `vsubps` is the shape 28 of
# Starfield's 39 sites actually have, and its two lanes are checked against
# the float bit patterns rather than a count, so a lowering that dropped the
# upper half leaves the subtraction of the expected value non-zero.
#
#     30 - 10 = 20   lower lane, integer
#     50 - 20 = 30   upper lane, integer          20 + 30 = 50
#     10.0 - 1.0 = 9.0    = 0x41100000           contributes 0 when right
#     20.0 - 2.0 = 18.0   = 0x41900000           contributes 0 when right
#
# 50 + 27 = 77. A commuted lowering gives -20 and -30 and cannot reach it; a
# squared one (the prefix dropped with the ModRM kept) gives 0 and 0.
#
# **In `check-pe` rather than `check-shadow-pe`, and the gate said why.** That
# gate requires a fixture to FAIL without permanent slots, which proves it
# needed them; this one answers 77 either way, because with no slots the
# 256-bit pair strategy splits it through home space and arrives at the same
# number by another road. So the A/B proves nothing here and the gate refused
# it, correctly. What discriminates is the shape's own control: with the
# classifier branch removed the default build refuses the two sites and exits
# 29, and with the low half commuted it exits 37 -- a wrong answer rather than
# a refusal, which is the half that shows the fixture watches the operand
# order and not merely the presence of a lowering. Finding 312.
PROGRAMS["lanealias"] = (77, """
	.text
	.globl _start
_start:
	subq	$96, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	0x00(%rsi), %ymm0	/* lo 30, hi 50 as dwords */
	vmovups	0x20(%rsi), %ymm1	/* lo 10, hi 20 */
	vpsubd	%ymm1, %ymm0, %ymm1	/* ymm1 = ymm0 - ymm1, dst == src2 */
	vmovups	0x40(%rsi), %ymm2	/* lo 10.0, hi 20.0 */
	vmovups	0x60(%rsi), %ymm3	/* lo 1.0, hi 2.0 */
	vsubps	%ymm3, %ymm2, %ymm3	/* ymm3 = ymm2 - ymm3, dst == src2 */
	vmovups	%ymm1, (%rdi)
	vmovups	%ymm3, 0x20(%rdi)
	movl	(%rdi), %eax		/* 20 */
	addl	16(%rdi), %eax		/* + 30, the upper lane */
	addl	32(%rdi), %eax		/* + 9.0f */
	subl	$0x41100000, %eax
	addl	48(%rdi), %eax		/* + 18.0f, the upper lane */
	subl	$0x41900000, %eax
	addl	$27, %eax		/* 50 + 27 = 77 */
	addq	$96, %rsp
	ret
func_end:
	.p2align 5
source:	.long 30, 0, 0, 0
	.long 50, 0, 0, 0
	.long 10, 0, 0, 0
	.long 20, 0, 0, 0
	.long 0x41200000, 0, 0, 0	/* 10.0 */
	.long 0x41A00000, 0, 0, 0	/* 20.0 */
	.long 0x3F800000, 0, 0, 0	/* 1.0 */
	.long 0x40000000, 0, 0, 0	/* 2.0 */
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **The three sign-mask extractors, whose destination is a GPR.** A 256-bit
# form yields twice the bits of its 128-bit one, so the halves combine as
# `low | high << n` -- 16 for `vpmovmskb`, 4 for `vmovmskps`, 2 for
# `vmovmskpd`. Each value here sets one element in the LOW half and the
# corresponding one in the UPPER, so a lowering that drops the upper half or
# shifts it wrongly cannot reach the answer:
#
#     vpmovmskb  byte 0 and byte 16   -> 0x00010001
#     vmovmskps  float 0 and float 4  -> 0b00010001 = 17
#     vmovmskpd  double 0 and double 2 -> 0b0101     = 5
#
# Each is added and its expected value subtracted, so a correct lowering
# contributes nothing and 77 is reached by the constant alone. Ignoring the
# upper half gives 1, 1 and 1; shifting by 8 rather than 16 gives 0x0101.
# Finding 322.
PROGRAMS["maskgpr"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	bytes(%rip), %rsi
	vmovups	(%rsi), %ymm1
	vmovups	0x20(%rsi), %ymm2
	vmovups	0x40(%rsi), %ymm3
	vpmovmskb	%ymm1, %eax
	vmovmskps	%ymm2, %ecx
	vmovmskpd	%ymm3, %edx
	subl	$0x10001, %eax	/* the byte mask, exactly */
	addl	%ecx, %eax
	subl	$17, %eax		/* the float mask */
	addl	%edx, %eax
	subl	$5, %eax		/* the double mask */
	addl	$77, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
bytes:	.byte 0x80, 0, 0, 0, 0, 0, 0, 0
	.byte 0, 0, 0, 0, 0, 0, 0, 0
	.byte 0x80, 0, 0, 0, 0, 0, 0, 0
	.byte 0, 0, 0, 0, 0, 0, 0, 0
	.long 0xBF800000, 0x3F800000, 0x3F800000, 0x3F800000
	.long 0xBF800000, 0x3F800000, 0x3F800000, 0x3F800000
	.quad 0xBFF0000000000000, 0x3FF0000000000000
	.quad 0xBFF0000000000000, 0x3FF0000000000000
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")

PROGRAMS["blendv"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	hundred(%rip), %rdx
	leaq	mask(%rip), %rax
	vmovups	(%rsi), %ymm0		/* src1 = {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* src2 = 100.0, and the dst */
	vmovups	(%rax), %ymm2		/* mask, alternating by sign */
	vblendvps %ymm2, %ymm1, %ymm0, %ymm1
	movq	%rsp, %rdi
	vmovups	%ymm1, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0, even: src2 = 100 */
	cvttss2si 20(%rdi), %ecx	/* lane 5, odd:  src1 = 6 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7, odd:  src1 = 8 */
	addl	%ecx, %eax		/* 100 + 6 + 8 = 114 */
	subl	$37, %eax		/* 114 - 37 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
hundred:
	.float 100.0, 100.0, 100.0, 100.0
	.float 100.0, 100.0, 100.0, 100.0
	.p2align 5
mask:	.float -1.0, 1.0, -1.0, 1.0
	.float -1.0, 1.0, -1.0, 1.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["fnmreg"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vmovups	(%rax), %ymm2		/* 3.0 in every lane */
	vfnmadd231ps %ymm2, %ymm1, %ymm0	/* ymm0 = ymm1*ymm2 + ymm0 */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 2*3+1 = 7 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 2*3+5 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 2*3+8 = 14 */
	addl	%ecx, %eax		/* 7 + 11 + 14 = 32 */
	addl	$81, %eax		/* 32 + 45 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["fnmmem"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vfnmadd231ps (%rax), %ymm1, %ymm0	/* ymm0 = ymm1*ymm0 + mem */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 1*2+1 = 3 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 5*2+1 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 8*2+1 = 17 */
	addl	%ecx, %eax		/* 3 + 11 + 17 = 31 */
	addl	$81, %eax		/* 31 + 46 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["fmareg"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vmovups	(%rax), %ymm2		/* 3.0 in every lane */
	vfmadd231ps %ymm2, %ymm1, %ymm0	/* ymm0 = ymm1*ymm2 + ymm0 */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 2*3+1 = 7 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 2*3+5 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 2*3+8 = 14 */
	addl	%ecx, %eax		/* 7 + 11 + 14 = 32 */
	addl	$45, %eax		/* 32 + 45 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 3.0, 3.0, 3.0, 3.0
	.float 3.0, 3.0, 3.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["fmamem"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	twos(%rip), %rdx
	leaq	addend(%rip), %rax
	vmovups	(%rsi), %ymm0		/* {1,2,3,4,5,6,7,8} */
	vmovups	(%rdx), %ymm1		/* 2.0 in every lane */
	vfmadd213ps (%rax), %ymm1, %ymm0	/* ymm0 = ymm1*ymm0 + mem */
	movq	%rsp, %rdi
	vmovups	%ymm0, (%rdi)
	cvttss2si (%rdi), %eax		/* lane 0: 1*2+1 = 3 */
	cvttss2si 16(%rdi), %ecx	/* lane 4: 5*2+1 = 11 */
	addl	%ecx, %eax
	cvttss2si 28(%rdi), %ecx	/* lane 7: 8*2+1 = 17 */
	addl	%ecx, %eax		/* 3 + 11 + 17 = 31 */
	addl	$46, %eax		/* 31 + 46 = 77 */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.float 1.0, 2.0, 3.0, 4.0
	.float 5.0, 6.0, 7.0, 8.0
	.p2align 5
twos:	.float 2.0, 2.0, 2.0, 2.0
	.float 2.0, 2.0, 2.0, 2.0
	.p2align 5
addend:	.float 1.0, 1.0, 1.0, 1.0
	.float 1.0, 1.0, 1.0, 1.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# 5. A 256-bit store of a register a VEX.128 zeroing idiom emptied, over a
# buffer poisoned first. `vpxor %xmm0,%xmm0,%xmm0` zeroes bits [255:128] of
# ymm0 as well -- that is what VEX.128 does -- so the store writes 32 zero
# bytes without any 256-bit value ever being produced.
#
# The poison is the whole test. Read back the low half, the high half, and
# the LAST dword of the high half, and or them together: a truncated store
# leaves 0x5a5a5a5a in the top sixteen bytes, and an off-by-sixteen leaves it
# in the last four. Only 32 bytes of zeroes give 77.
PROGRAMS["zerofill"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	movq	%rsp, %rdi
	movl	$0x5a5a5a5a, (%rdi)
	movl	$0x5a5a5a5a, 4(%rdi)
	movl	$0x5a5a5a5a, 8(%rdi)
	movl	$0x5a5a5a5a, 12(%rdi)
	movl	$0x5a5a5a5a, 16(%rdi)
	movl	$0x5a5a5a5a, 20(%rdi)
	movl	$0x5a5a5a5a, 24(%rdi)
	movl	$0x5a5a5a5a, 28(%rdi)
	vpxor	%xmm0, %xmm0, %xmm0	/* all 256 bits of ymm0, not the low half */
	vmovups	%ymm0, (%rdi)		/* 32 zero bytes over the poison */
	movl	(%rdi), %eax
	orl	16(%rdi), %eax
	orl	28(%rdi), %eax
	addl	$77, %eax
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
""")



# 6. An unrolled copy: two 256-bit pairs through the same ymm. The first
# pair's upper half is dead, because the second pair's load replaces all 256
# bits of the register without reading any of them -- but the scan used to
# see the mention and refuse.
#
# Refused, the first load stays VEX and the program dies of an illegal
# instruction rather than returning a wrong number, so this is a test of
# whether the rule fires at all. Both upper halves are read back, which is
# what makes it a test of the lowering as well: 40 + 30.
PROGRAMS["unrolled"] = (70, """
	.text
	.globl _start
_start:
	subq	$104, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm0		/* the first pair ... */
	vmovups	%ymm0, (%rdi)
	vmovups	32(%rsi), %ymm0		/* ... whole-register overwrite ... */
	vmovups	%ymm0, 32(%rdi)		/* ... and the second */
	movl	16(%rdi), %eax		/* upper half of the first copy: 40 */
	addl	48(%rdi), %eax		/* upper half of the second: 30 */
	addq	$104, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 40, 6, 7, 8
	.long 9, 10, 11, 12
	.long 30, 14, 15, 16
""")



# 7. A pair whose use is on the far side of a conditional branch. Both
# successors reach a `ret` without naming the ymm, so the upper half is dead
# on every path -- but only a scan that follows the edges can say so.
#
# Stopping at the branch refuses the pair, the load stays VEX, and the
# program dies of an illegal instruction rather than returning 55.
PROGRAMS["crossblock"] = (55, """
	.text
	.globl _start
_start:
	subq	$104, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm0		/* the pair ... */
	vmovups	%ymm0, (%rdi)
	xorl	%ecx, %ecx
	testl	%ecx, %ecx
	jne	other			/* ... and a branch before its use */
	movl	16(%rdi), %eax		/* upper half of the copy: 55 */
	addq	$104, %rsp
	ret
other:
	movl	$1, %eax
	addq	$104, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 55, 6, 7, 8
""")



# 8. RIP-relative operands on both sides of the 256-bit work. A pair whose
# load reads a RIP-relative source, and a zero store whose destination is
# RIP-relative -- the two shapes Finding 38 refused rather than combining
# the +16 with the move into the stub.
#
# Both corrections land on the same four displacement bytes, and getting
# either wrong reads or writes sixteen bytes away from where it should. The
# buffer is poisoned first so that a store to the wrong place leaves the
# poison behind rather than a plausible zero. Its low byte is 0xa5 so that
# a failure lands at 165 rather than next door to 88 -- exit codes here
# are far apart on purpose.
PROGRAMS["riprel"] = (88, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vpxor	%xmm0, %xmm0, %xmm0
	vmovups	%ymm0, scratch(%rip)	/* zero store, RIP-relative */
	vmovups	source(%rip), %ymm1	/* the pair: RIP-relative load ... */
	vmovups	%ymm1, buffer(%rip)	/* ... and a RIP-relative store */
	movl	buffer+16(%rip), %eax	/* upper half of the copy: 88 */
	orl	scratch(%rip), %eax	/* both halves of the zeroed store */
	orl	scratch+16(%rip), %eax
	orl	scratch+28(%rip), %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 88, 6, 7, 8
scratch:
	.long 0x5a5a5aa5, 0x5a5a5aa5, 0x5a5a5aa5, 0x5a5a5aa5
	.long 0x5a5a5aa5, 0x5a5a5aa5, 0x5a5a5aa5, 0x5a5a5aa5
buffer:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
""")


# **An absolute difference, whose second arm is a short site between two
# branch targets**, Starfield's 0x140d3672e: the `jbe` jumps to it and the
# `jmp` from the first arm lands on the instruction after it, so it can
# widen neither way. Every branch into it comes from just above, so the
# window reaches back over them and the stub re-aims the `jbe` at its own
# copy. 3 <= 10 takes the `jbe`, so the arm that runs is the sandwiched one:
# 10 - 3 = 7 and 77. Left as VEX it faults. Finding 336.
PROGRAMS["hammock"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	movss	small(%rip), %xmm7
	movss	large(%rip), %xmm4
	comiss	%xmm4, %xmm7
	jbe	other
	vsubss	%xmm4, %xmm7, %xmm0
	jmp	join
other:
	vsubss	%xmm7, %xmm4, %xmm0	/* the sandwiched site */
join:
	cvttss2si %xmm0, %eax
	addl	$70, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
small:	.float 3.0
large:	.float 10.0
""")


# **A sandwiched site reached by a rel32 jump from after it**, Starfield's
# 0x140d80afd: the site and the instruction after it are both branch
# targets, so it widens neither way, and the jump into it comes from below
# the window, which Finding 336's hammock refused. The `jmp` stays where it
# is and its displacement is rewritten to the stub's copy of the site.
# 3 <= 10 takes the `jbe`, so the site is reached only by that jump:
# 3 - 0 = 3 and 77. A jump left aimed at the window lands in its padding,
# skips the site and gives 74; left as VEX it faults. Finding 351.
PROGRAMS["reaim"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	movss	small(%rip), %xmm7
	movss	large(%rip), %xmm4
	xorps	%xmm1, %xmm1
	comiss	%xmm4, %xmm7
	jbe	later
	movaps	%xmm4, %xmm2
site:
	vsubss	%xmm1, %xmm2, %xmm1	/* the sandwiched site */
join:
	cvttss2si %xmm1, %eax
	addl	$74, %eax
	addq	$40, %rsp
	ret
later:
	movaps	%xmm7, %xmm2
	jmp.d32	site			/* rel32, from after the window */
dead:
	jmp	join			/* makes the join a branch target */
func_end:
	.p2align 4
small:	.float 3.0
large:	.float 10.0
""")


# **A sandwiched site whose next instruction a rel8 jump reaches from
# below**, Starfield's 0x142a61561: the site is a target, so it cannot
# widen back, and a `jmp rel8` cannot reach a stub. The window takes the
# next instruction as a passenger and holds it, and the short jump is
# re-aimed at a slot in the window's own padding, whose `jmp rel32` goes
# to the stub's copy. A second rel8 from below names the site, so neither
# widening back nor Finding 336's hammock can take it. The loop runs the
# `addl` twice, so 7 + 20 + 50 = 77; a short jump left alone lands inside
# the window's first jump. Finding 353.
PROGRAMS["fwdhammock"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	movss	three(%rip), %xmm3
	movss	four(%rip), %xmm4
	xorl	%ecx, %ecx
site:
	vaddss	%xmm4, %xmm3, %xmm0	/* four bytes, 7.0 */
next:
	addl	$10, %ecx		/* a target */
	cltd				/* one byte, leaving the window one
					   past its slot: the tail of the nop
					   under the slot must be padded again */
	cmpl	$20, %ecx
	jb	again
	cvttss2si %xmm0, %eax
	addl	%ecx, %eax
	addl	$50, %eax
	addq	$40, %rsp
	ret
again:
	jmp	next			/* rel8, from below the window */
	jmp	site			/* never run; a rel8 naming `site` from
					   below, so no window may reach back */
func_end:
	.p2align 4
three:	.float 3.0
four:	.float 4.0
""")


# **A forward hammock at a site that borrows.** `fwdhammock` again, but the
# site is `vsubss` with dst == src2 and the indirect jump below leaves no
# register provably dead, so the lowering borrows one. Its save and restore
# have to close before `next`'s label, or the loop's way back in skips the
# restore's partner or runs it twice. `%xmm2` is the register borrowed and
# is read at the end: 10 - 3 = 7, plus 100, plus a loop count of 20 taken
# back off. Starfield faulted at two such sites, `0x140bbc1db` the second
# arm of a ternary. Finding 354.
PROGRAMS["fwdspill"] = (107, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	movss	ten(%rip), %xmm1
	movss	three(%rip), %xmm0
	movss	hundred(%rip), %xmm2	/* the register the spill will borrow */
	xorl	%ecx, %ecx
site:
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, four bytes, 7.0 */
next:
	addl	$10, %ecx		/* a target */
	cltd
	cmpl	$20, %ecx
	jb	again
	leaq	after(%rip), %rax
	jmp	*%rax			/* indirect: nothing forward is provable */
after:
	addss	%xmm2, %xmm0
	cvttss2si %xmm0, %eax
	addl	%ecx, %eax
	subl	$20, %eax
	addq	$40, %rsp
	ret
again:
	jmp	next			/* rel8, from below the window */
	jmp	site			/* never run; a rel8 naming `site` from
					   below, so no window may reach back */
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
hundred:	.float 100.0
""")


# **A forward hammock whose passenger borrows.** `fwdspill` with a second
# aliased scalar between the site and the target, as at Starfield's
# `0x141e33717`: `vminss` then `vmaxss`, each dst == src2, ahead of the
# loop's join. Nothing is dead under the indirect jump, so the passenger
# borrows too, and its bracket must close before `next`'s label. 10 - 3
# = 7, plus 100 from the register the site borrows, plus 20 - 8 = 12 from
# the passenger, plus a loop count of 20 taken back off: 119. Finding 376.
PROGRAMS["fwdborrow"] = (119, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	movss	ten(%rip), %xmm1
	movss	three(%rip), %xmm0
	movss	hundred(%rip), %xmm2	/* the register the spill will borrow */
	movss	twenty(%rip), %xmm6
	movss	eight(%rip), %xmm5
	xorl	%ecx, %ecx
site:
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, four bytes, 7.0 */
	vsubss	%xmm5, %xmm6, %xmm5	/* aliased passenger, 12.0 */
next:
	addl	$10, %ecx		/* a target */
	cltd
	cmpl	$20, %ecx
	jb	again
	leaq	after(%rip), %rax
	jmp	*%rax			/* indirect: nothing forward is provable */
after:
	addss	%xmm2, %xmm0
	addss	%xmm5, %xmm0
	addss	%xmm6, %xmm0
	cvttss2si %xmm0, %eax
	addl	%ecx, %eax
	subl	$40, %eax
	addq	$40, %rsp
	ret
again:
	jmp	next			/* rel8, from below the window */
	jmp	site			/* never run; a rel8 naming `site` from
					   below, so no window may reach back */
func_end:
	.p2align 4
three:	.float 3.0
eight:	.float 8.0
ten:	.float 10.0
twenty:	.float 20.0
hundred:	.float 100.0
""")


# **A 256-bit store held by a forward hammock.** The site is a target,
# a conditional jump before it, so no window reaches back; the next
# instruction is a target too, reached by a rel8 from below, so no unit
# window reaches forward. As at Starfield's `0x140f919ee`, the store of
# a register loaded at a loop's head. The load puts the upper half in
# its slot and the store must read it from there: 64 + 8 from the upper
# half, 1 from the lower, plus a loop count of 2 doubled. Finding 377.
PROGRAMS["unithammock"] = (77, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rcx
	xorl	%edx, %edx
	vmovups	(%rsi), %ymm2		/* the upper half goes to its slot */
	testl	%edx, %edx
	je	site			/* rel8: the site is a target */
site:
	vmovups	%ymm2, (%rcx)		/* four bytes */
next:
	addl	$1, %edx		/* a target */
	cltq
	cmpl	$2, %edx
	jb	again
	movl	16(%rcx), %eax		/* 64 */
	addl	28(%rcx), %eax		/* 8 */
	addl	(%rcx), %eax		/* 1 */
	addl	%edx, %eax
	addl	%edx, %eax
	addq	$136, %rsp
	ret
again:
	jmp	next			/* rel8, from below the window */
	jmp	site			/* never run; a rel8 naming `site` from
					   below, so no window may reach back */
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 64, 6, 7, 8
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A window that swallows an indirect call.** The site follows `call
# *%rax` and its next instruction is a target, reached by a rel8 from
# below, with a `jmp` too soon after it for a forward hammock's slot:
# Starfield's `0x1410e87b0`, a `vdivss` after `call *0x8(%rax)`. Only
# widening back over the call places it, so the call runs in the stub and
# returns there. The callee doubles 3 to 6, the site adds 4, and the loop
# runs twice: 10 + 2 + 65 = 77. Finding 378.
PROGRAMS["swallowicall"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	double(%rip), %rax
	movss	three(%rip), %xmm1
	movss	four(%rip), %xmm2
	xorl	%ecx, %ecx
	call	*%rax			/* two bytes; doubles xmm1 */
site:
	vaddss	%xmm2, %xmm1, %xmm0	/* four bytes, 10.0 */
next:
	incl	%ecx			/* a target */
	jmp	tail			/* closes a forward window too short */
tail:
	cmpl	$2, %ecx
	jb	again
	cvttss2si %xmm0, %eax
	addl	%ecx, %eax
	addl	$65, %eax
	addq	$40, %rsp
	ret
again:
	jmp	next			/* rel8, from below */
double:
	addss	%xmm1, %xmm1
	ret
func_end:
	.p2align 4
three:	.float 3.0
four:	.float 4.0
""")


# The entry `O`, the raiser `T`, the handler `H` that catches `T`'s code
# and unwinds to `resume`, state 0's action `D`, and the data `build_eh`'s
# import table fills. Finding 380.
EH_ENTRY = """
	.text
	.globl _start
_start:
	subq	$40, %rsp
O_prolog:
	vzeroupper
	leaq	T(%rip), %rax
	xorl	%ecx, %ecx
	call	F
	movl	$41, %eax		/* T returned, which it cannot */
	addq	$40, %rsp
	ret
resume:
	movl	$40, %eax
	cmpb	$1, marker(%rip)
	jne	1f
	movl	$77, %eax
1:	addq	$40, %rsp
	ret
O_end:

"""
EH_REST = """
T:
	subq	$40, %rsp
T_prolog:
	movl	$0xE0000001, %ecx
	movl	$1, %edx		/* EXCEPTION_NONCONTINUABLE */
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	call	*iat_raise(%rip)
	addq	$40, %rsp
	ret
T_end:

H:
	subq	$0x38, %rsp
H_prolog:
	testl	$0x66, 4(%rcx)		/* unwinding: carry on */
	jnz	H_pass
	cmpl	$0xE0000001, (%rcx)	/* only T's exception */
	jne	H_pass
	movq	%rcx, %r8		/* the record */
	movq	%rdx, %rcx		/* target frame: the entry's */
	leaq	resume(%rip), %rdx
	xorl	%r9d, %r9d
	leaq	context(%rip), %rax
	movq	%rax, 0x20(%rsp)
	movq	$0, 0x28(%rsp)
	call	*iat_unwind(%rip)
	int3
H_pass:
	movl	$1, %eax		/* ExceptionContinueSearch */
	addq	$0x38, %rsp
	ret
H_end:

D:					/* state 0's unwind action */
	movb	$1, marker(%rip)
	ret

fh4:
	jmp	*iat_fh4(%rip)
func_end:
	.p2align 4
context: .fill	0x4d0, 1, 0
marker:	.byte	0
	.p2align 3
iat_fh4: .quad	0, 0
iat_raise: .quad 0
iat_unwind: .quad 0, 0
"""


def eh_program(function):
	"""`ehstate`'s entry, raiser, handler and tables around `F`, the one
	function a fixture of this kind varies. `F` must label `F_prolog`,
	`F_end` and `state0`, where its state 0 begins."""
	return EH_ENTRY + function + EH_REST


# **A call in a stub, in a function `__CxxFrameHandler4` handles.** `F` is
# `swallowicall`'s shape, so the call runs in the stub and returns there.
# Its `FuncInfo4` says state 0 from the call's return address, `site`, and
# -1 before it, so the window opens in -1 and only the call's own entry in
# the stub's segment says 0. State 0's unwind action is `D`, which sets
# `marker`. The callee raises; `H`, the entry's own handler, catches that
# code alone -- the original still dies on its first VEX instruction --
# and unwinds, which passes `F` and runs `D` if and only if the handler
# finds state 0 at the stub's return address. 77 if it did, 40 if not, and not 29, which is what the
# illegal-instruction fault exits with. The tables are `build_eh`'s.
# Finding 380.
PROGRAMS["ehstate"] = (77, eh_program("""
F:
	subq	$40, %rsp
F_prolog:
	call	*%rax			/* two bytes; raises */
site:
state0:
	vaddss	%xmm2, %xmm1, %xmm0	/* four bytes */
next:
	incl	%ecx			/* a target */
	jmp	tail			/* closes a forward window too short */
tail:
	cmpl	$2, %ecx
	jb	again
	addq	$40, %rsp
	ret
again:
	jmp	next			/* rel8, from below */
F_end:
"""))


# **A call after a stub has given its stack back.** The `vmovss` is
# aliased, every volatile xmm is live, the home space is the function's
# and there is no TLS directory, so the site borrows sixteen bytes of
# stack; the window takes the `call` after it, which runs once the
# bracket has closed. The record that described the allocation ran to the
# stub's end, so wine unwound the call's frame sixteen bytes too deep and
# the exception never reached `H` -- `Starfield` has 18 such calls. 77 if
# the unwind arrives and finds state 0 at the call's return, 40 if it
# arrives in the wrong state, and no answer at all if it does not.
# Finding 381.
PROGRAMS["spillcall"] = (77, eh_program("""
F:
	subq	$40, %rsp
F_prolog:
	movq	%rcx, 0x8(%rsp)		/* the outgoing home space */
	movq	%rcx, 0x30(%rsp)	/* and the incoming one are in use */
	movq	%rcx, 0x38(%rsp)
	movq	%rcx, 0x40(%rsp)
	movq	%rcx, 0x48(%rsp)
	vmovss	%xmm0, %xmm1, %xmm0	/* aliased: borrows */
	call	*%rax			/* raises */
state0:
	addq	0x8(%rsp), %rcx
	addq	0x30(%rsp), %rcx
	addq	0x38(%rsp), %rcx
	addq	0x40(%rsp), %rcx
	addq	0x48(%rsp), %rcx
	addss	%xmm1, %xmm0		/* every volatile is read again */
	addss	%xmm2, %xmm0
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	addss	%xmm5, %xmm0
	addq	$40, %rsp
	ret
F_end:
"""))


# **A forward hammock holding a 256-bit passenger.** Two arms load `ymm0`
# and join at a 256-bit store, as at Starfield's `0x142baa477`: the second
# arm's load is a target after a `jmp`, so nothing reaches back, and the
# join is a target the first arm's short `jmp` reaches. The window takes
# the store as a span of its own behind its label. The second arm runs:
# 64 + 8 from the upper half, 1 from the lower, plus 4. Finding 379.
PROGRAMS["unitpassenger"] = (77, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rcx
	xorl	%edx, %edx
	testl	%edx, %edx
	je	site			/* taken */
	vmovups	32(%rsi), %ymm0		/* the other arm, never run */
	jmp	next			/* rel8: the join is a target */
site:
	vmovups	(%rsi), %ymm0		/* four bytes, a target */
next:
	vmovups	%ymm0, (%rcx)		/* four bytes, the join */
	movl	16(%rcx), %eax		/* 64 */
	addl	28(%rcx), %eax		/* 8 */
	addl	(%rcx), %eax		/* 1 */
	addl	$4, %eax
	addq	$136, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 64, 6, 7, 8
	.long 9, 9, 9, 9
	.long 9, 9, 9, 9
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **And one that would be left with nothing.** The window has its length with
# the store, and the `vmovmskps` behind that is four bytes with a branch
# target after it and somebody's window before: it faulted where it stood.
# So the window goes one further. 64, and 5 for the signs of lanes 0 and 2,
# and 8. Random program 30333. Finding 424.
PROGRAMS["unitstranded"] = (77, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	xorl	%edx, %edx
	testl	%edx, %edx
	je	site			/* taken */
	vmovups	32(%rsi), %ymm0		/* the other arm, never run */
	jmp	next			/* rel8: the join is a target */
site:
	vmovups	(%rsi), %ymm0		/* four bytes, a target */
next:
	vmovups	%ymm0, 32(%rsp)		/* six bytes, the join */
	vmovmskps %ymm0, %eax		/* four bytes, and a target after */
again:
	addl	$4, %edx
	cmpl	$8, %edx
	jb	again
	addl	%edx, %eax		/* 5 + 8 */
	addl	48(%rsp), %eax		/* 64 */
	addq	$136, %rsp
	ret
	.rept	40			/* no padding a rel8 could reach */
	movl	$1, %edx
	.endr
func_end:
	.p2align 5
source:	.long 0x80000001, 2, 0x80000003, 4
	.long 64, 6, 7, 8
	.long 9, 9, 9, 9
	.long 9, 9, 9, 9
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A load that clears an upper half, before an FMA rounded once.** ggml-cpu's
# 0x18010e740: the `vmovss` is four bytes at a loop's head, and the FMA after
# it, which calls a helper under `--fma=exact`, rides in no window. Both are
# done whole, in one. Then the same with `vmovsd` and `vmovq`. 72 and 84 come
# of the products, less 79, and a lane of %ymm1's upper half adds nothing.
# Finding 426.
PROGRAMS["loadfma"] = (77, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	vzeroupper
	leaq	source(%rip), %rbx
	leaq	16(%rbx), %r8
	vxorps	%xmm0, %xmm0, %xmm0
	vmovups	(%rbx), %ymm1
	movl	$4, %eax
	testl	%eax, %eax
	je	past			/* never: but %ymm1 may be whole there */
again:
	vmovss	(%rbx), %xmm1		/* four bytes, a target */
	vfmadd231ss (%r8), %xmm1, %xmm0	/* five */
	decl	%eax
	jne	again
past:
	vcvttss2si %xmm0, %ecx		/* 72 */
	vmovups	%ymm1, 32(%rsp)
	addl	52(%rsp), %ecx		/* 0, where source has 7 */
	vxorps	%xmm0, %xmm0, %xmm0
	leaq	double(%rip), %rsi
	vmovups	(%rbx), %ymm1
	movl	$2, %eax
	testl	%eax, %eax
	je	past2
again2:
	vmovsd	(%rsi), %xmm1		/* 3.0, its lower half 0 */
	vfmadd231sd 8(%rsi), %xmm1, %xmm0
	decl	%eax
	jne	again2
past2:
	vmovups	%ymm1, 32(%rsp)
	addl	52(%rsp), %ecx
	vmovups	(%rbx), %ymm1
	movl	$2, %eax
	testl	%eax, %eax
	je	past3
again3:
	vmovq	(%rsi), %xmm1		/* 3.0, its lower half 0 */
	vfmadd231sd 8(%rsi), %xmm1, %xmm0
	decl	%eax
	jne	again3
past3:
	vmovups	%ymm1, 32(%rsp)
	addl	52(%rsp), %ecx
	vcvttsd2si %xmm0, %eax		/* four times 3 * 7 */
	leal	-79(%rax,%rcx), %eax
	addq	$136, %rsp
	ret
	.rept	40			/* no padding a rel8 could reach */
	movl	$1, %edx
	.endr
func_end:
	.p2align 5
double:	.double 3.0, 7.0
	.long 0, 0, 0, 0
source:	.long 0x40000000, 2, 3, 4	/* 2.0 */
	.long 0x41100000, 7, 7, 8	/* 9.0 */
	.long 9, 9, 9, 9
	.long 9, 9, 9, 9
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **The same with no register to spare**, ggml-cpu's 0x1802bdc7e: the load
# and the passenger store each borrow sixteen bytes of stack for their
# block pointer, one after the other in the one stub, and the record spoke
# for the first alone. An exception in the second borrow would have been
# unwound sixteen bytes out; `verify` refused the image for it. Finding 403.
PROGRAMS["unitpassstack"] = (77, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rcx
	movl	$1, %eax		/* every volatile is read after the join */
	movl	$2, %r8d
	movl	$3, %r9d
	movl	$4, %r10d
	movl	$5, %r11d
	xorl	%edx, %edx
	testl	%edx, %edx
	je	site			/* taken */
	vmovups	32(%rsi), %ymm0		/* the other arm, never run */
	jmp	next			/* rel8: the join is a target */
site:
	vmovups	(%rsi), %ymm0		/* four bytes, a target */
next:
	vmovups	%ymm0, (%rcx)		/* four bytes, the join */
	addl	16(%rcx), %eax		/* 1 + 53 */
	addl	28(%rcx), %eax		/* 8 */
	addl	(%rcx), %eax		/* 1 */
	addl	%edx, %eax		/* 0 */
	addl	%r8d, %eax
	addl	%r9d, %eax
	addl	%r10d, %eax
	addl	%r11d, %eax		/* 14 more: 77 */
	addq	$136, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 53, 6, 7, 8
	.long 9, 9, 9, 9
	.long 9, 9, 9, 9
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A forward hammock offered beside a backward one.** The second arm of an
# if/else whose site is a branch target, so its own window is a backward
# hammock starting on the `jne` -- and the `vmaxss` above takes that `jne`
# into its window first. The site's window is then lost to an overlap, and
# the forward hammock holding the join is the only seat left. Starfield
# faulted at `0x1426aeac1`, exactly this. Finding 356.
#
# max(3, 20) = 20, plus 4 + 3 = 7 from the arm taken, plus 50.
PROGRAMS["fwdalt"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	movss	three(%rip), %xmm2
	movss	four(%rip), %xmm5
	movss	twenty(%rip), %xmm1
	movss	ten(%rip), %xmm3
	movl	$1, %ecx
	cmpl	$0, %ecx
	vmaxss	%xmm1, %xmm2, %xmm6	/* its window takes the jne */
	jne	site
	vmovaps	%xmm3, %xmm4		/* the arm not taken */
	jmp	next			/* rel8, the join */
site:
	vaddss	%xmm2, %xmm5, %xmm4	/* a target, four bytes, 7.0 */
next:
	cvttss2si %xmm4, %eax		/* a target */
	addl	$50, %eax
	cvttss2si %xmm6, %edx
	addl	%edx, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
four:	.float 4.0
ten:	.float 10.0
twenty:	.float 20.0
""")


# **A short site boxed in by two 256-bit neighbours.** Each `vextractf128`
# takes a window of its own, the `vaddps` between them can widen over
# neither, and so it had no window at all. The first neighbour's window ends
# exactly at it and carries it along. Starfield faulted at `0x142b076ac` and
# `0x142b47dd1`, both this shape. Finding 358.
#
# 10 + 5 from the upper half of the first, plus 20 from the second's, plus
# 42.
PROGRAMS["rider"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovups	low(%rip), %ymm3
	vmovups	high(%rip), %ymm7
	movss	ten(%rip), %xmm1
	vextractf128 $1, %ymm3, %xmm0	/* six bytes, a window of its own */
	vaddps	%xmm0, %xmm1, %xmm3	/* four bytes, 15.0 */
	vextractf128 $1, %ymm7, %xmm1	/* six bytes, 20.0 */
	cvttss2si %xmm3, %eax
	cvttss2si %xmm1, %edx
	addl	%edx, %eax
	addl	$42, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
low:	.float 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0
high:	.float 0.0, 0.0, 0.0, 0.0, 20.0, 0.0, 0.0, 0.0
ten:	.float 10.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A 128-bit compare against a RIP-relative constant, moved into a stub.**
# The destination is not the first source, so the lowering is
# `movaps %xmm0,%xmm3; cmpps $4,bound(%rip),%xmm3` and has to live in a
# stub, which moves the RIP operand. objdump prints the predicate in the
# mnemonic -- `vcmpneqps` -- so `lower_vex`, reading the operand text for
# a `$`, thought there was no immediate and wrote the new displacement
# over the last four bytes: the predicate became 0xfd and the operand
# pointed below the image. Starfield faulted on exactly this.
#
# {1,2,3,4} != {1,0,3,0} is lanes 1 and 3, a mask of 10 and 10 + 67 =
# 77. NLT -- what 0xfd reads as -- is all four lanes and 82.
# Finding 334.
PROGRAMS["cmpimm"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovups	source(%rip), %xmm0
	vcmpneqps bound(%rip), %xmm0, %xmm3
	vmovmskps %xmm3, %eax
	addl	$67, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
source:	.float 1.0, 2.0, 3.0, 4.0
bound:	.float 1.0, 0.0, 3.0, 0.0
""")



# An m128 operand eight bytes off alignment, which VEX reads and legacy SSE
# faults on: the game's `vmulps -0x8(%rax),%xmm2,%xmm1`, in the
# three-operand form a stub lowers and the two-operand form that was
# patched in place. 2 * 3 * 2 in lane 0, plus 65. Finding 341.
PROGRAMS["unaligned"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	block+8(%rip), %rax
	vmovups	source(%rip), %xmm2
	vmulps	(%rax), %xmm2, %xmm1
	vmulps	16(%rax), %xmm1, %xmm1
	vcvttss2si %xmm1, %eax
	addl	$65, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
source:	.float 2.0, 1.0, 1.0, 1.0
	.p2align 4
block:	.float 0.0, 0.0, 3.0, 1.0, 1.0, 1.0, 2.0, 1.0, 1.0, 1.0
""")


# The same operand at 256 bits: both halves eight bytes off alignment, the
# low through the unit's helper and the high through its second. 2 * 3 in
# the low half's lane 0 and 5 * 4 in the high half's, plus 51. Finding 341.
PROGRAMS["unaligned256"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	leaq	block+8(%rip), %rax
	vmovups	source(%rip), %ymm2
	vmulps	(%rax), %ymm2, %ymm1
	vextractf128 $1, %ymm1, %xmm3
	vcvttss2si %xmm1, %eax
	vcvttss2si %xmm3, %ecx
	addl	%ecx, %eax
	addl	$51, %eax
	vzeroupper
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.float 2.0, 1.0, 1.0, 1.0, 5.0, 1.0, 1.0, 1.0
	.p2align 4
block:	.float 0.0, 0.0, 3.0, 1.0, 1.0, 1.0, 4.0, 1.0, 1.0, 1.0, 1.0, 1.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A shift by a count in an xmm register**, both halves by the one count:
# `vpsrad %xmm2,%ymm3,%ymm4`, then the count in the destination itself,
# `vpsrad %xmm5,%ymm3,%ymm5`, where copying S into D first would destroy
# it. -64>>4 + 256>>4 + -64>>2 + 256>>2 = -4 + 16 - 16 + 64 = 60, and 17
# makes 77. A lost upper half scores 0 for its lane. Finding 388.
PROGRAMS["shiftreg"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovdqu	ints(%rip), %ymm3
	movl	$4, %eax
	movd	%eax, %xmm2
	vpsrad	%xmm2, %ymm3, %ymm4
	movl	$2, %eax
	movd	%eax, %xmm5
	vpsrad	%xmm5, %ymm3, %ymm5
	vextractf128 $1, %ymm4, %xmm0
	vextractf128 $1, %ymm5, %xmm1
	vmovd	%xmm4, %eax
	vmovd	%xmm0, %ecx
	addl	%ecx, %eax
	vmovd	%xmm5, %ecx
	addl	%ecx, %eax
	vmovd	%xmm1, %ecx
	addl	%ecx, %eax
	addl	$17, %eax
	vzeroupper
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
ints:	.long	-64, 1, 1, 1, 256, 1, 1, 1
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **An operation on memory alone, misaligned**: `vpabsd (%rax),%ymm1` with
# `%rax` 8 bytes off, which `loadop` lowered as `pabsd 0x10(%rax)` -- a
# fault on legacy SSE. |-3| + |-40| + 34 = 77. Finding 388.
PROGRAMS["loadopmem"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	leaq	ints+8(%rip), %rax
	vpabsd	(%rax), %ymm1
	vextractf128 $1, %ymm1, %xmm2
	vmovd	%xmm1, %eax
	vmovd	%xmm2, %ecx
	addl	%ecx, %eax
	addl	$34, %eax
	vzeroupper
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
ints:	.long	0, 0, -3, 1, 1, 1, -40, 1, 1, 1, 1, 1
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **`unaligned256` with one register to spare.** xmm0, xmm3 and xmm4 are
# live across the site, so the upper half has its helper and no second
# one to load the misaligned operand through, and `parked_high` parks it
# in the destination's slot instead: `mulps 0x10(%rax)` there faults, as
# `unaligned256`'s 5 showed. 2*3 + 5*4 + 51 = 77. Finding 341.
PROGRAMS["unalignedpark"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	xorps	%xmm0, %xmm0
	xorps	%xmm3, %xmm3
	xorps	%xmm4, %xmm4
	leaq	block+8(%rip), %rax
	vmovups	source(%rip), %ymm2
	vmulps	(%rax), %ymm2, %ymm1
	vextractf128 $1, %ymm1, %xmm5
	vcvttss2si %xmm1, %eax
	vcvttss2si %xmm5, %ecx
	addl	%ecx, %eax
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	cvttss2si %xmm0, %edx
	addl	%edx, %eax
	addl	$51, %eax
	vzeroupper
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.float 2.0, 1.0, 1.0, 1.0, 5.0, 1.0, 1.0, 1.0
	.p2align 4
block:	.float 0.0, 0.0, 3.0, 1.0, 1.0, 1.0, 4.0, 1.0, 1.0, 1.0, 1.0, 1.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **And with the destination its own source**, `op mem,D,D`: the `lane`
# shape, where no slot is dead to park in, so the window's spare slot is
# the park. 260 of EOSSDK-Win64-Shipping.dll's 304 program-data hazards
# were this shape or `lanemem`'s. Finding 341.
PROGRAMS["unalignedlane"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	xorps	%xmm0, %xmm0
	xorps	%xmm3, %xmm3
	xorps	%xmm4, %xmm4
	leaq	block+8(%rip), %rax
	vmovups	source(%rip), %ymm2
	vmulps	(%rax), %ymm2, %ymm2
	vextractf128 $1, %ymm2, %xmm5
	vcvttss2si %xmm2, %eax
	vcvttss2si %xmm5, %ecx
	addl	%ecx, %eax
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	cvttss2si %xmm0, %edx
	addl	%edx, %eax
	addl	$51, %eax
	vzeroupper
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.float 2.0, 1.0, 1.0, 1.0, 5.0, 1.0, 1.0, 1.0
	.p2align 4
block:	.float 0.0, 0.0, 3.0, 1.0, 1.0, 1.0, 4.0, 1.0, 1.0, 1.0, 1.0, 1.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **The default FMA with a misaligned operand and one free register.**
# `vfmadd231ps mem,S,D` lowers to a multiply and an add per half, and its
# `mulps mem` faults where `mem` is not 16-byte aligned; with one helper
# the operand is parked in the window's spare slot. 2*3+1 + 5*4+1 + 49 =
# 77. Finding 341.
PROGRAMS["unalignedfma"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	xorps	%xmm0, %xmm0
	xorps	%xmm3, %xmm3
	xorps	%xmm4, %xmm4
	leaq	block+8(%rip), %rax
	vmovups	source(%rip), %ymm2
	vmovups	ones(%rip), %ymm1
	vfmadd231ps (%rax), %ymm2, %ymm1
	vextractf128 $1, %ymm1, %xmm5
	vcvttss2si %xmm1, %eax
	vcvttss2si %xmm5, %ecx
	addl	%ecx, %eax
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	cvttss2si %xmm0, %edx
	addl	%edx, %eax
	addl	$49, %eax
	vzeroupper
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.float 2.0, 1.0, 1.0, 1.0, 5.0, 1.0, 1.0, 1.0
ones:	.float 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0
	.p2align 4
block:	.float 0.0, 0.0, 3.0, 1.0, 1.0, 1.0, 4.0, 1.0, 1.0, 1.0, 1.0, 1.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **The negated form, the same way**: `vfnmadd231ps mem,S,D` is `D - S*mem`,
# and with one helper its factor is parked in the product slot before the
# product overwrites it. 1 - 2*3 + 1 - 5*4 + 101 = 77. Finding 388.
PROGRAMS["unalignedfnm"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	xorps	%xmm0, %xmm0
	xorps	%xmm3, %xmm3
	xorps	%xmm4, %xmm4
	leaq	block+8(%rip), %rax
	vmovups	source(%rip), %ymm2
	vmovups	ones(%rip), %ymm1
	vfnmadd231ps (%rax), %ymm2, %ymm1
	vextractf128 $1, %ymm1, %xmm5
	vcvttss2si %xmm1, %eax
	vcvttss2si %xmm5, %ecx
	addl	%ecx, %eax
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	cvttss2si %xmm0, %edx
	addl	%edx, %eax
	addl	$101, %eax
	vzeroupper
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.float 2.0, 1.0, 1.0, 1.0, 5.0, 1.0, 1.0, 1.0
ones:	.float 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0
	.p2align 4
block:	.float 0.0, 0.0, 3.0, 1.0, 1.0, 1.0, 4.0, 1.0, 1.0, 1.0, 1.0, 1.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# 9. A zero store with a conditional branch between it and the zeroing, and
# the branch not taken. Walking back over a `jcc` is sound -- reaching the
# store by falling through one means it was not taken on this execution --
# but the scan used to stop at any control transfer in either direction.
#
# Refused, the store stays VEX and the program dies of an illegal
# instruction rather than returning 111.
PROGRAMS["fallthrough"] = (111, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	movq	%rsp, %rdi
	movl	$0x5a5a5aa5, 16(%rdi)
	movl	$0x5a5a5aa5, 20(%rdi)
	movl	$0x5a5a5aa5, 24(%rdi)
	movl	$0x5a5a5aa5, 28(%rdi)
	vpxor	%xmm0, %xmm0, %xmm0
	xorl	%ecx, %ecx
	testl	%ecx, %ecx
	jne	other			/* not taken, and walked back over */
	vmovups	%ymm0, (%rdi)		/* the zero store */
	movl	16(%rdi), %eax		/* upper half, which must be zero */
	addl	$111, %eax
	addq	$72, %rsp
	ret
other:
	movl	$1, %eax
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
""")



# 10. A zero store with an instruction between it and the zeroing that READS
# the register. A read cannot have changed the value, so the walk goes past
# it -- but "the nearest mention decides" used to stop there.
#
# Refused, the store stays VEX and the program dies of an illegal
# instruction rather than returning 123.
PROGRAMS["pastread"] = (123, """
	.text
	.globl _start
_start:
	subq	$88, %rsp
	vzeroupper
	movq	%rsp, %rdi
	movl	$0x5a5a5aa5, 16(%rdi)
	movl	$0x5a5a5aa5, 20(%rdi)
	movl	$0x5a5a5aa5, 24(%rdi)
	movl	$0x5a5a5aa5, 28(%rdi)
	vpxor	%xmm0, %xmm0, %xmm0
	vmovups	%xmm0, 32(%rdi)		/* reads xmm0, writes memory */
	vmovups	%ymm0, (%rdi)		/* the zero store, past that read */
	movl	16(%rdi), %eax		/* upper half, which must be zero */
	orl	32(%rdi), %eax
	addl	$123, %eax
	addq	$88, %rsp
	ret
func_end:
	.p2align 5
""")



# 11. A four-byte site whose window widens forward over a neighbour that
# needs a scratch of its own. The swallowed `vsubss` has dst == src2, the
# Finding 25 shape, so lowering it takes a register to preserve src2 in --
# and nothing was asking for one, so the whole window was refused.
#
# Refused, both instructions stay VEX and the program dies of an illegal
# instruction rather than returning 20.
PROGRAMS["swallowed"] = (20, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	ten(%rip), %xmm1
	vmovss	three(%rip), %xmm0
	vaddss	%xmm0, %xmm1, %xmm2	/* the site: four bytes, 10 + 3 = 13 */
	vsubss	%xmm0, %xmm1, %xmm0	/* swallowed, dst == src2: 10 - 3 = 7 */
	vaddss	%xmm2, %xmm0, %xmm3	/* 7 + 13 = 20 */
	vcvttss2si %xmm3, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
""")



# 12. A site with no dead register anywhere, for comparing the ways a stub
# can get one. The indirect jump is what makes the liveness scan give up:
# it cannot be followed, so nothing forward is provable, and a function
# containing one is disqualified from the whole-function fallback too.
#
# `%xmm2` is the register `spill_register` will borrow, and it is loaded
# before the site and read after it -- so a save or restore that does not
# round-trip returns something other than 107. Under `--spill=none` the site
# is refused, stays VEX, and the program dies at 29.
#
# Not in PE_NAMES: `make check-pe` runs the default rewriter, which refuses
# this by design. `make check-spill` is where it belongs.
PROGRAMS["spill"] = (107, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	ten(%rip), %xmm1
	vmovss	three(%rip), %xmm0
	vmovss	hundred(%rip), %xmm2	/* the register the spill will borrow */
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, and no register is dead */
	leaq	after(%rip), %rax
	jmp	*%rax			/* indirect: nothing forward is provable */
after:
	vaddss	%xmm2, %xmm0, %xmm0	/* 7 + 100, only if xmm2 came back */
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
hundred:	.float 100.0
""")



# 13 and 14. Can an exception be dispatched from inside a stub?
#
# `scratch.py` rejects spilling because a stub has no `.pdata`, so
# `RtlVirtualUnwind` treats it as a leaf and reads the frame from an `rsp`
# the spill has moved. That reasoning has a hole worth testing: a stub is
# entered by a JUMP, so `[rsp]` was never a return address, and the unwind is
# wrong whether or not anything moved it.
#
# Both programs fault deliberately and both register a handler through
# `.pdata` -- which is how a PE with no imports and no CRT gets SEH at all,
# the dispatcher finding the handler in the unwind info rather than through
# anything registered at run time. The handler points `CONTEXT.Rip` at
# `recover` and `CONTEXT.Rsp` at the establisher frame, so a dispatch that
# reaches it returns 42.
#
# `unwind` faults on a plain `mov` that no rewriting touches: the control.
# `unwindstub` faults on the lowered `addss` inside a stub. If the two
# disagree, the stub is the reason.
# Three outcomes rather than two, because "the handler ran" and "the frame it
# was given was right" are different claims and the second is the one a spill
# puts at risk. `_start` records its own post-prologue `rsp`, the handler
# compares that against the establisher frame the unwinder computed, and
# resumption always uses the recorded value -- so an answer comes back either
# way and says which.
#
#   42  the handler ran and the establisher frame was correct
#   99  the handler ran and the frame was wrong
#    5  the handler was never reached at all
_UNWIND_TAIL = """
recover:
	movl	verdict(%rip), %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
handler:
	/* rcx record, rdx establisher frame, r8 context, r9 dispatcher */
	leaq	recover(%rip), %rax
	movq	%rax, 0xf8(%r8)		/* CONTEXT.Rip */
	movq	frame(%rip), %rax
	movq	%rax, 0x98(%r8)		/* CONTEXT.Rsp, from the recorded value */
	movl	$99, %eax
	movl	$42, %ecx
	cmpq	frame(%rip), %rdx	/* did the unwinder agree? */
	cmovel	%ecx, %eax
	movl	%eax, verdict(%rip)
	xorl	%eax, %eax		/* ExceptionContinueExecution */
	ret
	.p2align 4
frame:	.quad 0
verdict:	.long 0
ten:	.float 10.0
"""

PROGRAMS["unwind"] = (42, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	movq	%rsp, frame(%rip)
	vzeroupper
	vmovss	ten(%rip), %xmm1
	xorl	%eax, %eax
	movl	(%rax), %ecx		/* faults, and nothing rewrites it */
	movl	$7, %eax
	addq	$40, %rsp
	ret
""" + _UNWIND_TAIL)

PROGRAMS["unwindstub"] = (42, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	movq	%rsp, frame(%rip)
	vzeroupper
	vmovss	ten(%rip), %xmm1
	xorl	%eax, %eax
	vaddss	(%rax), %xmm1, %xmm0	/* faults INSIDE the stub */
	nop
	movl	$7, %eax
	addq	$40, %rsp
	ret
""" + _UNWIND_TAIL)



# **The same in a function that keeps its frame in a register**, having moved
# %rsp by an amount only the run knows, as `alloca` does. The record says
# `framed` and %rbp, and what a handler is told is the frame then has to be
# %rbp and not %rsp, in a stub too. Finding 427.
PROGRAMS["unwindframe"] = (42, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	movq	%rsp, %rbp
framed:
	movq	%rsp, frame(%rip)
	vzeroupper
	vmovss	ten(%rip), %xmm1
	xorl	%eax, %eax
	subq	$64, %rsp
	vaddss	(%rax), %xmm1, %xmm0	/* faults INSIDE the stub */
	nop
	movl	$7, %eax
	addq	$104, %rsp
	ret
""" + _UNWIND_TAIL)


# 15. A fault inside a stub that has MOVED RSP, which is the case the unwind
# data has to describe rather than merely be present for.
#
# The FMA needs a scratch and no register is dead -- the indirect jump sees
# to that -- so under `--spill=stack` the stub allocates sixteen bytes. It
# then faults on its own memory operand, in the middle of that allocation.
#
# **It answers 99, and that is the finding.** The handler is reached -- the
# chain does its job -- but the establisher frame is sixteen bytes out,
# because the chained fragment's own `UWOP_ALLOC_SMALL` is not applied.
# Measured at exactly -16, and unchaining to get the code applied loses the
# handler instead. Finding 49: a stub that moves `rsp` cannot be described,
# which is why `--spill=none` is the default on evidence rather than caution.
PROGRAMS["unwindspill"] = (99, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	movq	%rsp, frame(%rip)
	vzeroupper
	vmovss	ten(%rip), %xmm1
	vmovss	ten(%rip), %xmm2	/* a register worth borrowing */
	xorl	%eax, %eax
	vfmadd213ss (%rax), %xmm1, %xmm0	/* needs a scratch, and faults */
	leaq	skip(%rip), %rcx
	jmp	*%rcx			/* indirect: nothing is provably dead */
skip:
	movl	$7, %eax
	addq	$40, %rsp
	ret
""" + _UNWIND_TAIL)



# 16. A 256-bit copy with instructions between the load and the store, which
# is what Finding 39 refused and Finding 50 takes by holding the upper half
# in a second register.
#
# The instructions in between are the point. They compute the destination
# address, so they cannot be moved after the store and they cannot be moved
# before the load -- which is exactly why interleaving the four moves does
# not work and why the register does. Reading back offset 16 proves the
# upper half made the trip.
PROGRAMS["gapped"] = (64, """
	.text
	.globl _start
_start:
	subq	$104, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	vmovups	(%rsi), %ymm0		/* the load ... */
	movq	%rsp, %rdi
	addq	$8, %rdi
	subq	$8, %rdi		/* ... a gap that decides where ... */
	vmovups	%ymm0, (%rdi)		/* ... the store goes */
	movl	16(%rdi), %eax		/* upper half of the copy: 64 */
	addq	$104, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 64, 6, 7, 8
""")



# 17. Two 256-bit copies interleaved -- load, load, store, store -- which is
# what MSVC emits for a block bigger than 32 bytes and what a single-pair
# span cannot take: the second load sits inside the first pair's span, is
# itself 256-bit, and will not move.
#
# Each copy gets a helper of its own, and both upper halves are read back so
# that a shared or transposed helper shows up as a wrong number rather than
# as nothing.
PROGRAMS["interleaved"] = (77, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm0		/* two copies, interleaved */
	vmovups	32(%rsi), %ymm1
	vmovups	%ymm0, (%rdi)
	vmovups	%ymm1, 32(%rdi)
	movl	16(%rdi), %eax		/* upper half of the first: 33 */
	addl	48(%rdi), %eax		/* upper half of the second: 44 */
	addl	(%rdi), %eax		/* and both LOW halves, which a shared */
	addl	32(%rdi), %eax		/* helper silently loses: 1 + 9 */
	subl	$10, %eax
	addq	$136, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 33, 6, 7, 8
	.long 9, 10, 11, 12
	.long 44, 14, 15, 16
""")



# 18. The variable-control vpermilps, inlined rather than called.
#
# The last lowering with no executable case, and the reason is structural:
# it reads its permute constants from the stub section's pool through a
# RIP-relative displacement, so tool/lowering_cases.py cannot generate it --
# that generator emits `.byte` and cannot know where the assembler will put
# them. A whole PE can, because the rewriter lays the pool down itself.
#
# make check-permil is exhaustive over all 256 controls and tests
# src/permil.c, the reference implementation. This tests the bytes the
# rewriter actually emits, which is a different claim.
#
# Only bits [1:0] of each control element are read, so {3,2,1,0} reverses
# the vector and lane 0 comes back holding what lane 3 held.
PROGRAMS["permilps"] = (88, """
	.text
	.globl _start
_start:
	subq	$56, %rsp
	vzeroupper
	vmovups	source(%rip), %xmm2
	vmovups	control(%rip), %xmm1
	vpermilps %xmm1, %xmm2, %xmm0	/* control, data, dst */
	vmovups	%xmm0, (%rsp)
	movl	(%rsp), %eax		/* lane 0 = source[3] = 88 */
	addq	$56, %rsp
	ret
func_end:
	.p2align 4
source:	.long 1, 2, 3, 88
control:	.long 3, 2, 1, 0
""")



# 19. One source copied to TWO destinations, which stores the same ymm twice.
#
# The second store reads an upper half the first store did not consume, so
# closing the run on the first store refused the whole thing -- 1,019 pairs
# in Starfield. A register stays tracked across as many stores as follow,
# and both upper halves are read back so that losing either shows.
PROGRAMS["twostore"] = (90, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm0		/* one load ... */
	vmovups	%ymm0, (%rdi)		/* ... and two stores */
	vmovups	%ymm0, 64(%rdi)
	movl	16(%rdi), %eax		/* upper half of the first: 45 */
	addl	80(%rdi), %eax		/* upper half of the second: 45 */
	addq	$136, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 45, 6, 7, 8
""")



# 27. A four-byte Class C site with a CONDITIONAL branch before it and that
# branch's target immediately after it -- the shape of 304 refused sites, and
# of 0x14004d456 where Starfield stopped.
#
# Forward widening is refused because the next instruction is branched to:
# swallowing it would leave the `je` landing inside the five-byte jump that
# replaced it. Backward widening was refused too, because the previous
# instruction transfers control -- but a CONDITIONAL branch is the one
# transfer that falls through into the site, which is exactly what makes the
# window sound. Its target lies outside the window, so nothing is relocated;
# the branch is re-emitted as `0f 8x rel32` inside the stub.
#
# %xmm0 is poisoned with 100.0 first, so a branch re-aimed wrongly -- taken
# when it should fall through -- returns 10000 rather than something near 27.
PROGRAMS["condbefore"] = (27, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	hundred(%rip), %xmm0	/* poison */
	vmovss	nine(%rip), %xmm1
	vmovss	three(%rip), %xmm3
	xorl	%ecx, %ecx
	cmpl	$1, %ecx		/* 0 != 1, so the branch is NOT taken */
	je	skip			/* two bytes, and falls through to the site */
	vdivss	%xmm3, %xmm1, %xmm0	/* four bytes, dst != src1: 9/3 = 3 */
skip:
	vmulss	%xmm0, %xmm0, %xmm0	/* 3 * 3 = 9, the branch target */
	vmulss	%xmm3, %xmm0, %xmm0	/* 9 * 3 = 27 */
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
nine:	.float 9.0
three:	.float 3.0
hundred:	.float 100.0
""")



# 26. A four-byte Class C site with an unconditional `jmp` immediately after
# it, which is what 367 of the 427 refused sites look like.
#
# The site needs seven bytes as SSE and has four, so it must widen -- and the
# only neighbour is a jump, which the collector refused to swallow because a
# relative displacement cannot be MOVED. It can be re-aimed: `jmp rel8`
# becomes `jmp rel32` at the same absolute target, and a stub containing an
# unconditional jump simply never reaches its trailing jump home.
#
# The jump is TAKEN at run time, so a displacement re-aimed wrongly does not
# compute a wrong number -- it lands somewhere else entirely. `far` is placed
# past a `ud2` that must never execute, so a jump landing short traps rather
# than falling through to the answer by luck.
# **The site must be boxed in on BOTH sides**, or the test proves nothing.
# Forward widening is what this rule enables, but when it is refused the
# collector widens BACKWARDS instead -- and the first version of this program
# had an ordinary `vmovss` in front, so the site was lowered either way and
# the program returned 81 with the rule reverted. The real site at
# 0x14004d240 has a `je` above it and a `jmp` below it, which is why it is
# refused, so the `jne` here is load-bearing rather than scenery.
PROGRAMS["swallowjmp"] = (81, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	nine(%rip), %xmm1
	vmovss	three(%rip), %xmm3
	xorl	%ecx, %ecx
	testl	%ecx, %ecx
	jne	wrong			/* not taken, and blocks widening backwards */
	vdivss	%xmm3, %xmm1, %xmm5	/* four bytes, dst != src1: 9/3 = 3 */
	jmp	far			/* two bytes, and the only padding left */
	ud2				/* must never execute */
wrong:
	movl	$1, %eax
	addq	$40, %rsp
	ret
far:
	vmulss	%xmm5, %xmm5, %xmm0	/* 3 * 3 = 9 */
	vmulss	%xmm5, %xmm0, %xmm0	/* 9 * 3 = 27 */
	vmulss	%xmm3, %xmm0, %xmm0	/* 27 * 3 = 81 */
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
nine:	.float 9.0
three:	.float 3.0
""")



# 25. The store AFTER a loop head, whose backward walk must cross it.
#
# Finding 83 taught the scan that a loop head keeps its zero, and gained
# nothing: the second store in the body walks back, meets the head -- a
# branch target -- and refuses on the older rule. Finding 84 recurses there,
# because a branch target is only opaque if the value at it is, and the head
# has just been proved zero.
#
# This is the shape Starfield stops on at 0x14186e921, minus the widths. Both
# stores must land, over two iterations, so a lowering that takes the head
# and refuses the body leaves poison at offset 48 and never returns 33.
PROGRAMS["zerochain"] = (33, """
	.text
	.globl _start
_start:
	subq	$200, %rsp
	movq	%rsp, %rax
	movl	$0xa5a5a5a5, 16(%rax)	/* poison every upper half */
	movl	$0xa5a5a5a5, 48(%rax)
	movl	$0xa5a5a5a5, 80(%rax)
	movl	$0xa5a5a5a5, 112(%rax)
	movl	$33, 128(%rax)		/* the answer, past the cleared range */
	vzeroupper
	movq	$2, %rdx
	vpxor	%xmm0, %xmm0, %xmm0
loop:
	vmovups	%ymm0, (%rax)		/* the head: Finding 83 */
	vmovups	%ymm0, 0x20(%rax)	/* the body: needs Finding 84 */
	leaq	0x40(%rax), %rax
	subq	$1, %rdx
	jne	loop
	movq	%rsp, %rax
	movl	16(%rax), %ecx
	addl	48(%rax), %ecx
	addl	80(%rax), %ecx
	addl	112(%rax), %ecx
	addl	128(%rax), %ecx
	movl	%ecx, %eax
	addq	$200, %rsp
	ret
func_end:
""")



# 24. A memset loop whose HEAD is the zero store, which Finding 82 refused
# and Finding 83 takes back.
#
# The store is a branch target -- its own back edge -- so another path
# reaches it without passing the `vpxor`. That path is the previous
# iteration, and the body writes nothing to ymm0, so the register is still
# zero when it arrives. The induction needs every premise: only the head is
# entered, no call, no write to the register anywhere in the body.
#
# 64 bytes are cleared over two iterations from a poisoned buffer, so a
# lowering that runs once, or writes the wrong half, leaves poison behind and
# returns something far from 44.
PROGRAMS["loophead"] = (44, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	movq	%rsp, %rax
	movl	$0xa5a5a5a5, 16(%rax)	/* poison the first upper half */
	movl	$0xa5a5a5a5, 48(%rax)	/* and the second */
	movl	$44, 96(%rax)		/* the answer, past the cleared range */
	vzeroupper
	movq	$2, %rdx
	vpxor	%xmm0, %xmm0, %xmm0
loop:
	vmovups	%ymm0, (%rax)		/* the head, and a branch target */
	leaq	32(%rax), %rax
	subq	$1, %rdx
	jne	loop
	movq	%rsp, %rax
	movl	16(%rax), %ecx		/* both upper halves must be zero */
	addl	48(%rax), %ecx
	addl	96(%rax), %ecx		/* plus 44 */
	movl	%ecx, %eax
	addq	$136, %rsp
	ret
func_end:
""")



# 23. Three consecutive 256-bit zero stores with no displacement, which is
# what clearing a structure looks like and what Starfield stopped on.
#
# Each encodes in FOUR bytes and a detour needs five, so each has to widen
# its window over a neighbour -- and the neighbour is another zero store that
# wanted the same padding. The first wins, the second's window overlaps a
# committed one and is skipped, and so on. Taken as one window the group is
# already long enough and nothing has to widen.
#
# The addressing is deliberately bare: `(%rax)` rather than `0x20(%rax)`,
# because a displacement makes the instruction five bytes and the whole
# difficulty disappears. %rax is stepped between them instead, which is also
# what the real code does.
#
# 96 bytes are cleared and one poisoned dword read back, so a store landing
# at the wrong offset returns the poison rather than 88.
PROGRAMS["zerorun"] = (88, """
	.text
	.globl _start
_start:
	subq	$168, %rsp
	vzeroupper
	movq	%rsp, %rax
	movl	$0xa5a5a5a5, 32(%rax)	/* poison inside the cleared range */
	movl	$88, 128(%rax)		/* the answer, outside it */
	vpxor	%xmm0, %xmm0, %xmm0
	vmovups	%ymm0, (%rax)		/* four bytes, and the only thing */
	vmovups	%ymm0, 0x20(%rax)	/* it can widen over is another */
	vmovups	%ymm0, 0x40(%rax)	/* 256-bit store, which cannot move */
	movq	%rsp, %rax
	movl	32(%rax), %ecx		/* must be zero, not the poison */
	addl	128(%rax), %ecx		/* plus 88 */
	movl	%ecx, %eax
	addq	$168, %rsp
	ret
func_end:
""")



# 22. A copy pair, a VEX.128 write to the SAME register's low half, and a
# 256-bit store of it afterwards.
#
# The store reads the register, so `upper_half_read_later` refuses the pair --
# unless it notices the `vpxor` in between. That instruction zeroes bits
# [255:128] of %ymm0 as architecture, so the upper half the pair leaves stale
# is dead from there and nothing downstream can observe it. The scan matched
# the `%ymm` spelling only and read `%xmm0` as an unrelated register.
#
# The second store must therefore land as 32 bytes of ZERO while the first
# lands as the copy, and the program adds one to the other: 77 + 0. A pair
# lowering that leaked its stale upper half into the second store would return
# something far from 77 rather than something adjacent to it.
PROGRAMS["lowwrite"] = (77, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm0		/* the pair ... */
	vmovups	%ymm0, (%rdi)
	vpxor	%xmm0, %xmm0, %xmm0	/* ... killed by a VEX.128 write ... */
	vmovups	%ymm0, 64(%rdi)		/* ... and read after it: zero */
	movl	16(%rdi), %eax		/* upper half of the copy: 77 */
	addl	80(%rdi), %eax		/* upper half of the zero store: 0 */
	addq	$136, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 77, 6, 7, 8
""")



# 21. A copy pair whose upper half outlives a LOOP that never touches it.
#
# `upper_half_read_later` walks forward from the store, meets the `jne`, and
# recurses into both edges. Down the taken edge it comes back round to that
# same `jne` -- a position already in `visiting`. It used to answer "read"
# there and refuse the pair; Finding 78 answers "dead", because coming back
# means every instruction on the cycle was examined and none of them read the
# register.
#
# **The loop body must not mention the ymm, or this tests nothing.** A loop
# that reloads it would end the walk at a full overwrite, which is a different
# rule and one that already worked -- the walk would never reach the back edge
# at all. `spin` therefore touches only %ecx.
#
# Without the rule the pair is refused, the VEX survives, and a Westmere dies
# at 29; with it the program returns the upper half of the copy, 66.
PROGRAMS["loopcopy"] = (66, """
	.text
	.globl _start
_start:
	subq	$104, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm0		/* the pair ... */
	vmovups	%ymm0, (%rdi)
	movl	$3, %ecx		/* ... and a loop after it that */
spin:					/* touches no ymm at all, so the */
	decl	%ecx			/* walk reaches the back edge */
	jne	spin
	movl	16(%rdi), %eax		/* upper half of the copy: 66 */
	addq	$104, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 66, 6, 7, 8
""")



# 20. The same starved site, in a function that CALLS something -- which is
# what reserves the 32 bytes of callee home space at the bottom of its frame.
#
# `--spill=home` writes the borrowed register there and reads it back, moving
# nothing and needing no register to address it. `%xmm2` is loaded before the
# site and read after, so a save or restore that does not round-trip returns
# something other than 107; under `--spill=none` the site is refused and the
# program dies at 29.
#
# The `call` is not decoration. Without it the function is a leaf, no home
# space exists, and the collector refuses -- which is the case the plain
# `spill` program covers.
PROGRAMS["homespill"] = (107, """
	.text
	.globl _start
_start:
	subq	$40, %rsp		/* 32 of home space, and alignment */
	vzeroupper
	call	helper			/* makes the home space real */
	vmovss	ten(%rip), %xmm1
	vmovss	three(%rip), %xmm0
	vmovss	hundred(%rip), %xmm2	/* the register the spill will borrow */
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, and no register is dead */
	leaq	after(%rip), %rax
	jmp	*%rax			/* indirect: nothing forward is provable */
after:
	vaddss	%xmm2, %xmm0, %xmm0	/* 7 + 100, only if xmm2 came back */
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
helper:
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
hundred:	.float 100.0
""")


# 23. A copy of `rsp` that never reaches the home space -- the MSVC prologue
# idiom, and the shape the blanket refusal was written against.
#
# `movq %rsp,%r10` at entry makes a pointer to the frame, which is what
# Findings 72 and 73 refused any function for. Here it addresses a local at
# `entry-0x40`, while the callee home space this function reserves sits at
# `entry-0x68` through `entry-0x49` -- a different region, and the whole
# point of `copy_reaches_home`. The local is written before the site and read
# after it, so a borrow that landed in the wrong place returns 29 rather
# than faulting.
#
# The frame must be declared in FRAMES or the unwind codes claim zero, the
# analysis puts the home space at `entry+0`, and the test passes without
# testing the arithmetic.
#
# Under `--rsp=blanket` the function cannot lend, the aliased site is
# refused, and the surviving VEX faults on a CPU without AVX -- which is the
# A/B this program exists for.
PROGRAMS["rspcopy"] = (107, """
	.text
	.globl _start
_start:
	vzeroupper
	movq	%rsp, %r10		/* the copy the blanket rule refused */
	subq	$104, %rsp		/* 32 of home space, and locals */
	call	helper			/* makes the home space real */
	movq	$55, -0x40(%r10)	/* a local, well clear of the region */
	vmovss	ten(%rip), %xmm1
	vmovss	three(%rip), %xmm0
	vmovss	hundred(%rip), %xmm2	/* the register the spill will borrow */
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, and no register is dead */
	leaq	after(%rip), %rcx
	jmp	*%rcx			/* indirect: nothing forward is provable */
after:
	vaddss	%xmm2, %xmm0, %xmm0	/* 7 + 100, only if xmm2 came back */
	vcvttss2si %xmm0, %eax
	cmpq	$55, -0x40(%r10)	/* and the local must be untouched */
	je	done
	movl	$29, %eax
done:
	addq	$104, %rsp
	ret
helper:
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
hundred:	.float 100.0
""")

# The prologue allocation each program really makes, where a test depends on
# the unwind codes saying so. Everything absent here declares nothing, which
# is what every program before this one did.
# **A declared frame is what makes the depth walk possible, not just the
# home-space arithmetic.** `rsp_depths` resets to the body depth after every
# terminator and refuses a branch taken anywhere else, so a sample whose
# unwind codes claim a frame of zero has its `jmp` refused at -40 and the
# borrow it exists to test never happens.
FRAMES = {"rspcopy": 104, "shadowspill": 40, "regionlive": 40,
          "regioncarry": 72, "swallowcall": 40, "condswallow": 40,
          "regionread": 40, "tlsspill": 40, "spanblock": 72,
          "dataisland": 40, "repairdrop": 40, "conservative": 40, "switchtable": 40, "laneregadd": 40, "crossregion": 40, "laneswap": 40, "lanemem": 40, "bcast": 40, "permmem": 40, "permil": 40, "onegpr": 40, "implicitgpr": 40, "nogpr": 56, "noxmm": 56, "ripstore": 56, "runborrow": 56, "regmove": 56, "nonvol": 72, "nonvolbad": 72, "savedstash": 72, "unwindsave": 72, "memsrc": 56}

# **Samples whose prologue saves a non-volatile xmm**, as `(register,
# offset from rsp)`. The sample must really do the save in its code AND
# carry a `prologue_end` label, because the unwind codes below are a claim
# about the instructions rather than a decoration. Finding 255.
SAVES = {"nonvol": ((6, 0x20), (7, 0x30)),
         "unwindsave": ((6, 0x20), (7, 0x30)),
         "savedstash": ((6, 0x20), (7, 0x30))}

# Samples whose `.text` is mapped without IMAGE_SCN_MEM_WRITE, so that a
# constant in it is one. See `build`.
READONLY = {"constant", "constloop"}

# Samples that carry an `.rdata` section holding a table of RVAs, one per
# symbol named here in order. The table is the program's statement that
# those addresses are entered, and the only one: a fixture testing a leaf
# reached through such a table must not also name it any other way.
# Finding 371.
RVA_TABLES = {"rvatable": ("_start", "leaf") * 4}


# 24. A 256-bit load and store too far apart for one window, carried by a
# reserved register.
#
# ymm_pair takes the adjacent case and ymm_run takes what fits a single
# stub. Here fourteen ordinary SSE instructions sit between the two, so the
# upper half dies at the window edge and the store is declined for want of
# it -- unless the load's stub parks the upper half in a register the
# original never names and the store's stub reads it back.
#
# The padding is deliberately %xmm registers the pair does not use, so a
# register really is free across the span; and it is deliberately NOT a
# branch target, since control arriving mid-span would find the shadow
# holding whatever came before. Both are conditions long_pair_store
# enforces, and the program is here to execute what it decided.
#
# The 32 bytes loaded are 1..8; the low half is stored to one place and the
# high half must arrive with it. Reading back the eighth lane gives 8, and
# 8 * 13 + 3 = 107. A shadow that never got written leaves zero there and
# the program returns 3.
PROGRAMS["longpair"] = (107, """
	.text
	.globl _start
_start:
	vzeroupper
	subq	$40, %rsp
	vmovups	source(%rip), %ymm0	/* 32 bytes; the stores are far below */
	movaps	pad(%rip), %xmm3
	mulps	%xmm3, %xmm3
	addps	%xmm3, %xmm3
	xorps	%xmm3, %xmm3
	movaps	pad(%rip), %xmm4
	mulps	%xmm4, %xmm4
	addps	%xmm4, %xmm4
	xorps	%xmm4, %xmm4
	movaps	pad(%rip), %xmm5
	mulps	%xmm5, %xmm5
	addps	%xmm5, %xmm5
	xorps	%xmm5, %xmm5
	movaps	pad(%rip), %xmm6
	mulps	%xmm6, %xmm6
	addps	%xmm6, %xmm6
	xorps	%xmm6, %xmm6
	movaps	pad(%rip), %xmm7
	mulps	%xmm7, %xmm7
	addps	%xmm7, %xmm7
	xorps	%xmm7, %xmm7
	movaps	pad(%rip), %xmm3
	mulps	%xmm3, %xmm3
	addps	%xmm3, %xmm3
	xorps	%xmm3, %xmm3
	movaps	pad(%rip), %xmm4
	mulps	%xmm4, %xmm4
	addps	%xmm4, %xmm4
	xorps	%xmm4, %xmm4
	movaps	pad(%rip), %xmm5
	mulps	%xmm5, %xmm5
	addps	%xmm5, %xmm5
	xorps	%xmm5, %xmm5
	movaps	pad(%rip), %xmm6
	mulps	%xmm6, %xmm6
	addps	%xmm6, %xmm6
	xorps	%xmm6, %xmm6
	movaps	pad(%rip), %xmm7
	mulps	%xmm7, %xmm7
	addps	%xmm7, %xmm7
	xorps	%xmm7, %xmm7
	movaps	pad(%rip), %xmm3
	mulps	%xmm3, %xmm3
	addps	%xmm3, %xmm3
	xorps	%xmm3, %xmm3
	movaps	pad(%rip), %xmm4
	mulps	%xmm4, %xmm4
	addps	%xmm4, %xmm4
	xorps	%xmm4, %xmm4
	vmovups	%ymm0, sink(%rip)	/* both halves, or the upper is lost */
	vmovups	%ymm0, sink2(%rip)	/* a SECOND store of the same value */
	movl	sink+28(%rip), %eax	/* eighth lane: 8 */
	movl	sink2+28(%rip), %ecx	/* and 8 again, if it was carried */
	addl	%ecx, %eax		/* 16 only if BOTH stores got the half */
	imull	$6, %eax, %eax
	addl	$11, %eax		/* 16 * 6 + 11 = 107 */
	xorps	%xmm1, %xmm1		/* what frees the two the pair takes: */
	xorps	%xmm2, %xmm2		/* a ret no longer does (Finding 350) */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 5, 6, 7, 8
pad:	.long 0, 0, 0, 0
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
sink2:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
""")


# 25. A 128-bit value broadcast to both halves by vinsertf128, and stored.
#
# `vinsertf128 $1,%xmm0,%ymm0,%ymm0` copies the low half into the high half,
# so both halves hold the same sixteen bytes and the 32-byte store writes
# the value twice. The lowering emits exactly what an all-zero ymm needs --
# two 128-bit stores of one register -- because a splat has the same
# property one step weaker: both halves are the same register.
#
# The eighth lane comes from the HIGH half, so a lowering that stored only
# the low half, or stored zero above it, leaves 0 there and returns 3
# instead of 107. Reading lane 4 as well pins the low half at the same time.
PROGRAMS["splat"] = (107, """
	.text
	.globl _start
_start:
	vzeroupper
	subq	$40, %rsp
	vmovups	source(%rip), %xmm0	/* 16 bytes: 1 2 3 8 */
	vinsertf128 $0x1, %xmm0, %ymm0, %ymm0	/* both halves now 1 2 3 8 */
	vmovups	%ymm0, sink(%rip)	/* 32 bytes, the value twice */
	movl	sink+28(%rip), %eax	/* the HIGH half's fourth lane: 8 */
	movl	sink+12(%rip), %ecx	/* and the low half's: 8 */
	addl	%ecx, %eax		/* 16 only if both halves arrived */
	imull	$6, %eax, %eax
	addl	$11, %eax		/* 16 * 6 + 11 = 107 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 8
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
""")


# 32. A 256-bit constant, loaded once and stored a long way from the load,
# with a 128-bit read of the same register in between. Every one of those is
# a reason `long_pair_stores` refuses a site -- it reserves a register from
# the load to the store, so the distance costs it and any use of the low half
# ends it. A constant costs neither: the store's stub loads both halves again
# from `source`, which cannot have changed, so nothing has to be carried.
#
# `.text` is mapped without IMAGE_SCN_MEM_WRITE for this sample (see
# `READONLY`), which is what makes `source` a constant rather than a variable
# the program has not written yet. The scratch is therefore on the stack.
#
# The poison is the test, as it is in `zerofill`: 0x5a5a5a5a everywhere the
# stores must land, and five lanes added back. A truncated store leaves
# poison at 60(%rsp) and an off-by-sixteen leaves it at 32(%rsp), and either
# blows the low byte of the sum well past 73.
PROGRAMS["constant"] = (73, """
	.text
	.globl _start
_start:
	subq	$136, %rsp
	vzeroupper
	movl	$0x5a5a5a5a, 32(%rsp)
	movl	$0x5a5a5a5a, 36(%rsp)
	movl	$0x5a5a5a5a, 40(%rsp)
	movl	$0x5a5a5a5a, 44(%rsp)
	movl	$0x5a5a5a5a, 48(%rsp)
	movl	$0x5a5a5a5a, 52(%rsp)
	movl	$0x5a5a5a5a, 56(%rsp)
	movl	$0x5a5a5a5a, 60(%rsp)
	movl	$0x5a5a5a5a, 96(%rsp)
	movl	$0x5a5a5a5a, 100(%rsp)
	movl	$0x5a5a5a5a, 104(%rsp)
	movl	$0x5a5a5a5a, 108(%rsp)
	vmovups	source(%rip), %ymm0	/* 1 2 3 8 / 16 5 6 40 */
	vmovups	%xmm0, 96(%rsp)		/* a 128-bit READ of the low half */
	vmovups	%ymm0, 32(%rsp)		/* and the whole of it, 32 bytes */
	movl	32(%rsp), %eax		/* 1  -- low half, first lane */
	addl	44(%rsp), %eax		/* 8  -- low half, last lane */
	addl	48(%rsp), %eax		/* 16 -- HIGH half, first lane */
	addl	60(%rsp), %eax		/* 40 -- HIGH half, last lane */
	addl	108(%rsp), %eax		/* 8  -- the 128-bit read, last lane */
	addq	$136, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 8
	.long 16, 5, 6, 40
""")



# 33. The same constant, but the stores are inside a loop and the load is
# outside it. This is the shape Starfield stops on at 0x1408284C7: MSVC hoists
# a 256-bit constant out of a loop that fills a structure with it.
#
# Nothing can carry a register across it. The loop head is a branch target, so
# a run's window may not span it and a reserved shadow would hold whatever the
# last iteration left. What makes it lowerable is that the value is decided
# outside and never touched inside, which is `value_survives_loop`'s induction
# reached through `reaching_definition` -- the same argument Finding 83 made
# for a zero, and it does not care which value it is about.
#
# **The first store is four bytes on purpose**, which is the whole of the
# second half of the problem. A 256-bit store with no displacement does not
# reach five bytes, so its window has to widen -- and it can widen neither
# way here: backwards is refused because the site is a branch target and
# cannot vanish into the middle of a window, forwards would have to swallow
# another 256-bit store and `moved_instruction` refuses those. The two are
# taken as one window instead, which is `store_run` and is Finding 81's
# answer reused. Without it this program still dies, at the loop head.
PROGRAMS["constloop"] = (82, """
	.text
	.globl _start
_start:
	subq	$200, %rsp
	vzeroupper
	movq	%rsp, %rax
	movl	$40, %edx
poison:
	movl	$0x5a5a5a5a, 32(%rax)
	addq	$4, %rax
	subl	$1, %edx
	jne	poison
	vmovups	source(%rip), %ymm0	/* 1 2 3 8 / 16 5 6 40 */
	movl	$2, %edx
	leaq	32(%rsp), %rcx
loop:
	vmovups	%ymm0, (%rcx)		/* four bytes, and a branch target */
	vmovups	%ymm0, 32(%rcx)		/* five, and inside the first one's window */
	addq	$64, %rcx
	subl	$1, %edx
	jne	loop
	movl	32(%rsp), %eax		/* 1  -- first store, low half */
	addl	60(%rsp), %eax		/* 40 -- first store, HIGH half */
	addl	128(%rsp), %eax		/* 1  -- last store, low half */
	addl	156(%rsp), %eax		/* 40 -- last store, HIGH half */
	addq	$200, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 8
	.long 16, 5, 6, 40
""")


# 34. The two one-operand VEX instructions, which are not a 256-bit problem
# and had been refused since the beginning. `vstmxcsr` writes the control and
# status word to memory and `vldmxcsr` reads it back; neither has a
# destination register, and both the in-place classifier and the collector
# tested for two operands and for three and fell off the end.
#
# The test is a round trip rather than a comparison against a constant,
# because what MXCSR holds when a process starts is the runtime's business
# and not this program's. Toggle FTZ -- the one bit nothing else here reads
# -- put it back, read it again, and the difference must be exactly that
# bit. Then restore the original, because a program that leaves the FPU in a
# different mode than it found it is a bad neighbour even when nothing is
# looking.
#
# 55 only if both instructions executed and the value went round; 11 if the
# store wrote nothing, if the load took nothing, or if the poison survived.
# 37. A LEAF with an aliased site: the caller's shadow, and the first
# borrow that does not come out of a home space this function allocated.
#
# `homespill` above is the same arithmetic and differs in one instruction --
# it calls `helper` for no reason but to make its own callee home space
# exist. Take the call away and `home_space_map` has nothing to lend, since
# the 32 bytes it lends are the ones a function reserves for ITS callees and
# a leaf reserves none. That refusal is `no home space to borrow`, the
# largest named cause anywhere in the residue.
#
# What this borrows instead is the 32 bytes its own caller reserved for it,
# at entry `[rsp+8..40)` -- always allocated by the Win64 caller, whatever
# the callee's arity, and the callee's to use for anything. Here the caller
# is the loader, and `rsp` sits 40 bytes below entry at the site, so the
# save is written at `0x30(%rsp)`.
#
# The A/B is the same as `homespill`'s and is the whole point: 107 only if
# %xmm2 came back holding 100.0. A borrow written at the wrong displacement
# returns something else, or faults; a site refused for want of a home space
# keeps its VEX and dies on a CPU without AVX.
PROGRAMS["shadowspill"] = (107, """
	.text
	.globl _start
_start:
	subq	$40, %rsp		/* a frame, and no call: this is a leaf */
	vzeroupper
	vmovss	ten(%rip), %xmm1
	vmovss	three(%rip), %xmm0
	vmovss	hundred(%rip), %xmm2	/* the register the borrow will take */
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, and no register is dead */
	leaq	after(%rip), %rax
	jmp	*%rax			/* indirect: nothing forward is provable */
after:
	vaddss	%xmm2, %xmm0, %xmm0	/* 7 + 100, only if xmm2 came back */
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
hundred:	.float 100.0
""")


# **A register saved in the caller's shadow and reloaded through a `lea`.**
# `shadowspill` again, but the function keeps `rbx` in the first eight
# bytes of its shadow -- where the borrow writes -- and gets it back the way
# MSVC's epilogue does, `lea 0x28(%rsp),%r11` and then `mov 0x8(%r11)`. The
# walk followed `mov %rsp,%r` and not `lea k(%rsp),%r`, so the reload was
# invisible, the shadow was lent at the site, and `rbx` came back holding
# the borrowed register's low bits. Starfield's `0x140369280` lost `rbx` and
# `rsi` exactly so. Finding 355.
#
# 160 only if `rbx` came back as 50: 7 + 100 + 3 + 50. Every volatile xmm
# is live, as in `regionlive`, so the site must borrow.
PROGRAMS["shadowlea"] = (160, """
	.text
	.globl _start
_start:
	subq	$40, %rsp		/* a frame, and no call: this is a leaf */
	vzeroupper
	movl	$50, %ebx
	movq	%rbx, 0x30(%rsp)	/* the shadow's first eight bytes */
	xorl	%ebx, %ebx
	vmovss	three(%rip), %xmm0
	vmovss	ten(%rip), %xmm1
	vmovss	hundred(%rip), %xmm2
	vmovss	one(%rip), %xmm3
	vmovss	one(%rip), %xmm4
	vmovss	one(%rip), %xmm5
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, and every volatile is live */
	vaddss	%xmm2, %xmm0, %xmm0	/* 7 + 100 */
	vaddss	%xmm3, %xmm0, %xmm0
	vaddss	%xmm4, %xmm0, %xmm0
	vaddss	%xmm5, %xmm0, %xmm0	/* + 3 = 110 */
	vcvttss2si %xmm0, %eax
	leaq	0x28(%rsp), %r11
	movq	0x8(%r11), %rbx		/* the epilogue's reload */
	addl	%ebx, %eax		/* + 50, only if rbx came back */
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
one:	.float 1.0
hundred:	.float 100.0
""")



# **A borrowing passenger behind a site that borrowed the stack.** As
# `shadowlea`, the home space cannot lend and there is no TLS directory, so
# the first `vsubss` spills to sixteen bytes it allocates itself. Its window
# takes the `vmovss` after it and ends at the second `vsubss`, which is
# aliased too and whose own window is the overlapped one; carried along, it
# needs a slot, and the stack's had already been given back. Starfield
# faulted at `0x14278642a`, this shape. Finding 359.
#
# 7 + 15 + 10 + 19 + 1 + 1, plus 50 for rbx.
PROGRAMS["stackride"] = (103, """
	.text
	.globl _start
_start:
	subq	$40, %rsp		/* a frame, and no call: this is a leaf */
	vzeroupper
	movl	$50, %ebx
	movq	%rbx, 0x30(%rsp)	/* the shadow's first eight bytes */
	xorl	%ebx, %ebx
	leaq	values(%rip), %rax
	vmovss	three(%rip), %xmm0
	vmovss	ten(%rip), %xmm1
	vmovss	five(%rip), %xmm2
	vmovss	one(%rip), %xmm3
	vmovss	one(%rip), %xmm4
	vmovss	one(%rip), %xmm5
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, borrows the stack: 7 */
	vmovss	4(%rax), %xmm6		/* five bytes, 20 */
	vsubss	%xmm2, %xmm6, %xmm2	/* aliased, the passenger: 15 */
	vsubss	%xmm3, %xmm6, %xmm3	/* aliased again, so it cannot widen
					   forward: 19 */
	vaddss	%xmm2, %xmm0, %xmm0
	vaddss	%xmm1, %xmm0, %xmm0
	vaddss	%xmm3, %xmm0, %xmm0
	vaddss	%xmm4, %xmm0, %xmm0
	vaddss	%xmm5, %xmm0, %xmm0	/* 53 */
	vcvttss2si %xmm0, %eax
	leaq	0x28(%rsp), %r11
	movq	0x8(%r11), %rbx		/* the epilogue's reload */
	addl	%ebx, %eax		/* + 50, only if rbx came back */
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
values:	.float 0.0, 20.0
three:	.float 3.0
five:	.float 5.0
ten:	.float 10.0
one:	.float 1.0
""")


# **A stack-borrowing site that reads its own frame.** `stackride`'s frame,
# so the borrow takes sixteen bytes of stack, and a `vshufps` whose memory
# operand needs loading into a register first. Inside those sixteen bytes
# `0x10(%rsp)` is what was `(%rsp)`: carried unchanged, the stub reads 1.0
# where the original reads 9.0. Fifteen stubs in Starfield, `0x140c8dbe4`
# among them. Finding 361.
#
# Lane 2 of the shuffle is the memory's lane 2, 9, plus 50 for rbx and 18.
PROGRAMS["stackrsp"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp		/* a frame, and no call: this is a leaf */
	vzeroupper
	movl	$50, %ebx
	movq	%rbx, 0x30(%rsp)	/* the shadow's first eight bytes */
	xorl	%ebx, %ebx
	movl	$0, 0x0(%rsp)
	movl	$0, 0x4(%rsp)
	movl	$0x3f800000, 0x8(%rsp)	/* 1.0, where a stale offset reads */
	movl	$0, 0xc(%rsp)
	movl	$0, 0x10(%rsp)
	movl	$0, 0x14(%rsp)
	movl	$0x41100000, 0x18(%rsp)	/* 9.0 */
	movl	$0, 0x1c(%rsp)
	vmovss	three(%rip), %xmm0
	vmovss	three(%rip), %xmm1
	vmovss	three(%rip), %xmm2
	vmovss	three(%rip), %xmm3
	vmovss	three(%rip), %xmm4
	vmovss	three(%rip), %xmm5
	vshufps	$0xee, 0x10(%rsp), %xmm1, %xmm6
	shufps	$0xaa, %xmm6, %xmm6
	cvttss2si %xmm6, %eax
	addss	%xmm1, %xmm0		/* every volatile is read again */
	addss	%xmm2, %xmm0
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	addss	%xmm5, %xmm0		/* 18 */
	cvttss2si %xmm0, %ecx
	addl	%ecx, %eax
	leaq	0x28(%rsp), %r11
	movq	0x8(%r11), %rbx		/* the epilogue's reload */
	addl	%ebx, %eax		/* + 50, only if rbx came back */
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
""")


# **A stack-borrowing site between a compare and its branch.** `stackride`'s
# frame again, so the aliased `vsubss` takes sixteen bytes of stack -- and
# it sits after a `vcomiss` and before the `jae` that reads it. Closed with
# `add $0x10,%rsp`, the bracket wrote CF and the branch went the other way:
# `0x1411173d7` in Starfield, a point-to-box distance, and 69 brackets in
# all. 1.0 is below 2.0, so the branch falls through: 0 + 3 * 5 + 12, plus
# 50 for rbx. The wrong way returns 13. Finding 363.
PROGRAMS["stackflags"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp		/* a frame, and no call: this is a leaf */
	vzeroupper
	movl	$50, %ebx
	movq	%rbx, 0x30(%rsp)	/* the shadow's first eight bytes */
	xorl	%ebx, %ebx
	vmovss	three(%rip), %xmm0
	vmovss	three(%rip), %xmm1
	vmovss	three(%rip), %xmm2
	vmovss	three(%rip), %xmm3
	vmovss	three(%rip), %xmm4
	vmovss	three(%rip), %xmm5
	vmovss	one(%rip), %xmm6
	vmovss	two(%rip), %xmm7
	vcomiss	%xmm7, %xmm6		/* 1 < 2: CF set */
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, borrows the stack: 0 */
	jae	wrong
	addss	%xmm1, %xmm0		/* every volatile is read again */
	addss	%xmm2, %xmm0
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	addss	%xmm5, %xmm0		/* 15 */
	cvttss2si %xmm0, %eax
	addl	$12, %eax
	leaq	0x28(%rsp), %r11
	movq	0x8(%r11), %rbx		/* the epilogue's reload */
	addl	%ebx, %eax		/* + 50, only if rbx came back */
	addq	$40, %rsp
	ret
wrong:
	movl	$13, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
one:	.float 1.0
two:	.float 2.0
three:	.float 3.0
""")


# **A window that borrows nothing, carrying a site that does.** The two
# `vmulss` each need a copy first and share one window; the function is
# reached only through a pointer, so nothing widens backwards over it.
# The aliased `vsubss` after them cannot take the next instruction, which
# borrows too, and its window back over the second `vmulss` overlaps the
# first -- so the rescue offers it to the window that ends at it, as a
# passenger that borrows, with the home space in use. Before, that
# passenger had a frame slot or a block or nothing, and the site was
# lost: `0x1426dbd74` in Starfield, where it died. 0 + 3 + 6 - 3 + 3 + 3
# + 2, plus 50 for rbx and 13. Finding 364.
PROGRAMS["stackpass"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	three(%rip), %xmm0
	vmovss	three(%rip), %xmm1
	vmovss	three(%rip), %xmm2
	vmovss	three(%rip), %xmm3
	vmovss	three(%rip), %xmm4
	vmovss	three(%rip), %xmm5
	vmovss	two(%rip), %xmm6
	vmovss	three(%rip), %xmm7
	leaq	site(%rip), %rax
	call	*%rax
	addq	$40, %rsp
	ret
	.p2align 4
site:
	vmulss	%xmm7, %xmm6, %xmm2	/* 6, plain, and an indirect target */
	vmulss	%xmm7, %xmm6, %xmm3	/* 6, plain, in the same window */
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, rescued: 0 */
	vsubss	%xmm3, %xmm4, %xmm3	/* aliased: -3 */
	movl	$50, %ebx
	movq	%rbx, 0x8(%rsp)		/* the home space is the function's */
	xorl	%ebx, %ebx
	addss	%xmm1, %xmm0		/* every volatile is read again */
	addss	%xmm2, %xmm0
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	addss	%xmm5, %xmm0
	addss	%xmm6, %xmm0		/* 14 */
	cvttss2si %xmm0, %eax
	movq	0x8(%rsp), %rbx
	addl	%ebx, %eax		/* + 50, only if rbx came back */
	addl	$13, %eax
	ret
func_end:
	.p2align 4
two:	.float 2.0
three:	.float 3.0
""")



# **A store that begins a chained `.pdata` record**, skipped by the `je`
# above it -- `0x141aa4ff9` in Starfield, a function's epilogue storing
# its outputs through two pointers that may be null. The record put the
# store in `INDIRECT_TARGETS`, so no hammock would hold it; the next
# instruction is the `je`'s target, and the forward hammock meets the
# second `je`. Nothing arrives at a chained record's first byte, and the
# function has no handler whose data could say otherwise. The store left
# in VEX form dies at 29. Finding 364.
PROGRAMS["chainstore"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	out(%rip), %rax
	xorl	%ebx, %ebx
	vmovss	val(%rip), %xmm8
	testq	%rax, %rax
	je	skip
chain:
	vmovss	%xmm8, (%rax)		/* four bytes, and a chained record */
skip:
	testq	%rbx, %rbx
	je	done
	vmovss	%xmm8, (%rbx)		/* never: rbx is null */
done:
	cvttss2si out(%rip), %eax
	addq	$40, %rsp
	ret
func_end:
val:	.float	77.0
out:	.float	0.0
""")


# **A leaf whose first instruction the sweep runs over.** Fifteen zero
# bytes pad it to sixteen, and the last pairs with its `mov %rcx,%r9`, so
# objdump reads `00 4c 8b c9` as one `add` and the listing begins the leaf
# three bytes in: nothing calls that address, and `outside` would not take
# it. `0x140e43c40` in Starfield, after a switch table, where it died on
# the `vxorps` it held. 38.5 doubled. Finding 365.
PROGRAMS["leafsync"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	val(%rip), %rcx
	call	leaf
	cvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
	.byte	0x90
	.p2align 4, 0
leaf:
	movq	%rcx, %r9		/* the instruction the sweep runs over */
	vmovss	(%r9), %xmm0
	vaddss	%xmm0, %xmm0, %xmm0
	ret
	.p2align 4, 0xcc
val:	.float	38.5
""")


# **A leaf entered only through a table of RVAs.** It has no `.pdata`
# entry, as a leaf need not, and nothing calls or jumps to it directly or
# takes its address with a `lea`: the call goes through an absolute
# immediate, which no target source reads. Its one statement of being code
# is the `.rdata` table in `RVA_TABLES`, whose other half is `_start` --
# a `.pdata` start -- so the table is half known functions. `0x1407c7570`
# in Starfield, a two-dimensional length, is this shape. 46.5 and 62 are
# a 3-4-5 triangle scaled, so the length is exactly 77.5 and truncates to
# 77. Finding 371.
PROGRAMS["rvatable"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	val(%rip), %rcx
	movabsq	$0x140001000 + (leaf - _start), %rax
	call	*%rax
	cvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4, 0xcc
	int3
	.p2align 4, 0xcc
leaf:
	vmovss	(%rcx), %xmm0
	vmovss	4(%rcx), %xmm1
	vmulss	%xmm0, %xmm0, %xmm2
	vmulss	%xmm1, %xmm1, %xmm1
	vaddss	%xmm1, %xmm2, %xmm2
	vsqrtss	%xmm2, %xmm2, %xmm0
	ret
	.p2align 4, 0xcc
	int3
	.p2align 4, 0xcc
val:	.float	46.5, 62.0
""")


# **A feature test in a leaf.** `cpuid` in a function with no `.pdata`
# entry, as MSVC writes a leaf and as nacl64.exe (EXCALIBURIAN!!) keeps its
# AVX2 test. `isa_guard` filed the site under no span and `verify` died
# sorting it, so the image was refused whole. The span is the leaf, bounded
# by the padding after its `ret`; the two VEX sites lower in place, so only
# VEX differs inside it. 38.5 doubled is 77.
PROGRAMS["leafcpuid"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	leaq	val(%rip), %rcx
	call	leaf
	cvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4, 0xcc
	int3
	.p2align 4, 0xcc
leaf:
	movq	%rbx, %r8
	movq	%rcx, %r9		/* cpuid writes ecx */
	movl	$1, %eax
	cpuid
	movq	%r8, %rbx
	vmovss	(%r9), %xmm0
	vaddss	%xmm0, %xmm0, %xmm0
	ret
	.p2align 4, 0xcc
	int3
	.p2align 4, 0xcc
val:	.float	38.5
""")


# **A 128-bit FMA with a misaligned factor.** `vfmadd231ps (%rax),%xmm2,%xmm1`
# lowered as `movaps %xmm2,scratch; mulps (%rax),scratch`, which faults
# when `%rax` is not 16-byte aligned; the factor is loaded first now.
# Lanes 0 and 1: 2*3+1 = 7 and 4*5+1 = 21, and 7 + 21 + 49 = 77.
# Finding 388.
PROGRAMS["unalignedfma128"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	leaq	block+8(%rip), %rax
	vmovups	source(%rip), %xmm2
	vmovups	ones(%rip), %xmm1
	vfmadd231ps (%rax), %xmm2, %xmm1
	vcvttss2si %xmm1, %eax
	vshufps	$0x55, %xmm1, %xmm1, %xmm3
	vcvttss2si %xmm3, %ecx
	addl	%ecx, %eax
	addl	$49, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
source:	.float 2.0, 4.0, 1.0, 1.0
ones:	.float 1.0, 1.0, 1.0, 1.0
block:	.float 0.0, 0.0, 3.0, 5.0, 1.0, 1.0
""")


# **And its addend in memory**: `vfmadd213ps (%rax),%xmm2,%xmm1` is
# `xmm1 = xmm2*xmm1 + mem`, lowered as `addps (%rax),scratch`. Lanes 0
# and 1: 2*1+3 = 5 and 4*1+5 = 9, and 5 + 9 + 63 = 77. Finding 388.
PROGRAMS["unalignedfma213"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	leaq	block+8(%rip), %rax
	vmovups	source(%rip), %xmm2
	vmovups	ones(%rip), %xmm1
	vfmadd213ps (%rax), %xmm2, %xmm1
	vcvttss2si %xmm1, %eax
	vshufps	$0x55, %xmm1, %xmm1, %xmm3
	vcvttss2si %xmm3, %ecx
	addl	%ecx, %eax
	addl	$63, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
source:	.float 2.0, 4.0, 1.0, 1.0
ones:	.float 1.0, 1.0, 1.0, 1.0
block:	.float 0.0, 0.0, 3.0, 5.0, 1.0, 1.0
""")


# **A backward hammock whose site borrows.** `0x141b5758d` in Starfield:
# `vcomiss; jbe` over a `vdivss` arm, joining on a `vmaxss` whose result
# replaces its second source, so it needs a scratch -- and with every xmm
# live, a spill. The site is the `jbe`'s target and the `test` after it
# another's, so the window can only reach back over the `jbe`, holding
# the site. Pass 0 falls through, 6/2 then max(3, 2); pass 1 jumps,
# max(6, 2): 9 * 8 + 5. Left alone the `vmaxss` faults with 29.
# Finding 375.
PROGRAMS["hammockspill"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	val(%rip), %rsi
	xorps	%xmm0, %xmm0
	xorps	%xmm2, %xmm2
	xorps	%xmm4, %xmm4
	xorps	%xmm5, %xmm5
	xorps	%xmm8, %xmm8
	xorps	%xmm9, %xmm9
	xorps	%xmm10, %xmm10
	xorps	%xmm11, %xmm11
	xorps	%xmm12, %xmm12
	xorps	%xmm13, %xmm13
	xorps	%xmm14, %xmm14
	xorps	%xmm15, %xmm15
	movss	0(%rsi), %xmm6
	xorl	%ebx, %ebx
	xorl	%r9d, %r9d
	xorl	%r8d, %r8d
pass:
	movss	4(%rsi), %xmm3
	movss	8(%rsi), %xmm7
	movss	12(%rsi,%r8,4), %xmm1
	testl	%r9d, %r9d
	jne	after
	vcomiss	%xmm6, %xmm1
	jbe	join
	vdivss	%xmm1, %xmm3, %xmm3
join:
	vmaxss	%xmm7, %xmm3, %xmm7
after:
	testq	%rbx, %rbx
	jne	after		/* never taken; closes the forward window short */
	addss	%xmm7, %xmm9
	incl	%r8d
	cmpl	$2, %r8d
	jb	pass
	addss	%xmm0, %xmm9
	addss	%xmm2, %xmm9
	addss	%xmm4, %xmm9
	addss	%xmm5, %xmm9
	addss	%xmm8, %xmm9
	addss	%xmm10, %xmm9
	addss	%xmm11, %xmm9
	addss	%xmm12, %xmm9
	addss	%xmm13, %xmm9
	addss	%xmm14, %xmm9
	addss	%xmm15, %xmm9
	cvttss2si %xmm9, %eax
	leal	5(,%rax,8), %eax
	addq	$40, %rsp
	ret
	/* No padding within a rel8's reach, as in Starfield. */
	.fill	140, 1, 0x90
func_end:
	.p2align 4, 0xcc
	int3
	.p2align 4, 0xcc
val:	.float	1.0, 6.0, 2.0, 2.0, 0.5
""")


# **A hammock's join, reached only from inside it.** The diamond is
# `0x140fb4fb7` in Starfield: a backward hammock holds the three
# `vmulss` arms, and the `vsubss` they join on is short with a target
# after it, whose two ways in -- the `jne` and the `jmp` -- sit inside the
# first window. Its forward hammock re-aims them inside the first stub.
# Paths for ecx 0..4 give 8, 7, 6, 9 and 9, so 39 * 2 - 1; left alone
# the `vsubss` faults with 29. Finding 374.
PROGRAMS["stubreaim"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	val(%rip), %rsi
	movss	0(%rsi), %xmm1
	movss	4(%rsi), %xmm2
	movss	8(%rsi), %xmm3
	movss	12(%rsi), %xmm4
	movss	16(%rsi), %xmm6
	xorps	%xmm9, %xmm9
	xorps	%xmm0, %xmm0
	xorl	%r8d, %r8d
next:
	movl	%r8d, %ecx
	movss	0(%rsi), %xmm7
	testl	%ecx, %ecx
	je	arm_da
	subl	$1, %ecx
	je	arm_d4
	subl	$1, %ecx
	je	arm_ce
	cmpl	$1, %ecx
	jne	join_e2
	vsubss	%xmm1, %xmm6, %xmm0
	jmp	join_e2
arm_ce:
	vmulss	%xmm4, %xmm1, %xmm0
	jmp	join_de
arm_d4:
	vmulss	%xmm3, %xmm1, %xmm0
	jmp	join_de
arm_da:
	vmulss	%xmm2, %xmm1, %xmm0
join_de:
	vsubss	%xmm0, %xmm6, %xmm0
join_e2:
	vmulss	%xmm0, %xmm7, %xmm7
	addss	%xmm7, %xmm9
	incl	%r8d
	cmpl	$5, %r8d
	jb	next
	cvttss2si %xmm9, %eax
	leal	-1(%rax,%rax), %eax
	addq	$40, %rsp
	ret
	/* No padding within a rel8's reach, as in Starfield, or the arms
	   take Finding 331's trampolines instead and nothing is tested. */
	.fill	140, 1, 0x90
func_end:
	.p2align 4, 0xcc
	int3
	.p2align 4, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 10.0
""")


# **Two windows with integer code between them, which the first stub now
# runs itself rather than returning to `.text` for.** Each `vaddss` and
# `vmulss` is exactly five bytes and three-operand, so both detour without
# widening, and the `addl`/`imull` between is the gap. Over three passes
# eax is (0+3)*3, (9+2)*3, (33+1)*3 = 102 and xmm1 is 6, 24, 78, so the
# answer is 102 + 78 - 103. Skipping the gap gives -25, running it twice
# something else again. Finding 373.
PROGRAMS["gaprun"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	val(%rip), %rcx
	movl	$3, %edx
	xorps	%xmm1, %xmm1
	xorl	%eax, %eax
	.p2align 4
again:
	vaddss	0(%rcx), %xmm1, %xmm2
	addl	%edx, %eax
	imull	$3, %eax, %eax
	vmulss	4(%rcx), %xmm2, %xmm1
	decl	%edx
	jnz	again
	cvttss2si %xmm1, %ecx
	addl	%ecx, %eax
	subl	$103, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4, 0xcc
	int3
	.p2align 4, 0xcc
val:	.float	2.0, 3.0
""")


# **A forward hammock closed by a branch.** The aliased `vminss` borrows,
# and the `jmp` above makes it a target, so nothing widens backwards over
# it. The `vcomiss` after it is reached by two short `je`s, so the window
# needs a slot and ten bytes, and the `vcomiss` gives nine: the `jb` after
# it has to ride along. `0x1427122c4` in Starfield, a clamp in a loop,
# where it died. min(4, 3) is 3, not below 2, so 3 * 6 + 3 + 50 + 6; the
# wrong way returns 13. Finding 366.
PROGRAMS["closejcc"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	movl	$50, %ebx
	movq	%rbx, 0x30(%rsp)	/* the shadow's first eight bytes */
	xorl	%ebx, %ebx
	vmovss	three(%rip), %xmm0
	vmovss	three(%rip), %xmm1
	vmovss	three(%rip), %xmm2
	vmovss	three(%rip), %xmm3
	vmovss	three(%rip), %xmm4
	vmovss	three(%rip), %xmm5
	vmovss	four(%rip), %xmm7
	vmovss	two(%rip), %xmm9
	movl	$1, %ecx
	cmpl	$5, %ecx
	je	join			/* never taken; one way in */
	testl	%ecx, %ecx
	je	join			/* never taken; the second */
	jmp	site			/* names the site a target */
site:
	vminss	%xmm7, %xmm1, %xmm7	/* aliased, borrows: 3 */
join:
	vcomiss	%xmm9, %xmm7		/* 3 against 2 */
	jb	wrong
	addss	%xmm1, %xmm0		/* every volatile is read again */
	addss	%xmm2, %xmm0
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	addss	%xmm5, %xmm0
	addss	%xmm7, %xmm0		/* 21 */
	cvttss2si %xmm0, %eax
	leaq	0x28(%rsp), %r11
	movq	0x8(%r11), %rbx		/* the epilogue's reload */
	addl	%ebx, %eax		/* + 50, only if rbx came back */
	addl	$6, %eax
	addq	$40, %rsp
	ret
wrong:
	movl	$13, %eax
	addq	$40, %rsp
	ret
func_end:
two:	.float 2.0
three:	.float 3.0
four:	.float 4.0
""")


# **A 256-bit greater-than**, which SSE has no predicate for:
# `vcmpgt_oqpd %ymm11,%ymm6,%ymm7` is `0x14374e4f8` in Starfield, a packed
# `sin`'s large-argument test, where it died. {1, 5, NaN, 3} > {2, 2, 2, 3}
# is lane 1 alone, so 78 - 1 = 77. Lane 0 weighs 2 and lane 2 weighs 4:
# with the sources left in place it is a less-than and 76, and read as
# NLE the NaN lane is set too and it is 73. `cmpreg`'s shape. Finding 367.
PROGRAMS["cmpgt"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	vmovupd	(%rsi), %ymm6		/* {1, 5, NaN, 3} */
	vmovupd	32(%rsi), %ymm11	/* {2, 2, 2, 3} */
	vcmpgt_oqpd %ymm11, %ymm6, %ymm7
	movq	%rsp, %rdi
	vmovupd	%ymm7, (%rdi)
	movl	8(%rdi), %eax		/* lane 1: 5 > 2 -> -1 */
	movl	(%rdi), %ecx		/* lane 0: 1 > 2 -> 0 */
	addl	%ecx, %ecx
	addl	%ecx, %eax
	movl	16(%rdi), %ecx		/* lane 2: NaN > 2 -> 0 */
	shll	$2, %ecx
	addl	%ecx, %eax
	addl	$78, %eax
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
source:	.double 1.0, 5.0
	.quad	0x7ff8000000000000	/* a quiet NaN */
	.double 3.0
	.double 2.0, 2.0, 2.0, 3.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **`vpermilps` with its control in memory**, stored just before as four
# selectors -- `0x142a46b34`'s shape, where Starfield faulted. There is no
# SSE permute that takes memory; the control is loaded into a scratch and
# the register form's `pshufb` sequence does the rest. Element 2 of
# {1,2,3,4} in every lane: 3 + 3, plus 71. Finding 361.
PROGRAMS["permilmem"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	movl	$2, 0x20(%rsp)
	movl	$2, 0x24(%rsp)
	movl	$2, 0x28(%rsp)
	movl	$2, 0x2c(%rsp)
	movups	source(%rip), %xmm8
	vpermilps 0x20(%rsp), %xmm8, %xmm2
	cvttss2si %xmm2, %eax
	shufps	$0xff, %xmm2, %xmm2
	cvttss2si %xmm2, %ecx
	addl	%ecx, %eax
	addl	$71, %eax
	addq	$72, %rsp
	ret
func_end:
	.p2align 4
source:	.float 1.0, 2.0, 3.0, 4.0
""")


# 38. The region is dead from the site onward, so the borrow is safe --
# Finding 131. A leaf again, so only the caller's shadow can lend, and this
# one USES its shadow: it keeps a local there, reads it back, and never
# touches it again. The whole-function rule refuses the site for that
# reference alone; the liveness rule asks whether the reference can still be
# reached from the site, and it cannot.
#
# `0x30(%rsp)` is the shadow because `rsp` sits 40 bytes below entry here:
# entry-relative that is -40 + 48 = 8, the shadow's first byte. Writing it
# is legitimate -- it belongs to this function by the ABI -- which is what
# makes it a local worth keeping there.
#
# 118 = 107 + 11, and only if BOTH survived: the borrow gave %xmm2 back, and
# the local was read before the borrow destroyed it. A borrow taken when the
# local was still live returns 107 plus whatever %xmm2's bits look like as
# an integer.
PROGRAMS["regionlive"] = (121, """
	.text
	.globl _start
_start:
	subq	$40, %rsp		/* a frame, and no call: this is a leaf */
	vzeroupper
	movl	$11, 48(%rsp)		/* a local, kept in the caller's shadow */
	movl	48(%rsp), %ecx		/* read back here, and never again */
	vmovss	three(%rip), %xmm0
	vmovss	ten(%rip), %xmm1
	vmovss	hundred(%rip), %xmm2
	vmovss	one(%rip), %xmm3
	vmovss	one(%rip), %xmm4
	vmovss	one(%rip), %xmm5
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased, and every volatile is live */
	vaddss	%xmm2, %xmm0, %xmm0	/* 7 + 100 */
	vaddss	%xmm3, %xmm0, %xmm0
	vaddss	%xmm4, %xmm0, %xmm0
	vaddss	%xmm5, %xmm0, %xmm0	/* + 3 = 110 */
	vcvttss2si %xmm0, %eax
	addl	%ecx, %eax		/* + 11, only if the local was read first */
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
one:	.float 1.0
hundred:	.float 100.0
""")


# 39. The same program with the read moved AFTER the site, which must still
# be refused. It is not in PE_NAMES: the correct outcome is that the site
# keeps its VEX and the program dies of an illegal instruction on a CPU
# without AVX, which `check-pe`'s "every sample returns its number" cannot
# express. `check-spill` asserts 29 instead.
#
# **The assertion discriminates because a wrong answer is not 29.** If the
# liveness rule wrongly allowed the borrow, the site would lower, the VEX
# would be gone, nothing would fault, and the program would return 107 plus
# the bits of %xmm2 read as an integer. Refusing is the only route to 29.
PROGRAMS["regionread"] = (121, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	movl	$11, 48(%rsp)		/* the same local in the shadow */
	vmovss	three(%rip), %xmm0
	vmovss	ten(%rip), %xmm1
	vmovss	hundred(%rip), %xmm2
	vmovss	one(%rip), %xmm3
	vmovss	one(%rip), %xmm4
	vmovss	one(%rip), %xmm5
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased; a borrow here destroys it */
	vaddss	%xmm2, %xmm0, %xmm0
	vaddss	%xmm3, %xmm0, %xmm0
	vaddss	%xmm4, %xmm0, %xmm0
	vaddss	%xmm5, %xmm0, %xmm0
	vcvttss2si %xmm0, %eax
	addl	48(%rsp), %eax		/* read AFTER the site: still live */
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
one:	.float 1.0
hundred:	.float 100.0
""")


# 40. Static TLS: does the loader allocate and zero the bytes we ask for?
#
# `project.md` has said since Finding 69 that raising the TLS directory's
# `SizeOfZeroFill` gives the rewriter per-thread bytes of its own, and that
# it is "proven under wine" -- and the tree held nothing that proved it. A
# measurement recorded only in prose cannot be taken again, so here it is as
# a program.
#
# Four things have to hold, and the exit code separates them: the loader
# must allocate a block and write an index; the block must contain the raw
# template this image ships; the 32 bytes past the template must be present
# and ZEROED; and they must be writable and read back.
#
# The zero check is the one that matters. Without it a program that read the
# template's own bytes back would pass, and the whole question is whether
# the loader honoured `SizeOfZeroFill` rather than merely copying raw data.
#
# **Both ends of the 32 are probed, not just the first four bytes.** With
# only the first probed, a `SizeOfZeroFill` of 8 passed as readily as one of
# 32 -- the test would have confirmed that SOME bytes arrived and said
# nothing about how many, which is the whole question. Reading and writing
# at offset 44 as well makes the answer depend on the field's value.
#
# 66 only if every part holds. 11 to 17 name which failed, so a failure says
# what the loader did rather than only that it did not work.
PROGRAMS["tlsslot"] = (66, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	movq	%gs:0x58, %rax		/* ThreadLocalStoragePointer */
	testq	%rax, %rax
	movl	$11, %ecx
	je	out			/* no TLS array at all */
	movl	tls_index(%rip), %edx
	movq	(%rax,%rdx,8), %rax	/* this module's block */
	testq	%rax, %rax
	movl	$12, %ecx
	je	out			/* no block for this module */
	movl	(%rax), %edx
	movl	$13, %ecx
	cmpl	$0x55667788, %edx
	jne	out			/* the raw template was not copied */
	movl	16(%rax), %edx
	movl	$14, %ecx
	testl	%edx, %edx
	jne	out			/* the zero-fill area is not zeroed */
	movl	44(%rax), %edx		/* the LAST four bytes of the 32 */
	movl	$15, %ecx
	testl	%edx, %edx
	jne	out			/* the block is not as big as we asked */
	movl	$0x5a5a5a5a, 16(%rax)
	movl	$0xa5a5a5a5, 44(%rax)
	movl	16(%rax), %edx
	movl	$16, %ecx
	cmpl	$0x5a5a5a5a, %edx
	jne	out			/* the first slot did not hold */
	movl	44(%rax), %edx
	movl	$17, %ecx
	cmpl	$0xa5a5a5a5, %edx
	jne	out			/* the last slot did not hold */
	movl	$66, %ecx
out:
	movl	%ecx, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# 41. Static TLS as a backing store: the site no other store can reach.
#
# `regionread` above is this program without the TLS directory, and it is
# refused: a leaf reserves no callee home space of its own, and its caller's
# shadow holds a local that is read AFTER the site, so `borrow_offset`
# answers None and the VEX survives. That is the residue `no home space to
# borrow` counts, and it is the largest named cause anywhere in it.
#
# What this borrows instead is sixteen bytes the LOADER gives every thread,
# past the end of this module's own TLS template, because the directory asks
# for them with `SizeOfZeroFill`. Reaching them costs two general-purpose
# registers and three instructions -- `gs:[0x58]` is a pointer that must be
# followed before it is indexed, and the index is in memory because the
# loader assigns it (Finding 139).
#
# **The two registers are not saved, and that is the whole mechanism.**
# There is nowhere to save a general-purpose register to that does not need
# a register to address, which is the circularity Finding 69 met. Finding
# 141 broke it by measuring that the registers are already dead: here
# `r10` and `r11` are named nowhere in the program, so the borrow destroys
# nothing.
#
# The A/B is the point and it is run both ways. `--spill=home` returns 29,
# the illegal-instruction death of a surviving VEX site, because no home
# space and no shadow can be lent. `--spill=tls` returns 121 -- and only if
# BOTH halves held: %xmm2 came back holding 100.0 from a per-thread slot,
# and the local in the shadow was still there to be added, because nothing
# touched it.
PROGRAMS["tlsspill"] = (121, """
	.text
	.globl _start
_start:
	subq	$40, %rsp		/* a frame, and no call: this is a leaf */
	vzeroupper
	movl	$11, 48(%rsp)		/* a local, kept in the caller's shadow */
	vmovss	three(%rip), %xmm0
	vmovss	ten(%rip), %xmm1
	vmovss	hundred(%rip), %xmm2	/* the register the borrow will take */
	vmovss	one(%rip), %xmm3
	vmovss	one(%rip), %xmm4
	vmovss	one(%rip), %xmm5
	vsubss	%xmm0, %xmm1, %xmm0	/* aliased; every volatile xmm is live */
	vaddss	%xmm2, %xmm0, %xmm0	/* 7 + 100, only if xmm2 came back */
	vaddss	%xmm3, %xmm0, %xmm0
	vaddss	%xmm4, %xmm0, %xmm0
	vaddss	%xmm5, %xmm0, %xmm0
	vcvttss2si %xmm0, %eax
	addl	48(%rsp), %eax		/* read AFTER the site: the shadow is
					   live, so it cannot be lent */
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
ten:	.float 10.0
one:	.float 1.0
hundred:	.float 100.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# 42. A 256-bit SPAN whose slots live in a per-thread block.
#
# `span_oracle` proves the span lowering computes the right answer with its
# slots at `(%rsp)`, and `tlsspill` proves `gs:[0x58]` addressing reaches a
# per-thread slot. Neither proves the two together, and the combination is
# what the collector emits wherever a function will lend no frame region --
# so this is the case that would otherwise be built and never run.
#
# A leaf, so there is no callee home space; and its caller's shadow holds a
# local read AFTER the span, so the shadow cannot be lent either. Both frame
# regions refuse, exactly as in `tlsspill`, which leaves the block.
#
# The answer is read from the LAST element of the result, which is in the
# UPPER half. A span that lost the upper half -- to a slot addressed wrongly,
# a block pointer clobbered mid-span, or an operand not moved by +16 --
# returns something else or faults. The low half's own arithmetic is checked
# by nothing here on purpose: `span_oracle` compares all 32 bytes, and what
# this fixture is for is the half that travels through memory.
#
# 8.0 + 80.0 = 88.0, plus the 11 kept in the shadow, is 99.
PROGRAMS["spanblock"] = (99, """
	.text
	.globl _start
_start:
	subq	$72, %rsp		/* a leaf: no callee home space */
	vzeroupper
	movl	$11, 80(%rsp)		/* a local, in the caller's shadow */
	vmovups	values(%rip), %ymm0	/* the span's load */
	vaddps	addend(%rip), %ymm0, %ymm0	/* memory-source arithmetic */
	vmovups	%ymm0, 8(%rsp)		/* the span's store */
	cvttss2si 36(%rsp), %eax	/* element 7, from the upper half */
	addl	80(%rsp), %eax		/* read AFTER the span: shadow is live */
	addq	$72, %rsp
	ret
func_end:
	.p2align 5
values:
	.float	1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0
addend:
	.float	10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# 44. A REGION: a 256-bit load whose value is then used 128 bits at a time,
# so the span cannot close and the region carries the stretch instead.
#
# **The region strategy shipped with no fixture behind it.** Measured by
# running every fixture and collecting the strategy rows: 15 of the 16
# strategies Starfield uses are exercised by one and `region` was not -- 16
# windows and 93 sites lowered by code nothing had ever executed, in a
# strategy that has already shipped a defect (467 wrong lowerings, found by
# reading the bytes in the image rather than by any test).
#
# `regionlive` and `regionread` sound like they cover it and do not: they
# place a `spill`, and `--region=` controls whether a region may be BORROWED
# FROM, which is a different mechanism from the region lowering.
#
# **The shape is copied from a real region rather than guessed.** Nine
# invented shapes became spans -- the span is tried first and carries almost
# everything -- so the members of Starfield's own regions were dumped and
# one was copied. Every one of them looks like this:
#
#     vmovups 0x70(%rsp),%ymm0     a 256-bit load
#     vcomiss %xmm6,%xmm0          a 128-bit use of the same register
#
# A span walks from a load and must CLOSE on a 256-bit store; a 128-bit use
# stops it, and the region is bounded by the ABI instead -- at the call
# above, every ymm upper half is dead.
#
# 1..8 plus 10..80 is 11,22,33,44,55,66,77,88. Lane 4 is in the UPPER half,
# so 55 comes back only if bits 255:128 survived; lane 0 adds 11. A region
# that dropped the upper half returns 11, and one that never formed keeps
# its VEX and dies of an illegal instruction -- three distinguishable
# outcomes.
PROGRAMS["regioncarry"] = (66, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vzeroupper
	call	helper			/* the region's start, and home space */
	vmovups	values(%rip), %ymm0
	vcomiss	%xmm0, %xmm0		/* 128 bits of it: no span can close */
	vaddps	addend(%rip), %ymm0, %ymm0
	vmovups	%ymm0, 8(%rsp)
	cvttss2si 24(%rsp), %eax	/* lane 4 = 55, from the upper half */
	cvttss2si 8(%rsp), %ecx		/* lane 0 = 11 */
	addl	%ecx, %eax		/* 66 */
	addq	$72, %rsp
	ret
helper:
	ret
func_end:
	.p2align 5
values:
	.float	1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0
addend:
	.float	10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# 45. A window that swallows a CALL, and the call must still return.
#
# **440 calls are swallowed in Starfield and no fixture swallowed one.**
# `verify` reports 384 in the shipped stub section -- "every one an
# instruction a window covered and re-emitted" -- so the path runs in
# production and nothing had ever executed it. Finding 86 built it; the
# evidence was structural only, and structural cannot see whether the
# DISPLACEMENT was recomputed for the stub's address or whether the RETURN
# ADDRESS leads somewhere execution continues.
#
# **The helper is after `func_end` and is pure SSE**, and both halves of
# that matter. `func_end` bounds the `.pdata` function, so the helper is
# outside it and is not rewritten -- which isolates this to the call's
# re-emission rather than testing the helper's lowering as well. And pure
# SSE means an AVX-less CPU can execute it unmodified.
#
# The first version put the helper INSIDE the function and it returned 5
# rather than faulting. The rewriter had believed `rsp` sat at `_start`'s
# frame throughout, so the helper's stub borrowed the callee home space at
# `(%rsp)` -- which, inside a function entered by `call`, is the RETURN
# ADDRESS. It saved `%xmm1` over it and restored `%xmm1` from it, and the
# return address was gone. That is a fixture that puts a call target inside
# its caller's `.pdata` range, which a real binary does not do: a called
# helper is its own function, a leaf, and a leaf lends nothing -- which is
# the `no home space to borrow` refusal doing its job.
#
# The `jne` blocks widening backwards; a four-byte site cannot hold a jump,
# so the window widens forward over the five-byte call and becomes nine.
#
# 9/3 = 3 in %xmm5, the helper cubes it to 27, and 27 + 3 = 30.
PROGRAMS["swallowcall"] = (30, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	nine(%rip), %xmm1
	vmovss	three(%rip), %xmm3
	xorl	%ecx, %ecx
	testl	%ecx, %ecx
	jne	wrong			/* not taken, and blocks widening backwards */
	vdivss	%xmm3, %xmm1, %xmm5	/* four bytes: 9/3 = 3, the site */
	call	helper			/* five bytes, swallowed into the stub */
	vaddss	%xmm5, %xmm0, %xmm0	/* 27 + 3 = 30 */
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
wrong:
	movl	$1, %eax
	addq	$40, %rsp
	ret
func_end:
helper:
	movaps	%xmm5, %xmm0		/* pure SSE: outside .pdata, not rewritten */
	mulss	%xmm5, %xmm0		/* 3 * 3 = 9 */
	mulss	%xmm3, %xmm0		/* 9 * 3 = 27 */
	ret
	.p2align 4
nine:	.float 9.0
three:	.float 3.0
""")


# 46. Four conditional branches, each swallowed and each TAKEN.
#
# **The suite swallowed `jmp` and `je` and nothing else.** Starfield
# swallows `jbe` 182 times, `ja` 132, `jb` 126 and `jae` 66, and a
# re-emitted branch whose displacement was not recomputed goes to the wrong
# place -- the program does not compute a wrong value, it transfers control
# wrongly. `verify` proves every target still BEGINS an instruction, which
# a wrong displacement satisfies by landing on a different valid one.
#
# **Each branch is TAKEN, and the first version's were not.** With all four
# arranged to fall through, the fixture passed a sabotage that moved every
# re-emitted target by two bytes: a branch nobody takes does not care where
# it points. That is a fixture naming the hazard in its title and
# exercising only the safe path.
#
# **And each branch targets the label after its own site**, which is what
# gets it swallowed rather than the instruction after. The version before
# that put a `cmp` there and every window widened FORWARD over it instead,
# swallowing four `cmp`s and no branch at all -- a window takes the
# cheapest widening available, and only a branch target blocks the forward
# one.
#
# So the site each branch skips is a POISON: taken, `%xmm5` keeps the 3 it
# was given and the answer is 3; a branch re-emitted to the wrong place
# either runs the poison, making it 9999, or lands somewhere that faults.
# Finding 219.
PROGRAMS["condswallow"] = (3, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	nine(%rip), %xmm1
	vmovss	three(%rip), %xmm3
	vmovss	huge(%rip), %xmm4
	vdivss	%xmm3, %xmm1, %xmm5	/* 9/3 = 3, the value under test */
	movl	$2, %ecx
	cmpl	$1, %ecx		/* 2 is above 1 */
	ja	b1			/* TAKEN, and swallowed */
	vdivss	%xmm3, %xmm4, %xmm5	/* poison, skipped */
b1:
	cmpl	$1, %ecx
	jae	b2			/* TAKEN, and swallowed */
	vdivss	%xmm3, %xmm4, %xmm5	/* poison, skipped */
b2:
	xorl	%ecx, %ecx
	cmpl	$1, %ecx		/* 0 is below 1 */
	jb	b3			/* TAKEN, and swallowed */
	vdivss	%xmm3, %xmm4, %xmm5	/* poison, skipped */
b3:
	cmpl	$1, %ecx
	jbe	b4			/* TAKEN, and swallowed */
	vdivss	%xmm3, %xmm4, %xmm5	/* poison, skipped */
b4:
	vcvttss2si %xmm5, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
nine:	.float 9.0
three:	.float 3.0
huge:	.float 29997.0
""")


# A data island inside `.text` whose bytes carry a VEX prefix. `c5 32 00`
# and `c4 4f 00 cb` are taken from Starfield, where 180 such sequences sit
# in the constant pools a linear sweep walks into (Finding 8), and 99 of
# them reach the candidate loop: `decode_vex` rejects on LENGTH alone --
# under three bytes, or a `c4` under four -- and never checks that the map
# field is one of the three that exist. `c5 32 00` has map 1 and opcode
# 00, which is not an instruction, and `c4 4f 00 cb` has map 0x0f, which
# does not exist.
#
# **Nothing was ever corrupted by this and a behavioural fixture would
# therefore pass without the guard.** What turned those 99 away was the
# mnemonic: objdump writes `(bad)`, every strategy is keyed on a mnemonic,
# and no table has an entry for it. That is the far wall of the room, not
# the door -- and the 256-bit strategies already branch on `vex["L"]`,
# read straight out of the unvalidated prefix. So the assertion in
# `verify` is structural rather than behavioural: no `(bad)` row may reach
# the candidate loop at all. Measured on this fixture: 1 without the guard,
# at 0x140001037, and 0 with it. One rather than four because the sweep
# aligns its own way -- `40 c5 32 00` is read as a REX byte and rejected on
# the first test, and the lone `c4` is rejected on length -- which is the
# reason to read the count off a run instead of predicting it from the
# bytes written here.
#
# The island is read as data as well, so that a rewriter which did patch
# it is caught by the answer and not only by the assertion.
PROGRAMS["dataisland"] = (7, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	three(%rip), %xmm1
	vaddss	%xmm1, %xmm1, %xmm2
	vcvttss2si %xmm2, %eax		/* 6 */
	movzbl	island(%rip), %ecx	/* 0xc5 = 197 */
	subl	$196, %ecx		/* 1, and 0 if the byte moved */
	addl	%ecx, %eax		/* 7 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
three:	.float 3.0
island:
	.byte 0xc5, 0x32, 0x00
	.byte 0xc5, 0x32, 0x00
	.byte 0xc4, 0x4f, 0x00, 0xcb
	.byte 0xc5, 0x2a, 0x00
""")


# The repair pass, which nothing else reaches. `repaired_placement` drops a
# window whose swallowed VEX.128 write a surviving 256-bit instruction still
# needs the zeroing of -- 184 reverts and 141 withheld windows on Starfield,
# the mechanism Findings 185, 187, 194, 197 and 198 all turn on, and
# Finding 231 measured its fixture coverage at zero: disabling the repair
# changed none of the 39 images.
#
# **The shape is forced by what cannot run here.** The repair only matters
# where a 256-bit instruction SURVIVES, and a surviving 256-bit instruction
# faults on this host, so a fixture that executes one returns 29 and proves
# nothing. The reader therefore sits on a path that is never taken: present
# for the analysis, absent from the run. The answer is 77 whether or not the
# repair happens, which is the point -- this is a fixture for `verify` and
# for the `staleupper` control, not a behavioural test, and the behaviour is
# here only so that a rewrite which corrupts the live path is still caught.
#
# `vaddss` is three-operand, so it wants a stub, and at four bytes its window
# must widen by one to fit a five-byte jump -- which swallows the `vxorps`
# after it. That `vxorps` is a VEX.128 write, so it zeroes ymm0[255:128] in
# the original and does not once re-emitted as legacy SSE inside the stub.
#
# **The whole cluster sits on the dead path, and the first version did not.**
# The repair works by WITHHOLDING that window, which leaves the `vaddss`
# un-lowered -- and a surviving VEX instruction faults on this host, so the
# fixture returned 29 with the mechanism working perfectly. Anything the
# repair may refuse to lower has to be somewhere the program never reaches.
PROGRAMS["repairdrop"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm0		/* the live path: a pair, lowered */
	vmovups	%ymm0, (%rdi)
	movl	$1, %eax
	testl	%eax, %eax
	jne	after			/* always taken */
	vmovss	one(%rip), %xmm1
	vmovss	two(%rip), %xmm2
	vaddss	%xmm1, %xmm2, %xmm3	/* three-operand: wants a stub, widens */
	vxorps	%xmm0, %xmm0, %xmm0	/* swallowed, and it zeroes ymm0[255:128] */
	vaddps	%ymm0, %ymm0, %ymm4	/* survives, and reads that zeroing */
after:
	movl	16(%rdi), %eax		/* 77 from the copy */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
one:	.float 1.0
two:	.float 2.0
source:	.long 1, 2, 3, 4
	.long 77, 6, 7, 8
""")


# A conservative candidate, which nothing else produces. `apply` keeps a
# reader the walk COULD NOT RULE OUT in its VEX form at the price of the
# site (Finding 198), and `verify` fails if one was narrowed anyway. No
# corrupted image can express "a repair that did not happen", so the check
# needs a code control -- and a code control needs an input that makes one.
# Swept across all 39 fixtures at zero before this existed.
#
# Three things have to line up. The `call` is the ABI bound: the upper half
# of every ymm is volatile across one, so `conservative_producers` searches
# back only that far. The `lea` puts `target` in `blocked` -- an address
# something can reach -- while naming no branch that goes there, so the walk
# arrives at a join whose predecessors it cannot enumerate and gives up.
# And the `vxorps` is a VEX.128 write with a same-length SSE form, so it is
# patched in place, which is what stops it zeroing [255:128].
#
# The reader sits on a never-taken path for Finding 233's reason: the repair
# leaves sites un-lowered, and surviving VEX faults on this host.
PROGRAMS["conservative"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm0		/* the live path: a pair, lowered */
	vmovups	%ymm0, (%rdi)
	call	helper			/* the ABI bound for the search back */
	leaq	target(%rip), %rax	/* blocks `target`, naming no branch to it */
	movl	$1, %ecx
	testl	%ecx, %ecx
	jne	after			/* always taken */
	vxorps	%xmm0, %xmm0, %xmm0	/* patched in place; stops zeroing */
target:
	vaddps	%ymm0, %ymm0, %ymm1	/* survives; its source is unresolvable */
after:
	movl	16(%rdi), %eax		/* 77 from the copy */
	addq	$40, %rsp
	ret
helper:
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 77, 6, 7, 8
""")


# A switch dispatch, which no fixture had. `switch_targets` reads the
# dispatch rather than guessing at the table -- Finding 174 measured the
# guessing approach at chance, 3 of 14,574 targets real -- and `verify`
# fails when dispatches are recognised and no table resolves, because that
# is what a broken resolver looks like. Finding 196 built that floor after
# an image base added twice returned zero tables for a whole build and the
# totals read as neutral.
#
# The pattern it recognises is exact, so the fixture writes it exactly:
# %r9 holds __ImageBase, the table entries are RVAs, and the dispatch is
# mov/add/jmp. The table sits after `func_end` with its entries written as
# `target - 0x140000000`, which is what an MSVC x64 table holds.
#
# Never executed: `jmp *%rcx` on the live path would leave the answer at the
# mercy of the table, and the check is static -- a dispatch is recognised by
# reading the listing, not by running it.
PROGRAMS["switchtable"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm0		/* the live path: a pair, lowered */
	vmovups	%ymm0, (%rdi)
	movl	16(%rdi), %eax		/* 77 from the copy */
	addq	$40, %rsp
	ret
dead:
	movabsq	$0x140000000, %r9	/* __ImageBase */
	xorl	%eax, %eax
	movl	0x1040(%r9,%rax,4), %ecx
	addq	%r9, %rcx
	jmp	*%rcx
case0:
	nop
case1:
	nop
	ret
func_end:
	.p2align 5
table:	.long	0x103a			/* case0, as an RVA */
	.long	0x103b			/* case1 */
source:	.long 1, 2, 3, 4
	.long 77, 6, 7, 8
""")


# **Constants at addresses sixteen does not divide**, as rav1e's assembly
# packs its byte shuffles: the operand is fixed, so it was taken for an
# aligned one, and the legacy form of each of these faults. The first fits
# in place and may not stay there; the second needs a copy first. Finding
# 406.
PROGRAMS["unalignedfixed"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vpxor	%xmm0, %xmm0, %xmm0
	vpaddd	odd(%rip), %xmm0, %xmm0		/* 30 */
	vpaddd	odd+4(%rip), %xmm0, %xmm1	/* 30 + 47 */
	vmovd	%xmm1, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
	.long	0
odd:	.long	30, 47, 0, 0, 0
""")


# **The dispatch Starfield has 26 of that the matcher did not know**, at
# 0x1434a5eb8 for one: the load writes over the register its base was in, so
# the base is loaded again into another. The second case is reached through
# the table alone, with the answer already in `xmm0`, and stands where the
# window of the four-byte `vaddss` above it would reach. Finding 405.
PROGRAMS["switchfar"] = (77, """
	.text
	.globl _start
_start:
here:					/* local, so `as` settles it */
	subq	$40, %rsp
	vzeroupper
	movss	vals(%rip), %xmm1	/* 30.0 */
	movss	vals+4(%rip), %xmm2	/* 40.0 */
	movss	vals+8(%rip), %xmm0	/* 77.0 */
	movl	$1, %eax
	leaq	here - 0x1000(%rip), %rcx	/* __ImageBase */
	movl	table - here + 0x1000(%rcx,%rax,4), %ecx
	leaq	here - 0x1000(%rip), %rax
	addq	%rax, %rcx
	jmp	*%rcx
case0:
	vaddss	%xmm1, %xmm2, %xmm0
case1:
	cvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
table:	.long	case0 - here + 0x1000
	.long	case1 - here + 0x1000
	.long	0
vals:	.float	30.0, 40.0, 77.0
""")


# **And with a case that cannot happen between the two**, for which MSVC
# writes a null: the table was read up to it. Finding 430.
PROGRAMS["switchhole"] = (77, PROGRAMS["switchfar"][1].replace(
	"movl	$1, %eax", "movl	$2, %eax").replace(
	"	.long	case1", "	.long	0\n	.long	case1"))

# The same where one register holds the base throughout, which another
# reader takes.
PROGRAMS["switchholenear"] = (77, PROGRAMS["switchhole"][1].replace(
	"	leaq	here - 0x1000(%rip), %rax\n	addq	%rax, %rcx",
	"	addq	%rdx, %rcx").replace(
	"%rcx	/* __ImageBase */", "%rdx").replace(
	"(%rcx,%rax,4), %ecx", "(%rdx,%rax,4), %ecx"))


# **And with its index multiplied beforehand**, as dav1d's assembly does where
# it reads a second table by the same index: the load has no scale then, and
# went unread. A window over the second case is the same death. Finding 429.
PROGRAMS["switchscaled"] = (77, PROGRAMS["switchfar"][1].replace(
	"leaq	here - 0x1000(%rip), %rcx	/* __ImageBase */",
	"shll	$2, %eax").replace(
	"movl	table - here + 0x1000(%rcx,%rax,4), %ecx\n"
	"	leaq	here - 0x1000(%rip), %rax",
	"leaq	table(%rip), %rcx\n"
	"	movslq	(%rcx,%rax,1), %rax").replace(
	"case0 - here + 0x1000", "case0 - table").replace(
	"case1 - here + 0x1000", "case1 - table"))


# **The same dispatch with its table out of reach**: the base comes from
# memory, so no `lea` says where the table is, and a signed offset is not
# MSVC's, from the image's base. The tool has to say that it does not know;
# `check-verify` reads that it does. Finding 405.
PROGRAMS["switchlost"] = (77, PROGRAMS["switchfar"][1].replace(
	"leaq	here - 0x1000(%rip), %rcx	/* __ImageBase */",
	"movq	base(%rip), %rcx").replace(
	"leaq	here - 0x1000(%rip), %rax", "movq	base(%rip), %rax").replace(
	"movl	table", "movslq	table").replace("%rax,4), %ecx",
	                                       "%rax,4), %rcx").replace(
	"case0:\n	vaddss	%xmm1, %xmm2, %xmm0\n", "case0:\n").replace(
	"vals:	.float", "	.p2align 3\nbase:	.quad	0x140000000\nvals:	.float"))


# Register-source 256-bit arithmetic, which is refused without permanent
# slots and lowered with them. `vpaddd %ymm1,%ymm2,%ymm2` is the `lanereg`
# shape: the second source is a REGISTER, so its upper half lives in a slot
# of its own and the operation has to reach it there. A span's slot table is
# local, so it answers None and the member is refused -- the single refusal
# behind 1,875 "arithmetic rather than a copy" sites.
#
# The answer is deliberately in the UPPER half: element 4 sits at offset 16,
# so 77 can only be right if the high halves were added and stored. A
# lowering that operated on the low half twice returns 7.
PROGRAMS["laneregadd"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm1
	vmovups	0x20(%rsi), %ymm2
	vpaddd	%ymm1, %ymm2, %ymm2	/* lanereg: second source is a register */
	vmovups	%ymm2, (%rdi)
	movl	16(%rdi), %eax		/* upper half: 70 + 7 = 77 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 70, 6, 7, 8
	.long 0, 0, 0, 0
	.long 7, 0, 0, 0
""")


# The invariant's control: a region that reads a ymm defined OUTSIDE it.
# `region_members` refuses this today, and the refusal is soundness rather
# than bookkeeping -- 3,378 sites after a call, 1,079 after a jump, 926 at a
# branch target. A permanent slot only carries the right value if whatever
# defined the register outside also maintained it.
#
# The branch is what splits the two regions: `here` is a branch target, so
# the region below it did not define %ymm1. The answer is again in the upper
# half -- 70 + 7 -- so a region that reads an unmaintained slot returns 7,
# and one reading a maintained slot returns 77. That difference is the whole
# invariant, expressed as a number.
PROGRAMS["crossregion"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	movq	%rsp, %rdi
	vmovups	(%rsi), %ymm1		/* defines %ymm1 */
	movl	$1, %ecx
	testl	%ecx, %ecx
	jne	here			/* always taken; `here` is a branch target */
here:
	vmovups	0x20(%rsi), %ymm2	/* a new region starts here */
	vpaddd	%ymm1, %ymm2, %ymm2	/* reads %ymm1, defined outside it */
	vmovups	%ymm2, (%rdi)
	movl	16(%rdi), %eax		/* upper half: 70 + 7 = 77 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 70, 6, 7, 8
	.long 0, 0, 0, 0
	.long 7, 0, 0, 0
	/* A TLS directory, because a PERMANENT slot has nowhere else to
	   live: the callee home space is two slots wide and a borrowed
	   frame lasts one window, while a register's slot has to outlive
	   every window in the image. Without this the unconditional
	   lowering refuses every site here and the control cannot fire --
	   which is what it did when it was first written. The zero fill
	   this asks for is a build argument, so `check-shadow-pe` can run
	   the A/B that makes the number mean something. Finding 246. */
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# The lane operations, routed to slot moves rather than refused.
# `vextractf128 $1` reads the source's upper half -- a slot -- and
# `vinsertf128 $1` writes the destination's, so each is a 16-byte move once
# the halves are separately addressable. 510 sites in Starfield are these
# four mnemonics, and every one was refused as "no legacy encoding" until
# Finding 246 read that set correctly: it forbids PREFIX-STRIPPING them, not
# emitting them.
#
# **Two answers, because the shape has two halves and only one is obvious.**
# 77 comes back from the extracted upper half, which is the move. 0 comes
# back from ymm2's upper half, which is the part a careless lowering drops:
# `vextractf128` writes %xmm2 with a VEX.128 instruction, and a VEX.128
# write ZEROES bits 255:128 -- so the destination's own slot has to be
# zeroed, not left holding what it had. Summing them means either half
# failing changes the answer.
#
# **ymm2 is loaded with 222 first, and that load IS the test.** The
# per-thread block arrives zero-filled from the loader, so a slot nothing
# ever wrote reads 0 anyway -- the first draft read 0 out of an untouched
# slot and called that proof the zeroing had happened. Sabotaged, it scored
# 77: the term could not fail. With 222 in the slot beforehand it can.
PROGRAMS["laneswap"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vmovups	0x40(%rsi), %ymm2	/* POISON: 222 into ymm2's slot, so the */
					/* zeroing has something to clear */
	vmovups	0x20(%rsi), %ymm3	/* defined, so nothing reads a stale half */
	vmovups	(%rsi), %ymm1
	vextractf128 $0x1, %ymm1, %xmm2	/* xmm2 = ymm1 upper; ymm2 upper = 0 */
	vinsertf128 $0x1, %xmm2, %ymm3, %ymm3	/* ymm3 upper = xmm2 */
	vmovups	%ymm3, (%rdi)
	vmovups	%ymm2, 0x20(%rdi)
	movl	16(%rdi), %eax		/* 77, carried through both lane ops */
	addl	48(%rdi), %eax		/* + 0, because the VEX.128 write zeroed */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 4
	.long 77, 6, 7, 8
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 111, 111, 111, 111
	.long 222, 222, 222, 222
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# The three lane forms `laneswap` does not reach: a lane permute, and the
# memory operands of extract and insert. All three are slot moves once the
# halves are separately addressable, and none of them is arithmetic.
#
# **Two answers again, from two different mechanisms.** 70 comes back
# through `vperm2f128` and `vextractf128`-to-memory: the permute swaps
# ymm0's halves, so the half extracted to memory is the one that started
# LOW, and a permute that did nothing would store 7 instead. 7 comes back
# through `vinsertf128`-from-memory. 10 comes back through a SECOND
# permute with `$0x20`, which selects the other source's low half -- a
# different selector value, so the twelve sites in Starfield are covered
# by their two immediates rather than by one. 60 + 7 + 10 = 77, so none of
# the three can fail quietly.
#
# **The extract-to-memory form writes no ymm**, which is the difference
# from the register form: there is no destination slot to zero, because
# the destination is sixteen bytes of memory.
PROGRAMS["lanemem"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vmovups	(%rsi), %ymm0		/* lo = 60, hi = 7 */
	vmovups	0x40(%rsi), %ymm1	/* defined, so nothing reads a stale half */
	vmovups	0x60(%rsi), %ymm2	/* lo = 10 */
	vperm2f128 $0x1, %ymm0, %ymm0, %ymm0	/* swap: lo = 7, hi = 60 */
	vextractf128 $0x1, %ymm0, (%rdi)	/* upper half -> memory, = 60 */
	vinsertf128 $0x1, 0x20(%rsi), %ymm1, %ymm1	/* ymm1 upper = 7 */
	vmovups	%ymm1, 0x20(%rdi)
	vperm2f128 $0x20, %ymm2, %ymm1, %ymm3	/* hi = ymm2 LOW, the other
						   selector: 2 rather than 1 */
	vmovups	%ymm3, 0x40(%rdi)
	movl	(%rdi), %eax		/* 60, only if the permute really swapped */
	addl	48(%rdi), %eax		/* + 7 from the insert's memory operand */
	addl	80(%rdi), %eax		/* + 10 from the $0x20 selector */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 60, 0, 0, 0
	.long 7, 0, 0, 0
	.long 7, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 10, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# The broadcasts, which under this representation are the ordinary SSE
# broadcast plus one more store: both halves of the result are the same
# 128 bits, so the slot copy IS the 256-bit part. All four forms that occur
# in Starfield, and each answer is read from the LAST LANE of the UPPER
# half. Upper, so a lowering that produced a correct low half and no slot
# scores zero; last, so one that set lane 0 and skipped the shuffle scores
# zero too. The first draft read lane 0 and would have passed a broadcast
# that broadcast nothing.
#
# **Only ymm0 and xmm1 are used**, deliberately: Win64 makes just xmm0
# through xmm5 volatile, so a fixture naming six of them leaves the
# lowering no helper and is refused for a reason that has nothing to do
# with broadcasts. The first draft did exactly that.
#
# 20 + 7 + 40 + 10 = 77: vbroadcastss from memory, vbroadcastss from a
# register, vpbroadcastd from a register, and vbroadcastsd from memory,
# which needs no shuffle because movddup duplicates the low quadword by
# itself.
PROGRAMS["bcast"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vbroadcastss (%rsi), %ymm0		/* 20, from memory */
	vmovups	%ymm0, (%rdi)
	vmovups	0x10(%rsi), %xmm1
	vbroadcastss %xmm1, %ymm0		/* 7, from a register */
	vmovups	%ymm0, 0x20(%rdi)
	vmovups	0x20(%rsi), %xmm1
	vpbroadcastd %xmm1, %ymm0		/* 40, integer domain */
	vmovups	%ymm0, 0x40(%rdi)
	vbroadcastsd 0x30(%rsi), %ymm0		/* 10, 64-bit, no shuffle */
	vmovups	%ymm0, 0x60(%rdi)
	movl	28(%rdi), %eax			/* the LAST lane of each upper half: */
	addl	60(%rdi), %eax			/* upper, so the slot copy is tested, */
	addl	92(%rdi), %eax			/* and last, so the splat is too -- at */
	addl	120(%rdi), %eax			/* lane 0 a missing shuffle would pass */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 20, 0, 0, 0
	.long 7, 0, 0, 0
	.long 40, 0, 0, 0
	.long 10, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# The cross-lane 64-bit permutes, whose source is memory -- which is what
# makes them easy rather than hard. Every quadword of the source has its
# own address, so each output quadword is a 64-bit load and no shuffle unit
# is involved: `movsd` fills the low half and zeroes the high one, `movhpd`
# then fills the high one.
#
# Source quadwords are 1, 3, 5, 70. `$0x1b` reverses them to 70, 5, 3, 1
# and `$0x4e` swaps the 128-bit halves to 5, 70, 1, 3, so every selector
# value 0 through 3 is exercised. 70 + 1 + 5 + 1 = 77, and two of the four
# terms are read from an UPPER half, which is a slot.
#
# **The read positions are deliberately ASYMMETRIC between the two
# immediates.** `$0x1b` and `$0x4e` differ by exactly one bit per selector,
# so a lowering that inverted that bit would swap the two results -- and
# the first draft read the same offsets from both, which makes the sum
# invariant under exactly that swap. It scored 77 with the selector
# sabotaged. Reading offset 0 from one and offsets 8 and 24 from the other
# breaks the symmetry: the sabotage now scores 81.
#
# The third site uses a SIB memory operand, because `offset_operand` has to
# grow a displacement on an operand that has none and the base+index form
# is where that is easiest to get wrong.
PROGRAMS["permmem"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	xorl	%eax, %eax
	vpermq	$0x1b, (%rsi), %ymm0		/* reverse: 70, 4, 2, 1 */
	vmovups	%ymm0, (%rdi)
	vpermq	$0x4e, (%rsi), %ymm0		/* swap halves: 4, 70, 1, 2 */
	vmovups	%ymm0, 0x20(%rdi)
	vpermpd	$0x1b, (%rsi,%rax,8), %ymm0	/* the same, through a SIB */
	vmovups	%ymm0, 0x40(%rdi)
	movl	(%rdi), %eax			/* 70 */
	addl	48(%rdi), %eax			/* 1, an UPPER half */
	addl	72(%rdi), %eax			/* 5 */
	addl	88(%rdi), %eax			/* 1, an UPPER half */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.quad 1, 3, 5, 70
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# The variable-control in-lane permute. `vpermilps` permutes within each
# 128-bit half by that half's own control, and never across -- which is
# what makes the 256-bit form exactly two of the 128-bit one rather than a
# new problem. `lower_permilps` already emits the 128-bit sequence; this
# fixture is about calling it twice and moving the halves.
#
# Operand order is control, data, destination, and it is the easy thing to
# get backwards: VEX.vvvv holds the DATA and r/m the CONTROL, which is the
# opposite way round from vpermd. Reversed, it permutes the control by the
# data -- nonsense that still runs.
#
# data     = 5, 2, 3, 4 | 70, 2, 0, 0
# control  = 0, 0, 0, 0 | 0x101, 0x104, 0, 0
#
# **The control values carry rubbish above bit 1 on purpose.** The SDM says
# bits 31:2 of each element are ignored and the compiler really does emit
# controls with junk up there, so 0x101 must select element 1 and 0x104
# element 0. A lowering that skipped the mask would index with 0x101 and
# read somewhere else entirely.
#
# 5 from the low half, then 2 and 70 from the upper half, which is a slot.
PROGRAMS["permil"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vmovups	(%rsi), %ymm0		/* data */
	vmovups	0x20(%rsi), %ymm1	/* control, with rubbish above bit 1 */
	vpermilps %ymm1, %ymm0, %ymm2
	vmovups	%ymm2, (%rdi)
	movl	(%rdi), %eax		/* 5, the low half's own permute */
	addl	16(%rdi), %eax		/* 2, upper half element 0 */
	addl	20(%rdi), %eax		/* 70, upper half element 1 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 5, 2, 3, 4
	.long 70, 2, 0, 0
	.long 0, 0, 0, 0
	.long 0x101, 0x104, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# One dead general-purpose register, which is what the block pointer costs
# after Finding 247 and half of what it cost before. Six of the seven
# volatile GPRs are live across the site -- set above it, read below it --
# so only r11 is dead, and the old sequence would have refused this outright
# with "fewer than two dead GPRs for the block".
#
# The register the index borrows is therefore a LIVE one, saved into an xmm
# and put back three instructions later. It is the borrowed register's own
# value that a missing restore destroys: the tool takes the lowest volatile
# it did not pick for the block, which is rax, and rax is the accumulator.
#
# **rax holds 40 rather than 1, and that is not arbitrary.** What a missing
# restore leaves in it is the module's TLS index, a small number -- with
# rax = 1 the sabotage scored 76, one away from passing, and it would have
# PASSED outright on a machine whose index happened to be 1. At 40 the
# margin is the whole term and no plausible index can close it.
#
# 40 + 2 + 3 + 4 + 5 + 6 = 60, and 60 + 17 = 77, the 17 from an upper half.
PROGRAMS["onegpr"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	movl	$40, %eax		/* large on purpose: see below */
	movl	$2, %ecx
	movl	$3, %edx
	movl	$4, %r8d
	movl	$5, %r9d
	movl	$6, %r10d
	vbroadcastss (%rsi), %ymm0	/* 56, and it needs the block */
	vmovups	%ymm0, (%rdi)
	addl	%ecx, %eax		/* every one of the six is read here, */
	addl	%edx, %eax		/* so all six were live ACROSS the site */
	addl	%r8d, %eax
	addl	%r9d, %eax
	addl	%r10d, %eax		/* eax = 60 */
	addl	16(%rdi), %eax		/* + 17 from the upper half */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 17, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **`onegpr`, with the last register live only through a name nobody
# wrote.** `mul %ecx` multiplies by `rax` and objdump prints only `%ecx`.
# The product's low half is then thrown away, as a division by a constant
# does, so a liveness that reads operand text sees `rax` next mentioned by
# a full write and calls it dead across the site. The other five volatiles
# are live by name, `rax` is the only one left, and the block pointer goes
# there. Finding 391.
#
# 2^30 * 160 is 40 * 2^32, so edx = 40; 40 + 4 + 5 + 6 + 5 = 60, and
# 60 + 17 = 77, the 17 from an upper half.
PROGRAMS["implicitgpr"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	movl	$160, %ecx
	movl	$4, %r8d
	movl	$5, %r9d
	movl	$6, %r10d
	movl	$5, %r11d
	movl	$0x40000000, %eax	/* read by the mul and by nothing else */
	vbroadcastss (%rsi), %ymm0	/* 56, and it needs the block */
	vmovups	%ymm0, (%rdi)
	mull	%ecx			/* edx = 40 */
	movl	16(%rdi), %eax		/* 17, and the product's low half gone */
	addl	%edx, %eax
	addl	%r8d, %eax
	addl	%r9d, %eax
	addl	%r10d, %eax
	addl	%r11d, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 17, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A negation is not a zeroing**, though its operands name one register:
# `vxorps signs(%rip),%xmm5,%xmm5` reads xmm5. The subtract has its second
# source for destination and needs a scratch; xmm0 and xmm1 are its own,
# xmm2 to xmm4 are read further on, and xmm5 is next named by the negation.
# Taken for dead, it lost -20 to a copy of the subtract's operand.
# Finding 395.
#
# 10 - 3 = 7, and 7 + 20 + 10 + 20 + 20 = 77.
PROGRAMS["negated"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	vmovss	ten(%rip), %xmm2
	vmovss	twenty(%rip), %xmm3
	vmovss	twenty(%rip), %xmm4
	vmovss	minus(%rip), %xmm5
	vmovss	three(%rip), %xmm0
	vmovss	ten(%rip), %xmm1
	vsubss	%xmm0, %xmm1, %xmm0	/* the site: dst is src2 */
	vxorps	signs(%rip), %xmm5, %xmm5
	vaddss	%xmm5, %xmm0, %xmm0
	vaddss	%xmm2, %xmm0, %xmm0
	vaddss	%xmm3, %xmm0, %xmm0
	vaddss	%xmm4, %xmm0, %xmm0
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 4
signs:	.long 0x80000000, 0x80000000, 0x80000000, 0x80000000
three:	.float 3.0
ten:	.float 10.0
twenty:	.float 20.0
minus:	.float -20.0
""")


# NO dead general-purpose register at all, which is 949 of the sites the
# unconditional lowering refuses and 415 of them have what this one has: a
# callee home space. All seven volatiles are set above the site and read
# below it, so every one is live across it and `window_gpr_free` is empty.
#
# The `call` is not decoration -- it is what makes the 32 bytes of home
# space real. Without it the function is a leaf, nothing can be lent, and
# the site is refused.
#
# **The two registers borrowed need only be UNNAMED in the window, not
# dead**, because they are saved and given back. The window here names only
# rsi and rdi, both non-volatile, so the tool takes r11 for the block and
# r10 for the index -- and both hold values the sum needs.
#
# 10 + 1 + 1 + 1 + 1 + 20 + 40 = 74, and 74 + 3 = 77. r10 carries 20 and
# r11 carries 40, so a lost index restore and a lost block restore are
# separately visible and neither is one away from passing: what a missing
# index restore leaves behind is the small TLS index, and a missing block
# restore leaves a whole pointer.
# **`nogpr` again, with an import table.** `--teb-scratch=auto` asks the
# process for its scratch bytes rather than naming an offset, so the
# callback that fills the displacements in calls `TlsAlloc` -- and calls
# it through the image's own IAT, because a TLS callback runs after the
# loader has resolved imports and an entry the image already has is a
# pointer that is already correct. `GetCurrentProcess` and
# `TerminateProcess` are the refusal path, taken when a slot lands at 64
# or above where the register-free range ends.
#
# Nothing in the assembly below references any of them. The rewriter
# finds the IAT by reading the import table, so what the fixture owes is
# a valid table and not a call site. Finding 297.
IMPORTS = {"tebauto": [("KERNEL32.dll", ["TlsAlloc", "GetCurrentProcess",
                                         "TerminateProcess"])]}

PROGRAMS["nogpr"] = (77, """
	.text
	.globl _start
_start:
	subq	$56, %rsp		/* 32 of home space, and alignment */
	vzeroupper
	call	helper			/* makes the home space real */
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	movl	$10, %eax
	movl	$1, %ecx
	movl	$1, %edx
	movl	$1, %r8d
	movl	$1, %r9d
	movl	$20, %r10d		/* the index borrow takes this one */
	movl	$40, %r11d		/* and the block borrow this one */
	vbroadcastss (%rsi), %ymm0	/* the site: nothing is dead here */
	vmovups	%ymm0, (%rdi)
	addl	%ecx, %eax		/* all seven are read below the site, */
	addl	%edx, %eax		/* which is what makes them live across */
	addl	%r8d, %eax
	addl	%r9d, %eax
	addl	%r10d, %eax
	addl	%r11d, %eax		/* eax = 74 */
	addl	16(%rdi), %eax		/* + 3 from an upper half */
	addq	$56, %rsp
	ret
helper:
	ret
func_end:
	.p2align 5
source:	.long 3, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **The same program, and deliberately the same text.** `tebauto` exists
# to be `nogpr` with an import table, so it takes `nogpr`'s source rather
# than carrying a copy of it: two assembly listings kept in step by hand
# is how a fixture stops testing what its neighbour tests. What differs
# is `IMPORTS`, which is the whole point of the fixture.
PROGRAMS["tebauto"] = PROGRAMS["nogpr"]


# NO free vector register, which is 1,455 of the sites the unconditional
# lowering refuses. All six volatile xmm are loaded above the site and read
# below it, so `region_helpers` offers nothing -- Win64 makes only xmm0
# through xmm5 volatile, and every one of them is live here.
#
# The site is a load and a store, and **a 16-byte move needs no vector
# register**: two 8-byte `mov`s through a general-purpose one do the same
# work. That is the difference between this and the arithmetic shapes,
# which have to apply a packed operation and cannot be helped this way.
#
# The loads use legacy `movss` rather than `vmovss` so that holding the
# vector registers busy does not itself create 256-bit work to lower.
#
# **The distance between the load and the store is what makes this reach
# the unconditional lowering at all.** Adjacent, they are a `pair`, which
# takes the site long before `unit` is offered -- the first draft scored 77
# with the unit path never asked, and the second had `pair` span them across
# a swallowed branch and lower one site while `unit` took the other, which
# is incoherent and died at 29. Six instructions apart they are two windows
# of one member each, which is the shape 883 of the 1,455 refused windows
# have.
#
# 6 x 2.0 = 12 proves all six survived, and 65 comes from the upper half,
# which only exists if the move through a GPR carried it. 12 + 65 = 77.
PROGRAMS["noxmm"] = (77, """
	.text
	.globl _start
_start:
	subq	$56, %rsp
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	movss	two(%rip), %xmm0
	movss	two(%rip), %xmm1
	movss	two(%rip), %xmm2
	movss	two(%rip), %xmm3
	movss	two(%rip), %xmm4
	movss	two(%rip), %xmm5
	vmovups	(%rsi), %ymm7		/* the load: no xmm is free, so its */
					/* upper half moves through a GPR */
	addss	%xmm1, %xmm0		/* every volatile xmm is read here, */
	addss	%xmm2, %xmm0		/* which is what makes them live across */
	addss	%xmm3, %xmm0		/* -- and the distance keeps a `pair` */
	addss	%xmm4, %xmm0		/* from spanning the two sites */
	addss	%xmm5, %xmm0
	cvttss2si %xmm0, %eax		/* 12, if all six survived */
	vextractf128 $0x1, %ymm7, %xmm6	/* reads the slot the mover wrote */
	movups	%xmm6, (%rdi)
	addl	(%rdi), %eax		/* + 65, only if the GPR carried it */
	addq	$56, %rsp
	ret
func_end:
	.p2align 4
two:	.float 2.0
	.p2align 5
source:	.long 0, 0, 0, 0
	.long 65, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")

# **`noxmm` with both memory sides RIP-relative, and the store the one that
# matters.** The mover emits a store as the slot load and then the memory
# `mov`, and a RIP displacement counts from the end of its own instruction:
# placed at the pair's start, each upper-half store landed seven bytes --
# one slot load -- past its target, over whatever followed. 179 such stores
# in Starfield, and `noxmm` could not see it, its operands being `(%rsi)` and
# `(%rdi)`. Finding 342.
#
# Every volatile xmm stays live across both sites, so neither has a helper.
# The filler between them is integer work, which keeps the two sites from
# pairing without reading -- and so freeing -- any vector register.
#
# 6 x 2.0 = 12, and 65 is read from the stored upper half: misplaced, it is
# never written there and reads 0. `guard`, right after `sink`, must still
# be 0, and the misplaced second half writes `source`'s last qword across
# it, so the set byte at source+27 lands at guard+2. 12 + 65 + 0 = 77.
PROGRAMS["ripstore"] = (77, """
	.text
	.globl _start
_start:
	subq	$56, %rsp
	movss	two(%rip), %xmm0
	movss	two(%rip), %xmm1
	movss	two(%rip), %xmm2
	movss	two(%rip), %xmm3
	movss	two(%rip), %xmm4
	movss	two(%rip), %xmm5
	vmovups	source(%rip), %ymm7	/* RIP load, upper half by a GPR */
	movl	$3, %ecx		/* integer filler: keeps the two */
	addl	%ecx, %ecx		/* sites apart without reading */
	addl	%ecx, %ecx		/* a vector register */
	addl	%ecx, %ecx
	addl	%ecx, %ecx
	addl	%ecx, %ecx
	vmovups	%ymm7, sink(%rip)	/* RIP store, upper half by a GPR */
	addss	%xmm1, %xmm0		/* every volatile xmm read here, so */
	addss	%xmm2, %xmm0		/* all were live at both sites */
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	addss	%xmm5, %xmm0
	cvttss2si %xmm0, %eax		/* 12, if all six survived */
	addl	sink+16(%rip), %eax	/* + 65, only if the store landed */
	addl	guard(%rip), %eax	/* + 0, unless it landed past it */
	addq	$56, %rsp
	ret
func_end:
	.p2align 4
two:	.float 2.0
	.p2align 5
source:	.long 0, 0, 0, 0
	.long 65, 0, 0x01000000, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
guard:	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# The run-borrow defect of Finding 252, kept as its own fixture because a
# control shared with another test is a control that dies when that test is
# reshaped -- which is exactly what happened: `noxmm` grew a `vextractf128`
# to read the slot, stopped being a load-and-store run, and both the fixed
# and the broken tool then answered 29.
#
# Six instructions between the load and the store, all naming volatile xmm,
# so `assign_helpers` borrows a register and the passengers are re-emitted
# between the carry-load and the carry-store. Broken, the run borrows one
# the passengers name and the program computes **10**; fixed, it declines
# the site, the VEX survives and the program dies at **29**.
PROGRAMS["runborrow"] = (77, """
	.text
	.globl _start
_start:
	subq	$56, %rsp
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	movss	two(%rip), %xmm0
	movss	two(%rip), %xmm1
	movss	two(%rip), %xmm2
	movss	two(%rip), %xmm3
	movss	two(%rip), %xmm4
	movss	two(%rip), %xmm5
	vmovups	(%rsi), %ymm7		/* the run's load ... */
	addss	%xmm1, %xmm0		/* ... six passengers, every one of */
	addss	%xmm2, %xmm0		/* which names a volatile xmm ... */
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	addss	%xmm5, %xmm0
	cvttss2si %xmm0, %eax		/* 12 */
	vmovups	%ymm7, (%rdi)		/* ... and the run's store */
	addl	16(%rdi), %eax		/* + 65 from the upper half */
	addq	$56, %rsp
	ret
func_end:
	.p2align 4
two:	.float 2.0
	.p2align 5
source:	.long 0, 0, 0, 0
	.long 65, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
""")


# A 256-bit register-to-register move, which the shape walk refused as "a
# register-to-register move" along with 57 conversions and a mask extract
# that are nothing of the kind. Only the moves are moves: the low half is
# the same instruction one width down and the upper half is sixteen bytes
# from one slot to another, wanting no vector register of its own.
#
# The answer travels ymm1 -> slot(1) -> slot(2) -> xmm6 -> memory, so a
# move that copied only the low half, or copied the wrong slot, returns 0.
#
# **ymm3 is loaded in between, and that load is the whole test.** A load
# leaves the upper half it just moved sitting in the helper, so a `regmove`
# that WROTE the helper to its destination slot without READING its source
# slot first would still write the right value -- the first draft of this
# fixture scored 77 with exactly that sabotage applied, right by
# coincidence. Loading ymm3 puts 11 in the helper instead, so the missing
# read now scores 11.
PROGRAMS["regmove"] = (77, """
	.text
	.globl _start
_start:
	subq	$56, %rsp
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vmovups	(%rsi), %ymm1		/* slot(1) gets 77 */
	vmovups	0x20(%rsi), %ymm3	/* slot(3) gets 11, and the helper now */
					/* holds 11 rather than 77 */
	vmovups	%ymm1, %ymm2		/* the move: slot(1) -> slot(2) */
	vextractf128 $0x1, %ymm2, %xmm6	/* reads slot(2) */
	movups	%xmm6, (%rdi)
	movl	(%rdi), %eax
	addq	$56, %rsp
	ret
func_end:
	.p2align 5
source:	.long 0, 0, 0, 0
	.long 77, 0, 0, 0
	.long 0, 0, 0, 0
	.long 11, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# NO free vector register at all, and an ARITHMETIC site -- which a
# general-purpose mover cannot serve, because a packed operation has to
# happen in a vector register whatever else is free.
#
# What serves it is xmm6 and xmm7, which this function SAVES in its
# prologue and declares with UWOP_SAVE_XMM128. That declaration is the
# whole precondition: on a fault the unwinder restores those two from this
# function's own slots, so a borrow that clobbers them cannot lose the
# caller's value. Finding 124 refused xmm6-xmm15 outright for want of
# exactly that guarantee; Finding 255 makes it a condition instead.
#
# All six volatile xmm are held live across the site by the movss loads
# above and the addss chain below, so `region_helpers` offers nothing.
#
# 12 from the six volatiles, 3 from xmm6 and 62 from the upper half of the
# vpaddd, which only exists if a borrowed register carried it.
#
# **xmm6 holds 3.0 ACROSS the site, and that is deliberate.** The first
# draft loaded it only in the prologue and never read it again, so a borrow
# that clobbered it without saving would have gone unnoticed -- the fixture
# would have proved the borrow happened and not that it was given back.
PROGRAMS["nonvol"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	movups	%xmm6, 0x20(%rsp)	/* the prologue saves, and the unwind */
	movups	%xmm7, 0x30(%rsp)	/* codes say so -- see SAVES */
prologue_end:
	call	helper			/* makes the home space real */
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	movss	three(%rip), %xmm6	/* LIVE across the site: the borrow */
					/* must give this back */
	movss	two(%rip), %xmm0
	movss	two(%rip), %xmm1
	movss	two(%rip), %xmm2
	movss	two(%rip), %xmm3
	movss	two(%rip), %xmm4
	movss	two(%rip), %xmm5
	vmovups	(%rsi), %ymm8
	vmovups	0x20(%rsi), %ymm9
	vpaddd	%ymm8, %ymm9, %ymm9	/* lanereg: wants TWO vector registers */
	vmovups	%ymm9, (%rdi)
	addss	%xmm1, %xmm0		/* every volatile xmm is read here */
	addss	%xmm2, %xmm0
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	addss	%xmm5, %xmm0
	addss	%xmm6, %xmm0		/* + 3, only if xmm6 came back */
	cvttss2si %xmm0, %eax		/* 15 */
	addl	16(%rdi), %eax		/* + 62 from the upper half */
	movups	0x20(%rsp), %xmm6
	movups	0x30(%rsp), %xmm7
	addq	$72, %rsp
	ret
helper:
	ret
func_end:
	.p2align 4
two:	.float 2.0
three:	.float 3.0
	.p2align 5
source:	.long 0, 0, 0, 0
	.long 57, 0, 0, 0
	.long 0, 0, 0, 0
	.long 5, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **The same saved pair with no home space, and the volatiles NAMED.**
# `nonvol` borrows xmm6 into the callee home space; here the caller's
# shadow is read again after the site, so neither lends anything and the
# borrow falls to the block's scratch slots, which took only volatile
# registers no member touches. Here the window -- the `vaddpd`, a branch
# target so it cannot widen backwards, and the `addss` that makes it five
# bytes -- names xmm0-4, so one volatile is
# loose where `lanereg3` wants two helpers. xmm6 and xmm7, which the
# prologue saves, are the rest. `0x14374e622` in Starfield, a packed `sin`
# saving xmm6-15. 4 + 2 + 3 + 3 = 12 from the scalars, the last two only
# if the stash gave them back, and 30 + 35 = 65 from the upper lane.
# Finding 368.
PROGRAMS["savedstash"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	movups	%xmm6, 0x20(%rsp)	/* the prologue saves, and the unwind */
	movups	%xmm7, 0x30(%rsp)	/* codes say so -- see SAVES */
prologue_end:
	movq	%rbx, 0x50(%rsp)	/* the caller's shadow, read again */
					/* below, so it lends nothing */
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	movss	three(%rip), %xmm6	/* LIVE across the site */
	movss	three(%rip), %xmm7
	vmovupd	(%rsi), %ymm2
	vmovupd	0x20(%rsi), %ymm3
	movss	two(%rip), %xmm1
	movss	two(%rip), %xmm4
	movss	two(%rip), %xmm5
	jmp	site			/* a target cannot widen backwards */
site:
	vaddpd	%ymm2, %ymm3, %ymm0	/* lanereg3: wants two helpers */
	addss	%xmm4, %xmm1		/* the window's fifth byte: xmm1, xmm4 */
	vmovupd	%ymm0, (%rdi)
	addss	%xmm5, %xmm1		/* 6 */
	addss	%xmm6, %xmm1		/* + 3, only if xmm6 came back */
	addss	%xmm7, %xmm1		/* + 3, only if xmm7 came back */
	cvttss2si %xmm1, %eax		/* 12 */
	cvttsd2si 24(%rdi), %ecx	/* the upper lane: 30 + 35 */
	addl	%ecx, %eax
	movq	0x50(%rsp), %rbx	/* the shadow's reader */
	movups	0x20(%rsp), %xmm6
	movups	0x30(%rsp), %xmm7
	addq	$72, %rsp
	ret
func_end:
	.p2align 4
two:	.float 2.0
three:	.float 3.0
	.p2align 5
source:	.double 1.0, 1.0, 1.0, 30.0
	.double 1.0, 1.0, 1.0, 35.0
	.p2align 5
sink:	.quad 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **The same program with the unwind codes taken away**, and the whole of
# the safety condition expressed as a number. `nonvol` and `nonvolbad` are
# byte-identical code; only `SAVES` differs, so only the unwind data does.
#
# With the codes, the rewriter may borrow xmm6 and returns 77. Without
# them, borrowing would be the Finding 124 hazard -- a fault would have the
# unwinder restore xmm6 from data that does not mention it, losing the
# caller's value -- so the site must be REFUSED and the program dies at 29.
#
# A control for the precondition rather than for the mechanism: it fails if
# the tool ever borrows a register the function does not promise to save.
PROGRAMS["nonvolbad"] = PROGRAMS["nonvol"]


# **An in-lane operation with an immediate, all three narrowings.** Finding
# 271: 108 sites, every one per-lane, and the opcode decides how each is
# narrowed. This exercises all three rather than the common one:
#
#   vpslld $1,%ymm1,%ymm2   the shift group with src != dst, so the low
#                           half needs `movaps S,D` before the operation
#   vpsrld $2,%ymm1,%ymm1   the shift group with src == dst, no move
#   vpshufd $1,%ymm3,%ymm4  ModRM.reg is a register, so it strips straight
#
# 77 is 8 + 16 + 1 + 2 + 30 + 20, one term per half of each site, and every
# term is read. A shift applied to the wrong operand, an immediate dropped
# from one half, or an upper half taken from the wrong slot each change a
# term rather than cancelling: there is no pair here that sums the same
# way round.
# **Four operands with an immediate: `lanereg3` plus a selector.** Finding
# 273. `vshufps $0,%ymm2,%ymm1,%ymm0` takes dst[0] and dst[1] from src1 and
# dst[2] and dst[3] from src2, within each 128-bit lane -- so reading dword
# 0 and dword 2 of each lane separates the two sources AND the two lanes,
# which is four distinct terms from one site.
#
# 77 is 5 + 5 + 11 + 7 + 7 + 42, and **two of the four terms are read twice
# on purpose.** Read once each, swapping the two sources exchanges dst[0]
# with dst[2] WITHIN a lane and the pair sums identically -- measured: the
# sabotage that swaps the slots returned 77 and the fixture said nothing.
# A weight of two on one term per lane is what makes a swap change the
# total, and the first version of this comment claimed that property
# without anybody having checked it.
#
# **The branch is what makes it need the slots**, borrowed from
# `crossregion`: `here` is a branch target, so the region holding the
# shuffle did not define %ymm1 and only a PERMANENT slot carries its upper
# half. Without one the fixture answered 77 anyway -- a contiguous
# load-shuffle-store is a span, and the span keeps the upper half in a
# helper. That version proved nothing about this path.
PROGRAMS["immreg3"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vmovups	(%rsi), %ymm1		/* src1: low 5, high 7 */
	movl	$1, %ecx		/* src2 is low 11, high 42 */
	testl	%ecx, %ecx
	jne	here			/* always taken; `here` is a target */
here:
	vmovups	0x20(%rsi), %ymm2	/* a new region starts here */
	vshufps	$0, %ymm2, %ymm1, %ymm0	/* reads %ymm1, defined outside */
	vmovups	%ymm0, (%rdi)
	movl	(%rdi), %eax		/* dst[0] low  = src1 low  = 5 */
	addl	(%rdi), %eax		/* twice, so a swap cannot cancel */
	addl	8(%rdi), %eax		/* dst[2] low  = src2 low  = 11 */
	addl	16(%rdi), %eax		/* dst[0] high = src1 high = 7 */
	addl	16(%rdi), %eax		/* twice, for the same reason */
	addl	24(%rdi), %eax		/* dst[2] high = src2 high = 42 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 5, 0, 0, 0
	.long 7, 0, 0, 0
	.long 11, 0, 0, 0
	.long 42, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A site that can only widen BACKWARD.** Finding 277. `vpaddd` between
# two ymm is four bytes, a jump needs five, and the instruction after it
# transfers control -- so the forward walk ends under five and the window
# has to start on the instruction before instead, swallowing the site.
#
# `movl $70,%ecx` is that instruction, and it is read afterwards: a window
# that swallowed it without re-emitting it returns 7 rather than 77, which
# separates "the neighbour was carried" from "the site was lowered". The
# upper half supplies the other term, so a slot that is not maintained
# gives 70.
PROGRAMS["backward"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vmovups	(%rsi), %ymm1
	vmovups	0x20(%rsi), %ymm2
	movl	$70, %ecx		/* swallowed by the backward window */
	vpaddd	%ymm1, %ymm2, %ymm2	/* four bytes; forward is blocked */
	jmp	here			/* the next instruction transfers control */
here:
	vmovups	%ymm2, (%rdi)
	movl	16(%rdi), %eax		/* the upper half: 0 + 7 = 7 */
	addl	%ecx, %eax		/* + 70, only if the movl was re-emitted */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 0, 0, 0, 0
	.long 7, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A site too short to jump from that can widen neither way**, so it
# jumps short. `vaddss` with a destination apart from its first source is
# four bytes and its SSE form is seven, so it cannot be patched in place;
# the site is a branch target, so widening back would bury it, and so is
# the next instruction, so widening forward would bury that. Starfield has
# 206 sites shaped like this. The window is the site alone, a `jmp rel8`
# into the `int3` padding after `func_end` -- outside the `.pdata`
# function, so nothing runs it -- where a `jmp rel32` reaches the stub.
#
# 30 + 47, executed. Left in VEX form the program dies of an illegal
# instruction. Finding 331.
PROGRAMS["tramp"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	leaq	vals(%rip), %rsi
	movss	(%rsi), %xmm1		/* 30.0 */
	movss	4(%rsi), %xmm2		/* 47.0 */
	xorl	%edx, %edx
	testl	%edx, %edx
	jne	site			/* never taken; names `site` a target */
site:
	vaddss	%xmm1, %xmm2, %xmm0	/* four bytes, and 77.0 */
next:
	cvttss2si %xmm0, %eax
	testl	%edx, %edx
	jne	next			/* never taken; names `next` a target */
	addq	$40, %rsp
	ret
func_end:
	.fill	16, 1, 0xcc		/* inter-function padding, in reach */
	.p2align 5
vals:	.float	30.0, 47.0
""")


# **The same with clang's padding**, ggml-cpu's 0x1801125c0: a loop head
# after a `jmp` and eleven bytes of `nop`, which nothing falls into. It is
# a zeroing whose stub must clear the upper half's slot too, because the
# instruction after it is entered elsewhere with that half full; it is
# entered from below itself, so no window reaches back over it. The `nop`
# is the only padding in reach: what follows the function is `ud2`, past
# the 127 bytes a `jmp rel8` covers.
#
# 30 + 47, and 5 more were the upper half not cleared. Finding 402.
PROGRAMS["trampnop"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	leaq	vals(%rip), %rsi
	movss	(%rsi), %xmm1		/* 30.0 */
	movss	4(%rsi), %xmm2		/* 47.0 */
	vmovups	(%rsi), %ymm0
	xorl	%edx, %edx
	jmp	test
	.byte	0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0
site:
	vxorps	%xmm0, %xmm0, %xmm0	/* four bytes, two halves to clear */
next:
	vextractf128 $1, %ymm0, %xmm3
	addss	%xmm1, %xmm2
	addss	%xmm3, %xmm2
	cvttss2si %xmm2, %eax
	jmp	done
test:
	incl	%edx
	jz	next			/* not taken; names `next` a target */
	jmp	site
done:
	addq	$40, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
vals:	.float	30.0, 47.0, 0, 0, 5.0, 0, 0, 0
""")


# **A `vzeroupper` is the zeroing on one path and a load on the other.**
# LAME: ymm0 is read at 256 bits where one way in loads it and another ends
# in `vzeroupper` and a jump. The `vzeroupper` has to clear ymm0's slot, and
# no window took it, so it stayed as it was and faulted.
#
# 77 is the sum with nothing, 154 the sum with the stale half. Finding 413.
PROGRAMS["clearpath"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	val(%rip), %ymm0
	testq	%rsp, %rsp
	jne	2f
1:
	vaddps	val(%rip), %ymm0, %ymm1
	vextractf128 $1, %ymm1, %xmm2
	vcvttss2si %xmm2, %eax		/* 77 + 0 */
	vzeroupper
	addq	$40, %rsp
	ret
	nop
2:	vzeroupper			/* three bytes, and ymm0's half to clear */
	jmp	1b
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **The same with nothing in reach but what follows.** `clearpath` is seated
# in the end of a window near it. Here none is, and the eight bytes of the
# `vzeroupper` and its `jmp` are the window; in the second the next
# instruction is a target, which a forward hammock holds. Finding 415.
PROGRAMS["clearjump"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	val(%rip), %ymm0
	testq	%rsp, %rsp
	jne	2f
1:
	vaddps	val(%rip), %ymm0, %ymm1
	vextractf128 $1, %ymm1, %xmm2
	vcvttss2si %xmm2, %eax		/* 77 + 0 */
	addq	$40, %rsp
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
2:	vzeroupper
	jmp	1b
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


PROGRAMS["clearcall"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	val(%rip), %ymm0
	testq	%rsp, %rsp
	jne	2f
1:
	vaddps	val(%rip), %ymm0, %ymm1
	vextractf128 $1, %ymm1, %xmm2
	vcvttss2si %xmm2, %eax		/* 77 + 0 */
	addq	$40, %rsp
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
2:	vzeroupper
	call	5f
	jmp	1b
5:	movl	$1, %eax
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **A 256-bit value comes back in ymm0, over an argument that was narrow.**
# The caller's last write of the register is not where the value is from.
# Finding 418.
PROGRAMS["ymmreturn"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovss	val(%rip), %xmm0
	call	5f
	vaddps	%ymm0, %ymm0, %ymm1
	vextractf128 $1, %ymm1, %xmm2
	vcvttss2si %xmm2, %eax
	shrl	$1, %eax			/* (77 + 77) / 2 */
	addq	$40, %rsp
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
5:	vshufps	$0, %xmm0, %xmm0, %xmm0
	vmovups	val(%rip), %ymm0
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **And through a pointer, where neither side can name the other**: a narrow
# value goes in and a narrow one comes out, each over a slot a 256-bit write
# left full, and each is read as 256 bits. Finding 418.
PROGRAMS["ymmpointer"] = (77, """
	.text
	.globl _start
_start:
	pushq	%rbx
	subq	$32, %rsp
	leaq	5f(%rip), %rbx
	leaq	6f(%rip), %rax
	movq	%rax, 24(%rsp)
	vmovups	val(%rip), %ymm0
	vxorps	%xmm0, %xmm0, %xmm0
	call	*%rbx				/* reads its argument */
	vextractf128 $1, %ymm1, %xmm2
	vcvttss2si %xmm2, %ebx			/* 77 + 0 */
	call	*24(%rsp)			/* a zeroed upper half back */
	vaddps	val(%rip), %ymm0, %ymm1
	vextractf128 $1, %ymm1, %xmm2
	vcvttss2si %xmm2, %eax
	addl	%ebx, %eax
	shrl	$1, %eax
	addq	$32, %rsp
	popq	%rbx
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
5:	vaddps	val(%rip), %ymm0, %ymm1
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
6:	vmovups	val(%rip), %ymm0
	vaddps	%ymm0, %ymm0, %ymm0
	vaddss	%xmm0, %xmm0, %xmm0
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **A short writer before a loop whose first instruction is a call**: the
# window takes the call and holds the loop's head. Finding 418.
PROGRAMS["loopcall"] = (77, """
	.text
	.globl _start
_start:
	pushq	%rbx
	subq	$32, %rsp
	movl	$2, %ebx
	vmovups	val(%rip), %ymm0
	testl	%esp, %esp
	je	1f				/* the slot is asked for its sake */
	jmp	2f
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
2:	vmovd	%eax, %xmm0
3:	call	5f
	decl	%ebx
	js	1f
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
	jmp	3b
1:	vaddps	val(%rip), %ymm0, %ymm1
	vextractf128 $1, %ymm1, %xmm2
	vcvttss2si %xmm2, %eax
	addq	$32, %rsp
	popq	%rbx
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
5:	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **A register cleared before a `switch` and read whole in a case.** The case
# is reached through the table alone, and the walk back has to go through it.
# Finding 418.
PROGRAMS["switchzero"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	movl	$1, %eax
	vmovups	val(%rip), %ymm0
	vxorps	%xmm0, %xmm0, %xmm0
	leaq	table(%rip), %rdx
	movslq	(%rdx,%rax,4), %rax
	addq	%rdx, %rax
	jmp	*%rax
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
1:	vaddps	val(%rip), %ymm0, %ymm1
	vextractf128 $1, %ymm1, %xmm2
	vcvttss2si %xmm2, %eax		/* 77 + 0 */
	addq	$40, %rsp
	ret
2:	ud2
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
table:	.long	2b - table, 1b - table, 2b - table
""")


# **Behind a frame that is down, `(%rsp)` is the return address** and no home
# space: the `vmovd` clears a slot, needs a register for it, and a jump to
# anywhere may read them all. Finding 419.
PROGRAMS["framedown"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	movl	$1, %eax
	leaq	5f(%rip), %r11
	testl	%esp, %esp
	je	6f
	call	*%r11
	vextractf128 $1, %ymm0, %xmm2
	vcvttss2si %xmm2, %eax		/* 77 + 0 */
	addq	$40, %rsp
	ret
6:	ud2
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
5:	pushq	%rsi
	subq	$32, %rsp
	vmovups	val(%rip), %ymm0
	call	7f
	addq	$32, %rsp
	popq	%rsi
	leaq	8f(%rip), %r10
	vmovd	%eax, %xmm0
	jmp	*%r10
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
7:	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
8:	vaddps	val(%rip), %ymm0, %ymm0
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **A fixed address sixteen does not divide, read whole**: each half of it
# is an operand legacy SSE wants aligned. Finding 419.
PROGRAMS["ripload"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vcvttps2dq val+4(%rip), %ymm0
	vpaddd	odd(%rip), %ymm0, %ymm0
	vextracti128 $1, %ymm0, %xmm1
	vmovd	%xmm1, %eax		/* 70 + 7 */
	addq	$40, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	0.0, 1.0, 2.0, 3.0, 4.0, 70.0, 6.0, 7.0, 8.0
odd:	.long	1, 2, 3, 4, 7, 6, 7, 8
""")


# **A `switch` whose index the compiler knew and whose jump it kept**: the
# entry is read by its own address. The case is four bytes behind padding,
# which a window would otherwise take along. Finding 419.
PROGRAMS["switchfixed"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	val(%rip), %ymm0
	movslq	table+4(%rip), %rdx
	leaq	table(%rip), %rcx
	addq	%rcx, %rdx
	jmp	*%rdx
	.balign	16
1:	ud2
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
	nopw	0x0(%rax,%rax,1)
2:	vmovups	%ymm0, %ymm1
	jmp	3f
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
3:	vextractf128 $1, %ymm1, %xmm2
	vcvttss2si %xmm2, %eax
	addq	$40, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
table:	.long	1b - table, 2b - table, 1b - table
""")


# **Two windows at one address, one of them refused.** The first `vmovss`
# places alone, and as what the `vxorps` after it takes along it cannot be
# built, being a clearing writer as well. Finding 419.
PROGRAMS["cleartwin"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	leaq	5f(%rip), %rax
	vmovups	val(%rip), %ymm0
	vmovups	val(%rip), %ymm1
	movl	$1, %ecx
	jmp	2f
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
2:	vmovss	val(%rip), %xmm1
	vxorps	%xmm0, %xmm0, %xmm0
	call	*%rax
	addq	$40, %rsp
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
5:	vaddps	%ymm1, %ymm0, %ymm0
	vaddps	val(%rip), %ymm0, %ymm0
	vextractf128 $1, %ymm0, %xmm2
	vcvttss2si %xmm2, %eax		/* 77 + 0 + 0 */
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **A leaf's own `switch`**, with no `.pdata` entry to say the cases are one
# function: the case is a load and runs into the next, so cut there it was
# a piece that ends nowhere, and stayed VEX. What follows is no code, or the
# leaf would be taken whole. Finding 419.
PROGRAMS["leafswitch"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	movl	%esp, %ecx
	andl	$1, %ecx
	incl	%ecx
	call	leaf
	call	next
	vextractf128 $1, %ymm0, %xmm2
	vcvttss2si %xmm2, %eax		/* 77 */
	addq	$40, %rsp
	ret
func_end:
	.fill	16, 1, 0xcc
	.balign	32, 0xcc
leaf:
	leaq	table(%rip), %rax
	movslq	(%rax,%rcx,4), %rdx
	addq	%rax, %rdx
	jmp	*%rdx
1:	vxorps	%xmm1, %xmm1, %xmm1
	jmp	3f
2:	vmovups	val(%rip), %ymm1
3:	vmaxps	%ymm1, %ymm1, %ymm0
	ret
	nopl	0x0(%rax)
next:	ret
	.fill	16, 1, 0x06		/* not an instruction, nor padding */
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
table:	.long	1b - table, 2b - table, 3b - table
""")


# **A register move encoded as the store it also is**, which an assembler
# writes where that is a byte shorter: the destination is in ModRM.rm. Read
# from ModRM.reg, `vmovss` wrote its source and left the rest. Finding 419.
PROGRAMS["storeform"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	val+4(%rip), %xmm1
	vmovups	val(%rip), %xmm8
	vxorps	%xmm0, %xmm0, %xmm0
	vmovss	%xmm8, %xmm1, %xmm0	/* 1, 3, 4, 77 */
	vxorps	%xmm8, %xmm8, %xmm8
	vshufps	$0xff, %xmm0, %xmm0, %xmm2
	vcvttss2si %xmm2, %eax
	addq	$40, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **A clearing writer whose last source is its destination** and which was
# given no register to put that in. A blend needs none. Finding 419.
PROGRAMS["setss"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	leaq	2f(%rip), %r10
	vmovups	val(%rip), %ymm0
	call	*%r10
	vaddps	val(%rip), %ymm0, %ymm0
	vextractf128 $1, %ymm0, %xmm2
	vcvttss2si %xmm2, %eax		/* 77 + 0 */
	addq	$40, %rsp
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
2:	vxorps	%xmm1, %xmm1, %xmm1
	vmovss	%xmm0, %xmm1, %xmm0
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **A tail call through the register a `switch` before it jumped by** is not
# that `switch` again: taken for one, the function had one way out, and what
# comes back in ymm0 was read as cleared by it. Finding 419.
PROGRAMS["tailswitch"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	movl	%esp, %ecx
	andl	$1, %ecx
	call	3f
	vextractf128 $1, %ymm0, %xmm2
	vcvttss2si %xmm2, %eax
	addq	$40, %rsp
	ret
	.balign	16
3:	testl	%ecx, %ecx
	je	4f
	leaq	table(%rip), %rdx
	movslq	(%rdx,%rcx,4), %rax
	addq	%rdx, %rax
	jmp	*%rax
1:	nop
2:	vxorps	%xmm0, %xmm0, %xmm0
	ret
4:	leaq	5f(%rip), %rax
	jmp	*%rax
	.balign	16
5:	vmovups	val(%rip), %ymm0
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
table:	.long	1b - table, 2b - table, 1b - table
""")


# **A gather's index is named inside its address**, and was not counted as
# read: zeroed by a 128-bit `vpxor`, its upper half went on holding 1.0f,
# and element 4 came from four gigabytes away. Finding 420.
PROGRAMS["gatherzero"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	ones(%rip), %ymm1
	vaddps	%ymm1, %ymm1, %ymm2
	vpxor	%xmm1, %xmm1, %xmm1
	vpcmpeqd %ymm0, %ymm0, %ymm0
	leaq	val(%rip), %rax
	vgatherdps %ymm0, (%rax,%ymm1,4), %ymm3
	vextractf128 $1, %ymm3, %xmm2
	vcvttss2si %xmm2, %eax
	addq	$40, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
ones:	.float	1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0
val:	.float	77.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0
""")


# **`vptest` names its last operand like a destination and reads it.** The
# register was zeroed by a 128-bit `vpxor`, and the test found what its slot
# still held. Finding 420.
PROGRAMS["testzero"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	ones(%rip), %ymm1
	vaddps	%ymm1, %ymm1, %ymm2
	vpxor	%xmm1, %xmm1, %xmm1
	xorl	%eax, %eax
	vptest	ones(%rip), %ymm1
	sete	%al
	imull	$77, %eax, %eax
	addq	$40, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
ones:	.float	1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0
""")


# **The first window to want an instruction got it**, though it had another
# choice: the store takes the move along or stands alone, and the
# `vzeroupper` has a call behind it and needs the move. Finding 420.
PROGRAMS["roomgiven"] = (77, """
	.text
	.globl _start
_start:
	subq	$72, %rsp
	vmovups	val(%rip), %ymm0
	vaddps	%ymm0, %ymm0, %ymm3
	vmovaps	val(%rip), %xmm10
	testq	%rsp, %rsp
	je	2f
	vcvttps2dq %ymm0, %ymm0
	vcvtdq2ps %ymm0, %ymm0
	vmovups	%ymm0, 0x20(%rsp)
	vmovdqa	%xmm10, %xmm0
	vzeroupper
	call	3f
2:	vaddss	0x30(%rsp), %xmm0, %xmm0
	vextractf128 $1, %ymm3, %xmm3
	vaddss	%xmm3, %xmm0, %xmm0
	vcvttss2si %xmm0, %eax
	addq	$72, %rsp
	ret
	.balign	16
3:	vaddss	%xmm0, %xmm0, %xmm0
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	36.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0
""")


# **Four bytes between a jump and a jump's target**, and nothing to take
# along but the jump before, which either leaves or falls in. Finding 420.
PROGRAMS["jumpbefore"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	val(%rip), %ymm0
	vxorps	%xmm6, %xmm6, %xmm6
	xorl	%eax, %eax
	testq	%rsp, %rsp
	je	1f
	vcvtpd2ps %ymm0, %xmm6
1:	testl	%eax, %eax
	jne	2f
	vcvtpd2ps %ymm0, %xmm6
2:	vhaddps	%xmm6, %xmm6, %xmm6
	vhaddps	%xmm6, %xmm6, %xmm6
	vcvttss2si %xmm6, %eax
	addq	$40, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.double	7.0, 20.0, 40.0, 10.0
""")


# **The entry a constant picks, read through the table's register**, and the
# sum far above the jump: gcc again. Neither the case nor what it reads was
# tied to the block before it, and %ymm7 kept the upper half that a move of
# %xmm7 had cleared. Finding 420.
PROGRAMS["switchpicked"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	val(%rip), %ymm7
	vaddps	%ymm7, %ymm7, %ymm3
	leaq	table(%rip), %rcx
	movslq	(%rcx), %rdx
	vmovups	val(%rip), %xmm7
	addq	%rcx, %rdx
	.fill	36, 2, 0xc189		/* mov %eax,%ecx: no padding */
	jmp	*%rdx
	.balign	16
1:	jmp	3f
2:	ud2
	.balign	16
3:	vaddps	%ymm7, %ymm7, %ymm2
	vextractf128 $1, %ymm2, %xmm2
	vcvttss2si %xmm2, %eax
	addl	$77, %eax
	addq	$40, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0
table:	.long	1b - table, 2b - table, 3b - table
""")


# **A table ends where the next begins.** An entry of the second, added to
# the first's address, names an instruction in the leaf's middle as well,
# where the leaf was cut in two. Its first half stayed VEX. Finding 420.
PROGRAMS["tableend"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	xorl	%ecx, %ecx
	leaq	first(%rip), %rax
	movslq	(%rax,%rcx,4), %rdx
	addq	%rax, %rdx
	jmp	*%rdx
2:	ud2
	.balign	16
1:	call	leaf
	call	next
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
func_end:
	.fill	16, 1, 0xcc
	.balign	32, 0xcc
leaf:
	vmovss	val(%rip), %xmm1
	vaddss	%xmm1, %xmm1, %xmm0
inside:	vsubss	one(%rip), %xmm0, %xmm0
	ret
next:
	leaq	second(%rip), %r8
	movslq	(%r8,%rcx,4), %r9
	addq	%r8, %r9
	jmp	*%r9
	.skip	inside + 64 - ., 0x90
3:	ret				/* 64 bytes past `inside` */
	.fill	16, 1, 0x06		/* not an instruction, nor padding */
	.balign	32, 0xcc
val:	.float	39.0
one:	.float	1.0
first:	.rept	8
	.long	1b - first, 2b - first
	.endr
second:	.long	3b - second, 3b - second, 3b - second
""")


# **Two that must each clear a slot, side by side**, between labels: neither
# could ride with the other, though `whole` clears for both in one frame.
# Finding 420.
PROGRAMS["clearpair"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	val(%rip), %ymm6
	vmovups	val(%rip), %ymm7
	vaddps	%ymm6, %ymm7, %ymm1
	movl	$77, %edx
	testq	%rsp, %rsp
	je	2f
	vcvtpd2ps %ymm1, %xmm6
	vmovd	%edx, %xmm7
2:	vorps	%ymm6, %ymm7, %ymm0
	vextractf128 $1, %ymm0, %xmm0
	vmovd	%xmm0, %eax
	vmovd	%xmm7, %ecx
	addl	%ecx, %eax
	addq	$40, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0
""")


# **The frame taken down inside the window**: the borrow for the `vmovd`
# asked about the `add` before it, where the frame still stood, and saved a
# register over the return address. Finding 421.
PROGRAMS["frametaken"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	movl	$1, %eax
	leaq	5f(%rip), %r11
	testl	%esp, %esp
	je	6f
	call	*%r11
	vextractf128 $1, %ymm0, %xmm2
	vcvttss2si %xmm2, %eax		/* 77 + 0 */
	addq	$40, %rsp
	ret
6:	ud2
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
5:	subq	$40, %rsp
	vmovups	val(%rip), %ymm0
	call	7f
	leaq	8f(%rip), %r10
	nop
	jmp	4f
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
4:	addq	$40, %rsp
	vmovd	%eax, %xmm0
	jmp	*%r10
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
7:	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
8:	vaddps	val(%rip), %ymm0, %ymm0
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **Four bytes between two branch targets**, a target themselves, and only
# `whole` to do them: nothing to take along on either side. They jump short
# into the end of a window near by. Finding 421.
PROGRAMS["targetpair"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	val(%rip), %ymm0
	vxorps	%xmm1, %xmm1, %xmm1
	movl	$1, %ecx
	testl	%ecx, %ecx
	jne	2f
	je	3f
1:	vaddps	0x0(%rsp), %ymm0, %ymm0
	vaddps	val(%rip), %ymm0, %ymm0
	jmp	3f
2:	vcvtpd2ps %ymm0, %xmm1
3:	vcvttss2si %xmm1, %eax
	testl	%ecx, %ecx
	je	1b
	addq	$40, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.double	77.5, 2.0, 3.0, 4.0
""")


PROGRAMS["clearheld"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovups	val(%rip), %ymm0
	testq	%rsp, %rsp
	jne	2f
1:
	vaddps	val(%rip), %ymm0, %ymm1
	vextractf128 $1, %ymm1, %xmm2
	vcvttss2si %xmm2, %eax		/* 77 + 0 */
	addq	$40, %rsp
	ret
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
2:	vzeroupper
3:	xorl	%ecx, %ecx		/* a target, reached from below */
	testl	%ecx, %ecx
	je	1b
	.fill	70, 2, 0xc189
	jmp	3b
	.fill	150, 2, 0xc189		/* mov %eax,%ecx: no padding */
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
val:	.float	1.0, 2.0, 3.0, 4.0, 77.0, 6.0, 7.0, 8.0
""")


# **And a jump that a hammock has already aimed elsewhere.** The loop's head
# is a target a hammock holds, and the `jmp` back to it is one of the ways
# in; the short `vsqrtss` before that jump has nothing else to take along.
# Finding 415.
PROGRAMS["sqrtloop"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	xorl	%edx, %edx
	vmovss	big(%rip), %xmm6
	vmovss	small(%rip), %xmm5
	xorps	%xmm7, %xmm7
	testl	%edx, %edx
	js	4f
1:	vsqrtss	%xmm6, %xmm6, %xmm2		/* the head: 65, then 2 */
2:	addss	%xmm2, %xmm7			/* and a target too: 10 */
	incl	%edx
	cmpl	$2, %edx
	je	5f
	ja	4f
	jmp	3f
	.fill	75, 2, 0xc189
3:	comiss	%xmm5, %xmm6
	jb	4f
	vsqrtss	%xmm5, %xmm5, %xmm6
	jmp	1b
	.fill	75, 2, 0xc189
5:	movss	ten(%rip), %xmm2
	jmp	2b
	.fill	75, 2, 0xc189
4:	cvttss2si %xmm7, %eax
	addq	$40, %rsp
	ret
	.fill	75, 2, 0xc189
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
big:	.float	4225.0
small:	.float	16.0
ten:	.float	10.0
""")


# **A window in a function that asks the CPU what it can do.** The four-byte
# `vpunpcklqdq` takes the `movq` after it along, and `isa_guard` allowed
# nothing but VEX to change beside a `cpuid`: zstd was refused whole. The
# `movq` stands in the stub as it was. Finding 413.
PROGRAMS["guardcarry"] = (77, """
	.text
	.globl _start
_start:
	pushq	%rbx
	subq	$64, %rsp
	xorl	%eax, %eax
	xorl	%ecx, %ecx
	cpuid
	movl	$30, %r9d
	movl	$47, %r10d
	leaq	(%rsp), %r8
	vmovq	%r9, %xmm3
	vmovq	%r10, %xmm2
	vpunpcklqdq %xmm3, %xmm3, %xmm1	/* four bytes */
	movq	%r9, 32(%r8)		/* four more, and not VEX */
	vpaddq	%xmm1, %xmm2, %xmm0
	vmovq	%xmm0, %rax
	addq	32(%r8), %rax		/* 30 + 47 + 30 */
	subq	%r9, %rax
	addq	$64, %rsp
	popq	%rbx
	ret
func_end:
""")


# **A stub that is left before it borrows.** The window opens at the `ja`,
# and the `vminss` after it has its destination for a second source and so
# borrows a register -- xmm13, the one volatile or saved nowhere that only
# `far` reads. `far` is reached before the borrow, which `stub_check` did
# not ask: Opus was refused whole. Finding 413.
PROGRAMS["exitfirst"] = (27, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vmovss	five(%rip), %xmm3
	vmovss	ninety(%rip), %xmm0
	vmovss	two(%rip), %xmm4
	vmovaps	%xmm4, %xmm1
	vmovaps	%xmm4, %xmm2
	vmovaps	%xmm4, %xmm5
	.irp r,6,7,8,9,10,11,12,13,14,15
	vmovaps	%xmm4, %xmm\\r
	.endr
	vcomiss	%xmm3, %xmm4
	ja	far
	vminss	%xmm0, %xmm3, %xmm0
in:
	vsubss	%xmm4, %xmm0, %xmm0
	vaddss	%xmm1, %xmm0, %xmm0
	vaddss	%xmm2, %xmm0, %xmm0
	vaddss	%xmm5, %xmm0, %xmm0
	.irp r,6,7,8,9,10,11,12,14,15
	vaddss	%xmm\\r, %xmm0, %xmm0
	.endr
	vxorps	%xmm13, %xmm13, %xmm13
	vcvttss2si %xmm0, %eax
	addq	$40, %rsp
	ret
	.fill	200, 1, 0x90
far:
	vminss	%xmm4, %xmm13, %xmm0
	jmp	in
func_end:
	.balign	4, 0xcc
five:	.float	5.0
ninety:	.float	90.0
two:	.float	2.0
""")


# **And with no padding at all in reach**, clang's `ggml_vec_dot_f32` for
# fewer than 32 elements: the zeroing sits between a `jmp` and a target of
# its own, itself a target. What is in reach is the end of the window over
# the loop before it, five bytes of which are its jump and the rest dead.
#
# 30 + 47, and 5 more were the upper half not cleared. Finding 412.
PROGRAMS["tramptail"] = (77, """
	.text
	.globl _start
_start:
	subq	$104, %rsp
	leaq	vals(%rip), %rsi
	movss	(%rsi), %xmm1		/* 30.0 */
	vmovups	(%rsi), %ymm0
	vaddps	%ymm0, %ymm0, %ymm4
	vmovups	%ymm4, 32(%rsp)
	xorl	%edx, %edx
	jmp	test
site:
	vxorps	%xmm0, %xmm0, %xmm0	/* four bytes, two halves to clear */
next:
	vextractf128 $1, %ymm0, %xmm3
	vaddps	%xmm3, %xmm0, %xmm0
	vaddss	%xmm1, %xmm0, %xmm0
	vaddss	4(%rsi), %xmm0, %xmm0	/* 47.0 */
	cvttss2si %xmm0, %eax
	jmp	done
test:
	incl	%edx
	jz	next			/* not taken; names `next` a target */
	jmp	site
done:
	addq	$104, %rsp
	ret
func_end:
	.fill	100, 2, 0x0b0f
	.balign	32, 0xcc
vals:	.float	30.0, 47.0, 0, 0, 5.0, 0, 0, 0
""")


# **The same shape for a 256-bit load**, Starfield's 0x142a059a7: a
# four-byte `vmovups (%rcx),%ymm0` after a `je`, whose next instruction
# begins a chained unwind fragment. `ymm_run` stops at that start and the
# unit window cannot widen over it, so the load takes the trampoline and
# its upper half goes to the permanent slot, where the separate store
# below reads it back. The upper lane of the copy is 77; the store left
# reading an empty slot gives 0. Finding 352.
PROGRAMS["tramp256"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	leaq	vals(%rip), %rsi
	leaq	copy(%rip), %rdi
	xorl	%edx, %edx
	testl	%edx, %edx
	jne	site			/* never taken; names `site` a target */
site:
	vmovups	(%rsi), %ymm0		/* four bytes, 256-bit */
next:
	movl	%edx, %ecx
	testl	%edx, %edx
	jne	next			/* never taken; names `next` a target */
	vmovups	%ymm0, (%rdi)
	movl	16(%rdi), %eax
	vzeroupper
	addq	$40, %rsp
	ret
func_end:
	.fill	16, 1, 0xcc		/* inter-function padding, in reach */
	.p2align 5
vals:	.long	1, 2, 3, 4, 77, 6, 7, 8
copy:	.long	0, 0, 0, 0, 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **A site that can only widen backward, and must not.** The shape is
# `backward`'s with one thing added: a never-taken `jne` names the site,
# so the site's own address is a branch target. A window widening back
# over the instruction before it starts a jump THERE, which buries the
# site's first byte in the middle of that jump -- and anything reaching
# the site by the branch lands inside an instruction.
#
# So `unit_candidate` refuses, the site keeps its VEX form, and the
# program answers 77 along the taken path without ever executing it.
# That is the fixture passing, and it is also what makes it a control:
# run the same tree under `ANTI_AVX_SABOTAGE=backtarget` and the window
# is built, placed, and `verify` reports a direct branch target that no
# longer begins an instruction.
#
# **The site is on dead code deliberately.** A guard whose job is to
# REFUSE leaves the site unlowered, so a fixture that executed it would
# take SIGILL on a host without AVX -- the guard working would look
# exactly like the guard failing. The taken path exercises the slot
# maintenance instead (70 from the low half, 7 from the upper), which is
# what shows the rewrite happened at all.
PROGRAMS["backtarget"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vmovups	(%rsi), %ymm1
	vmovups	0x20(%rsi), %ymm2
	vmovups	%ymm2, (%rdi)
	movl	(%rdi), %eax		/* 70, the low half */
	movl	16(%rdi), %edx		/* 7, the upper half through a slot */
	addl	%edx, %eax		/* 77 */
	xorl	%edx, %edx
	testl	%edx, %edx
	jne	site			/* never taken; names `site` a target */
	addq	$40, %rsp
	ret
	movl	$70, %ecx		/* what a backward window would swallow */
site:
	vpaddd	%ymm1, %ymm2, %ymm2	/* four bytes; forward is blocked */
	jmp	after			/* the next instruction transfers control */
after:
	vmovups	%ymm2, (%rdi)
	movl	$1, %eax
	addq	$40, %rsp
	ret
func_end:
	.p2align 5, 0xf4		/* `hlt`: no padding for a slot (Finding 402) */
source:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 70, 0, 0, 0
	.long 7, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")

# **The aliasing shape that commutes**: `op %ymmD,%ymmS,%ymmD`, where the
# destination is the OTHER source. SSE has no room for a second source, so
# dropping the VEX prefix throws away `vvvv` and turns this into
# `op %xmmD,%xmmD` -- which for `vpaddd` doubles instead of adding. The
# lowering has to exchange the operands, which is only sound because the
# operation commutes. Finding 284.
#
# **The numbers separate the two emissions rather than merely passing.**
# ymm1 holds 30 low and 3 upper, ymm0 holds 40 and 4, so the answer is
# 70 + 7 = 77 and the doubling bug gives 60 + 6 = 66. A fixture whose two
# operands were equal would pass either way.
PROGRAMS["commute"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vmovups	(%rsi), %ymm1
	vmovups	0x20(%rsi), %ymm0
	xorl	%edx, %edx
	testl	%edx, %edx
	jne	here			/* never taken; forces permanent slots */
here:
	vpaddd	%ymm1, %ymm0, %ymm1	/* ymm1 = ymm0 + ymm1, src2 is D */
	vmovups	%ymm1, (%rdi)
	movl	(%rdi), %eax		/* 30 + 40 = 70 */
	movl	16(%rdi), %edx		/* 3 + 4 = 7, through the slot */
	addl	%edx, %eax		/* 77 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 30, 0, 0, 0
	.long 3, 0, 0, 0
	.long 40, 0, 0, 0
	.long 4, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")

# **A per-lane conversion, which splits by half because every element is
# decided by itself.** `vcvtdq2ps` and `vcvtps2dq` keep their element count
# and width, so the upper four go through the destination's slot exactly as
# the lower four go through the register. A width-changing conversion could
# not be done this way and is excluded by `LANE_UNARY`.
#
# The round trip int -> float -> int is what makes the answer readable: 70
# in the low half and 7 in the upper give 77, and an upper half left stale
# or zeroed gives 70. Finding 285.
PROGRAMS["laneconv"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	xorl	%edx, %edx
	testl	%edx, %edx
	jne	here			/* never taken; forces permanent slots */
here:
	vmovups	(%rsi), %ymm0		/* inside the region, so ymm0 has a slot */
	vcvtdq2ps %ymm0, %ymm1		/* eight ints to eight floats */
	vcvtps2dq %ymm1, %ymm2		/* and back again */
	vmovups	%ymm2, (%rdi)
	movl	(%rdi), %eax		/* 70, the low half */
	movl	16(%rdi), %edx		/* 7, through the slot */
	addl	%edx, %eax		/* 77 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 70, 0, 0, 0
	.long 7, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")

# **Two benchmarks rather than gates**, and the only fixtures here that
# are. Finding 287 took the uniform slots as the default on size and
# correctness and said plainly that runtime was not measured; these are
# what measure it, and they are a pair because a loop's cost is only
# readable against the same loop with the work removed.
#
# `bench` runs a lowered 256-bit zero-and-store fifty million times;
# `benchempty` is the identical program with those two instructions gone,
# so the difference is the lowered site and nothing else. Both terminate on
# `decl`/`jne` after exactly the count in `%ecx` and have no other exit.
# No gate runs them.
#
# **The count is fifty million because two were not enough.** At two
# million the difference was about 15 ms against a wine start-up spread of
# 46 to 90 ms, so it did not resolve at all -- the first version of this
# measured noise and would have reported it.
#
# Measured on this host under wine, six runs each, load about 44:
#
#     benchempty   0.075 0.085 0.086 0.087
#     bench        0.209 0.230 0.259 0.289
#
# discarding a cold first run of each and two outliers at 1.7 s and 3.1 s,
# which are the machine at load 44 and not the program --
#
# about 2 ns per lowered site executed, six or seven cycles at 3.06 GHz.
# That is THROUGHPUT and flatters the figure: the iterations are
# independent, so the processor overlaps them, and a dependent chain would
# pay the latency of the three-load TLS walk instead. Finding 288.
PROGRAMS["bench"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	movl	$50000000, %ecx
spin:
	vxorps	%ymm3, %ymm3, %ymm3
	vmovups	%ymm3, (%rdi)
	decl	%ecx
	jne	spin
	vmovups	(%rsi), %ymm1
	vmovups	%ymm1, (%rdi)
	movl	(%rdi), %eax		/* 70 */
	movl	16(%rdi), %edx		/* 7, through the slot */
	addl	%edx, %eax		/* 77 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 70, 0, 0, 0
	.long 7, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["benchempty"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	movl	$50000000, %ecx
spin:
	decl	%ecx
	jne	spin
	vmovups	(%rsi), %ymm1
	vmovups	%ymm1, (%rdi)
	movl	(%rdi), %eax		/* 70 */
	movl	16(%rdi), %edx		/* 7, through the slot */
	addl	%edx, %eax		/* 77 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 70, 0, 0, 0
	.long 7, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# **Proof that the loader writes the TLS index before a callback runs**,
# which is the precondition for baking that index into a stub as a
# constant (Finding 291). Not a gate: it answers a question about the
# loader rather than about the rewriter, and its exit code carries the
# answer rather than 77.
#
# **The sentinel is the whole experiment.** The first version left
# `tls_index` at 0 and read 0 back, which cannot tell "the loader wrote
# 0" from "the loader wrote nothing" -- a vacuous pass. It starts at 55
# now, so 155 would mean the field was never touched and anything else is
# what the loader put there. Measured under wine: 100, three runs.
PROGRAMS["tlscallback"] = (100, """
	.text
	.globl _start
_start:
	movl	seen(%rip), %eax
	ret
func_end:
tls_cb:
	cmpl	$1, %edx		/* DLL_PROCESS_ATTACH */
	jne	9f
	movl	tls_index(%rip), %eax
	addl	$100, %eax
	movl	%eax, seen(%rip)
9:	ret
	.p2align 4
seen:	.long	200, 0, 0, 0		/* 200 if the callback never ran */
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	55			/* the sentinel: 155 means untouched */
	.long	0
tls_callbacks:
	.quad	0
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")

PROGRAMS["immreg"] = (77, """
	.text
	.globl _start
_start:
	subq	$40, %rsp
	vzeroupper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vmovups	(%rsi), %ymm1		/* low 4, high 8 */
	vpslld	$1, %ymm1, %ymm2	/* src != dst: 8 and 16 */
	vmovups	%ymm2, (%rdi)
	vpsrld	$2, %ymm1, %ymm1	/* src == dst: 1 and 2 */
	vmovups	%ymm1, 0x20(%rdi)
	vmovups	0x20(%rsi), %ymm3
	vpshufd	$1, %ymm3, %ymm4	/* dst[0] = src[1], per lane: 30 and 20 */
	vmovups	%ymm4, 0x40(%rdi)
	movl	(%rdi), %eax		/* 8 */
	addl	16(%rdi), %eax		/* + 16 */
	addl	0x20(%rdi), %eax	/* + 1 */
	addl	0x30(%rdi), %eax	/* + 2 */
	addl	0x40(%rdi), %eax	/* + 30 */
	addl	0x50(%rdi), %eax	/* + 20 = 77 */
	addq	$40, %rsp
	ret
func_end:
	.p2align 5
source:	.long 4, 0, 0, 0
	.long 8, 0, 0, 0
	.long 0, 30, 0, 0
	.long 0, 20, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")



# **What an unwind would actually read.** The non-volatile borrow is safe
# because a fault has the unwinder restore xmm6 from THIS function's own
# UWOP_SAVE_XMM128 slot -- so the one thing that would destroy the
# guarantee is the borrow writing over that slot. The home space the borrow
# uses and the save area are different regions of the frame, but "different
# today" is not a property of the next binary, and one Starfield function
# declares xmm10 saved at offset +0, which is exactly where a callee home
# space begins.
#
# This puts 7.0 in xmm6 BEFORE the declared save, so the slot holds a value
# the test knows, runs an arithmetic site that forces the borrow, and then
# reads the slot back. If the stub wrote into the save area the 7 is gone.
#
# 7 from the save slot and 70 from the upper half of the vpaddd = 77. It
# does not fault, and cannot: a fixture that faults inside a stub needs SEH
# the samples here have no imports for. What this proves is the tool-side
# half -- that the bytes the unwinder would read are still the caller's --
# and `nonvolbad` proves the other half, that the borrow is only taken
# where those bytes exist at all.
PROGRAMS["unwindsave"] = (77, """
	.text
	.globl _start
_start:
	movss	seven(%rip), %xmm6	/* stands in for the caller's value */
	subq	$72, %rsp
	movups	%xmm6, 0x20(%rsp)	/* the DECLARED save: what an unwind */
	movups	%xmm7, 0x30(%rsp)	/* would restore xmm6 from */
prologue_end:
	call	helper
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	movss	two(%rip), %xmm0
	movss	two(%rip), %xmm1
	movss	two(%rip), %xmm2
	movss	two(%rip), %xmm3
	movss	two(%rip), %xmm4
	movss	two(%rip), %xmm5
	vmovups	(%rsi), %ymm8
	vmovups	0x20(%rsi), %ymm9
	vpaddd	%ymm8, %ymm9, %ymm9	/* forces the xmm6/xmm7 borrow */
	vmovups	%ymm9, (%rdi)
	addss	%xmm1, %xmm0		/* holds every volatile xmm live */
	addss	%xmm2, %xmm0
	addss	%xmm3, %xmm0
	addss	%xmm4, %xmm0
	addss	%xmm5, %xmm0
	movss	0x20(%rsp), %xmm10	/* the save slot, read back */
	cvttss2si %xmm10, %eax		/* 7 if the stub left it alone */
	addl	16(%rdi), %eax		/* + 70 from the upper half */
	movups	0x20(%rsp), %xmm6
	movups	0x30(%rsp), %xmm7
	addq	$72, %rsp
	ret
helper:
	ret
func_end:
	.p2align 4
two:	.float 2.0
seven:	.float 7.0
	.p2align 5
source:	.long 0, 0, 0, 0
	.long 65, 0, 0, 0
	.long 0, 0, 0, 0
	.long 5, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


# `op mem,%ymmS1,%ymmD` -- arithmetic against memory with a destination of
# its own, which is 296 refusals and the largest shape left. SSE has no
# three-operand form, so the low half is `movaps S1,D; op mem,D` and the
# upper half is S1's slot into a helper, the operation against memory plus
# sixteen, and the helper into D's slot. Two different slots, which is the
# whole difference from the `lane` shape beside it.
#
# ymm1 is left UNTOUCHED and read afterwards, because a lowering that wrote
# the result back into the source instead of the destination would still
# give the right answer at %ymm2 and be wrong -- 5 comes back only if the
# source survived.
#
# 12 from the destination's LOW half, 60 from its upper and 5 from the
# source's = 77.
#
# **The low half is read, and the destination is poisoned with 100 first.**
# The first draft read only upper halves, so removing the `movaps S1,D`
# that SSE needs for a three-operand form changed nothing and scored 77 --
# it tested the upper half twice and the copy not at all. It also declared
# 77 while the data summed to 65, the comment having been copied from a
# fixture with six volatile loads this one does not have.
PROGRAMS["memsrc"] = (77, """
	.text
	.globl _start
_start:
	subq	$56, %rsp
	leaq	source(%rip), %rsi
	leaq	sink(%rip), %rdi
	vmovups	0x40(%rsi), %ymm2	/* POISON: 100 in the destination's low */
					/* half, so a missing copy is definite */
	vmovups	0x20(%rsi), %ymm1	/* src1: low 5, upper 5 */
	vpaddd	(%rsi), %ymm1, %ymm2	/* mem,S1,D with D of its own */
	vmovups	%ymm2, (%rdi)
	vmovups	%ymm1, 0x20(%rdi)	/* the source must be unharmed */
	movl	(%rdi), %eax		/* 7 + 5 = 12, the LOW half */
	addl	16(%rdi), %eax		/* + 55 + 5 = 60, the upper half */
	addl	48(%rdi), %eax		/* + 5, the source's own upper half */
	addq	$56, %rsp
	ret
func_end:
	.p2align 5
source:	.long 7, 0, 0, 0
	.long 55, 0, 0, 0
	.long 5, 0, 0, 0
	.long 5, 0, 0, 0
	.long 100, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 5
sink:	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.long 0, 0, 0, 0
	.p2align 4
tls_raw:
	.long	0x55667788, 0x11223344
	.long	0, 0
tls_raw_end:
tls_index:
	.long	0
	.long	0
tls_callbacks:
	.quad	0
	.p2align 3
tls_directory:
	.quad	0, 0, 0, 0
	.long	0, 0
""")


PROGRAMS["mxcsr"] = (55, """
	.text
	.globl _start
_start:
	subq	$56, %rsp
	vzeroupper
	movl	$0x5a5a5a5a, 8(%rsp)
	movl	$0x5a5a5a5a, 12(%rsp)
	movl	$0x5a5a5a5a, 16(%rsp)
	vstmxcsr 8(%rsp)		/* whatever the process is running with */
	movl	8(%rsp), %eax
	xorl	$0x8000, %eax		/* toggle FTZ; bits 16-31 stay zero */
	movl	%eax, 12(%rsp)
	vldmxcsr 12(%rsp)
	vstmxcsr 16(%rsp)
	vldmxcsr 8(%rsp)		/* leave it as it was found */
	movl	16(%rsp), %eax
	xorl	8(%rsp), %eax
	cmpl	$0x8000, %eax
	movl	$55, %eax
	movl	$11, %ecx
	cmovne	%ecx, %eax
	addq	$56, %rsp
	ret
func_end:
	.p2align 5
""")


# 35. A broadcast and every store that follows it, which is Finding 108's
# shape with the lesson of Findings 105 and 106 applied to it: a store does
# not end the value's life. MSVC emits the insert once and then fills eight
# consecutive fields with it, and only the first store was being taken.
#
# The three stores are 4, 5 and 5 bytes. The first cannot widen its window
# forwards -- the neighbour is another 256-bit store, which
# `moved_instruction` refuses -- so without the group it is refused and the
# two after it are refused for having no known upper half. They do have one:
# it is the same sixteen bytes as the low half, which is what the insert
# means.
#
# The poison is 96 bytes over exactly the three stores' extent, and the read
# back takes the LAST dword of each store's high half and the first of each
# low half -- six lanes, three stores, both halves of each. A store the run
# dropped leaves 0x5a5a5a5a in two of them.
PROGRAMS["splatrun"] = (87, """
	.text
	.globl _start
_start:
	subq	$200, %rsp
	vzeroupper
	movq	%rsp, %rax
	movl	$24, %edx
poison:
	movl	$0x5a5a5a5a, 32(%rax)
	addq	$4, %rax
	subl	$1, %edx
	jne	poison
	leaq	32(%rsp), %rcx		/* before the insert: the store after it
					   must be the very next instruction */
	vmovups	source(%rip), %xmm0	/* 1 2 3 8 */
	vinsertf128 $0x1, %xmm0, %ymm0, %ymm0	/* both halves now 1 2 3 8 */
	vmovups	%ymm0, (%rcx)		/* four bytes, and the run's head */
	vmovups	%ymm0, 0x20(%rcx)
	vmovups	%ymm0, 0x40(%rcx)
	movl	60(%rsp), %eax		/* 8 -- first store, HIGH half, lane 3 */
	addl	92(%rsp), %eax		/* 8 -- second store, HIGH half */
	addl	124(%rsp), %eax		/* 8 -- third store, HIGH half */
	addl	32(%rsp), %eax		/* 1 -- first store, low half, lane 0 */
	addl	64(%rsp), %eax		/* 1 -- second store, low half */
	addl	96(%rsp), %eax		/* 1 -- third store, low half */
	addl	$60, %eax		/* 27 + 60 = 87 */
	addq	$200, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 8
""")


# 36. A broadcast, one lane-wise operation against memory, and the store of
# the result -- the shape at 0x140454762 and eighteen more. All three
# instructions are refused today: the insert for having no store after it,
# the operation for being arithmetic on a 256-bit value, the store for
# having no known upper half.
#
# It needs no helper. Both halves of the splat are the same sixteen bytes,
# so the operation is done twice against the two halves of its memory
# operand, high half first, and the destination ends holding the low one.
#
# **The mask is the test.** Its two halves are different, so an operation
# that read the wrong half of memory, or a store that wrote the wrong half
# of the destination, changes the answer rather than hiding in it: the low
# half keeps only lane 0 and the high half keeps only lane 3.
PROGRAMS["splatop"] = (69, """
	.text
	.globl _start
_start:
	subq	$200, %rsp
	vzeroupper
	movl	$0xffffffff, 64(%rsp)	/* mask, low half: keep lane 0 */
	movl	$0, 68(%rsp)
	movl	$0, 72(%rsp)
	movl	$0, 76(%rsp)
	movl	$0, 80(%rsp)		/* mask, high half: keep lane 3 */
	movl	$0, 84(%rsp)
	movl	$0, 88(%rsp)
	movl	$0xffffffff, 92(%rsp)
	movl	$0x5a5a5a5a, 96(%rsp)	/* poison the whole destination */
	movl	$0x5a5a5a5a, 100(%rsp)
	movl	$0x5a5a5a5a, 104(%rsp)
	movl	$0x5a5a5a5a, 108(%rsp)
	movl	$0x5a5a5a5a, 112(%rsp)
	movl	$0x5a5a5a5a, 116(%rsp)
	movl	$0x5a5a5a5a, 120(%rsp)
	movl	$0x5a5a5a5a, 124(%rsp)
	vmovups	source(%rip), %xmm2	/* 1 2 3 8 */
	vinsertf128 $0x1, %xmm2, %ymm2, %ymm2	/* both halves 1 2 3 8 */
	vandps	64(%rsp), %ymm2, %ymm0
	vmovups	%ymm0, 96(%rsp)
	movl	96(%rsp), %eax		/* 1 -- low half, lane 0 */
	addl	124(%rsp), %eax		/* 8 -- HIGH half, lane 3 */
	addl	$60, %eax		/* 9 + 60 = 69 */
	addq	$200, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 8
""")


# 37. `vextractf128 $0x1` inside a run. The instruction is cross-lane by
# definition -- it moves the upper 128 bits into the low half of an xmm --
# and that is exactly why it becomes trivial once a run is holding the upper
# half in a helper: the lanes have already been separated, and the whole
# thing is `movaps H(S),%xmmD`.
#
# The run needs a store to be a run at all, so the ymm is stored whole as
# well; the extracted half is stored separately by a 128-bit move the
# patcher takes in place.
#
# **Both halves of the constant are different and both are read back**, at
# lane 0 of the low half and lane 3 of the high, from the 32-byte store and
# again from the extracted 16 bytes. An extract that handed over the low
# half, or the wrong helper, changes two of the four.
PROGRAMS["extract"] = (97, """
	.text
	.globl _start
_start:
	subq	$200, %rsp
	vzeroupper
	movq	%rsp, %rax
	movl	$20, %edx
poison:
	movl	$0x5a5a5a5a, 32(%rax)
	addq	$4, %rax
	subl	$1, %edx
	jne	poison
	vmovups	source(%rip), %ymm0	/* 1 2 3 8 / 16 5 6 40 */
	vextractf128 $0x1, %ymm0, %xmm2	/* the HIGH half into xmm2 */
	vmovups	%ymm0, 32(%rsp)		/* the store the run needs */
	vmovups	%xmm2, 96(%rsp)		/* 128-bit, patched in place */
	movl	32(%rsp), %eax		/* 1  -- the store's low half */
	addl	60(%rsp), %eax		/* 40 -- the store's HIGH half */
	addl	96(%rsp), %eax		/* 16 -- the extract, lane 0 */
	addl	108(%rsp), %eax		/* 40 -- the extract, lane 3 */
	addq	$200, %rsp
	ret
func_end:
	.p2align 5
source:	.long 1, 2, 3, 8
	.long 16, 5, 6, 40
""")


def assemble(source):
	"""(raw .text bytes, offset of func_end) for one assembly source."""
	with tempfile.TemporaryDirectory() as tmp:
		asm, obj, bin_ = (Path(tmp) / n for n in ("p.s", "p.o", "p.bin"))
		asm.write_text(source)
		done = subprocess.run(["as", "--64", "-o", str(obj), str(asm)],
		                      capture_output=True, text=True)
		if done.returncode != 0:
			print(done.stderr.rstrip(), file=sys.stderr)
			raise SystemExit(1)
		subprocess.run(["objcopy", "-O", "binary", "--only-section=.text",
		                str(obj), str(bin_)], check=True)
		listing = subprocess.run(["objdump", "-t", str(obj)],
		                         capture_output=True, text=True).stdout
		symbols = {}
		for line in listing.splitlines():
			fields = line.split()
			if len(fields) >= 2 and ".text" in line:
				try:
					symbols[fields[-1]] = int(fields[0], 16)
				except ValueError:
					pass
		if "func_end" not in symbols:
			raise SystemExit("pe_build: func_end not found")
		return bin_.read_bytes(), symbols


def align(value, to):
	return (value + to - 1) // to * to


def import_table(dlls, base_rva):
	"""Bytes of an import section placed at `base_rva`.

	`dlls` is `[(name, [function, ...])]`. The layout is the ordinary
	one: an array of descriptors terminated by a zero entry, then per
	DLL a lookup table and an address table that are identical until
	the loader overwrites the second, then the hint/name strings.

	**Written here rather than taken from `detour.add_section`, even
	though that function exists and works.** A fixture that used the
	rewriter's own file-format code could not detect a fault in it:
	the image and the thing reading the image would agree because one
	produced the other, which is the one-witness failure. The point of
	a fixture is to be a second hand. Finding 297.
	"""
	descriptors = (len(dlls) + 1) * 20
	spots, off = {}, descriptors
	for name, functions in dlls:
		spots[name] = (off, off + (len(functions) + 1) * 8)
		off += (len(functions) + 1) * 8 * 2
	names_at, blob, names = off, bytearray(off), bytearray()

	def emit(raw):
		at = names_at + len(names)
		names.extend(raw)
		if len(names) % 2:			# hint/name entries are even
			names.append(0)
		return base_rva + at

	for i, (name, functions) in enumerate(dlls):
		lookup, address = spots[name]
		struct.pack_into("<IIIII", blob, i * 20, base_rva + lookup, 0, 0,
		                 emit(name.encode() + b"\0"), base_rva + address)
		for j, function in enumerate(functions):
			hint = emit(struct.pack("<H", 0) + function.encode() + b"\0")
			struct.pack_into("<Q", blob, lookup + j * 8, hint)
			struct.pack_into("<Q", blob, address + j * 8, hint)
	return bytes(blob) + bytes(names)


def build(path, text, code_size, handler=None, frame=0, readonly=False,
          symbols=None, saves=(), saves_end=0, imports=None, rdata=None):
	"""Write a PE whose entry point is the start of `text`.

	`saves` is `[(xmm register, byte offset from rsp)]` for a sample whose
	prologue really does save those registers, and `saves_end` is how far
	into the function the prologue runs. See the `UWOP_SAVE_XMM128` note
	below for why a fixture would want them.
	"""
	# .xdata first, because .pdata points into it. A minimal UNWIND_INFO:
	# version 1, no flags, no prolog, no unwind codes. Nothing here ever
	# unwinds; it exists so the function HAS unwind data, which is what
	# puts it in .pdata and therefore in the rewriter's code oracle.
	#
	# **Unless the program has a `handler` symbol**, in which case the flags
	# byte carries UNW_FLAG_EHANDLER and a handler RVA follows the (empty,
	# and therefore already even) unwind-code array. That is how a program
	# with no imports and no CRT gets structured exception handling: the
	# dispatcher finds the handler through `.pdata` rather than through
	# anything the program registers at run time.
	#
	# **And unless the program declares a `frame`.** "No unwind codes" is
	# honest enough for a program nothing unwinds, but `copy_reaches_home`
	# reads the frame size out of these codes to work out where the callee
	# home space sits -- so a program written to test THAT needs codes that
	# tell the truth, or it passes against a frame of zero and proves
	# nothing. See Finding 98.
	codes = b""
	count = 0
	if frame:
		if frame % 8 or not 8 <= frame <= 128:
			raise SystemExit(f"pe_build.py: frame {frame} is not a small "
			                 f"multiple of 8")
		# UWOP_ALLOC_SMALL, and the array is padded to an even node count.
		codes = struct.pack("<BB", 0, (((frame - 8) // 8) << 4) | 2) + b"\0\0"
		count = 1
	# **`UWOP_SAVE_XMM128`, which is what makes a non-volatile borrow legal
	# rather than lucky.** The rewriter borrows xmm6-xmm15 only where the
	# enclosing function's own unwind data says it saves the register, so a
	# fixture testing that path has to carry the code -- and carrying it is
	# not decoration: it is the whole precondition. Two slots per save, the
	# register in the info field, the offset in units of sixteen.
	#
	# The prologue length is set to cover them, because a save recorded at
	# an offset past the prologue is a claim the unwinder would reject.
	# Finding 255.
	prologue = 0
	if saves:
		for register, where in saves:
			if where % 16:
				raise SystemExit(f"pe_build.py: xmm save at {where} is not "
				                 f"sixteen-byte aligned")
			codes = struct.pack("<BBH", saves_end, (register << 4) | 8,
			                    where // 16) + codes
			count += 2
		prologue = saves_end
	# `UWOP_SET_FPREG`, where the program says from where on %rbp has it.
	register = 0
	if symbols and "framed" in symbols:
		prologue, register, count = symbols["framed"], 5, 1
		codes = struct.pack("<BB", prologue, 3) + b"\0\0"
	if handler is None:
		xdata = struct.pack("<BBBB", 1, prologue, count, register) + codes
	else:
		xdata = struct.pack("<BBBB", 1 | (1 << 3), prologue, count, register) \
			+ codes + struct.pack("<I", SECTION_ALIGNMENT + handler)
	# **A `chain` label splits the function's `.pdata` in two**, a primary
	# record up to the label and an `UNW_FLAG_CHAININFO` one from it to
	# `func_end`, which names the primary as its parent -- the shape MSVC
	# gives a function's later fragments. The parent's `RUNTIME_FUNCTION`
	# holds the `.xdata` RVA, which is known only once the sections are
	# laid out, so the chained block is appended there. Finding 364.
	chain = symbols.get("chain") if symbols else None
	xdata = xdata + b"\0" * (-len(xdata) % 4)
	chained_at = len(xdata)

	sections = []
	rva = SECTION_ALIGNMENT
	offset = HEADER_SIZE
	# **`.text` is writable here so that a sample can keep its scratch buffer
	# in it**, which most of them do -- `sink(%rip)` is simpler to read back
	# than a stack offset. A program testing a READ-ONLY constant cannot have
	# that: `constant_ymm` decides on the section flag, so a writable section
	# is not a constant pool and the strategy would decline the very thing
	# the program exists to exercise. Those samples say so in `READONLY` and
	# keep their scratch on the stack.
	wanted = [(b".text", text, CODE_READONLY if readonly else CODE),
	          (b".xdata", xdata, DATA),
	          (b".pdata", None, DATA)]
	if imports:
		# **Sized before it is placed, then built again in place.** The
		# descriptors hold RVAs into the section's own body, so the
		# payload cannot be written until its address is known and the
		# address cannot be known until its length is. A first pass at
		# rva 0 gives the length, which does not depend on the base;
		# the assertion below is what says so rather than assuming it.
		wanted.append((b".idata", import_table(imports, 0), DATA))
	if rdata:
		wanted.append((b".rdata", rdata, DATA))
	for name, body, flags in wanted:
		if name == b".xdata" and chain is not None:
			text_rva = sections[0][1]
			body = body + struct.pack("<BBBB", 1 | (4 << 3), 0, 0, 0) \
				+ struct.pack("<III", text_rva, text_rva + chain, rva)
		if name == b".pdata":
			# RUNTIME_FUNCTION: begin, end, unwind info -- all RVAs.
			text_rva = sections[0][1]
			xdata_rva = sections[1][1]
			if chain is None:
				body = struct.pack("<III", text_rva, text_rva + code_size,
				                   xdata_rva)
			else:
				body = struct.pack("<III", text_rva, text_rva + chain,
				                   xdata_rva) \
					+ struct.pack("<III", text_rva + chain,
					              text_rva + code_size,
					              xdata_rva + chained_at)
		if name == b".idata":
			body = import_table(imports, rva)
			if len(body) != len(wanted[-1][1]):
				raise SystemExit("pe_build: the import table moved size")
		sections.append((name, rva, offset, body, flags))
		rva = align(rva + len(body), SECTION_ALIGNMENT)
		offset += align(len(body), FILE_ALIGNMENT)

	# **Static TLS, where a sample asks for it by naming the labels.** The
	# structures live in `.text` like every other sample's data, because
	# that is the only section whose offsets `assemble` reports back -- and
	# the directory's fields are absolute VAs rather than RVAs, which is
	# workable here only because these images have no ASLR and load at
	# `IMAGE_BASE`.
	#
	# It is here to make a claim in `project.md` re-takeable. That document
	# has said static TLS is "proven under wine" since Finding 69 and the
	# tree held nothing that demonstrated it, which is a measurement
	# recorded in prose with no way to take it again.
	tls_directory = None
	if symbols and "tls_directory" in symbols:
		wanted = ("tls_raw", "tls_raw_end", "tls_index", "tls_callbacks",
		          "tls_directory")
		missing = [n for n in wanted if n not in symbols]
		if missing:
			raise SystemExit(f"pe_build: tls sample lacks {missing}")
		base = IMAGE_BASE + sections[0][1]
		at = symbols["tls_directory"]
		text = bytearray(text)
		struct.pack_into("<QQQQII", text, at,
		                 base + symbols["tls_raw"],
		                 base + symbols["tls_raw_end"],
		                 base + symbols["tls_index"],
		                 base + symbols["tls_callbacks"],
		                 TLS_ZERO_FILL,
		                 # **`IMAGE_SCN_ALIGN_16BYTES` is 0x00500000.** The
		                 # field holds 2^(n-1) in bits 20-23, so 0x00100000
		                 # -- which stood here under this same comment --
		                 # declares ONE byte. It decides whether the loader
		                 # gives the TLS block an aligned base, and a legacy
		                 # SSE packed operation faults on an unaligned m128:
		                 # every fixture reading a slot as an arithmetic
		                 # operand was passing because the allocator happened
		                 # to return aligned memory, not because anything
		                 # required it. See `slot_arithmetic_safe`.
		                 0x00500000)		# ALIGN_16BYTES
		# **A sample that defines `tls_cb` gets a TLS callback.** The
		# array is a null-terminated list of absolute VAs, and `objcopy
		# -O binary` on an unlinked object cannot resolve one -- the
		# same reason the directory above is packed here rather than
		# written in the assembly. A sample wanting one declares two
		# quads at `tls_callbacks` and the first is filled in.
		if "tls_cb" in symbols:
			struct.pack_into("<Q", text, symbols["tls_callbacks"],
			                 base + symbols["tls_cb"])
			text = bytes(text)
		text = bytes(text)
		sections[0] = sections[0][:3] + (text,) + sections[0][4:]
		tls_directory = (sections[0][1] + at, 40)

	image = bytearray(HEADER_SIZE)
	image[0:2] = b"MZ"
	struct.pack_into("<I", image, 0x3C, 0x40)
	pe = 0x40
	image[pe:pe + 4] = b"PE\0\0"
	# COFF: x86-64, three sections, executable, large address aware.
	struct.pack_into("<HHIIIHH", image, pe + 4,
	                 0x8664, len(sections), 0, 0, 0, 240, 0x0022)
	opt = pe + 24
	code_bytes = align(len(text), FILE_ALIGNMENT)
	data_bytes = sum(align(len(b), FILE_ALIGNMENT)
	                 for _n, _r, _o, b, f in sections if f == DATA)
	struct.pack_into("<HBBIIIIII", image, opt,
	                 0x20B, 14, 0,		# PE32+, linker version
	                 code_bytes, data_bytes, 0,
	                 sections[0][1],	# entry point RVA
	                 sections[0][1], 0)	# base of code, unused word
	struct.pack_into("<Q", image, opt + 24, IMAGE_BASE)
	struct.pack_into("<II", image, opt + 32, SECTION_ALIGNMENT, FILE_ALIGNMENT)
	# OS 6.0, image 0.0, subsystem 6.0, reserved.
	struct.pack_into("<HHHHHHI", image, opt + 40, 6, 0, 0, 0, 6, 0, 0)
	struct.pack_into("<II", image, opt + 56,
	                 align(sections[-1][1] + len(sections[-1][3]),
	                       SECTION_ALIGNMENT),
	                 HEADER_SIZE)
	# Checksum 0, console subsystem, DllCharacteristics 0 -- no ASLR, so
	# the image loads at IMAGE_BASE and needs no relocations.
	struct.pack_into("<IHH", image, opt + 64, 0, 3, 0)
	struct.pack_into("<QQQQ", image, opt + 72,
	                 0x100000, 0x1000, 0x100000, 0x1000)
	struct.pack_into("<II", image, opt + 104, 0, 16)
	# Data directory 3 is the exception table, which is .pdata.
	struct.pack_into("<II", image, opt + 112 + 3 * 8,
	                 sections[2][1], len(sections[2][3]))
	# Data directory 9 is the TLS directory.
	if tls_directory is not None:
		struct.pack_into("<II", image, opt + 112 + 9 * 8, *tls_directory)
	# Data directory 1 is the import table. Its size field is the
	# descriptor array only, terminator included -- not the whole
	# section, which also holds the thunks and the strings.
	if imports:
		struct.pack_into("<II", image, opt + 112 + 1 * 8,
		                 sections[3][1], (len(imports) + 1) * 20)

	table = opt + 240
	for i, (name, section_rva, section_offset, body, flags) in \
			enumerate(sections):
		entry = table + i * 40
		image[entry:entry + 8] = name.ljust(8, b"\0")
		struct.pack_into("<IIII", image, entry + 8,
		                 len(body), section_rva,
		                 align(len(body), FILE_ALIGNMENT), section_offset)
		struct.pack_into("<IIHHI", image, entry + 24, 0, 0, 0, 0, flags)

	for _name, _rva, section_offset, body, _flags in sections:
		if len(image) < section_offset:
			image += bytes(section_offset - len(image))
		image[section_offset:section_offset + len(body)] = body
		pad = align(len(body), FILE_ALIGNMENT) - len(body)
		image += bytes(pad) if section_offset + len(body) == len(image) else b""
	total = sections[-1][2] + align(len(sections[-1][3]), FILE_ALIGNMENT)
	if len(image) < total:
		image += bytes(total - len(image))
	Path(path).write_bytes(bytes(image))
	return sections


def build_eh(path, text, symbols):
	"""Write `ehstate` or `spillcall`: four functions, a C++ handler and two
	imports.

	`build` describes one function, and this program needs four records,
	two of them with handlers, a `FuncInfo4` and an import table whose
	address table sits in `.text` -- which is how the code reaches its
	imports without a relocation, `objcopy` leaving none. Hand-written for
	the reason `import_table` gives: a fixture built with the rewriter's
	own file-format code could not catch a fault in it. Finding 380.
	"""
	text = bytearray(text)
	text_rva = SECTION_ALIGNMENT
	rdata_rva = align(text_rva + len(text), SECTION_ALIGNMENT)

	def rva(name):
		return text_rva + symbols[name]

	def unwind(prolog, size, handler=None, data=None):
		# Version 1, one UWOP_ALLOC_SMALL at the prologue's end, padded to
		# an even count; a handler and its data after.
		flags = 0 if handler is None else (3 if data else 1)
		out = struct.pack("<BBBB", 1 | (flags << 3), prolog, 1, 0) \
			+ struct.pack("<BB", prolog, (((size - 8) // 8) << 4) | 2) \
			+ b"\0\0"
		if handler is not None:
			out += struct.pack("<II", handler, data or 0)
		return out

	rdata = bytearray()
	where = {}
	funcinfo = rdata_rva + 0x80		# after the four unwind blocks
	for name, prolog, size, handler, data in (
			("_start", "O_prolog", 40, rva("H"), None),
			("F", "F_prolog", 40, rva("fh4"), funcinfo),
			("T", "T_prolog", 40, None, None),
			("H", "H_prolog", 0x38, None, None)):
		where[name] = rdata_rva + len(rdata)
		rdata += unwind(symbols[prolog] - symbols[name], size, handler, data)
	rdata += bytes(0x80 - len(rdata))
	# FuncInfo4: an unwind map and the IP-to-state map, both by RVA.
	unwind_map = funcinfo + 9
	ip_map = unwind_map + 6
	rdata += struct.pack("<Bii", 0x08, unwind_map, ip_map)
	# One entry: next state is the map's start (-1), type 3, an RVA.
	rdata += bytes([1 << 1, ((1 << 2) | 3) << 1]) + struct.pack("<i", rva("D"))
	# Two entries: offset 0 state -1, the call's return state 0. Each is a
	# compressed delta and a compressed state + 1.
	back = symbols["state0"] - symbols["F"]
	rdata += bytes([2 << 1, 0, 0, back << 1, 1 << 1])

	pdata_rva = align(rdata_rva + len(rdata), SECTION_ALIGNMENT)
	pdata = b"".join(struct.pack("<III", rva(begin), rva(end), where[begin])
	                 for begin, end in (("_start", "O_end"), ("F", "F_end"),
	                                    ("T", "T_end"), ("H", "H_end")))

	idata_rva = align(pdata_rva + len(pdata), SECTION_ALIGNMENT)
	dlls = (("VCRUNTIME140_1.dll", ["__CxxFrameHandler4"], "iat_fh4"),
	        ("KERNEL32.dll", ["RaiseException", "RtlUnwindEx"], "iat_raise"))
	descriptors = (len(dlls) + 1) * 20
	idata = bytearray(descriptors)
	names = {}
	for _dll, functions, _iat in dlls:
		for function in functions:
			names[function] = idata_rva + len(idata)
			idata += struct.pack("<H", 0) + function.encode() + b"\0"
			idata += b"\0" * (len(idata) % 2)
	for i, (dll, functions, iat) in enumerate(dlls):
		idata += bytes(-len(idata) % 8)
		lookup = idata_rva + len(idata)
		for j, function in enumerate(functions):
			idata += struct.pack("<Q", names[function])
			struct.pack_into("<Q", text, symbols[iat] + 8 * j, names[function])
		idata += bytes(8)
		name = idata_rva + len(idata)
		idata += dll.encode() + b"\0"
		idata += b"\0" * (len(idata) % 2)
		struct.pack_into("<IIIII", idata, i * 20, lookup, 0, 0, name, rva(iat))

	sections = [(b".text", text_rva, bytes(text), CODE),
	            (b".rdata", rdata_rva, bytes(rdata), DATA),
	            (b".pdata", pdata_rva, pdata, DATA),
	            (b".idata", idata_rva, bytes(idata), DATA)]
	image = bytearray(HEADER_SIZE)
	image[0:2] = b"MZ"
	struct.pack_into("<I", image, 0x3C, 0x40)
	pe = 0x40
	image[pe:pe + 4] = b"PE\0\0"
	struct.pack_into("<HHIIIHH", image, pe + 4, 0x8664, len(sections),
	                 0, 0, 0, 240, 0x0022)
	opt = pe + 24
	struct.pack_into("<HBBIIIIII", image, opt, 0x20B, 14, 0,
	                 align(len(text), FILE_ALIGNMENT),
	                 sum(align(len(s[2]), FILE_ALIGNMENT) for s in sections[1:]),
	                 0, rva("_start"), text_rva, 0)
	struct.pack_into("<Q", image, opt + 24, IMAGE_BASE)
	struct.pack_into("<II", image, opt + 32, SECTION_ALIGNMENT, FILE_ALIGNMENT)
	struct.pack_into("<HHHHHHI", image, opt + 40, 6, 0, 0, 0, 6, 0, 0)
	struct.pack_into("<II", image, opt + 56,
	                 align(idata_rva + len(idata), SECTION_ALIGNMENT),
	                 HEADER_SIZE)
	struct.pack_into("<IHH", image, opt + 64, 0, 3, 0)
	struct.pack_into("<QQQQ", image, opt + 72,
	                 0x100000, 0x1000, 0x100000, 0x1000)
	struct.pack_into("<II", image, opt + 104, 0, 16)
	struct.pack_into("<II", image, opt + 112 + 1 * 8, idata_rva, descriptors)
	struct.pack_into("<II", image, opt + 112 + 3 * 8, pdata_rva, len(pdata))
	offset = HEADER_SIZE
	for i, (name, section_rva, body, flags) in enumerate(sections):
		entry = opt + 240 + i * 40
		image[entry:entry + 8] = name.ljust(8, b"\0")
		size = align(len(body), FILE_ALIGNMENT)
		struct.pack_into("<IIIIIIHHI", image, entry + 8, len(body),
		                 section_rva, size, offset, 0, 0, 0, 0, flags)
		image += body + bytes(size - len(body))
		offset += size
	Path(path).write_bytes(bytes(image))


def main(argv):
	if not argv or argv[0] in ("-h", "--help"):
		print(__doc__.strip())
		return 0
	if argv[0] == "names":
		for name, (code, _source) in PROGRAMS.items():
			print(f"{name} {code}")
		return 0
	if argv[0] != "sample":
		print(f"pe_build.py: unknown mode {argv[0]!r}", file=sys.stderr)
		return 2
	name, output = argv[1], argv[2]
	if len(argv) > 3:
		# **How many bytes the TLS directory asks the loader to zero**, so
		# that `check-tls` can run the A/B that makes `tlsslot` mean
		# anything: a smaller number must not return 66.
		global TLS_ZERO_FILL
		TLS_ZERO_FILL = int(argv[3], 0)
	if name not in PROGRAMS:
		print(f"pe_build.py: no program {name!r}", file=sys.stderr)
		return 2
	expected, source = PROGRAMS[name]
	text, symbols = assemble(source)
	if name in ("ehstate", "spillcall"):
		build_eh(output, text, symbols)
		print(f"pe_build: {name} -> {output}, {len(text)} bytes of .text, "
		      f"expected exit code {expected}")
		return 0
	code_size = symbols["func_end"]
	# `.text` is the first section, at SECTION_ALIGNMENT, so a symbol's
	# RVA is known before the image is laid out.
	rdata = b"".join(struct.pack("<I", SECTION_ALIGNMENT + symbols[one])
	                 for one in RVA_TABLES.get(name, ()))
	sections = build(output, text, code_size, symbols.get("handler"),
	                 FRAMES.get(name, 0), name in READONLY, symbols,
	                 SAVES.get(name, ()), symbols.get("prologue_end", 0),
	                 IMPORTS.get(name), rdata)
	print(f"pe_build: {name} -> {output}, {len(text)} bytes of .text, "
	      f"function is {code_size} of them, expected exit code {expected}")
	return 0


if __name__ == "__main__":
	raise SystemExit(main(sys.argv[1:]))
