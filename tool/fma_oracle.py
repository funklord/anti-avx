#!/usr/bin/env python3
"""Settle `--fma=exact` by executing it: one rounding, bit for bit.

The original scalar FMA runs under `qemu-x86_64`, which executes it on a
host that has no FMA; the lowering -- the stub and the helper it calls --
runs natively, and is pure SSE. Every case feeds both the same two million
inputs, a quarter of them built so that the product nearly cancels the
addend, which is where two roundings and one disagree. Both sides hash all
sixteen xmm registers afterwards except the scratch, so a helper that
failed to restore what it saved, or a `movss` that disturbed the
destination's upper lanes, shows as well as a wrong low float.

Each side also checks itself against glibc's `fmaf`, which is correctly
rounded in software, with the operands and signs this file names from the
SDM rather than from `detour`'s own reading of the suffix. So qemu and the
lowering agreeing is not the only witness: each agrees with a third. Which
NaN comes out is the SDM's rule and not `fmaf`'s, so the harness has that
rule: the first operand that is one, sign and all, or the default NaN.

The control is the default lowering, `mulss` and `addss`, which must be
seen to disagree -- otherwise the inputs cannot tell one rounding from two
and every agreement above is unearned.

**The double-precision helpers are called on their own**, natively, and held
to glibc's `fma` in all four rounding modes, on numbers that cancel,
overflow and go subnormal. What calls them is `check-forms`' business. The
control there is the product and sum of two instructions.

Usage:  fma_oracle.py [build directory]
"""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import detour

WORK = Path("build") / "fmaoracle"
QEMU = ["qemu-x86_64", "-cpu", "max"]
TIMEOUT = 600
VECTORS = 2000000

# `(instruction, scratch, destination, a, b, c, negate product, negate c)`.
# Registers by number, 16 meaning the memory operand, which every case
# addresses as 0x100(%rsi). "negate c" is a mask by lane, since `maddsub`
# subtracts on the even lanes and `msubadd` on the odd; a scalar form uses
# bit 0 and must leave lanes 1 to 3 of its destination alone. In AT&T order an FMA is `op src2,src1,dst`:
#     132   dst = dst  * src2 + src1
#     213   dst = src1 * dst  + src2
#     231   dst = src1 * src2 + dst
CASES = [
	("vfmadd231ss %xmm2,%xmm1,%xmm0", 7, 0, 1, 2, 0, 0, 0),
	("vfmadd213ss %xmm2,%xmm1,%xmm0", 7, 0, 1, 0, 2, 0, 0),
	("vfmadd132ss %xmm2,%xmm1,%xmm0", 7, 0, 0, 2, 1, 0, 0),
	("vfmsub231ss %xmm2,%xmm1,%xmm0", 7, 0, 1, 2, 0, 0, 1),
	("vfnmadd231ss %xmm2,%xmm1,%xmm0", 7, 0, 1, 2, 0, 1, 0),
	("vfnmsub231ss %xmm2,%xmm1,%xmm0", 7, 0, 1, 2, 0, 1, 1),
	# A memory factor, and a memory addend.
	("vfmadd231ss 0x100(%rsi),%xmm1,%xmm0", 7, 0, 1, 16, 0, 0, 0),
	("vfmadd213ss 0x100(%rsi),%xmm1,%xmm0", 7, 0, 1, 0, 16, 0, 0),
	# REX everywhere, a scratch the helper's own registers must step
	# around, and both negations against memory.
	("vfmsub132ss 0x100(%rsi),%xmm9,%xmm10", 3, 10, 10, 16, 9, 0, 1),
	("vfnmadd213ss 0x100(%rsi),%xmm11,%xmm3", 0, 3, 11, 3, 16, 1, 0),
	("vfnmsub213ss %xmm12,%xmm13,%xmm14", 15, 14, 13, 14, 12, 1, 1),
	# One register three times: x*x + x.
	("vfmadd231ss %xmm5,%xmm5,%xmm5", 12, 5, 5, 5, 5, 0, 0),
	# Packed: every lane its own call, the destination an operand.
	("vfmadd231ps %xmm2,%xmm1,%xmm0", 7, 0, 1, 2, 0, 0, 0),
	("vfmadd213ps %xmm2,%xmm1,%xmm0", 7, 0, 1, 0, 2, 0, 0),
	("vfmsub132ps %xmm2,%xmm1,%xmm0", 7, 0, 0, 2, 1, 0, 15),
	("vfnmadd231ps 0x100(%rsi),%xmm9,%xmm10", 3, 10, 9, 16, 10, 1, 0),
	("vfnmsub213ps 0x100(%rsi),%xmm11,%xmm3", 0, 3, 11, 3, 16, 1, 15),
	("vfmaddsub231ps %xmm2,%xmm1,%xmm0", 7, 0, 1, 2, 0, 0, 5),
	("vfmsubadd213ps 0x100(%rsi),%xmm13,%xmm14", 15, 14, 13, 14, 16, 0, 10),
	("vfmaddsub132ps %xmm6,%xmm6,%xmm6", 12, 6, 6, 6, 6, 0, 5),
]


def assemble(text):
	"""The instruction's bytes, from `as` rather than from this tool."""
	WORK.mkdir(parents=True, exist_ok=True)
	(WORK / "one.s").write_text(f".text\n\t{text}\n")
	subprocess.run(["as", "-o", str(WORK / "one.o"), str(WORK / "one.s")],
	               check=True, timeout=TIMEOUT)
	subprocess.run(["objcopy", "-O", "binary", "-j", ".text",
	                str(WORK / "one.o"), str(WORK / "one.bin")],
	               check=True, timeout=TIMEOUT)
	return (WORK / "one.bin").read_bytes()


def moves(store):
	"""movups of all sixteen xmm from (%rsi) or to (%rdi), disp32."""
	out = bytearray()
	for n in range(16):
		if n >= 8:
			out.append(0x44)
		out += b"\x0f\x11" if store else b"\x0f\x10"
		out.append(0x80 | ((n & 7) << 3) | (7 if store else 6))
		out += (16 * n).to_bytes(4, "little")
	return bytes(out)


def function(middle, pool):
	"""`run(out, in)`: load, `middle`, store, return, then `pool`.

	`middle` is laid out at `len(moves(False))`, which is the `at` the
	lowering was built for, and the pool at the next 16-byte boundary.
	"""
	body = moves(False) + middle + moves(True) + b"\xc3"
	body += b"\xcc" * (-len(body) % 16)
	return body + pool


def pool_at(middle_length):
	"""Where `function` will put the pool, given the middle's length."""
	length = 2 * len(moves(False)) + middle_length + 1
	return length + (-length % 16)


def lower(encoding, text, scratch):
	"""The stub for one FMA at `at`, reaching its helper. Bytes, or None."""
	mnemonic, operands = text.split(None, 1)
	at = len(moves(False))
	# The stub's length does not depend on where the pool is, so lower it
	# once to measure and again against the real address.
	trial = detour.lower_vex(0, encoding, operands, mnemonic, at, scratch,
	                         at)
	if trial is None:
		return None
	pool = pool_at(len(trial))
	return detour.lower_vex(0, encoding, operands, mnemonic, at, scratch,
	                        pool), pool


MAIN = r"""
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern void run(void *out, const void *in);

static uint32_t state = 12345;
static uint32_t next(void)
{
	state ^= state << 13;
	state ^= state >> 17;
	state ^= state << 5;
	return state;
}

static float pick(void)
{
	static const float special[] = {0.0f, -0.0f, 1.0f, -1.0f, 0x1p-149f,
		-0x1p-149f, 0x1p-126f, 0x1.fffffep127f, INFINITY, -INFINITY, NAN,
		0.5f, 3.0f, 0x1.000002p0f, 0x1.fffffep-1f};
	uint32_t r = next();
	if ((r & 15) == 0)
		return special[next() % (sizeof special / sizeof *special)];
	float f;
	r = next();
	if ((r & 63) == 1)	/* a NaN of either sign, some of them signalling */
		r = (next() | 0x7f800001);
	else
		r = next();
	if ((r & 3) == 0)	/* narrow exponents make cancellation likely */
		r = (r & 0x807fffff) | ((uint32_t)(120 + next() % 16) << 23);
	memcpy(&f, &r, 4);
	return f;
}

/* The SDM's rule for a fused multiply-add's NaN: a, b, c in that order. */
static uint32_t first_nan(float a, float b, float c)
{
	float of[3] = {a, b, c};
	for (int i = 0; i < 3; i++) {
		uint32_t bits;
		memcpy(&bits, &of[i], 4);
		if ((bits & 0x7fffffff) > 0x7f800000)
			return bits | 0x400000;
	}
	return 0xffc00000;
}

int main(void)
{
	static float in[17][4] __attribute__((aligned(16)));
	static float out[16][4] __attribute__((aligned(16)));
	uint64_t hash = 14695981039346656037ull;
	long wrong = 0, moved = 0, nans = 0;
	for (long i = 0; i < VECTORS; i++) {
		for (int r = 0; r < 17; r++)
			for (int k = 0; k < 4; k++) {
				uint32_t bits = next();
				memcpy(&in[r][k], &bits, 4);
			}
		float a[4], b[4], c[4];
		for (int k = 0; k < LANES; k++) {
			a[k] = pick(), b[k] = pick(), c[k] = pick();
			if ((next() & 1023) == 0) {	/* infinity times zero */
				a[k] = next() & 1 ? INFINITY : -0.0f;
				b[k] = 1 / a[k];
			}
			/* The product nearly cancels the addend: where one rounding
			 * and two disagree. Only from a finite product, because this
			 * is the harness's own arithmetic and qemu propagates a NaN
			 * through it differently from the silicon -- the two sides
			 * then fed the FMA different inputs and the hashes parted for
			 * that alone. */
			double product = (double)a[k] * b[k];
			if (((i + k) & 3) == 0 && isfinite((float)product)) {
				double p = product * (NEG_P ? -1 : 1);
				c[k] = (float)-p + (float)((int)(next() & 0xff) - 128)
					* 0x1p-30f * (float)p;
				if ((NEG_C >> k) & 1)
					c[k] = -c[k];
			}
			in[A][k] = a[k];
			in[B][k] = b[k];
			in[C][k] = c[k];
		}
		/* where operands share a register the last write is the value */
		for (int k = 0; k < LANES; k++) {
			a[k] = in[A][k];
			b[k] = in[B][k];
			c[k] = in[C][k];
		}
		float upper[3];
		memcpy(upper, &in[D][1], 12);
		run(out, in);
		for (int k = 0; k < LANES; k++)
			nans += isnan(out[D][k]) != 0;
		for (int r = 0; r < 16; r++) {
			if (r == SCRATCH)
				continue;
			const unsigned char *p = (const unsigned char *)out[r];
			for (int k = 0; k < 16; k++)
				hash = (hash ^ p[k]) * 1099511628211ull;
			if (r != D && memcmp(out[r], in[r], 16))
				moved++;
		}
		if (LANES == 1 && memcmp(&out[D][1], upper, 12))
			moved++;
		for (int k = 0; k < LANES; k++) {
			float want = fmaf(NEG_P ? -a[k] : a[k], b[k],
			                  (NEG_C >> k) & 1 ? -c[k] : c[k]);
			float got = out[D][k];
			uint32_t w, g;
			memcpy(&w, &want, 4);
			memcpy(&g, &got, 4);
			if (isnan(want))
				w = first_nan(in[A][k], in[B][k], in[C][k]);
			if (w != g)
				wrong++;
		}
	}
	printf("%016llx %ld %ld %ld\n", (unsigned long long)hash, wrong, moved,
	       nans);
	return 0;
}
"""


DOUBLES = r"""
#include <fenv.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern char helper_0[], helper_1[], helper_2[], helper_3[];

static uint64_t state = 88172645463325252ull;
static uint64_t next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

static double number(uint64_t bits)
{
	double value;
	memcpy(&value, &bits, 8);
	return value;
}

static uint64_t bits_of(double value)
{
	uint64_t bits;
	memcpy(&bits, &value, 8);
	return bits;
}

static int disturbed;
static uint64_t call(char *helper, uint64_t a, uint64_t b, uint64_t c)
{
	uint64_t out;
	register uint64_t r9 asm("r9") = 0x1111, r10 asm("r10") = 0x2222;
	register uint64_t r11 asm("r11") = 0x3333;
	asm volatile("call *%[helper]"
	             : "=a"(out), "+c"(b), "+d"(c), "+r"(r9), "+r"(r10), "+r"(r11)
	             : "a"(a), [helper] "b"(helper)
	             : "r8", "xmm0", "xmm1", "cc", "memory");
	disturbed |= r9 != 0x1111 || r10 != 0x2222 || r11 != 0x3333;
	return out;
}

/* A random significand under an exponent from a few ranges: near one, close
 * to the smallest, where products are subnormal, where they overflow. */
static uint64_t pick(void)
{
	static const double special[] = {0, -0.0, 1, -1, 0x1p-1074, -0x1p-1074,
		0x1p-1022, 0x1.fffffffffffffp1023, INFINITY, -INFINITY, 3, 0.5,
		0x1.0000000000001p0, 0x1.fffffffffffffp-1, 0x0.fffffffffffffp-1022};
	static const int low[] = {1015, 1, 490, 1500}, span[] = {16, 60, 60, 70};
	int kind = next() & 15;
	uint64_t r = next();
	if (kind == 0)
		return bits_of(special[r % 15]);
	if (kind == 1 && (r & 7) == 0)		/* a NaN */
		return next() | 0x7ff0000000000001ull;
	if (kind == 2)
		return r & ~((1ull << next() % 52) - 1);
	if (kind > 11)
		return r;
	kind &= 3;
	return (r & 0x800fffffffffffffull)
		| (uint64_t)(low[kind] + next() % span[kind]) << 52;
}

int main(void)
{
	static const int modes[] = {FE_TONEAREST, FE_DOWNWARD, FE_UPWARD,
		FE_TOWARDZERO};
	char *helpers[] = {helper_0, helper_1, helper_2, helper_3};
	long wrong = 0, twice = 0, subnormal = 0;
	for (long i = 0; i < 4 * VECTORS; i++) {
		int operation = i & 3, mode = modes[i * 4 / (4 * VECTORS)];
		uint64_t a = pick(), b = pick(), c = pick(), want;
		double product = number(a) * number(b);
		if ((i & 12) == 0 && isfinite(product)) {	/* nearly cancels */
			int same = operation == 0 || operation == 3;
			c = bits_of(same ? -product : product) + next() % 5 - 2;
		}
		uint64_t of[3] = {a, b, c};
		int nan = 0;
		while (nan < 3 && !isnan(number(of[nan])))
			nan++;
		fesetround(mode);
		if (nan < 3) {
			want = of[nan] | 1ull << 51;
		} else {
			volatile double x = number(a), y = number(b), z = number(c);
			if (operation > 1)
				x = -x;
			if (operation & 1)
				z = -z;
			volatile double fused = fma(x, y, z), naive = x * y;
			naive += z;
			want = isnan(fused) ? 0xfff8000000000000ull : bits_of(fused);
			twice += !isnan(fused) && bits_of(naive) != want;
			subnormal += fused != 0 && fabs(fused) < 0x1p-1022;
		}
		wrong += call(helpers[operation], a, b, c) != want;
		fesetround(FE_TONEAREST);
	}
	printf("%ld %d %ld %ld\n", wrong, disturbed, twice, subnormal);
	return 0;
}
"""


def check_doubles():
	"""`whole.double_helper`, each operation, against glibc. True if right."""
	WORK.mkdir(parents=True, exist_ok=True)
	lines = [".text"]
	for i, operation in enumerate(detour.FMA_EXACT_OPS):
		code = detour.whole.double_helper(operation, detour.FMA_HELPER_FRAME)
		lines += [f".globl helper_{i}", f"helper_{i}:",
		          "\t.byte " + ", ".join(map(str, code))]
	lines.append('.section .note.GNU-stack,"",@progbits')
	(WORK / "double.s").write_text("\n".join(lines) + "\n")
	(WORK / "doubles.c").write_text(DOUBLES)
	binary = WORK / "doubles"
	subprocess.run(["gcc", "-O1", "-frounding-math", "-ffp-contract=off",
	                f"-DVECTORS={VECTORS}L", "-o", str(binary),
	                str(WORK / "doubles.c"), str(WORK / "double.s"), "-lm"],
	               check=True, timeout=TIMEOUT)
	done = subprocess.run([str(binary)], capture_output=True, text=True,
	                      timeout=TIMEOUT)
	fields = [int(field) for field in done.stdout.split()]
	if done.returncode or len(fields) != 4:
		print(f"fma_oracle: FAILED -- the doubles exited {done.returncode}",
		      file=sys.stderr)
		return False
	wrong, disturbed, twice, subnormal = fields
	print(f"   {4 * VECTORS:,} inputs, {subnormal:,} subnormal results: "
	      f"{wrong:,} off fma, "
	      f"{'a register disturbed' if disturbed else 'no register disturbed'}"
	      f"; {twice:,} off with two roundings")
	return not wrong and not disturbed and twice > 0 and subnormal > 0


def build(where, body, case):
	"""Assemble and link one side. The binary's path."""
	_text, scratch, d, a, b, c, negate_p, negate_c = case
	WORK.mkdir(parents=True, exist_ok=True)
	lines = [".text", ".globl run", ".type run, @function", "run:"]
	for i in range(0, len(body), 16):
		lines.append("\t.byte " + ", ".join(str(x) for x in body[i:i + 16]))
	(WORK / f"{where}.s").write_text("\n".join(lines) + "\n")
	(WORK / f"{where}.c").write_text(MAIN)
	binary = WORK / where
	lanes = 4 if _text.split()[0].endswith("ps") else 1
	defines = [f"-DLANES={lanes}", f"-DVECTORS={VECTORS}", f"-DSCRATCH={scratch}", f"-DD={d}",
	           f"-DA={a}", f"-DB={b}", f"-DC={c}", f"-DNEG_P={negate_p}",
	           f"-DNEG_C={negate_c}"]
	subprocess.run(["gcc", "-O2", "-ffp-contract=off", *defines, "-o",
	                str(binary), str(WORK / f"{where}.c"),
	                str(WORK / f"{where}.s"), "-lm"],
	               check=True, timeout=TIMEOUT)
	return binary


def run(binary, under_qemu):
	"""(hash, wrong against fmaf, registers disturbed, NaN results)."""
	command = (QEMU if under_qemu else []) + [str(binary)]
	done = subprocess.run(command, capture_output=True, text=True,
	                      timeout=TIMEOUT)
	fields = done.stdout.split()
	if done.returncode != 0 or len(fields) != 4:
		print(f"fma_oracle: {binary.name} exited {done.returncode}: "
		      f"{done.stdout.strip()} {done.stderr.strip()}",
		      file=sys.stderr)
		return None
	return fields[0], int(fields[1]), int(fields[2]), int(fields[3])


def main():
	global WORK
	if len(sys.argv) > 1:
		WORK = Path(sys.argv[1]) / "fmaoracle"
	detour.require_qemu(QEMU)
	problems = 0

	print("== capability control: the original must not run here ==")
	case = CASES[0]
	encoding = assemble(case[0])
	native = build("cap", function(encoding, b""), case)
	done = subprocess.run([str(native)], capture_output=True,
	                      timeout=TIMEOUT)
	print(f"   native exit {done.returncode}"
	      f"{' (SIGILL)' if done.returncode == -4 else ' -- EXPECTED SIGILL'}")
	if done.returncode != -4:
		print("fma_oracle: FAILED -- this host executed an FMA, so the "
		      "comparison proves nothing", file=sys.stderr)
		problems += 1

	detour.FMA_EXACT = True
	pool = detour.stub_pool()
	for i, case in enumerate(CASES):
		text, scratch = case[0], case[1]
		encoding = assemble(text)
		lowered = lower(encoding, text, scratch)
		if lowered is None or lowered[0] is None:
			print(f"fma_oracle: FAILED -- {text}: refused to lower",
			      file=sys.stderr)
			problems += 1
			continue
		stub, where = lowered
		body = function(stub, pool)
		assert len(body) - len(pool) == where, "the pool moved"
		sse = run(build(f"sse{i}", body, case), False)
		vex = run(build(f"vex{i}", function(encoding, b""), case), True)
		good = (sse is not None and vex is not None and sse == vex
		        and sse[1] == 0 and sse[2] == 0)
		note = "" if sse is None else \
			f"{sse[1]:,} off fmaf, {sse[2]:,} registers disturbed"
		print(f"   {text:42} {'agree' if good else 'DIFFER'}  {note}")
		if not good:
			print(f"       lowered {sse}\n       original {vex}",
			      file=sys.stderr)
			problems += 1

	print("== control: the default lowering, two roundings, must differ ==")
	detour.FMA_EXACT = False
	case = CASES[0]
	encoding = assemble(case[0])
	mnemonic, operands = case[0].split(None, 1)
	at = len(moves(False))
	stub = detour.lower_vex(0, encoding, operands, mnemonic, at, case[1])
	fast = run(build("fast", function(stub, b""), case), False)
	vex = run(build("vex0", function(encoding, b""), case), True)
	caught = fast is not None and vex is not None and fast[0] != vex[0] \
		and fast[1] > 0
	print(f"   mulss then addss: "
	      f"{'rejected' if caught else 'ACCEPTED'}"
	      f"{'' if fast is None else f', {fast[1]:,} off fmaf'}")
	if not caught:
		print("fma_oracle: FAILED -- the inputs cannot tell one rounding "
		      "from two, so the agreements above are unearned",
		      file=sys.stderr)
		problems += 1

	print("== double precision: the helpers alone, in every rounding mode ==")
	if not check_doubles():
		print("fma_oracle: FAILED -- a double is not rounded once",
		      file=sys.stderr)
		problems += 1

	if not problems:
		print(f"fma_oracle: {len(CASES)} single-precision FMA form(s) "
		      f"lower under --fma=exact to SSE that computes what the "
		      f"original computes, bit for bit, over {VECTORS:,} inputs "
		      f"each")
	return 1 if problems else 0


if __name__ == "__main__":
	raise SystemExit(main())
