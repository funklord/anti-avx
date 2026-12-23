/* A register cleared by a 128-bit write before a loop, and read at 256
 * bits inside it. The write clears the upper half too, and a rewrite that
 * keeps upper halves in slots has to know it, however the loop is shaped:
 * this one has a cold path that jumps back in from below, which is what
 * gcc made of Stockfish's accumulator. Exits 77 where the clamp is right.
 *
 * And that accumulator itself: words added from memory and words subtracted,
 * at addresses that are not aligned. The sources of an add may be exchanged
 * and those of a subtract may not, so each has its own way of doing the
 * upper half.
 */
#include <stdio.h>

__attribute__((noinline))
static void clamp(short *out, const short *in, long long blocks, long long passes)
{
	__asm__ volatile(
	/* Something of the program's own in ymm1 first. */
	"vpcmpeqd %%ymm1, %%ymm1, %%ymm1\n\t"
	"vpsrlw $1, %%ymm1, %%ymm1\n\t"
	"vmovdqu %%ymm1, (%[out])\n\t"
	"vpxor %%xmm1, %%xmm1, %%xmm1\n"
	"1:\n\t"
	"xor %%eax, %%eax\n"
	"2:\n\t"
	"vmovdqu (%[in],%%rax), %%ymm2\n\t"
	"vpmaxsw %%ymm1, %%ymm2, %%ymm3\n\t"
	"vmovdqu %%ymm3, (%[out],%%rax)\n\t"
	"add $32, %%rax\n\t"
	"cmp %[bytes], %%rax\n\t"
	"jne 2b\n\t"
	"dec %[passes]\n\t"
	"jne 4f\n\t"
	"jmp 5f\n"
	"4:\n\t"
	"test $1, %[passes]\n\t"
	"je 6f\n\t"
	"jmp 1b\n"
	"6:\n\t"
	"nop\n\t"
	"jmp 1b\n"
	"5:\n\t"
	"vzeroupper\n\t"
	: [passes] "+r"(passes)
	: [out] "r"(out), [in] "r"(in), [bytes] "r"(blocks * 32)
	: "rax", "xmm1", "xmm2", "xmm3", "memory", "cc");
}

__attribute__((noinline))
static void accumulate(short *sum, const short *more, const short *less)
{
	__asm__ volatile(
	"vmovdqu (%[sum]), %%ymm5\n\t"
	"vmovdqu 32(%[sum]), %%ymm6\n\t"
	"vmovdqu 64(%[sum]), %%ymm7\n\t"
	"vpaddw (%[more]), %%ymm5, %%ymm5\n\t"
	"vpaddw 32(%[more]), %%ymm6, %%ymm1\n\t"
	"vpaddw 64(%[more]), %%ymm7, %%ymm7\n\t"
	"vpsubw (%[less]), %%ymm5, %%ymm5\n\t"
	"vpsubw 32(%[less]), %%ymm1, %%ymm2\n\t"
	"vpsubw 64(%[less]), %%ymm7, %%ymm7\n\t"
	"vmovdqu %%ymm5, (%[sum])\n\t"
	"vmovdqu %%ymm2, 32(%[sum])\n\t"
	"vmovdqu %%ymm7, 64(%[sum])\n\t"
	"vzeroupper\n\t"
	: : [sum] "r"(sum), [more] "r"(more), [less] "r"(less)
	: "xmm1", "xmm2", "xmm5", "xmm6", "xmm7", "memory");
}

int main(void)
{
	short in[64], out[64];
	short sum[49], more[49], less[49];
	int wrong = 0;

	for (int i = 0; i < 64; i++)
		in[i] = i % 3 ? i : -i;
	clamp(out, in, 4, 3);
	for (int i = 0; i < 64; i++)
		wrong += out[i] != (in[i] > 0 ? in[i] : 0);
	printf("%d of 64 wrong\n", wrong);
	for (int i = 0; i < 49; i++) {
		sum[i] = 1000 * i;
		more[i] = 7 * i * i;
		less[i] = 300 - 11 * i;
	}
	accumulate(sum + 1, more + 1, less + 1);
	for (int i = 1; i < 49; i++)
		wrong += sum[i] != (short)(1000 * i + 7 * i * i - 300 + 11 * i);
	printf("%d wrong with the sums\n", wrong);
	return wrong ? 1 : 77;
}
