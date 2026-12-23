/* A register cleared by a 128-bit write before a loop, and read at 256
 * bits inside it. The write clears the upper half too, and a rewrite that
 * keeps upper halves in slots has to know it, however the loop is shaped:
 * this one has a cold path that jumps back in from below, which is what
 * gcc made of Stockfish's accumulator. Exits 77 where the clamp is right.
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

int main(void)
{
	short in[64], out[64];
	int wrong = 0;

	for (int i = 0; i < 64; i++)
		in[i] = i % 3 ? i : -i;
	clamp(out, in, 4, 3);
	for (int i = 0; i < 64; i++)
		wrong += out[i] != (in[i] > 0 ? in[i] : 0);
	printf("%d of 64 wrong\n", wrong);
	return wrong ? 1 : 77;
}
