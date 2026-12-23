/* A program that will not start without AVX2, as launchers and games do.
 *
 * It asks in each of the ways compilers offer -- `cpuid` by hand, `xgetbv`,
 * libgcc's `__builtin_cpu_supports` -- and exits 3 when any says no. Once
 * past that it does the AVX2 work it asked for and exits 77. Rewritten
 * with `--claim=avx2` it must get there on a CPU that has none, and
 * rewritten without it must still exit 3.
 *
 * It also checks what a claim must not touch: the leaves nobody asked to
 * change, another subleaf of 7, and the flags, which `cpuid` keeps.
 */
#include <cpuid.h>
#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void ask(unsigned leaf, unsigned subleaf, unsigned out[4])
{
	__cpuid_count(leaf, subleaf, out[0], out[1], out[2], out[3]);
}

/* The flags after a `cpuid` that something set before it: 0xd5 is CF, PF,
 * AF, ZF and SF, all of them on. */
static int flags_kept(unsigned leaf)
{
	uint64_t seen;

	__asm__ volatile("movb $0xd5, %%ah\n\tsahf\n\tmovl %1, %%eax\n\t"
	                 "cpuid\n\tpushfq\n\tpopq %0"
	                 : "=S"(seen) : "D"(leaf), "c"(0)
	                 : "rax", "rbx", "rdx", "cc", "memory");
	return (seen & 0xd5) == 0xd5;
}

__attribute__((target("avx2,fma,bmi2,lzcnt"), noinline))
static int work(const int *values, int count)
{
	__m256i sum = _mm256_setzero_si256();
	int lanes[8], total = 0;

	for (int i = 0; i + 8 <= count; i += 8) {
		__m256i eight = _mm256_loadu_si256((const __m256i *)(values + i));

		eight = _mm256_mullo_epi32(eight, _mm256_set1_epi32(3));
		sum = _mm256_add_epi32(sum, eight);
	}
	_mm256_storeu_si256((__m256i *)lanes, sum);
	for (int i = 0; i < 8; i++)
		total += lanes[i];
	return total + (int)_lzcnt_u32(1u << count % 31);
}

int main(void)
{
	unsigned one[4], seven[4], other[4], extended[4], brand[4];
	int values[32];

	ask(1, 0, one);
	ask(7, 0, seven);
	ask(7, 1, other);
	ask(0x80000001u, 0, extended);
	ask(0, 0, brand);
	printf("avx %d osxsave %d fma %d f16c %d movbe %d\n",
	       one[2] >> 28 & 1, one[2] >> 27 & 1, one[2] >> 12 & 1,
	       one[2] >> 29 & 1, one[2] >> 22 & 1);
	printf("avx2 %d bmi1 %d bmi2 %d lzcnt %d\n", seven[1] >> 5 & 1,
	       seven[1] >> 3 & 1, seven[1] >> 8 & 1, extended[2] >> 5 & 1);
	if (!(one[2] >> 27 & 1) || !(seven[1] >> 5 & 1)
	    || !(extended[2] >> 5 & 1))
		return 3;
	if ((_xgetbv(0) & 0xe6) != 6)
		return 4;
	if (!__builtin_cpu_supports("avx2") || !__builtin_cpu_supports("fma")
	    || !__builtin_cpu_supports("bmi2"))
		return 5;
	if (__builtin_cpu_supports("avx512f"))
		return 6;
	/* The older CPU's own: SSE4.2 in leaf 1, its maker's name in leaf 0,
	 * and nothing in a subleaf it does not have. */
	if (!(one[2] >> 20 & 1) || !(one[3] >> 26 & 1) || !brand[1])
		return 7;
	if (other[1] >> 5 & 1)
		return 8;
	if (!flags_kept(0) || !flags_kept(1) || !flags_kept(7)
	    || !flags_kept(0x80000001u))
		return 9;
	for (int i = 0; i < 32; i++)
		values[i] = i;
	/* 3 * (0 + ... + 31) = 1488, and lzcnt(2) = 30. */
	printf("work %d\n", work(values, 32));
	return work(values, 32) == 1518 ? 77 : 10;
}
