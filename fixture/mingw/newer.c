/* An AVX2 program with routines for CPUs with more than AVX2, each behind the
 * test its author wrote: what a crypto or neural network library linked
 * into a game looks like. The routines are VEX, and SSE has nothing for
 * most of them, so the rewrite has to leave them where they are and do
 * the rest. Exits 77 where none of them ran and the AVX2 work is right.
 */
#include <immintrin.h>
#include <x86intrin.h>
#include <stdio.h>

#define NEWER(name, needs, value) \
	__attribute__((noinline, target("avx2," needs))) \
	void name(__m256i *a, const __m256i *b) \
	{ \
		*a = _mm256_add_epi32(value, *b); \
	}

NEWER(vaes, "vaes", _mm256_aesenc_epi128(*a, *b))
NEWER(carryless, "vpclmulqdq", _mm256_clmulepi64_epi128(*a, *b, 0x10))
NEWER(vnni, "avxvnni", _mm256_dpbusd_avx_epi32(*a, *b, *b))
NEWER(vnni_int8, "avxvnniint8", _mm256_dpbssd_epi32(*a, *b, *b))
NEWER(vnni_int16, "avxvnniint16", _mm256_dpwsud_avx_epi32(*a, *b, *b))
NEWER(galois, "gfni", _mm256_gf2p8affine_epi64_epi8(*a, *b, 3))
NEWER(fused_52, "avxifma", _mm256_madd52lo_avx_epu64(*a, *b, *b))
NEWER(hash, "sha512", _mm256_sha512msg2_epi64(*a, *b))

/* AMD's FMA of four operands, which is shaped like a variable blend. */
__attribute__((noinline, target("avx2,fma4")))
void fused_amd(__m256d *a, const __m256d *b)
{
	__m256d x = _mm256_mul_pd(*a, *b);
	__m256d y = _mm256_loadu_pd((const double *)b + 1);

	x = _mm256_macc_pd(x, y, x);
	y = _mm256_nmacc_pd(y, x, y);
	*a = _mm256_add_pd(x, y);
}

/* Two carries of big-number code, which have no VEX prefix: one by itself, and
 * one in a function that holds something newer as well. */
__attribute__((noinline))
void carry(unsigned long long *a, unsigned long long b)
{
	__asm__("adcxq %1, %0" : "+r"(*a) : "r"(b) : "cc");
}

__attribute__((noinline, target("avx2,avxvnni")))
void carry_vnni(__m256i *a, unsigned long long *b)
{
	*a = _mm256_dpbusd_avx_epi32(*a, *a, *a);
	__asm__("adoxq %1, %0" : "+r"(b[0]) : "r"(b[1]) : "cc");
}

int main(int argc, char **argv)
{
	__m256i a = _mm256_set1_epi32(argc + 4), b = _mm256_set1_epi32(3);
	__m256d c[2] = { _mm256_set1_pd(2), _mm256_set1_pd(3) };
	int lanes[8], total = 0;

	(void)argv;
	if (__builtin_cpu_supports("vaes"))
		vaes(&a, &b);
	if (__builtin_cpu_supports("vpclmulqdq"))
		carryless(&a, &b);
	if (__builtin_cpu_supports("avxvnni")) {
		vnni(&a, &b);
		carry((unsigned long long *)&a, 1);
		carry_vnni(&a, (unsigned long long *)&b);
	}
	if (__builtin_cpu_supports("avxvnniint8"))
		vnni_int8(&a, &b);
	if (__builtin_cpu_supports("avxvnniint16"))
		vnni_int16(&a, &b);
	if (__builtin_cpu_supports("gfni"))
		galois(&a, &b);
	if (__builtin_cpu_supports("avxifma"))
		fused_52(&a, &b);
	if (__builtin_cpu_supports("sha512"))
		hash(&a, &b);
	if (__builtin_cpu_supports("fma4"))
		fused_amd(&c[1], &c[0]);
	a = _mm256_sllv_epi32(_mm256_mullo_epi32(a, b), _mm256_set1_epi32(1));
	_mm256_storeu_si256((__m256i *)lanes, a);
	for (int i = 0; i < 8; i++)
		total += lanes[i];
	/* 8 * (5 * 3 << 1) = 240. */
	printf("%d\n", total);
	return total == 240 ? 77 : 1;
}
