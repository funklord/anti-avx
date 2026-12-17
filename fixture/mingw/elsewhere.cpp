// An AVX2 kernel in an executable section that is not .text, which the
// rewriter does not reach and the front end must say so. Finding 399.
#include <immintrin.h>
#include <cstdio>

__attribute__((noinline, section("other")))
static int total(const int *data)
{
	__m256i sum = _mm256_loadu_si256((const __m256i *)data);
	sum = _mm256_hadd_epi32(sum, sum);
	return _mm256_extract_epi32(sum, 0) + _mm256_extract_epi32(sum, 1);
}

int main()
{
	const int data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	std::printf("%d\n", total(data));
	return 0;
}
