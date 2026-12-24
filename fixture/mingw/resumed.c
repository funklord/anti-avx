/* A fault that a filter mends, and the program goes on where it was: memory
 * committed as it is touched. Windows puts every register back, the upper
 * halves too, whatever the filter did with them. Finding 425. */
#include <immintrin.h>
#include <stdio.h>
#include <windows.h>

#define N __attribute__((noinline))
#define ROOM (1 << 20)

static float *sparse;
static float table[16];
volatile float seen[16];
static int mended;
/* What the rewrite needs imported to save a register at %gs. */
void *volatile asks[] = {TlsAlloc, GetCurrentProcess, TerminateProcess};

N static void busy(const float *from)
{
	__m256 v = _mm256_loadu_ps(from), w = _mm256_loadu_ps(from - 8);
	__m256 x = _mm256_mul_ps(v, w), y = _mm256_add_ps(v, w);
	_mm256_storeu_ps((float *)seen, _mm256_hadd_ps(_mm256_mul_ps(x, y), w));
	_mm256_storeu_ps((float *)seen + 8, _mm256_hadd_ps(v, x));
}

N static int mend(EXCEPTION_POINTERS *what)
{
	char *at = (char *)what->ExceptionRecord->ExceptionInformation[1];
	if (what->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION
	    || at < (char *)sparse || at >= (char *)sparse + ROOM)
		return EXCEPTION_CONTINUE_SEARCH;
	busy(table + 8);
	mended++;
	if (!VirtualAlloc(at, 1, MEM_COMMIT, PAGE_READWRITE))
		return EXCEPTION_EXECUTE_HANDLER;
	return EXCEPTION_CONTINUE_EXECUTION;
}

N static float fill(int count, const float *from)
{
	__m256 sum = _mm256_loadu_ps(from), step = _mm256_loadu_ps(from + 8);
	for (int i = 0; i < count; i++) {
		sum = _mm256_add_ps(sum, step);
		_mm256_storeu_ps(sparse + 512 * i, sum);
	}
	float out[8];
	_mm256_storeu_ps(out, sum);
	return out[0] + 2 * out[3] + 4 * out[4] + 8 * out[7];
}

N static float watched(int count, const float *from)
{
	float got = -1.0f;
	__try {
		got = fill(count, from);
	} __except (mend(GetExceptionInformation())) {
	}
	return got;
}

int main(void)
{
	sparse = VirtualAlloc(NULL, ROOM, MEM_RESERVE, PAGE_NOACCESS);
	for (int i = 0; i < 16; i++)
		table[i] = (float)(i + 1);
	int total = (int)watched(64, table);
	printf("sum %d mended %d\n", total, mended);
	int all = 0;
	for (int i = 0; i < 64; i++)
		for (int lane = 0; lane < 8; lane++)
			all += (int)sparse[512 * i + lane];
	printf("all %d\n", all);
	printf("seen %d\n", (int)seen[7]);
	return 0;
}
