/* `__try` around what a stub holds: a call that raises, a load that faults,
 * and a `__finally` on the way out. Finding 423. */
#include <immintrin.h>
#include <stdio.h>
#include <windows.h>

#define N __attribute__((noinline))
static volatile int ran;
float held[16];
static const float *volatile nowhere;

/* The value in xmm0 is made right before the call, four bytes of VEX, so the
 * call goes along into the stub. */
N static float raises(float x, int code)
{
	if (code)
		RaiseException(0xE0000000u + code, 0, 0, NULL);
	return x;
}

N static float called(float x, int code)
{
	float r = 1.0f;
	__try {
		__m128 v = _mm_mul_ss(_mm_set_ss(x), _mm_set_ss(held[code]));
		_mm_store_ss(held + 8, v);
		r = raises(_mm_cvtss_f32(_mm_add_ss(v, v)), code);
	} __except (GetExceptionCode() == 0xE0000002u) {
		r = held[8] + 100.0f;
	}
	return r;
}

N static float finished(float x, int code)
{
	__try {
		held[10] = x * held[1];
		held[11] = raises(x + held[10], code);
	} __finally {
		ran += code + 1;
	}
	return held[11];
}

N static float faulted(const float *from, float x)
{
	float r;
	__try {
		/* The load is part of the subtraction, which a stub does. */
		r = _mm256_cvtss_f32(_mm256_sub_ps(_mm256_set1_ps(x),
		                                   _mm256_loadu_ps(from)));
		held[12] = r;
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		r = x - 1000.0f;
	}
	return r;
}

int main(void)
{
	for (int i = 0; i < 16; i++)
		held[i] = (float)(i + 1);
	for (int code = 0; code < 3; code += 2)
		printf("called %d\n", (int)called(3.0f, code));
	for (int code = 0; code < 4; code++) {
		int got;
		__try {
			got = (int)finished(5.0f, code);
			/* In the filter: wine gives the block itself no code. */
		} __except (got = -(int)(GetExceptionCode() & 0xff),
		            EXCEPTION_EXECUTE_HANDLER) {
		}
		printf("finished %d ran %d\n", got, ran);
	}
	printf("faulted %d\n", (int)faulted(held, 7.0f));
	printf("faulted %d\n", (int)faulted(nowhere, 7.0f));
	return 0;
}
