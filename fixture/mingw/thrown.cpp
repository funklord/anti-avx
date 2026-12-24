/* C++ exceptions through calls that a stub holds: caught by type, passed on
 * by a destructor, thrown again, and let through a function that catches
 * something else. Each call has its argument made right before it, by four
 * bytes that need a stub, so it goes along. Built with gcc's exceptions
 * and with Microsoft's. Finding 423. */
#include <stdio.h>
#include <immintrin.h>

#define N __attribute__((noinline))
float held[16];
static volatile int left;

struct leaves {
	int by;
	N ~leaves() { left = left + by; }
};

N static float raises(float x, int code)
{
	if (code == 1)
		throw 7;
	if (code == 2)
		throw 2.5f;
	if (code == 3)
		throw 'c';
	return x + held[4];
}

static inline float less(float x, float by)
{
	return _mm_cvtss_f32(_mm_sub_ss(_mm_set_ss(x), _mm_set_ss(by)));
}

N static float inner(float x, int code)
{
	leaves here = {code + 1};
	try {
		float more = x * held[1];
		held[0] = more;
		x = raises(less(more, x), code);
	} catch (int e) {
		x = held[0] + (float)e;
	}
	return x;
}

N static float outer(float x, int code)
{
	float r = x;
	try {
		float more = x * held[3];
		held[2] = more;
		r = inner(less(more, x), code);
	} catch (float e) {
		r = held[2] + e * 100.0f;
		if (x > 5.0f)
			throw;
	}
	return r;
}

int main()
{
	for (int i = 0; i < 16; i++)
		held[i] = (float)(i + 1);
	for (int code = 0; code < 4; code++) {
		for (int x = 3; x < 8; x += 4) {
			try {
				float r = outer((float)x, code);
				printf("%d %d: %d, left %d\n", code, x, (int)r, left);
			} catch (float e) {
				printf("%d %d: float %d, left %d\n", code, x, (int)e, left);
			} catch (...) {
				printf("%d %d: other, left %d\n", code, x, left);
			}
		}
	}
	return 0;
}
