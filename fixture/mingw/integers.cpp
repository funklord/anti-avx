// The integer half of an AVX2 baseline: what -march=haswell does with
// rotates, variable shifts, bit counts, wide products and byte order, where
// kernels.cpp is the vector half. Every count is taken of zero too, which is
// where `lzcnt` and `tzcnt` part from the `bsr` and `bsf` an older CPU reads
// them as. Integers print exactly, so an SSE build of the same source is the
// oracle. `make check-mingw`. Finding 392.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <vector>
#ifdef __BMI2__
#include <immintrin.h>
#endif

#define KERNEL __attribute__((noinline)) static

static uint64_t state = 0x9E3779B97F4A7C15u;
static uint64_t next_random()
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

KERNEL uint32_t rotate(uint32_t x, int n) { return x >> n | x << (32 - n); }

KERNEL void sha256_block(uint32_t h[8], const uint32_t w0[16])
{
	uint32_t w[64], v[8];
	memcpy(w, w0, 64);
	for (int i = 16; i < 64; i++) {
		uint32_t a = w[i - 15], b = w[i - 2];
		a = (a >> 7 | a << 25) ^ (a >> 18 | a << 14) ^ a >> 3;
		b = (b >> 17 | b << 15) ^ (b >> 19 | b << 13) ^ b >> 10;
		w[i] = w[i - 16] + a + w[i - 7] + b;
	}
	memcpy(v, h, 32);
	for (int i = 0; i < 64; i++) {
		uint32_t e = v[4], a = v[0];
		uint32_t s1 = (e >> 6 | e << 26) ^ (e >> 11 | e << 21) ^ (e >> 25 | e << 7);
		uint32_t t1 = v[7] + s1 + ((e & v[5]) ^ (~e & v[6])) + 0x428a2f98u * (i + 1) + w[i];
		uint32_t s0 = (a >> 2 | a << 30) ^ (a >> 13 | a << 19) ^ (a >> 22 | a << 10);
		uint32_t t2 = s0 + ((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]));
		for (int k = 7; k > 0; k--)
			v[k] = v[k - 1];
		v[4] += t1;
		v[0] = t1 + t2;
	}
	for (int i = 0; i < 8; i++)
		h[i] += v[i];
}

// Limbs of a product: `mulx` beside an `adc` chain, whose carry it keeps.
KERNEL void multiply(uint64_t *out, const uint64_t *a, const uint64_t *b, int n)
{
	memset(out, 0, 16 * n);
	for (int i = 0; i < n; i++) {
		uint64_t carry = 0;
		for (int j = 0; j < n; j++) {
			unsigned __int128 t = (unsigned __int128)a[i] * b[j] + out[i + j] + carry;
			out[i + j] = (uint64_t)t;
			carry = (uint64_t)(t >> 64);
		}
		out[i + n] = carry;
	}
}

KERNEL uint64_t walk_bits(const uint64_t *map, int n)
{
	uint64_t sum = 0;
	for (int i = 0; i < n; i++)
		for (uint64_t bits = map[i]; bits; bits &= bits - 1)
			sum = sum * 31 + i * 64 + __builtin_ctzll(bits);
	return sum;
}

KERNEL int leading(uint32_t x) { return x ? __builtin_clz(x) : 32; }
KERNEL int leading_wide(uint64_t x) { return x ? __builtin_clzll(x) : 64; }
KERNEL int trailing(uint32_t x) { return x ? __builtin_ctz(x) : 32; }
KERNEL int trailing_wide(uint64_t x) { return x ? __builtin_ctzll(x) : 64; }
KERNEL uint64_t lowest(uint64_t x) { return x & -x; }
KERNEL uint64_t below(uint64_t x) { return x ^ (x - 1); }
KERNEL uint64_t keep(uint64_t x, unsigned n) { return x & ((1ull << (n & 63)) - 1); }
KERNEL int64_t shifts(int64_t x, unsigned a, unsigned b, unsigned c)
{
	return (x << (a & 63)) ^ (x >> (b & 63)) ^ (int64_t)((uint64_t)x >> (c & 63));
}

// One variable-length field after another: shifts whose count is live.
KERNEL uint64_t read_fields(const unsigned char *p, int bits, int n)
{
	uint64_t sum = 0;
	for (int at = 0, i = 0; i < n; i++) {
		uint64_t word;
		memcpy(&word, p + at / 8, 8);
		word = __builtin_bswap64(word) << (at & 7) >> (64 - bits);
		sum = sum * 1000003 + word;
		at += bits;
		bits = bits % 29 + 1;
	}
	return sum;
}

KERNEL void big_endian(unsigned char *out, const uint32_t *in, int n)
{
	for (int i = 0; i < n; i++) {
		uint32_t v = __builtin_bswap32(in[i] + i);
		uint16_t s = __builtin_bswap16((uint16_t)(in[i] >> 5));
		memcpy(out + 6 * i, &v, 4);
		memcpy(out + 6 * i + 4, &s, 2);
	}
}

KERNEL uint64_t gather(uint64_t x, uint64_t mask)
{
#ifdef __BMI2__
	return _pext_u64(x, mask);
#else
	uint64_t out = 0;
	for (uint64_t bit = 1; mask; mask &= mask - 1, bit <<= 1)
		if (x & mask & -mask)
			out |= bit;
	return out;
#endif
}

KERNEL uint64_t scatter(uint64_t x, uint64_t mask)
{
#ifdef __BMI2__
	return _pdep_u64(x, mask);
#else
	uint64_t out = 0;
	for (; mask; mask &= mask - 1, x >>= 1)
		if (x & 1)
			out |= mask & -mask;
	return out;
#endif
}

KERNEL uint64_t field(uint64_t x, unsigned start, unsigned length)
{
#ifdef __BMI__
	return _bextr_u64(x, start, length);
#else
	x = start > 63 ? 0 : x >> start;
	return length > 63 ? x : x & ((1ull << length) - 1);
#endif
}

KERNEL int parse(const uint64_t *x, int n)
{
	int total = 0;
	for (int i = 0; i < n; i++) {
		total += leading_wide(x[i] >> (i & 63));
		if (total > 19 * (i + 8))
			throw std::runtime_error("too many");
	}
	return total;
}

int main()
{
	enum { N = 512 };
	std::vector<uint64_t> x(N), y(N);
	for (int i = 0; i < N; i++) {
		x[i] = next_random() >> (next_random() & 63);
		y[i] = i % 7 ? next_random() : 0;
	}
	uint32_t h[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	for (int i = 0; i + 8 <= N; i += 8)
		sha256_block(h, (const uint32_t *)&x[i]);
	for (uint32_t v : h)
		printf("%08x ", rotate(v, v & 15 | 1));
	std::vector<uint64_t> product(64);
	multiply(product.data(), &x[0], &y[0], 32);
	uint64_t sum = 0;
	for (uint64_t v : product)
		sum = sum * 31 + v;
	printf("\nmultiply %016llx\n", (unsigned long long)sum);
	printf("walk %016llx\n", (unsigned long long)walk_bits(y.data(), N));

	uint64_t counts = 0, bits = 0, moved = 0, picked = 0, cut = 0;
	for (int i = 0; i < N; i++) {
		counts = counts * 7 + leading((uint32_t)y[i]) + leading_wide(y[i]);
		counts += 3 * trailing((uint32_t)y[i]) + 5 * trailing_wide(y[i]);
		bits = bits * 31 + lowest(y[i]) + below(y[i]) + keep(x[i], i);
		moved = moved * 31 + shifts((int64_t)x[i], i, i * 3, i * 5);
		picked = picked * 31 + gather(x[i], y[i]) + scatter(x[i], y[i]);
		cut = cut * 31 + field(x[i], i & 127, i * 7 & 127);
	}
	printf("counts %016llx\nbits %016llx\nshifts %016llx\npicked %016llx\nfields %016llx\n",
	       (unsigned long long)counts, (unsigned long long)bits, (unsigned long long)moved,
	       (unsigned long long)picked, (unsigned long long)cut);

	printf("stream %016llx\n",
	       (unsigned long long)read_fields((const unsigned char *)x.data(), 7, 1500));
	std::vector<unsigned char> bytes(6 * N);
	big_endian(bytes.data(), (const uint32_t *)x.data(), N);
	uint32_t folded = 0;
	for (unsigned char c : bytes)
		folded = folded * 33 + c;
	printf("bytes %08x\n", folded);

	int caught = 0, total = 0;
	for (int i = 0; i + 32 <= N; i += 16) {
		try {
			total += parse(&y[i], 32);
		} catch (const std::runtime_error &) {
			caught++;
		}
	}
	printf("exceptions %d %d\n", caught, total);
	return 0;
}
