#ifndef POLY1305_M64_H
#define POLY1305_M64_H

/*
 * poly1305 implementation using 64 bit * 64 bit = 128 bit multiplication and 128 bit addition
 *
 * numbers are kept in base 2^64:
 *     r = r0 + r1 * 2^64               (clamped, so r0, r1 < 2^60 and r1 is a multiple of 4)
 *     h = h0 + h1 * 2^64 + h2 * 2^128  (only partly reduced mod 2^130 - 5, h2 stays below 8)
 */

#ifdef __cplusplus
extern "C"
{
#endif

#if defined(__SIZEOF_INT128__)
	typedef unsigned __int128 uint128_t;
#else
	typedef unsigned uint128_t __attribute__((mode(TI)));
#endif

#define POLY1305_NOINLINE __attribute__((noinline))

#define poly1305_block_size 16U

/* 17 + sizeof(size_t) + 7*sizeof(uint64_t) */
/* may_alias: the state is stored in chipvpn_poly1305_t's opaque bytes, which have a different type */
typedef struct __attribute__((may_alias)) chipvpn_poly1305_state_t {
	uint64_t r[2];
	uint64_t h[3];
	uint64_t pad[2];
	size_t leftover;
	uint8_t buffer[poly1305_block_size];
	uint8_t final;
} chipvpn_poly1305_state_t;

void chipvpn_poly1305_init(chipvpn_poly1305_t *ctx, const uint8_t *key) {
	chipvpn_poly1305_state_t *st = (chipvpn_poly1305_state_t *)ctx;

	/* r &= 0xffffffc0ffffffc0ffffffc0fffffff */
	st->r[0] = chipvpn_load64le(&key[0]) & 0x0ffffffc0fffffffULL;
	st->r[1] = chipvpn_load64le(&key[8]) & 0x0ffffffc0ffffffcULL;

	/* h = 0 */
	st->h[0] = 0;
	st->h[1] = 0;
	st->h[2] = 0;

	/* save pad for later */
	st->pad[0] = chipvpn_load64le(&key[16]);
	st->pad[1] = chipvpn_load64le(&key[24]);

	st->leftover = 0;
	st->final = 0;
}

static void chipvpn_poly1305_blocks(chipvpn_poly1305_state_t *st, const uint8_t *m, size_t bytes) {
	const uint64_t hibit = (st->final) ? 0 : 1; /* 1 << 128 */
	const uint64_t r0 = st->r[0];
	const uint64_t r1 = st->r[1];

	/* r1 * 2^128 = (r1 / 4) * 2^130, which is (r1 / 4) * 5 mod 2^130 - 5 */
	const uint64_t s1 = r1 + (r1 >> 2);

	/* h0 and h1 as one 128 bit number */
	uint128_t h = ((uint128_t)st->h[1] << 64) | st->h[0];
	uint64_t h2 = st->h[2];

	while(bytes >= poly1305_block_size) {
		uint128_t d0, d1, block;
		uint64_t h0, h1, d2, c;

		/* h += m[i] */
		block = ((uint128_t)chipvpn_load64le(&m[8]) << 64) | chipvpn_load64le(&m[0]);
		h  = h + block;
		h2 = h2 + (h < block) + hibit;

		/* h *= r, with h2 < 8: d0 < 2^126, d1 < 2^126, d2 < 2^63 */
		h0 = (uint64_t)h;
		h1 = (uint64_t)(h >> 64);
		d0 = ((uint128_t)h0 * r0) + ((uint128_t)h1 * s1);
		d1 = ((uint128_t)h0 * r1) + ((uint128_t)h1 * r0) + (h2 * s1);
		d2 = h2 * r0;

		/* h = d0 + d1 * 2^64 + d2 * 2^128 */
		d1 = d1 + (uint64_t)(d0 >> 64);
		h  = ((uint128_t)(uint64_t)d1 << 64) | (uint64_t)d0;
		h2 = d2 + (uint64_t)(d1 >> 64);

		/* (partial) h %= p: the part from 2^130 up comes back times 5, so h2 ends up at 4 or less */
		c  = (h2 >> 2) + (h2 & ~(uint64_t)3);
		h2 = h2 & 3;
		h  = h + c;
		h2 = h2 + (h < c);

		m += poly1305_block_size;
		bytes -= poly1305_block_size;
	}

	st->h[0] = (uint64_t)h;
	st->h[1] = (uint64_t)(h >> 64);
	st->h[2] = h2;
}

POLY1305_NOINLINE void chipvpn_poly1305_finish(chipvpn_poly1305_t *ctx, uint8_t *mac) {
	chipvpn_poly1305_state_t *st = (chipvpn_poly1305_state_t *)ctx;
	uint128_t h, g, mask;
	uint64_t h2, g2;

	/* process the remaining block */
	if(st->leftover) {
		size_t i = st->leftover;
		st->buffer[i] = 1;
		for(i = i + 1; i < poly1305_block_size; i++) {
			st->buffer[i] = 0;
		}
		st->final = 1;
		chipvpn_poly1305_blocks(st, st->buffer, poly1305_block_size);
	}

	h  = ((uint128_t)st->h[1] << 64) | st->h[0];
	h2 = st->h[2];

	/* compute h + -p, that is h + 5 - 2^130 */
	g  = h + 5;
	g2 = h2 + (g < 5);

	/* h < 5 * 2^128 < 2p: h + 5 reaches 2^130 exactly when h >= p, and then h - p is g mod 2^128 */
	mask = (uint128_t)0 - (g2 >> 2);
	h = (h & ~mask) | (g & mask);

	/* mac = (h + pad) % (2^128) */
	h = h + (((uint128_t)st->pad[1] << 64) | st->pad[0]);

	chipvpn_store64le(&mac[0], (uint64_t)h);
	chipvpn_store64le(&mac[8], (uint64_t)(h >> 64));

	/* zero out the state */
	st->h[0] = 0;
	st->h[1] = 0;
	st->h[2] = 0;
	st->r[0] = 0;
	st->r[1] = 0;
	st->pad[0] = 0;
	st->pad[1] = 0;
}

#ifdef __cplusplus
}
#endif

#endif
