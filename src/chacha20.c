#include "chacha20.h"
#include "util.h"

/* four blocks at a time, in sse2 or neon registers: lane k of a vector belongs to block k */
#if (defined(__SSE2__) || defined(__ARM_NEON)) && defined(CHIPVPN_NATIVE_LE)
#define CHIPVPN_CHACHA20_X4

typedef uint32_t chacha20_u32x4_t __attribute__((vector_size(16)));
typedef uint16_t chacha20_u16x8_t __attribute__((vector_size(16)));

/* gcc before 12 only has __builtin_shuffle, clang only has __builtin_shufflevector */
#ifdef __clang__
#define CHACHA20_SHUFFLE(a, b, ...) __builtin_shufflevector(a, b, __VA_ARGS__)
#else
#define CHACHA20_SHUFFLE(a, b, ...) __builtin_shuffle(a, b, (__typeof__(a)){__VA_ARGS__})
#endif
#endif

/* one block at a time */
static inline void chipvpn_chacha20_qr(uint32_t *x, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
	x[a] += x[b]; x[d] = chipvpn_rotl32(x[d] ^ x[a], 16U);
	x[c] += x[d]; x[b] = chipvpn_rotl32(x[b] ^ x[c], 12U);
	x[a] += x[b]; x[d] = chipvpn_rotl32(x[d] ^ x[a],  8U);
	x[c] += x[d]; x[b] = chipvpn_rotl32(x[b] ^ x[c],  7U);
}

static inline void chipvpn_chacha20_rounds(uint32_t *x) {
	for(int i = 0; i < 10; i++) {
		chipvpn_chacha20_qr(x, 0, 4, 8, 12);
		chipvpn_chacha20_qr(x, 1, 5, 9, 13);
		chipvpn_chacha20_qr(x, 2, 6, 10, 14);
		chipvpn_chacha20_qr(x, 3, 7, 11, 15);
		chipvpn_chacha20_qr(x, 0, 5, 10, 15);
		chipvpn_chacha20_qr(x, 1, 6, 11, 12);
		chipvpn_chacha20_qr(x, 2, 7, 8, 13);
		chipvpn_chacha20_qr(x, 3, 4, 9, 14);
	}
}

/* xors the keystream block for counter state[12] into 64 bytes */
static void chipvpn_chacha20_xor_block(const uint32_t *state, uint8_t *bytes) {
	uint32_t x[16];

	memcpy(x, state, sizeof(x));
	chipvpn_chacha20_rounds(x);

	for(int i = 0; i < 16; i++) {
		uint8_t *p = bytes + (i * 4);
		chipvpn_store32le(p, chipvpn_load32le(p) ^ (x[i] + state[i]));
	}
}

#ifdef CHIPVPN_CHACHA20_X4
static inline chacha20_u32x4_t chipvpn_chacha20_rotl_x4(chacha20_u32x4_t v, unsigned int n) {
	return (v << n) | (v >> (32U - n));
}

/* a rotation by 16 swaps the halves of each word: one shuffle instead of two shifts and an or */
static inline chacha20_u32x4_t chipvpn_chacha20_rotl16_x4(chacha20_u32x4_t v) {
	chacha20_u16x8_t h = (chacha20_u16x8_t)v;
	return (chacha20_u32x4_t)CHACHA20_SHUFFLE(h, h, 1, 0, 3, 2, 5, 4, 7, 6);
}

static inline void chipvpn_chacha20_qr_x4(chacha20_u32x4_t *x, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
	x[a] += x[b]; x[d] = chipvpn_chacha20_rotl16_x4(x[d] ^ x[a]);
	x[c] += x[d]; x[b] = chipvpn_chacha20_rotl_x4(x[b] ^ x[c], 12U);
	x[a] += x[b]; x[d] = chipvpn_chacha20_rotl_x4(x[d] ^ x[a],  8U);
	x[c] += x[d]; x[b] = chipvpn_chacha20_rotl_x4(x[b] ^ x[c],  7U);
}

static inline void chipvpn_chacha20_rounds_x4(chacha20_u32x4_t *x) {
	for(int i = 0; i < 10; i++) {
		chipvpn_chacha20_qr_x4(x, 0, 4, 8, 12);
		chipvpn_chacha20_qr_x4(x, 1, 5, 9, 13);
		chipvpn_chacha20_qr_x4(x, 2, 6, 10, 14);
		chipvpn_chacha20_qr_x4(x, 3, 7, 11, 15);
		chipvpn_chacha20_qr_x4(x, 0, 5, 10, 15);
		chipvpn_chacha20_qr_x4(x, 1, 6, 11, 12);
		chipvpn_chacha20_qr_x4(x, 2, 7, 8, 13);
		chipvpn_chacha20_qr_x4(x, 3, 4, 9, 14);
	}
}

/* v[j] holds word j of blocks 0 to 3; afterwards v[k] holds words 0 to 3 of block k */
static inline void chipvpn_chipvpn_chacha20_transpose_x4(chacha20_u32x4_t *v) {
	chacha20_u32x4_t lo01 = CHACHA20_SHUFFLE(v[0], v[1], 0, 4, 1, 5);
	chacha20_u32x4_t hi01 = CHACHA20_SHUFFLE(v[0], v[1], 2, 6, 3, 7);
	chacha20_u32x4_t lo23 = CHACHA20_SHUFFLE(v[2], v[3], 0, 4, 1, 5);
	chacha20_u32x4_t hi23 = CHACHA20_SHUFFLE(v[2], v[3], 2, 6, 3, 7);

	v[0] = CHACHA20_SHUFFLE(lo01, lo23, 0, 1, 4, 5);
	v[1] = CHACHA20_SHUFFLE(lo01, lo23, 2, 3, 6, 7);
	v[2] = CHACHA20_SHUFFLE(hi01, hi23, 0, 1, 4, 5);
	v[3] = CHACHA20_SHUFFLE(hi01, hi23, 2, 3, 6, 7);
}

/* xors the keystream blocks for counters state[12] to state[12] + 3 into 256 bytes */
static void chipvpn_chacha20_xor_block_x4(const uint32_t *state, uint8_t *bytes) {
	chacha20_u32x4_t x[16], s[16];

	for(int i = 0; i < 16; i++) {
		s[i] = (chacha20_u32x4_t){state[i], state[i], state[i], state[i]};
	}
	s[12] += (chacha20_u32x4_t){0, 1, 2, 3};

	memcpy(x, s, sizeof(x));
	chipvpn_chacha20_rounds_x4(x);

	for(int i = 0; i < 16; i++) {
		x[i] += s[i];
	}

	for(int i = 0; i < 16; i += 4) {
		chipvpn_chipvpn_chacha20_transpose_x4(x + i);

		/* x[i + k] is now keystream bytes i * 4 to i * 4 + 15 of block k */
		for(int k = 0; k < 4; k++) {
			uint8_t *p = bytes + (k * 64) + (i * 4);
			chacha20_u32x4_t m;
			memcpy(&m, p, sizeof(m));
			m ^= x[i + k];
			memcpy(p, &m, sizeof(m));
		}
	}
}
#endif

void chipvpn_chacha20_init(chipvpn_chacha20_t *ctx, const uint8_t *key, const uint8_t *nonce) {
	ctx->state[0]  = 0x61707865; /* expa */
	ctx->state[1]  = 0x3320646e; /* nd 3 */
	ctx->state[2]  = 0x79622d32; /* 2-by */
	ctx->state[3]  = 0x6b206574; /* te k */
	ctx->state[4]  = chipvpn_load32le(key + 0 * 4);
	ctx->state[5]  = chipvpn_load32le(key + 1 * 4);
	ctx->state[6]  = chipvpn_load32le(key + 2 * 4);
	ctx->state[7]  = chipvpn_load32le(key + 3 * 4);
	ctx->state[8]  = chipvpn_load32le(key + 4 * 4);
	ctx->state[9]  = chipvpn_load32le(key + 5 * 4);
	ctx->state[10] = chipvpn_load32le(key + 6 * 4);
	ctx->state[11] = chipvpn_load32le(key + 7 * 4);
	ctx->state[12] = 0u;
	ctx->state[13] = chipvpn_load32le(nonce + 0 * 4);
	ctx->state[14] = chipvpn_load32le(nonce + 1 * 4);
	ctx->state[15] = chipvpn_load32le(nonce + 2 * 4);

	ctx->position = 0;
}

void chipvpn_chacha20_set_counter(chipvpn_chacha20_t *ctx, uint32_t counter) {
	ctx->state[12] = (uint32_t)counter;
	ctx->position = 0;
}

void chipvpn_chacha20_xcrypt_block(chipvpn_chacha20_t *ctx) {
	/* xoring into zeros leaves the keystream itself */
	memset(ctx->keystream, 0, sizeof(ctx->keystream));
	chipvpn_chacha20_xor_block(ctx->state, ctx->keystream);
	ctx->state[12] += 1;
}

void chipvpn_chacha20_xcrypt(chipvpn_chacha20_t *ctx, uint8_t *bytes, size_t size) {
	size_t offset = ctx->position & 63;
	ctx->position += size;

	/* finish the block that the previous call started */
	if(offset != 0) {
		size_t chunk = MIN(64 - offset, size);

		for(size_t i = 0; i < chunk; i++) {
			bytes[i] ^= ctx->keystream[offset + i];
		}

		bytes += chunk;
		size -= chunk;
	}

#ifdef CHIPVPN_CHACHA20_X4
	while(size >= 256) {
		chipvpn_chacha20_xor_block_x4(ctx->state, bytes);
		ctx->state[12] += 4;
		bytes += 256;
		size -= 256;
	}

	/* 65 to 255 bytes left: one pass of 4 blocks through a buffer beats 2 single blocks */
	if(size > 64) {
		uint8_t buf[256] = {0};
		size_t blocks = (size + 63) / 64;

		memcpy(buf, bytes, size);
		chipvpn_chacha20_xor_block_x4(ctx->state, buf);
		memcpy(bytes, buf, size);

		/* past the data, buf holds plain keystream: keep its last block for the next call */
		memcpy(ctx->keystream, buf + ((blocks - 1) * 64), 64);
		ctx->state[12] += (uint32_t)blocks;
		return;
	}
#endif

	while(size >= 64) {
		chipvpn_chacha20_xor_block(ctx->state, bytes);
		ctx->state[12] += 1;
		bytes += 64;
		size -= 64;
	}

	/* a partial block: its keystream stays in ctx->keystream for the next call */
	if(size > 0) {
		chipvpn_chacha20_xcrypt_block(ctx);

		for(size_t i = 0; i < size; i++) {
			bytes[i] ^= ctx->keystream[i];
		}
	}
}

void chipvpn_hchacha20(uint8_t *out, const uint8_t *key, const uint8_t *nonce) {
	chipvpn_chacha20_t ctx;

	/* same state as chacha20, except the 16 byte nonce also fills the counter word */
	chipvpn_chacha20_init(&ctx, key, nonce + 4);
	chipvpn_chacha20_set_counter(&ctx, chipvpn_load32le(nonce));
	chipvpn_chacha20_rounds(ctx.state);

	/* output the first and last rows, without the feed-forward */
	for(int i = 0; i < 4; i++) {
		chipvpn_store32le(out + (i * 4), ctx.state[i]);
		chipvpn_store32le(out + 16 + (i * 4), ctx.state[12 + i]);
	}
}
