#include "chacha20.h"
#include "util.h"

static inline void chipvpn_chacha20_qr(uint32_t *x, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
	x[a] += x[b]; x[d] = chipvpn_rotl32(x[d] ^ x[a], 16U);
	x[c] += x[d]; x[b] = chipvpn_rotl32(x[b] ^ x[c], 12U);
	x[a] += x[b]; x[d] = chipvpn_rotl32(x[d] ^ x[a],  8U);
	x[c] += x[d]; x[b] = chipvpn_rotl32(x[b] ^ x[c],  7U);
}

void chipvpn_chacha20_init(chacha20_t *ctx, const uint8_t *key, const uint8_t *nonce) {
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

void chipvpn_chacha20_set_counter(chacha20_t *ctx, uint32_t counter) {
	ctx->state[12] = (uint32_t)counter;
	ctx->position = 0;
}

void chipvpn_chacha20_xcrypt_block(chacha20_t *ctx) {
	uint32_t x[16];
	memcpy(x, ctx->state, sizeof(x));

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

	for(int i = 0; i < 16; i++) {
		uint32_t res = x[i] + ctx->state[i];
		chipvpn_store32le(ctx->keystream + (i * 4), res);
	}

	ctx->state[12] += 1;
}

void chipvpn_chacha20_xcrypt(chacha20_t *ctx, uint8_t *bytes, size_t size) {
	while(size > 0) {
		size_t offset = ctx->position & 63;
		if(offset == 0) {
			chipvpn_chacha20_xcrypt_block(ctx);
		}

		size_t chunk = 64 - offset;
		if(chunk > size) {
			chunk = size;
		}

		for(size_t i = 0; i < chunk; i++) {
			bytes[i] ^= ctx->keystream[offset + i];
		}

		bytes += chunk;
		size -= chunk;
		ctx->position += chunk;
	}
}

void chipvpn_hchacha20(uint8_t *out, const uint8_t *key, const uint8_t *nonce) {
	chacha20_t ctx;

	/* same state as chacha20, except the 16 byte nonce also fills the counter word */
	chipvpn_chacha20_init(&ctx, key, nonce + 4);
	chipvpn_chacha20_set_counter(&ctx, chipvpn_load32le(nonce));

	uint32_t *x = ctx.state;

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

	/* output the first and last rows, without the feed-forward */
	for(int i = 0; i < 4; i++) {
		chipvpn_store32le(out + (i * 4), x[i]);
		chipvpn_store32le(out + 16 + (i * 4), x[12 + i]);
	}
}
