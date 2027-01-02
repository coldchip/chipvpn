#include "blake2s.h"
#include "util.h"
#include <string.h>

/* initialization vector */
static const uint32_t chipvpn_blake2s_iv[8] = {
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
};

static const uint8_t chipvpn_blake2s_sigma[10][16] = {
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}
};

/* mixing function G */
static inline void chipvpn_blake2s_g(uint32_t *v, uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t y) {
	v[a] = v[a] + v[b] + x;
	v[d] = chipvpn_rotr32(v[d] ^ v[a], 16);
	v[c] = v[c] + v[d];
	v[b] = chipvpn_rotr32(v[b] ^ v[c], 12);
	v[a] = v[a] + v[b] + y;
	v[d] = chipvpn_rotr32(v[d] ^ v[a], 8);
	v[c] = v[c] + v[d];
	v[b] = chipvpn_rotr32(v[b] ^ v[c], 7);
}

/* compression function, "last" flag indicates last block */
static void chipvpn_blake2s_compress(chipvpn_blake2s_t *ctx, int last) {
	int i;
	uint32_t v[16], m[16];

	for(i = 0; i < 8; i++) {           /* init work variables */
		v[i] = ctx->h[i];
		v[i + 8] = chipvpn_blake2s_iv[i];
	}

	v[12] ^= ctx->t[0];                 /* low 32 bits of offset */
	v[13] ^= ctx->t[1];                 /* high 32 bits */
	if(last) {                          /* last block flag set ? */
		v[14] = ~v[14];
	}

	for(i = 0; i < 16; i++) {          /* get little-endian words */
		m[i] = chipvpn_load32le(&ctx->b[4 * i]);
	}

	for(i = 0; i < 10; i++) {          /* ten rounds */
		chipvpn_blake2s_g(v, 0, 4,  8, 12, m[chipvpn_blake2s_sigma[i][ 0]], m[chipvpn_blake2s_sigma[i][ 1]]);
		chipvpn_blake2s_g(v, 1, 5,  9, 13, m[chipvpn_blake2s_sigma[i][ 2]], m[chipvpn_blake2s_sigma[i][ 3]]);
		chipvpn_blake2s_g(v, 2, 6, 10, 14, m[chipvpn_blake2s_sigma[i][ 4]], m[chipvpn_blake2s_sigma[i][ 5]]);
		chipvpn_blake2s_g(v, 3, 7, 11, 15, m[chipvpn_blake2s_sigma[i][ 6]], m[chipvpn_blake2s_sigma[i][ 7]]);
		chipvpn_blake2s_g(v, 0, 5, 10, 15, m[chipvpn_blake2s_sigma[i][ 8]], m[chipvpn_blake2s_sigma[i][ 9]]);
		chipvpn_blake2s_g(v, 1, 6, 11, 12, m[chipvpn_blake2s_sigma[i][10]], m[chipvpn_blake2s_sigma[i][11]]);
		chipvpn_blake2s_g(v, 2, 7,  8, 13, m[chipvpn_blake2s_sigma[i][12]], m[chipvpn_blake2s_sigma[i][13]]);
		chipvpn_blake2s_g(v, 3, 4,  9, 14, m[chipvpn_blake2s_sigma[i][14]], m[chipvpn_blake2s_sigma[i][15]]);
	}

	for(i = 0; i < 8; i++) {
		ctx->h[i] ^= v[i] ^ v[i + 8];
	}
}

/*
 * initialize the hashing context "ctx" with optional key "key".
 * 1 <= outlen <= 32 gives the digest size in bytes.
 * secret key (also <= 32 bytes) is optional (keylen = 0).
 */
int chipvpn_blake2s_init(chipvpn_blake2s_t *ctx, size_t outlen, const void *key, size_t keylen) {
	size_t i;

	if(outlen == 0 || outlen > 32 || keylen > 32) {
		return -1;                      /* illegal parameters */
	}

	for(i = 0; i < 8; i++) {            /* state, "param block" */
		ctx->h[i] = chipvpn_blake2s_iv[i];
	}

	ctx->h[0] ^= 0x01010000 ^ (keylen << 8) ^ outlen;

	ctx->t[0] = 0;                      /* input count low word */
	ctx->t[1] = 0;                      /* input count high word */
	ctx->c = 0;                         /* pointer within buffer */
	ctx->outlen = outlen;

	for(i = keylen; i < 64; i++) {      /* zero input block */
		ctx->b[i] = 0;
	}

	if(keylen > 0) {
		chipvpn_blake2s_update(ctx, key, keylen);
		ctx->c = 64;                    /* at the end */
	}

	return 0;
}

/* add "inlen" bytes from "in" into the hash */
void chipvpn_blake2s_update(chipvpn_blake2s_t *ctx, const void *in, size_t inlen) {
	size_t i;

	for(i = 0; i < inlen; i++) {
		if(ctx->c == 64) {             /* buffer full ? */
			ctx->t[0] += ctx->c;        /* add counters */
			if(ctx->t[0] < ctx->c) {    /* carry overflow ? */
				ctx->t[1]++;            /* high word */
			}
			chipvpn_blake2s_compress(ctx, 0);   /* compress (not last) */
			ctx->c = 0;                 /* counter to zero */
		}
		ctx->b[ctx->c++] = ((const uint8_t *)in)[i];
	}
}

/* generate the message digest (size given in init), result placed in "out" */
void chipvpn_blake2s_final(chipvpn_blake2s_t *ctx, void *out) {
	size_t i;

	ctx->t[0] += ctx->c;                /* mark last block offset */
	if(ctx->t[0] < ctx->c) {             /* carry overflow */
		ctx->t[1]++;                    /* high word */
	}

	while(ctx->c < 64) {                /* fill up with zeros */
		ctx->b[ctx->c++] = 0;
	}

	chipvpn_blake2s_compress(ctx, 1);           /* final block flag = 1 */

	/* little endian convert and store */
	for(i = 0; i < ctx->outlen; i++) {
		((uint8_t *)out)[i] = (ctx->h[i >> 2] >> (8 * (i & 3))) & 0xFF;
	}
}

/* convenience function for all-in-one computation */
int chipvpn_blake2s(void *out, size_t outlen, const void *key, size_t keylen, const void *in, size_t inlen) {
	chipvpn_blake2s_t ctx;

	if(chipvpn_blake2s_init(&ctx, outlen, key, keylen)) {
		return -1;
	}
	chipvpn_blake2s_update(&ctx, in, inlen);
	chipvpn_blake2s_final(&ctx, out);

	return 0;
}

void chipvpn_blake2s_hmac(uint8_t *digest, const uint8_t *key, size_t key_len, const uint8_t *text, size_t text_len) {
	chipvpn_blake2s_t ctx;
	uint8_t k_ipad[BLAKE2S_BLOCK_SIZE];
	uint8_t k_opad[BLAKE2S_BLOCK_SIZE];

	uint8_t tk[BLAKE2S_HASH_SIZE];
	if(key_len > BLAKE2S_BLOCK_SIZE) {
		chipvpn_blake2s_t tctx;
		chipvpn_blake2s_init(&tctx, BLAKE2S_HASH_SIZE, NULL, 0);
		chipvpn_blake2s_update(&tctx, key, key_len);
		chipvpn_blake2s_final(&tctx, tk);
		key = tk;
		key_len = BLAKE2S_HASH_SIZE;
	}

	memset(k_ipad, 0, sizeof(k_ipad));
	memset(k_opad, 0, sizeof(k_opad));
	memcpy(k_ipad, key, key_len);
	memcpy(k_opad, key, key_len);

	for(size_t i = 0; i < BLAKE2S_BLOCK_SIZE; i++) {
		k_ipad[i] ^= 0x36;
		k_opad[i] ^= 0x5c;
	}

	chipvpn_blake2s_init(&ctx, BLAKE2S_HASH_SIZE, NULL, 0);
	chipvpn_blake2s_update(&ctx, k_ipad, BLAKE2S_BLOCK_SIZE);
	chipvpn_blake2s_update(&ctx, text, text_len);
	chipvpn_blake2s_final(&ctx, digest);

	chipvpn_blake2s_init(&ctx, BLAKE2S_HASH_SIZE, NULL, 0);
	chipvpn_blake2s_update(&ctx, k_opad, BLAKE2S_BLOCK_SIZE);
	chipvpn_blake2s_update(&ctx, digest, BLAKE2S_HASH_SIZE);
	chipvpn_blake2s_final(&ctx, digest);
}
