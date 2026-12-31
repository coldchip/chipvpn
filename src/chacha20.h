#ifndef CHACHA20_H
#define CHACHA20_H

#ifdef __cplusplus 
extern "C" {
#endif

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CHACHA20_KEY_SIZE    32U
#define CHACHA20_NONCE_SIZE  12U
#define XCHACHA20_NONCE_SIZE 24U

#define U8V(v) ((uint8_t)(v) & (0xFF))
#define U16V(v) ((uint16_t)(v) & (0xFFFF))
#define U32V(v) ((uint32_t)(v) & (0xFFFFFFFF))
#define U64V(v) ((uint64_t)(v) & (0xFFFFFFFFFFFFFFFF))

#define PACK4_LE(p) \
	(((uint32_t)((p)[0])     ) | \
	((uint32_t)((p)[1]) <<  8) | \
	((uint32_t)((p)[2]) << 16) | \
	((uint32_t)((p)[3]) << 24))

#define UNPACK4_LE(p, v) \
	do { \
		(p)[0] = U8V((v)      ); \
		(p)[1] = U8V((v) >>  8); \
		(p)[2] = U8V((v) >> 16); \
		(p)[3] = U8V((v) >> 24); \
	} while(0)

#define ROTL32(v, n) \
	(U32V((v) << (n)) | ((v) >> (32 - (n))))

#define ROTATE(v,c) (ROTL32(v,c))
#define XOR(v,w) ((v) ^ (w))
#define PLUS(v,w) ((uint32_t)((v) + (w)))

#define CHACHA20_QUARTERROUND(x, a, b, c, d) \
	x[a] = PLUS(x[a], x[b]); x[d] = ROTATE(XOR(x[d], x[a]), 16); \
	x[c] = PLUS(x[c], x[d]); x[b] = ROTATE(XOR(x[b], x[c]), 12); \
	x[a] = PLUS(x[a], x[b]); x[d] = ROTATE(XOR(x[d], x[a]), 8); \
	x[c] = PLUS(x[c], x[d]); x[b] = ROTATE(XOR(x[b], x[c]), 7);

typedef struct {
	uint8_t keystream[64];
	uint32_t state[16];
	size_t position;
} chacha20_t;

void       chipvpn_chacha20_init(chacha20_t *ctx, const uint8_t *key, const uint8_t *nonce);
void       chipvpn_chacha20_set_counter(chacha20_t *ctx, uint32_t counter);
void       chipvpn_chacha20_xcrypt_block(chacha20_t *ctx);
void       chipvpn_chacha20_xcrypt(chacha20_t *ctx, uint8_t *bytes, size_t size);
void       chipvpn_hchacha20(uint8_t *out, const uint8_t *key, const uint8_t *nonce);

#ifdef __cplusplus 
}
#endif

#endif
