#ifndef BLAKE2S_H
#define BLAKE2S_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stddef.h>

#define BLAKE2S_BLOCK_SIZE 64U
#define BLAKE2S_HASH_SIZE  32U
#define BLAKE2S_MAC_SIZE   16U

/* state context */
typedef struct {
	uint8_t b[64];                      /* input buffer */
	uint32_t h[8];                      /* chained state */
	uint32_t t[2];                      /* total number of bytes */
	size_t c;                           /* pointer for b[] */
	size_t outlen;                      /* digest size */
} chipvpn_blake2s_t;

int       chipvpn_blake2s_init(chipvpn_blake2s_t *ctx, size_t outlen, const void *key, size_t keylen);
void      chipvpn_blake2s_update(chipvpn_blake2s_t *ctx, const void *in, size_t inlen);
void      chipvpn_blake2s_final(chipvpn_blake2s_t *ctx, void *out);
int       chipvpn_blake2s(void *out, size_t outlen, const void *key, size_t keylen, const void *in, size_t inlen);
void      chipvpn_blake2s_hmac(uint8_t *digest, const uint8_t *key, size_t key_len, const uint8_t *text, size_t text_len);

#ifdef __cplusplus
}
#endif

#endif
