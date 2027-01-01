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

typedef struct {
	uint8_t keystream[64];
	uint32_t state[16];
	size_t position;
} chipvpn_chacha20_t;

void chipvpn_chacha20_init(chipvpn_chacha20_t *ctx, const uint8_t *key, const uint8_t *nonce);
void chipvpn_chacha20_set_counter(chipvpn_chacha20_t *ctx, uint32_t counter);
void chipvpn_chacha20_xcrypt_block(chipvpn_chacha20_t *ctx);
void chipvpn_chacha20_xcrypt(chipvpn_chacha20_t *ctx, uint8_t *bytes, size_t size);
void chipvpn_hchacha20(uint8_t *out, const uint8_t *key, const uint8_t *nonce);

#ifdef __cplusplus 
}
#endif

#endif
