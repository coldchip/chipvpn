#ifndef CHACHA20POLY1305_H
#define CHACHA20POLY1305_H

#include "poly1305.h"

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define CHACHA20_POLY1305_ENC_LEN(plain_len) ((plain_len) + POLY1305_MAC_SIZE)
#define CHACHA20_POLY1305_DEC_LEN(plain_len) ((plain_len) - POLY1305_MAC_SIZE)

/*
 * the tag follows the ciphertext, as it does on the wire. encrypt turns src_size bytes of src into
 * CHACHA20_POLY1305_ENC_LEN(src_size) bytes at dst. decrypt takes src_size bytes of ciphertext and tag, and writes
 * CHACHA20_POLY1305_DEC_LEN(src_size) bytes of plaintext to dst, or nothing at all when the tag is wrong. dst and
 * src are either the same buffer, to work in place, or don't overlap.
 */
bool chipvpn_crypto_chacha20_poly1305_encrypt(const uint8_t *key, uint8_t *dst, const uint8_t *src, size_t src_size, uint64_t counter, const uint8_t *aad, size_t aad_size);
bool chipvpn_crypto_chacha20_poly1305_decrypt(const uint8_t *key, uint8_t *dst, const uint8_t *src, size_t src_size, uint64_t counter, const uint8_t *aad, size_t aad_size);

bool chipvpn_crypto_xchacha20_poly1305_encrypt(const uint8_t *key, uint8_t *dst, const uint8_t *src, size_t src_size, const uint8_t *nonce, const uint8_t *aad, size_t aad_size);
bool chipvpn_crypto_xchacha20_poly1305_decrypt(const uint8_t *key, uint8_t *dst, const uint8_t *src, size_t src_size, const uint8_t *nonce, const uint8_t *aad, size_t aad_size);

#ifdef __cplusplus
}
#endif

#endif
