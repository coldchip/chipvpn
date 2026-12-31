#ifndef POLY1305_DONNA_H
#define POLY1305_DONNA_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stddef.h>
#include <stdint.h>

#define POLY1305_MAC_SIZE 16U

typedef struct poly1305_ctx_t {
	size_t aligner;
	uint8_t opaque[136];
} poly1305_ctx_t;

void chipvpn_poly1305_init(poly1305_ctx_t *ctx, const uint8_t key[32]);
void chipvpn_poly1305_update(poly1305_ctx_t *ctx, const uint8_t *m, size_t bytes);
void chipvpn_poly1305_finish(poly1305_ctx_t *ctx, uint8_t mac[16]);
void chipvpn_poly1305_auth(uint8_t mac[16], const uint8_t *m, size_t bytes, const uint8_t key[32]);

#ifdef __cplusplus
}
#endif

#endif /* POLY1305_DONNA_H */
