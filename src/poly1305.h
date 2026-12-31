#ifndef POLY1305_DONNA_H
#define POLY1305_DONNA_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stddef.h>

#define POLY1305_MAC_SIZE 16U

typedef struct poly1305_ctx_t {
	size_t aligner;
	unsigned char opaque[136];
} poly1305_ctx_t;

void chipvpn_poly1305_init(poly1305_ctx_t *ctx, const unsigned char key[32]);
void chipvpn_poly1305_update(poly1305_ctx_t *ctx, const unsigned char *m, size_t bytes);
void chipvpn_poly1305_finish(poly1305_ctx_t *ctx, unsigned char mac[16]);
void chipvpn_poly1305_auth(unsigned char mac[16], const unsigned char *m, size_t bytes, const unsigned char key[32]);

#ifdef __cplusplus
}
#endif

#endif /* POLY1305_DONNA_H */
