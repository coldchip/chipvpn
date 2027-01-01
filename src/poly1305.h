#ifndef POLY1305_DONNA_H
#define POLY1305_DONNA_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stddef.h>
#include <stdint.h>

#define POLY1305_MAC_SIZE 16U

typedef struct chipvpn_poly1305_t {
	size_t aligner;
	uint8_t opaque[136];
} chipvpn_poly1305_t;

void chipvpn_poly1305_init(chipvpn_poly1305_t *ctx, const uint8_t *key);
void chipvpn_poly1305_update(chipvpn_poly1305_t *ctx, const uint8_t *m, size_t bytes);
void chipvpn_poly1305_finish(chipvpn_poly1305_t *ctx, uint8_t *mac);
void chipvpn_poly1305_auth(uint8_t *mac, const uint8_t *m, size_t bytes, const uint8_t *key);

#ifdef __cplusplus
}
#endif

#endif /* POLY1305_DONNA_H */
