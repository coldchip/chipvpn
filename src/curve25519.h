#ifndef CURVE25519_H
#define CURVE25519_H


#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

#include <stdint.h>
#include <stdbool.h>

#ifdef _MSC_VER
#define inline __inline
#endif

#define CURVE25519_KEY_SIZE 32U

bool chipvpn_curve25519(uint8_t *shared, const uint8_t *private_key, const uint8_t *public_key);
bool chipvpn_curve25519_derive_public(uint8_t *public_key, const uint8_t *private_key);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* #ifndef CURVE25519_H */
