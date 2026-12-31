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

typedef uint8_t u8;
typedef int32_t s32;
typedef int64_t limb;

#define CURVE25519_KEY_SIZE 32U

bool chipvpn_curve25519(u8 *mypublic, const u8 *secret, const u8 *basepoint);
bool chipvpn_curve25519_derive_public(u8 *mypublic, const u8 *secret);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* #ifndef CURVE25519_H */
