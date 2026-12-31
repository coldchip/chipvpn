#ifndef BASE64_H
#define BASE64_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/*
 * base64 with the standard alphabet and = padding (rfc 4648 section 4). decoding is strict: the text has to be the
 * base64 of exactly the number of bytes asked for, with nothing else in it and the unused bits of its last character
 * zero, so every value has a single encoding and nothing is ever written past the output. neither direction branches
 * on the data or looks it up in a table, so decoding a private key takes the same time whatever the key is, as it
 * does in wireguard's own tools.
 */

/* the length of the base64 of size bytes, not counting the NUL */
#define CHIPVPN_BASE64_LEN(size) ((((size) + 2U) / 3U) * 4U)

bool chipvpn_base64_encode(char *out, size_t out_size, const uint8_t *in, size_t size);
bool chipvpn_base64_decode(uint8_t *out, size_t size, const char *in);

#ifdef __cplusplus
}
#endif

#endif
