#ifndef UTIL_H
#define UTIL_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define SECURE32 __attribute__((cleanup(chipvpn_wipe_mem_32)))

#define MIN(x, y) (((x) < (y)) ? (x) : (y))
#define MAX(x, y) (((x) > (y)) ? (x) : (y))

#define GT(test, a) (test > a)
#define LT(test, a) (test < a)
#define GTEQ(test, a) (test >= a)
#define LTEQ(test, a) (test <= a)
#define BETWEEN(test, a, b) (GTEQ(test, a) && LTEQ(test, b))

#define TAI64N_SIZE 12U

static inline uint32_t rotl32(uint32_t v, unsigned int n) {
	n &= 31U;
	return (v << n) | (v >> ((32U - n) & 31U));
}

static inline uint32_t rotr32(uint32_t v, unsigned int n) {
	n &= 31U;
	return (v >> n) | (v << ((32U - n) & 31U));
}

#define PACK32_LE(p) \
	(((uint32_t)((p)[0])     ) | \
	((uint32_t)((p)[1]) <<  8) | \
	((uint32_t)((p)[2]) << 16) | \
	((uint32_t)((p)[3]) << 24))

#define PACK64_LE(p) \
	(((uint64_t)((p)[0])     ) | \
	((uint64_t)((p)[1]) <<  8) | \
	((uint64_t)((p)[2]) << 16) | \
	((uint64_t)((p)[3]) << 24) | \
	((uint64_t)((p)[4]) << 32) | \
	((uint64_t)((p)[5]) << 40) | \
	((uint64_t)((p)[6]) << 48) | \
	((uint64_t)((p)[7]) << 56))

#define UNPACK32_LE(p, v) \
do { \
	(p)[0] = (uint8_t)(v); \
	(p)[1] = (uint8_t)((v) >>  8); \
	(p)[2] = (uint8_t)((v) >> 16); \
	(p)[3] = (uint8_t)((v) >> 24); \
} while (0)

#define UNPACK64_LE(p, v) \
do { \
	(p)[0] = (uint8_t)(v); \
	(p)[1] = (uint8_t)((v) >>  8); \
	(p)[2] = (uint8_t)((v) >> 16); \
	(p)[3] = (uint8_t)((v) >> 24); \
	(p)[4] = (uint8_t)((v) >> 32); \
	(p)[5] = (uint8_t)((v) >> 40); \
	(p)[6] = (uint8_t)((v) >> 48); \
	(p)[7] = (uint8_t)((v) >> 56); \
} while (0)

#define UNPACK64_BE(p, v) \
do { \
	(p)[7] = (uint8_t)(v); \
	(p)[6] = (uint8_t)((v) >>  8); \
	(p)[5] = (uint8_t)((v) >> 16); \
	(p)[4] = (uint8_t)((v) >> 24); \
	(p)[3] = (uint8_t)((v) >> 32); \
	(p)[2] = (uint8_t)((v) >> 40); \
	(p)[1] = (uint8_t)((v) >> 48); \
	(p)[0] = (uint8_t)((v) >> 56); \
} while (0)

#define UNPACK32_BE(p, v) \
do { \
	(p)[3] = (uint8_t)(v); \
	(p)[2] = (uint8_t)((v) >>  8); \
	(p)[1] = (uint8_t)((v) >> 16); \
	(p)[0] = (uint8_t)((v) >> 24); \
} while (0)

#include <stdint.h>
#include <string.h>

#if (defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) || defined(_WIN32)
#define CHIPVPN_NATIVE_LITTLE_ENDIAN 1
#elif defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define CHIPVPN_NATIVE_BIG_ENDIAN 1
#endif

static inline uint32_t chipvpn_load32le(const uint8_t src[4]) {
#ifdef CHIPVPN_NATIVE_LITTLE_ENDIAN
	uint32_t w;
	memcpy(&w, src, sizeof(w));
	return w;
#else
	uint32_t w = (uint32_t)src[0];
	w |= (uint32_t)src[1] <<  8;
	w |= (uint32_t)src[2] << 16;
	w |= (uint32_t)src[3] << 24;
	return w;
#endif
}

static inline uint64_t chipvpn_load64le(const uint8_t src[8]) {
#ifdef CHIPVPN_NATIVE_LITTLE_ENDIAN
	uint64_t w;
	memcpy(&w, src, sizeof(w));
	return w;
#else
	uint64_t w = (uint64_t)src[0];
	w |= (uint64_t)src[1] <<  8;
	w |= (uint64_t)src[2] << 16;
	w |= (uint64_t)src[3] << 24;
	w |= (uint64_t)src[4] << 32;
	w |= (uint64_t)src[5] << 40;
	w |= (uint64_t)src[6] << 48;
	w |= (uint64_t)src[7] << 56;
	return w;
#endif
}

static inline void chipvpn_store32le(uint8_t dst[4], uint32_t w) {
#ifdef CHIPVPN_NATIVE_LITTLE_ENDIAN
	memcpy(dst, &w, sizeof(w));
#else
	dst[0] = (uint8_t)w; w >>= 8;
	dst[1] = (uint8_t)w; w >>= 8;
	dst[2] = (uint8_t)w; w >>= 8;
	dst[3] = (uint8_t)w;
#endif
}

static inline void chipvpn_store64le(uint8_t dst[8], uint64_t w) {
#ifdef CHIPVPN_NATIVE_LITTLE_ENDIAN
	memcpy(dst, &w, sizeof(w));
#else
	dst[0] = (uint8_t)w; w >>= 8;
	dst[1] = (uint8_t)w; w >>= 8;
	dst[2] = (uint8_t)w; w >>= 8;
	dst[3] = (uint8_t)w; w >>= 8;
	dst[4] = (uint8_t)w; w >>= 8;
	dst[5] = (uint8_t)w; w >>= 8;
	dst[6] = (uint8_t)w; w >>= 8;
	dst[7] = (uint8_t)w;
#endif
}

static inline void chipvpn_store32be(uint8_t dst[4], uint32_t w) {
#ifdef CHIPVPN_NATIVE_BIG_ENDIAN
	memcpy(dst, &w, sizeof(w));
#else
	dst[3] = (uint8_t)w; w >>= 8;
	dst[2] = (uint8_t)w; w >>= 8;
	dst[1] = (uint8_t)w; w >>= 8;
	dst[0] = (uint8_t)w;
#endif
}

static inline void chipvpn_store64be(uint8_t dst[8], uint64_t w) {
#ifdef CHIPVPN_NATIVE_BIG_ENDIAN
	memcpy(dst, &w, sizeof(w));
#else
	dst[7] = (uint8_t)w; w >>= 8;
	dst[6] = (uint8_t)w; w >>= 8;
	dst[5] = (uint8_t)w; w >>= 8;
	dst[4] = (uint8_t)w; w >>= 8;
	dst[3] = (uint8_t)w; w >>= 8;
	dst[2] = (uint8_t)w; w >>= 8;
	dst[1] = (uint8_t)w; w >>= 8;
	dst[0] = (uint8_t)w;
#endif
}

char                  *chipvpn_strdup(const char *s);
char                  *chipvpn_read_file(const char *file);
char                  *chipvpn_sgets(char *buf, int n, const char **str);
const char            *chipvpn_format_bytes(uint64_t bytes);
bool                   chipvpn_secure_random(uint8_t *buf, int size);
bool                   chipvpn_run_command(const char *command);
uint64_t               chipvpn_get_monotime(void);
uint64_t               chipvpn_get_realtime(void);
uint64_t               chipvpn_update_tick(void);
uint64_t               chipvpn_get_tick(void);
int                    chipvpn_secure_memcmp(const void *a, const void *b, size_t size);
void                   chipvpn_secure_zero(void *v, size_t n);
void                   chipvpn_tai64n(uint8_t *output);

static inline void chipvpn_wipe_mem_32(uint8_t (*key)[32]) {
	chipvpn_secure_zero(key, 32);
}

#ifdef __cplusplus
}
#endif

#endif
