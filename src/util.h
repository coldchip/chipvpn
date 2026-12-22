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

#define CONTAINER_OF(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))

#define GT(test, a) (test > a)
#define LT(test, a) (test < a)
#define GTEQ(test, a) (test >= a)
#define LTEQ(test, a) (test <= a)
#define BETWEEN(test, a, b) (GTEQ(test, a) && LTEQ(test, b))

#define TAI64N_SIZE 12U

#define _U8C(v) (v##U)
#define _U8V(v) ((uint8_t)(v) & _U8C(0xFF))

#define U64TO8_BIG(p, v) \
do { \
	(p)[7] = _U8V((v)      ); \
	(p)[6] = _U8V((v) >>  8); \
	(p)[5] = _U8V((v) >> 16); \
	(p)[4] = _U8V((v) >> 24); \
	(p)[3] = _U8V((v) >> 32); \
	(p)[2] = _U8V((v) >> 40); \
	(p)[1] = _U8V((v) >> 48); \
	(p)[0] = _U8V((v) >> 56); \
} while (0)

#define U32TO8_BIG(p, v) \
do { \
	(p)[3] = _U8V((v)      ); \
	(p)[2] = _U8V((v) >>  8); \
	(p)[1] = _U8V((v) >> 16); \
	(p)[0] = _U8V((v) >> 24); \
} while (0)

char        *chipvpn_strdup(const char *s);
char        *chipvpn_read_file(const char *file);
char        *chipvpn_sgets(char *buf, int n, const char **str);
char        *chipvpn_format_bytes(uint64_t bytes);
bool         chipvpn_secure_random(uint8_t *buf, int size);
bool         chipvpn_run_command(const char *command);
uint64_t     chipvpn_get_monotime();
uint64_t     chipvpn_get_realtime();
uint64_t     chipvpn_update_tick();
uint64_t     chipvpn_get_tick();
int          chipvpn_secure_memcmp(const void *a, const void *b, size_t size);
void         chipvpn_secure_zero(void *v, size_t n);
void         chipvpn_tai64n(uint8_t *output);

static inline void chipvpn_wipe_mem_32(uint8_t (*key)[32]) {
	chipvpn_secure_zero(key, 32);
}

#ifdef __cplusplus
}
#endif

#endif