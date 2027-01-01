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
