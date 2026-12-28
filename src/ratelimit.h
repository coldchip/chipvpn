#ifndef RATELIMIT_H
#define RATELIMIT_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include "address.h"

/* sources hash to one of CHIPVPN_RATELIMIT_SETS sets of CHIPVPN_RATELIMIT_WAYS entries */
#define CHIPVPN_RATELIMIT_SETS       4096U
#define CHIPVPN_RATELIMIT_WAYS       4U
#define CHIPVPN_RATELIMIT_MAX_TOKENS 3U
#define CHIPVPN_RATELIMIT_REFILL_MS  500U

typedef struct {
	/* ipv4 address, or the ipv6 /64 */
	uint64_t source;
	/* CHIPVPN_ADDRESS_NONE when the entry is unused */
	uint8_t type;
	uint64_t tokens;
	uint64_t last_update;
} chipvpn_ratelimit_entry_t;

typedef struct {
	/* CHIPVPN_RATELIMIT_SETS * CHIPVPN_RATELIMIT_WAYS entries */
	chipvpn_ratelimit_entry_t *map;
	/* random key for the set hash, so which sources share a set can't be predicted */
	uint8_t key[16];
} chipvpn_ratelimit_t;

bool       chipvpn_ratelimit_init(chipvpn_ratelimit_t *ratelimit);
bool       chipvpn_ratelimit_match(chipvpn_ratelimit_t *ratelimit, const chipvpn_address_t *addr);
void       chipvpn_ratelimit_cleanup(chipvpn_ratelimit_t *ratelimit);

#ifdef __cplusplus
}
#endif

#endif
