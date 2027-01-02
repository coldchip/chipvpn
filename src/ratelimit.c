#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "util.h"
#include "address.h"
#include "blake2s.h"
#include "ratelimit.h"

bool chipvpn_ratelimit_init(chipvpn_ratelimit_t *ratelimit) {
	ratelimit->map = calloc(CHIPVPN_RATELIMIT_SETS * CHIPVPN_RATELIMIT_WAYS, sizeof(chipvpn_ratelimit_entry_t));
	if(!ratelimit->map) {
		return false;
	}

	if(!chipvpn_secure_random(ratelimit->key, sizeof(ratelimit->key))) {
		free(ratelimit->map);
		ratelimit->map = NULL;
		return false;
	}

	return true;
}

/* ipv6 sources are limited per /64, so one host can't escape by changing addresses */
static uint64_t chipvpn_ratelimit_source(chipvpn_address_t *addr) {
	uint64_t source = 0;

	if(addr->type == CHIPVPN_ADDRESS_IPV6) {
		memcpy(&source, addr->ipv6, sizeof(source));
	} else {
		source = addr->ipv4;
	}

	return source;
}

static chipvpn_ratelimit_entry_t *chipvpn_ratelimit_set(chipvpn_ratelimit_t *ratelimit, uint8_t type, uint64_t source) {
	uint8_t in[1 + sizeof(source)];
	uint32_t hash = 0;

	in[0] = type;
	memcpy(&in[1], &source, sizeof(source));

	/* keyed hash, so sources can't be chosen to land in the same set */
	chipvpn_blake2s(&hash, sizeof(hash), ratelimit->key, sizeof(ratelimit->key), in, sizeof(in));

	return &ratelimit->map[(hash & (CHIPVPN_RATELIMIT_SETS - 1)) * CHIPVPN_RATELIMIT_WAYS];
}

/* tokens the entry has now, after refilling for the time since it was last used */
static uint64_t chipvpn_ratelimit_refill(chipvpn_ratelimit_entry_t *entry, uint64_t now) {
	uint64_t new_tokens = (now - entry->last_update) / CHIPVPN_RATELIMIT_REFILL_MS;

	entry->tokens       = CHIPVPN_MIN(entry->tokens + new_tokens, CHIPVPN_RATELIMIT_MAX_TOKENS);
	entry->last_update += new_tokens * CHIPVPN_RATELIMIT_REFILL_MS;

	/* time spent with a full bucket earns nothing, so the next token is a full interval away */
	if(entry->tokens == CHIPVPN_RATELIMIT_MAX_TOKENS) {
		entry->last_update = now;
	}

	return entry->tokens;
}

bool chipvpn_ratelimit_match(chipvpn_ratelimit_t *ratelimit, chipvpn_address_t *addr) {
	if(addr->type != CHIPVPN_ADDRESS_IPV4 && addr->type != CHIPVPN_ADDRESS_IPV6) {
		return false;
	}

	uint64_t now    = chipvpn_get_tick();
	uint64_t source = chipvpn_ratelimit_source(addr);

	chipvpn_ratelimit_entry_t *set   = chipvpn_ratelimit_set(ratelimit, addr->type, source);
	chipvpn_ratelimit_entry_t *entry = NULL;
	chipvpn_ratelimit_entry_t *spare = NULL;

	for(size_t i = 0; i < CHIPVPN_RATELIMIT_WAYS; i++) {
		chipvpn_ratelimit_entry_t *e = &set[i];

		if(e->type == addr->type && e->source == source) {
			entry = e;
			break;
		}

		/* 
		 * an unused or fully refilled entry can go to a new source without losing anything,
		 * its owner would come back to a full bucket either way 
		*/
		if(!spare && (e->type == CHIPVPN_ADDRESS_NONE || chipvpn_ratelimit_refill(e, now) == CHIPVPN_RATELIMIT_MAX_TOKENS)) {
			spare = e;
		}
	}

	if(!entry) {
		/* every entry in the set is still refilling, refuse rather than hand out a full bucket */
		if(!spare) {
			return false;
		}

		entry = spare;
		entry->type        = addr->type;
		entry->source      = source;
		entry->tokens      = CHIPVPN_RATELIMIT_MAX_TOKENS;
		entry->last_update = now;
	}

	if(chipvpn_ratelimit_refill(entry, now) == 0) {
		return false;
	}

	entry->tokens--;
	return true;
}

void chipvpn_ratelimit_cleanup(chipvpn_ratelimit_t *ratelimit) {
	free(ratelimit->map);
	ratelimit->map = NULL;
	chipvpn_secure_zero(ratelimit->key, sizeof(ratelimit->key));
}
