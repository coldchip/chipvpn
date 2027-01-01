#ifndef COOKIE_H
#define COOKIE_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "address.h"
#include "blake2s.h"
#include "packet.h"

typedef struct chipvpn_device_t chipvpn_device_t;
typedef struct chipvpn_peer_t   chipvpn_peer_t;

/* overload timers (wireguard compliant) */
#define CHIPVPN_OVERLOAD_RATE    100U
#define CHIPVPN_OVERLOAD_TIMEOUT 1000ULL

/* cookie timers (wireguard compliant) */
#define CHIPVPN_COOKIE_MAX_AGE   120000ULL
#define CHIPVPN_COOKIE_LATENCY   5000ULL

/* cookie timer logic */
#define COOKIE_NEXT_STALE(cookie) ((cookie)->last_created + CHIPVPN_COOKIE_MAX_AGE - CHIPVPN_COOKIE_LATENCY)

/* cookie predicate */
#define COOKIE_FRESH(cookie) ( \
	GTEQ(chipvpn_get_tick(), (cookie)->last_created) && \
	LT(chipvpn_get_tick(), COOKIE_NEXT_STALE(cookie)) \
)

enum {
	CHIPVPN_COOKIE_OK = 0,
	CHIPVPN_COOKIE_REQUIRED,
	CHIPVPN_COOKIE_ERR_RNG,
	CHIPVPN_COOKIE_ERR_MAC,
	CHIPVPN_COOKIE_ERR_AEAD,
	CHIPVPN_COOKIE_ERR_LOOKUP,
	CHIPVPN_COOKIE_ERR_RATELIMIT
};

typedef struct {
	/* last timestamp when secret was generated */
	uint64_t last_created;
	uint8_t secret[BLAKE2S_HASH_SIZE];
} chipvpn_cookie_master_t;

typedef struct {
	/* last timestamp when cookie was received */
	uint64_t last_created;
	uint8_t value[CHIPVPN_COOKIE_SIZE];
	/* mac1 of the last handshake packet sent, needed to decrypt the cookie */
	bool has_mac1;
	uint8_t mac1[POLY1305_MAC_SIZE];
} chipvpn_cookie_t;

bool           chipvpn_cookie_count_handshake(void);

bool           chipvpn_cookie_compute(chipvpn_device_t *device, uint8_t *cookie, chipvpn_address_t *address);
void           chipvpn_cookie_label_key(uint8_t *key, const char *label, const uint8_t *peer_pub);
void           chipvpn_cookie_compute_mac1(const void *packet, size_t size, uint8_t *mac1, const uint8_t *peer_pub);
void           chipvpn_cookie_compute_mac2(const void *packet, size_t size, uint8_t *mac2, const uint8_t *cookie);
bool           chipvpn_cookie_check_mac1(chipvpn_device_t *device, const void *packet, size_t size);
bool           chipvpn_cookie_check_mac2(chipvpn_device_t *device, const void *packet, size_t size, chipvpn_address_t *address);

void           chipvpn_cookie_add_macs(chipvpn_peer_t *peer, void *packet, size_t size);
int            chipvpn_cookie_validate_packet(chipvpn_device_t *device, const void *packet, size_t size, chipvpn_address_t *address);

int            chipvpn_cookie_produce(chipvpn_device_t *device, chipvpn_packet_cookie_t *packet, uint32_t receiver_index, const uint8_t *mac1, chipvpn_address_t *address);
int            chipvpn_cookie_consume(chipvpn_device_t *device, chipvpn_peer_t **peer_out, chipvpn_packet_cookie_t *packet);

#ifdef __cplusplus
}
#endif

#endif
