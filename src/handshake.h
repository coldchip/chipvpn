#ifndef HANDSHAKE_H
#define HANDSHAKE_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "address.h"
#include "packet.h"

/*
 * incoming handshakes wait here, apart from the data, so data is never stuck behind them. they are processed after the
 * data with one diffie-hellman per main loop pass, so the queue only grows while they come faster than the server can
 * take them. the server is under load while 1/8 of the queue waits and for CHIPVPN_HANDSHAKE_LOAD_TIMEOUT after, and
 * then demands cookies and rate limits by source (wireguard compliant)
 */
#define CHIPVPN_HANDSHAKE_QUEUE_SIZE   1024U
#define CHIPVPN_HANDSHAKE_LOAD_SIZE    (CHIPVPN_HANDSHAKE_QUEUE_SIZE / 8U)
#define CHIPVPN_HANDSHAKE_LOAD_TIMEOUT 1000ULL

typedef struct {
	chipvpn_address_t address;
	uint16_t size;
	/* an initiation or a response, the initiation is the larger */
	uint8_t packet[sizeof(chipvpn_packet_auth_t)];
} chipvpn_handshake_entry_t;

typedef struct {
	/* CHIPVPN_HANDSHAKE_QUEUE_SIZE entries, a power of two, the oldest at head */
	chipvpn_handshake_entry_t *entries;
	size_t head;
	size_t size;
	/* the last tick the queue was 1/8 full, 0 if never */
	uint64_t last_under_load;
} chipvpn_handshake_queue_t;

bool                       chipvpn_handshake_queue_init(chipvpn_handshake_queue_t *queue);
bool                       chipvpn_handshake_queue_push(chipvpn_handshake_queue_t *queue, const void *packet, size_t size, const chipvpn_address_t *address);
chipvpn_handshake_entry_t *chipvpn_handshake_queue_front(chipvpn_handshake_queue_t *queue);
void                       chipvpn_handshake_queue_pop(chipvpn_handshake_queue_t *queue);
bool                       chipvpn_handshake_queue_under_load(chipvpn_handshake_queue_t *queue);
void                       chipvpn_handshake_queue_cleanup(chipvpn_handshake_queue_t *queue);

#ifdef __cplusplus
}
#endif

#endif
