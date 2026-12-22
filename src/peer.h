#ifndef PEER_H
#define PEER_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stddef.h>
#include "chacha20.h"
#include "chacha20poly1305.h"
#include "address.h"
#include "bitmap.h"
#include "list.h"
#include "device.h"
#include "packet.h"
#include "udp.h"
#include "curve25519.h"
#include "blake2s.h"
#include "noise.h"
#include "util.h"
#include "hashtable.h"
#include "trie.h"

/* peer timers (wireguard compliant) */
#define CHIPVPN_KEEPALIVE_TIMEOUT    10000ULL
#define CHIPVPN_REKEY_TIMEOUT        5000ULL

#define CHIPVPN_IPC_INTERVAL         30000ULL
#define CHIPVPN_EPHEMERAL_EXPIRY     100000ULL

/* peer timer logic */
#define PEER_NEXT_OVERDUE_TX(peer)  ((peer)->last_ack + CHIPVPN_KEEPALIVE_TIMEOUT + CHIPVPN_REKEY_TIMEOUT)
#define PEER_NEXT_OVERDUE_RX(peer)  ((peer)->last_ack + CHIPVPN_KEEPALIVE_TIMEOUT)
#define PEER_NEXT_RETRY(peer)       ((peer)->last_initiation + CHIPVPN_REKEY_TIMEOUT)
#define PEER_NEXT_KEEPALIVE(peer)   ((peer)->last_transmission + (peer)->keepalive)
#define PEER_NEXT_IPC_CONFIRM(peer) ((peer)->last_ipc_tx + CHIPVPN_IPC_INTERVAL)
#define PEER_NEXT_IPC_EXPIRY(peer)  ((peer)->last_ipc_rx + CHIPVPN_EPHEMERAL_EXPIRY)

/* base state predicates */
#define PEER_INITIATOR(peer) ((peer)->endpoint.port > 0U)

/* sub-trigger predicates */
#define PEER_OVERDUE_TX(peer) ( \
	(peer)->ack_state == PEER_ACK_OWE_TX && \
	SESSION_ACTIVE(&(peer)->keyring.curr) && \
	GTEQ(chipvpn_get_tick(), PEER_NEXT_OVERDUE_TX(peer)) \
)

#define PEER_OVERDUE_RX(peer) ( \
	(peer)->ack_state == PEER_ACK_OWE_RX && \
	SESSION_ACTIVE(&(peer)->keyring.curr) && \
	GTEQ(chipvpn_get_tick(), PEER_NEXT_OVERDUE_RX(peer)) \
)

#define PEER_PERIODIC_REKEY(peer) ( \
	PEER_INITIATOR(peer) && \
	!SESSION_FRESH(&(peer)->keyring.curr) \
)

#define PEER_PERIODIC_KEEPALIVE(peer) ( \
	(peer)->keepalive > 0U && \
	SESSION_ACTIVE(&(peer)->keyring.curr) && \
	GTEQ(chipvpn_get_tick(), PEER_NEXT_KEEPALIVE(peer)) \
)

/* top-level predicates */
#define PEER_REKEY(peer) ( \
	GTEQ(chipvpn_get_tick(), PEER_NEXT_RETRY(peer)) && \
	( \
		PEER_PERIODIC_REKEY(peer) || \
		PEER_OVERDUE_TX(peer) \
	) \
)

#define PEER_KEEPALIVE(peer) ( \
	PEER_PERIODIC_KEEPALIVE(peer) || \
	PEER_OVERDUE_RX(peer) \
)

#define PEER_CONFIRM(peer) ( \
	(peer)->type == PEER_EPHEMERAL && \
	SESSION_ACTIVE(&(peer)->keyring.curr) && \
	GTEQ(chipvpn_get_tick(), PEER_NEXT_IPC_CONFIRM(peer)) \
)

#define PEER_EXPIRE(peer) ( \
	(peer)->type == PEER_EPHEMERAL && \
	GTEQ(chipvpn_get_tick(), PEER_NEXT_IPC_EXPIRY(peer)) \
)

/* ack state transitions */
#define PEER_ACK_CLEAR(peer, state) do { \
	if((peer)->ack_state == (state)) { \
		(peer)->ack_state = PEER_ACK_IDLE; \
		(peer)->last_ack  = 0ULL; \
	} \
} while(0)

#define PEER_ACK_ARM(peer, state) do { \
	if((peer)->ack_state != (state)) { \
		(peer)->ack_state = (state); \
		(peer)->last_ack  = chipvpn_get_tick(); \
	} \
} while(0)

enum {
	PEER_ACK_IDLE,
	PEER_ACK_OWE_TX,
	PEER_ACK_OWE_RX
};

enum {
	PEER_PERMANENT,
	PEER_EPHEMERAL
};

/* indices a peer is reachable by: its pending handshake and its prev, curr and next sessions */
#define PEER_MAX_INDICES 4

typedef struct {
	chipvpn_hashtable_node_t node;
	chipvpn_peer_t *peer;
} chipvpn_peer_index_t;

typedef struct chipvpn_peer {
	chipvpn_list_node_t node;

	/* device the peer was added to, NULL while it has none */
	chipvpn_device_t *device;

	/* entries in the lookup tables of the device, allowedips lists the networks the peer owns in its trie */
	chipvpn_hashtable_node_t pubkey;
	chipvpn_peer_index_t index[PEER_MAX_INDICES];
	chipvpn_trie_node_t *allowedips;

	/* handshake and ephemerals */
	chipvpn_noise_handshake_t handshake;

	/* cookie received from the peer when it is overloaded */
	chipvpn_cookie_t cookie;

	/* session keyring */
	chipvpn_noise_keyring_t keyring;

	/* static public key, identifies the peer */
	uint8_t static_public[CURVE25519_KEY_SIZE];
	/* preshared key, all zero when not set */
	uint8_t psk[BLAKE2S_HASH_SIZE];
	/* configured endpoint, a set port makes the peer an initiator */
	chipvpn_address_t endpoint;
	/* address the peer was last seen at */
	chipvpn_address_t address;
	/* persistent keepalive interval in ms, 0 when off */
	uint32_t keepalive;

	/* firewall, destinations allowed from the peer and sources allowed to it, every network maps to the peer itself */
	chipvpn_trie_t firewall_inbound;
	chipvpn_trie_t firewall_outbound;

	/* states and timers */
	/* peer type, permanent or ephemeral */
	int type;
	/* bytes sent in the inner tunnel */
	uint64_t tx;
	/* bytes received in the inner tunnel */
	uint64_t rx;
	/* delta bytes sent in the inner tunnel */
	uint64_t delta_tx;
	/* delta bytes received in the inner tunnel */
	uint64_t delta_rx;
	/* last timestamp of the initiator */
	uint8_t timestamp[TAI64N_SIZE];
	/* last ipc confirmation sent, retries are paced by CHIPVPN_IPC_INTERVAL */
	uint64_t last_ipc_tx;
	/* last confirmation with ipc received, used for removing expired ephemeral peers */
	uint64_t last_ipc_rx;
	/* last handshake initiation sent, retries are paced by CHIPVPN_REKEY_TIMEOUT */
	uint64_t last_initiation;
	/* last packet sent, used for NAT traversal & persistent keepalive, updated when there is any tx packet */
	uint64_t last_transmission;
	/* last timestamp of the first unacknowledged tx or unreplied rx packet */
	uint64_t last_ack;
	/* keepalive timeout state that dictates the next timeout action */
	int ack_state;
} chipvpn_peer_t;

chipvpn_peer_t         *chipvpn_peer_create();

bool                    chipvpn_peer_send_auth(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address);
bool                    chipvpn_peer_send_auth_reply(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address);
bool                    chipvpn_peer_send_keepalive(chipvpn_peer_t *peer, chipvpn_udp_t *socket);
bool                    chipvpn_peer_send_ipc(chipvpn_peer_t *peer, chipvpn_ipc_t *ipc);

bool                    chipvpn_peer_complete_handshake(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address, bool initiator);

bool                    chipvpn_peer_add_allowip(chipvpn_peer_t *peer, const char *network);
bool                    chipvpn_peer_add_inbound(chipvpn_peer_t *peer, const char *network);
bool                    chipvpn_peer_add_outbound(chipvpn_peer_t *peer, const char *network);
bool                    chipvpn_peer_set_endpoint(chipvpn_peer_t *peer, const char *endpoint);
bool                    chipvpn_peer_set_public_key(chipvpn_peer_t *peer, const char *key);
bool                    chipvpn_peer_set_psk(chipvpn_peer_t *peer, const char *key);

void                    chipvpn_peer_service(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_ipc_t *ipc);

void                    chipvpn_peer_free(chipvpn_peer_t *peer);

#ifdef __cplusplus
}
#endif

#endif