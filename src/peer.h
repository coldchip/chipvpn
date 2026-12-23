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
#include "trie.h"
#include "hashtable.h"
#include "list.h"
#include "device.h"
#include "packet.h"
#include "udp.h"
#include "curve25519.h"
#include "blake2s.h"
#include "noise.h"
#include "util.h"

/* peer timers (wireguard compliant) */
#define CHIPVPN_KEEPALIVE_TIMEOUT    10000ULL
#define CHIPVPN_REKEY_TIMEOUT        5000ULL

#define CHIPVPN_IPC_INTERVAL         30000ULL
#define CHIPVPN_EPHEMERAL_EXPIRY     100000ULL

/* peer timer logic */
#define PEER_NEXT_OVERDUE_TX(peer)  ((peer)->last_ack + CHIPVPN_KEEPALIVE_TIMEOUT + CHIPVPN_REKEY_TIMEOUT)
#define PEER_NEXT_OVERDUE_RX(peer)  ((peer)->last_ack + CHIPVPN_KEEPALIVE_TIMEOUT)
#define PEER_NEXT_RETRY(peer)       ((peer)->last_initiation + CHIPVPN_REKEY_TIMEOUT)
#define PEER_NEXT_KEEPALIVE(peer)   ((peer)->last_transmission + (peer)->config.keepalive)
#define PEER_NEXT_IPC_CONFIRM(peer) ((peer)->last_ipc_tx + CHIPVPN_IPC_INTERVAL)
#define PEER_NEXT_IPC_EXPIRY(peer)  ((peer)->last_ipc_rx + CHIPVPN_EPHEMERAL_EXPIRY)

/* base state predicates */
#define PEER_INITIATOR(peer) ((peer)->config.endpoint.port > 0U)

/* event times: the tick something happens at, TIMER_NOW when it is due already, TIMER_NEVER when it isn't armed */
#define TIMER_NEVER UINT64_MAX
#define TIMER_NOW   0ULL

/* functions, so each argument is evaluated once however deep they nest */
static inline uint64_t chipvpn_timer_or(uint64_t a, uint64_t b) {
	return a < b ? a : b;
}

static inline uint64_t chipvpn_timer_and(uint64_t a, uint64_t b) {
	return a > b ? a : b;
}

/* at, while cond holds */
#define TIMER_WHEN(cond, at) ((cond) ? (at) : TIMER_NEVER)
/* the earlier event, TIMER_NEVER is the latest tick so an event that isn't armed never wins */
#define TIMER_OR(a, b)       chipvpn_timer_or((a), (b))
/* the later event, both have to come, so an event that isn't armed keeps it at TIMER_NEVER */
#define TIMER_AND(a, b)      chipvpn_timer_and((a), (b))
/* whether the event's tick has come */
#define TIMER_DUE(at)        GTEQ(chipvpn_get_tick(), (at))

/* sub-trigger event times */
#define PEER_OVERDUE_TX_AT(peer) TIMER_WHEN( \
	(peer)->ack_state == PEER_ACK_OWE_TX && \
	SESSION_ACTIVE(&(peer)->keyring.curr), \
	PEER_NEXT_OVERDUE_TX(peer) \
)

#define PEER_OVERDUE_RX_AT(peer) TIMER_WHEN( \
	(peer)->ack_state == PEER_ACK_OWE_RX && \
	SESSION_ACTIVE(&(peer)->keyring.curr), \
	PEER_NEXT_OVERDUE_RX(peer) \
)

#define PEER_PERIODIC_REKEY_AT(peer) TIMER_WHEN( \
	PEER_INITIATOR(peer), \
	SESSION_FRESH(&(peer)->keyring.curr) ? SESSION_NEXT_STALE(&(peer)->keyring.curr) : TIMER_NOW \
)

#define PEER_PERIODIC_KEEPALIVE_AT(peer) TIMER_WHEN( \
	(peer)->config.keepalive > 0U && \
	SESSION_ACTIVE(&(peer)->keyring.curr), \
	PEER_NEXT_KEEPALIVE(peer) \
)

#define SESSION_EXPIRE_AT(s) TIMER_WHEN( \
	(s)->last_created != 0ULL, \
	SESSION_ACTIVE(s) ? SESSION_NEXT_INACTIVE(s) : TIMER_NOW \
)

/* top-level event times */
#define PEER_REKEY_AT(peer) TIMER_AND( \
	PEER_NEXT_RETRY(peer), \
	TIMER_OR(PEER_PERIODIC_REKEY_AT(peer), PEER_OVERDUE_TX_AT(peer)) \
)

#define PEER_KEEPALIVE_AT(peer) TIMER_OR( \
	PEER_PERIODIC_KEEPALIVE_AT(peer), \
	PEER_OVERDUE_RX_AT(peer) \
)

#define PEER_CONFIRM_AT(peer) TIMER_WHEN( \
	(peer)->type == PEER_EPHEMERAL && \
	SESSION_ACTIVE(&(peer)->keyring.curr), \
	PEER_NEXT_IPC_CONFIRM(peer) \
)

#define PEER_EXPIRE_AT(peer) TIMER_WHEN( \
	(peer)->type == PEER_EPHEMERAL, \
	PEER_NEXT_IPC_EXPIRY(peer) \
)

#define PEER_SESSION_EXPIRE_AT(peer) TIMER_OR( \
	SESSION_EXPIRE_AT(&(peer)->keyring.prev), \
	TIMER_OR( \
		SESSION_EXPIRE_AT(&(peer)->keyring.curr), \
		SESSION_EXPIRE_AT(&(peer)->keyring.next) \
	) \
)

/* earliest event across the entire peer (or TIMER_NEVER when idle) */
#define PEER_NEXT_EVENT(peer) TIMER_OR( \
	PEER_EXPIRE_AT(peer), \
	TIMER_OR( \
		PEER_SESSION_EXPIRE_AT(peer), \
		TIMER_OR( \
			PEER_REKEY_AT(peer), \
			TIMER_OR(PEER_KEEPALIVE_AT(peer), PEER_CONFIRM_AT(peer)) \
		) \
	) \
)

/* top-level predicates, true once the event's tick has come */
#define PEER_REKEY(peer)     TIMER_DUE(PEER_REKEY_AT(peer))
#define PEER_KEEPALIVE(peer) TIMER_DUE(PEER_KEEPALIVE_AT(peer))
#define PEER_CONFIRM(peer)   TIMER_DUE(PEER_CONFIRM_AT(peer))
#define PEER_EXPIRE(peer)    TIMER_DUE(PEER_EXPIRE_AT(peer))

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

#define PEER_MAX_ALLOWEDIPS 32

typedef struct chipvpn_peer {
	chipvpn_list_node_t      node;
	chipvpn_trie_node_t     *node_allow;
	chipvpn_hashtable_node_t node_pubkey;
	chipvpn_hashtable_node_t node_index[4];

	/* handshake and ephemerals */
	chipvpn_noise_handshake_t handshake;

	/* cookie received from the peer when it is overloaded */
	chipvpn_cookie_t cookie;

	/* session keyring */
	chipvpn_noise_keyring_t keyring;

	chipvpn_address_t address;

	/* config */
	struct {
		chipvpn_address_t endpoint;
		chipvpn_address_t allow[PEER_MAX_ALLOWEDIPS];
		size_t allow_size;
		uint8_t static_public[CURVE25519_KEY_SIZE];
		uint8_t psk[BLAKE2S_HASH_SIZE];
		uint32_t keepalive;
	} config;

	/* firewall */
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

bool                    chipvpn_peer_add_allowip(chipvpn_peer_t *peer, const char *address, uint8_t prefix);
bool                    chipvpn_peer_set_endpoint(chipvpn_peer_t *peer, const char *address, uint16_t port);
bool                    chipvpn_peer_set_public_key(chipvpn_peer_t *peer, const char *key);
bool                    chipvpn_peer_set_psk(chipvpn_peer_t *peer, const char *key);

void                    chipvpn_peer_service(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_ipc_t *ipc);

void                    chipvpn_peer_free(chipvpn_peer_t *peer);

#ifdef __cplusplus
}
#endif

#endif