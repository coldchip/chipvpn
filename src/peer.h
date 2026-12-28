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
#include "timer.h"
#include "list.h"
#include "device.h"
#include "packet.h"
#include "udp.h"
#include "curve25519.h"
#include "blake2s.h"
#include "noise.h"
#include "util.h"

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
	chipvpn_timer_node_t     node_timer;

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

bool                    chipvpn_peer_ack_clear(chipvpn_peer_t *peer, int state);
bool                    chipvpn_peer_ack_arm(chipvpn_peer_t *peer, int state);

uint64_t                chipvpn_peer_service(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_ipc_t *ipc);

void                    chipvpn_peer_free(chipvpn_peer_t *peer);

/* peer timers (wireguard compliant) */
#define CHIPVPN_KEEPALIVE_TIMEOUT    10000ULL
#define CHIPVPN_REKEY_TIMEOUT        5000ULL

#define CHIPVPN_IPC_INTERVAL         30000ULL
#define CHIPVPN_EPHEMERAL_EXPIRY     100000ULL

/* event times: the tick something happens at, TIMER_NOW when it is due already, TIMER_NEVER when it isn't armed */
#define TIMER_NEVER UINT64_MAX
#define TIMER_NOW   0ULL

/* condition checkers */
static inline uint64_t chipvpn_timer_when(bool armed, uint64_t at) {
	/* the tick when armed: is_due(when(c, a)) if and only if c && is_due(a) */
	return armed ? at : TIMER_NEVER;
}

static inline uint64_t chipvpn_timer_or(uint64_t a, uint64_t b) {
	/* the earlier tick: is_due(or(a, b)) if and only if is_due(a) || is_due(b) */
	return a < b ? a : b;
}

static inline uint64_t chipvpn_timer_and(uint64_t a, uint64_t b) {
	/* the later tick: is_due(and(a, b)) if and only if is_due(a) && is_due(b) */
	return a > b ? a : b;
}

static inline bool chipvpn_timer_is_due(uint64_t at) {
	/* the event's tick has come */
	return chipvpn_get_tick() >= at;
}

/* peer timer predicates */
/* what the peer has */
static inline bool chipvpn_peer_has_endpoint(const chipvpn_peer_t *peer) {
	return peer->config.endpoint.port > 0U;
}

static inline bool chipvpn_peer_has_session(const chipvpn_peer_t *peer) {
	return chipvpn_noise_session_active(&peer->keyring.curr);
}

/* deadlines: the tick each timer runs out at, armed or not */
static inline uint64_t chipvpn_peer_next_overdue_tx(const chipvpn_peer_t *peer) {
	return peer->last_ack + CHIPVPN_KEEPALIVE_TIMEOUT + CHIPVPN_REKEY_TIMEOUT;
}

static inline uint64_t chipvpn_peer_next_overdue_rx(const chipvpn_peer_t *peer) {
	return peer->last_ack + CHIPVPN_KEEPALIVE_TIMEOUT;
}

static inline uint64_t chipvpn_peer_next_retry(const chipvpn_peer_t *peer) {
	return peer->last_initiation + CHIPVPN_REKEY_TIMEOUT;
}

static inline uint64_t chipvpn_peer_next_keepalive(const chipvpn_peer_t *peer) {
	return peer->last_transmission + peer->config.keepalive;
}

static inline uint64_t chipvpn_peer_next_ipc_confirm(const chipvpn_peer_t *peer) {
	return peer->last_ipc_tx + CHIPVPN_IPC_INTERVAL;
}

static inline uint64_t chipvpn_peer_next_ipc_expiry(const chipvpn_peer_t *peer) {
	return peer->last_ipc_rx + CHIPVPN_EPHEMERAL_EXPIRY;
}

/* a handshake: renew this side's session once it is stale, start one when there is none and the peer has an endpoint,
 * or when data went unanswered(owe_tx); never sooner than REKEY_TIMEOUT after the last initiation */
static inline uint64_t chipvpn_peer_rekey_at(const chipvpn_peer_t *peer) {
	const chipvpn_noise_session_t *curr = &peer->keyring.curr;

	uint64_t renew   = chipvpn_timer_when(curr->initiator, chipvpn_noise_session_next_stale(curr));
	uint64_t connect = chipvpn_timer_when(chipvpn_peer_has_endpoint(peer), chipvpn_noise_session_next_inactive(curr));
	uint64_t owe_tx  = chipvpn_timer_when(
		peer->ack_state == PEER_ACK_OWE_TX && chipvpn_peer_has_session(peer),
		chipvpn_peer_next_overdue_tx(peer)
	);

	uint64_t due = chipvpn_timer_or(renew, chipvpn_timer_or(connect, owe_tx));
	return chipvpn_timer_and(due, chipvpn_peer_next_retry(peer));
}

/* a keepalive: keepalive:N after the last packet sent, or KEEPALIVE_TIMEOUT after data came in and nothing went back */
static inline uint64_t chipvpn_peer_keepalive_at(const chipvpn_peer_t *peer) {
	if(!chipvpn_peer_has_session(peer)) {
		return TIMER_NEVER;
	}

	uint64_t persistent = chipvpn_timer_when(peer->config.keepalive > 0U, chipvpn_peer_next_keepalive(peer));
	uint64_t owe_rx     = chipvpn_timer_when(
		peer->ack_state == PEER_ACK_OWE_RX, 
		chipvpn_peer_next_overdue_rx(peer)
	);

	return chipvpn_timer_or(persistent, owe_rx);
}

/* an ephemeral peer in use confirms itself with the controller every IPC_INTERVAL */
static inline uint64_t chipvpn_peer_confirm_at(const chipvpn_peer_t *peer) {
	return chipvpn_timer_when(
		peer->type == PEER_EPHEMERAL && chipvpn_peer_has_session(peer),
		chipvpn_peer_next_ipc_confirm(peer)
	);
}

/* an ephemeral peer expires EPHEMERAL_EXPIRY after the controller last confirmed it */
static inline uint64_t chipvpn_peer_expire_at(const chipvpn_peer_t *peer) {
	return chipvpn_timer_when(peer->type == PEER_EPHEMERAL, chipvpn_peer_next_ipc_expiry(peer));
}

/* a session is cleared REJECT_AFTER_TIME after it was created */
static inline uint64_t chipvpn_noise_session_expire_at(const chipvpn_noise_session_t *session) {
	return chipvpn_timer_when(session->last_created != 0ULL, chipvpn_noise_session_next_inactive(session));
}

static inline uint64_t chipvpn_peer_keyring_expire_at(const chipvpn_peer_t *peer) {
	const chipvpn_noise_keyring_t *keyring = &peer->keyring;

	return chipvpn_timer_or(
		chipvpn_noise_session_expire_at(&keyring->prev),
		chipvpn_timer_or(chipvpn_noise_session_expire_at(&keyring->curr), chipvpn_noise_session_expire_at(&keyring->next))
	);
}

/* the earliest of them all, TIMER_NEVER when nothing is armed */
static inline uint64_t chipvpn_peer_next_event(const chipvpn_peer_t *peer) {
	return chipvpn_timer_or(
		chipvpn_timer_or(chipvpn_peer_rekey_at(peer), chipvpn_peer_keepalive_at(peer)),
		chipvpn_timer_or(
			chipvpn_timer_or(chipvpn_peer_confirm_at(peer), chipvpn_peer_expire_at(peer)),
			chipvpn_peer_keyring_expire_at(peer)
		)
	);
}

/* boolean predicates, true once the event's tick has come */
static inline bool chipvpn_peer_rekey_due(const chipvpn_peer_t *peer) {
	return chipvpn_timer_is_due(chipvpn_peer_rekey_at(peer));
}

static inline bool chipvpn_peer_keepalive_due(const chipvpn_peer_t *peer) {
	return chipvpn_timer_is_due(chipvpn_peer_keepalive_at(peer));
}

static inline bool chipvpn_peer_confirm_due(const chipvpn_peer_t *peer) {
	return chipvpn_timer_is_due(chipvpn_peer_confirm_at(peer));
}

static inline bool chipvpn_peer_expire_due(const chipvpn_peer_t *peer) {
	return chipvpn_timer_is_due(chipvpn_peer_expire_at(peer));
}


#ifdef __cplusplus
}
#endif

#endif