#include "peer.h"
#include <stdlib.h>
#include <stddef.h>
#include <endian.h>
#include "udp.h"
#include "packet.h"
#include "device.h"
#include "util.h"
#include "log.h"
#include "base64.h"
#include "noise.h"
#include "cookie.h"
#include "queue.h"

chipvpn_peer_t *chipvpn_peer_create(void) {
	chipvpn_peer_t *peer = malloc(sizeof(chipvpn_peer_t));
	if(!peer) {
		return NULL;
	}

	chipvpn_secure_zero(peer, sizeof(*peer));

	peer->type = CHIPVPN_PEER_PERMANENT;

	return peer;
}

bool chipvpn_peer_send_auth(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address) {
	if(!chipvpn_queue_push_acquire(&udp->tx_queue)) {
		return false;
	}

	chipvpn_packet_auth_t packet;
	if(chipvpn_noise_produce_connect(device, peer, &packet) != CHIPVPN_NOISE_OK) {
		return false;
	}

	/* mac1 & mac2 */
	chipvpn_cookie_add_macs(peer, &packet, sizeof(packet));

	/* update timers and clear pending passive keepalive */
	peer->last_transmission = chipvpn_get_tick();
	peer->last_initiation   = chipvpn_get_tick();
	chipvpn_peer_ack_clear(peer, CHIPVPN_PEER_ACK_OWE_RX);

	CHIPVPN_LOG_DEBUG("%p says: keying to [%s]:%u\n", peer, chipvpn_address_to_char(address), address->port);

	return chipvpn_queue_push(&udp->tx_queue, &packet, sizeof(packet), address) > 0;
}

bool chipvpn_peer_send_auth_reply(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address) {
	if(!chipvpn_queue_push_acquire(&udp->tx_queue)) {
		return false;
	}

	chipvpn_packet_auth_reply_t packet;
	if(chipvpn_noise_produce_reply(device, peer, &packet) != CHIPVPN_NOISE_OK) {
		return false;
	}

	/* mac1 & mac2 */
	chipvpn_cookie_add_macs(peer, &packet, sizeof(packet));

	/* update timers and clear pending passive keepalive */
	peer->last_transmission = chipvpn_get_tick();
	chipvpn_peer_ack_clear(peer, CHIPVPN_PEER_ACK_OWE_RX);

	CHIPVPN_LOG_DEBUG("%p says: replying auth to [%s]:%u\n", peer, chipvpn_address_to_char(address), address->port);

	return chipvpn_queue_push(&udp->tx_queue, &packet, sizeof(packet), address) > 0;
}

bool chipvpn_peer_send_keepalive(chipvpn_peer_t *peer, chipvpn_udp_t *udp) {
	if(!chipvpn_queue_push_acquire(&udp->tx_queue) || !chipvpn_noise_session_active(&peer->keyring.curr)) {
		return false;
	}

	peer->keyring.curr.counter++;

	chipvpn_packet_data_t header = {
		.type           = CHIPVPN_PACKET_DATA,
		.receiver_index = htole32(peer->keyring.curr.outbound.id),
		.counter        = htole64(peer->keyring.curr.counter)
	};

	/* an empty payload, encrypted it is only its tag */
	uint8_t encrypted_empty[CHACHA20_POLY1305_ENC_LEN(0)];

	bool success = chipvpn_chacha20_poly1305_encrypt(
		peer->keyring.curr.outbound.key,
		encrypted_empty,
		encrypted_empty,
		0,
		peer->keyring.curr.counter,
		NULL,
		0
	);

	if(!success) {
		return false;
	}

	/* disarm CHIPVPN_PEER_ACK_OWE_RX because we sent a keepalive */
	chipvpn_peer_ack_clear(peer, CHIPVPN_PEER_ACK_OWE_RX);

	/* any outbound packet is considered sending a keepalive packet */
	peer->last_transmission = chipvpn_get_tick();

	chipvpn_queue_vector_t vector[] = {
		{ .data = &header, .size = sizeof(header) },
		{ .data = encrypted_empty, .size = sizeof(encrypted_empty) }
	};

	return chipvpn_queue_push_vector(&udp->tx_queue, vector, 2, &peer->address) > 0;
}

bool chipvpn_peer_send_ipc(chipvpn_peer_t *peer, chipvpn_ipc_t *ipc) {
	if(!chipvpn_ipc_send_check(ipc, peer->config.static_public, peer->delta_tx, peer->delta_rx)) {
		return false;
	}

	peer->delta_tx    = 0ULL;
	peer->delta_rx    = 0ULL;
	peer->last_ipc_tx = chipvpn_get_tick();

	return true;
}

bool chipvpn_peer_complete_handshake(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address, bool initiator) {
	if(!initiator && !chipvpn_peer_send_auth_reply(peer, device, udp, address)) {
		return false;
	}

	chipvpn_noise_keyring_derive(&peer->keyring, &peer->handshake, initiator);
	peer->address = *address;
	chipvpn_peer_ack_clear(peer, CHIPVPN_PEER_ACK_OWE_TX);

	if(initiator) {
		chipvpn_noise_keyring_promote(&peer->keyring);
		chipvpn_peer_send_keepalive(peer, udp);
	}

	CHIPVPN_LOG_DEBUG("%p says: peer connected from [%s]:%u\n", peer, chipvpn_address_to_char(&peer->address), peer->address.port);

	return true;
}

bool chipvpn_peer_add_allowip(chipvpn_peer_t *peer, const char *address, uint8_t prefix) {
	size_t i = peer->config.allow_size;

	if(i >= PEER_MAX_ALLOWEDIPS) {
		return false;
	}

	if(!chipvpn_address_set_ip(&peer->config.allow[i], address)) {
		return false;
	}

	if(
		(peer->config.allow[i].type == CHIPVPN_ADDRESS_IPV6 && prefix > 128) ||
		(peer->config.allow[i].type == CHIPVPN_ADDRESS_IPV4 && prefix > 32)
	) {
		return false;
	}

	peer->config.allow[i].prefix = prefix;

	peer->config.allow_size++;

	return true;
}

bool chipvpn_peer_set_endpoint(chipvpn_peer_t *peer, const char *address, uint16_t port) {
	if(!chipvpn_address_set_ip(&peer->config.endpoint, address)) {
		return false;
	}

	peer->config.endpoint.port = port;

	return true;
}

bool chipvpn_peer_set_public_key(chipvpn_peer_t *peer, const char *key) {
	return chipvpn_base64_decode(peer->config.static_public, CURVE25519_KEY_SIZE, key);
}

bool chipvpn_peer_set_psk(chipvpn_peer_t *peer, const char *key) {
	return chipvpn_base64_decode(peer->config.psk, BLAKE2S_HASH_SIZE, key);
}

/* ack state transitions */
bool chipvpn_peer_ack_clear(chipvpn_peer_t *peer, int state) {
	if(peer->ack_state != state) {
		return false;
	}

	peer->ack_state = CHIPVPN_PEER_ACK_IDLE;
	peer->last_ack  = 0ULL;
	return true;
}

bool chipvpn_peer_ack_arm(chipvpn_peer_t *peer, int state) {
	if(peer->ack_state == state) {
		return false;
	}

	peer->ack_state = state;
	peer->last_ack  = chipvpn_get_tick();
	return true;
}

/* peer state predicates */
bool chipvpn_peer_has_endpoint(chipvpn_peer_t *peer) {
	return peer->config.endpoint.type != CHIPVPN_ADDRESS_NONE && peer->config.endpoint.port > 0U;
}

bool chipvpn_peer_has_session(chipvpn_peer_t *peer) {
	return chipvpn_noise_session_active(&peer->keyring.curr);
}

/* deadlines: the tick each timer runs out at, armed or not */
uint64_t chipvpn_peer_next_overdue_tx(chipvpn_peer_t *peer) {
	return peer->last_ack + CHIPVPN_KEEPALIVE_TIMEOUT + CHIPVPN_REKEY_TIMEOUT;
}

uint64_t chipvpn_peer_next_overdue_rx(chipvpn_peer_t *peer) {
	return peer->last_ack + CHIPVPN_KEEPALIVE_TIMEOUT;
}

uint64_t chipvpn_peer_next_retry(chipvpn_peer_t *peer) {
	return peer->last_initiation + CHIPVPN_REKEY_TIMEOUT;
}

uint64_t chipvpn_peer_next_keepalive(chipvpn_peer_t *peer) {
	return peer->last_transmission + peer->config.keepalive;
}

uint64_t chipvpn_peer_next_ipc_confirm(chipvpn_peer_t *peer) {
	return peer->last_ipc_tx + CHIPVPN_IPC_INTERVAL;
}

uint64_t chipvpn_peer_next_ipc_expiry(chipvpn_peer_t *peer) {
	return peer->last_ipc_rx + CHIPVPN_EPHEMERAL_EXPIRY;
}

/* top-level event timer functions */
uint64_t chipvpn_peer_rekey_at(chipvpn_peer_t *peer) {
	chipvpn_noise_session_t *curr = &peer->keyring.curr;

	uint64_t renew   = chipvpn_timer_event_when(curr->initiator, chipvpn_noise_session_next_stale(curr));
	uint64_t connect = chipvpn_timer_event_when(chipvpn_peer_has_endpoint(peer), chipvpn_noise_session_next_inactive(curr));
	uint64_t owe_tx  = chipvpn_timer_event_when(
		peer->ack_state == CHIPVPN_PEER_ACK_OWE_TX && chipvpn_peer_has_session(peer),
		chipvpn_peer_next_overdue_tx(peer)
	);

	uint64_t due = chipvpn_timer_event_or(renew, chipvpn_timer_event_or(connect, owe_tx));
	return chipvpn_timer_event_and(due, chipvpn_peer_next_retry(peer));
}

uint64_t chipvpn_peer_keepalive_at(chipvpn_peer_t *peer) {
	if(!chipvpn_peer_has_session(peer)) {
		return CHIPVPN_TIMER_NEVER;
	}

	uint64_t persistent = chipvpn_timer_event_when(peer->config.keepalive > 0U, chipvpn_peer_next_keepalive(peer));
	uint64_t owe_rx     = chipvpn_timer_event_when(peer->ack_state == CHIPVPN_PEER_ACK_OWE_RX, chipvpn_peer_next_overdue_rx(peer));

	return chipvpn_timer_event_or(persistent, owe_rx);
}

uint64_t chipvpn_peer_confirm_at(chipvpn_peer_t *peer) {
	return chipvpn_timer_event_when(
		peer->type == CHIPVPN_PEER_EPHEMERAL && chipvpn_peer_has_session(peer),
		chipvpn_peer_next_ipc_confirm(peer)
	);
}

uint64_t chipvpn_peer_expire_at(chipvpn_peer_t *peer) {
	return chipvpn_timer_event_when(peer->type == CHIPVPN_PEER_EPHEMERAL, chipvpn_peer_next_ipc_expiry(peer));
}

uint64_t chipvpn_peer_next_event(chipvpn_peer_t *peer) {
	return chipvpn_timer_event_or(
		chipvpn_timer_event_or(chipvpn_peer_rekey_at(peer), chipvpn_peer_keepalive_at(peer)),
		chipvpn_timer_event_or(
			chipvpn_timer_event_or(chipvpn_peer_confirm_at(peer), chipvpn_peer_expire_at(peer)),
			chipvpn_noise_keyring_prune_at(&peer->keyring)
		)
	);
}

/* boolean predicates, true once the event's tick has come */
bool chipvpn_peer_rekey_due(chipvpn_peer_t *peer) {
	return chipvpn_timer_event_due(chipvpn_peer_rekey_at(peer));
}

bool chipvpn_peer_keepalive_due(chipvpn_peer_t *peer) {
	return chipvpn_timer_event_due(chipvpn_peer_keepalive_at(peer));
}

bool chipvpn_peer_confirm_due(chipvpn_peer_t *peer) {
	return chipvpn_timer_event_due(chipvpn_peer_confirm_at(peer));
}

bool chipvpn_peer_expire_due(chipvpn_peer_t *peer) {
	return chipvpn_timer_event_due(chipvpn_peer_expire_at(peer));
}

/* chipvpn peer service */
uint64_t chipvpn_peer_service(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_ipc_t *ipc) {
	/* whenever a session in keyring has expired */
	if(chipvpn_noise_keyring_prune_due(&peer->keyring)) {
		chipvpn_noise_keyring_prune(&peer->keyring);
	}

	/* whenever peer requires a rekey, sent to its latest address as wireguard does */
	if(chipvpn_peer_rekey_due(peer)) {
		chipvpn_peer_send_auth(
			peer,
			device,
			udp,
			(peer->address.type != CHIPVPN_ADDRESS_NONE) ? &peer->address : &peer->config.endpoint
		);
	}

	/* whenever peer requires a keepalive */
	if(chipvpn_peer_keepalive_due(peer)) {
		chipvpn_peer_send_keepalive(peer, udp);
	}

	/* whenever peer requires a ipc confirmation */
	if(chipvpn_peer_confirm_due(peer)) {
		chipvpn_peer_send_ipc(peer, ipc);
	}

	return chipvpn_peer_next_event(peer);
}

void chipvpn_peer_free(chipvpn_peer_t *peer) {
	chipvpn_trie_cleanup(&peer->firewall_inbound);
	chipvpn_trie_cleanup(&peer->firewall_outbound);

	chipvpn_secure_zero(peer, sizeof(*peer));

	free(peer);
}
