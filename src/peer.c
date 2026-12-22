#include "peer.h"
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <endian.h>
#include "udp.h"
#include "packet.h"
#include "device.h"
#include "util.h"
#include "log.h"
#include "base64.h"
#include "firewall.h"
#include "noise.h"
#include "cookie.h"
#include "queue.h"

chipvpn_peer_t *chipvpn_peer_create() {
	chipvpn_peer_t *peer = malloc(sizeof(chipvpn_peer_t));
	if(!peer) {
		return NULL;
	}

	chipvpn_secure_zero(peer, sizeof(*peer));

	peer->type = PEER_PERMANENT;

	if(!chipvpn_firewall_init(&peer->firewall_inbound)) {
		chipvpn_peer_free(peer);
		return NULL;
	}

	if(!chipvpn_firewall_init(&peer->firewall_outbound)) {
		chipvpn_peer_free(peer);
		return NULL;
	}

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
	PEER_ACK_CLEAR(peer, PEER_ACK_OWE_RX);

	LOG_DEBUG("%p says: keying to [%s]:%u\n", peer, chipvpn_address_to_char(address), address->port);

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
	PEER_ACK_CLEAR(peer, PEER_ACK_OWE_RX);

	LOG_DEBUG("%p says: replying auth to [%s]:%u\n", peer, chipvpn_address_to_char(address), address->port);

	return chipvpn_queue_push(&udp->tx_queue, &packet, sizeof(packet), address) > 0;
}

bool chipvpn_peer_send_keepalive(chipvpn_peer_t *peer, chipvpn_udp_t *udp) {
	if(!chipvpn_queue_push_acquire(&udp->tx_queue) || !SESSION_ACTIVE(&peer->keyring.curr)) {
		return false;
	}

	peer->keyring.curr.counter++;

	chipvpn_packet_data_t header = {
		.type    = CHIPVPN_PACKET_DATA,
		.session = htole32(peer->keyring.curr.outbound.id),
		.counter = htole64(peer->keyring.curr.counter)
	};

	uint8_t empty[1] = {0};
	uint8_t mac[POLY1305_MAC_SIZE];

	bool success = chipvpn_crypto_chacha20_poly1305_encrypt(
		peer->keyring.curr.outbound.key, 
		empty, 
		0, 
		peer->keyring.curr.counter, 
		NULL, 
		0,
		mac
	);

	if(!success) {
		return false;
	}

	/* disarm PEER_ACK_OWE_RX because we sent a keepalive */
	PEER_ACK_CLEAR(peer, PEER_ACK_OWE_RX);

	/* any outbound packet is considered sending a keepalive packet */
	peer->last_transmission = chipvpn_get_tick();

	chipvpn_queue_vector_t vector[] = {
		{ .data = &header, .size = sizeof(header) }, 
		{ .data = mac, .size = sizeof(mac) }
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

	chipvpn_noise_derive_session(&peer->keyring, &peer->handshake, initiator);
	peer->address = *address;
	PEER_ACK_CLEAR(peer, PEER_ACK_OWE_TX);

	if(initiator) {
		chipvpn_noise_promote_session(&peer->keyring);
		chipvpn_peer_send_keepalive(peer, udp);
	}

	LOG_DEBUG("%p says: peer connected from [%s]:%u\n", peer, chipvpn_address_to_char(&peer->address), peer->address.port);

	return true;
}

/* cryptokey routing, the peer may only send from addresses that the device routes back to it */
bool chipvpn_peer_allowip_match(chipvpn_peer_t *peer, chipvpn_address_t *address) {
	return peer->device && chipvpn_device_lookup_peer_by_address(peer->device, address) == peer;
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

	if(peer->device && !chipvpn_trie_insert(&peer->device->allowedips, &peer->config.allow[i], peer)) {
		return false;
	}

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
	if(strlen(key) != 44) {
		return false;
	}

	if(b64_decode((const uint8_t*)key, strlen(key), peer->config.static_public) != CURVE25519_KEY_SIZE) {
		return false;
	}

	/* file the peer under its new key */
	return !peer->device || chipvpn_device_index_peer(peer->device, peer);
}

bool chipvpn_peer_set_psk(chipvpn_peer_t *peer, const char *key) {
	if(strlen(key) != 44) {
		return false;
	}

	return b64_decode((const uint8_t*)key, strlen(key), peer->config.psk) == BLAKE2S_HASH_SIZE;
}

void chipvpn_peer_service(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_ipc_t *ipc) {
	/* peer lifecycle service */
	chipvpn_noise_expire_session(&peer->keyring);

	/* whenever peer requires a rekey */
	if(PEER_REKEY(peer)) {
		chipvpn_peer_send_auth(
			peer, 
			device, 
			udp, 
			PEER_INITIATOR(peer) ? &peer->config.endpoint : &peer->address
		);
	}

	/* whenever peer requires a keepalive */
	if(PEER_KEEPALIVE(peer)) {
		chipvpn_peer_send_keepalive(peer, udp);
	}

	/* whenever peer requires a ipc confirmation */
	if(PEER_CONFIRM(peer)) {
		chipvpn_peer_send_ipc(peer, ipc);
	}
}

void chipvpn_peer_free(chipvpn_peer_t *peer) {
	chipvpn_firewall_cleanup(&peer->firewall_inbound);
	chipvpn_firewall_cleanup(&peer->firewall_outbound);

	chipvpn_secure_zero(peer, sizeof(*peer));

	free(peer);
}