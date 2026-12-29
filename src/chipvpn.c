#include <endian.h>
#include <stdio.h>
#include "chipvpn.h"
#include "udp.h"
#include "log.h"
#include "device.h"
#include "ipc.h"
#include "config.h"
#include "packet.h"
#include "address.h"
#include "peer.h"
#include "bitmap.h"
#include "util.h"
#include "noise.h"
#include "cookie.h"
#include "queue.h"
#include "trie.h"

bool chipvpn_init(chipvpn_t *vpn, const chipvpn_address_t *endpoint) {
	/* update cached time */
	chipvpn_update_tick();
	/* init vpn device */
	if(!chipvpn_device_init(&vpn->device)) {
		LOG_ERR("failed to initialize chipvpn tun device\n");
		return false;
	}

	/* init vpn socket */
	if(!chipvpn_udp_init(&vpn->udp)) {
		LOG_ERR("failed to initialize chipvpn udp socket\n");
		return false;
	}

	/* init control socket */
	if(!chipvpn_ipc_init(&vpn->ipc, endpoint)) {
		LOG_ERR("failed to initialize chipvpn ipc socket\n");
		return false;
	}

	return true;
}

uint64_t chipvpn_timeout(chipvpn_t *vpn, uint64_t max) {
	uint64_t now  = chipvpn_update_tick();
	uint64_t next = chipvpn_timer_next(&vpn->device.peers_timer);

	/* a peer is due or a handshake waits, the udp tx queue must have room or select() waits for it */
	if(LTEQ(next, now) || chipvpn_handshake_queue_front(&vpn->device.handshake_queue)) {
		return chipvpn_queue_push_acquire(&vpn->udp.tx_queue) ? 0ULL : max;
	}

	return MIN(next - now, max);
}

void chipvpn_poll(chipvpn_t *vpn, uint64_t timeout) {
	struct timeval tv;

	timeout = chipvpn_timeout(vpn, timeout);

	tv.tv_sec  = (time_t)(timeout / 1000);
	tv.tv_usec = (suseconds_t)((timeout % 1000) * 1000);

	int max = 0;

	fd_set rdset, wdset;
	FD_ZERO(&rdset);
	FD_ZERO(&wdset);

	chipvpn_fdset(vpn, &rdset, &wdset, &max);
	
	if(select(max + 1, &rdset, &wdset, NULL, &tv) <= 0) {
		return;
	}

	chipvpn_isset(vpn, &rdset, &wdset);
}

void chipvpn_fdset(chipvpn_t *vpn, fd_set *rdset, fd_set *wdset, int *max) {
	chipvpn_device_preselect(&vpn->device, rdset, wdset, max);
	chipvpn_udp_preselect(&vpn->udp,       rdset, wdset, max);
	chipvpn_ipc_preselect(&vpn->ipc,       rdset, wdset, max);
}

void chipvpn_isset(chipvpn_t *vpn, fd_set *rdset, fd_set *wdset) {
	chipvpn_device_postselect(&vpn->device, rdset, wdset);
	chipvpn_udp_postselect(&vpn->udp,       rdset, wdset);
	chipvpn_ipc_postselect(&vpn->ipc,       rdset, wdset);
}

/* ipc */
static void chipvpn_service_ipc(chipvpn_t *vpn) {
	char buffer[1024];
	while(chipvpn_ipc_readline(&vpn->ipc, buffer, sizeof(buffer))) {
		chipvpn_config_command(vpn, buffer);
		chipvpn_ipc_printf(&vpn->ipc, "OK");
	}
}

/* validate mac1, and mac2 + ratelimit when under load, sending a cookie reply when one is needed */
static bool chipvpn_validate_handshake(chipvpn_t *vpn, const void *packet, size_t size, uint32_t sender_index, const uint8_t *mac1, chipvpn_address_t *address, bool under_load) {
	int status = chipvpn_cookie_validate_packet(&vpn->device, packet, size, address, under_load);
	if(status == CHIPVPN_COOKIE_OK) {
		return true;
	}

	if(status == CHIPVPN_COOKIE_REQUIRED && chipvpn_queue_push_acquire(&vpn->udp.tx_queue)) {
		chipvpn_packet_cookie_t reply;
		if(chipvpn_cookie_produce(&vpn->device, &reply, sender_index, mac1, address) == CHIPVPN_COOKIE_OK) {
			chipvpn_queue_push(&vpn->udp.tx_queue, &reply, sizeof(reply), address);
		}
	}

	return false;
}

/* handshake initiation from a peer, true when it got as far as the diffie-hellman */
static bool chipvpn_handle_auth(chipvpn_t *vpn, uint8_t *buffer, size_t size, chipvpn_address_t *address, bool under_load) {
	if(size != sizeof(chipvpn_packet_auth_t)) {
		return false;
	}

	chipvpn_packet_auth_t *packet = (chipvpn_packet_auth_t*)buffer;

	/* mac1, and mac2 + ratelimit when under load */
	if(!chipvpn_validate_handshake(vpn, packet, size, le32toh(packet->sender_index), packet->mac1, address, under_load)) {
		return false;
	}

	chipvpn_peer_t *peer = NULL;
	uint8_t static_public[CURVE25519_KEY_SIZE];

	/* process auth packet */
	int status = chipvpn_noise_consume_connect(&vpn->device, &peer, packet, static_public);
	if(status != CHIPVPN_NOISE_OK) {
		/* unknown peer, let the controller decide */
		if(status == CHIPVPN_NOISE_ERR_LOOKUP) {
			chipvpn_ipc_send_auth(&vpn->ipc, static_public, address, packet);
		}
		return true;
	}

	chipvpn_peer_complete_handshake(peer, &vpn->device, &vpn->udp, address, false);
	chipvpn_device_wake_peer(&vpn->device, peer);
	return true;
}

/* handshake response to an initiation we just sent, true when it got as far as the diffie-hellman */
static bool chipvpn_handle_auth_reply(chipvpn_t *vpn, uint8_t *buffer, size_t size, chipvpn_address_t *address, bool under_load) {
	if(size != sizeof(chipvpn_packet_auth_reply_t)) {
		return false;
	}

	chipvpn_packet_auth_reply_t *packet = (chipvpn_packet_auth_reply_t*)buffer;

	/* mac1, and mac2 + ratelimit when under load */
	if(!chipvpn_validate_handshake(vpn, packet, size, le32toh(packet->sender_index), packet->mac1, address, under_load)) {
		return false;
	}

	chipvpn_peer_t *peer = NULL;

	/* process auth reply packet, a reply to none of our initiations is dropped before any diffie-hellman */
	int status = chipvpn_noise_consume_reply(&vpn->device, &peer, packet);
	if(status != CHIPVPN_NOISE_OK) {
		return status != CHIPVPN_NOISE_ERR_LOOKUP;
	}

	chipvpn_peer_complete_handshake(peer, &vpn->device, &vpn->udp, address, true);
	chipvpn_device_wake_peer(&vpn->device, peer);
	return true;
}

/* cookie reply from an overloaded peer */
static void chipvpn_handle_cookie(chipvpn_t *vpn, uint8_t *buffer, size_t size) {
	if(size != sizeof(chipvpn_packet_cookie_t)) {
		return;
	}

	chipvpn_packet_cookie_t *packet = (chipvpn_packet_cookie_t*)buffer;

	chipvpn_peer_t *peer = NULL;

	/* process cookie packet */
	if(chipvpn_cookie_consume(&vpn->device, &peer, packet) != CHIPVPN_COOKIE_OK) {
		return;
	}

	LOG_DEBUG("%p says: peer is overloaded, received cookie\n", peer);
}

/* encrypted data or keepalive from a peer */
static void chipvpn_handle_data(chipvpn_t *vpn, uint8_t *buffer, size_t size, chipvpn_address_t *address) {
	if(size < sizeof(chipvpn_packet_data_t) + CHACHA20_POLY1305_ENC_LEN(0)) {
		return;
	}

	chipvpn_packet_data_t *header       = (chipvpn_packet_data_t*)buffer;
	uint32_t               session_id   = le32toh(header->session);
	uint64_t               counter      = le64toh(header->counter);
	uint8_t               *payload      = header->payload;
	size_t                 payload_size = CHACHA20_POLY1305_DEC_LEN(size - sizeof(*header));
	uint8_t               *mac          = buffer + CHACHA20_POLY1305_DEC_LEN(size);

	chipvpn_noise_session_t *session = NULL;

	/* lookup peer by its index */
	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_session(&vpn->device, &session, session_id);
	if(!peer || !session) {
		return;
	}

	/* attempt to decrypt packet */
	bool success = chipvpn_crypto_chacha20_poly1305_decrypt(
		session->inbound.key, 
		payload, 
		payload_size, 
		counter, 
		NULL, 
		0, 
		mac
	);

	if(!success) {
		return;
	}

	/* must be after decrypt */
	if(!chipvpn_bitmap_validate(&session->bitmap, counter)) {
		return;
	}

	/* update address if it doesn't match */
	if(!chipvpn_address_endpoint_match(&peer->address, address)) {
		peer->address = *address;
	}

	/* promote session if remote peer uses new session, session must not be used after this */
	if(session == &peer->keyring.next) {
		chipvpn_noise_keyring_promote(&peer->keyring);
		chipvpn_device_wake_peer(&vpn->device, peer);
	}

	/* keepalive packet, update timers */
	if(payload_size == 0) {
		/* disarm PEER_ACK_OWE_TX because we received a keepalive */
		chipvpn_peer_ack_clear(peer, PEER_ACK_OWE_TX);
		return;
	}

	/* we owe remote a keepalive packet */
	if(chipvpn_peer_ack_arm(peer, PEER_ACK_OWE_RX)) {
		chipvpn_device_wake_peer(&vpn->device, peer);
	}

	/* unpad plaintext to ip total length */
	size_t unpadded = chipvpn_packet_unpad_ip(payload, payload_size);
	if(unpadded == 0) {
		return;
	}

	/* cast packet into chipvpn_address_t based on ipv4 or ipv6 */
	chipvpn_address_t src = {0};
	chipvpn_address_t dst = {0};
	if(!chipvpn_packet_parse_ip(payload, unpadded, &src, &dst)) {
		return;
	}

	/* if the packet source address is part of peer's allowedip (authentication) */
	if(chipvpn_device_lookup_peer_by_allowip(&vpn->device, &src) != peer) {
		return;
	}

	/* if the packet destination address is part of peer's inbound firewall (authorisation) */
	if(!chipvpn_trie_lookup(&peer->firewall_inbound, &dst)) {
		return;
	}

	peer->rx       += unpadded;
	peer->delta_rx += unpadded;

	chipvpn_queue_push(&vpn->device.tx_queue, payload, unpadded, NULL);
}

/* socket => tunnel, handshakes into their queue */
static void chipvpn_service_udp(chipvpn_t *vpn) {
	chipvpn_queue_entry_t *entry;

	while((entry = chipvpn_queue_pop_acquire(&vpn->udp.rx_queue))) {
		/* only data is written to the tunnel, so only data waits for room in its queue */
		if(entry->size > 0 && entry->buffer[0] == CHIPVPN_PACKET_DATA && !chipvpn_queue_push_acquire(&vpn->device.tx_queue)) {
			break;
		}

		uint8_t buffer[QUEUE_ENTRY_SIZE];
		chipvpn_address_t address;

		size_t r = chipvpn_queue_pop(&vpn->udp.rx_queue, buffer, sizeof(buffer), &address);
		if(r < sizeof(uint8_t)) {
			continue;
		}

		switch(buffer[0]) {
			case CHIPVPN_PACKET_AUTH:
			case CHIPVPN_PACKET_AUTH_REPLY: chipvpn_handshake_queue_push(&vpn->device.handshake_queue, buffer, r, &address); break;
			case CHIPVPN_PACKET_COOKIE:     chipvpn_handle_cookie(vpn, buffer, r);                                         break;
			case CHIPVPN_PACKET_DATA:       chipvpn_handle_data(vpn, buffer, r, &address);                                 break;
		}
	}
}

/*
 * the handshakes that wait, after the data, until one gets to the diffie-hellman. the mac checks and cookie replies
 * are cheap and don't count, so the queue only grows while handshakes come faster than the server can take them, and
 * from 1/8 full the device is under load. stops while the udp tx queue has no room for the answer, the rest wait
 */
static void chipvpn_service_handshakes(chipvpn_t *vpn) {
	chipvpn_handshake_queue_t *queue = &vpn->device.handshake_queue;
	chipvpn_handshake_entry_t *handshake;
	bool dh = false;

	while(!dh && chipvpn_queue_push_acquire(&vpn->udp.tx_queue) && (handshake = chipvpn_handshake_queue_front(queue))) {
		bool under_load = chipvpn_handshake_queue_under_load(queue);

		if(handshake->packet[0] == CHIPVPN_PACKET_AUTH) {
			dh = chipvpn_handle_auth(vpn, handshake->packet, handshake->size, &handshake->address, under_load);
		} else {
			dh = chipvpn_handle_auth_reply(vpn, handshake->packet, handshake->size, &handshake->address, under_load);
		}

		chipvpn_handshake_queue_pop(queue);
	}
}

/* tunnel => socket */
static void chipvpn_service_device(chipvpn_t *vpn) {
	while(chipvpn_queue_pop_acquire(&vpn->device.rx_queue) && chipvpn_queue_push_acquire(&vpn->udp.tx_queue)) {
		uint8_t buffer[QUEUE_ENTRY_SIZE];

		size_t r = chipvpn_queue_pop(&vpn->device.rx_queue, buffer, sizeof(buffer), NULL);
		if(r == 0) {
			continue;
		}

		/* cast packet into chipvpn_address_t based on ipv4 or ipv6 */
		chipvpn_address_t src = {0};
		chipvpn_address_t dst = {0};
		if(!chipvpn_packet_parse_ip(buffer, r, &src, &dst)) {
			continue;
		}

		/* lookup peer by the packet destination address (authentication) */
		chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_allowip(&vpn->device, &dst);
		if(!peer || !chipvpn_noise_session_active(&peer->keyring.curr)) {
			continue;
		}

		/* if the packet source address is part of peer's outbound firewall (authorisation) */
		if(!chipvpn_trie_lookup(&peer->firewall_outbound, &src)) {
			continue;
		}

		/* pad packet to multiple of 16, capped at size of MTU */
		size_t padded = chipvpn_packet_pad_ip(buffer, r, vpn->device.mtu);
		if(padded == 0) {
			continue;
		}

		peer->keyring.curr.counter++;

		chipvpn_packet_data_t header = {
			.type    = CHIPVPN_PACKET_DATA,
			.session = htole32(peer->keyring.curr.outbound.id),
			.counter = htole64(peer->keyring.curr.counter)
		};

		/* attempt to encrypt packet */
		uint8_t mac[POLY1305_MAC_SIZE];

		bool success = chipvpn_crypto_chacha20_poly1305_encrypt(
			peer->keyring.curr.outbound.key, 
			buffer, 
			padded, 
			peer->keyring.curr.counter, 
			NULL, 
			0,
			mac
		);

		if(!success) {
			continue;
		}

		/* remote peer owe us a keepalive or a packet */
		if(chipvpn_peer_ack_arm(peer, PEER_ACK_OWE_TX)) {
			chipvpn_device_wake_peer(&vpn->device, peer);
		}

		/* any outbound packet is considered sending a keepalive packet */
		peer->last_transmission = chipvpn_get_tick();

		peer->tx       += r;
		peer->delta_tx += r;

		chipvpn_queue_vector_t vector[] = {
			{ .data = &header, .size = sizeof(header) }, 
			{ .data = buffer, .size = padded },
			{ .data = mac, .size = sizeof(mac) }
		};

		chipvpn_queue_push_vector(&vpn->udp.tx_queue, vector, 3, &peer->address);
	}
}

void chipvpn_service(chipvpn_t *vpn) {
	/* update cached tick to the current time */
	chipvpn_update_tick();
	/* peer lifecycle service */
	chipvpn_device_service(&vpn->device, &vpn->udp, &vpn->ipc);
	/* chipvpn ipc service */
	chipvpn_service_ipc(vpn);
	/* chipvpn udp service */
	chipvpn_service_udp(vpn);
	/* chipvpn device service */
	chipvpn_service_device(vpn);
	/* the handshakes that wait, after the data both ways */
	chipvpn_service_handshakes(vpn);
}

void chipvpn_cleanup(chipvpn_t *vpn) {
	chipvpn_device_cleanup(&vpn->device);
	chipvpn_udp_cleanup(&vpn->udp);
	chipvpn_ipc_cleanup(&vpn->ipc);
}
