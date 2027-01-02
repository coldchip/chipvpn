#include <string.h>
#include <endian.h>
#include "cookie.h"
#include "device.h"
#include "packet.h"
#include "peer.h"
#include "ratelimit.h"
#include "util.h"
#include "blake2s.h"
#include "chacha20poly1305.h"

/* handshake load vars, used to decide when to demand cookies */
static uint64_t chipvpn_overload_window     = 0ULL;
static uint32_t chipvpn_overload_handshakes = 0U;
static uint64_t chipvpn_overload_last       = 0ULL;

bool chipvpn_cookie_count_handshake(void) {
	/* count how many handshakes in 1 second windows */
	if(chipvpn_get_tick() >= chipvpn_overload_window + 1000ULL) {
		chipvpn_overload_window     = chipvpn_get_tick();
		chipvpn_overload_handshakes = 0U;
	}

	/* too many handshakes this window */
	if(++chipvpn_overload_handshakes > CHIPVPN_OVERLOAD_RATE) {
		chipvpn_overload_last = chipvpn_get_tick();
	}

	/* stay overloaded until the rate has been normal for CHIPVPN_OVERLOAD_TIMEOUT */
	return chipvpn_get_tick() < chipvpn_overload_last + CHIPVPN_OVERLOAD_TIMEOUT;
}

bool chipvpn_cookie_compute(chipvpn_device_t *device, uint8_t *cookie, chipvpn_address_t *address) {
	chipvpn_blake2s_t ctx;

	/* rotate secret every CHIPVPN_COOKIE_MAX_AGE, so old cookies stop working */
	if(chipvpn_get_tick() >= device->cookie.last_created + CHIPVPN_COOKIE_MAX_AGE) {
		if(!chipvpn_secure_random(device->cookie.secret, sizeof(device->cookie.secret))) {
			return false;
		}
		device->cookie.last_created = chipvpn_get_tick();
	}

	uint16_t port = htobe16(address->port);

	/* cookie is bound to the source ip and port */
	chipvpn_blake2s_init(&ctx, CHIPVPN_COOKIE_SIZE, device->cookie.secret, sizeof(device->cookie.secret));
	if(address->type == CHIPVPN_ADDRESS_IPV4) {
		chipvpn_blake2s_update(&ctx, &address->ipv4, sizeof(address->ipv4));
	} else {
		chipvpn_blake2s_update(&ctx, address->ipv6, sizeof(address->ipv6));
	}
	chipvpn_blake2s_update(&ctx, &port, sizeof(port));
	chipvpn_blake2s_final(&ctx, cookie);

	return true;
}

void chipvpn_cookie_label_key(uint8_t *key, const char *label, const uint8_t *peer_pub) {
	chipvpn_blake2s_t ctx;

	chipvpn_blake2s_init(&ctx, BLAKE2S_HASH_SIZE, NULL, 0);
	chipvpn_blake2s_update(&ctx, label, strlen(label));
	chipvpn_blake2s_update(&ctx, peer_pub, CURVE25519_KEY_SIZE);
	chipvpn_blake2s_final(&ctx, key);
}

void chipvpn_cookie_compute_mac1(const void *packet, size_t size, uint8_t *mac1, const uint8_t *peer_pub) {
	uint8_t mac1_key[BLAKE2S_HASH_SIZE];

	chipvpn_cookie_label_key(mac1_key, "mac1----", peer_pub);

	chipvpn_blake2s(mac1, BLAKE2S_MAC_SIZE, mac1_key, sizeof(mac1_key), packet, size);
}

void chipvpn_cookie_compute_mac2(const void *packet, size_t size, uint8_t *mac2, const uint8_t *cookie) {
	if(!cookie) {
		chipvpn_secure_zero(mac2, BLAKE2S_MAC_SIZE);
		return;
	}

	chipvpn_blake2s(mac2, BLAKE2S_MAC_SIZE, cookie, CHIPVPN_COOKIE_SIZE, packet, size);
}

/* mac1 and mac2 are the last two fields of every handshake packet */
bool chipvpn_cookie_check_mac1(chipvpn_device_t *device, const void *packet, size_t size) {
	uint8_t computed_mac1[BLAKE2S_MAC_SIZE];

	if(size < 2 * BLAKE2S_MAC_SIZE) {
		return false;
	}

	size_t mac1_offset = size - 2 * BLAKE2S_MAC_SIZE;

	chipvpn_cookie_compute_mac1(packet, mac1_offset, computed_mac1, device->static_public);

	return chipvpn_secure_memcmp((const uint8_t *)packet + mac1_offset, computed_mac1, sizeof(computed_mac1)) == 0;
}

bool chipvpn_cookie_check_mac2(chipvpn_device_t *device, const void *packet, size_t size, chipvpn_address_t *address) {
	uint8_t cookie[CHIPVPN_COOKIE_SIZE];
	uint8_t computed_mac2[BLAKE2S_MAC_SIZE];

	if(size < 2 * BLAKE2S_MAC_SIZE) {
		return false;
	}

	size_t mac2_offset = size - BLAKE2S_MAC_SIZE;

	/* the cookie we would have handed to this source ip and port */
	if(!chipvpn_cookie_compute(device, cookie, address)) {
		return false;
	}

	chipvpn_cookie_compute_mac2(packet, mac2_offset, computed_mac2, cookie);
	chipvpn_secure_zero(cookie, sizeof(cookie));

	return chipvpn_secure_memcmp((const uint8_t *)packet + mac2_offset, computed_mac2, sizeof(computed_mac2)) == 0;
}

/* write mac1 & mac2 into the last two fields of a handshake packet we are about to send */
void chipvpn_cookie_add_macs(chipvpn_peer_t *peer, void *packet, size_t size) {
	uint8_t *mac1 = (uint8_t *)packet + size - 2 * BLAKE2S_MAC_SIZE;
	uint8_t *mac2 = (uint8_t *)packet + size - BLAKE2S_MAC_SIZE;

	/* get the cookie (if exists) */
	const uint8_t *cookie = chipvpn_cookie_fresh(&peer->cookie) ? peer->cookie.value : NULL;

	/* mac1 & mac2, mac2 only if we hold a fresh cookie from the peer */
	chipvpn_cookie_compute_mac1(packet, size - 2 * BLAKE2S_MAC_SIZE, mac1, peer->config.static_public);
	chipvpn_cookie_compute_mac2(packet, size - BLAKE2S_MAC_SIZE, mac2, cookie);

	/* remember mac1, a cookie reply to this packet is encrypted against it */
	memcpy(peer->cookie.mac1, mac1, sizeof(peer->cookie.mac1));

	peer->cookie.has_mac1 = true;
}

/* check mac fields and maybe ratelimit, before any handshake crypto is done */
int chipvpn_cookie_validate_packet(chipvpn_device_t *device, const void *packet, size_t size, chipvpn_address_t *address) {
	/* drop anything that wasn't made with our public key */
	if(!chipvpn_cookie_check_mac1(device, packet, size)) {
		return CHIPVPN_COOKIE_ERR_MAC;
	}

	/* only count mac1-valid handshakes towards overload, so spoofed junk can't trip it */
	if(!chipvpn_cookie_count_handshake()) {
		return CHIPVPN_COOKIE_OK;
	}

	/* overloaded, demand a cookie, which proves the source can receive at its address */
	if(!chipvpn_cookie_check_mac2(device, packet, size, address)) {
		return CHIPVPN_COOKIE_REQUIRED;
	}

	/* the address is proven, so spoofed packets can't drain this source's bucket */
	if(!chipvpn_ratelimit_match(&device->ratelimit, address)) {
		return CHIPVPN_COOKIE_ERR_RATELIMIT;
	}

	return CHIPVPN_COOKIE_OK;
}

int chipvpn_cookie_produce(chipvpn_device_t *device, chipvpn_packet_cookie_t *packet, uint32_t index, const uint8_t *mac1, chipvpn_address_t *address) {
	CHIPVPN_SECURE32 uint8_t key[CHACHA20_KEY_SIZE];

	chipvpn_secure_zero(packet, sizeof(*packet));
	packet->type           = CHIPVPN_PACKET_COOKIE;
	packet->receiver_index = htole32(index);

	if(!chipvpn_secure_random(packet->nonce, sizeof(packet->nonce))) {
		return CHIPVPN_COOKIE_ERR_RNG;
	}

	/* cookie */
	if(!chipvpn_cookie_compute(device, packet->encrypted_cookie, address)) {
		return CHIPVPN_COOKIE_ERR_RNG;
	}

	/* encrypt cookie, bound to the mac1 of the handshake packet it answers */
	chipvpn_cookie_label_key(key, "cookie--", device->static_public);
	if(!chipvpn_xchacha20_poly1305_encrypt(key, packet->encrypted_cookie, packet->encrypted_cookie, CHIPVPN_COOKIE_SIZE, packet->nonce, mac1, BLAKE2S_MAC_SIZE)) {
		return CHIPVPN_COOKIE_ERR_AEAD;
	}

	return CHIPVPN_COOKIE_OK;
}

int chipvpn_cookie_consume(chipvpn_device_t *device, chipvpn_peer_t **peer_out, chipvpn_packet_cookie_t *packet) {
	CHIPVPN_SECURE32 uint8_t key[CHACHA20_KEY_SIZE];
	uint8_t cookie[CHIPVPN_COOKIE_SIZE];

	uint32_t index = le32toh(packet->receiver_index);

	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_handshake(device, index);
	if(!peer) {
		peer = chipvpn_device_lookup_peer_by_index(device, NULL, index);
	}

	if(!peer) {
		return CHIPVPN_COOKIE_ERR_LOOKUP;
	}

	/* check if peer has mac1 set */
	if(!peer->cookie.has_mac1) {
		return CHIPVPN_COOKIE_ERR_MAC;
	}

	/* decrypt cookie against the mac1 we last sent */
	chipvpn_cookie_label_key(key, "cookie--", peer->config.static_public);
	if(!chipvpn_xchacha20_poly1305_decrypt(key, cookie, packet->encrypted_cookie, sizeof(packet->encrypted_cookie), packet->nonce, peer->cookie.mac1, sizeof(peer->cookie.mac1))) {
		return CHIPVPN_COOKIE_ERR_AEAD;
	}

	/* commit state */
	memcpy(peer->cookie.value, cookie, sizeof(cookie));

	peer->cookie.has_mac1     = false;
	peer->cookie.last_created = chipvpn_get_tick();

	if(peer_out) {
		*peer_out = peer;
	}

	return CHIPVPN_COOKIE_OK;
}

/* cookie timers */
uint64_t chipvpn_cookie_next_stale(chipvpn_cookie_t *cookie) {
	return cookie->last_created + CHIPVPN_COOKIE_MAX_AGE - CHIPVPN_COOKIE_LATENCY;
}

bool chipvpn_cookie_fresh(chipvpn_cookie_t *cookie) {
	uint64_t now = chipvpn_get_tick();
	return (now >= cookie->last_created) && (now < chipvpn_cookie_next_stale(cookie));
}
