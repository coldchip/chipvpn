#define _DEFAULT_SOURCE
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <endian.h>
#include "test.h"
#include "noise.h"
#include "cookie.h"
#include "device.h"
#include "peer.h"
#include "base64.h"

/* Simulated monotonic tick via -Wl,--wrap=chipvpn_get_tick */
static uint64_t mock_tick = 40000000000ULL;

uint64_t __wrap_chipvpn_get_tick(void) {
	return mock_tick;
}

/* chipvpn_tai64n is called from noise.c (a separate object), so --wrap catches
 * it here, unlike chipvpn_get_realtime which it calls within the same file.
 * Produce a deterministic, strictly monotonic timestamp from mock_tick so
 * re-handshakes are accepted without depending on the real clock. */
void __wrap_chipvpn_tai64n(uint8_t *output) {
	for(size_t i = 0; i < TAI64N_SIZE; i++) {
		output[i] = (i < 8) ? (uint8_t)(mock_tick >> ((7 - i) * 8)) : 0;
	}
}

/* via -Wl,--wrap=chipvpn_secure_random: a non zero forced_random is the next 4 byte value, the index a test wants drawn */
static uint32_t forced_random = 0U;

bool __real_chipvpn_secure_random(uint8_t *buf, int size);

bool __wrap_chipvpn_secure_random(uint8_t *buf, int size) {
	if(forced_random != 0U && size == (int)sizeof(forced_random)) {
		memcpy(buf, &forced_random, sizeof(forced_random));
		forced_random = 0U;
		return true;
	}

	return __real_chipvpn_secure_random(buf, size);
}

/* build handshake packets like the send path in peer.c: the noise message, then mac1 & mac2 */
static int produce_connect(chipvpn_device_t *device, chipvpn_peer_t *peer, chipvpn_packet_auth_t *packet) {
	int status = chipvpn_noise_produce_connect(device, peer, packet);
	if(status == CHIPVPN_NOISE_OK) {
		chipvpn_cookie_add_macs(peer, packet, sizeof(*packet));
	}
	return status;
}

static int produce_reply(chipvpn_device_t *device, chipvpn_peer_t *peer, chipvpn_packet_auth_reply_t *packet) {
	int status = chipvpn_noise_produce_reply(device, peer, packet);
	if(status == CHIPVPN_NOISE_OK) {
		chipvpn_cookie_add_macs(peer, packet, sizeof(*packet));
	}
	return status;
}

typedef struct {
	chipvpn_device_t c_dev;
	chipvpn_device_t s_dev;
	chipvpn_peer_t  *p_on_c;
	chipvpn_peer_t  *p_on_s;
	chipvpn_address_t c_addr;
	chipvpn_address_t s_addr;
} handshake_fixture_t;

static void fixture_init(handshake_fixture_t *fx) {
	memset(fx, 0, sizeof(*fx));
	chipvpn_list_clear(&fx->c_dev.peers);
	chipvpn_list_clear(&fx->s_dev.peers);

	uint8_t c_priv[32], c_pub[32], s_priv[32], s_pub[32];
	TEST_ASSERT(chipvpn_noise_generate_keypair(c_pub, c_priv));
	TEST_ASSERT(chipvpn_noise_generate_keypair(s_pub, s_priv));

	char c_priv_b64[64] = {0}, c_pub_b64[64] = {0};
	char s_priv_b64[64] = {0}, s_pub_b64[64] = {0};
	b64_encode(c_priv, 32, (uint8_t *)c_priv_b64);
	b64_encode(c_pub,  32, (uint8_t *)c_pub_b64);
	b64_encode(s_priv, 32, (uint8_t *)s_priv_b64);
	b64_encode(s_pub,  32, (uint8_t *)s_pub_b64);

	TEST_ASSERT(chipvpn_device_set_private_key(&fx->c_dev, c_priv_b64));
	TEST_ASSERT(chipvpn_device_set_private_key(&fx->s_dev, s_priv_b64));

	TEST_ASSERT(chipvpn_ratelimit_init(&fx->c_dev.ratelimit));
	TEST_ASSERT(chipvpn_ratelimit_init(&fx->s_dev.ratelimit));

	/* as config.c does for section:peer and public: */
	fx->p_on_c = chipvpn_device_add_peer(&fx->c_dev);
	fx->p_on_s = chipvpn_device_add_peer(&fx->s_dev);
	TEST_ASSERT(fx->p_on_c && fx->p_on_s);

	TEST_ASSERT(chipvpn_peer_set_public_key(fx->p_on_c, s_pub_b64));
	TEST_ASSERT(chipvpn_peer_set_public_key(fx->p_on_s, c_pub_b64));

	TEST_ASSERT(chipvpn_device_sync_peer(&fx->c_dev, fx->p_on_c));
	TEST_ASSERT(chipvpn_device_sync_peer(&fx->s_dev, fx->p_on_s));

	TEST_ASSERT(chipvpn_address_set_ip(&fx->c_addr, "198.51.100.2"));
	fx->c_addr.port = 41234;
	TEST_ASSERT(chipvpn_address_set_ip(&fx->s_addr, "203.0.113.1"));
	fx->s_addr.port = 51820;
}

static void fixture_cleanup(handshake_fixture_t *fx) {
	if(fx->p_on_c) {
		chipvpn_device_remove_peer(&fx->c_dev, fx->p_on_c);
	}

	if(fx->p_on_s) {
		chipvpn_device_remove_peer(&fx->s_dev, fx->p_on_s);
	}

	chipvpn_ratelimit_cleanup(&fx->c_dev.ratelimit);
	chipvpn_ratelimit_cleanup(&fx->s_dev.ratelimit);
}

static void test_normal_handshake_and_psk(void) {
	handshake_fixture_t fx;
	fixture_init(&fx);

	uint8_t psk[32];
	memset(psk, 0xA5, sizeof(psk));
	char psk_b64[64] = {0};
	b64_encode(psk, sizeof(psk), (uint8_t *)psk_b64);
	TEST_ASSERT(chipvpn_peer_set_psk(fx.p_on_c, psk_b64));
	TEST_ASSERT(chipvpn_peer_set_psk(fx.p_on_s, psk_b64));
	TEST_ASSERT(!chipvpn_peer_set_psk(fx.p_on_c, "too_short"));

	chipvpn_packet_auth_t auth;
	chipvpn_packet_auth_reply_t reply;
	chipvpn_peer_t *out = NULL;

	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(fx.p_on_c->cookie.has_mac1);

	TEST_ASSERT(chipvpn_cookie_check_mac1(&fx.s_dev, &auth, sizeof(auth)));
	TEST_ASSERT(chipvpn_noise_consume_connect(&fx.s_dev, &out, &auth, NULL) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(out == fx.p_on_s);

	/* timestamp replay of identical AUTH must be rejected */
	TEST_ASSERT(chipvpn_noise_consume_connect(&fx.s_dev, &out, &auth, NULL) == CHIPVPN_NOISE_ERR_TIMESTAMP);

	TEST_ASSERT(produce_reply(&fx.s_dev, fx.p_on_s, &reply) == CHIPVPN_NOISE_OK);
	chipvpn_noise_keyring_derive(&fx.p_on_s->keyring, &fx.p_on_s->handshake, false);
	TEST_ASSERT(fx.p_on_s->cookie.has_mac1);
	TEST_ASSERT(chipvpn_cookie_check_mac1(&fx.c_dev, &reply, sizeof(reply)));

	/* wrong PSK on initiator must fail AUTH_REPLY AEAD */
	fx.p_on_c->config.psk[0] ^= 0xFF;
	TEST_ASSERT(chipvpn_noise_consume_reply(&fx.c_dev, &out, &reply) == CHIPVPN_NOISE_ERR_AEAD);
	fx.p_on_c->config.psk[0] ^= 0xFF;

	TEST_ASSERT(chipvpn_noise_consume_reply(&fx.c_dev, &out, &reply) == CHIPVPN_NOISE_OK);
	chipvpn_noise_keyring_derive(&fx.p_on_c->keyring, &fx.p_on_c->handshake, true);
	TEST_ASSERT(chipvpn_noise_keyring_promote(&fx.p_on_c->keyring));
	TEST_ASSERT(chipvpn_noise_keyring_promote(&fx.p_on_s->keyring));

	TEST_ASSERT(!fx.p_on_c->cookie.has_mac1);
	TEST_ASSERT(fx.p_on_s->cookie.has_mac1);
	TEST_ASSERT(memcmp(fx.p_on_c->keyring.curr.outbound.key, fx.p_on_s->keyring.curr.inbound.key, 32) == 0);
	TEST_ASSERT(memcmp(fx.p_on_c->keyring.curr.inbound.key,  fx.p_on_s->keyring.curr.outbound.key, 32) == 0);

	fixture_cleanup(&fx);
}

static void test_unknown_peer_lookup_outputs_pubkey(void) {
	handshake_fixture_t fx;
	fixture_init(&fx);

	/* the server no longer knows the client */
	chipvpn_device_remove_peer(&fx.s_dev, fx.p_on_s);
	fx.p_on_s = NULL;

	chipvpn_packet_auth_t auth;
	uint8_t extracted_pub[CURVE25519_KEY_SIZE] = {0};
	chipvpn_peer_t *out = NULL;

	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(chipvpn_noise_consume_connect(&fx.s_dev, &out, &auth, extracted_pub) == CHIPVPN_NOISE_ERR_LOOKUP);
	TEST_ASSERT(memcmp(extracted_pub, fx.c_dev.static_public, CURVE25519_KEY_SIZE) == 0);

	fixture_cleanup(&fx);
}

static void test_cookie_challenge_and_replay_guard(void) {
	handshake_fixture_t fx;
	fixture_init(&fx);

	chipvpn_packet_auth_t auth;
	chipvpn_packet_cookie_t cpkt;
	chipvpn_peer_t *out = NULL;

	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);

	/* tampered mac1 is rejected before anything else */
	auth.mac1[0] ^= 0x01;
	TEST_ASSERT(!chipvpn_cookie_check_mac1(&fx.s_dev, &auth, sizeof(auth)));
	auth.mac1[0] ^= 0x01;

	/* overloaded responder demands cookie: mac1 passes, mac2 doesn't */
	TEST_ASSERT(chipvpn_cookie_check_mac1(&fx.s_dev, &auth, sizeof(auth)));
	TEST_ASSERT(!chipvpn_cookie_check_mac2(&fx.s_dev, &auth, sizeof(auth), &fx.c_addr));
	TEST_ASSERT(chipvpn_cookie_produce(&fx.s_dev, &cpkt, le32toh(auth.sender_index), auth.mac1, &fx.c_addr) == CHIPVPN_COOKIE_OK);

	/* tampered cookie reply must fail without disarming has_mac1 */
	cpkt.mac[0] ^= 0x80;
	TEST_ASSERT(chipvpn_cookie_consume(&fx.c_dev, &out, &cpkt) == CHIPVPN_COOKIE_ERR_AEAD);
	TEST_ASSERT(fx.p_on_c->cookie.has_mac1);
	cpkt.mac[0] ^= 0x80;

	/* valid cookie reply succeeds once, then rejects replay */
	TEST_ASSERT(chipvpn_cookie_consume(&fx.c_dev, &out, &cpkt) == CHIPVPN_COOKIE_OK);
	TEST_ASSERT(!fx.p_on_c->cookie.has_mac1);
	TEST_ASSERT(COOKIE_FRESH(&fx.p_on_c->cookie));
	TEST_ASSERT(chipvpn_cookie_consume(&fx.c_dev, &out, &cpkt) == CHIPVPN_COOKIE_ERR_MAC);

	/* retry AUTH with cached cookie passes overloaded responder */
	usleep(1500);
	mock_tick += 5000ULL;
	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(chipvpn_cookie_check_mac1(&fx.s_dev, &auth, sizeof(auth)));
	TEST_ASSERT(chipvpn_cookie_check_mac2(&fx.s_dev, &auth, sizeof(auth), &fx.c_addr));
	TEST_ASSERT(chipvpn_noise_consume_connect(&fx.s_dev, &out, &auth, NULL) == CHIPVPN_NOISE_OK);

	/* cookie bound to IP:port must fail if source port changes */
	fx.c_addr.port = 49999;
	TEST_ASSERT(!chipvpn_cookie_check_mac2(&fx.s_dev, &auth, sizeof(auth), &fx.c_addr));

	fixture_cleanup(&fx);
}

static void test_ipv6_cookie_binding(void) {
	handshake_fixture_t fx;
	fixture_init(&fx);

	chipvpn_address_t v6_a = {0}, v6_b = {0};
	TEST_ASSERT(chipvpn_address_set_ip(&v6_a, "2001:db8:abcd::10"));
	v6_a.port = 51820;
	TEST_ASSERT(chipvpn_address_set_ip(&v6_b, "2001:db8:abcd::11"));
	v6_b.port = 51820;

	chipvpn_packet_auth_t auth;
	chipvpn_packet_cookie_t cpkt;
	chipvpn_peer_t *out = NULL;

	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(!chipvpn_cookie_check_mac2(&fx.s_dev, &auth, sizeof(auth), &v6_a));
	TEST_ASSERT(chipvpn_cookie_produce(&fx.s_dev, &cpkt, le32toh(auth.sender_index), auth.mac1, &v6_a) == CHIPVPN_COOKIE_OK);
	TEST_ASSERT(chipvpn_cookie_consume(&fx.c_dev, &out, &cpkt) == CHIPVPN_COOKIE_OK);

	usleep(1500);
	mock_tick += 5000ULL;
	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);

	/* different IPv6 source address rejected; original IPv6 address accepted */
	TEST_ASSERT(!chipvpn_cookie_check_mac2(&fx.s_dev, &auth, sizeof(auth), &v6_b));
	TEST_ASSERT(chipvpn_cookie_check_mac2(&fx.s_dev, &auth, sizeof(auth), &v6_a));
	TEST_ASSERT(chipvpn_noise_consume_connect(&fx.s_dev, &out, &auth, NULL) == CHIPVPN_NOISE_OK);

	fixture_cleanup(&fx);
}

static void test_bidirectional_auth_reply_cookie_and_expiry(void) {
	handshake_fixture_t fx;
	fixture_init(&fx);

	chipvpn_packet_auth_t auth;
	chipvpn_packet_auth_reply_t reply;
	chipvpn_packet_cookie_t cpkt;
	chipvpn_peer_t *out = NULL;

	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(chipvpn_noise_consume_connect(&fx.s_dev, &out, &auth, NULL) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(produce_reply(&fx.s_dev, fx.p_on_s, &reply) == CHIPVPN_NOISE_OK);
	chipvpn_noise_keyring_derive(&fx.p_on_s->keyring, &fx.p_on_s->handshake, false);

	/* overloaded initiator challenges AUTH_REPLY */
	TEST_ASSERT(chipvpn_cookie_check_mac1(&fx.c_dev, &reply, sizeof(reply)));
	TEST_ASSERT(!chipvpn_cookie_check_mac2(&fx.c_dev, &reply, sizeof(reply), &fx.s_addr));
	TEST_ASSERT(chipvpn_cookie_produce(&fx.c_dev, &cpkt, le32toh(reply.sender_index), reply.mac1, &fx.s_addr) == CHIPVPN_COOKIE_OK);
	TEST_ASSERT(chipvpn_cookie_consume(&fx.s_dev, &out, &cpkt) == CHIPVPN_COOKIE_OK);
	TEST_ASSERT(COOKIE_FRESH(&fx.p_on_s->cookie));

	/* next handshake carries responder mac2 and succeeds */
	usleep(1500);
	mock_tick += 5000ULL;
	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(chipvpn_noise_consume_connect(&fx.s_dev, &out, &auth, NULL) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(produce_reply(&fx.s_dev, fx.p_on_s, &reply) == CHIPVPN_NOISE_OK);
	chipvpn_noise_keyring_derive(&fx.p_on_s->keyring, &fx.p_on_s->handshake, false);
	TEST_ASSERT(chipvpn_cookie_check_mac2(&fx.c_dev, &reply, sizeof(reply), &fx.s_addr));
	TEST_ASSERT(chipvpn_noise_consume_reply(&fx.c_dev, &out, &reply) == CHIPVPN_NOISE_OK);

	/* advance simulated clock past COOKIE_NEXT_STALE (115s) -> cookie expires */
	mock_tick += CHIPVPN_COOKIE_MAX_AGE;
	TEST_ASSERT(!COOKIE_FRESH(&fx.p_on_s->cookie));

	/* advance past secret rotation (120s) on initiator -> old mac2 rejected */
	usleep(1500);
	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(chipvpn_noise_consume_connect(&fx.s_dev, &out, &auth, NULL) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(produce_reply(&fx.s_dev, fx.p_on_s, &reply) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(!chipvpn_cookie_check_mac2(&fx.c_dev, &reply, sizeof(reply), &fx.s_addr));

	fixture_cleanup(&fx);
}

static void test_ratelimit_spoof_and_drain(void) {
	handshake_fixture_t fx;
	fixture_init(&fx);

	chipvpn_peer_t *out = NULL;
	chipvpn_packet_auth_t auth;
	chipvpn_packet_cookie_t cpkt;

	/* a spoofed junk flood under the victim's address fails mac1, so the receive
	 * path drops it before the limiter and it cannot drain the victim's bucket */
	chipvpn_packet_auth_t junk;
	memset(&junk, 0x41, sizeof(junk));
	junk.type = CHIPVPN_PACKET_AUTH;
	for(int i = 0; i < 100; i++) {
		TEST_ASSERT(!chipvpn_cookie_check_mac1(&fx.s_dev, &junk, sizeof(junk)));
	}

	/* the client proves its address with a cookie */
	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(chipvpn_cookie_check_mac1(&fx.s_dev, &auth, sizeof(auth)));
	TEST_ASSERT(!chipvpn_cookie_check_mac2(&fx.s_dev, &auth, sizeof(auth), &fx.c_addr));
	TEST_ASSERT(chipvpn_cookie_produce(&fx.s_dev, &cpkt, le32toh(auth.sender_index), auth.mac1, &fx.c_addr) == CHIPVPN_COOKIE_OK);
	TEST_ASSERT(chipvpn_cookie_consume(&fx.c_dev, &out, &cpkt) == CHIPVPN_COOKIE_OK);

	/* cookie-valid handshakes from one source drain MAX_TOKENS, then get rate-limited.
	 * the victim still gets its full allowance despite the earlier spoof flood. */
	int passed = 0, limited = 0;
	for(uint32_t i = 0; i < CHIPVPN_RATELIMIT_MAX_TOKENS + 2; i++) {
		TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);
		TEST_ASSERT(chipvpn_cookie_check_mac1(&fx.s_dev, &auth, sizeof(auth)));
		TEST_ASSERT(chipvpn_cookie_check_mac2(&fx.s_dev, &auth, sizeof(auth), &fx.c_addr));
		if(chipvpn_ratelimit_match(&fx.s_dev.ratelimit, &fx.c_addr)) {
			passed++;
		} else {
			limited++;
		}
	}
	TEST_ASSERT(passed == (int)CHIPVPN_RATELIMIT_MAX_TOKENS);
	TEST_ASSERT(limited == 2);

	/* one refill interval later a token is available again */
	mock_tick += CHIPVPN_RATELIMIT_REFILL_MS;
	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &auth) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(chipvpn_cookie_check_mac2(&fx.s_dev, &auth, sizeof(auth), &fx.c_addr));
	TEST_ASSERT(chipvpn_ratelimit_match(&fx.s_dev.ratelimit, &fx.c_addr));

	fixture_cleanup(&fx);
}

static void test_handshake_queue_load_and_session_timers(void) {
	chipvpn_handshake_queue_t queue;
	TEST_ASSERT(chipvpn_handshake_queue_init(&queue));

	chipvpn_packet_auth_t auth = { .type = CHIPVPN_PACKET_AUTH };
	chipvpn_address_t from = {0};
	TEST_ASSERT(chipvpn_address_set_ip(&from, "198.51.100.2"));

	/* not under load while fewer than 1/8 of the queue wait, however fast they came */
	for(uint32_t i = 0; i + 1 < CHIPVPN_HANDSHAKE_LOAD_SIZE; i++) {
		TEST_ASSERT(chipvpn_handshake_queue_push(&queue, &auth, sizeof(auth), &from));
	}
	TEST_ASSERT(!chipvpn_handshake_queue_under_load(&queue));

	/* under load from 1/8 */
	TEST_ASSERT(chipvpn_handshake_queue_push(&queue, &auth, sizeof(auth), &from));
	TEST_ASSERT(chipvpn_handshake_queue_under_load(&queue));

	/* and for CHIPVPN_HANDSHAKE_LOAD_TIMEOUT after the queue drained */
	while(chipvpn_handshake_queue_front(&queue)) {
		chipvpn_handshake_queue_pop(&queue);
	}
	mock_tick += CHIPVPN_HANDSHAKE_LOAD_TIMEOUT - 1ULL;
	TEST_ASSERT(chipvpn_handshake_queue_under_load(&queue));
	mock_tick += 1ULL;
	TEST_ASSERT(!chipvpn_handshake_queue_under_load(&queue));

	/* nothing larger than a handshake, oldest first, and full at CHIPVPN_HANDSHAKE_QUEUE_SIZE */
	uint8_t big[sizeof(auth) + 1] = {0};
	TEST_ASSERT(!chipvpn_handshake_queue_push(&queue, big, sizeof(big), &from));
	for(uint32_t i = 0; i < CHIPVPN_HANDSHAKE_QUEUE_SIZE; i++) {
		auth.sender_index = i;
		TEST_ASSERT(chipvpn_handshake_queue_push(&queue, &auth, sizeof(auth), &from));
	}
	TEST_ASSERT(!chipvpn_handshake_queue_push(&queue, &auth, sizeof(auth), &from));
	for(uint32_t i = 0; i < CHIPVPN_HANDSHAKE_QUEUE_SIZE; i++) {
		chipvpn_handshake_entry_t *entry = chipvpn_handshake_queue_front(&queue);
		TEST_ASSERT(entry && entry->size == sizeof(auth) && ((chipvpn_packet_auth_t *)entry->packet)->sender_index == i);
		chipvpn_handshake_queue_pop(&queue);
	}
	TEST_ASSERT(chipvpn_handshake_queue_front(&queue) == NULL);
	chipvpn_handshake_queue_cleanup(&queue);

	chipvpn_peer_t *peer = chipvpn_peer_create();
	peer->keyring.curr.last_created = mock_tick;
	TEST_ASSERT(chipvpn_noise_session_fresh(&peer->keyring.curr));
	TEST_ASSERT(chipvpn_noise_session_active(&peer->keyring.curr));

	mock_tick += CHIPVPN_REKEY_AFTER_TIME;
	TEST_ASSERT(!chipvpn_noise_session_fresh(&peer->keyring.curr));
	TEST_ASSERT(chipvpn_noise_session_active(&peer->keyring.curr));

	mock_tick += (CHIPVPN_REJECT_AFTER_TIME - CHIPVPN_REKEY_AFTER_TIME);
	TEST_ASSERT(!chipvpn_noise_session_active(&peer->keyring.curr));
	chipvpn_noise_keyring_prune(&peer->keyring);
	TEST_ASSERT(peer->keyring.curr.last_created == 0ULL);

	chipvpn_peer_free(peer);
}

static void test_session_rotation_prev_current_next(void) {
	handshake_fixture_t fx;
	fixture_init(&fx);

	/* promoting with no active next session is a no-op */
	TEST_ASSERT(!chipvpn_noise_keyring_promote(&fx.p_on_s->keyring));

	/* session #1 */
	fx.p_on_s->keyring.next.last_created = mock_tick;
	fx.p_on_s->keyring.next.inbound.id   = 101U;
	TEST_ASSERT(chipvpn_noise_keyring_promote(&fx.p_on_s->keyring));
	TEST_ASSERT(fx.p_on_s->keyring.curr.inbound.id == 101U);
	TEST_ASSERT(fx.p_on_s->keyring.next.inbound.id == 0U);

	/* session #2 (rekey arrives while session #1 is still active) */
	mock_tick += 60000ULL;
	fx.p_on_s->keyring.next.last_created = mock_tick;
	fx.p_on_s->keyring.next.inbound.id   = 202U;

	/* indices set by hand must be filed, as chipvpn_noise_produce_connect/reply() do for new ones */
	TEST_ASSERT(chipvpn_device_sync_peer(&fx.s_dev, fx.p_on_s));

	/* all three slots lookup properly before & after promotion */
	chipvpn_noise_session_t *found = NULL;
	TEST_ASSERT(chipvpn_device_lookup_peer_by_session(&fx.s_dev, &found, 101U) == fx.p_on_s && found == &fx.p_on_s->keyring.curr);
	TEST_ASSERT(chipvpn_device_lookup_peer_by_session(&fx.s_dev, &found, 202U) == fx.p_on_s && found == &fx.p_on_s->keyring.next);

	TEST_ASSERT(chipvpn_noise_keyring_promote(&fx.p_on_s->keyring));
	TEST_ASSERT(chipvpn_device_lookup_peer_by_session(&fx.s_dev, &found, 101U) == fx.p_on_s && found == &fx.p_on_s->keyring.prev);
	TEST_ASSERT(chipvpn_device_lookup_peer_by_session(&fx.s_dev, &found, 202U) == fx.p_on_s && found == &fx.p_on_s->keyring.curr);

	/* after 120s more, session #1 (total age 180s) expires while session #2 (age 120s) stays active */
	mock_tick += 120000ULL;
	TEST_ASSERT(chipvpn_device_lookup_peer_by_session(&fx.s_dev, &found, 101U) == NULL);
	TEST_ASSERT(chipvpn_device_lookup_peer_by_session(&fx.s_dev, &found, 202U) == fx.p_on_s);
	chipvpn_noise_keyring_prune(&fx.p_on_s->keyring);
	TEST_ASSERT(fx.p_on_s->keyring.prev.last_created == 0ULL);
	TEST_ASSERT(fx.p_on_s->keyring.curr.inbound.id == 202U);

	fixture_cleanup(&fx);
}

static void test_simultaneous_initiation_glare(void) {
	handshake_fixture_t fx;
	fixture_init(&fx);

	chipvpn_packet_auth_t c_auth, s_auth;
	chipvpn_peer_t *out = NULL;

	/* both peers initiate simultaneously */
	TEST_ASSERT(produce_connect(&fx.c_dev, fx.p_on_c, &c_auth) == CHIPVPN_NOISE_OK);
	usleep(1500);
	TEST_ASSERT(produce_connect(&fx.s_dev, fx.p_on_s, &s_auth) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(fx.p_on_s->cookie.has_mac1);

	/* s_dev receives c_auth -> replaces s_dev's pending initiator handshake and clears stale has_mac1 */
	TEST_ASSERT(chipvpn_noise_consume_connect(&fx.s_dev, &out, &c_auth, NULL) == CHIPVPN_NOISE_OK);
	TEST_ASSERT(!fx.p_on_s->cookie.has_mac1);
	TEST_ASSERT(fx.p_on_s->handshake.inbound_id == 0U);
	TEST_ASSERT(fx.p_on_s->handshake.outbound_id == le32toh(c_auth.sender_index));

	fixture_cleanup(&fx);
}

static void test_device_index_generation_and_lookups(void) {
	handshake_fixture_t fx;
	fixture_init(&fx);

	TEST_ASSERT(chipvpn_peer_add_allowip(fx.p_on_s, "10.99.0.2", 32));
	TEST_ASSERT(chipvpn_device_sync_peer(&fx.s_dev, fx.p_on_s));

	for(int i = 0; i < 32; i++) {
		uint32_t idx = chipvpn_device_generate_index(&fx.s_dev);
		TEST_ASSERT(idx != 0U);
	}

	TEST_ASSERT(chipvpn_device_lookup_peer_by_handshake(&fx.s_dev, 0U) == NULL);
	TEST_ASSERT(chipvpn_device_lookup_peer_by_session(&fx.s_dev, NULL, 0U) == NULL);
	TEST_ASSERT(chipvpn_device_lookup_peer_by_pubkey(&fx.s_dev, fx.c_dev.static_public) == fx.p_on_s);

	chipvpn_address_t vip = {0};
	TEST_ASSERT(chipvpn_address_set_ip(&vip, "10.99.0.2"));
	TEST_ASSERT(chipvpn_device_lookup_peer_by_allowip(&fx.s_dev, &vip) == fx.p_on_s);

	fixture_cleanup(&fx);
}

static void test_device_index_not_reused_while_filed(void) {
	handshake_fixture_t fx;
	fixture_init(&fx);

	/* an index stays filed after it leaves the handshake, until the peer files its indices again */
	const uint32_t index = 0x5eed1234U;
	fx.p_on_s->handshake.inbound_id = index;
	TEST_ASSERT(chipvpn_device_sync_peer(&fx.s_dev, fx.p_on_s));
	fx.p_on_s->handshake.inbound_id = 0U;
	TEST_ASSERT(chipvpn_device_lookup_peer_by_handshake(&fx.s_dev, index) == NULL);
	TEST_ASSERT(chipvpn_hashtable_lookup(&fx.s_dev.peers_index, index) != NULL);

	/* so it isn't handed out again, a new owner would sit behind the old entry and never be found */
	forced_random = index;
	uint32_t fresh = chipvpn_device_generate_index(&fx.s_dev);
	TEST_ASSERT(forced_random == 0U && fresh != 0U && fresh != index);

	fixture_cleanup(&fx);
}

static void test_peer_ack_keepalive_rekey_and_ephemeral_expiry(void) {
	chipvpn_peer_t *ephem = chipvpn_peer_create();
	ephem->type        = PEER_EPHEMERAL;
	ephem->last_ipc_rx = mock_tick;
	TEST_ASSERT(!chipvpn_peer_expire_due(ephem));

	/* ephemeral peer expires CHIPVPN_EPHEMERAL_EXPIRY (180s) after its last confirmation */
	mock_tick += CHIPVPN_EPHEMERAL_EXPIRY;
	TEST_ASSERT(chipvpn_peer_expire_due(ephem));
	chipvpn_peer_free(ephem);

	/* permanent initiator peer rekey & keepalive predicates */
	chipvpn_peer_t *perm = chipvpn_peer_create();
	TEST_ASSERT(chipvpn_peer_set_endpoint(perm, "203.0.113.5", 51820));
	TEST_ASSERT(chipvpn_peer_has_endpoint(perm));
	TEST_ASSERT(chipvpn_peer_rekey_due(perm));

	perm->keyring.curr.last_created = mock_tick;
	perm->last_transmission         = mock_tick;
	perm->last_initiation           = mock_tick;
	TEST_ASSERT(!chipvpn_peer_rekey_due(perm));
	TEST_ASSERT(!chipvpn_peer_keepalive_due(perm));

	/* arming PEER_ACK_OWE_RX triggers keepalive after KEEPALIVE_TIMEOUT (10s) */
	TEST_ASSERT(chipvpn_peer_ack_arm(perm, PEER_ACK_OWE_RX));
	mock_tick += CHIPVPN_KEEPALIVE_TIMEOUT;
	TEST_ASSERT(chipvpn_peer_keepalive_due(perm));
	TEST_ASSERT(chipvpn_peer_ack_clear(perm, PEER_ACK_OWE_RX));
	TEST_ASSERT(!chipvpn_peer_keepalive_due(perm));

	/* arming PEER_ACK_OWE_TX triggers rekey after KEEPALIVE_TIMEOUT + REKEY_TIMEOUT (15s) */
	TEST_ASSERT(chipvpn_peer_ack_arm(perm, PEER_ACK_OWE_TX));
	mock_tick += CHIPVPN_KEEPALIVE_TIMEOUT + CHIPVPN_REKEY_TIMEOUT;
	TEST_ASSERT(chipvpn_peer_rekey_due(perm));
	TEST_ASSERT(chipvpn_peer_ack_clear(perm, PEER_ACK_OWE_TX));
	TEST_ASSERT(perm->ack_state == PEER_ACK_IDLE);

	chipvpn_peer_free(perm);
}

/* a device without a tun, a udp tx queue the main loop would send from, and an ipc that isn't connected */
typedef struct {
	chipvpn_device_t device;
	chipvpn_udp_t    udp;
	chipvpn_ipc_t    ipc;
} timers_fixture_t;

static void timers_init(timers_fixture_t *fx) {
	memset(fx, 0, sizeof(*fx));
	chipvpn_list_clear(&fx->device.peers);
	TEST_ASSERT(chipvpn_queue_init(&fx->udp.tx_queue, 32));
}

static void timers_cleanup(timers_fixture_t *fx) {
	while(!chipvpn_list_empty(&fx->device.peers)) {
		chipvpn_device_remove_peer(&fx->device, (chipvpn_peer_t *)chipvpn_list_begin(&fx->device.peers));
	}
	TEST_ASSERT(fx->device.peers_timer.nodes == NULL);
	chipvpn_queue_cleanup(&fx->udp.tx_queue);
}

/* a peer with keepalive:25 and a current session, as a completed handshake leaves it */
static chipvpn_peer_t *timers_add_peer(timers_fixture_t *fx, uint64_t last_transmission) {
	chipvpn_peer_t *peer = chipvpn_device_add_peer(&fx->device);
	TEST_ASSERT(peer != NULL);

	peer->config.keepalive          = 25000U;
	peer->keyring.curr.last_created = mock_tick;
	peer->last_transmission         = last_transmission;

	/* set by hand, so the peer is woken as a packet handler would */
	chipvpn_device_wake_peer(&fx->device, peer);
	return peer;
}

/* what the main loop does between calls: send the queued packets */
static size_t timers_send(timers_fixture_t *fx) {
	size_t sent = 0;
	while(chipvpn_queue_pop_acquire(&fx->udp.tx_queue)) {
		chipvpn_queue_pop_commit(&fx->udp.tx_queue);
		sent++;
	}
	return sent;
}

static void test_peer_timers_fire_at_their_tick(void) {
	timers_fixture_t fx;
	timers_init(&fx);

	/* a peer with nothing armed waits for nothing */
	chipvpn_peer_t *idle = chipvpn_device_add_peer(&fx.device);
	TEST_ASSERT(idle->node_timer.at == TIMER_NEVER);

	/* the keepalive is due 25 s after the last packet, not a tick sooner */
	chipvpn_peer_t *peer = timers_add_peer(&fx, mock_tick);
	TEST_ASSERT(peer->node_timer.at == mock_tick + 25000ULL);

	mock_tick += 24999ULL;
	chipvpn_device_service(&fx.device, &fx.udp, &fx.ipc);
	TEST_ASSERT(timers_send(&fx) == 0);

	/* on its tick it is sent, and the peer waits for the next one */
	mock_tick += 1ULL;
	chipvpn_device_service(&fx.device, &fx.udp, &fx.ipc);
	TEST_ASSERT(timers_send(&fx) == 1);
	TEST_ASSERT(peer->node_timer.at == mock_tick + 25000ULL);

	/* an ephemeral peer is removed on the tick it expires */
	idle->type = PEER_EPHEMERAL;
	chipvpn_device_wake_peer(&fx.device, idle);
	TEST_ASSERT(idle->node_timer.at == idle->last_ipc_rx + CHIPVPN_EPHEMERAL_EXPIRY);

	uint64_t expiry = idle->node_timer.at;
	mock_tick = expiry - 1ULL;
	chipvpn_device_service(&fx.device, &fx.udp, &fx.ipc);
	TEST_ASSERT(chipvpn_list_size(&fx.device.peers) == 2);

	mock_tick = expiry;
	chipvpn_device_service(&fx.device, &fx.udp, &fx.ipc);
	TEST_ASSERT(chipvpn_list_size(&fx.device.peers) == 1);
	TEST_ASSERT(fx.device.peers_timer.size == 1);

	timers_cleanup(&fx);
}

static void test_peer_timers_send_more_than_the_queue_holds(void) {
	timers_fixture_t fx;
	timers_init(&fx);

	/* 100 keepalives due on the same tick, the udp tx queue holds 32 */
	for(int i = 0; i < 100; i++) {
		timers_add_peer(&fx, mock_tick - 25000ULL);
	}

	/* a call stops when the queue is full, the next one carries on once the main loop has sent it */
	size_t sent = 0;
	for(int round = 0; round < 10; round++) {
		chipvpn_device_service(&fx.device, &fx.udp, &fx.ipc);
		sent += timers_send(&fx);
	}
	TEST_ASSERT(sent == 100);

	timers_cleanup(&fx);
}

static void test_peer_timers_retry_a_failed_send_later(void) {
	timers_fixture_t fx;
	timers_init(&fx);

	/* an ephemeral peer in use is due for an ipc confirmation, but the ipc isn't connected */
	chipvpn_peer_t *peer = chipvpn_device_add_peer(&fx.device);
	peer->type                      = PEER_EPHEMERAL;
	peer->keyring.curr.last_created = mock_tick;
	peer->last_ipc_tx               = mock_tick - CHIPVPN_IPC_INTERVAL;
	chipvpn_device_wake_peer(&fx.device, peer);
	TEST_ASSERT(chipvpn_peer_confirm_due(peer));

	/* it is still due after the call, so it is tried again later rather than in the same call over and over */
	chipvpn_device_service(&fx.device, &fx.udp, &fx.ipc);
	TEST_ASSERT(chipvpn_peer_confirm_due(peer));
	TEST_ASSERT(peer->node_timer.at == mock_tick + CHIPVPN_SERVICE_RETRY);

	timers_cleanup(&fx);
}

int main(void) {
	TEST_RUN(test_normal_handshake_and_psk);
	TEST_RUN(test_unknown_peer_lookup_outputs_pubkey);
	TEST_RUN(test_cookie_challenge_and_replay_guard);
	TEST_RUN(test_ipv6_cookie_binding);
	TEST_RUN(test_bidirectional_auth_reply_cookie_and_expiry);
	TEST_RUN(test_ratelimit_spoof_and_drain);
	TEST_RUN(test_handshake_queue_load_and_session_timers);
	TEST_RUN(test_session_rotation_prev_current_next);
	TEST_RUN(test_simultaneous_initiation_glare);
	TEST_RUN(test_device_index_generation_and_lookups);
	TEST_RUN(test_device_index_not_reused_while_filed);
	TEST_RUN(test_peer_ack_keepalive_rekey_and_ephemeral_expiry);
	TEST_RUN(test_peer_timers_fire_at_their_tick);
	TEST_RUN(test_peer_timers_send_more_than_the_queue_holds);
	TEST_RUN(test_peer_timers_retry_a_failed_send_later);
	TEST_SUMMARY("test_noise");
	return 0;
}
