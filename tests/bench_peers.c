/*
 * peer capacity benchmark, not part of the test suite:
 *
 *   make tests/bench_peers, or build it with every src file except main.c
 *   tests/bench_peers 1 1000 10000 100000
 *
 * for each peer count, the peers are configured through chipvpn_config_command() with one /32 allowed ip
 * and 0.0.0.0/0 firewalls, each gets a current session from the responder handshake, then the lookups and
 * the whole chipvpn_service() packet path are timed for uniformly random peers. it only uses functions that
 * existed before the hashtable and trie lookups, so the same file also measures older versions.
 */
#define _DEFAULT_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <endian.h>
#include <arpa/inet.h>
#include "chipvpn.h"
#include "config.h"
#include "noise.h"
#include "peer.h"
#include "packet.h"
#include "base64.h"
#include "chacha20poly1305.h"
#include "curve25519.h"
#include "util.h"

#define TARGET_S 0.3
#define BATCH    64

static double now_s(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static uint64_t rng = 0x9E3779B97F4A7C15ULL;

static uint64_t rnd(void) {
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng;
}

static long rss_kb(void) {
	long pages = 0, resident = 0;
	FILE *f = fopen("/proc/self/statm", "r");
	if(f) {
		if(fscanf(f, "%ld %ld", &pages, &resident) != 2) {
			resident = 0;
		}
		fclose(f);
	}
	return resident * (sysconf(_SC_PAGESIZE) / 1024);
}

typedef struct {
	chipvpn_t        vpn;
	chipvpn_peer_t **peers;
	uint8_t        (*pubkey)[CURVE25519_KEY_SIZE];
	uint64_t        *counter;
	size_t           n;
} bench_t;

static uint32_t peer_ip(size_t i) {
	return 0x0A000001u + (uint32_t)i;
}

static void bench_setup(bench_t *b, size_t n) {
	memset(b, 0, sizeof(*b));
	chipvpn_update_tick();

	b->vpn.device.fd  = open("/dev/null", O_RDWR | O_CLOEXEC);
	b->vpn.device.mtu = 1420;
	chipvpn_list_clear(&b->vpn.device.peers);
	if(
		!chipvpn_queue_init(&b->vpn.device.tx_queue, 4) ||
		!chipvpn_queue_init(&b->vpn.device.rx_queue, 4) ||
		!chipvpn_ratelimit_init(&b->vpn.device.ratelimit) ||
		!chipvpn_udp_init(&b->vpn.udp) ||
		!chipvpn_ipc_init(&b->vpn.ipc, NULL)
	) {
		fprintf(stderr, "init failed\n");
		exit(1);
	}

	b->n       = n;
	b->peers   = calloc(n, sizeof(*b->peers));
	b->pubkey  = calloc(n, sizeof(*b->pubkey));
	b->counter = calloc(n, sizeof(*b->counter));

	for(size_t i = 0; i < n; i++) {
		uint8_t *pub = b->pubkey[i];
		for(size_t k = 0; k < CURVE25519_KEY_SIZE; k += 8) {
			uint64_t r = rnd();
			memcpy(pub + k, &r, 8);
		}

		char b64[64] = {0};
		b64_encode(pub, CURVE25519_KEY_SIZE, (uint8_t *)b64);

		uint32_t ip = peer_ip(i);
		char cmd[512];
		snprintf(cmd, sizeof(cmd),
			"section:peer\npublic:%s\nallow:%u.%u.%u.%u/32\ninbound:0.0.0.0/0\noutbound:0.0.0.0/0\n",
			b64, ip >> 24, (ip >> 16) & 255U, (ip >> 8) & 255U, ip & 255U
		);
		chipvpn_config_command(&b->vpn, cmd);

		chipvpn_peer_t *peer = chipvpn_list_back(&b->vpn.device.peers);
		b->peers[i] = peer;

		/* responder handshake gives the peer a fresh index, which then becomes the current session */
		chipvpn_packet_auth_reply_t reply;
		if(chipvpn_noise_produce_reply(&b->vpn.device, peer, &reply) != CHIPVPN_NOISE_OK) {
			fprintf(stderr, "produce_reply failed\n");
			exit(1);
		}
		chipvpn_noise_derive_session(&peer->keyring, &peer->handshake, false);
		chipvpn_noise_promote_session(&peer->keyring);
	}
}

static void bench_cleanup(bench_t *b) {
	chipvpn_cleanup(&b->vpn);
	free(b->peers);
	free(b->pubkey);
	free(b->counter);
}

static void check(bool ok, const char *what) {
	if(!ok) {
		fprintf(stderr, "check failed: %s\n", what);
		exit(1);
	}
}

/* ns per call, looping in batches until TARGET_S has passed */
#define TIMED(result, ...) do { \
	size_t ops_ = 0; double t0_ = now_s(), t_; \
	do { for(int k_ = 0; k_ < BATCH; k_++) { __VA_ARGS__; } ops_ += BATCH; } while((t_ = now_s() - t0_) < TARGET_S); \
	(result) = t_ / (double)ops_ * 1e9; \
} while(0)

static double bench_session(bench_t *b) {
	double ns;
	TIMED(ns, {
		chipvpn_peer_t *p = b->peers[rnd() % b->n];
		chipvpn_noise_session_t *s = NULL;
		check(chipvpn_device_lookup_peer_by_session(&b->vpn.device, &s, p->keyring.curr.inbound.id) == p, "session");
	});
	return ns;
}

static double bench_address(bench_t *b) {
	double ns;
	TIMED(ns, {
		size_t i = rnd() % b->n;
		chipvpn_address_t a = { .type = CHIPVPN_ADDRESS_IPV4, .ipv4 = htonl(peer_ip(i)) };
		check(chipvpn_device_lookup_peer_by_address(&b->vpn.device, &a) == b->peers[i], "address");
	});
	return ns;
}

static double bench_pubkey(bench_t *b) {
	double ns;
	TIMED(ns, {
		size_t i = rnd() % b->n;
		check(chipvpn_device_lookup_peer_by_pubkey(&b->vpn.device, b->pubkey[i]) == b->peers[i], "pubkey");
	});
	return ns;
}

static double bench_index(bench_t *b) {
	double ns;
	TIMED(ns, {
		check(chipvpn_device_generate_index(&b->vpn.device) != 0, "index");
	});
	return ns;
}

#define ALIGN16(n) (((n) + 15U) & ~(size_t)15U)

static void drain(chipvpn_queue_t *q) {
	while(chipvpn_queue_pop_acquire(q)) {
		chipvpn_queue_pop_commit(q);
	}
}

static void build_ip(uint8_t *buf, size_t size, uint32_t src, uint32_t dst) {
	memset(buf, 0, size);
	ipv4_hdr_t *ip4 = (ipv4_hdr_t *)buf;
	ip4->version  = 4;
	ip4->ihl      = 5;
	ip4->ip_len   = htobe16((uint16_t)size);
	ip4->ip_ttl   = 64;
	ip4->ip_p     = 17;
	ip4->src_addr = htonl(src);
	ip4->dst_addr = htonl(dst);
}

/* encrypted data packet from peer i, as its remote end would send it */
static size_t build_data(bench_t *b, size_t i, uint8_t *buf, size_t size) {
	chipvpn_peer_t *p      = b->peers[i];
	uint64_t        c      = b->counter[i]++;
	size_t          padded = MIN(ALIGN16(size), (size_t)b->vpn.device.mtu);

	chipvpn_packet_data_t *h = (chipvpn_packet_data_t *)buf;
	memset(h, 0, sizeof(*h));
	h->type    = CHIPVPN_PACKET_DATA;
	h->session = htole32(p->keyring.curr.inbound.id);
	h->counter = htole64(c);

	build_ip(h->payload, padded, peer_ip(i), 0x0AFFFFFEu);
	((ipv4_hdr_t *)h->payload)->ip_len = htobe16((uint16_t)size);
	chipvpn_crypto_chacha20_poly1305_encrypt(p->keyring.curr.inbound.key, h->payload, padded, c, NULL, 0, h->payload + padded);

	return sizeof(*h) + padded + POLY1305_MAC_SIZE;
}

/* udp -> decrypt -> lookup -> allowed ip & firewall -> tun, through chipvpn_service() */
static double bench_inbound(bench_t *b, size_t size) {
	static uint8_t pkt[BATCH][QUEUE_ENTRY_SIZE];
	static size_t  len[BATCH];
	chipvpn_address_t from = { .type = CHIPVPN_ADDRESS_IPV4, .ipv4 = htonl(0xC0000201u), .port = 51820 };

	size_t ops  = 0;
	double busy = 0.0;
	while(busy < TARGET_S) {
		for(int k = 0; k < BATCH; k++) {
			len[k] = build_data(b, rnd() % b->n, pkt[k], size);
		}

		double t0 = now_s();
		for(int k = 0; k < BATCH; k++) {
			chipvpn_queue_push(&b->vpn.udp.rx_queue, pkt[k], len[k], &from);
			chipvpn_service(&b->vpn);
			check(chipvpn_queue_pop_acquire(&b->vpn.device.tx_queue) != NULL, "inbound delivered");
			drain(&b->vpn.device.tx_queue);
			drain(&b->vpn.udp.tx_queue);
		}
		busy += now_s() - t0;
		ops  += BATCH;
	}
	return busy / (double)ops * 1e9;
}

/* tun -> lookup -> firewall -> encrypt -> udp, through chipvpn_service() */
static double bench_outbound(bench_t *b, size_t size) {
	uint8_t pkt[QUEUE_ENTRY_SIZE];
	double ns;
	TIMED(ns, {
		build_ip(pkt, size, 0x0AFFFFFEu, peer_ip(rnd() % b->n));
		chipvpn_queue_push(&b->vpn.device.rx_queue, pkt, size, NULL);
		chipvpn_service(&b->vpn);
		check(chipvpn_queue_pop_acquire(&b->vpn.udp.tx_queue) != NULL, "outbound sent");
		drain(&b->vpn.udp.tx_queue);
	});
	return ns;
}

/* one pass of the 500 ms peer timer service over every peer */
static double bench_tick(bench_t *b) {
	double best = 1e30;
	for(int r = 0; r < 5; r++) {
		b->vpn.device.last_service = 0ULL;
		double t0 = now_s();
		chipvpn_device_service(&b->vpn.device, &b->vpn.udp, &b->vpn.ipc);
		double t = now_s() - t0;
		best = t < best ? t : best;
		drain(&b->vpn.udp.tx_queue);
	}
	return best * 1e3;
}

static double bench_curve25519(void) {
	uint8_t pub[32], priv[32] = {1}, base[32] = {9};
	double ns;
	TIMED(ns, {
		curve25519(pub, priv, base);
		priv[1] ^= pub[0];
	});
	return ns;
}

int main(int argc, char **argv) {
	static const size_t defaults[] = { 1, 100, 1000, 10000, 100000 };
	size_t counts[32];
	size_t nc = 0;

	for(int i = 1; i < argc && nc < 32; i++) {
		counts[nc++] = (size_t)strtoull(argv[i], NULL, 10);
	}
	if(nc == 0) {
		for(; nc < sizeof(defaults) / sizeof(defaults[0]); nc++) {
			counts[nc] = defaults[nc];
		}
	}

	setbuf(stdout, NULL);
	printf("sizeof(chipvpn_peer_t) = %zu bytes, curve25519 = %.1f us\n", sizeof(chipvpn_peer_t), bench_curve25519() / 1e3);
	printf("%8s %9s %9s %10s %10s %10s %10s %10s %10s %10s %10s %8s %9s\n",
		"peers", "setup_s", "B/peer", "session_ns", "addr_ns", "pubkey_ns", "genidx_ns",
		"in64_ns", "in1420_ns", "out64_ns", "out1420_ns", "tick_ms", "Mbps1420");

	for(size_t c = 0; c < nc; c++) {
		static bench_t b;
		long   rss0 = rss_kb();
		double t0   = now_s();
		bench_setup(&b, counts[c]);
		double setup = now_s() - t0;
		long   rss1  = rss_kb();

		double session = bench_session(&b);
		double address = bench_address(&b);
		double pubkey  = bench_pubkey(&b);
		double index   = bench_index(&b);
		double in64    = bench_inbound(&b, 64);
		double in1420  = bench_inbound(&b, 1420);
		double out64   = bench_outbound(&b, 64);
		double out1420 = bench_outbound(&b, 1420);
		double tick    = bench_tick(&b);

		/* forwarding 1420 byte packets half in, half out on one core */
		double mbps = 1420.0 * 8.0 / ((in1420 + out1420) / 2.0) * 1e3;

		printf("%8zu %9.2f %9.0f %10.0f %10.0f %10.0f %10.0f %10.0f %10.0f %10.0f %10.0f %8.2f %9.0f\n",
			counts[c], setup, (double)(rss1 - rss0) * 1024.0 / (double)counts[c],
			session, address, pubkey, index, in64, in1420, out64, out1420, tick, mbps);

		bench_cleanup(&b);
	}

	return 0;
}
