#define _DEFAULT_SOURCE
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <endian.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include "test.h"
#include "chipvpn.h"
#include "config.h"
#include "noise.h"
#include "peer.h"
#include "packet.h"
#include "base64.h"

/* Initialize a user-space chipvpn_t without requiring root or /dev/net/tun */
typedef struct {
	chipvpn_t vpn;
} userspace_node_t;

static void node_init(userspace_node_t *n) {
	memset(n, 0, sizeof(*n));
	chipvpn_update_tick();

	n->vpn.device.fd  = open("/dev/null", O_RDWR | O_CLOEXEC);
	n->vpn.device.mtu = 1420;
	TEST_ASSERT(n->vpn.device.fd >= 0);
	chipvpn_list_clear(&n->vpn.device.peers);
	TEST_ASSERT(chipvpn_queue_init(&n->vpn.device.tx_queue, 4));
	TEST_ASSERT(chipvpn_queue_init(&n->vpn.device.rx_queue, 4));
	TEST_ASSERT(chipvpn_ratelimit_init(&n->vpn.device.ratelimit));
	TEST_ASSERT(chipvpn_handshake_queue_init(&n->vpn.device.handshake_queue));

	TEST_ASSERT(chipvpn_udp_init(&n->vpn.udp));

	TEST_ASSERT(chipvpn_ipc_init(&n->vpn.ipc, NULL));
}

static void node_cleanup(userspace_node_t *n) {
	while(!chipvpn_list_empty(&n->vpn.device.peers)) {
		chipvpn_device_remove_peer(&n->vpn.device, (chipvpn_peer_t *)chipvpn_list_begin(&n->vpn.device.peers));
	}
	free(n->vpn.device.postup);
	free(n->vpn.device.postdown);
	chipvpn_queue_cleanup(&n->vpn.device.tx_queue);
	chipvpn_queue_cleanup(&n->vpn.device.rx_queue);
	chipvpn_ratelimit_cleanup(&n->vpn.device.ratelimit);
	chipvpn_handshake_queue_cleanup(&n->vpn.device.handshake_queue);
	close(n->vpn.device.fd);

	chipvpn_udp_cleanup(&n->vpn.udp);
	chipvpn_ipc_cleanup(&n->vpn.ipc);
}

/* One select() round over the ipc socket only */
static void ipc_pump(chipvpn_ipc_t *ipc) {
	fd_set rd, wd;
	FD_ZERO(&rd);
	FD_ZERO(&wd);
	int maxfd = 0;
	chipvpn_ipc_preselect(ipc, &rd, &wd, &maxfd);
	struct timeval tv = {.tv_sec = 0, .tv_usec = 50000};
	if(select(maxfd + 1, &rd, &wd, NULL, &tv) > 0) {
		chipvpn_ipc_postselect(ipc, &rd, &wd);
	}
}

/* Connect ipc to a loopback fake controller, returns the controller's end of the connection */
static int ipc_connect_controller(chipvpn_ipc_t *ipc) {
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(sa);
	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	TEST_ASSERT(lfd >= 0);
	TEST_ASSERT(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	TEST_ASSERT(listen(lfd, 1) == 0);
	TEST_ASSERT(getsockname(lfd, (struct sockaddr *)&sa, &len) == 0);

	chipvpn_address_t endpoint = {0};
	TEST_ASSERT(chipvpn_address_set_ip(&endpoint, "127.0.0.1"));
	endpoint.port = ntohs(sa.sin_port);
	TEST_ASSERT(chipvpn_ipc_init(ipc, &endpoint));
	for(int i = 0; i < 20 && ipc->state != CHIPVPN_IPC_CONNECTED; i++) {
		ipc_pump(ipc);
	}
	TEST_ASSERT(ipc->state == CHIPVPN_IPC_CONNECTED);

	int ctl = accept(lfd, NULL, NULL);
	TEST_ASSERT(ctl >= 0);
	close(lfd);

	/* never hang the test on a missing reply */
	struct timeval tv = {.tv_sec = 1};
	setsockopt(ctl, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	return ctl;
}

/* Move queued UDP datagrams from sender->udp.tx_queue to receiver->udp.rx_queue */
static size_t shuttle_udp(userspace_node_t *sender, userspace_node_t *receiver, const chipvpn_address_t *src_addr) {
	size_t moved = 0;
	while(chipvpn_queue_pop_acquire(&sender->vpn.udp.tx_queue) && chipvpn_queue_push_acquire(&receiver->vpn.udp.rx_queue)) {
		uint8_t buf[QUEUE_ENTRY_SIZE];
		chipvpn_address_t dst_addr = {0};
		size_t n = chipvpn_queue_pop(&sender->vpn.udp.tx_queue, buf, sizeof(buf), &dst_addr);
		chipvpn_queue_push(&receiver->vpn.udp.rx_queue, buf, n, (chipvpn_address_t *)src_addr);
		moved++;
	}
	return moved;
}

/* config lines and packet handlers wake a peer whenever one of its events comes forward, so no timer is late */
static void assert_timers_on_time(userspace_node_t *n) {
	for(chipvpn_list_node_t *p = chipvpn_list_begin(&n->vpn.device.peers); p != chipvpn_list_end(&n->vpn.device.peers); p = chipvpn_list_next(p)) {
		chipvpn_peer_t *peer = (chipvpn_peer_t *)p;
		TEST_ASSERT(LTEQ(peer->node_timer.at, chipvpn_peer_next_event(peer)));
	}
}

static size_t build_ipv4_pkt(uint8_t *buf, const char *src_ip, const char *dst_ip, const char *payload) {
	size_t plen  = strlen(payload);
	size_t total = sizeof(ipv4_hdr_t) + plen;
	memset(buf, 0, total);
	ipv4_hdr_t *ip4 = (ipv4_hdr_t *)buf;
	ip4->version = 4;
	ip4->ihl     = 5;
	ip4->ip_len  = htobe16((uint16_t)total);
	ip4->ip_ttl  = 64;
	ip4->ip_p    = 17;
	inet_pton(AF_INET, src_ip, &ip4->src_addr);
	inet_pton(AF_INET, dst_ip, &ip4->dst_addr);
	memcpy(buf + sizeof(ipv4_hdr_t), payload, plen);
	return total;
}

static size_t build_ipv6_pkt(uint8_t *buf, const char *src_ip, const char *dst_ip, const char *payload) {
	size_t plen  = strlen(payload);
	size_t total = sizeof(ipv6_hdr_t) + plen;
	memset(buf, 0, total);
	ipv6_hdr_t *ip6 = (ipv6_hdr_t *)buf;
	buf[0]           = 0x60;
	ip6->payload_len = htobe16((uint16_t)plen);
	ip6->next_header = 17;
	ip6->hop_limit   = 64;
	inet_pton(AF_INET6, src_ip, ip6->src_addr);
	inet_pton(AF_INET6, dst_ip, ip6->dst_addr);
	memcpy(buf + sizeof(ipv6_hdr_t), payload, plen);
	return total;
}

static void test_config_command_device_peer_and_remove(void) {
	userspace_node_t n;
	node_init(&n);

	uint8_t dev_priv[32], dev_pub[32], peer_priv[32], peer_pub[32], psk[32];
	TEST_ASSERT(chipvpn_noise_generate_keypair(dev_pub, dev_priv));
	TEST_ASSERT(chipvpn_noise_generate_keypair(peer_pub, peer_priv));
	memset(psk, 0x3C, sizeof(psk));

	char dev_priv_b64[64] = {0}, peer_pub_b64[64] = {0}, psk_b64[64] = {0};
	b64_encode(dev_priv, 32, (uint8_t *)dev_priv_b64);
	b64_encode(peer_pub, 32, (uint8_t *)peer_pub_b64);
	b64_encode(psk,      32, (uint8_t *)psk_b64);

	char cfg[1024];
	snprintf(cfg, sizeof(cfg),
		"section:device\n"
		"private:%s\n"
		"postup:true\n"
		"postdown:true\n"
		"section:peer\n"
		"ephemeral:1\n"
		"public:%s\n"
		"psk:%s\n"
		"address:[2001:db8::1]:51820\n"
		"allow:10.8.0.2/32\n"
		"allow:[fd00::2]/128\n"
		"inbound:0.0.0.0/0\n"
		"outbound:0.0.0.0/0\n",
		dev_priv_b64, peer_pub_b64, psk_b64
	);

	chipvpn_config_command(&n.vpn, cfg);
	TEST_ASSERT(memcmp(n.vpn.device.static_public, dev_pub, 32) == 0);
	TEST_ASSERT(chipvpn_list_size(&n.vpn.device.peers) == 1);

	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_pubkey(&n.vpn.device, peer_pub);
	TEST_ASSERT(peer != NULL);
	TEST_ASSERT(peer->type == PEER_EPHEMERAL);
	TEST_ASSERT(peer->config.endpoint.port == 51820);
	TEST_ASSERT(peer->config.allow_size == 2);
	TEST_ASSERT(memcmp(peer->config.psk, psk, 32) == 0);

	/* both allowed ips route to the peer once the config is loaded */
	chipvpn_address_t v4 = {0}, v6 = {0};
	TEST_ASSERT(chipvpn_address_set_ip(&v4, "10.8.0.2") && chipvpn_address_set_ip(&v6, "fd00::2"));
	TEST_ASSERT(chipvpn_device_lookup_peer_by_allowip(&n.vpn.device, &v4) == peer);
	TEST_ASSERT(chipvpn_device_lookup_peer_by_allowip(&n.vpn.device, &v6) == peer);

	/* remove:<pubkey> removes and frees the peer, and takes its allowed ips with it */
	snprintf(cfg, sizeof(cfg), "remove:%s\n", peer_pub_b64);
	chipvpn_config_command(&n.vpn, cfg);
	TEST_ASSERT(chipvpn_list_empty(&n.vpn.device.peers));
	TEST_ASSERT(n.vpn.device.peers_allow.root4 == NULL && n.vpn.device.peers_allow.root6 == NULL);

	node_cleanup(&n);
}

static void test_end_to_end_tunnel_ipv4_and_ipv6(void) {
	userspace_node_t client, server;
	node_init(&client);
	node_init(&server);

	uint8_t c_priv[32], c_pub[32], s_priv[32], s_pub[32];
	TEST_ASSERT(chipvpn_noise_generate_keypair(c_pub, c_priv));
	TEST_ASSERT(chipvpn_noise_generate_keypair(s_pub, s_priv));

	char c_priv_b64[64] = {0}, c_pub_b64[64] = {0};
	char s_priv_b64[64] = {0}, s_pub_b64[64] = {0};
	b64_encode(c_priv, 32, (uint8_t *)c_priv_b64);
	b64_encode(c_pub,  32, (uint8_t *)c_pub_b64);
	b64_encode(s_priv, 32, (uint8_t *)s_priv_b64);
	b64_encode(s_pub,  32, (uint8_t *)s_pub_b64);

	char cfg[1024];
	snprintf(cfg, sizeof(cfg),
		"section:device\nprivate:%s\n"
		"section:peer\npublic:%s\naddress:127.0.0.1:51820\n"
		"allow:10.8.0.1/32\nallow:[fd00::1]/128\n"
		"inbound:0.0.0.0/0\ninbound:[::]/0\noutbound:0.0.0.0/0\noutbound:[::]/0\n",
		c_priv_b64, s_pub_b64
	);
	chipvpn_config_command(&client.vpn, cfg);

	snprintf(cfg, sizeof(cfg),
		"section:device\nprivate:%s\n"
		"section:peer\npublic:%s\n"
		"allow:10.8.0.2/32\nallow:[fd00::2]/128\n"
		"inbound:0.0.0.0/0\ninbound:[::]/0\noutbound:0.0.0.0/0\noutbound:[::]/0\n",
		s_priv_b64, c_pub_b64
	);
	chipvpn_config_command(&server.vpn, cfg);
	assert_timers_on_time(&client);
	assert_timers_on_time(&server);

	chipvpn_address_t c_addr = {0}, s_addr = {0};
	chipvpn_address_set_ip(&c_addr, "127.0.0.1"); c_addr.port = 40001;
	chipvpn_address_set_ip(&s_addr, "127.0.0.1"); s_addr.port = 51820;

	/* 1. Client initiates connect -> Server replies AUTH_REPLY -> Client promotes & sends keepalive -> Server promotes */
	chipvpn_peer_t *p_on_c = (chipvpn_peer_t *)chipvpn_list_front(&client.vpn.device.peers);
	chipvpn_peer_t *p_on_s = (chipvpn_peer_t *)chipvpn_list_front(&server.vpn.device.peers);
	TEST_ASSERT(chipvpn_peer_send_auth(p_on_c, &client.vpn.device, &client.vpn.udp, &s_addr));
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);

	chipvpn_service(&server.vpn);
	TEST_ASSERT(shuttle_udp(&server, &client, &s_addr) == 1);

	chipvpn_service(&client.vpn);
	TEST_ASSERT(chipvpn_noise_session_active(&p_on_c->keyring.curr));
	/* confirming keepalive queued by client */
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);

	chipvpn_service(&server.vpn);
	TEST_ASSERT(chipvpn_noise_session_active(&p_on_s->keyring.curr));
	TEST_ASSERT(!p_on_c->cookie.has_mac1);
	TEST_ASSERT(p_on_s->cookie.has_mac1);
	assert_timers_on_time(&client);
	assert_timers_on_time(&server);

	/* 2. Tunnel IPv4 packet client -> server */
	uint8_t ip_in[128], ip_out[128];
	size_t v4_len = build_ipv4_pkt(ip_in, "10.8.0.2", "10.8.0.1", "hello-ipv4-tunnel");
	chipvpn_queue_push(&client.vpn.device.rx_queue, ip_in, v4_len, NULL);
	chipvpn_service(&client.vpn);
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);
	chipvpn_service(&server.vpn);

	size_t got = chipvpn_queue_pop(&server.vpn.device.tx_queue, ip_out, sizeof(ip_out), NULL);
	TEST_ASSERT(got == v4_len);
	TEST_ASSERT(memcmp(ip_in, ip_out, v4_len) == 0);
	TEST_ASSERT(p_on_c->tx == v4_len && p_on_s->rx == v4_len);
	assert_timers_on_time(&client);
	assert_timers_on_time(&server);

	/* 3. Tunnel IPv6 packet server -> client */
	size_t v6_len = build_ipv6_pkt(ip_in, "fd00::1", "fd00::2", "hello-ipv6-return-path");
	chipvpn_queue_push(&server.vpn.device.rx_queue, ip_in, v6_len, NULL);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(shuttle_udp(&server, &client, &s_addr) == 1);
	chipvpn_service(&client.vpn);

	got = chipvpn_queue_pop(&client.vpn.device.tx_queue, ip_out, sizeof(ip_out), NULL);
	TEST_ASSERT(got == v6_len);
	TEST_ASSERT(memcmp(ip_in, ip_out, v6_len) == 0);
	assert_timers_on_time(&client);
	assert_timers_on_time(&server);

	node_cleanup(&client);
	node_cleanup(&server);
}

static void test_peer_timers_follow_the_packets(void) {
	userspace_node_t client, server;
	node_init(&client);
	node_init(&server);

	uint8_t c_priv[32], c_pub[32], s_priv[32], s_pub[32];
	TEST_ASSERT(chipvpn_noise_generate_keypair(c_pub, c_priv));
	TEST_ASSERT(chipvpn_noise_generate_keypair(s_pub, s_priv));

	char c_priv_b64[64] = {0}, c_pub_b64[64] = {0};
	char s_priv_b64[64] = {0}, s_pub_b64[64] = {0};
	b64_encode(c_priv, 32, (uint8_t *)c_priv_b64);
	b64_encode(c_pub,  32, (uint8_t *)c_pub_b64);
	b64_encode(s_priv, 32, (uint8_t *)s_priv_b64);
	b64_encode(s_pub,  32, (uint8_t *)s_pub_b64);

	char cfg[1024];
	snprintf(cfg, sizeof(cfg),
		"section:device\nprivate:%s\n"
		"section:peer\npublic:%s\naddress:127.0.0.1:51820\nkeepalive:1\n"
		"allow:10.8.0.1/32\ninbound:0.0.0.0/0\noutbound:0.0.0.0/0\n",
		c_priv_b64, s_pub_b64
	);
	chipvpn_config_command(&client.vpn, cfg);

	snprintf(cfg, sizeof(cfg),
		"section:device\nprivate:%s\n"
		"section:peer\npublic:%s\n"
		"allow:10.8.0.2/32\ninbound:0.0.0.0/0\noutbound:0.0.0.0/0\n",
		s_priv_b64, c_pub_b64
	);
	chipvpn_config_command(&server.vpn, cfg);

	chipvpn_address_t c_addr = {0}, s_addr = {0};
	chipvpn_address_set_ip(&c_addr, "127.0.0.1"); c_addr.port = 40001;
	chipvpn_address_set_ip(&s_addr, "127.0.0.1"); s_addr.port = 51820;

	/* address: made the client an initiator, its timer sends the first handshake */
	chipvpn_service(&client.vpn);
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);

	/* the server's new session can run out, before it had nothing to wait for */
	chipvpn_service(&server.vpn);
	assert_timers_on_time(&server);
	TEST_ASSERT(shuttle_udp(&server, &client, &s_addr) == 1);

	/* the client's session is current, keepalive:1 comes before its next handshake retry */
	chipvpn_service(&client.vpn);
	assert_timers_on_time(&client);
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);
	chipvpn_service(&server.vpn);
	assert_timers_on_time(&server);

	/* the server sends first, it now waits CHIPVPN_KEEPALIVE_TIMEOUT + CHIPVPN_REKEY_TIMEOUT for an answer */
	uint8_t ip[128];
	size_t  len = build_ipv4_pkt(ip, "10.8.0.1", "10.8.0.2", "server-first");
	chipvpn_queue_push(&server.vpn.device.rx_queue, ip, len, NULL);
	chipvpn_service(&server.vpn);
	assert_timers_on_time(&server);
	TEST_ASSERT(shuttle_udp(&server, &client, &s_addr) == 1);

	/* the client owes the server a keepalive */
	chipvpn_service(&client.vpn);
	assert_timers_on_time(&client);

	/* a keepalive: line for a peer with a current session */
	chipvpn_config_command(&server.vpn, "keepalive:1\n");
	assert_timers_on_time(&server);

	node_cleanup(&client);
	node_cleanup(&server);
}

static void test_poll_timeout_follows_the_peer_timers(void) {
	userspace_node_t n;
	node_init(&n);

	/* no peer, or one with nothing armed: select() sleeps as long as it may */
	TEST_ASSERT(chipvpn_timeout(&n.vpn, 200) == 200);
	chipvpn_config_command(&n.vpn, "section:peer\n");
	TEST_ASSERT(chipvpn_timeout(&n.vpn, 200) == 200);

	/* it wakes for the next peer timer, the clock is real so allow for some time to pass */
	chipvpn_peer_t *peer = (chipvpn_peer_t *)chipvpn_list_front(&n.vpn.device.peers);
	chipvpn_timer_update(&n.vpn.device.peers_timer, &peer->node_timer, chipvpn_update_tick() + 150ULL);
	uint64_t timeout = chipvpn_timeout(&n.vpn, 200);
	TEST_ASSERT(timeout > 100 && timeout <= 150);

	/* an endpoint makes a handshake due now, so it doesn't sleep at all */
	chipvpn_config_command(&n.vpn, "address:127.0.0.1:51820\n");
	TEST_ASSERT(chipvpn_timeout(&n.vpn, 200) == 0);

	/* unless the udp tx queue is full: it then waits for the socket instead of spinning */
	while(chipvpn_queue_push_acquire(&n.vpn.udp.tx_queue)) {
		chipvpn_queue_push_commit(&n.vpn.udp.tx_queue);
	}
	TEST_ASSERT(chipvpn_timeout(&n.vpn, 200) == 200);

	node_cleanup(&n);
}

static void test_tunnel_allowedips_and_firewall_drops(void) {
	userspace_node_t client, server;
	node_init(&client);
	node_init(&server);

	uint8_t c_priv[32], c_pub[32], s_priv[32], s_pub[32];
	TEST_ASSERT(chipvpn_noise_generate_keypair(c_pub, c_priv));
	TEST_ASSERT(chipvpn_noise_generate_keypair(s_pub, s_priv));

	char c_priv_b64[64] = {0}, c_pub_b64[64] = {0};
	char s_priv_b64[64] = {0}, s_pub_b64[64] = {0};
	b64_encode(c_priv, 32, (uint8_t *)c_priv_b64);
	b64_encode(c_pub,  32, (uint8_t *)c_pub_b64);
	b64_encode(s_priv, 32, (uint8_t *)s_priv_b64);
	b64_encode(s_pub,  32, (uint8_t *)s_pub_b64);

	/* Server only allows inner src 10.8.0.2/32 and inbound dst 10.8.0.1/32 */
	char cfg[1024];
	snprintf(cfg, sizeof(cfg),
		"section:device\nprivate:%s\n"
		"section:peer\npublic:%s\naddress:127.0.0.1:51820\n"
		"allow:0.0.0.0/0\ninbound:0.0.0.0/0\noutbound:10.8.0.0/24\n",
		c_priv_b64, s_pub_b64
	);
	chipvpn_config_command(&client.vpn, cfg);

	snprintf(cfg, sizeof(cfg),
		"section:device\nprivate:%s\n"
		"section:peer\npublic:%s\n"
		"allow:10.8.0.2/32\ninbound:10.8.0.1/32\noutbound:0.0.0.0/0\n",
		s_priv_b64, c_pub_b64
	);
	chipvpn_config_command(&server.vpn, cfg);

	chipvpn_address_t c_addr = {0}, s_addr = {0};
	chipvpn_address_set_ip(&c_addr, "127.0.0.1"); c_addr.port = 40002;
	chipvpn_address_set_ip(&s_addr, "127.0.0.1"); s_addr.port = 51820;

	chipvpn_peer_t *p_on_c = (chipvpn_peer_t *)chipvpn_list_front(&client.vpn.device.peers);
	TEST_ASSERT(chipvpn_peer_send_auth(p_on_c, &client.vpn.device, &client.vpn.udp, &s_addr));
	shuttle_udp(&client, &server, &c_addr);
	chipvpn_service(&server.vpn);
	shuttle_udp(&server, &client, &s_addr);
	chipvpn_service(&client.vpn);
	shuttle_udp(&client, &server, &c_addr);
	chipvpn_service(&server.vpn);

	uint8_t pkt[128];
	/* 1. Outbound firewall drop on client (src 192.168.1.5 not in 10.8.0.0/24) */
	size_t len = build_ipv4_pkt(pkt, "192.168.1.5", "10.8.0.1", "blocked-outbound");
	chipvpn_queue_push(&client.vpn.device.rx_queue, pkt, len, NULL);
	chipvpn_service(&client.vpn);
	TEST_ASSERT(chipvpn_queue_pop_acquire(&client.vpn.udp.tx_queue) == NULL);

	/* 2. Cryptokey routing AllowedIPs drop on server (spoofed inner src 10.8.0.99 != 10.8.0.2/32) */
	len = build_ipv4_pkt(pkt, "10.8.0.99", "10.8.0.1", "spoofed-src");
	chipvpn_queue_push(&client.vpn.device.rx_queue, pkt, len, NULL);
	chipvpn_service(&client.vpn);
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(chipvpn_queue_pop_acquire(&server.vpn.device.tx_queue) == NULL);

	/* 3. Inbound firewall drop on server (dst 8.8.8.8 != 10.8.0.1/32) */
	len = build_ipv4_pkt(pkt, "10.8.0.2", "8.8.8.8", "blocked-inbound-dst");
	chipvpn_queue_push(&client.vpn.device.rx_queue, pkt, len, NULL);
	chipvpn_service(&client.vpn);
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(chipvpn_queue_pop_acquire(&server.vpn.device.tx_queue) == NULL);

	node_cleanup(&client);
	node_cleanup(&server);
}

static void test_endpoint_roaming_and_tamper_protection(void) {
	userspace_node_t client, server;
	node_init(&client);
	node_init(&server);

	uint8_t c_priv[32], c_pub[32], s_priv[32], s_pub[32];
	TEST_ASSERT(chipvpn_noise_generate_keypair(c_pub, c_priv));
	TEST_ASSERT(chipvpn_noise_generate_keypair(s_pub, s_priv));

	char c_priv_b64[64] = {0}, c_pub_b64[64] = {0};
	char s_priv_b64[64] = {0}, s_pub_b64[64] = {0};
	b64_encode(c_priv, 32, (uint8_t *)c_priv_b64);
	b64_encode(c_pub,  32, (uint8_t *)c_pub_b64);
	b64_encode(s_priv, 32, (uint8_t *)s_priv_b64);
	b64_encode(s_pub,  32, (uint8_t *)s_pub_b64);

	char cfg[1024];
	snprintf(cfg, sizeof(cfg),
		"section:device\nprivate:%s\n"
		"section:peer\npublic:%s\naddress:127.0.0.1:51820\n"
		"allow:0.0.0.0/0\ninbound:0.0.0.0/0\noutbound:0.0.0.0/0\n",
		c_priv_b64, s_pub_b64
	);
	chipvpn_config_command(&client.vpn, cfg);

	snprintf(cfg, sizeof(cfg),
		"section:device\nprivate:%s\n"
		"section:peer\npublic:%s\n"
		"allow:10.8.0.2/32\ninbound:0.0.0.0/0\noutbound:0.0.0.0/0\n",
		s_priv_b64, c_pub_b64
	);
	chipvpn_config_command(&server.vpn, cfg);

	chipvpn_address_t c_addr = {0}, roamed_addr = {0}, attacker_addr = {0}, s_addr = {0};
	chipvpn_address_set_ip(&c_addr, "127.0.0.1");        c_addr.port        = 41000;
	chipvpn_address_set_ip(&roamed_addr, "127.0.0.1");   roamed_addr.port   = 42000;
	chipvpn_address_set_ip(&attacker_addr, "127.0.0.1"); attacker_addr.port = 65000;
	chipvpn_address_set_ip(&s_addr, "127.0.0.1");        s_addr.port        = 51820;

	chipvpn_peer_t *p_on_c = (chipvpn_peer_t *)chipvpn_list_front(&client.vpn.device.peers);
	chipvpn_peer_t *p_on_s = (chipvpn_peer_t *)chipvpn_list_front(&server.vpn.device.peers);
	TEST_ASSERT(chipvpn_peer_send_auth(p_on_c, &client.vpn.device, &client.vpn.udp, &s_addr));
	shuttle_udp(&client, &server, &c_addr);
	chipvpn_service(&server.vpn);
	shuttle_udp(&server, &client, &s_addr);
	chipvpn_service(&client.vpn);
	shuttle_udp(&client, &server, &c_addr);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(p_on_s->address.port == 41000);

	/* Tampered packet from attacker_addr must NOT update peer->address */
	uint8_t pkt[128];
	size_t len = build_ipv4_pkt(pkt, "10.8.0.2", "10.8.0.1", "roam-check");
	chipvpn_queue_push(&client.vpn.device.rx_queue, pkt, len, NULL);
	chipvpn_service(&client.vpn);

	uint8_t wire[QUEUE_ENTRY_SIZE];
	size_t wire_len = chipvpn_queue_pop(&client.vpn.udp.tx_queue, wire, sizeof(wire), NULL);
	wire[wire_len - 1] ^= 0xFF; /* corrupt Poly1305 tag */
	chipvpn_queue_push(&server.vpn.udp.rx_queue, wire, wire_len, &attacker_addr);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(p_on_s->address.port == 41000);

	/* Valid packet from roamed_addr updates peer->address seamlessly */
	wire[wire_len - 1] ^= 0xFF;
	chipvpn_queue_push(&server.vpn.udp.rx_queue, wire, wire_len, &roamed_addr);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(p_on_s->address.port == 42000);

	node_cleanup(&client);
	node_cleanup(&server);
}

static void test_dynamic_ipc_auth_and_replay(void) {
	userspace_node_t client, server;
	node_init(&client);
	node_init(&server);

	uint8_t c_priv[32], c_pub[32], s_priv[32], s_pub[32];
	TEST_ASSERT(chipvpn_noise_generate_keypair(c_pub, c_priv));
	TEST_ASSERT(chipvpn_noise_generate_keypair(s_pub, s_priv));

	char c_priv_b64[64] = {0}, c_pub_b64[64] = {0};
	char s_priv_b64[64] = {0}, s_pub_b64[64] = {0};
	b64_encode(c_priv, 32, (uint8_t *)c_priv_b64);
	b64_encode(c_pub,  32, (uint8_t *)c_pub_b64);
	b64_encode(s_priv, 32, (uint8_t *)s_priv_b64);
	b64_encode(s_pub,  32, (uint8_t *)s_pub_b64);

	char cfg[512];
	snprintf(cfg, sizeof(cfg),
		"section:device\nprivate:%s\n"
		"section:peer\npublic:%s\naddress:127.0.0.1:51820\n"
		"allow:0.0.0.0/0\ninbound:0.0.0.0/0\noutbound:0.0.0.0/0\n",
		c_priv_b64, s_pub_b64
	);
	chipvpn_config_command(&client.vpn, cfg);

	/* Server initially has NO peers configured */
	snprintf(cfg, sizeof(cfg), "section:device\nprivate:%s\n", s_priv_b64);
	chipvpn_config_command(&server.vpn, cfg);
	TEST_ASSERT(chipvpn_list_empty(&server.vpn.device.peers));

	chipvpn_address_t c_addr = {0}, s_addr = {0};
	chipvpn_address_set_ip(&c_addr, "127.0.0.1"); c_addr.port = 43000;
	chipvpn_address_set_ip(&s_addr, "127.0.0.1"); s_addr.port = 51820;

	int ctl = ipc_connect_controller(&server.vpn.ipc);

	/* Unknown client sends AUTH -> server emits AUTH <pubkey> <replay> on IPC */
	chipvpn_peer_t *p_on_c = (chipvpn_peer_t *)chipvpn_list_front(&client.vpn.device.peers);
	TEST_ASSERT(chipvpn_peer_send_auth(p_on_c, &client.vpn.device, &client.vpn.udp, &s_addr));
	shuttle_udp(&client, &server, &c_addr);
	chipvpn_service(&server.vpn);

	ipc_pump(&server.vpn.ipc);

	char ipc_msg[1024] = {0};
	TEST_ASSERT(read(ctl, ipc_msg, sizeof(ipc_msg) - 1) > 0);

	const char *auth_line = strstr(ipc_msg, "auth ");
	TEST_ASSERT(auth_line != NULL);

	char got_pub[128] = {0}, got_replay[512] = {0}, got_address[128] = {0};
	int got_port = 0;
	TEST_ASSERT(sscanf(auth_line, "auth %127s %511s %127s %u", got_pub, got_replay, got_address, &got_port) == 4);

	TEST_ASSERT(strcmp(got_pub, c_pub_b64) == 0);

	/* Auth controller provisions peer + replays AUTH via IPC rx_queue */
	char reply_cmd[1024];
	snprintf(reply_cmd, sizeof(reply_cmd),
		"section:peer\n"
		"ephemeral:1\n"
		"public:%s\n"
		"allow:10.8.0.2/32\n"
		"inbound:0.0.0.0/0\n"
		"outbound:0.0.0.0/0\n"
		"replay:%s\n",
		got_pub, got_replay
	);
	TEST_ASSERT(write(ctl, reply_cmd, strlen(reply_cmd)) == (ssize_t)strlen(reply_cmd));
	ipc_pump(&server.vpn.ipc);

	/* Service processes IPC config, replays AUTH into udp.rx_queue, and sends AUTH_REPLY */
	chipvpn_service(&server.vpn);
	TEST_ASSERT(chipvpn_list_size(&server.vpn.device.peers) == 1);
	TEST_ASSERT(shuttle_udp(&server, &client, &s_addr) == 1);

	chipvpn_service(&client.vpn);
	TEST_ASSERT(chipvpn_noise_session_active(&p_on_c->keyring.curr));

	/* one OK per command line, 7 lines were sent */
	ipc_pump(&server.vpn.ipc);
	char ok[64] = {0};
	TEST_ASSERT(read(ctl, ok, sizeof(ok) - 1) > 0);
	TEST_ASSERT(strcmp(ok, "OK\nOK\nOK\nOK\nOK\nOK\nOK\n") == 0);

	/* the server's session is still waiting for the client's first packet, so the peer is not confirmed yet */
	chipvpn_peer_t *ephemeral = (chipvpn_peer_t *)chipvpn_list_front(&server.vpn.device.peers);
	ephemeral->last_ipc_tx -= CHIPVPN_IPC_INTERVAL;
	chipvpn_device_wake_peer(&server.vpn.device, ephemeral); /* the timer was set by hand */
	chipvpn_service(&server.vpn);
	TEST_ASSERT(server.vpn.ipc.tx.w == server.vpn.ipc.tx.r);

	/* the client's confirming keepalive makes the session current on the server */
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(chipvpn_noise_session_active(&ephemeral->keyring.curr));

	/* the daemon asks the ipc server to confirm the peer in use */
	chipvpn_service(&server.vpn);
	ipc_pump(&server.vpn.ipc);

	char check[128] = {0}, expect[128];
	snprintf(expect, sizeof(expect), "valid %s 0 0\n", got_pub);
	TEST_ASSERT(read(ctl, check, sizeof(check) - 1) > 0);
	TEST_ASSERT(strcmp(check, expect) == 0);

	/* no second CHECK before CHIPVPN_IPC_INTERVAL */
	chipvpn_service(&server.vpn);
	TEST_ASSERT(server.vpn.ipc.tx.w == server.vpn.ipc.tx.r);

	/* valid:<key> renews the confirmation */
	char valid[128];
	snprintf(valid, sizeof(valid), "valid:%s\n", got_pub);
	ephemeral->last_ipc_rx -= CHIPVPN_EPHEMERAL_EXPIRY - 1000ULL;
	TEST_ASSERT(write(ctl, valid, strlen(valid)) == (ssize_t)strlen(valid));
	ipc_pump(&server.vpn.ipc);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(ephemeral->last_ipc_rx == chipvpn_get_tick());

	/* no confirmation for CHIPVPN_EPHEMERAL_EXPIRY removes the peer, even with an active session */
	ephemeral->last_ipc_rx -= CHIPVPN_EPHEMERAL_EXPIRY;
	chipvpn_device_wake_peer(&server.vpn.device, ephemeral);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(chipvpn_list_empty(&server.vpn.device.peers));

	close(ctl);
	node_cleanup(&client);
	node_cleanup(&server);
}

/* Fresh public key, raw and base64 */
static void new_key(uint8_t *pub, char *b64) {
	uint8_t priv[32];
	TEST_ASSERT(chipvpn_noise_generate_keypair(pub, priv));
	memset(b64, 0, 64);
	b64_encode(pub, 32, (uint8_t *)b64);
}

static void test_ephemeral_peer_expiry(void) {
	userspace_node_t n;
	node_init(&n);

	uint8_t perm_pub[32], ephem_pub[32];
	char perm_b64[64], ephem_b64[64], cmd[512];
	new_key(perm_pub, perm_b64);
	new_key(ephem_pub, ephem_b64);
	snprintf(cmd, sizeof(cmd), "section:peer\npublic:%s\nsection:peer\nephemeral:1\npublic:%s\n", perm_b64, ephem_b64);
	chipvpn_config_command(&n.vpn, cmd);
	TEST_ASSERT(chipvpn_list_size(&n.vpn.device.peers) == 2);
	assert_timers_on_time(&n);

	/* both peers were last confirmed one second short of CHIPVPN_EPHEMERAL_EXPIRY ago: nothing is removed */
	for(chipvpn_list_node_t *p = chipvpn_list_begin(&n.vpn.device.peers); p != chipvpn_list_end(&n.vpn.device.peers); p = chipvpn_list_next(p)) {
		((chipvpn_peer_t *)p)->last_ipc_rx -= CHIPVPN_EPHEMERAL_EXPIRY - 1000ULL;
		chipvpn_device_wake_peer(&n.vpn.device, (chipvpn_peer_t *)p); /* the timer was set by hand */
	}
	chipvpn_service(&n.vpn);
	TEST_ASSERT(chipvpn_list_size(&n.vpn.device.peers) == 2);

	/* once CHIPVPN_EPHEMERAL_EXPIRY has passed, only the ephemeral peer is removed */
	for(chipvpn_list_node_t *p = chipvpn_list_begin(&n.vpn.device.peers); p != chipvpn_list_end(&n.vpn.device.peers); p = chipvpn_list_next(p)) {
		((chipvpn_peer_t *)p)->last_ipc_rx -= 1000ULL;
		chipvpn_device_wake_peer(&n.vpn.device, (chipvpn_peer_t *)p);
	}
	chipvpn_service(&n.vpn);
	TEST_ASSERT(chipvpn_device_lookup_peer_by_pubkey(&n.vpn.device, perm_pub) != NULL);
	TEST_ASSERT(chipvpn_device_lookup_peer_by_pubkey(&n.vpn.device, ephem_pub) == NULL);

	node_cleanup(&n);
}

static void test_ipc_key_commands(void) {
	userspace_node_t n;
	node_init(&n);

	uint8_t gone_pub[32], peer_pub[32];
	char gone_b64[64], peer_b64[64], cmd[512];
	new_key(gone_pub, gone_b64);
	new_key(peer_pub, peer_b64);

	/* valid: and remove: for a peer that is not there are skipped, and the lines after them still apply */
	snprintf(cmd, sizeof(cmd), "valid:%s\nremove:%s\nsection:peer\nephemeral:1\npublic:%s\n", gone_b64, gone_b64, peer_b64);
	chipvpn_config_command(&n.vpn, cmd);
	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_pubkey(&n.vpn.device, peer_pub);
	TEST_ASSERT(peer != NULL);

	/* valid:<key> renews the peer's confirmation */
	peer->last_ipc_rx = 0ULL;
	snprintf(cmd, sizeof(cmd), "valid:%s\n", peer_b64);
	chipvpn_config_command(&n.vpn, cmd);
	TEST_ASSERT(peer->last_ipc_rx == chipvpn_get_tick());

	/* a key longer than 44 characters is rejected before it is decoded (ASan reports an overflow otherwise) */
	char value[300];
	memset(value, 'A', sizeof(value) - 1);
	value[sizeof(value) - 1] = '\0';
	snprintf(cmd, sizeof(cmd), "valid:%s\n", value);
	chipvpn_config_command(&n.vpn, cmd);
	snprintf(cmd, sizeof(cmd), "remove:%s\n", value);
	chipvpn_config_command(&n.vpn, cmd);
	TEST_ASSERT(chipvpn_list_size(&n.vpn.device.peers) == 1);

	/* remove:<key> removes the peer */
	snprintf(cmd, sizeof(cmd), "remove:%s\n", peer_b64);
	chipvpn_config_command(&n.vpn, cmd);
	TEST_ASSERT(chipvpn_list_empty(&n.vpn.device.peers));

	node_cleanup(&n);
}

static void test_config_lines_take_effect_as_they_arrive(void) {
	userspace_node_t n;
	node_init(&n);

	uint8_t pub[32];
	char pub_b64[64], line[128];
	new_key(pub, pub_b64);

	chipvpn_address_t inside = {0};
	TEST_ASSERT(chipvpn_address_set_ip(&inside, "10.9.1.1"));

	/* the ipc server sends one line per command, and allow: may come before public: as in config.txt */
	chipvpn_config_command(&n.vpn, "section:peer\n");
	chipvpn_config_command(&n.vpn, "allow:10.9.0.0/16\n");
	chipvpn_peer_t *peer = (chipvpn_peer_t *)chipvpn_list_begin(&n.vpn.device.peers);
	TEST_ASSERT(chipvpn_device_lookup_peer_by_allowip(&n.vpn.device, &inside) == peer);

	snprintf(line, sizeof(line), "public:%s\n", pub_b64);
	chipvpn_config_command(&n.vpn, line);
	TEST_ASSERT(chipvpn_device_lookup_peer_by_pubkey(&n.vpn.device, pub) == peer);

	/* valid: and remove: find the peer by its key */
	peer->last_ipc_rx = 0ULL;
	snprintf(line, sizeof(line), "valid:%s\n", pub_b64);
	chipvpn_config_command(&n.vpn, line);
	TEST_ASSERT(peer->last_ipc_rx == chipvpn_get_tick());

	snprintf(line, sizeof(line), "remove:%s\n", pub_b64);
	chipvpn_config_command(&n.vpn, line);
	TEST_ASSERT(chipvpn_list_empty(&n.vpn.device.peers));
	TEST_ASSERT(chipvpn_device_lookup_peer_by_allowip(&n.vpn.device, &inside) == NULL);

	/* peer lines that arrive once the last peer is gone have no peer to go to and change nothing */
	static chipvpn_t before;
	memcpy(&before, &n.vpn, sizeof(before));
	chipvpn_config_command(&n.vpn, "keepalive:25\n");
	chipvpn_config_command(&n.vpn, "allow:10.9.0.0/16\n");
	TEST_ASSERT(memcmp(&before, &n.vpn, sizeof(before)) == 0);

	node_cleanup(&n);
}

static void test_real_udp_and_ipc_sockets(void) {
	chipvpn_udp_t u1 = {0}, u2 = {0};
	TEST_ASSERT(chipvpn_udp_init(&u1));
	TEST_ASSERT(chipvpn_udp_init(&u2));

	chipvpn_address_t bind_addr = {0};
	TEST_ASSERT(chipvpn_address_set_ip(&bind_addr, "127.0.0.1"));
	bind_addr.port = 0;
	TEST_ASSERT(chipvpn_udp_bind(&u1, &bind_addr));
	TEST_ASSERT(chipvpn_udp_bind(&u2, &bind_addr));

	/* query kernel-assigned ephemeral port of u2 */
	struct sockaddr_storage ss = {0};
	socklen_t slen = sizeof(ss);
	TEST_ASSERT(getsockname(u2.fd, (struct sockaddr *)&ss, &slen) == 0);
	uint16_t u2_port = (u2.family == AF_INET6)
		? ntohs(((struct sockaddr_in6 *)&ss)->sin6_port)
		: ntohs(((struct sockaddr_in *)&ss)->sin_port);
	TEST_ASSERT(u2_port > 0);

	chipvpn_address_t dst = {0};
	chipvpn_address_set_ip(&dst, "127.0.0.1");
	dst.port = u2_port;

	static const char payload[] = "loopback-udp-datagram";
	TEST_ASSERT(chipvpn_queue_push(&u1.tx_queue, (void *)payload, sizeof(payload), &dst) == sizeof(payload));

	/* flush u1 -> kernel -> u2 via select + preselect/postselect */
	for(int step = 0; step < 4; step++) {
		fd_set rd, wd;
		FD_ZERO(&rd);
		FD_ZERO(&wd);
		int m1 = 0, m2 = 0;
		chipvpn_udp_preselect(&u1, &rd, &wd, &m1);
		chipvpn_udp_preselect(&u2, &rd, &wd, &m2);
		struct timeval tv = {.tv_sec = 0, .tv_usec = 50000};
		if(select(MAX(m1, m2) + 1, &rd, &wd, NULL, &tv) > 0) {
			chipvpn_udp_postselect(&u1, &rd, &wd);
			chipvpn_udp_postselect(&u2, &rd, &wd);
		}
	}

	char rx_buf[64] = {0};
	chipvpn_address_t rx_src = {0};
	TEST_ASSERT(chipvpn_queue_pop(&u2.rx_queue, rx_buf, sizeof(rx_buf), &rx_src) == sizeof(payload));
	TEST_ASSERT(strcmp(rx_buf, payload) == 0);

	chipvpn_udp_cleanup(&u1);
	chipvpn_udp_cleanup(&u2);

	/* IPC loopback TCP roundtrip, both directions */
	chipvpn_ipc_t ipc;
	int ctl = ipc_connect_controller(&ipc);

	TEST_ASSERT(chipvpn_ipc_printf(&ipc, "HELLO %d", 42));
	ipc_pump(&ipc);

	char peer_read[64] = {0};
	TEST_ASSERT(read(ctl, peer_read, sizeof(peer_read) - 1) > 0);
	TEST_ASSERT(strcmp(peer_read, "HELLO 42\n") == 0);

	TEST_ASSERT(write(ctl, "PING 1\nPI", 9) == 9);
	ipc_pump(&ipc);

	char line[CHIPVPN_IPC_BUFFER_SIZE];
	TEST_ASSERT(chipvpn_ipc_readline(&ipc, line, sizeof(line)));
	TEST_ASSERT(strcmp(line, "PING 1") == 0);
	TEST_ASSERT(!chipvpn_ipc_readline(&ipc, line, sizeof(line)));

	chipvpn_ipc_cleanup(&ipc);
	close(ctl);
}

/* pops everything a node queued to send, counting the packets of one type */
static size_t drain_udp(userspace_node_t *n, uint8_t type, size_t *of_type) {
	size_t total = 0;
	uint8_t buf[QUEUE_ENTRY_SIZE];
	*of_type = 0;
	while(chipvpn_queue_pop_acquire(&n->vpn.udp.tx_queue)) {
		if(chipvpn_queue_pop(&n->vpn.udp.tx_queue, buf, sizeof(buf), NULL) > 0 && buf[0] == type) {
			(*of_type)++;
		}
		total++;
	}
	return total;
}

static void test_handshakes_wait_their_turn_and_load_brings_cookies(void) {
	userspace_node_t client, server;
	node_init(&client);
	node_init(&server);

	uint8_t c_priv[32], c_pub[32], s_priv[32], s_pub[32];
	TEST_ASSERT(chipvpn_noise_generate_keypair(c_pub, c_priv));
	TEST_ASSERT(chipvpn_noise_generate_keypair(s_pub, s_priv));
	char c_priv_b64[64] = {0}, c_pub_b64[64] = {0}, s_priv_b64[64] = {0}, s_pub_b64[64] = {0};
	b64_encode(c_priv, 32, (uint8_t *)c_priv_b64);
	b64_encode(c_pub,  32, (uint8_t *)c_pub_b64);
	b64_encode(s_priv, 32, (uint8_t *)s_priv_b64);
	b64_encode(s_pub,  32, (uint8_t *)s_pub_b64);

	char cfg[1024];
	snprintf(cfg, sizeof(cfg), "section:device\nprivate:%s\nsection:peer\npublic:%s\naddress:127.0.0.1:51820\n"
		"allow:10.8.0.1/32\ninbound:0.0.0.0/0\noutbound:0.0.0.0/0\n", c_priv_b64, s_pub_b64);
	chipvpn_config_command(&client.vpn, cfg);
	snprintf(cfg, sizeof(cfg), "section:device\nprivate:%s\nsection:peer\npublic:%s\n"
		"allow:10.8.0.2/32\ninbound:0.0.0.0/0\noutbound:0.0.0.0/0\n", s_priv_b64, c_pub_b64);
	chipvpn_config_command(&server.vpn, cfg);

	chipvpn_address_t c_addr = {0}, s_addr = {0};
	chipvpn_address_set_ip(&c_addr, "127.0.0.1"); c_addr.port = 40001;
	chipvpn_address_set_ip(&s_addr, "127.0.0.1"); s_addr.port = 51820;
	chipvpn_peer_t *p_on_c = (chipvpn_peer_t *)chipvpn_list_front(&client.vpn.device.peers);
	chipvpn_handshake_queue_t *queue = &server.vpn.device.handshake_queue;
	size_t of_type;

	/* a session, the server's handshake answered at once while nothing else waits */
	TEST_ASSERT(chipvpn_peer_send_auth(p_on_c, &client.vpn.device, &client.vpn.udp, &s_addr));
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(queue->size == 0);
	TEST_ASSERT(shuttle_udp(&server, &client, &s_addr) == 1);
	chipvpn_service(&client.vpn);
	TEST_ASSERT(chipvpn_noise_session_active(&p_on_c->keyring.curr));
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);
	chipvpn_service(&server.vpn);

	/* three initiations, then a data packet: the data goes through, the handshakes wait and take one pass each.
	 * timestamps count in steps of about 16 ms, so only the first of the three is newer than the session's */
	usleep(20000);
	for(int i = 0; i < 3; i++) {
		TEST_ASSERT(chipvpn_peer_send_auth(p_on_c, &client.vpn.device, &client.vpn.udp, &s_addr));
	}
	uint8_t ip[128], out[128];
	size_t ip_len = build_ipv4_pkt(ip, "10.8.0.2", "10.8.0.1", "not-behind-the-handshakes");
	chipvpn_queue_push(&client.vpn.device.rx_queue, ip, ip_len, NULL);
	chipvpn_service(&client.vpn);
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 4);

	chipvpn_service(&server.vpn);
	TEST_ASSERT(chipvpn_queue_pop(&server.vpn.device.tx_queue, out, sizeof(out), NULL) == ip_len && memcmp(ip, out, ip_len) == 0);
	TEST_ASSERT(queue->size == 2);
	TEST_ASSERT(drain_udp(&server, CHIPVPN_PACKET_AUTH_REPLY, &of_type) == 1 && of_type == 1);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(queue->size == 1);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(queue->size == 0);
	drain_udp(&server, CHIPVPN_PACKET_AUTH_REPLY, &of_type);

	/* with the tunnel's queue full, a handshake is still answered, and the data behind it waits for room */
	while(chipvpn_queue_push_acquire(&server.vpn.device.tx_queue)) {
		chipvpn_queue_push(&server.vpn.device.tx_queue, ip, ip_len, NULL);
	}
	usleep(20000);
	TEST_ASSERT(chipvpn_peer_send_auth(p_on_c, &client.vpn.device, &client.vpn.udp, &s_addr));
	chipvpn_queue_push(&client.vpn.device.rx_queue, ip, ip_len, NULL);
	chipvpn_service(&client.vpn);
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 2);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(server.vpn.udp.rx_queue.size == 1);
	TEST_ASSERT(drain_udp(&server, CHIPVPN_PACKET_AUTH_REPLY, &of_type) == 1 && of_type == 1);
	while(chipvpn_queue_pop_acquire(&server.vpn.device.tx_queue)) {
		chipvpn_queue_pop(&server.vpn.device.tx_queue, out, sizeof(out), NULL);
	}
	chipvpn_service(&server.vpn);
	TEST_ASSERT(server.vpn.udp.rx_queue.size == 0);
	TEST_ASSERT(chipvpn_queue_pop(&server.vpn.device.tx_queue, out, sizeof(out), NULL) == ip_len && memcmp(ip, out, ip_len) == 0);

	/* 1/8 of the queue waiting puts the server under load: no diffie-hellman, a cookie reply each, and they are
	 * taken as fast as the udp tx queue drains */
	TEST_ASSERT(chipvpn_peer_send_auth(p_on_c, &client.vpn.device, &client.vpn.udp, &s_addr));
	chipvpn_packet_auth_t auth;
	TEST_ASSERT(chipvpn_queue_pop(&client.vpn.udp.tx_queue, &auth, sizeof(auth), NULL) == sizeof(auth));
	for(uint32_t i = 0; i < CHIPVPN_HANDSHAKE_LOAD_SIZE; i++) {
		TEST_ASSERT(chipvpn_handshake_queue_push(queue, &auth, sizeof(auth), &c_addr));
	}
	size_t cookies = 0, sent = 0;
	for(int round = 0; queue->size > 0 && round < 100; round++) {
		chipvpn_service(&server.vpn);
		if(round == 0) {
			TEST_ASSERT(queue->size == CHIPVPN_HANDSHAKE_LOAD_SIZE - server.vpn.udp.tx_queue.total_size);
		}
		chipvpn_address_t to;
		chipvpn_packet_cookie_t cookie;
		while(chipvpn_queue_pop_acquire(&server.vpn.udp.tx_queue)) {
			size_t n = chipvpn_queue_pop(&server.vpn.udp.tx_queue, &cookie, sizeof(cookie), &to);
			cookies += n == sizeof(cookie) && cookie.type == CHIPVPN_PACKET_COOKIE;
			sent++;
			/* the last one goes to the client */
			if(queue->size == 0 && !chipvpn_queue_pop_acquire(&server.vpn.udp.tx_queue)) {
				TEST_ASSERT(chipvpn_queue_push(&client.vpn.udp.rx_queue, &cookie, n, &s_addr) == n);
			}
		}
	}
	TEST_ASSERT(queue->size == 0);
	TEST_ASSERT(sent == CHIPVPN_HANDSHAKE_LOAD_SIZE && cookies == CHIPVPN_HANDSHAKE_LOAD_SIZE);

	/* still under load after the queue drained: the client's retry with the cookie gets its handshake */
	chipvpn_service(&client.vpn);
	TEST_ASSERT(!p_on_c->cookie.has_mac1);
	usleep(20000);
	TEST_ASSERT(chipvpn_peer_send_auth(p_on_c, &client.vpn.device, &client.vpn.udp, &s_addr));
	TEST_ASSERT(shuttle_udp(&client, &server, &c_addr) == 1);
	chipvpn_service(&server.vpn);
	TEST_ASSERT(drain_udp(&server, CHIPVPN_PACKET_AUTH_REPLY, &of_type) == 1 && of_type == 1);

	/* and once CHIPVPN_HANDSHAKE_LOAD_TIMEOUT has passed, an initiation without a cookie is answered too */
	queue->last_under_load -= CHIPVPN_HANDSHAKE_LOAD_TIMEOUT;
	usleep(20000);
	TEST_ASSERT(chipvpn_peer_send_auth(p_on_c, &client.vpn.device, &client.vpn.udp, &s_addr));
	TEST_ASSERT(chipvpn_queue_pop(&client.vpn.udp.tx_queue, &auth, sizeof(auth), NULL) == sizeof(auth));
	memset(auth.mac2, 0, sizeof(auth.mac2));
	TEST_ASSERT(chipvpn_handshake_queue_push(queue, &auth, sizeof(auth), &c_addr));
	chipvpn_service(&server.vpn);
	TEST_ASSERT(drain_udp(&server, CHIPVPN_PACKET_AUTH_REPLY, &of_type) == 1 && of_type == 1);

	node_cleanup(&client);
	node_cleanup(&server);
}

int main(void) {
	TEST_RUN(test_config_command_device_peer_and_remove);
	TEST_RUN(test_end_to_end_tunnel_ipv4_and_ipv6);
	TEST_RUN(test_peer_timers_follow_the_packets);
	TEST_RUN(test_poll_timeout_follows_the_peer_timers);
	TEST_RUN(test_tunnel_allowedips_and_firewall_drops);
	TEST_RUN(test_endpoint_roaming_and_tamper_protection);
	TEST_RUN(test_dynamic_ipc_auth_and_replay);
	TEST_RUN(test_ephemeral_peer_expiry);
	TEST_RUN(test_ipc_key_commands);
	TEST_RUN(test_config_lines_take_effect_as_they_arrive);
	TEST_RUN(test_real_udp_and_ipc_sockets);
	TEST_RUN(test_handshakes_wait_their_turn_and_load_brings_cookies);
	TEST_SUMMARY("test_protocol");
	return 0;
}
