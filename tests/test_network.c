#define _DEFAULT_SOURCE
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <endian.h>
#include <arpa/inet.h>
#include "test.h"
#include "bitmap.h"
#include "packet.h"
#include "address.h"
#include "hashtable.h"
#include "trie.h"
#include "timer.h"
#include "queue.h"
#include "peer.h"
#include "list.h"
#include "util.h"

static void test_bitmap_sliding_window(void) {
	chipvpn_bitmap_t bm;
	chipvpn_bitmap_reset(&bm);

	for(uint64_t c = 0; c < 128; c++) {
		TEST_ASSERT(chipvpn_bitmap_validate(&bm, c));
		TEST_ASSERT(!chipvpn_bitmap_validate(&bm, c));
	}

	/* large jump forward, then out-of-order arrival within window */
	TEST_ASSERT(chipvpn_bitmap_validate(&bm, 3000));
	TEST_ASSERT(!chipvpn_bitmap_validate(&bm, 3000));
	TEST_ASSERT(chipvpn_bitmap_validate(&bm, 2999));
	TEST_ASSERT(chipvpn_bitmap_validate(&bm, 3000 - COUNTER_WINDOW_SIZE));
	TEST_ASSERT(!chipvpn_bitmap_validate(&bm, 2999));

	/* counter older than window must be rejected */
	TEST_ASSERT(!chipvpn_bitmap_validate(&bm, 3000 - COUNTER_WINDOW_SIZE - 1));

	/* REJECT_AFTER_MESSAGES ceiling */
	TEST_ASSERT(!chipvpn_bitmap_validate(&bm, REJECT_AFTER_MESSAGES));
}

static void test_bitmap_out_of_order_stress(void) {
	chipvpn_bitmap_t bm;
	chipvpn_bitmap_reset(&bm);

	/* permute 512 counters deterministically (bijection modulo 512) */
	for(uint64_t i = 0; i < 512; i++) {
		uint64_t c = (i * 197ULL + 43ULL) & 511ULL;
		TEST_ASSERT(chipvpn_bitmap_validate(&bm, c));
	}
	/* every counter in [0, 511] must now reject replay */
	for(uint64_t c = 0; c < 512; c++) {
		TEST_ASSERT(!chipvpn_bitmap_validate(&bm, c));
	}
}

static void test_packet_padding_and_ip_parsing(void) {
	uint8_t buf[256];
	memset(buf, 0xCC, sizeof(buf));

	chipvpn_ipv4_hdr_t *ip4 = (chipvpn_ipv4_hdr_t *)buf;
	memset(ip4, 0, sizeof(*ip4));
	ip4->version  = 4;
	ip4->ihl      = 5;
	ip4->ip_len   = htobe16(29);
	inet_pton(AF_INET, "10.8.0.2", &ip4->src_addr);
	inet_pton(AF_INET, "1.1.1.1",  &ip4->dst_addr);

	size_t padded = chipvpn_packet_pad_ip(buf, 29, 1420);
	TEST_ASSERT(padded == 32);
	TEST_ASSERT(buf[29] == 0 && buf[30] == 0 && buf[31] == 0);
	TEST_ASSERT(chipvpn_packet_unpad_ip(buf, padded) == 29);

	/* MTU cap prevents padding past MTU */
	padded = chipvpn_packet_pad_ip(buf, 29, 30);
	TEST_ASSERT(padded == 30);

	chipvpn_address_t src = {0}, dst = {0};
	TEST_ASSERT(chipvpn_packet_parse_ip(buf, 29, &src, &dst));
	TEST_ASSERT(src.type == CHIPVPN_ADDRESS_IPV4 && dst.type == CHIPVPN_ADDRESS_IPV4);
	TEST_ASSERT(strcmp(chipvpn_address_to_char(&src), "10.8.0.2") == 0);

	/* 45-byte IPv6 packet */
	memset(buf, 0, sizeof(buf));
	chipvpn_ipv6_hdr_t *ip6 = (chipvpn_ipv6_hdr_t *)buf;
	buf[0] = 0x60;
	ip6->payload_len = htobe16(5);
	inet_pton(AF_INET6, "fd00::2", ip6->src_addr);
	inet_pton(AF_INET6, "2001:4860:4860::8888", ip6->dst_addr);

	padded = chipvpn_packet_pad_ip(buf, 45, 1420);
	TEST_ASSERT(padded == 48);
	TEST_ASSERT(chipvpn_packet_unpad_ip(buf, padded) == 45);
	TEST_ASSERT(chipvpn_packet_parse_ip(buf, 45, &src, &dst));
	TEST_ASSERT(src.type == CHIPVPN_ADDRESS_IPV6 && dst.type == CHIPVPN_ADDRESS_IPV6);
}

static void test_packet_edge_cases(void) {
	uint8_t buf[128] = {0};

	/* exact 16-byte multiple (32 bytes) adds 0 padding bytes */
	chipvpn_ipv4_hdr_t *ip4 = (chipvpn_ipv4_hdr_t *)buf;
	ip4->version = 4;
	ip4->ihl     = 5;
	ip4->ip_len  = htobe16(32);
	TEST_ASSERT(chipvpn_packet_pad_ip(buf, 32, 1420) == 32);
	TEST_ASSERT(chipvpn_packet_unpad_ip(buf, 32) == 32);

	/* IPv4 ip_len smaller than 20-byte header rejected */
	ip4->ip_len = htobe16(12);
	TEST_ASSERT(chipvpn_packet_unpad_ip(buf, 32) == 0);

	/* IPv4 ip_len larger than received buffer rejected */
	ip4->ip_len = htobe16(64);
	TEST_ASSERT(chipvpn_packet_unpad_ip(buf, 32) == 0);

	/* unknown IP version (e.g. 5) rejected */
	buf[0] = 0x50;
	TEST_ASSERT(chipvpn_packet_unpad_ip(buf, 48) == 0);
	TEST_ASSERT(!chipvpn_packet_parse_ip(buf, 48, NULL, NULL));
	TEST_ASSERT(!chipvpn_packet_parse_ip(NULL, 48, NULL, NULL));
	TEST_ASSERT(!chipvpn_packet_parse_ip(buf, 0, NULL, NULL));
}

typedef struct {
	chipvpn_hashtable_node_t node;
	int id;
} hash_item_t;

static void test_hashtable_growth_and_order(void) {
	static hash_item_t items[1000];
	chipvpn_hashtable_t table = {0};

	for(int i = 0; i < 1000; i++) {
		items[i].id = i;
		TEST_ASSERT(chipvpn_hashtable_insert(&table, &items[i].node, (uint32_t)(i % 10), &items[i]));
	}
	TEST_ASSERT(table.count == 1000 && table.size >= 1000);

	/* nodes with the same hash come back oldest first with their values, also after the table grew */
	int last = -1, found = 0;
	for(chipvpn_hashtable_node_t *node = chipvpn_hashtable_lookup(&table, 7); node; node = chipvpn_hashtable_next(node)) {
		hash_item_t *item = node->value;
		TEST_ASSERT(&item->node == node);
		TEST_ASSERT(item->id % 10 == 7 && item->id > last);
		last = item->id;
		found++;
	}
	TEST_ASSERT(found == 100);
	TEST_ASSERT(chipvpn_hashtable_lookup(&table, 10) == NULL);

	/* removing twice is harmless, and the buckets are freed once the table is empty */
	chipvpn_hashtable_remove(&table, &items[0].node);
	chipvpn_hashtable_remove(&table, &items[0].node);
	TEST_ASSERT(table.count == 999);

	for(int i = 0; i < 1000; i++) {
		chipvpn_hashtable_remove(&table, &items[i].node);
	}
	TEST_ASSERT(table.count == 0 && table.buckets == NULL);
}

typedef struct {
	chipvpn_timer_node_t node;
	bool in;
} timer_item_t;

/* every node is due no later than its children, and knows its slot */
static void timer_check(chipvpn_timer_t *timer) {
	for(size_t i = 0; i < timer->size; i++) {
		TEST_ASSERT(timer->nodes[i]->slot == i + 1);
		TEST_ASSERT(i == 0 || timer->nodes[(i - 1) / 2]->at <= timer->nodes[i]->at);
	}
}

static void test_timer_heap_against_a_list(void) {
	static timer_item_t items[300];
	chipvpn_timer_t timer = {0};
	uint64_t        rng   = 0x2545F4914F6CDD1DULL;

	/* random inserts, moves and removes, few distinct ticks so many are equal */
	for(int step = 0; step < 100000; step++) {
		rng ^= rng << 13;
		rng ^= rng >> 7;
		rng ^= rng << 17;

		timer_item_t *item = &items[rng % 300];
		uint64_t      at   = (rng >> 20) % 1000;

		switch((rng >> 40) % 3) {
			case 0: {
				if(!item->in) {
					TEST_ASSERT(chipvpn_timer_insert(&timer, &item->node, at, item));
					item->in = true;
				}
			}
			break;
			case 1: {
				if(item->in) {
					chipvpn_timer_update(&timer, &item->node, at);
				}
			}
			break;
			default: {
				/* also for a node that is in no heap, which does nothing */
				chipvpn_timer_remove(&timer, &item->node);
				item->in = false;
			}
			break;
		}

		timer_check(&timer);

		/* the earliest timer is due from its tick on, and nothing is due before it */
		size_t   in       = 0;
		uint64_t earliest = UINT64_MAX;
		for(int i = 0; i < 300; i++) {
			if(items[i].in) {
				in++;
				earliest = CHIPVPN_MIN(earliest, items[i].node.at);
			}
		}

		TEST_ASSERT(timer.size == in);
		TEST_ASSERT(chipvpn_timer_next(&timer) == earliest);
		if(in > 0) {
			timer_item_t *first = chipvpn_timer_due(&timer, earliest);
			TEST_ASSERT(first && first->in && first->node.at == earliest);
			TEST_ASSERT(earliest == 0 || chipvpn_timer_due(&timer, earliest - 1) == NULL);
		} else {
			TEST_ASSERT(chipvpn_timer_due(&timer, UINT64_MAX) == NULL);
		}
	}

	/* taking the first one until none is left gives the timers in order, and frees the array */
	uint64_t      last = 0;
	timer_item_t *item;
	while((item = chipvpn_timer_due(&timer, UINT64_MAX))) {
		TEST_ASSERT(item->node.at >= last);
		last = item->node.at;
		chipvpn_timer_remove(&timer, &item->node);
		item->in = false;
		timer_check(&timer);
	}
	TEST_ASSERT(timer.size == 0 && timer.nodes == NULL && timer.capacity == 0);
}

static chipvpn_address_t net(const char *ip, uint8_t prefix) {
	chipvpn_address_t address = {0};
	TEST_ASSERT(chipvpn_address_set_ip(&address, ip));
	address.prefix = prefix;
	return address;
}

static void *trie_lookup(chipvpn_trie_t *trie, const char *ip) {
	chipvpn_address_t address = net(ip, 0);
	return chipvpn_trie_lookup(trie, &address);
}

static void test_trie_longest_prefix_match(void) {
	chipvpn_trie_t trie = {0};
	chipvpn_trie_node_t *owned_a = NULL, *owned_b = NULL, *owned_c = NULL, *owned_d = NULL;
	int a, b, c, d;

	/* overlapping networks inserted in any order, the longest one that contains the address wins */
	chipvpn_address_t n24 = net("10.1.2.0", 24), n0 = net("0.0.0.0", 0), n8 = net("10.0.0.0", 8), n32 = net("10.1.2.3", 32);
	TEST_ASSERT(chipvpn_trie_insert(&trie, &n24, &c, &owned_c));
	TEST_ASSERT(chipvpn_trie_insert(&trie, &n0,  &a, &owned_a));
	TEST_ASSERT(chipvpn_trie_insert(&trie, &n8,  &b, &owned_b));
	TEST_ASSERT(chipvpn_trie_insert(&trie, &n32, &d, &owned_d));
	TEST_ASSERT(trie_lookup(&trie, "10.1.2.3") == &d);
	TEST_ASSERT(trie_lookup(&trie, "10.1.2.4") == &c);
	TEST_ASSERT(trie_lookup(&trie, "10.9.9.9") == &b);
	TEST_ASSERT(trie_lookup(&trie, "192.168.1.1") == &a);
	TEST_ASSERT(trie_lookup(&trie, "fd00::1") == NULL);

	/* host bits are ignored, and a network that is already there keeps its first owner */
	chipvpn_address_t n24_host = net("10.1.2.77", 24);
	TEST_ASSERT(chipvpn_trie_insert(&trie, &n24_host, &a, &owned_a));
	TEST_ASSERT(trie_lookup(&trie, "10.1.2.4") == &c);

	/* removing an owner only takes out its own networks, which uncovers the next longest ones */
	chipvpn_trie_remove(&trie, &owned_a);
	TEST_ASSERT(owned_a == NULL);
	TEST_ASSERT(trie_lookup(&trie, "10.1.2.4") == &c);
	TEST_ASSERT(trie_lookup(&trie, "192.168.1.1") == NULL);
	chipvpn_trie_remove(&trie, &owned_c);
	TEST_ASSERT(trie_lookup(&trie, "10.1.2.4") == &b);
	TEST_ASSERT(trie_lookup(&trie, "10.1.2.3") == &d);

	/* ipv6 has its own root, including prefixes that end inside a byte */
	chipvpn_address_t n68 = net("fd00:1234:5678:9abc:8000::", 68), n6 = net("::", 0);
	TEST_ASSERT(chipvpn_trie_insert(&trie, &n68, &c, &owned_c));
	TEST_ASSERT(chipvpn_trie_insert(&trie, &n6, &d, &owned_d));
	TEST_ASSERT(trie_lookup(&trie, "fd00:1234:5678:9abc:8fff::1") == &c);
	TEST_ASSERT(trie_lookup(&trie, "fd00:1234:5678:9abc:9000::1") == &d);
	TEST_ASSERT(trie_lookup(&trie, "10.9.9.9") == &b);

	/* removing the network above another keeps the one below reachable */
	chipvpn_trie_remove(&trie, &owned_b);
	TEST_ASSERT(trie_lookup(&trie, "10.9.9.9") == NULL);
	TEST_ASSERT(trie_lookup(&trie, "10.1.2.3") == &d);

	/* networks longer than the address, or without a value, are refused */
	chipvpn_address_t n33 = net("10.0.0.0", 33);
	TEST_ASSERT(!chipvpn_trie_insert(&trie, &n33, &a, &owned_a));
	TEST_ASSERT(!chipvpn_trie_insert(&trie, &n8, NULL, &owned_b));

	/* removing every owner leaves nothing behind */
	chipvpn_trie_remove(&trie, &owned_c);
	chipvpn_trie_remove(&trie, &owned_d);
	TEST_ASSERT(trie.root4 == NULL && trie.root6 == NULL);

	/* a trie without owners is freed whole */
	TEST_ASSERT(chipvpn_trie_insert(&trie, &n8, &a, NULL));
	TEST_ASSERT(chipvpn_trie_insert(&trie, &n68, &a, NULL));
	chipvpn_trie_cleanup(&trie);
	TEST_ASSERT(trie.root4 == NULL && trie.root6 == NULL);
}

static void test_address_endpoint_and_formatting(void) {
	chipvpn_address_t a = {0}, b = {0};
	TEST_ASSERT(!chipvpn_address_set_ip(&a, "not.an.ip.address"));

	TEST_ASSERT(chipvpn_address_set_ip(&a, "192.0.2.10"));
	a.port = 51820;
	b = a;
	TEST_ASSERT(chipvpn_address_endpoint_match(&a, &b));

	b.port = 51821;
	TEST_ASSERT(!chipvpn_address_endpoint_match(&a, &b));

	TEST_ASSERT(chipvpn_address_set_ip(&b, "2001:db8::1"));
	b.port = 51820;
	TEST_ASSERT(!chipvpn_address_endpoint_match(&a, &b));
	TEST_ASSERT(strcmp(chipvpn_address_to_char(&b), "2001:db8::1") == 0);
}

static void test_queue_ring_and_scatter_gather(void) {
	chipvpn_queue_t q;
	TEST_ASSERT(!chipvpn_queue_init(&q, 0));
	TEST_ASSERT(!chipvpn_queue_init(&q, 3));
	TEST_ASSERT(chipvpn_queue_init(&q, 4));

	for(int round = 0; round < 3; round++) {
		for(int i = 0; i < 4; i++) {
			chipvpn_address_t addr = {0};
			chipvpn_address_set_ip(&addr, "127.0.0.1");
			addr.port = (uint16_t)(1000 + i);
			char msg[16];
			snprintf(msg, sizeof(msg), "pkt-%d-%d", round, i);
			TEST_ASSERT(chipvpn_queue_push(&q, msg, strlen(msg) + 1, &addr) == strlen(msg) + 1);
		}
		TEST_ASSERT(chipvpn_queue_push_acquire(&q) == NULL);

		for(int i = 0; i < 4; i++) {
			chipvpn_address_t out_addr = {0};
			char out[16] = {0};
			TEST_ASSERT(chipvpn_queue_pop(&q, out, sizeof(out), &out_addr) > 0);
			TEST_ASSERT(out_addr.port == (uint16_t)(1000 + i));
		}
		TEST_ASSERT(chipvpn_queue_pop_acquire(&q) == NULL);
	}

	char h[] = "HDR:", b[] = "BODY", t[] = ":MAC";
	chipvpn_queue_vector_t in_vec[3] = {
		{ .data = h, .size = 4 },
		{ .data = b, .size = 4 },
		{ .data = t, .size = 4 }
	};
	TEST_ASSERT(chipvpn_queue_push_vector(&q, in_vec, 3, NULL) == 12);

	char out_h[5] = {0}, out_bt[9] = {0};
	chipvpn_queue_vector_t out_vec[2] = {
		{ .data = out_h,  .size = 4 },
		{ .data = out_bt, .size = 8 }
	};
	TEST_ASSERT(chipvpn_queue_pop_vector(&q, out_vec, 2, NULL) == 12);
	TEST_ASSERT(strcmp(out_h, "HDR:") == 0 && strcmp(out_bt, "BODY:MAC") == 0);

	chipvpn_queue_cleanup(&q);
}

typedef struct {
	int id;
	/* not the first member, the node carries its value */
	chipvpn_list_node_t node;
} list_item_t;

/* the ids front to back, as the digits of one number */
static int list_ids(chipvpn_list_t *list) {
	int ids = 0;
	for(list_item_t *item = chipvpn_list_front(list); item; item = chipvpn_list_next(&item->node)) {
		ids = ids * 10 + item->id;
	}
	return ids;
}

static void test_list_and_util_helpers(void) {
	/* a zeroed list is empty, without an init call */
	chipvpn_list_t list = {0};
	TEST_ASSERT(chipvpn_list_empty(&list));
	TEST_ASSERT(chipvpn_list_size(&list) == 0);
	TEST_ASSERT(chipvpn_list_front(&list) == NULL && chipvpn_list_back(&list) == NULL);

	/* values stay in the order they were inserted */
	list_item_t a = {.id = 1}, b = {.id = 2}, c = {.id = 3};
	chipvpn_list_insert(&list, &a.node, &a);
	chipvpn_list_insert(&list, &b.node, &b);
	chipvpn_list_insert(&list, &c.node, &c);
	TEST_ASSERT(chipvpn_list_size(&list) == 3 && list_ids(&list) == 123);
	TEST_ASSERT(chipvpn_list_front(&list) == &a && chipvpn_list_back(&list) == &c);

	/* out of the middle, then again, which changes nothing */
	chipvpn_list_remove(&list, &b.node);
	chipvpn_list_remove(&list, &b.node);
	TEST_ASSERT(chipvpn_list_size(&list) == 2 && list_ids(&list) == 13);

	/* the ends follow the first and the last value, and a removed node can go back in */
	chipvpn_list_remove(&list, &c.node);
	TEST_ASSERT(chipvpn_list_back(&list) == &a && list_ids(&list) == 1);
	chipvpn_list_insert(&list, &b.node, &b);
	chipvpn_list_remove(&list, &a.node);
	TEST_ASSERT(chipvpn_list_front(&list) == &b && chipvpn_list_back(&list) == &b && list_ids(&list) == 2);
	chipvpn_list_remove(&list, &b.node);
	TEST_ASSERT(chipvpn_list_empty(&list) && chipvpn_list_front(&list) == NULL && chipvpn_list_back(&list) == NULL);

	/* chipvpn_sgets across LF and CRLF */
	const char *text = "first:1\r\nsecond:2\nthird:3";
	char line[64];
	TEST_ASSERT(chipvpn_sgets(line, sizeof(line), &text) != NULL);
	TEST_ASSERT(strncmp(line, "first:1", 7) == 0);
	TEST_ASSERT(chipvpn_sgets(line, sizeof(line), &text) != NULL);
	TEST_ASSERT(strncmp(line, "second:2", 8) == 0);
	TEST_ASSERT(chipvpn_sgets(line, sizeof(line), &text) != NULL);
	TEST_ASSERT(strcmp(line, "third:3") == 0);
	TEST_ASSERT(chipvpn_sgets(line, sizeof(line), &text) == NULL);

	/* chipvpn_strdup & chipvpn_format_bytes & chipvpn_tai64n */
	char *dup = chipvpn_strdup("chipvpn");
	TEST_ASSERT(dup && strcmp(dup, "chipvpn") == 0);
	free(dup);

	TEST_ASSERT(strstr(chipvpn_format_bytes(512), "B") != NULL);
	TEST_ASSERT(strstr(chipvpn_format_bytes(2048), "KB") != NULL);

	uint8_t ts1[TAI64N_SIZE], ts2[TAI64N_SIZE];
	chipvpn_tai64n(ts1);
	usleep(20000); /* > 16.78ms timestamp whitener bucket, so ts2 advances */
	chipvpn_tai64n(ts2);
	TEST_ASSERT(memcmp(ts2, ts1, TAI64N_SIZE) > 0);
	/* low 24 bits of the nanoseconds are whitened to zero, matching WireGuard */
	TEST_ASSERT(ts1[9] == 0 && ts1[10] == 0 && ts1[11] == 0);
	TEST_ASSERT(ts2[9] == 0 && ts2[10] == 0 && ts2[11] == 0);
}

int main(void) {
	TEST_RUN(test_bitmap_sliding_window);
	TEST_RUN(test_bitmap_out_of_order_stress);
	TEST_RUN(test_packet_padding_and_ip_parsing);
	TEST_RUN(test_packet_edge_cases);
	TEST_RUN(test_hashtable_growth_and_order);
	TEST_RUN(test_trie_longest_prefix_match);
	TEST_RUN(test_timer_heap_against_a_list);
	TEST_RUN(test_address_endpoint_and_formatting);
	TEST_RUN(test_queue_ring_and_scatter_gather);
	TEST_RUN(test_list_and_util_helpers);
	TEST_SUMMARY("test_network");
	return 0;
}
