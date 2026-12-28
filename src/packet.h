#ifndef PACKET_H
#define PACKET_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdbool.h>
#include "curve25519.h"
#include "poly1305.h"
#include "chacha20.h"
#include "address.h"
#include "util.h"

typedef struct __attribute__((__packed__)) {
# if __BYTE_ORDER == __LITTLE_ENDIAN
	uint8_t ihl:4;
	uint8_t version:4;
# elif __BYTE_ORDER == __BIG_ENDIAN
	uint8_t version:4;
	uint8_t ihl:4;
# else
#	error "Please fix <bits/endian.h>"
# endif
	uint8_t  ip_tos;
	uint16_t ip_len;
	uint16_t ip_id;
	uint16_t ip_off;
	uint8_t  ip_ttl;
	uint8_t  ip_p;
	uint16_t ip_sum;
	uint32_t src_addr;
	uint32_t dst_addr;
} ipv4_hdr_t;

typedef struct __attribute__((packed)) {
	uint32_t vtc_flow;   
	uint16_t payload_len;
	uint8_t  next_header;
	uint8_t  hop_limit;
	uint8_t  src_addr[16];
	uint8_t  dst_addr[16];
} ipv6_hdr_t;

typedef struct __attribute__((__packed__)) {
	uint16_t src;
	uint16_t dst;
	uint32_t seq;
	uint32_t ack_seq;
#  if __BYTE_ORDER == __LITTLE_ENDIAN
	uint16_t res1:4;
	uint16_t doff:4;
	uint16_t fin:1;
	uint16_t syn:1;
	uint16_t rst:1;
	uint16_t psh:1;
	uint16_t ack:1;
	uint16_t urg:1;
	uint16_t res2:2;
#  elif __BYTE_ORDER == __BIG_ENDIAN
	uint16_t doff:4;
	uint16_t res1:4;
	uint16_t res2:2;
	uint16_t urg:1;
	uint16_t ack:1;
	uint16_t psh:1;
	uint16_t rst:1;
	uint16_t syn:1;
	uint16_t fin:1;
#  else
#	error "Please fix <bits/endian.h>"
#  endif
	uint16_t window;
	uint16_t check;
	uint16_t urg_ptr;
} tcp_hdr_t;

typedef struct {
	uint16_t src;
	uint16_t dst;
	uint16_t len;
	uint16_t check;
} udp_hdr_t;

typedef struct {
	uint16_t src;
	uint16_t dst;
} udp_tcp_port_t;

#define CHIPVPN_COOKIE_SIZE 16U

enum {
	CHIPVPN_PACKET_AUTH = 1,
	CHIPVPN_PACKET_AUTH_REPLY = 2,
	CHIPVPN_PACKET_COOKIE = 3,
	CHIPVPN_PACKET_DATA = 4,
};

typedef struct __attribute__((__packed__)) {
	uint8_t type;
	uint8_t padding[3];
	uint32_t sender_index;
	uint8_t ephemeral_public[CURVE25519_KEY_SIZE];
	uint8_t static_public[CURVE25519_KEY_SIZE];
	uint8_t static_public_mac[POLY1305_MAC_SIZE];
	uint8_t timestamp[TAI64N_SIZE];
	uint8_t timestamp_mac[POLY1305_MAC_SIZE];
	uint8_t mac1[POLY1305_MAC_SIZE];
	uint8_t mac2[POLY1305_MAC_SIZE];
} chipvpn_packet_auth_t;

typedef struct __attribute__((__packed__)) {
	uint8_t type;
	uint8_t padding[3];
	uint32_t sender_index;
	uint32_t receiver_index;
	uint8_t ephemeral_public[CURVE25519_KEY_SIZE];
	uint8_t empty_mac[POLY1305_MAC_SIZE];
	uint8_t mac1[POLY1305_MAC_SIZE];
	uint8_t mac2[POLY1305_MAC_SIZE];
} chipvpn_packet_auth_reply_t;

typedef struct __attribute__((__packed__)) {
	uint8_t type;
	uint8_t padding[3];
	uint32_t receiver_index;
	uint8_t nonce[XCHACHA20_NONCE_SIZE];
	uint8_t cookie[CHIPVPN_COOKIE_SIZE];
	uint8_t mac[POLY1305_MAC_SIZE]; 
} chipvpn_packet_cookie_t;

typedef struct __attribute__((__packed__)) {
	uint8_t type;
	uint8_t padding[3]; 
	uint32_t session;
	uint64_t counter;
	uint8_t  payload[];
} chipvpn_packet_data_t;

size_t chipvpn_packet_pad_ip(uint8_t *data, size_t unpadded, int mtu);
size_t chipvpn_packet_unpad_ip(const uint8_t *data, size_t padded);
bool   chipvpn_packet_parse_ip(const uint8_t *data, size_t size, chipvpn_address_t *src, chipvpn_address_t *dst);

#ifdef __cplusplus
}
#endif

#endif
