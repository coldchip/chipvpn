#ifndef PACKET_H
#define PACKET_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdbool.h>
#include "curve25519.h"
#include "chacha20.h"
#include "chacha20poly1305.h"
#include "blake2s.h"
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
} chipvpn_ipv4_hdr_t;

typedef struct __attribute__((__packed__)) {
	uint32_t vtc_flow;
	uint16_t payload_len;
	uint8_t  next_header;
	uint8_t  hop_limit;
	uint8_t  src_addr[16];
	uint8_t  dst_addr[16];
} chipvpn_ipv6_hdr_t;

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
	uint8_t encrypted_static[CHACHA20_POLY1305_ENC_LEN(CURVE25519_KEY_SIZE)];
	uint8_t encrypted_timestamp[CHACHA20_POLY1305_ENC_LEN(TAI64N_SIZE)];
	uint8_t mac1[BLAKE2S_MAC_SIZE];
	uint8_t mac2[BLAKE2S_MAC_SIZE];
} chipvpn_packet_auth_t;

typedef struct __attribute__((__packed__)) {
	uint8_t type;
	uint8_t padding[3];
	uint32_t sender_index;
	uint32_t receiver_index;
	uint8_t ephemeral_public[CURVE25519_KEY_SIZE];
	uint8_t encrypted_empty[CHACHA20_POLY1305_ENC_LEN(0)];
	uint8_t mac1[BLAKE2S_MAC_SIZE];
	uint8_t mac2[BLAKE2S_MAC_SIZE];
} chipvpn_packet_auth_reply_t;

typedef struct __attribute__((__packed__)) {
	uint8_t type;
	uint8_t padding[3];
	uint32_t receiver_index;
	uint8_t nonce[XCHACHA20_NONCE_SIZE];
	uint8_t encrypted_cookie[CHACHA20_POLY1305_ENC_LEN(CHIPVPN_COOKIE_SIZE)];
} chipvpn_packet_cookie_t;

typedef struct __attribute__((__packed__)) {
	uint8_t type;
	uint8_t padding[3];
	uint32_t receiver_index;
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
