#ifndef NOISE_H
#define NOISE_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "curve25519.h"
#include "blake2s.h"
#include "chacha20.h"
#include "bitmap.h"
#include "packet.h"
#include "util.h"

/* session timers (wireguard compliant) */
#define CHIPVPN_REKEY_AFTER_TIME     120000ULL
#define CHIPVPN_REJECT_AFTER_TIME    180000ULL

typedef struct chipvpn_device chipvpn_device_t;
typedef struct chipvpn_peer   chipvpn_peer_t;

enum {
	CHIPVPN_NOISE_OK = 0,
	CHIPVPN_NOISE_ERR_INDEX,
	CHIPVPN_NOISE_ERR_RNG,
	CHIPVPN_NOISE_ERR_DH,
	CHIPVPN_NOISE_ERR_AEAD,
	CHIPVPN_NOISE_ERR_TIMESTAMP,
	CHIPVPN_NOISE_ERR_LOOKUP
};

typedef struct {
	/* if this session was created by an initiator */
	bool initiator;
	/* last timestamp when session was first derived */
	uint64_t last_created;
	
	/* inbound id and key */
	struct {
		uint32_t id;
		uint8_t key[CHACHA20_KEY_SIZE];
	} inbound;

	/* outbound id and key */
	struct {
		uint32_t id;
		uint8_t key[CHACHA20_KEY_SIZE];
	} outbound;

	uint64_t counter;
	chipvpn_bitmap_t bitmap;
} chipvpn_noise_session_t;

typedef struct {
	chipvpn_noise_session_t prev;
	chipvpn_noise_session_t curr;
	chipvpn_noise_session_t next;
} chipvpn_noise_keyring_t;

typedef struct {
	uint32_t outbound_id;
	uint32_t inbound_id;

	uint8_t ephemeral_public[CURVE25519_KEY_SIZE];
	uint8_t ephemeral_private[CURVE25519_KEY_SIZE];

	uint8_t chain_key[BLAKE2S_HASH_SIZE];
	uint8_t hash_key[BLAKE2S_HASH_SIZE];
} chipvpn_noise_handshake_t;

/* noise functions */
void                      chipvpn_noise_concat(uint8_t *hash, const uint8_t *src, size_t size);
void                      chipvpn_noise_init(uint8_t *chain_key, uint8_t *hash_key, const uint8_t *peer_pub);
bool                      chipvpn_noise_generate_keypair(uint8_t *public_key, uint8_t *private_key);
bool                      chipvpn_noise_encrypt_and_mix(uint8_t *hash_key, const uint8_t *cipher_key, uint8_t *data, size_t size, uint8_t *mac);
bool                      chipvpn_noise_decrypt_and_mix(uint8_t *hash_key, const uint8_t *cipher_key, uint8_t *data, size_t size, const uint8_t *mac);
void                      chipvpn_noise_kdf(uint8_t *t1, uint8_t *t2, uint8_t *t3, const uint8_t *chain_key, const uint8_t *data, size_t size);

#define                   chipvpn_noise_kdf1(t1, chain_key, data, size) chipvpn_noise_kdf((t1), NULL, NULL, (chain_key), (data), (size))
#define                   chipvpn_noise_kdf2(t1, t2, chain_key, data, size) chipvpn_noise_kdf((t1), (t2), NULL, (chain_key), (data), (size))
#define                   chipvpn_noise_kdf3(t1, t2, t3, chain_key, data, size) chipvpn_noise_kdf((t1), (t2), (t3), (chain_key), (data), (size))

int                       chipvpn_noise_produce_connect(chipvpn_device_t *device, chipvpn_peer_t *peer, chipvpn_packet_auth_t *packet);
int                       chipvpn_noise_consume_connect(chipvpn_device_t *device, chipvpn_peer_t **peer_out, chipvpn_packet_auth_t *packet, uint8_t *static_public_out);
int                       chipvpn_noise_produce_reply(chipvpn_device_t *device, chipvpn_peer_t *peer, chipvpn_packet_auth_reply_t *packet);
int                       chipvpn_noise_consume_reply(chipvpn_device_t *device, chipvpn_peer_t **peer_out, chipvpn_packet_auth_reply_t *packet);

/* session functions */
uint64_t                  chipvpn_noise_session_next_stale(const chipvpn_noise_session_t *session);
uint64_t                  chipvpn_noise_session_next_inactive(const chipvpn_noise_session_t *session);
uint64_t                  chipvpn_noise_session_expire_at(const chipvpn_noise_session_t *session);
bool                      chipvpn_noise_session_fresh(const chipvpn_noise_session_t *session);
bool                      chipvpn_noise_session_active(const chipvpn_noise_session_t *session);

/* keyring functions */
void                      chipvpn_noise_keyring_derive(chipvpn_noise_keyring_t *keyring, chipvpn_noise_handshake_t *handshake, bool initiator);
chipvpn_noise_session_t  *chipvpn_noise_keyring_lookup(chipvpn_noise_keyring_t *keyring, uint32_t index);
bool                      chipvpn_noise_keyring_promote(chipvpn_noise_keyring_t *keyring);
void                      chipvpn_noise_keyring_prune(chipvpn_noise_keyring_t *keyring);
uint64_t                  chipvpn_noise_keyring_prune_at(const chipvpn_noise_keyring_t *keyring);
bool                      chipvpn_noise_keyring_prune_due(const chipvpn_noise_keyring_t *keyring);

#ifdef __cplusplus
}
#endif

#endif
