#ifndef DEVICE_H
#define DEVICE_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include <sys/select.h>
#include <sys/ioctl.h>
#include "address.h"
#include "list.h"
#include "udp.h"
#include "ipc.h"
#include "curve25519.h"
#include "blake2s.h"
#include <netinet/in.h>
#include <net/if.h>
#include "queue.h"
#include "ratelimit.h"
#include "noise.h"
#include "cookie.h"
#include "hashtable.h"
#include "trie.h"

#ifdef __linux__
#define IFF_TUN 0x0001
#define IFF_NO_PI 0x1000
#define TUNSETIFF _IOW('T', 202, int)
#define TUNSETPERSIST _IOW('T', 203, int)
#endif

#define CHIPVPN_DASHBOARD_TOP_PEERS 5
#define CHIPVPN_DASHBOARD_SIZE      2048

#define DASHBOARD_STR_(x) #x
#define DASHBOARD_STR(x)  DASHBOARD_STR_(x)

#define DASHBOARD_RULE "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
#define DASHBOARD_DIM  "\x1b[0;90m"
#define DASHBOARD_BOLD "\x1b[0;1m"
#define DASHBOARD_EOL  "\x1b[0m\x1b[K\n"

enum {
	DASHBOARD_OFFLINE,
	DASHBOARD_HANDSHAKING,
	DASHBOARD_ONLINE
};

typedef struct chipvpn_device {
	chipvpn_list_node_t node;
	int fd;
	char dev[IF_NAMESIZE];
	int mtu;
	
	chipvpn_list_t peers;

	/* peer lookups by public key, by session index and by allowed ip */
	chipvpn_hashtable_t pubkeys;
	chipvpn_hashtable_t indices;
	chipvpn_trie_t allowedips;

	/* random key for the public key hash, so which keys share a bucket can't be predicted */
	uint8_t pubkey_secret[16];

	uint8_t static_public[CURVE25519_KEY_SIZE];
	uint8_t static_private[CURVE25519_KEY_SIZE];

	/* secret used to make cookies, rotated every CHIPVPN_COOKIE_MAX_AGE */
	chipvpn_cookie_master_t cookie;

	chipvpn_queue_t tx_queue;
	chipvpn_queue_t rx_queue;

	chipvpn_ratelimit_t ratelimit;

	uint64_t last_service;

	char *postup;
	char *postdown;
} chipvpn_device_t;

/*
 * a peer as a config section describes it, for chipvpn_device_add_peer(). the public key names the peer, the other
 * fields are only applied when they are set, and the networks are added to the ones the peer has.
 */
typedef struct {
	uint8_t public[CURVE25519_KEY_SIZE];
	bool ephemeral;
	/* set when it has an address type, a port makes the peer an initiator */
	chipvpn_address_t endpoint;
	bool psk_set;
	uint8_t psk[BLAKE2S_HASH_SIZE];
	bool keepalive_set;
	/* in ms, 0 turns it off */
	uint32_t keepalive;
	/* allowed ips, and the destinations and sources the firewall allows */
	chipvpn_address_t *allowedips;
	size_t allowedips_size;
	chipvpn_address_t *inbound;
	size_t inbound_size;
	chipvpn_address_t *outbound;
	size_t outbound_size;
} chipvpn_peer_config_t;

bool                    chipvpn_device_init(chipvpn_device_t *device);

chipvpn_peer_t         *chipvpn_device_add_peer(chipvpn_device_t *device, const chipvpn_peer_config_t *config);
void                    chipvpn_device_remove_peer(chipvpn_device_t *device, chipvpn_peer_t *peer);
bool                    chipvpn_device_index_peer(chipvpn_device_t *device, chipvpn_peer_t *peer);

uint32_t                chipvpn_device_generate_index(chipvpn_device_t *device);

chipvpn_peer_t         *chipvpn_device_lookup_peer_by_pubkey(chipvpn_device_t *device, const uint8_t *public);
chipvpn_peer_t         *chipvpn_device_lookup_peer_by_address(chipvpn_device_t *device, chipvpn_address_t *address);
chipvpn_peer_t         *chipvpn_device_lookup_peer_by_handshake(chipvpn_device_t *device, uint32_t session_id);
chipvpn_peer_t         *chipvpn_device_lookup_peer_by_session(chipvpn_device_t *device, chipvpn_noise_session_t **session_out, uint32_t session_id);

void                    chipvpn_device_service(chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_ipc_t *ipc);

bool                    chipvpn_device_set_postup(chipvpn_device_t *device, const char *command);
bool                    chipvpn_device_set_postdown(chipvpn_device_t *device, const char *command);

bool                    chipvpn_device_set_name(chipvpn_device_t *device, const char *name);
bool                    chipvpn_device_set_address(chipvpn_device_t *device, chipvpn_address_t *network);
bool                    chipvpn_device_set_mtu(chipvpn_device_t *device, int mtu);
bool                    chipvpn_device_set_txqueuelen(chipvpn_device_t *device, int qlen);
bool                    chipvpn_device_toggle(chipvpn_device_t *device, bool enable);
bool                    chipvpn_device_set_enabled(chipvpn_device_t *device);
bool                    chipvpn_device_set_disabled(chipvpn_device_t *device);
bool                    chipvpn_device_set_private_key(chipvpn_device_t *device, const char *key);

void                    chipvpn_device_preselect(chipvpn_device_t *device, fd_set *rdset, fd_set *wdset, int *max);
void                    chipvpn_device_postselect(chipvpn_device_t *device, fd_set *rdset, fd_set *wdset);

void                    chipvpn_device_cleanup(chipvpn_device_t *device);

#ifdef __cplusplus
}
#endif

#endif