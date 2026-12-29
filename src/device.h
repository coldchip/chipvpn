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
#include "trie.h"
#include "hashtable.h"
#include "timer.h"
#include "handshake.h"

#ifdef __linux__
#define IFF_TUN 0x0001
#define IFF_NO_PI 0x1000
#define TUNSETIFF _IOW('T', 202, int)
#define TUNSETPERSIST _IOW('T', 203, int)
#endif

/* a peer that is still due after it was serviced couldn't send, it is serviced again this much later */
#define CHIPVPN_SERVICE_RETRY 500ULL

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
	
	/* master copy, trie, hash and timer lookup of peers */
	chipvpn_list_t      peers;
	chipvpn_trie_t      peers_allow;
	chipvpn_hashtable_t peers_pubkey;
	chipvpn_hashtable_t peers_index;
	chipvpn_timer_t     peers_timer;

	uint8_t static_public[CURVE25519_KEY_SIZE];
	uint8_t static_private[CURVE25519_KEY_SIZE];

	/* secret used to make cookies, rotated every CHIPVPN_COOKIE_MAX_AGE */
	chipvpn_cookie_master_t cookie;

	chipvpn_queue_t tx_queue;
	chipvpn_queue_t rx_queue;

	chipvpn_ratelimit_t ratelimit;

	/* incoming handshakes waiting their turn, and whether the device is under load */
	chipvpn_handshake_queue_t handshake_queue;

	uint64_t last_dashboard;

	char *postup;
	char *postdown;
} chipvpn_device_t;

bool                    chipvpn_device_init(chipvpn_device_t *device);

chipvpn_peer_t         *chipvpn_device_add_peer(chipvpn_device_t *device);
void                    chipvpn_device_remove_peer(chipvpn_device_t *device, chipvpn_peer_t *peer);
bool                    chipvpn_device_sync_peer(chipvpn_device_t *device, chipvpn_peer_t *peer);
void                    chipvpn_device_wake_peer(chipvpn_device_t *device, chipvpn_peer_t *peer);

uint32_t                chipvpn_device_generate_index(chipvpn_device_t *device);

chipvpn_peer_t         *chipvpn_device_lookup_peer_by_pubkey(chipvpn_device_t *device, const uint8_t *public);
chipvpn_peer_t         *chipvpn_device_lookup_peer_by_allowip(chipvpn_device_t *device, chipvpn_address_t *address);
chipvpn_peer_t         *chipvpn_device_lookup_peer_by_handshake(chipvpn_device_t *device, uint32_t index);
chipvpn_peer_t         *chipvpn_device_lookup_peer_by_session(chipvpn_device_t *device, chipvpn_noise_session_t **session_out, uint32_t index);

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
