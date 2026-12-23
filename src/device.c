#include "device.h"
#include "peer.h"
#include "noise.h"
#include "cookie.h"
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <stdio.h>
#include "chipvpn.h"
#include "address.h"
#include "util.h"
#include "base64.h"
#include "log.h"
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <linux/ipv6.h>
#include <errno.h>

bool chipvpn_device_init(chipvpn_device_t *device) {
	chipvpn_secure_zero(device, sizeof(*device));

	if(!chipvpn_secure_random(device->pubkey_secret, sizeof(device->pubkey_secret))) {
		return false;
	}

	int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if(fd < 0) {
		return false;
	}

	struct ifreq ifr = {0};
	ifr.ifr_flags = IFF_TUN | IFF_NO_PI;

	if(ioctl(fd, TUNSETIFF, &ifr) < 0) {
		close(fd);
		return false;
	}

	memset(device->dev, 0, sizeof(device->dev));
	memcpy(device->dev, ifr.ifr_name, IFNAMSIZ - 1);

	if(!chipvpn_device_set_mtu(device, 1420)) {
		close(fd);
		return false;
	}

	device->fd           = fd;
	device->last_service = 0ULL;
	device->postup       = NULL;
	device->postdown     = NULL;
	chipvpn_list_clear(&device->peers);

	if(!chipvpn_queue_init(&device->tx_queue, 4)) {
		close(fd);
		return false;
	}

	if(!chipvpn_queue_init(&device->rx_queue, 4)) {
		chipvpn_queue_cleanup(&device->tx_queue);
		close(fd);
		return false;
	}

	/* init ratelimit */
	if(!chipvpn_ratelimit_init(&device->ratelimit)) {
		chipvpn_queue_cleanup(&device->tx_queue);
		chipvpn_queue_cleanup(&device->rx_queue);
		close(fd);
		return false;
	}

	return true;
}

/* keyed, so nobody can pick public keys that all land in one bucket */
static uint32_t chipvpn_device_pubkey_hash(chipvpn_device_t *device, const uint8_t *public) {
	uint32_t hash = 0;
	blake2s(&hash, sizeof(hash), device->pubkey_secret, sizeof(device->pubkey_secret), public, CURVE25519_KEY_SIZE);
	return hash;
}

/* set what the config sets and add its networks, a network longer than its address is refused */
static bool chipvpn_device_configure_peer(chipvpn_device_t *device, chipvpn_peer_t *peer, const chipvpn_peer_config_t *config) {
	if(config->ephemeral) {
		peer->type = PEER_EPHEMERAL;
	}

	if(config->endpoint.type != CHIPVPN_ADDRESS_NONE) {
		peer->endpoint = config->endpoint;
	}

	if(config->psk_set) {
		memcpy(peer->psk, config->psk, sizeof(peer->psk));
	}

	if(config->keepalive_set) {
		peer->keepalive = config->keepalive;
	}

	for(size_t i = 0; i < config->allowedips_size; i++) {
		if(!chipvpn_trie_insert(&device->allowedips, &config->allowedips[i], peer, &peer->allowedips)) {
			return false;
		}
	}

	for(size_t i = 0; i < config->inbound_size; i++) {
		if(!chipvpn_trie_insert(&peer->firewall_inbound, &config->inbound[i], peer, NULL)) {
			return false;
		}
	}

	for(size_t i = 0; i < config->outbound_size; i++) {
		if(!chipvpn_trie_insert(&peer->firewall_outbound, &config->outbound[i], peer, NULL)) {
			return false;
		}
	}

	return true;
}

/*
 * add the peer a config describes, or update the peer that already has its public key, as a public key names one
 * peer. NULL when the key is all zero, a network is longer than its address or memory runs out, a new peer is then
 * not added and an update may have been applied in part.
 */
chipvpn_peer_t *chipvpn_device_add_peer(chipvpn_device_t *device, const chipvpn_peer_config_t *config) {
	static const uint8_t none[CURVE25519_KEY_SIZE] = {0};

	if(memcmp(config->public, none, sizeof(none)) == 0) {
		return NULL;
	}

	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_pubkey(device, config->public);
	if(peer) {
		return chipvpn_device_configure_peer(device, peer, config) ? peer : NULL;
	}

	peer = chipvpn_peer_create();
	if(!peer) {
		return NULL;
	}

	memcpy(peer->static_public, config->public, sizeof(peer->static_public));

	/* the ipc confirmation timers start when the peer is added */
	peer->last_ipc_tx = chipvpn_get_tick();
	peer->last_ipc_rx = peer->last_ipc_tx;

	chipvpn_list_insert(chipvpn_list_end(&device->peers), peer);
	peer->device = device;

	if(!chipvpn_device_index_peer(device, peer) || !chipvpn_device_configure_peer(device, peer, config)) {
		chipvpn_device_remove_peer(device, peer);
		chipvpn_peer_free(peer);
		return NULL;
	}

	return peer;
}

void chipvpn_device_remove_peer(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	if(peer->device != device) {
		return;
	}

	chipvpn_trie_remove(&device->allowedips, &peer->allowedips);

	for(size_t i = 0; i < PEER_MAX_INDICES; i++) {
		chipvpn_hashtable_remove(&device->indices, &peer->index[i]);
	}

	chipvpn_hashtable_remove(&device->pubkeys, &peer->pubkey);
	chipvpn_list_remove(&peer->node);

	peer->device = NULL;
}

/*
 * file the peer under its public key and the indices of its handshake and sessions, chipvpn_device_add_peer() calls
 * it for a new peer and noise for every new handshake index. an index stays filed while it moves from the handshake
 * to a session, and after that session ends until the next call, so lookups check that it is still in use and it is
 * never handed out twice.
 */
bool chipvpn_device_index_peer(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	/* only peers added to this device, so removing them clears every entry */
	if(peer->device != device) {
		return false;
	}

	const uint32_t index[PEER_MAX_INDICES] = {
		peer->handshake.inbound_id,
		peer->keyring.prev.inbound.id,
		peer->keyring.curr.inbound.id,
		peer->keyring.next.inbound.id
	};

	bool     success = true;
	uint32_t hash    = chipvpn_device_pubkey_hash(device, peer->static_public);

	/* refile only when the key changed, not for every new index */
	if(!chipvpn_hashtable_linked(&peer->pubkey) || peer->pubkey.hash != hash) {
		chipvpn_hashtable_remove(&device->pubkeys, &peer->pubkey);
		success = chipvpn_hashtable_insert(&device->pubkeys, &peer->pubkey, hash, peer);
	}

	for(size_t i = 0; i < PEER_MAX_INDICES; i++) {
		chipvpn_hashtable_remove(&device->indices, &peer->index[i]);

		if(index[i] != 0U && !chipvpn_hashtable_insert(&device->indices, &peer->index[i], index[i], peer)) {
			success = false;
		}
	}

	return success;
}

uint32_t chipvpn_device_generate_index(chipvpn_device_t *device) {
	for(int i = 0; i < 16; i++) {
		uint32_t index = 0;

		if(!chipvpn_secure_random((uint8_t *)&index, sizeof(index))) {
			return 0;
		}

		if(index == 0) {
			continue;
		}

		if(chipvpn_hashtable_lookup(&device->indices, index) != NULL) {
			continue;
		}

		return index;
	}

	return 0;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_pubkey(chipvpn_device_t *device, const uint8_t *public) {
	for(chipvpn_hashtable_node_t *n = chipvpn_hashtable_lookup(&device->pubkeys, chipvpn_device_pubkey_hash(device, public)); n; n = chipvpn_hashtable_next(n)) {
		chipvpn_peer_t *peer = n->value;

		if(chipvpn_secure_memcmp(public, peer->static_public, sizeof(peer->static_public)) == 0) {
			return peer;
		}
	}
	return NULL;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_address(chipvpn_device_t *device, chipvpn_address_t *address) {
	return chipvpn_trie_lookup(&device->allowedips, address);
}

/* the peer that index was filed for, the index may be its handshake, one of its sessions or neither anymore */
static chipvpn_peer_t *chipvpn_device_lookup_peer_by_index(chipvpn_device_t *device, uint32_t index) {
	chipvpn_hashtable_node_t *node = chipvpn_hashtable_lookup(&device->indices, index);
	return node ? node->value : NULL;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_handshake(chipvpn_device_t *device, uint32_t session_id) {
	if(session_id == 0) {
		return NULL;
	}

	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_index(device, session_id);
	if(!peer || session_id != peer->handshake.inbound_id) {
		return NULL;
	}

	return peer;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_session(chipvpn_device_t *device, chipvpn_noise_session_t **session_out, uint32_t session_id) {
	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_index(device, session_id);
	if(!peer) {
		return NULL;
	}

	chipvpn_noise_session_t *session = chipvpn_noise_lookup_session(&peer->keyring, session_id);
	if(!session) {
		return NULL;
	}

	if(session_out) {
		*session_out = session;
	}
	return peer;
}

static const char *const dashboard_status[] = {
	[DASHBOARD_OFFLINE]     = "○",
	[DASHBOARD_HANDSHAKING] = "\x1b[1;33m◌\x1b[0m",
	[DASHBOARD_ONLINE]      = "\x1b[1;32m●\x1b[0m"
};

static const char *const dashboard_label[] = {
	[DASHBOARD_OFFLINE]     = "offline",
	[DASHBOARD_HANDSHAKING] = "handshaking",
	[DASHBOARD_ONLINE]      = "online"
};

static char   dashboard_buffer[CHIPVPN_DASHBOARD_SIZE];
static size_t dashboard_size = 0;

#define DASHBOARD_LINE(fmt, ...) chipvpn_device_dashboard_append(DASHBOARD_DIM fmt DASHBOARD_EOL, __VA_ARGS__)

static __attribute__((format(printf, 1, 2))) void chipvpn_device_dashboard_append(const char *fmt, ...) {
	size_t room = sizeof(dashboard_buffer) - dashboard_size;

	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(dashboard_buffer + dashboard_size, room, fmt, ap);
	va_end(ap);

	if(n < 0 || (size_t)n >= room) {
		dashboard_buffer[dashboard_size] = '\0';
		return;
	}

	dashboard_size += (size_t)n;
}

static int chipvpn_device_dashboard_state(chipvpn_peer_t *peer) {
	if(SESSION_ACTIVE(&peer->keyring.curr)) {
		return DASHBOARD_ONLINE;
	}

	if(peer->handshake.inbound_id != 0U || SESSION_ACTIVE(&peer->keyring.next)) {
		return DASHBOARD_HANDSHAKING;
	}

	return DASHBOARD_OFFLINE;
}

static void chipvpn_device_dashboard_endpoint(chipvpn_peer_t *peer, char *out, size_t size) {
	chipvpn_address_t *ep = (peer->address.type != CHIPVPN_ADDRESS_NONE) ? &peer->address : &peer->endpoint;
	const char *ip = chipvpn_address_to_char(ep);

	switch(ep->type) {
		case CHIPVPN_ADDRESS_IPV4: {
			snprintf(out, size, "%s:%u", ip, ep->port);
		}
		break;
		case CHIPVPN_ADDRESS_IPV6: {
			if(snprintf(out, size, "[%s]:%u", ip, ep->port) > 21) {
				snprintf(out, size, "[%.11s..]:%u", ip, ep->port);
			}
		}
		break;
		default: {
			snprintf(out, size, "%s", dashboard_label[DASHBOARD_ONLINE]);
		}
		break;
	}
}

static void chipvpn_device_dashboard_peer(size_t rank, chipvpn_peer_t *peer, uint64_t now) {
	int         state = chipvpn_device_dashboard_state(peer);
	const char *type  = peer->type == PEER_EPHEMERAL ? "(E)" : "(P)";

	char b64[64] = {0};
	char key[24];
	char ep[32];
	char tx[32];
	char rx[32];
	char hs[32] = "-";

	b64_encode(peer->static_public, CURVE25519_KEY_SIZE, (uint8_t *)b64);
	snprintf(key, sizeof(key), "%.6s..%.4s %s", b64, b64 + 40, type);

	if(state == DASHBOARD_ONLINE) {
		chipvpn_device_dashboard_endpoint(peer, ep, sizeof(ep));
		snprintf(hs, sizeof(hs), "%llus", (unsigned long long)((now - peer->keyring.curr.last_created) / 1000ULL));
	} else {
		snprintf(ep, sizeof(ep), "%s", dashboard_label[state]);
	}

	snprintf(tx, sizeof(tx), "%s", chipvpn_format_bytes(peer->tx));
	snprintf(rx, sizeof(rx), "%s", chipvpn_format_bytes(peer->rx));

	DASHBOARD_LINE("┃ %zu. %s  %-16s  %-21.21s  %10s  %10s  " DASHBOARD_DIM "%5s ┃", rank, dashboard_status[state], key, ep, tx, rx, hs);
}

static void chipvpn_device_dashboard_render(chipvpn_device_t *device) {
	dashboard_size      = 0;
	dashboard_buffer[0] = '\0';

	DASHBOARD_LINE("┏%s┓", DASHBOARD_RULE);
	DASHBOARD_LINE("┃ " DASHBOARD_BOLD "%-2s    %-16s  %-21s  %10s  %10s  %5s" DASHBOARD_DIM " ┃", "#", "PEER (TOP " DASHBOARD_STR(CHIPVPN_DASHBOARD_TOP_PEERS) ")", "ENDPOINT", "TX", "RX", "HS");
	DASHBOARD_LINE("┣%s┫", DASHBOARD_RULE);

	size_t rank = 0;
	for(chipvpn_list_node_t *p = chipvpn_list_begin(&device->peers); p != chipvpn_list_end(&device->peers) && rank < CHIPVPN_DASHBOARD_TOP_PEERS; p = chipvpn_list_next(p)) {
		chipvpn_device_dashboard_peer(++rank, (chipvpn_peer_t*)p, chipvpn_get_tick());
	}

	if(rank == 0) {
		DASHBOARD_LINE("┃ %-76s ┃", "no peers");
	}

	DASHBOARD_LINE("┗%s┛", DASHBOARD_RULE);

	chipvpn_log_status("%s", dashboard_buffer);
}

void chipvpn_device_service(chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_ipc_t *ipc) {
	uint64_t now = chipvpn_get_tick();

	if(!GTEQ(now, device->last_service + 500ULL)) {
		return;
	}

	device->last_service = now;

	chipvpn_list_node_t *p = chipvpn_list_begin(&device->peers);
	while(p != chipvpn_list_end(&device->peers)) {
		chipvpn_peer_t *peer = (chipvpn_peer_t *)p;
		p = chipvpn_list_next(p);

		if(PEER_EXPIRE(peer)) {
			chipvpn_device_remove_peer(device, peer);
			chipvpn_peer_free(peer);
			continue;
		}

		chipvpn_peer_service(peer, device, udp, ipc);
	}

	if(chipvpn_log_status_enabled()) {
		chipvpn_device_dashboard_render(device);
	}
}

bool chipvpn_device_set_postup(chipvpn_device_t *device, const char *command) {
	if(device->postup) {
		free(device->postup);
	}

	device->postup = chipvpn_strdup(command);

	if(!device->postup) {
		return false;
	}
	return true;
}

bool chipvpn_device_set_postdown(chipvpn_device_t *device, const char *command) {
	if(device->postdown) {
		free(device->postdown);
	}

	device->postdown = chipvpn_strdup(command);

	if(!device->postdown) {
		return false;
	}
	return true;
}

bool chipvpn_device_set_name(chipvpn_device_t *device, const char *name) {
	size_t len = strlen(name);
	if(len == 0 || len >= IFNAMSIZ) {
		return false;
	}

	struct ifreq ifr = {0};

	memcpy(ifr.ifr_name, device->dev, IFNAMSIZ - 1);
	memcpy(ifr.ifr_newname, name, len);

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return false;
	}

	int result = ioctl(fd, SIOCSIFNAME, &ifr);

	close(fd);

	if(result < 0) {
		return false;
	}

	memset(device->dev, 0, sizeof(device->dev));
	memcpy(device->dev, name, len);
	return true;
}

bool chipvpn_device_set_address(chipvpn_device_t *device, chipvpn_address_t *network) {
	int domain;

	switch(network->type) {
		case CHIPVPN_ADDRESS_IPV4: {
			if(network->prefix > 32) {
				return false;
			}
			domain = AF_INET;
		}
		break;
		case CHIPVPN_ADDRESS_IPV6: {
			if(network->prefix > 128) {
				return false;
			}
			domain = AF_INET6;
		}
		break;
		default:
			return false;
	}

	struct ifreq ifr = {0};
	memcpy(ifr.ifr_name, device->dev, IFNAMSIZ - 1);

	int fd = socket(domain, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return false;
	}

	bool success = false;

	if(network->type == CHIPVPN_ADDRESS_IPV4) {
		struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;

		sa->sin_family = AF_INET;
		sa->sin_addr.s_addr = network->ipv4;

		if(ioctl(fd, SIOCSIFADDR, &ifr) == 0) {
			uint32_t mask = network->prefix == 0 ? 0 : UINT32_MAX << (32U - network->prefix);

			sa->sin_addr.s_addr = htonl(mask);
			success = ioctl(fd, SIOCSIFNETMASK, &ifr) == 0;
		}
	} else {
		if(ioctl(fd, SIOCGIFINDEX, &ifr) == 0) {
			struct in6_ifreq ifr6 = {0};
			ifr6.ifr6_prefixlen = network->prefix;
			ifr6.ifr6_ifindex   = ifr.ifr_ifindex;
			memcpy(&ifr6.ifr6_addr, network->ipv6, sizeof(ifr6.ifr6_addr));

			success = ioctl(fd, SIOCSIFADDR, &ifr6) == 0;
		}
	}

	close(fd);
	return success;
}

bool chipvpn_device_set_mtu(chipvpn_device_t *device, int mtu) {
	if(CHACHA20_POLY1305_ENC_LEN(mtu) + sizeof(chipvpn_packet_data_t) > QUEUE_ENTRY_SIZE) {
		return false;
	}

	struct ifreq ifr = {0};
	memcpy(ifr.ifr_name, device->dev, IFNAMSIZ - 1);
	ifr.ifr_mtu = mtu;

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return false;
	}

	bool success = ioctl(fd, SIOCSIFMTU, &ifr) == 0;
	close(fd);

	if(success) {
		device->mtu = mtu;
	}

	return success;
}


bool chipvpn_device_set_txqueuelen(chipvpn_device_t *device, int qlen) {
	struct ifreq ifr = {0};
	memcpy(ifr.ifr_name, device->dev, IFNAMSIZ - 1);
	ifr.ifr_qlen = qlen;

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return false;
	}

	bool success = ioctl(fd, SIOCSIFTXQLEN, &ifr) == 0;
	close(fd);

	return success;
}

bool chipvpn_device_toggle(chipvpn_device_t *device, bool enable) {
	struct ifreq ifr = {0};
	memcpy(ifr.ifr_name, device->dev, IFNAMSIZ - 1);

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return false;
	}

	if(ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
		close(fd);
		return false;
	}

	bool is_enabled = (ifr.ifr_flags & IFF_UP) != 0;
	if(is_enabled == enable) {
		close(fd);
		return true;
	}

	if(enable) {
		ifr.ifr_flags |= IFF_UP;
	} else {
		ifr.ifr_flags &= (short)~IFF_UP;
	}

	bool success = ioctl(fd, SIOCSIFFLAGS, &ifr) == 0;
	close(fd);

	return success;
}


static void chipvpn_device_run_hook(const char *cmd) {
	if(!cmd || !*cmd) {
		return;
	}

	if(chipvpn_run_command(cmd)) {
		LOG_INFO("[shell] %s\n", cmd);
	} else {
		LOG_ERR("[shell] failed: %s\n", cmd);
	}
}

bool chipvpn_device_set_enabled(chipvpn_device_t *device) {
	if(!chipvpn_device_toggle(device, true)) {
		return false;
	}

	chipvpn_device_run_hook(device->postup);

	return true;
}

bool chipvpn_device_set_disabled(chipvpn_device_t *device) {
	chipvpn_device_run_hook(device->postdown);

	if(!chipvpn_device_toggle(device, false)) {
		return false;
	}

	return true;
}

bool chipvpn_device_set_private_key(chipvpn_device_t *device, const char *key) {
	if(strlen(key) != 44) {
		return false;
	}

	if(b64_decode((const uint8_t*)key, strlen(key), device->static_private) != CURVE25519_KEY_SIZE) {
		return false;
	}

	device->static_private[0] &= 248;
	device->static_private[31] = (device->static_private[31] & 127) | 64;

	const uint8_t basepoint[CURVE25519_KEY_SIZE] = {9};
	return curve25519(device->static_public, device->static_private, basepoint);
}

static inline bool chipvpn_device_raw_read(chipvpn_device_t *device, chipvpn_queue_entry_t *entry) {
	ssize_t r = read(device->fd, entry->buffer, sizeof(entry->buffer));
	if(r <= 0) {
		return false;
	}

	entry->size = (uint16_t)r;

	return true;
}

static inline bool chipvpn_device_raw_write(chipvpn_device_t *device, chipvpn_queue_entry_t *entry) {
	ssize_t w = write(device->fd, entry->buffer, entry->size);
	if(w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
		return false;
	}

	entry->size = 0u;

	return true;
}

void chipvpn_device_preselect(chipvpn_device_t *device, fd_set *rdset, fd_set *wdset, int *max) {
	if(chipvpn_queue_push_acquire(&device->rx_queue)) FD_SET(device->fd, rdset); else FD_CLR(device->fd, rdset);
	if(chipvpn_queue_pop_acquire(&device->tx_queue))  FD_SET(device->fd, wdset); else FD_CLR(device->fd, wdset);
	
	*max = MAX(*max, device->fd);
}

void chipvpn_device_postselect(chipvpn_device_t *device, fd_set *rdset, fd_set *wdset) {
	if(FD_ISSET(device->fd, rdset)) {
		chipvpn_queue_entry_t *entry = chipvpn_queue_push_acquire(&device->rx_queue);
		if(entry && chipvpn_device_raw_read(device, entry)) {
			chipvpn_queue_push_commit(&device->rx_queue);
		}
	}

	if(FD_ISSET(device->fd, wdset)) {
		chipvpn_queue_entry_t *entry = chipvpn_queue_pop_acquire(&device->tx_queue);
		if(entry && chipvpn_device_raw_write(device, entry)) {
			chipvpn_queue_pop_commit(&device->tx_queue);
		}
	}
}

void chipvpn_device_cleanup(chipvpn_device_t *device) {
	while(!chipvpn_list_empty(&device->peers)) {
		chipvpn_peer_t *peer = (chipvpn_peer_t*)chipvpn_list_front(&device->peers);
		chipvpn_device_remove_peer(device, peer);
		chipvpn_peer_free(peer);
	}

	chipvpn_device_set_disabled(device);

	chipvpn_ratelimit_cleanup(&device->ratelimit);

	chipvpn_queue_cleanup(&device->tx_queue);
	chipvpn_queue_cleanup(&device->rx_queue);

	close(device->fd);

	if(device->postup) {
		free(device->postup);
	}

	if(device->postdown) {
		free(device->postdown);
	}

	chipvpn_secure_zero(device, sizeof(*device));
}