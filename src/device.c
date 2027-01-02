#include "device.h"
#include "peer.h"
#include "noise.h"
#include "cookie.h"
#include <stdint.h>
#include <inttypes.h>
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

	int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if(fd < 0) {
		return false;
	}

	/* select() cannot watch fds >= FD_SETSIZE */
	if(fd >= FD_SETSIZE) {
		close(fd);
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

	device->fd             = fd;
	device->last_dashboard = 0ULL;
	device->postup         = NULL;
	device->postdown       = NULL;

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

/* the new peer has no key or allowed ips yet, config.c calls it with chipvpn_device_sync_peer() as they are being set */
chipvpn_peer_t *chipvpn_device_add_peer(chipvpn_device_t *device) {
	chipvpn_peer_t *peer = chipvpn_peer_create();
	if(!peer) {
		return NULL;
	}

	uint64_t now = chipvpn_get_tick();
	peer->last_ipc_tx = now;
	peer->last_ipc_rx = now;

	/* nothing is armed yet, the peer is filed with nothing due */
	if(!chipvpn_timer_insert(&device->peers_timer, &peer->node_timer, CHIPVPN_TIMER_NEVER, peer)) {
		chipvpn_peer_free(peer);
		return NULL;
	}

	/* woken like after any other change, so its next event is worked out in one place */
	chipvpn_device_wake_peer(device, peer);

	chipvpn_list_insert(&device->peers, &peer->node, peer);

	return peer;
}

/* removes peer and clean up any lookups of itself from device */
void chipvpn_device_remove_peer(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	chipvpn_list_remove(&device->peers, &peer->node);
	chipvpn_timer_remove(&device->peers_timer, &peer->node_timer);
	chipvpn_trie_remove(&device->peers_allow, &peer->node_allow);
	chipvpn_hashtable_remove(&device->peers_pubkey, &peer->node_pubkey);

	for(size_t i = 0; i < 4; i++) {
		chipvpn_hashtable_remove(&device->peers_index, &peer->node_index[i]);
	}

	chipvpn_peer_free(peer);
}

/* needs to be called for any updates to the peer that affects the peer's timer trajectory */
void chipvpn_device_wake_peer(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	uint64_t next = chipvpn_peer_next_event(peer);

	if(next < peer->node_timer.at) {
		chipvpn_timer_update(&device->peers_timer, &peer->node_timer, next);
	}
}

/* update the device's hashtable and patricia trie lookup with peer's pubkey and allowedips */
bool chipvpn_device_sync_peer(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	bool success = true;

	uint32_t pubkey_hash = chipvpn_hashtable_hash(peer->config.static_public, sizeof(peer->config.static_public));

	if(!chipvpn_hashtable_linked(&peer->node_pubkey) || peer->node_pubkey.hash != pubkey_hash) {
		chipvpn_hashtable_remove(&device->peers_pubkey, &peer->node_pubkey);

		if(!chipvpn_hashtable_insert(&device->peers_pubkey, &peer->node_pubkey, pubkey_hash, peer)) {
			success = false;
		}
	}

	/* the sessions first, they usually pick up the index the handshake slot is about to drop */
	const uint32_t index[4] = {
		peer->keyring.prev.inbound.id,
		peer->keyring.curr.inbound.id,
		peer->keyring.next.inbound.id,
		peer->handshake.inbound_id
	};

	for(size_t i = 0; i < 4; i++) {
		/* a slot already filed under its index stays */
		if(chipvpn_hashtable_linked(&peer->node_index[i]) && peer->node_index[i].hash == index[i]) {
			continue;
		}

		chipvpn_hashtable_remove(&device->peers_index, &peer->node_index[i]);

		/* an empty slot isn't filed */
		if(index[i] != 0U && !chipvpn_hashtable_insert(&device->peers_index, &peer->node_index[i], index[i], peer)) {
			success = false;
		}
	}

	for(size_t i = 0; i < peer->config.allow_size; i++) {
		if(!chipvpn_trie_insert(&device->peers_allow, &peer->config.allow[i], peer, &peer->node_allow)) {
			success = false;
		}
	}

	return success;
}

/* securely returns an empty index of which no peers has used */
uint32_t chipvpn_device_generate_index(chipvpn_device_t *device) {
	for(int i = 0; i < 16; i++) {
		uint32_t index = 0;

		if(!chipvpn_secure_random((uint8_t *)&index, sizeof(index))) {
			return 0;
		}

		if(index == 0) {
			continue;
		}

		/* an expired index stays filed until its peer's next handshake, handing it out again would hide the new owner */
		if(chipvpn_hashtable_lookup(&device->peers_index, index) != NULL) {
			continue;
		}

		return index;
	}

	return 0;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_pubkey(chipvpn_device_t *device, const uint8_t *public) {
	for(chipvpn_hashtable_node_t *n = chipvpn_hashtable_lookup(&device->peers_pubkey, chipvpn_hashtable_hash(public, CURVE25519_KEY_SIZE)); n; n = chipvpn_hashtable_next(n)) {
		chipvpn_peer_t *peer = n->value;

		if(chipvpn_secure_memcmp(public, peer->config.static_public, sizeof(peer->config.static_public)) == 0) {
			return peer;
		}
	}
	return NULL;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_allowip(chipvpn_device_t *device, chipvpn_address_t *address) {
	return chipvpn_trie_lookup(&device->peers_allow, address);
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_handshake(chipvpn_device_t *device, uint32_t index) {
	if(index == 0) {
		return NULL;
	}

	chipvpn_hashtable_node_t *node = chipvpn_hashtable_lookup(&device->peers_index, index);
	if(!node || !node->value) {
		return NULL;
	}

	chipvpn_peer_t *peer = (chipvpn_peer_t *)node->value;
	if(index != peer->handshake.inbound_id) {
		return NULL;
	}

	return peer;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_index(chipvpn_device_t *device, chipvpn_noise_session_t **session_out, uint32_t index) {
	chipvpn_hashtable_node_t *node = chipvpn_hashtable_lookup(&device->peers_index, index);
	if(!node || !node->value) {
		return NULL;
	}

	chipvpn_peer_t *peer = (chipvpn_peer_t *)node->value;

	chipvpn_noise_session_t *session = chipvpn_noise_keyring_lookup(&peer->keyring, index);
	if(!session) {
		return NULL;
	}

	if(session_out) {
		*session_out = session;
	}
	return peer;
}

static const char *const chipvpn_device_dashboard_status[] = {
	[CHIPVPN_DASHBOARD_OFFLINE]     = "○",
	[CHIPVPN_DASHBOARD_HANDSHAKING] = "\x1b[1;33m◌\x1b[0m",
	[CHIPVPN_DASHBOARD_ONLINE]      = "\x1b[1;32m●\x1b[0m"
};

static const char *const chipvpn_device_dashboard_label[] = {
	[CHIPVPN_DASHBOARD_OFFLINE]     = "offline",
	[CHIPVPN_DASHBOARD_HANDSHAKING] = "handshaking",
	[CHIPVPN_DASHBOARD_ONLINE]      = "online"
};

static char   chipvpn_device_dashboard_buffer[CHIPVPN_DASHBOARD_SIZE];
static size_t chipvpn_device_dashboard_size = 0;

#define DASHBOARD_LINE(fmt, ...) chipvpn_device_dashboard_append(DASHBOARD_DIM fmt DASHBOARD_EOL, __VA_ARGS__)

static __attribute__((format(printf, 1, 2))) void chipvpn_device_dashboard_append(const char *fmt, ...) {
	size_t room = sizeof(chipvpn_device_dashboard_buffer) - chipvpn_device_dashboard_size;

	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(chipvpn_device_dashboard_buffer + chipvpn_device_dashboard_size, room, fmt, ap);
	va_end(ap);

	if(n < 0 || (size_t)n >= room) {
		chipvpn_device_dashboard_buffer[chipvpn_device_dashboard_size] = '\0';
		return;
	}

	chipvpn_device_dashboard_size += (size_t)n;
}

static int chipvpn_device_dashboard_state(chipvpn_peer_t *peer) {
	if(chipvpn_noise_session_active(&peer->keyring.curr)) {
		return CHIPVPN_DASHBOARD_ONLINE;
	}

	if(peer->handshake.inbound_id != 0U || chipvpn_noise_session_active(&peer->keyring.next)) {
		return CHIPVPN_DASHBOARD_HANDSHAKING;
	}

	return CHIPVPN_DASHBOARD_OFFLINE;
}

static void chipvpn_device_dashboard_endpoint(chipvpn_peer_t *peer, char *out, size_t size) {
	chipvpn_address_t *ep = (peer->address.type != CHIPVPN_ADDRESS_NONE) ? &peer->address : &peer->config.endpoint;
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
			snprintf(out, size, "%s", chipvpn_device_dashboard_label[CHIPVPN_DASHBOARD_ONLINE]);
		}
		break;
	}
}

static void chipvpn_device_dashboard_peer(size_t rank, chipvpn_peer_t *peer, uint64_t now) {
	int         state = chipvpn_device_dashboard_state(peer);
	const char *type  = peer->type == CHIPVPN_PEER_EPHEMERAL ? "(E)" : "(P)";

	char b64[64] = {0};
	char key[24];
	char ep[32];
	char tx[32];
	char rx[32];
	char hs[32] = "-";

	chipvpn_base64_encode(b64, sizeof(b64), peer->config.static_public, CURVE25519_KEY_SIZE);
	snprintf(key, sizeof(key), "%.6s..%.4s %s", b64, b64 + 40, type);

	if(state == CHIPVPN_DASHBOARD_ONLINE) {
		chipvpn_device_dashboard_endpoint(peer, ep, sizeof(ep));

		uint64_t seconds = (now - peer->keyring.curr.last_created) / 1000ULL;
		snprintf(hs, sizeof(hs), "%" PRIu64 "s", seconds);
	} else {
		snprintf(ep, sizeof(ep), "%s", chipvpn_device_dashboard_label[state]);
	}

	snprintf(tx, sizeof(tx), "%s", chipvpn_format_bytes(peer->tx));
	snprintf(rx, sizeof(rx), "%s", chipvpn_format_bytes(peer->rx));

	DASHBOARD_LINE("┃ %zu. %s  %-16s  %-21.21s  %10s  %10s  " DASHBOARD_DIM "%5s ┃", rank, chipvpn_device_dashboard_status[state], key, ep, tx, rx, hs);
}

static void chipvpn_device_dashboard_render(chipvpn_device_t *device) {
	chipvpn_device_dashboard_size      = 0;
	chipvpn_device_dashboard_buffer[0] = '\0';

	DASHBOARD_LINE("┏%s┓", DASHBOARD_RULE);
	DASHBOARD_LINE("┃ " DASHBOARD_BOLD "%-2s    %-16s  %-21s  %10s  %10s  %5s" DASHBOARD_DIM " ┃", "#", "PEER (TOP " DASHBOARD_STR(CHIPVPN_DASHBOARD_TOP_PEERS) ")", "ENDPOINT", "TX", "RX", "HS");
	DASHBOARD_LINE("┣%s┫", DASHBOARD_RULE);

	size_t rank = 0;
	for(chipvpn_peer_t *peer = chipvpn_list_front(&device->peers); peer && rank < CHIPVPN_DASHBOARD_TOP_PEERS; peer = chipvpn_list_next(&peer->node)) {
		chipvpn_device_dashboard_peer(++rank, peer, chipvpn_get_tick());
	}

	if(rank == 0) {
		DASHBOARD_LINE("┃ %-76s ┃", "no peers");
	}

	DASHBOARD_LINE("┗%s┛", DASHBOARD_RULE);

	chipvpn_log_status("%s", chipvpn_device_dashboard_buffer);
}

void chipvpn_device_service(chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_ipc_t *ipc) {
	uint64_t now = chipvpn_get_tick();

	/*
	 * the peers whose next event is due, earliest first. the loop stops while the udp tx queue is full, the peers
	 * left are still due and go first on the next call, after the main loop has sent what is queued. the ipc buffer
	 * isn't waited for like that, an ipc server that stops reading would hold up every peer's timers.
	 */
	chipvpn_peer_t *peer = NULL;
	while(chipvpn_queue_push_acquire(&udp->tx_queue) && (peer = chipvpn_timer_due(&device->peers_timer, now))) {
		if(chipvpn_peer_expire_due(peer)) {
			chipvpn_device_remove_peer(device, peer);
			continue;
		}

		uint64_t next = chipvpn_peer_service(peer, device, udp, ipc);

		/* still due means a send failed, the peer is tried again later rather than right away */
		chipvpn_timer_update(&device->peers_timer, &peer->node_timer, (next > now) ? next : now + CHIPVPN_SERVICE_RETRY);
	}

	if(chipvpn_log_status_enabled() && (now >= device->last_dashboard + 500ULL)) {
		device->last_dashboard = now;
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
	if(CHACHA20_POLY1305_ENC_LEN(mtu) + sizeof(chipvpn_packet_data_t) > CHIPVPN_QUEUE_ENTRY_SIZE) {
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
		CHIPVPN_LOG_INFO("[shell] %s\n", cmd);
	} else {
		CHIPVPN_LOG_ERR("[shell] failed: %s\n", cmd);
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
	if(!chipvpn_base64_decode(device->static_private, CURVE25519_KEY_SIZE, key)) {
		return false;
	}

	device->static_private[0] &= 248;
	device->static_private[31] = (device->static_private[31] & 127) | 64;

	return chipvpn_curve25519_derive_public(device->static_public, device->static_private);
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
	if(chipvpn_queue_push_acquire(&device->rx_queue)) {
		FD_SET(device->fd, rdset);
	} else {
		FD_CLR(device->fd, rdset);
	}
	
	if(chipvpn_queue_pop_acquire(&device->tx_queue)) {
		FD_SET(device->fd, wdset);
	} else {
		FD_CLR(device->fd, wdset);
	}

	*max = CHIPVPN_MAX(*max, device->fd);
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
		chipvpn_device_remove_peer(device, chipvpn_list_front(&device->peers));
	}
	chipvpn_trie_cleanup(&device->peers_allow);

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
