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

/* place peer at slot i of the timer heap */
static void chipvpn_device_timer_set(chipvpn_device_t *device, size_t i, chipvpn_peer_t *peer) {
	device->timers[i] = peer;
	peer->timer_slot  = i + 1;
}

/* move the peer at slot i up past the peers due after it */
static void chipvpn_device_timer_up(chipvpn_device_t *device, size_t i) {
	chipvpn_peer_t *peer = device->timers[i];

	while(i > 0 && LT(peer->timer_due, device->timers[(i - 1) / 2]->timer_due)) {
		chipvpn_device_timer_set(device, i, device->timers[(i - 1) / 2]);
		i = (i - 1) / 2;
	}

	chipvpn_device_timer_set(device, i, peer);
}

/* move the peer at slot i down past the peers due before it */
static void chipvpn_device_timer_down(chipvpn_device_t *device, size_t i) {
	chipvpn_peer_t *peer = device->timers[i];

	for(;;) {
		size_t child = 2 * i + 1;
		if(child >= device->timers_size) {
			break;
		}

		if(child + 1 < device->timers_size && LT(device->timers[child + 1]->timer_due, device->timers[child]->timer_due)) {
			child++;
		}

		if(!LT(device->timers[child]->timer_due, peer->timer_due)) {
			break;
		}

		chipvpn_device_timer_set(device, i, device->timers[child]);
		i = child;
	}

	chipvpn_device_timer_set(device, i, peer);
}

/* file the peer's next timer at due, false when the heap can't grow */
static bool chipvpn_device_timer_schedule(chipvpn_device_t *device, chipvpn_peer_t *peer, uint64_t due) {
	if(!peer->timer_slot) {
		if(device->timers_size == device->timers_capacity) {
			size_t capacity = device->timers_capacity ? device->timers_capacity * 2 : 16U;

			chipvpn_peer_t **timers = realloc(device->timers, capacity * sizeof(*timers));
			if(!timers) {
				return false;
			}

			device->timers          = timers;
			device->timers_capacity = capacity;
		}

		peer->timer_due = due;
		chipvpn_device_timer_set(device, device->timers_size++, peer);
		chipvpn_device_timer_up(device, device->timers_size - 1);
		return true;
	}

	bool earlier = LT(due, peer->timer_due);
	peer->timer_due = due;

	if(earlier) {
		chipvpn_device_timer_up(device, peer->timer_slot - 1);
	} else {
		chipvpn_device_timer_down(device, peer->timer_slot - 1);
	}
	return true;
}

/* take the peer out of the timer heap, which is freed once it is empty, so a zeroed device needs no cleanup */
static void chipvpn_device_timer_cancel(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	if(!peer->timer_slot) {
		return;
	}

	size_t i = peer->timer_slot - 1;
	peer->timer_slot = 0;

	chipvpn_peer_t *last = device->timers[--device->timers_size];
	if(i < device->timers_size) {
		chipvpn_device_timer_set(device, i, last);
		chipvpn_device_timer_up(device, i);
		chipvpn_device_timer_down(device, last->timer_slot - 1);
	}

	if(device->timers_size == 0) {
		free(device->timers);
		device->timers          = NULL;
		device->timers_capacity = 0;
	}
}

/*
 * call it after something happens to the peer that can make a timer due sooner, such as a packet that arms an ack or
 * a new session. a timer that moved later is left where it is, the peer then wakes early and finds nothing due.
 */
void chipvpn_device_wake_peer(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	uint64_t due = chipvpn_peer_next_timer(peer);

	if(!peer->timer_slot || LT(due, peer->timer_due)) {
		chipvpn_device_timer_schedule(device, peer, due);
	}
}

/* the new peer has no key or allowed ips yet, config.c files it with chipvpn_device_sync_peer() as they are set */
chipvpn_peer_t *chipvpn_device_add_peer(chipvpn_device_t *device) {
	chipvpn_peer_t *peer = chipvpn_peer_create();
	if(!peer) {
		return NULL;
	}

	uint64_t now = chipvpn_get_tick();
	peer->last_ipc_tx = now;
	peer->last_ipc_rx = now;

	chipvpn_list_insert(chipvpn_list_end(&device->peers), peer);

	/* the timer heap may need to grow for the new peer */
	if(!chipvpn_device_timer_schedule(device, peer, chipvpn_peer_next_timer(peer))) {
		chipvpn_list_remove(&peer->node);
		chipvpn_peer_free(peer);
		return NULL;
	}

	return peer;
}

void chipvpn_device_remove_peer(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	chipvpn_device_timer_cancel(device, peer);
	chipvpn_list_remove(&peer->node);
	chipvpn_trie_remove(&device->peers_allowedips, &peer->node_allowedips);
	chipvpn_hashtable_remove(&device->peers_pubkey, &peer->node_pubkey);

	for(size_t i = 0; i < 4; i++) {
		chipvpn_hashtable_remove(&device->peers_index, &peer->node_index[i]);
	}

	chipvpn_peer_free(peer);
}

/* file the peer under its key, indices and allowed ips, false when an insert runs out of memory */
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
		if(!chipvpn_trie_insert(&device->peers_allowedips, &peer->config.allow[i], peer, &peer->node_allowedips)) {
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

chipvpn_peer_t *chipvpn_device_lookup_peer_by_address(chipvpn_device_t *device, chipvpn_address_t *address) {
	return chipvpn_trie_lookup(&device->peers_allowedips, address);
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_handshake(chipvpn_device_t *device, uint32_t session_id) {
	if(session_id == 0) {
		return NULL;
	}

	chipvpn_hashtable_node_t *node = chipvpn_hashtable_lookup(&device->peers_index, session_id);
	if(!node || !node->value) {
		return NULL;
	}

	chipvpn_peer_t *peer = (chipvpn_peer_t*)node->value;
	if(session_id != peer->handshake.inbound_id) {
		return NULL;
	}

	return peer;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_session(chipvpn_device_t *device, chipvpn_noise_session_t **session_out, uint32_t session_id) {
	chipvpn_hashtable_node_t *node = chipvpn_hashtable_lookup(&device->peers_index, session_id);
	if(!node || !node->value) {
		return NULL;
	}

	chipvpn_peer_t *peer = (chipvpn_peer_t*)node->value;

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

	b64_encode(peer->config.static_public, CURVE25519_KEY_SIZE, (uint8_t *)b64);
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

/* peers serviced per call at most, so a call never holds up packets for long */
#define CHIPVPN_SERVICE_BATCH 1024U
/* a timer that is still due after the peer was serviced failed to send, it is tried again after this long */
#define CHIPVPN_SERVICE_RETRY 500ULL

/*
 * the peer timers. only the peers whose next timer is due are serviced, the one due first comes first. a peer that has
 * something to send waits while the udp tx queue or the ipc buffer is full, so the main loop sends what is queued
 * first, but for 500 ms at most, after that sends that don't fit fail and are tried again after CHIPVPN_SERVICE_RETRY.
 */
void chipvpn_device_service(chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_ipc_t *ipc) {
	uint64_t now = chipvpn_get_tick();

	if(GTEQ(now, device->last_service + 500ULL)) {
		device->last_service = now;

		if(chipvpn_log_status_enabled()) {
			chipvpn_device_dashboard_render(device);
		}
	}

	for(size_t i = 0; i < CHIPVPN_SERVICE_BATCH && device->timers_size > 0 && GTEQ(now, device->timers[0]->timer_due); i++) {
		chipvpn_peer_t *peer = device->timers[0];

		bool room =
			(!(PEER_REKEY(peer) || PEER_KEEPALIVE(peer)) || udp->tx_queue.total_size - udp->tx_queue.size >= 2U) &&
			(!PEER_CONFIRM(peer) || chipvpn_ipc_room(ipc, 128U));

		if(!room) {
			if(!device->service_waiting) {
				device->service_waiting = now;
			}

			if(LT(now, device->service_waiting + 500ULL)) {
				return;
			}
		}

		device->service_waiting = 0ULL;

		if(PEER_EXPIRE(peer)) {
			chipvpn_device_remove_peer(device, peer);
			continue;
		}

		chipvpn_peer_service(peer, device, udp, ipc);

		/* still due means a send failed, it is tried again later rather than right away */
		uint64_t due = chipvpn_peer_next_timer(peer);
		chipvpn_device_timer_schedule(device, peer, GT(due, now) ? due : now + CHIPVPN_SERVICE_RETRY);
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
		chipvpn_peer_t *peer = (chipvpn_peer_t *)chipvpn_list_begin(&device->peers);
		chipvpn_device_remove_peer(device, peer);
	}
	chipvpn_trie_cleanup(&device->peers_allowedips);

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