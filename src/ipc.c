#include "ipc.h"
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include "log.h"
#include "util.h"
#include "base64.h"

static bool chipvpn_ipc_io_failed(ssize_t n) {
	return n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR;
}

static size_t chipvpn_ipc_buf_used(const chipvpn_ipc_buf_t *b) {
	return b->w - b->r;
}

static size_t chipvpn_ipc_buf_free(const chipvpn_ipc_buf_t *b) {
	return sizeof(b->data) - chipvpn_ipc_buf_used(b);
}

/* the read and write regions run to the end of data, the rest wraps to the start */
static char *chipvpn_ipc_buf_read_ptr(chipvpn_ipc_buf_t *b) {
	return b->data + (b->r & CHIPVPN_IPC_BUFFER_MASK);
}

static size_t chipvpn_ipc_buf_read_len(const chipvpn_ipc_buf_t *b) {
	return MIN(chipvpn_ipc_buf_used(b), sizeof(b->data) - (b->r & CHIPVPN_IPC_BUFFER_MASK));
}

static char *chipvpn_ipc_buf_write_ptr(chipvpn_ipc_buf_t *b) {
	return b->data + (b->w & CHIPVPN_IPC_BUFFER_MASK);
}

static size_t chipvpn_ipc_buf_write_len(const chipvpn_ipc_buf_t *b) {
	return MIN(chipvpn_ipc_buf_free(b), sizeof(b->data) - (b->w & CHIPVPN_IPC_BUFFER_MASK));
}

/* all or nothing, so a line is never queued in part */
static bool chipvpn_ipc_buf_push(chipvpn_ipc_buf_t *b, const char *src, size_t len) {
	if(len > chipvpn_ipc_buf_free(b)) {
		return false;
	}

	while(len > 0) {
		size_t n = MIN(len, chipvpn_ipc_buf_write_len(b));
		memcpy(chipvpn_ipc_buf_write_ptr(b), src, n);
		b->w += n;
		src  += n;
		len  -= n;
	}

	return true;
}

static void chipvpn_ipc_disconnect(chipvpn_ipc_t *ipc) {
	if(ipc->state == CHIPVPN_IPC_CONNECTED) {
		LOG_WARN("ipc disconnected\n");
	}

	if(ipc->fd >= 0) {
		close(ipc->fd);
	}

	ipc->fd        = -1;
	ipc->last_ping = 0ULL;
	ipc->state     = CHIPVPN_IPC_DISCONNECTED;
	ipc->tx.r      = 0;
	ipc->tx.w      = 0;
	ipc->rx.r      = 0;
	ipc->rx.w      = 0;
}

static void chipvpn_ipc_connect(chipvpn_ipc_t *ipc) {
	/* deadline for this attempt, and the earliest start of the next one */
	ipc->timer = chipvpn_get_tick() + CHIPVPN_IPC_RETRY_MS;

	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return;
	}

	/* select() cannot watch fds >= FD_SETSIZE */
	if(fd >= FD_SETSIZE) {
		close(fd);
		return;
	}

	/* drop a dead controller after ~25 s: keepalive when idle, user timeout with data in flight */
	int on = 1, idle = 10, interval = 5, count = 3, timeout = (idle + interval * count) * 1000;
	setsockopt(fd, SOL_SOCKET,  SO_KEEPALIVE,     &on,       sizeof(on));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE,     &idle,     sizeof(idle));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL,    &interval, sizeof(interval));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT,      &count,    sizeof(count));
	setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout,  sizeof(timeout));

	struct sockaddr_in addr = {0};
	addr.sin_family      = AF_INET;
	addr.sin_addr.s_addr = ipc->addr.ipv4;
	addr.sin_port        = htons(ipc->addr.port);

	if(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 && errno != EINPROGRESS) {
		close(fd);
		return;
	}

	/* an immediate success is also confirmed in postselect, so there is one code path */
	ipc->fd    = fd;
	ipc->state = CHIPVPN_IPC_CONNECTING;
}

bool chipvpn_ipc_init(chipvpn_ipc_t *ipc, const chipvpn_address_t *addr) {
	memset(ipc, 0, sizeof(*ipc));
	ipc->fd        = -1;
	ipc->last_pong = chipvpn_get_tick();

	/* no endpoint, ipc stays idle and never connects */
	if(!addr) {
		return true;
	}

	if(addr->type != CHIPVPN_ADDRESS_IPV4 || addr->port == 0) {
		LOG_ERR("ipc: endpoint must be an ipv4 address and port\n");
		return false;
	}

	ipc->addr = *addr;

	return true;
}

bool chipvpn_ipc_printf(chipvpn_ipc_t *ipc, const char *format, ...) {
	if(ipc->state != CHIPVPN_IPC_CONNECTED) {
		return false;
	}

	char line[CHIPVPN_IPC_BUFFER_SIZE];

	va_list args;
	va_start(args, format);
	int n = vsnprintf(line, sizeof(line), format, args);
	va_end(args);

	/* the whole line must fit, the '\n' replaces vsnprintf's '\0' */
	if(n < 0 || (size_t)n >= sizeof(line)) {
		return false;
	}

	line[n] = '\n';
	return chipvpn_ipc_buf_push(&ipc->tx, line, (size_t)n + 1);
}

bool chipvpn_ipc_readline(chipvpn_ipc_t *ipc, char *line, size_t size) {
	while(true) {
		size_t used = chipvpn_ipc_buf_used(&ipc->rx);
		size_t len  = 0;

		/* find the end of the first line */
		while(len < used && ipc->rx.data[(ipc->rx.r + len) & CHIPVPN_IPC_BUFFER_MASK] != '\n') {
			len++;
		}

		if(len == used) {
			/* a full buffer without '\n' can never become a line */
			if(used == sizeof(ipc->rx.data)) {
				chipvpn_ipc_disconnect(ipc);
			}
			return false;
		}

		/* never hand out a truncated line */
		if(len >= size) {
			chipvpn_ipc_disconnect(ipc);
			return false;
		}

		for(size_t i = 0; i < len; i++) {
			line[i] = ipc->rx.data[(ipc->rx.r + i) & CHIPVPN_IPC_BUFFER_MASK];
		}

		ipc->rx.r += len + 1;

		if(len > 0 && line[len - 1] == '\r') {
			len--;
		}

		line[len]      = '\0';
		ipc->last_pong = chipvpn_get_tick();

		/* consume heartbeat replies internally and check for the next line */
		if(strcmp(line, "pong") == 0) {
			continue;
		}

		return true;
	}
}

bool chipvpn_ipc_send_auth(chipvpn_ipc_t *ipc, const uint8_t *static_public, chipvpn_address_t *address, chipvpn_packet_auth_t *packet) {
	chipvpn_auth_replay_t replay = { .address = *address, .packet = *packet };

	char static_public_b64[64] = {0};
	char replay_b64[512]       = {0};

	b64_encode(static_public, CURVE25519_KEY_SIZE, (uint8_t *)static_public_b64);
	b64_encode((const uint8_t *)&replay, sizeof(replay), (uint8_t *)replay_b64);

	return chipvpn_ipc_printf(ipc, "AUTH %s %s", static_public_b64, replay_b64);
}

void chipvpn_ipc_service(chipvpn_ipc_t *ipc) {
	uint64_t now = chipvpn_get_tick();
	if(
		GTEQ(now, ipc->last_pong + CHIPVPN_IPC_PING_MS) &&
		GTEQ(now, ipc->last_ping + CHIPVPN_IPC_PING_MS) &&
		chipvpn_ipc_printf(ipc, "PING")
	) {
		ipc->last_ping = now;
	}
}

void chipvpn_ipc_preselect(chipvpn_ipc_t *ipc, fd_set *rdset, fd_set *wdset, int *max) {
	if(ipc->addr.type != CHIPVPN_ADDRESS_IPV4 || ipc->addr.port == 0) {
		return;
	}

	bool expired = GTEQ(chipvpn_get_tick(), ipc->timer);

	if(ipc->state == CHIPVPN_IPC_CONNECTING && expired) {
		chipvpn_ipc_disconnect(ipc);
	}

	if(ipc->state == CHIPVPN_IPC_DISCONNECTED && expired) {
		chipvpn_ipc_connect(ipc);
	}

	if(ipc->fd < 0) {
		return;
	}

	if(ipc->state == CHIPVPN_IPC_CONNECTING) {
		/* writable once connect() completes or fails */
		FD_SET(ipc->fd, wdset);
		FD_CLR(ipc->fd, rdset);
	} else {
		if(chipvpn_ipc_buf_free(&ipc->rx) > 0) FD_SET(ipc->fd, rdset); else FD_CLR(ipc->fd, rdset);
		if(chipvpn_ipc_buf_used(&ipc->tx) > 0) FD_SET(ipc->fd, wdset); else FD_CLR(ipc->fd, wdset);
	}

	*max = MAX(*max, ipc->fd);
}

void chipvpn_ipc_postselect(chipvpn_ipc_t *ipc, fd_set *rdset, fd_set *wdset) {
	if(ipc->fd < 0) {
		return;
	}

	if(ipc->state == CHIPVPN_IPC_CONNECTING) {
		if(FD_ISSET(ipc->fd, wdset)) {
			int       err    = 0;
			socklen_t errlen = sizeof(err);
			if(getsockopt(ipc->fd, SOL_SOCKET, SO_ERROR, &err, &errlen) == 0 && err == 0) {
				ipc->state = CHIPVPN_IPC_CONNECTED;
				LOG_INFO("ipc connected\n");
			} else {
				chipvpn_ipc_disconnect(ipc);
			}
		}
		return;
	}

	if(FD_ISSET(ipc->fd, rdset)) {
		size_t len = chipvpn_ipc_buf_write_len(&ipc->rx);
		if(len > 0) {
			ssize_t r = recv(ipc->fd, chipvpn_ipc_buf_write_ptr(&ipc->rx), len, 0);
			if(r > 0) {
				ipc->rx.w += (size_t)r;
			} else if(r == 0 || chipvpn_ipc_io_failed(r)) {
				chipvpn_ipc_disconnect(ipc);
				return;
			}
		}
	}

	if(FD_ISSET(ipc->fd, wdset)) {
		size_t len = chipvpn_ipc_buf_read_len(&ipc->tx);
		if(len > 0) {
			ssize_t w = send(ipc->fd, chipvpn_ipc_buf_read_ptr(&ipc->tx), len, MSG_NOSIGNAL);
			if(w > 0) {
				ipc->tx.r += (size_t)w;
			} else if(chipvpn_ipc_io_failed(w)) {
				chipvpn_ipc_disconnect(ipc);
				return;
			}
		}
	}
}

void chipvpn_ipc_cleanup(chipvpn_ipc_t *ipc) {
	chipvpn_ipc_disconnect(ipc);
	chipvpn_secure_zero(ipc, sizeof(*ipc));

	/* zeroing makes fd = 0, setting to -1 to make sure */
	ipc->fd = -1;
}
