#include "util.h"
#include "base64.h"
#include "curve25519.h"
#include "chacha20poly1305.h"
#include "poly1305.h"
#include <stdlib.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <stdint.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <stddef.h>
#include <time.h>
#include <stdarg.h>
#include <signal.h>

char *chipvpn_strdup(const char *s) {
	size_t len = strlen(s) + 1;
	void *new = malloc(len);
	if(new == NULL) {
		return NULL;
	}
	return (char *)memcpy(new, s, len);
}

char *chipvpn_read_file(const char *file) {
	FILE *infp = fopen(file, "rb");
	if(!infp) {
		return NULL;
	}
	fseek(infp, 0, SEEK_END);
	long fsize = ftell(infp);
	char *p = malloc(fsize + 1);
	fseek(infp, 0, SEEK_SET);

	if(fread((char *)p, 1, fsize, infp)) {}

	fclose(infp);
	*(p + fsize) = '\0';

	return p;
}

char *chipvpn_sgets(char *buf, int n, const char **str) {
	if(n <= 1) {
		return NULL;
	}

	const char *s  = *str;
	const char *lf = strchr(s, '\n');
	size_t len = (lf == NULL) ? strlen(s) : (size_t)(lf - s) + 1U;

	if(len == 0) {
		return NULL;
	}

	if(len > (size_t)(n - 1)) {
		len = (size_t)(n - 1);
	}

	memcpy(buf, s, len);
	buf[len] = '\0';
	*str += len;
	return buf;
}

const char *chipvpn_format_bytes(uint64_t bytes) {
	static const char *const suffix[] = {"B", "KB", "MB", "GB", "TB", "PB", "EB", "ZB"};
	int length = sizeof(suffix) / sizeof(suffix[0]);

	int i = 0;
	double dblBytes = bytes;

	if(bytes > 1024) {
		for(i = 0; (bytes / 1024) > 0 && i < length - 1; i++, bytes /= 1024) {
			dblBytes = bytes / 1024.0;
		}
	}

	static char output[200];
	sprintf(output, "%.02lf %s", dblBytes, suffix[i]);
	return output;
}

bool chipvpn_secure_random(uint8_t *buf, int size) {
	if(size < 0) {
		return false;
	}

	size_t remaining = (size_t)size;

	while(remaining > 0) {
		ssize_t n = getrandom(buf, remaining, 0);
		if(n < 0) {
			if(errno == EINTR) {
				continue;
			}
			return false;
		}

		buf       += n;
		remaining -= (size_t)n;
	}

	return true;
}

bool chipvpn_run_command(const char *command) {
	if(!command) {
		return false;
	}

	struct sigaction dfl = { .sa_handler = SIG_DFL };
	struct sigaction old;
	sigemptyset(&dfl.sa_mask);

	sigaction(SIGPIPE, &dfl, &old);
	int status = system(command);
	sigaction(SIGPIPE, &old, NULL);

	if(status == -1) {
		return false;
	}

	return WIFEXITED(status) && (WEXITSTATUS(status) == 0);
}

#define CHIPVPN_TIME_EPOCH_OFFSET (365ULL * 24ULL * 60ULL * 60ULL * 1000ULL)

uint64_t chipvpn_get_monotime(void) {
	struct timespec ts;
#ifdef CLOCK_BOOTTIME
	if(clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
		return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL) + CHIPVPN_TIME_EPOCH_OFFSET;
	}
#endif
	if(clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL) + CHIPVPN_TIME_EPOCH_OFFSET;
	}

	return 0ULL;
}

uint64_t chipvpn_get_realtime(void) {
	struct timespec ts;

	if(clock_gettime(CLOCK_REALTIME, &ts) == 0) {
		return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
	}

	return 0ULL;
}

static uint64_t chipvpn_cached_tick = 0ULL;

uint64_t chipvpn_update_tick(void) {
	uint64_t now = chipvpn_get_monotime();
	if(now > chipvpn_cached_tick) {
		chipvpn_cached_tick = now;
	}

	return chipvpn_cached_tick;
}

uint64_t chipvpn_get_tick(void) {
	if(chipvpn_cached_tick == 0ULL) {
		chipvpn_cached_tick = chipvpn_get_monotime();
	}

	return chipvpn_cached_tick;
}

int chipvpn_secure_memcmp(const void *a, const void *b, size_t size) {
	const uint8_t *a_ptr = (const uint8_t *)a;
	const uint8_t *b_ptr = (const uint8_t *)b;
	uint32_t result = 0;

	for(size_t i = 0; i < size; i++) {
		result |= a_ptr[i] ^ b_ptr[i];
	}

	return result;
}

void chipvpn_secure_zero(void *v, size_t n) {
	volatile uint8_t *p = (volatile uint8_t *)v;
	while(n--) {
		*p++ = 0;
	}
}

void chipvpn_tai64n(uint8_t *output) {
	/*
	 * see https://cr.yp.to/libtai/tai64.html
	 * 64-bit TAI seconds + 32-bit nanoseconds, big-endian.
	 * the clock must not run backwards across reboots (NTP-synced or preserved),
	 * or the WireGuard peer rejects the handshake as a replay.
	 */
	uint64_t millis = chipvpn_get_realtime();

	uint64_t seconds = 0x400000000000000aULL + (millis / 1000);
	uint32_t nanos = (uint32_t)((millis % 1000) * 1000000ULL) & ~0x00FFFFFFu;

	chipvpn_store64be(output + 0, seconds);
	chipvpn_store32be(output + 8, nanos);
}
