#include "log.h"
#include "util.h"
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <termios.h>
#include <unistd.h>

#define ANSI_CLEAR_LINE  "\r\x1b[2K"
#define ANSI_CURSOR_HIDE "\x1b[?25l"
#define ANSI_CURSOR_SHOW "\x1b[?25h"
#define ANSI_WRAP_OFF    "\x1b[?7l"
#define ANSI_WRAP_ON     "\x1b[?7h"
#define ANSI_RESET       "\x1b[0m"
#define ANSI_DIM         "\x1b[90m"
#define ANSI_RED         "\x1b[31m"
#define ANSI_BRED        "\x1b[1;31m"
#define ANSI_BG_RED      "\x1b[1;37;41m"
#define ANSI_BCYN        "\x1b[1;36m"
#define ANSI_BMAG        "\x1b[1;35m"
#define ANSI_YELLOW      "\x1b[33m"

int chipvpn_log_current_level = CHIPVPN_LOG_LEVEL_INFO;

static struct {
	int fd;
	int color;
	int fd_is_tty;
	chipvpn_log_cb_t cb;
	void *userdata;
	char status[2048];
	size_t status_len;
	size_t status_lines;
	bool tty_stdin_locked;
	bool tty_out_locked;
	int tty_out_fd;
	struct termios tty_orig;
} chipvpn_log_state = {
	.fd = STDOUT_FILENO,
	.color = -1,
	.fd_is_tty = -1,
	.cb = NULL,
	.userdata = NULL,
	.status = {0},
	.status_len = 0,
	.status_lines = 0,
	.tty_stdin_locked = false,
	.tty_out_locked = false,
	.tty_out_fd = -1
};

static const char *const chipvpn_log_level_tags[] = {
	[CHIPVPN_LOG_LEVEL_NONE]  = "",
	[CHIPVPN_LOG_LEVEL_FATAL] = "FATAL",
	[CHIPVPN_LOG_LEVEL_ERROR] = "ERROR",
	[CHIPVPN_LOG_LEVEL_WARN]  = "WARN",
	[CHIPVPN_LOG_LEVEL_INFO]  = "INFO",
	[CHIPVPN_LOG_LEVEL_DEBUG] = "DEBUG"
};

static const char *const chipvpn_log_level_colors[] = {
	[CHIPVPN_LOG_LEVEL_NONE]  = "",
	[CHIPVPN_LOG_LEVEL_FATAL] = ANSI_BG_RED,
	[CHIPVPN_LOG_LEVEL_ERROR] = ANSI_BRED,
	[CHIPVPN_LOG_LEVEL_WARN]  = ANSI_YELLOW,
	[CHIPVPN_LOG_LEVEL_INFO]  = ANSI_BCYN,
	[CHIPVPN_LOG_LEVEL_DEBUG] = ANSI_BMAG
};

static bool chipvpn_log_is_tty(void) {
	if(chipvpn_log_state.cb || chipvpn_log_state.fd < 0) {
		return false;
	}
	if(chipvpn_log_state.fd_is_tty < 0) {
		chipvpn_log_state.fd_is_tty = isatty(chipvpn_log_state.fd) ? 1 : 0;
	}
	return chipvpn_log_state.fd_is_tty != 0;
}

static bool chipvpn_log_is_fg_tty(int fd) {
	if(fd < 0 || !isatty(fd)) {
		return false;
	}
	pid_t fg = tcgetpgrp(fd);
	return fg == -1 || fg == getpgrp();
}

static bool chipvpn_log_should_color(void) {
	if(chipvpn_log_state.color >= 0) {
		return chipvpn_log_state.color != 0;
	}
	return chipvpn_log_is_tty();
}

static size_t chipvpn_log_erase_seq(char *out, size_t size, size_t lines) {
	if(lines == 0) {
		return 0;
	}
	if(lines == 1) {
		memcpy(out, ANSI_CLEAR_LINE, sizeof(ANSI_CLEAR_LINE));
		return sizeof(ANSI_CLEAR_LINE) - 1;
	}
	int n = snprintf(out, size, "\r\x1b[%zuA\x1b[J", lines - 1);
	return (n > 0 && (size_t)n < size) ? (size_t)n : 0;
}

void chipvpn_log_set_level(int level) {
	chipvpn_log_current_level = level;
}

void chipvpn_log_set_fd(int fd) {
	chipvpn_log_status_clear();
	chipvpn_log_state.fd = fd;
	chipvpn_log_state.fd_is_tty = (fd >= 0) ? (isatty(fd) ? 1 : 0) : 0;
}

void chipvpn_log_set_color(bool enable) {
	chipvpn_log_state.color = enable ? 1 : 0;
}

void chipvpn_log_set_callback(chipvpn_log_cb_t cb, void *userdata) {
	chipvpn_log_status_clear();
	chipvpn_log_state.cb = cb;
	chipvpn_log_state.userdata = userdata;
}

bool chipvpn_log_status_enabled(void) {
	return chipvpn_log_state.tty_out_locked && chipvpn_log_is_tty();
}

void chipvpn_log_status_clear(void) {
	if(chipvpn_log_state.status_lines == 0 && chipvpn_log_state.status_len == 0) {
		return;
	}

	size_t lines = chipvpn_log_state.status_lines;
	chipvpn_log_state.status_len   = 0;
	chipvpn_log_state.status_lines = 0;

	int out_fd = (chipvpn_log_state.tty_out_fd >= 0) ? chipvpn_log_state.tty_out_fd : chipvpn_log_state.fd;
	if(out_fd >= 0 && isatty(out_fd)) {
		char erase[32];
		size_t erase_len = chipvpn_log_erase_seq(erase, sizeof(erase), lines);
		if(erase_len > 0) {
			ssize_t ignored = write(out_fd, erase, erase_len);
			(void)ignored;
		}
	}
}

void chipvpn_log_tty_unlock(void) {
	chipvpn_log_status_clear();

	if(chipvpn_log_state.tty_stdin_locked) {
		if(chipvpn_log_is_fg_tty(STDIN_FILENO)) {
			tcflush(STDIN_FILENO, TCIFLUSH);
			tcsetattr(STDIN_FILENO, TCSANOW, &chipvpn_log_state.tty_orig);
		}
		chipvpn_log_state.tty_stdin_locked = false;
	}

	if(chipvpn_log_state.tty_out_locked) {
		if(chipvpn_log_state.tty_out_fd >= 0) {
			const char seq[] = ANSI_WRAP_ON ANSI_CURSOR_SHOW;
			ssize_t ignored = write(chipvpn_log_state.tty_out_fd, seq, sizeof(seq) - 1);
			(void)ignored;
		}
		chipvpn_log_state.tty_out_fd = -1;
		chipvpn_log_state.tty_out_locked = false;
	}
}

void chipvpn_log_tty_lock(void) {
	static bool atexit_registered = false;

	if(!chipvpn_log_is_tty() || !chipvpn_log_is_fg_tty(chipvpn_log_state.fd)) {
		return;
	}

	if(!chipvpn_log_state.tty_stdin_locked && chipvpn_log_is_fg_tty(STDIN_FILENO)) {
		if(tcgetattr(STDIN_FILENO, &chipvpn_log_state.tty_orig) == 0) {
			struct termios raw = chipvpn_log_state.tty_orig;

			/* disable typing echo and line editing, keep Ctrl-C (ISIG) */
			raw.c_lflag &= (tcflag_t)~(ECHO | ECHOE | ECHOK | ECHONL | ICANON);
			raw.c_lflag |= ISIG;

			/* prevent Ctrl-S from freezing output and bell spam if buffer fills */
			raw.c_iflag &= (tcflag_t)~(IXON | IXOFF);
#ifdef IMAXBEL
			raw.c_iflag &= (tcflag_t)~IMAXBEL;
#endif
			/* ignore Ctrl-Z so the shell doesn't resume with echo/cursor off */
#ifdef _POSIX_VDISABLE
			raw.c_cc[VSUSP] = _POSIX_VDISABLE;
#endif

			if(tcsetattr(STDIN_FILENO, TCSANOW, &raw) == 0) {
				chipvpn_log_state.tty_stdin_locked = true;
			}
		}
	}

	if(!chipvpn_log_state.tty_out_locked) {
		const char seq[] = ANSI_CURSOR_HIDE;
		ssize_t ignored = write(chipvpn_log_state.fd, seq, sizeof(seq) - 1);
		(void)ignored;
		chipvpn_log_state.tty_out_fd = chipvpn_log_state.fd;
		chipvpn_log_state.tty_out_locked = true;
	}

	if(!atexit_registered && (chipvpn_log_state.tty_stdin_locked || chipvpn_log_state.tty_out_locked)) {
		atexit(chipvpn_log_tty_unlock);
		atexit_registered = true;
	}
}

void chipvpn_log_status(const char *fmt, ...) {
	if(!chipvpn_log_status_enabled()) {
		return;
	}

	const size_t prefix_len = sizeof(ANSI_WRAP_OFF) - 1;
	const size_t suffix_len = sizeof(ANSI_RESET ANSI_WRAP_ON) - 1;
	const size_t max_text   = sizeof(chipvpn_log_state.status) - prefix_len - suffix_len - 1;

	char text[sizeof(chipvpn_log_state.status)];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(text, max_text + 1, fmt, ap);
	va_end(ap);

	if(n <= 0) {
		chipvpn_log_status_clear();
		return;
	}

	size_t text_len = ((size_t)n < max_text) ? (size_t)n : max_text;
	while(text_len > 0 && (text[text_len - 1] == '\n' || text[text_len - 1] == '\r')) {
		text_len--;
	}

	if(text_len == 0) {
		chipvpn_log_status_clear();
		return;
	}

	size_t lines = 1;
	for(size_t i = 0; i < text_len; i++) {
		if(text[i] == '\n') {
			lines++;
		}
	}

	char erase[32];
	size_t erase_lines = (chipvpn_log_state.status_lines > 0) ? chipvpn_log_state.status_lines : 1;
	size_t erase_len   = chipvpn_log_erase_seq(erase, sizeof(erase), erase_lines);

	size_t pos = 0;
	memcpy(chipvpn_log_state.status + pos, ANSI_WRAP_OFF, prefix_len);
	pos += prefix_len;
	memcpy(chipvpn_log_state.status + pos, text, text_len);
	pos += text_len;
	memcpy(chipvpn_log_state.status + pos, ANSI_RESET ANSI_WRAP_ON, suffix_len);
	pos += suffix_len;
	chipvpn_log_state.status[pos] = '\0';

	chipvpn_log_state.status_len   = pos;
	chipvpn_log_state.status_lines = lines;

	struct iovec iov[2];
	int iovcnt = 0;
	if(erase_len > 0) {
		iov[iovcnt].iov_base = erase;
		iov[iovcnt].iov_len  = erase_len;
		iovcnt++;
	}
	iov[iovcnt].iov_base = chipvpn_log_state.status;
	iov[iovcnt].iov_len  = chipvpn_log_state.status_len;
	iovcnt++;

	ssize_t ignored = writev(chipvpn_log_state.fd, iov, iovcnt);
	(void)ignored;
}

void chipvpn_log_write(int level, const char *fmt, ...) {
	char buf[512];
	const bool is_tty = chipvpn_log_is_tty();
	const bool use_color = chipvpn_log_should_color();
	const bool color_body = use_color &&
		(level == CHIPVPN_LOG_LEVEL_FATAL || level == CHIPVPN_LOG_LEVEL_ERROR || level == CHIPVPN_LOG_LEVEL_WARN);

	const char *suffix = color_body ? (ANSI_RESET "\n") : "\n";
	const size_t suffix_len = color_body ? (sizeof(ANSI_RESET "\n") - 1) : 1;
	const size_t max_text = sizeof(buf) - suffix_len - 1; /* room for suffix + '\0' */
	size_t pos = 0;

	const bool valid_lvl = (level >= CHIPVPN_LOG_LEVEL_FATAL && level <= CHIPVPN_LOG_LEVEL_DEBUG);
	const char *tag = valid_lvl ? chipvpn_log_level_tags[level] : "LOG";
	const uint64_t ts = chipvpn_get_realtime() / 1000ULL;

	int n;
	if(use_color) {
		const char *tag_color = valid_lvl ? chipvpn_log_level_colors[level] : "";
		const char *body_color = "";
		if(level == CHIPVPN_LOG_LEVEL_FATAL) {
			body_color = ANSI_BRED;
		} else if(level == CHIPVPN_LOG_LEVEL_ERROR) {
			body_color = ANSI_RED;
		} else if(level == CHIPVPN_LOG_LEVEL_WARN) {
			body_color = ANSI_YELLOW;
		}
		n = snprintf(buf, max_text + 1, ANSI_DIM "[%" PRIu64 "]" ANSI_RESET " %s[%s]" ANSI_RESET " %s", ts, tag_color, tag, body_color);
	} else {
		n = snprintf(buf, max_text + 1, "[%" PRIu64 "] [%s] ", ts, tag);
	}

	if(n > 0) {
		pos = ((size_t)n < max_text) ? (size_t)n : max_text;
	}

	if(pos < max_text) {
		va_list ap;
		va_start(ap, fmt);
		n = vsnprintf(buf + pos, (max_text - pos) + 1, fmt, ap);
		va_end(ap);

		if(n > 0) {
			size_t rem = max_text - pos;
			pos += ((size_t)n < rem) ? (size_t)n : rem;
		}
	}

	if(pos > 0 && buf[pos - 1] == '\n') {
		pos--;
	}

	memcpy(buf + pos, suffix, suffix_len);
	pos += suffix_len;
	buf[pos] = '\0';

	if(chipvpn_log_state.cb) {
		chipvpn_log_state.cb(level, buf, pos, chipvpn_log_state.userdata);
	} else if(chipvpn_log_state.fd >= 0) {
		char erase[32];
		struct iovec iov[3];
		int iovcnt = 0;

		if(is_tty) {
			size_t erase_lines = (chipvpn_log_state.status_lines > 0) ? chipvpn_log_state.status_lines : 1;
			size_t erase_len   = chipvpn_log_erase_seq(erase, sizeof(erase), erase_lines);
			if(erase_len > 0) {
				iov[iovcnt].iov_base = erase;
				iov[iovcnt].iov_len  = erase_len;
				iovcnt++;
			}
		}

		iov[iovcnt].iov_base = buf;
		iov[iovcnt].iov_len  = pos;
		iovcnt++;

		if(is_tty && chipvpn_log_state.status_len > 0) {
			iov[iovcnt].iov_base = chipvpn_log_state.status;
			iov[iovcnt].iov_len  = chipvpn_log_state.status_len;
			iovcnt++;
		}

		ssize_t ignored = writev(chipvpn_log_state.fd, iov, iovcnt);
		(void)ignored;
	}
}
