#ifndef LOG_H
#define LOG_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdbool.h>
#include <stddef.h>

enum {
	CHIPVPN_LOG_LEVEL_NONE  = 0,
	CHIPVPN_LOG_LEVEL_FATAL = 1,
	CHIPVPN_LOG_LEVEL_ERROR = 2,
	CHIPVPN_LOG_LEVEL_WARN  = 3,
	CHIPVPN_LOG_LEVEL_INFO  = 4,
	CHIPVPN_LOG_LEVEL_DEBUG = 5
};

typedef void (*chipvpn_log_cb_t)(int level, const char *msg, size_t len, void *userdata);

extern int chipvpn_log_current_level;

#ifndef CHIPVPN_LOG_MAX_LEVEL
#define CHIPVPN_LOG_MAX_LEVEL CHIPVPN_LOG_LEVEL_DEBUG
#endif

void chipvpn_log_set_level(int level);
void chipvpn_log_set_fd(int fd);
void chipvpn_log_set_color(bool enable);
void chipvpn_log_set_callback(chipvpn_log_cb_t cb, void *userdata);

void chipvpn_log_tty_lock(void);
void chipvpn_log_tty_unlock(void);

bool chipvpn_log_status_enabled(void);
void chipvpn_log_status(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
void chipvpn_log_status_clear(void);

void chipvpn_log_write(int level, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

#define CHIPVPN_LOG(lvl, ...)                                            \
	do {                                                                 \
		if ((lvl) <= CHIPVPN_LOG_MAX_LEVEL &&                            \
		    (lvl) <= chipvpn_log_current_level) {                        \
			chipvpn_log_write((lvl), __VA_ARGS__);                       \
		}                                                                \
	} while (0)

#define CHIPVPN_LOG_FATAL(...) CHIPVPN_LOG(CHIPVPN_LOG_LEVEL_FATAL, __VA_ARGS__)
#define CHIPVPN_LOG_ERR(...)   CHIPVPN_LOG(CHIPVPN_LOG_LEVEL_ERROR, __VA_ARGS__)
#define CHIPVPN_LOG_WARN(...)  CHIPVPN_LOG(CHIPVPN_LOG_LEVEL_WARN,  __VA_ARGS__)
#define CHIPVPN_LOG_INFO(...)  CHIPVPN_LOG(CHIPVPN_LOG_LEVEL_INFO,  __VA_ARGS__)
#define CHIPVPN_LOG_DEBUG(...) CHIPVPN_LOG(CHIPVPN_LOG_LEVEL_DEBUG, __VA_ARGS__)

#ifdef __cplusplus
}
#endif

#endif
