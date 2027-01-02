#define _GNU_SOURCE

#include <signal.h>
#include <string.h>
#include <stdio.h>
#include <inttypes.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include "util.h"
#include "log.h"
#include "config.h"
#include "chipvpn.h"

static volatile sig_atomic_t chipvpn_quit = 0;

static void chipvpn_terminate(int type) {
	(void)type;

	chipvpn_quit = 1;
}

static bool chipvpn_is_endpoint(const char *arg) {
	return strncmp(arg, "tcp://", 6) == 0;
}

static bool chipvpn_parse_endpoint(const char *arg, chipvpn_address_t *endpoint) {
	char ip[INET_ADDRSTRLEN];
	int  port, end = 0;
	if(
		sscanf(arg, "tcp://%15[^:]:%5d%n", ip, &port, &end) != 2 || arg[end] != '\0' ||
		port <= 0 || port > 65535 ||
		!chipvpn_address_set_ip(endpoint, ip) || endpoint->type != CHIPVPN_ADDRESS_IPV4
	) {
		return false;
	}

	endpoint->port = (uint16_t)port;
	return true;
}

static bool chipvpn_load_config(chipvpn_t *vpn, const char *path) {
	struct stat st;
	if(stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
		return false;
	}

	char *file    = chipvpn_read_file(path);
	char *command = NULL;
	if(!file || asprintf(&command, "%s\n", file) < 0) {
		free(file);
		return false;
	}

	chipvpn_config_command(vpn, command);
	free(command);
	free(file);
	return true;
}

static int chipvpn_main(int argc, char const **argv) {
	signal(SIGINT, chipvpn_terminate);
	signal(SIGTERM, chipvpn_terminate);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGHUP, chipvpn_terminate);
	signal(SIGQUIT, chipvpn_terminate);

	setbuf(stdout, 0);

	chipvpn_address_t  address  = {0};
	chipvpn_address_t *endpoint = NULL;

	for(int i = 1; i < argc; i++) {
		if(!chipvpn_is_endpoint(argv[i])) {
			continue;
		}

		if(endpoint) {
			CHIPVPN_LOG_ERR("only one ipc endpoint is allowed\n");
			return 1;
		}

		if(!chipvpn_parse_endpoint(argv[i], &address)) {
			CHIPVPN_LOG_ERR("invalid ipc endpoint %s, expected tcp://a.b.c.d:port\n", argv[i]);
			return 1;
		}

		endpoint = &address;
	}

	chipvpn_log_tty_lock();

	chipvpn_t vpn = {0};

	if(!chipvpn_init(&vpn, endpoint)) {
		chipvpn_log_tty_unlock();
		CHIPVPN_LOG_ERR("unable to initialise chipvpn\n");
		return 1;
	}

	for(int i = 1; i < argc; i++) {
		if(!chipvpn_is_endpoint(argv[i]) && !chipvpn_load_config(&vpn, argv[i])) {
			chipvpn_log_tty_unlock();
			CHIPVPN_LOG_ERR("unable to load config %s\n", argv[i]);
			chipvpn_cleanup(&vpn);
			return 1;
		}
	}

	while(!chipvpn_quit) {
		chipvpn_poll(&vpn, 200);
		if(!chipvpn_quit) {
			chipvpn_service(&vpn);
		}
	}

	chipvpn_log_tty_unlock();
	CHIPVPN_LOG_INFO("interrupt received\n");

	chipvpn_cleanup(&vpn);

	CHIPVPN_LOG_INFO("exiting...\n");

	return 0;
}

int main(int argc, char const **argv) {
	printf("\n");
	printf(" ██████╗██╗  ██╗██╗██████╗ ██╗   ██╗██████╗ ███╗   ██╗\n");
	printf("██╔════╝██║  ██║██║██╔══██╗██║   ██║██╔══██╗████╗  ██║\n");
	printf("██║     ███████║██║██████╔╝██║   ██║██████╔╝██╔██╗ ██║\n");
	printf("██║     ██╔══██║██║██╔═══╝ ╚██╗ ██╔╝██╔═══╝ ██║╚██╗██║\n");
	printf("╚██████╗██║  ██║██║██║      ╚████╔╝ ██║     ██║ ╚████║\n");
	printf(" ╚═════╝╚═╝  ╚═╝╚═╝╚═╝       ╚═══╝  ╚═╝     ╚═╝  ╚═══╝\n");
	printf("\n");

	CHIPVPN_LOG_INFO("chipvpn v%" PRIu64 "\n", CHIPVPN_VERSION);
	CHIPVPN_LOG_INFO("compiled on %s %s\n", __DATE__, __TIME__);

	if(!(argc > 1 && argv[1] != NULL)) {
		CHIPVPN_LOG_ERR("usage: chipvpn [config ...] [tcp://a.b.c.d:port], at least one is required\n");
		exit(1);
	}

	return chipvpn_main(argc, argv);
}
