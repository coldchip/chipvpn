#ifndef CONFIG_H
#define CONFIG_H

#ifdef __cplusplus
extern "C"
{
#endif

#include "chipvpn.h"

enum {
	CHIPVPN_CONFIG_DEVICE_SECTION,
	CHIPVPN_CONFIG_PEER_SECTION
};

void chipvpn_config_command(chipvpn_t *vpn, const char *command);

#ifdef __cplusplus
}
#endif

#endif
