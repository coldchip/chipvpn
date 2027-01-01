#ifndef CHIPVPN_H
#define CHIPVPN_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdbool.h>
#include <stdint.h>
#include <sys/select.h>

#include "device.h"
#include "udp.h"
#include "ipc.h"

#define CHIPVPN_VERSION UINT64_C(300086)

typedef struct {
	chipvpn_device_t     device;
	chipvpn_udp_t        udp;
	chipvpn_ipc_t        ipc;
} chipvpn_t;

bool           chipvpn_init(chipvpn_t *vpn, chipvpn_address_t *endpoint);
uint64_t       chipvpn_timeout(chipvpn_t *vpn, uint64_t max);
void           chipvpn_poll(chipvpn_t *vpn, uint64_t timeout);
void           chipvpn_fdset(chipvpn_t *vpn, fd_set *rdset, fd_set *wdset, int *max);
void           chipvpn_isset(chipvpn_t *vpn, fd_set *rdset, fd_set *wdset);
void           chipvpn_service(chipvpn_t *vpn);
void           chipvpn_cleanup(chipvpn_t *vpn);

#ifdef __cplusplus
}
#endif

#endif
