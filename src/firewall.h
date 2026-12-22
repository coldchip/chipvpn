#ifndef FIREWALL_H
#define FIREWALL_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdbool.h>
#include "address.h"
#include "trie.h"

/* a set of networks, an address matches when any of them contains it */
typedef chipvpn_trie_t chipvpn_firewall_t;

bool chipvpn_firewall_init(chipvpn_firewall_t *firewall);
bool chipvpn_firewall_insert(chipvpn_firewall_t *firewall, chipvpn_address_t *network);
bool chipvpn_firewall_match(chipvpn_firewall_t *firewall, chipvpn_address_t *address);
void chipvpn_firewall_cleanup(chipvpn_firewall_t *firewall);

#ifdef __cplusplus
}
#endif

#endif
