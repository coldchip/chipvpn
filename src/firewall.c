#include <stdbool.h>
#include <string.h>
#include "address.h"
#include "firewall.h"
#include "trie.h"

bool chipvpn_firewall_init(chipvpn_firewall_t *firewall) {
	memset(firewall, 0, sizeof(*firewall));
	return true;
}

bool chipvpn_firewall_insert(chipvpn_firewall_t *firewall, chipvpn_address_t *network) {
	/* networks carry no data, the firewall itself marks them as present */
	return chipvpn_trie_insert(firewall, network, firewall);
}

bool chipvpn_firewall_match(chipvpn_firewall_t *firewall, chipvpn_address_t *address) {
	return chipvpn_trie_lookup(firewall, address) != NULL;
}

void chipvpn_firewall_cleanup(chipvpn_firewall_t *firewall) {
	chipvpn_trie_cleanup(firewall);
}
