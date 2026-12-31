#ifndef TRIE_H
#define TRIE_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include "address.h"

/*
 * binary patricia trie of ip networks, one root per address family. every node is a network that either
 * holds a value or joins two subtries, so a lookup walks at most one node per prefix length and returns
 * the value of the longest network that contains the address. a zeroed trie is empty and valid.
 */

typedef struct chipvpn_trie_node_t {
	struct chipvpn_trie_node_t *child[2];
	void *value;
	/* next node with the same owner, see chipvpn_trie_insert() */
	struct chipvpn_trie_node_t *next_owned;
	/* network as a 128 bit big endian number, ipv4 in the top 32 bits, bits past prefix are zero */
	uint64_t key[2];
	uint8_t prefix;
	/* 32 for ipv4, 128 for ipv6 */
	uint8_t bits;
} chipvpn_trie_node_t;

typedef struct {
	chipvpn_trie_node_t *root4;
	chipvpn_trie_node_t *root6;
} chipvpn_trie_t;

bool        chipvpn_trie_insert(chipvpn_trie_t *trie, const chipvpn_address_t *network, void *value, chipvpn_trie_node_t **owned);
void        chipvpn_trie_remove(chipvpn_trie_t *trie, chipvpn_trie_node_t **owned);
void       *chipvpn_trie_lookup(chipvpn_trie_t *trie, const chipvpn_address_t *address);
void        chipvpn_trie_cleanup(chipvpn_trie_t *trie);

#ifdef __cplusplus
}
#endif

#endif
