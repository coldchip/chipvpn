#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include "trie.h"
#include "util.h"

/* the address as a key, and the root of its family, or NULL for an address without one */
static chipvpn_trie_node_t **chipvpn_trie_root(chipvpn_trie_t *trie, const chipvpn_address_t *address, uint64_t *key, uint8_t *bits) {
	if(address->type == CHIPVPN_ADDRESS_IPV4) {
		key[0] = (uint64_t)be32toh(address->ipv4) << 32;
		key[1] = 0;
		*bits  = 32;
		return &trie->root4;
	}

	if(address->type == CHIPVPN_ADDRESS_IPV6) {
		memcpy(key, address->ipv6, sizeof(address->ipv6));
		key[0] = be64toh(key[0]);
		key[1] = be64toh(key[1]);
		*bits  = 128;
		return &trie->root6;
	}

	return NULL;
}

/* bit i of key, counting from the most significant one */
static inline unsigned int chipvpn_trie_bit(const uint64_t *key, uint8_t i) {
	return (key[i / 64] >> (63 - i % 64)) & 1;
}

/* how many leading bits a and b have in common */
static inline uint8_t chipvpn_trie_common(const uint64_t *a, const uint64_t *b) {
	if(a[0] != b[0]) {
		return (uint8_t)__builtin_clzll(a[0] ^ b[0]);
	}

	if(a[1] != b[1]) {
		return (uint8_t)(64 + __builtin_clzll(a[1] ^ b[1]));
	}

	return 128;
}

/* whether the network of node contains key */
static inline bool chipvpn_trie_match(const chipvpn_trie_node_t *node, const uint64_t *key) {
	return chipvpn_trie_common(node->key, key) >= node->prefix;
}

static chipvpn_trie_node_t *chipvpn_trie_node(const uint64_t *key, uint8_t prefix, uint8_t bits, void *value) {
	chipvpn_trie_node_t *node = calloc(1, sizeof(*node));
	if(!node) {
		return NULL;
	}

	/* clear the host bits, so any address of a network makes the same key */
	node->key[0] = prefix == 0 ? 0 : key[0] & (prefix >= 64 ? UINT64_MAX : UINT64_MAX << (64 - prefix));
	node->key[1] = prefix <= 64 ? 0 : key[1] & (UINT64_MAX << (128 - prefix));
	node->prefix = prefix;
	node->bits   = bits;
	node->value  = value;
	return node;
}

static void chipvpn_trie_own(chipvpn_trie_node_t *node, chipvpn_trie_node_t **owned) {
	if(owned) {
		node->next_owned = *owned;
		*owned           = node;
	}
}

/* owned collects the networks value ends up owning, for chipvpn_trie_remove(), NULL when the trie is only ever freed whole */
bool chipvpn_trie_insert(chipvpn_trie_t *trie, const chipvpn_address_t *network, void *value, chipvpn_trie_node_t **owned) {
	uint64_t key[2];
	uint8_t  bits;

	chipvpn_trie_node_t **link = chipvpn_trie_root(trie, network, key, &bits);
	if(!link || network->prefix > bits || !value) {
		return false;
	}

	uint8_t              prefix = network->prefix;
	chipvpn_trie_node_t *node;

	/* walk down the networks that contain this one */
	while((node = *link) && node->prefix <= prefix && chipvpn_trie_match(node, key)) {
		if(node->prefix == prefix) {
			/* the network is already there, its first owner keeps it */
			if(!node->value) {
				node->value = value;
				chipvpn_trie_own(node, owned);
			}
			return true;
		}

		link = &node->child[chipvpn_trie_bit(key, node->prefix)];
	}

	chipvpn_trie_node_t *leaf = chipvpn_trie_node(key, prefix, bits, value);
	if(!leaf) {
		return false;
	}

	chipvpn_trie_node_t *top = leaf;

	if(node) {
		uint8_t split = MIN(chipvpn_trie_common(node->key, key), prefix);

		if(split == prefix) {
			/* node is inside the new network, so it goes below it */
			leaf->child[chipvpn_trie_bit(node->key, prefix)] = node;
		} else {
			/* they part at bit split, join them under a node that holds no value */
			top = chipvpn_trie_node(key, split, bits, NULL);
			if(!top) {
				free(leaf);
				return false;
			}

			top->child[chipvpn_trie_bit(key, split)]       = leaf;
			top->child[chipvpn_trie_bit(node->key, split)] = node;
		}
	}

	*link = top;
	chipvpn_trie_own(leaf, owned);
	return true;
}

/* a node without a value is only kept while it joins two subtries */
static void chipvpn_trie_prune(chipvpn_trie_node_t **link) {
	chipvpn_trie_node_t *node = *link;

	if(node->value || (node->child[0] && node->child[1])) {
		return;
	}

	*link = node->child[0] ? node->child[0] : node->child[1];
	free(node);
}

/* remove the networks of one owner, owned is the list chipvpn_trie_insert() built for it */
void chipvpn_trie_remove(chipvpn_trie_t *trie, chipvpn_trie_node_t **owned) {
	while(*owned) {
		chipvpn_trie_node_t *node = *owned;

		*owned           = node->next_owned;
		node->next_owned = NULL;
		node->value      = NULL;

		/* every node sits on the path of its own key, which leads to the links to it and to its parent */
		chipvpn_trie_node_t **link   = node->bits == 32 ? &trie->root4 : &trie->root6;
		chipvpn_trie_node_t **parent = NULL;

		while(*link != node) {
			parent = link;
			link   = &(*link)->child[chipvpn_trie_bit(node->key, (*link)->prefix)];
		}

		chipvpn_trie_prune(link);

		/* the parent may have been joining node to a sibling */
		if(parent) {
			chipvpn_trie_prune(parent);
		}
	}
}

void *chipvpn_trie_lookup(chipvpn_trie_t *trie, const chipvpn_address_t *address) {
	uint64_t key[2];
	uint8_t  bits;

	chipvpn_trie_node_t **root = chipvpn_trie_root(trie, address, key, &bits);
	if(!root) {
		return NULL;
	}

	void                *value = NULL;
	chipvpn_trie_node_t *node  = *root;

	/* walk down the networks that contain the address, the deepest one with a value is the longest match */
	while(node && chipvpn_trie_match(node, key)) {
		if(node->value) {
			value = node->value;
		}

		if(node->prefix == bits) {
			break;
		}

		node = node->child[chipvpn_trie_bit(key, node->prefix)];
	}

	return value;
}

static void chipvpn_trie_free(chipvpn_trie_node_t *node) {
	if(!node) {
		return;
	}

	chipvpn_trie_free(node->child[0]);
	chipvpn_trie_free(node->child[1]);
	free(node);
}

void chipvpn_trie_cleanup(chipvpn_trie_t *trie) {
	chipvpn_trie_free(trie->root4);
	chipvpn_trie_free(trie->root6);

	trie->root4 = NULL;
	trie->root6 = NULL;
}
