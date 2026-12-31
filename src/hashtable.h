#ifndef HASHTABLE_H
#define HASHTABLE_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/*
 * intrusive hashtable in the style of the kernel's hlist: nodes are embedded in the objects they index,
 * so inserting and removing never allocate, and each node carries its value, so it can sit anywhere in them.
 * a zeroed table is empty and valid, buckets are allocated on the first insert, doubled whenever there are
 * more nodes than buckets and freed once the table is empty again. chains keep insertion order, so of
 * several nodes with an equal key the oldest is found first.
 */

typedef struct chipvpn_hashtable_node_t {
	struct chipvpn_hashtable_node_t  *next;
	struct chipvpn_hashtable_node_t **pprev;
	void *value;
	uint32_t hash;
} chipvpn_hashtable_node_t;

typedef struct {
	chipvpn_hashtable_node_t **buckets;
	size_t size;
	size_t count;
} chipvpn_hashtable_t;

uint32_t                    chipvpn_hashtable_hash(const void *data, size_t length);
bool                        chipvpn_hashtable_insert(chipvpn_hashtable_t *table, chipvpn_hashtable_node_t *node, uint32_t hash, void *value);
void                        chipvpn_hashtable_remove(chipvpn_hashtable_t *table, chipvpn_hashtable_node_t *node);
chipvpn_hashtable_node_t   *chipvpn_hashtable_lookup(chipvpn_hashtable_t *table, uint32_t hash);
chipvpn_hashtable_node_t   *chipvpn_hashtable_next(chipvpn_hashtable_node_t *node);

#define chipvpn_hashtable_linked(node) ((node)->pprev != NULL)

#ifdef __cplusplus
}
#endif

#endif
