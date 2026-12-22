#include <stdlib.h>
#include "hashtable.h"

#define CHIPVPN_HASHTABLE_MIN_SIZE 16U

/* append to the chain at head, so the chain stays in insertion order */
static void chipvpn_hashtable_link(chipvpn_hashtable_node_t **head, chipvpn_hashtable_node_t *node) {
	while(*head) {
		head = &(*head)->next;
	}

	node->next  = NULL;
	node->pprev = head;
	*head       = node;
}

static bool chipvpn_hashtable_resize(chipvpn_hashtable_t *table, size_t size) {
	chipvpn_hashtable_node_t **buckets = calloc(size, sizeof(*buckets));
	if(!buckets) {
		return false;
	}

	for(size_t i = 0; i < table->size; i++) {
		chipvpn_hashtable_node_t *node = table->buckets[i];
		while(node) {
			chipvpn_hashtable_node_t *next = node->next;
			chipvpn_hashtable_link(&buckets[node->hash & (size - 1)], node);
			node = next;
		}
	}

	free(table->buckets);
	table->buckets = buckets;
	table->size    = size;
	return true;
}

bool chipvpn_hashtable_insert(chipvpn_hashtable_t *table, chipvpn_hashtable_node_t *node, uint32_t hash, void *value) {
	/* failing to grow a table that already has buckets only makes its chains longer */
	if(table->count >= table->size && !chipvpn_hashtable_resize(table, table->size ? table->size * 2 : CHIPVPN_HASHTABLE_MIN_SIZE) && !table->size) {
		return false;
	}

	node->hash  = hash;
	node->value = value;
	chipvpn_hashtable_link(&table->buckets[hash & (table->size - 1)], node);
	table->count++;
	return true;
}

void chipvpn_hashtable_remove(chipvpn_hashtable_t *table, chipvpn_hashtable_node_t *node) {
	if(!chipvpn_hashtable_linked(node)) {
		return;
	}

	*node->pprev = node->next;
	if(node->next) {
		node->next->pprev = node->pprev;
	}

	node->next  = NULL;
	node->pprev = NULL;

	if(--table->count == 0) {
		free(table->buckets);
		table->buckets = NULL;
		table->size    = 0;
	}
}

/* first node with hash, continue with chipvpn_hashtable_next() as different keys can share a hash */
chipvpn_hashtable_node_t *chipvpn_hashtable_lookup(chipvpn_hashtable_t *table, uint32_t hash) {
	if(!table->size) {
		return NULL;
	}

	chipvpn_hashtable_node_t *node = table->buckets[hash & (table->size - 1)];
	while(node && node->hash != hash) {
		node = node->next;
	}

	return node;
}

chipvpn_hashtable_node_t *chipvpn_hashtable_next(chipvpn_hashtable_node_t *node) {
	uint32_t hash = node->hash;

	do {
		node = node->next;
	} while(node && node->hash != hash);

	return node;
}
