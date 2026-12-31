#ifndef LIST_H
#define LIST_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stddef.h>

/*
 * intrusive doubly linked list: nodes are embedded in the objects they list, so inserting and removing never
 * allocate and take O(1), and each node carries its value, so it can sit anywhere in them. values stay in the
 * order they were inserted. front, back and next return values, NULL past either end, so a value is never NULL.
 * a zeroed list is empty and valid, and a zeroed node is in no list.
 */

typedef struct chipvpn_list_node_t {
	struct chipvpn_list_node_t *next;
	struct chipvpn_list_node_t *prev;
	void *value;
} chipvpn_list_node_t;

typedef struct {
	chipvpn_list_node_t *first;
	chipvpn_list_node_t *last;
	size_t size;
} chipvpn_list_t;

void  chipvpn_list_insert(chipvpn_list_t *list, chipvpn_list_node_t *node, void *value);
void  chipvpn_list_remove(chipvpn_list_t *list, chipvpn_list_node_t *node);
void *chipvpn_list_front(chipvpn_list_t *list);
void *chipvpn_list_back(chipvpn_list_t *list);
void *chipvpn_list_next(chipvpn_list_node_t *node);

#define chipvpn_list_empty(list) ((list)->size == 0)
#define chipvpn_list_size(list)  ((list)->size)

#ifdef __cplusplus
}
#endif

#endif
