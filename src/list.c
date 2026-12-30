#include "list.h"

/* at the back, after every value inserted before it */
void chipvpn_list_insert(chipvpn_list_t *list, chipvpn_list_node_t *node, void *value) {
	node->next  = NULL;
	node->prev  = list->last;
	node->value = value;

	if(list->last) {
		list->last->next = node;
	} else {
		list->first = node;
	}

	list->last = node;
	list->size++;
}

/* a node in no list is left alone, so removing twice is harmless */
void chipvpn_list_remove(chipvpn_list_t *list, chipvpn_list_node_t *node) {
	if(!node->value) {
		return;
	}

	if(node->prev) {
		node->prev->next = node->next;
	} else {
		list->first = node->next;
	}

	if(node->next) {
		node->next->prev = node->prev;
	} else {
		list->last = node->prev;
	}

	node->next  = NULL;
	node->prev  = NULL;
	node->value = NULL;

	list->size--;
}

/* the first value, NULL when the list is empty */
void *chipvpn_list_front(chipvpn_list_t *list) {
	return list->first ? list->first->value : NULL;
}

/* the last value, NULL when the list is empty */
void *chipvpn_list_back(chipvpn_list_t *list) {
	return list->last ? list->last->value : NULL;
}

/* the value after the node's, NULL after the last */
void *chipvpn_list_next(chipvpn_list_node_t *node) {
	return node->next ? node->next->value : NULL;
}
