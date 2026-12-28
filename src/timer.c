#include <stdlib.h>
#include "timer.h"
#include "util.h"

#define CHIPVPN_TIMER_MIN_CAPACITY 16U

/* the array holds the heap level by level: the children of slot i are slots 2i + 1 and 2i + 2 */

/* put node in slot i, and let it know */
static void chipvpn_timer_place(chipvpn_timer_t *timer, size_t i, chipvpn_timer_node_t *node) {
	timer->nodes[i] = node;
	node->slot      = i + 1;
}

/* move the node in slot i up while it is due before its parent */
static void chipvpn_timer_up(chipvpn_timer_t *timer, size_t i) {
	chipvpn_timer_node_t *node = timer->nodes[i];

	while(i > 0) {
		size_t parent = (i - 1) / 2;
		if(timer->nodes[parent]->at <= node->at) {
			break;
		}

		chipvpn_timer_place(timer, i, timer->nodes[parent]);
		i = parent;
	}

	chipvpn_timer_place(timer, i, node);
}

/* move the node in slot i down while one of its children is due before it */
static void chipvpn_timer_down(chipvpn_timer_t *timer, size_t i) {
	chipvpn_timer_node_t *node = timer->nodes[i];

	while(2 * i + 1 < timer->size) {
		/* the earlier of the children */
		size_t child = 2 * i + 1;
		if(child + 1 < timer->size && timer->nodes[child + 1]->at < timer->nodes[child]->at) {
			child++;
		}

		if(node->at <= timer->nodes[child]->at) {
			break;
		}

		chipvpn_timer_place(timer, i, timer->nodes[child]);
		i = child;
	}

	chipvpn_timer_place(timer, i, node);
}

/* add a node that is in no heap, false when the array can't grow */
bool chipvpn_timer_insert(chipvpn_timer_t *timer, chipvpn_timer_node_t *node, uint64_t at, void *value) {
	if(timer->size == timer->capacity) {
		size_t capacity = timer->capacity ? timer->capacity * 2 : CHIPVPN_TIMER_MIN_CAPACITY;

		chipvpn_timer_node_t **nodes = realloc(timer->nodes, capacity * sizeof(*nodes));
		if(!nodes) {
			return false;
		}

		timer->nodes    = nodes;
		timer->capacity = capacity;
	}

	node->value = value;
	node->at    = at;

	/* the new node starts in the last slot and moves up */
	chipvpn_timer_place(timer, timer->size++, node);
	chipvpn_timer_up(timer, node->slot - 1);
	return true;
}

/* move a node of the heap to a new tick */
void chipvpn_timer_update(chipvpn_timer_t *timer, chipvpn_timer_node_t *node, uint64_t at) {
	node->at = at;

	/* an earlier tick moves the node up, a later one moves it down */
	chipvpn_timer_up(timer, node->slot - 1);
	chipvpn_timer_down(timer, node->slot - 1);
}

/* removing a node that is in no heap does nothing */
void chipvpn_timer_remove(chipvpn_timer_t *timer, chipvpn_timer_node_t *node) {
	if(node->slot == 0) {
		return;
	}

	size_t                i    = node->slot - 1;
	chipvpn_timer_node_t *last = timer->nodes[--timer->size];

	node->slot = 0;

	/* the last node fills the hole, then moves to where its tick belongs */
	if(last != node) {
		chipvpn_timer_place(timer, i, last);
		chipvpn_timer_update(timer, last, last->at);
	}

	if(timer->size == 0) {
		free(timer->nodes);
		timer->nodes    = NULL;
		timer->capacity = 0;
	}
}

/* the value of the earliest timer if it is due at now, NULL otherwise */
void *chipvpn_timer_due(chipvpn_timer_t *timer, uint64_t now) {
	if(timer->size == 0 || timer->nodes[0]->at > now) {
		return NULL;
	}

	return timer->nodes[0]->value;
}

/* the tick of the earliest timer, UINT64_MAX when the heap is empty */
uint64_t chipvpn_timer_next(chipvpn_timer_t *timer) {
	return timer->size > 0 ? timer->nodes[0]->at : UINT64_MAX;
}

/* event time combinators (TIMER_NEVER = disarmed) */
uint64_t chipvpn_timer_when(bool armed, uint64_t at) { 
	return armed ? at : TIMER_NEVER; 
}

uint64_t chipvpn_timer_or(uint64_t a, uint64_t b) { 
	return a < b ? a : b; 
}

uint64_t chipvpn_timer_and(uint64_t a, uint64_t b) { 
	return a > b ? a : b; 
}

bool chipvpn_timer_is_due(uint64_t at) { 
	return chipvpn_get_tick() >= at; 
}