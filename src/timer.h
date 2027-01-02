#ifndef TIMER_H
#define TIMER_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "util.h"

/*
 * intrusive binary min-heap of timers: nodes are embedded in the objects they time, and the heap is an array of
 * pointers to them in which every node is due no later than its two children, so the earliest timer is always
 * first. each node knows its slot in the array, so it is moved or removed in O(log n) without a search.
 * a zeroed heap is empty and valid, the array is allocated on the first insert, doubled whenever it is full and
 * freed once the heap is empty again. a zeroed node is in no heap.
 */

/* event times: the tick something happens at, CHIPVPN_TIMER_NEVER when it isn't armed */
#define CHIPVPN_TIMER_NEVER UINT64_MAX

typedef struct {
	void *value;
	/* the tick the timer is due at */
	uint64_t at;
	/* slot in the array plus one, 0 while the node is in no heap */
	size_t slot;
} chipvpn_timer_node_t;

typedef struct {
	chipvpn_timer_node_t **nodes;
	size_t size;
	size_t capacity;
} chipvpn_timer_t;

bool                   chipvpn_timer_insert(chipvpn_timer_t *timer, chipvpn_timer_node_t *node, uint64_t at, void *value);
void                   chipvpn_timer_update(chipvpn_timer_t *timer, chipvpn_timer_node_t *node, uint64_t at);
void                   chipvpn_timer_remove(chipvpn_timer_t *timer, chipvpn_timer_node_t *node);
void                  *chipvpn_timer_due(chipvpn_timer_t *timer, uint64_t now);
uint64_t               chipvpn_timer_next(chipvpn_timer_t *timer);

/* event time combinators */
static inline uint64_t chipvpn_timer_event_when(bool armed, uint64_t at) { return armed ? at : CHIPVPN_TIMER_NEVER; }
static inline uint64_t chipvpn_timer_event_or(uint64_t a, uint64_t b)    { return a < b ? a : b; }
static inline uint64_t chipvpn_timer_event_and(uint64_t a, uint64_t b)   { return a > b ? a : b; }
static inline bool     chipvpn_timer_event_due(uint64_t at)              { return chipvpn_get_tick() >= at; }

#ifdef __cplusplus
}
#endif

#endif
