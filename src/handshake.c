#include <stdlib.h>
#include <string.h>
#include "handshake.h"
#include "util.h"

bool chipvpn_handshake_queue_init(chipvpn_handshake_queue_t *queue) {
	queue->entries         = calloc(CHIPVPN_HANDSHAKE_QUEUE_SIZE, sizeof(chipvpn_handshake_entry_t));
	queue->head            = 0;
	queue->size            = 0;
	queue->last_under_load = 0ULL;

	return queue->entries != NULL;
}

/* false when the queue is full or the packet is larger than a handshake, the packet is then dropped */
bool chipvpn_handshake_queue_push(chipvpn_handshake_queue_t *queue, const void *packet, size_t size, const chipvpn_address_t *address) {
	if(queue->size >= CHIPVPN_HANDSHAKE_QUEUE_SIZE || size > sizeof(queue->entries[0].packet)) {
		return false;
	}

	chipvpn_handshake_entry_t *entry = &queue->entries[(queue->head + queue->size) & (CHIPVPN_HANDSHAKE_QUEUE_SIZE - 1U)];
	entry->address = *address;
	entry->size    = (uint16_t)size;
	memcpy(entry->packet, packet, size);

	queue->size++;
	return true;
}

/* the oldest handshake, NULL when none waits */
chipvpn_handshake_entry_t *chipvpn_handshake_queue_front(chipvpn_handshake_queue_t *queue) {
	return queue->size > 0 ? &queue->entries[queue->head] : NULL;
}

void chipvpn_handshake_queue_pop(chipvpn_handshake_queue_t *queue) {
	if(queue->size == 0) {
		return;
	}

	queue->head = (queue->head + 1) & (CHIPVPN_HANDSHAKE_QUEUE_SIZE - 1U);
	queue->size--;
}

/* under load while 1/8 of the queue waits, and for CHIPVPN_HANDSHAKE_LOAD_TIMEOUT after */
bool chipvpn_handshake_queue_under_load(chipvpn_handshake_queue_t *queue) {
	if(queue->size >= CHIPVPN_HANDSHAKE_LOAD_SIZE) {
		queue->last_under_load = chipvpn_get_tick();
		return true;
	}

	return LT(chipvpn_get_tick(), queue->last_under_load + CHIPVPN_HANDSHAKE_LOAD_TIMEOUT);
}

void chipvpn_handshake_queue_cleanup(chipvpn_handshake_queue_t *queue) {
	free(queue->entries);
	queue->entries = NULL;
	queue->head    = 0;
	queue->size    = 0;
}
