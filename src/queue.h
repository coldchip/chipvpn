#ifndef QUEUE_H
#define QUEUE_H

#ifdef __cplusplus
extern "C"
{
#endif

#include "address.h"

#define CHIPVPN_QUEUE_ENTRY_SIZE 8192U

typedef struct {
	uint8_t buffer[CHIPVPN_QUEUE_ENTRY_SIZE];
	chipvpn_address_t address;
	uint16_t size;
} chipvpn_queue_entry_t;

typedef struct {
	chipvpn_queue_entry_t *pool;
	size_t head;
	size_t tail;
	size_t size;
	size_t total_size;
} chipvpn_queue_t;

typedef struct {
	void *data;
	size_t size;
} chipvpn_queue_vector_t;

bool                    chipvpn_queue_init(chipvpn_queue_t *queue, size_t queue_size);

chipvpn_queue_entry_t  *chipvpn_queue_push_acquire(chipvpn_queue_t *queue);
chipvpn_queue_entry_t  *chipvpn_queue_pop_acquire(chipvpn_queue_t *queue);

void                    chipvpn_queue_push_commit(chipvpn_queue_t *queue);
void                    chipvpn_queue_pop_commit(chipvpn_queue_t *queue);

size_t                  chipvpn_queue_push(chipvpn_queue_t *queue, void *data, size_t size, chipvpn_address_t *address);
size_t                  chipvpn_queue_pop(chipvpn_queue_t *queue, void *data, size_t size, chipvpn_address_t *address);

size_t                  chipvpn_queue_push_vector(chipvpn_queue_t *queue, chipvpn_queue_vector_t *vector, size_t size, chipvpn_address_t *address);
size_t                  chipvpn_queue_pop_vector(chipvpn_queue_t *queue, chipvpn_queue_vector_t *vector, size_t size, chipvpn_address_t *address);

void                    chipvpn_queue_cleanup(chipvpn_queue_t *queue);

#ifdef __cplusplus
}
#endif

#endif
