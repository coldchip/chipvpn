#define _DEFAULT_SOURCE
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "test.h"
#include "util.h"
#include "timer.h"
#include "queue.h"
#include "noise.h"
#include "packet.h"
#include "peer.h"
#include "device.h"

/*
 * the timers, checked against a model of their rules that is written out on its own below. the rules are chipvpn's:
 * WireGuard's timers, with the initiator renewing its session on a timer rather than on its next send, and
 * initiations retried every REKEY_TIMEOUT, without jitter and without giving up after REKEY_ATTEMPT_TIME.
 *
 * every deadline is a timestamp plus a constant, combined with min and max and switched on or off by the peer's
 * state, and a timer is due from its deadline on. such a rule can only change its answer where a timestamp plus a
 * constant meets now or another such sum. so the rules are checked in every combination of the state, with each
 * timestamp placed so that its deadline falls one tick after now, on now and one tick before now: a wrong constant,
 * a missing or extra condition, a min for a max or a > for a >= disagrees with the model at one of those points.
 * servicing a peer is checked in the same states.
 *
 * the heap that files the peers by their next deadline is checked in every state it can reach with up to 5 timers,
 * and the device in a simulation in which every timer has to fire on the tick the model says.
 */

static uint64_t mock_tick = 40000000000ULL;

uint64_t __wrap_chipvpn_get_tick(void) {
	return mock_tick;
}

/* through -Wl,--wrap=chipvpn_noise_produce_connect: initiations without their cryptography, which is tested elsewhere */
static bool fake_initiations = false;

int __real_chipvpn_noise_produce_connect(chipvpn_device_t *device, chipvpn_peer_t *peer, chipvpn_packet_auth_t *packet);

int __wrap_chipvpn_noise_produce_connect(chipvpn_device_t *device, chipvpn_peer_t *peer, chipvpn_packet_auth_t *packet) {
	if(!fake_initiations) {
		return __real_chipvpn_noise_produce_connect(device, peer, packet);
	}

	memset(packet, 0, sizeof(*packet));
	packet->type = CHIPVPN_PACKET_AUTH;
	return CHIPVPN_NOISE_OK;
}

/* the constants of the rules: WireGuard's (whitepaper section 6), then chipvpn's for ephemeral peers and retries */
#define REKEY_AFTER_TIME     120000ULL
#define REJECT_AFTER_TIME    180000ULL
#define REKEY_TIMEOUT          5000ULL
#define KEEPALIVE_TIMEOUT     10000ULL
#define IPC_INTERVAL          30000ULL
#define EPHEMERAL_EXPIRY     100000ULL
#define SERVICE_RETRY           500ULL

/* the persistent keepalive the checks use, keepalive:25 */
#define PERSISTENT_KEEPALIVE  25000U

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* the timestamps whose deadline, span after them, falls one tick after now, on now and one tick before now */
#define AROUND(now, span) ((now) - (span) + 1U), ((now) - (span)), ((now) - (span) - 1U)

/* ---- the model ---- */

enum { PREV, CURR, NEXT };

/* everything the timers of a peer depend on */
typedef struct {
	bool     initiator;          /* we started the current session */
	bool     endpoint;           /* the peer has an endpoint to send initiations to */
	bool     ephemeral;          /* added, confirmed and expired over the ipc */
	uint32_t keepalive;          /* the persistent keepalive, 0 for none */
	int      ack;                /* CHIPVPN_PEER_ACK_IDLE, or the answer owed since last_ack */
	uint64_t last_ack;
	uint64_t created[3];         /* when the previous, current and next session were created, 0 for none */
	uint64_t last_initiation;    /* the last handshake initiation sent */
	uint64_t last_transmission;  /* the last packet sent */
	uint64_t last_ipc_tx;        /* the last confirmation sent to the ipc */
	uint64_t last_ipc_rx;        /* the last confirmation the ipc sent */
} model_t;

static uint64_t model_min(uint64_t a, uint64_t b) {
	return a < b ? a : b;
}

static uint64_t model_max(uint64_t a, uint64_t b) {
	return a > b ? a : b;
}

/* a session is used from its creation until REJECT_AFTER_TIME after it */
static bool model_active(uint64_t created, uint64_t now) {
	return created <= now && now < created + REJECT_AFTER_TIME;
}

/* and needs no new handshake for REKEY_AFTER_TIME */
static bool model_fresh(uint64_t created, uint64_t now) {
	return created <= now && now < created + REKEY_AFTER_TIME;
}

/* a handshake initiation is due */
static uint64_t model_rekey_at(const model_t *m, uint64_t now) {
	uint64_t due = CHIPVPN_TIMER_NEVER;

	/* REKEY_AFTER_TIME after the initiator created the current session */
	if(m->initiator) {
		due = model_min(due, m->created[CURR] + REKEY_AFTER_TIME);
	}

	/* when a peer with an endpoint has no session left to use, right away when it never had one */
	if(m->endpoint) {
		due = model_min(due, m->created[CURR] + REJECT_AFTER_TIME);
	}

	/* when data went out in the session and nothing came back for KEEPALIVE_TIMEOUT + REKEY_TIMEOUT */
	if(m->ack == CHIPVPN_PEER_ACK_OWE_TX && model_active(m->created[CURR], now)) {
		due = model_min(due, m->last_ack + KEEPALIVE_TIMEOUT + REKEY_TIMEOUT);
	}

	/* but never within REKEY_TIMEOUT of the last initiation */
	return due == CHIPVPN_TIMER_NEVER ? CHIPVPN_TIMER_NEVER : model_max(due, m->last_initiation + REKEY_TIMEOUT);
}

/* a keepalive is due, only ever in a session it can be sent in */
static uint64_t model_keepalive_at(const model_t *m, uint64_t now) {
	if(!model_active(m->created[CURR], now)) {
		return CHIPVPN_TIMER_NEVER;
	}

	uint64_t due = CHIPVPN_TIMER_NEVER;

	/* persistent: nothing was sent for the configured interval */
	if(m->keepalive > 0U) {
		due = model_min(due, m->last_transmission + m->keepalive);
	}

	/* passive: data came in and nothing went back for KEEPALIVE_TIMEOUT */
	if(m->ack == CHIPVPN_PEER_ACK_OWE_RX) {
		due = model_min(due, m->last_ack + KEEPALIVE_TIMEOUT);
	}

	return due;
}

/* an ephemeral peer in a session confirms itself to the ipc every IPC_INTERVAL */
static uint64_t model_confirm_at(const model_t *m, uint64_t now) {
	return m->ephemeral && model_active(m->created[CURR], now) ? m->last_ipc_tx + IPC_INTERVAL : CHIPVPN_TIMER_NEVER;
}

/* and is removed EPHEMERAL_EXPIRY after the ipc last confirmed it */
static uint64_t model_expire_at(const model_t *m) {
	return m->ephemeral ? m->last_ipc_rx + EPHEMERAL_EXPIRY : CHIPVPN_TIMER_NEVER;
}

/* a session's keys are erased when it runs out */
static uint64_t model_prune_at(const model_t *m) {
	uint64_t due = CHIPVPN_TIMER_NEVER;

	for(int s = PREV; s <= NEXT; s++) {
		if(m->created[s] != 0U) {
			due = model_min(due, m->created[s] + REJECT_AFTER_TIME);
		}
	}

	return due;
}

static uint64_t model_next(const model_t *m, uint64_t now) {
	uint64_t next = model_min(model_rekey_at(m, now), model_keepalive_at(m, now));
	next = model_min(next, model_confirm_at(m, now));
	next = model_min(next, model_expire_at(m));
	return model_min(next, model_prune_at(m));
}

typedef struct {
	bool removed;
	bool initiation;
	bool keepalive;
	bool confirmation;
} model_actions_t;

/* what servicing a peer at now does, in chipvpn's order: erase the keys, initiate, keep alive, confirm */
static model_actions_t model_service_peer(model_t *m, uint64_t now) {
	model_actions_t a = {0};

	/* the sessions that can't be used anymore are erased before the rules below look at them */
	if(now >= model_prune_at(m)) {
		for(int s = PREV; s <= NEXT; s++) {
			if(m->created[s] != 0U && !model_active(m->created[s], now)) {
				m->created[s] = 0U;
				if(s == CURR) {
					m->initiator = false;
				}
			}
		}
	}

	/* an initiation is a packet sent: it answers an owed keepalive and restarts the persistent one */
	if(now >= model_rekey_at(m, now)) {
		a.initiation         = true;
		m->last_initiation   = now;
		m->last_transmission = now;
		if(m->ack == CHIPVPN_PEER_ACK_OWE_RX) {
			m->ack = CHIPVPN_PEER_ACK_IDLE;
		}
	}

	if(now >= model_keepalive_at(m, now)) {
		a.keepalive          = true;
		m->last_transmission = now;
		if(m->ack == CHIPVPN_PEER_ACK_OWE_RX) {
			m->ack = CHIPVPN_PEER_ACK_IDLE;
		}
	}

	if(now >= model_confirm_at(m, now)) {
		a.confirmation = true;
		m->last_ipc_tx = now;
	}

	return a;
}

/* and what the device does: an expired ephemeral peer is removed instead */
static model_actions_t model_service(model_t *m, uint64_t now) {
	if(now >= model_expire_at(m)) {
		model_actions_t removed = { .removed = true };
		return removed;
	}

	return model_service_peer(m, now);
}

/* ---- checking chipvpn against the model ---- */

static chipvpn_address_t endpoint_address;

/* a peer in the model's state */
static void model_put(const model_t *m, chipvpn_peer_t *peer) {
	chipvpn_address_t none = {0};

	peer->keyring.prev.last_created = m->created[PREV];
	peer->keyring.curr.last_created = m->created[CURR];
	peer->keyring.next.last_created = m->created[NEXT];
	peer->keyring.curr.initiator    = m->initiator;
	peer->config.endpoint           = m->endpoint ? endpoint_address : none;
	peer->type                      = m->ephemeral ? CHIPVPN_PEER_EPHEMERAL : CHIPVPN_PEER_PERMANENT;
	peer->config.keepalive          = m->keepalive;
	peer->ack_state                 = m->ack;
	peer->last_ack                  = m->last_ack;
	peer->last_initiation           = m->last_initiation;
	peer->last_transmission         = m->last_transmission;
	peer->last_ipc_tx               = m->last_ipc_tx;
	peer->last_ipc_rx               = m->last_ipc_rx;
}

/* a tick as now+d, now-d, 0 or never */
static void print_tick(const char *name, uint64_t tick) {
	if(tick == CHIPVPN_TIMER_NEVER) {
		printf(" %s=never", name);
	} else if(tick == 0U) {
		printf(" %s=0", name);
	} else if(tick >= mock_tick) {
		printf(" %s=now+%" PRIu64, name, tick - mock_tick);
	} else {
		printf(" %s=now-%" PRIu64, name, mock_tick - tick);
	}
}

/* the state and both sets of deadlines, for a check that failed */
static void model_print(const model_t *m, chipvpn_peer_t *peer) {
	uint64_t now = mock_tick;

	printf("    state: initiator=%d endpoint=%d ephemeral=%d keepalive=%" PRIu32 " ack=%d\n          ",
		m->initiator, m->endpoint, m->ephemeral, m->keepalive, m->ack);
	print_tick("last_ack", m->last_ack);
	print_tick("prev", m->created[PREV]);
	print_tick("curr", m->created[CURR]);
	print_tick("next", m->created[NEXT]);
	print_tick("last_initiation", m->last_initiation);
	print_tick("last_transmission", m->last_transmission);
	print_tick("last_ipc_tx", m->last_ipc_tx);
	print_tick("last_ipc_rx", m->last_ipc_rx);
	printf("\n    chipvpn:");
	print_tick("rekey", chipvpn_peer_rekey_at(peer));
	print_tick("keepalive", chipvpn_peer_keepalive_at(peer));
	print_tick("confirm", chipvpn_peer_confirm_at(peer));
	print_tick("expire", chipvpn_peer_expire_at(peer));
	print_tick("prune", chipvpn_noise_keyring_prune_at(&peer->keyring));
	printf("\n    model:  ");
	print_tick("rekey", model_rekey_at(m, now));
	print_tick("keepalive", model_keepalive_at(m, now));
	print_tick("confirm", model_confirm_at(m, now));
	print_tick("expire", model_expire_at(m));
	print_tick("prune", model_prune_at(m));
	printf("\n");
}

/* every deadline of the peer is the model's, and is due from that tick on, not one sooner */
static void expect_model(const model_t *m, chipvpn_peer_t *peer) {
	uint64_t now       = mock_tick;
	uint64_t rekey     = model_rekey_at(m, now);
	uint64_t keepalive = model_keepalive_at(m, now);
	uint64_t confirm   = model_confirm_at(m, now);
	uint64_t expire    = model_expire_at(m);
	uint64_t prune     = model_prune_at(m);

	bool same =
		chipvpn_peer_rekey_at(peer) == rekey && chipvpn_peer_rekey_due(peer) == (now >= rekey) &&
		chipvpn_peer_keepalive_at(peer) == keepalive && chipvpn_peer_keepalive_due(peer) == (now >= keepalive) &&
		chipvpn_peer_confirm_at(peer) == confirm && chipvpn_peer_confirm_due(peer) == (now >= confirm) &&
		chipvpn_peer_expire_at(peer) == expire && chipvpn_peer_expire_due(peer) == (now >= expire) &&
		chipvpn_noise_keyring_prune_at(&peer->keyring) == prune &&
		chipvpn_noise_keyring_prune_due(&peer->keyring) == (now >= prune) &&
		chipvpn_peer_next_event(peer) == model_next(m, now) &&
		chipvpn_peer_has_session(peer) == model_active(m->created[CURR], now);

	if(!same) {
		model_print(m, peer);
	}
	TEST_ASSERT(same);
}

/* the next digit of k, in base count */
static size_t digit(size_t *k, size_t count) {
	size_t d = *k % count;
	*k /= count;
	return d;
}

/* the states the checks go through: every flag, and each timestamp 0, now, or just around the deadline it sets */
typedef struct {
	uint64_t created[10];
	uint64_t acked[7];
	uint64_t initiated[5];
	uint64_t sent[4];
	uint64_t confirmed[4];
	uint64_t heard[4];
} grid_t;

static const int grid_acks[] = { CHIPVPN_PEER_ACK_IDLE, CHIPVPN_PEER_ACK_OWE_TX, CHIPVPN_PEER_ACK_OWE_RX };

static grid_t grid_at(uint64_t now) {
	grid_t grid = {
		.created   = { 0U, now + 1U, now, now - 1U, AROUND(now, REKEY_AFTER_TIME), AROUND(now, REJECT_AFTER_TIME) },
		.acked     = { now, AROUND(now, KEEPALIVE_TIMEOUT), AROUND(now, KEEPALIVE_TIMEOUT + REKEY_TIMEOUT) },
		.initiated = { 0U, now, AROUND(now, REKEY_TIMEOUT) },
		.sent      = { now, AROUND(now, PERSISTENT_KEEPALIVE) },
		.confirmed = { now, AROUND(now, IPC_INTERVAL) },
		.heard     = { now, AROUND(now, EPHEMERAL_EXPIRY) }
	};
	return grid;
}

/* the four flags, the owed answer and the six timestamps, in every combination */
static size_t grid_states(const grid_t *grid) {
	return 16U * COUNT(grid_acks) * COUNT(grid->acked) * COUNT(grid->created) * COUNT(grid->initiated) *
		COUNT(grid->sent) * COUNT(grid->confirmed) * COUNT(grid->heard);
}

/* state n of the grid */
static void grid_state(const grid_t *grid, size_t n, model_t *m) {
	memset(m, 0, sizeof(*m));

	m->initiator         = digit(&n, 2U) == 1U;
	m->endpoint          = digit(&n, 2U) == 1U;
	m->ephemeral         = digit(&n, 2U) == 1U;
	m->keepalive         = digit(&n, 2U) == 1U ? PERSISTENT_KEEPALIVE : 0U;
	m->ack               = grid_acks[digit(&n, COUNT(grid_acks))];
	m->last_ack          = grid->acked[digit(&n, COUNT(grid->acked))];
	m->created[CURR]     = grid->created[digit(&n, COUNT(grid->created))];
	m->last_initiation   = grid->initiated[digit(&n, COUNT(grid->initiated))];
	m->last_transmission = grid->sent[digit(&n, COUNT(grid->sent))];
	m->last_ipc_tx       = grid->confirmed[digit(&n, COUNT(grid->confirmed))];
	m->last_ipc_rx       = grid->heard[digit(&n, COUNT(grid->heard))];
}

static void test_every_deadline_is_the_models(void) {
	grid_t grid = grid_at(mock_tick);

	/* chipvpn's constants are the rules' */
	TEST_ASSERT(CHIPVPN_REKEY_AFTER_TIME == REKEY_AFTER_TIME && CHIPVPN_REJECT_AFTER_TIME == REJECT_AFTER_TIME);
	TEST_ASSERT(CHIPVPN_REKEY_TIMEOUT == REKEY_TIMEOUT && CHIPVPN_KEEPALIVE_TIMEOUT == KEEPALIVE_TIMEOUT);
	TEST_ASSERT(CHIPVPN_IPC_INTERVAL == IPC_INTERVAL && CHIPVPN_EPHEMERAL_EXPIRY == EPHEMERAL_EXPIRY);
	TEST_ASSERT(CHIPVPN_SERVICE_RETRY == SERVICE_RETRY);

	chipvpn_peer_t *peer = chipvpn_peer_create();
	TEST_ASSERT(peer != NULL);

	for(size_t n = 0; n < grid_states(&grid); n++) {
		model_t m;
		grid_state(&grid, n, &m);
		model_put(&m, peer);
		expect_model(&m, peer);
	}

	printf("    %zu states, each deadline and whether it is due\n", grid_states(&grid));
	chipvpn_peer_free(peer);
}

static void test_servicing_a_peer_does_what_is_due_in_every_state(void) {
	grid_t grid = grid_at(mock_tick);

	chipvpn_device_t device = {0};
	chipvpn_udp_t    udp    = {0};
	chipvpn_ipc_t    ipc    = {0};
	TEST_ASSERT(chipvpn_queue_init(&udp.tx_queue, 8));
	ipc.state = CHIPVPN_IPC_CONNECTED;

	chipvpn_peer_t *peer = chipvpn_peer_create();
	TEST_ASSERT(peer != NULL);

	fake_initiations = true;
	size_t done[3] = {0};

	for(size_t n = 0; n < grid_states(&grid); n++) {
		model_t m;
		grid_state(&grid, n, &m);
		model_put(&m, peer);

		model_actions_t expect = model_service_peer(&m, mock_tick);
		uint64_t        next   = chipvpn_peer_service(peer, &device, &udp, &ipc);

		/* the packets and ipc lines it sent */
		size_t initiations = 0, keepalives = 0, confirmations = 0;
		chipvpn_queue_entry_t *entry;
		while((entry = chipvpn_queue_pop_acquire(&udp.tx_queue))) {
			initiations += entry->buffer[0] == CHIPVPN_PACKET_AUTH;
			keepalives  += entry->buffer[0] == CHIPVPN_PACKET_DATA;
			chipvpn_queue_pop_commit(&udp.tx_queue);
		}
		for(size_t i = ipc.tx.r; i < ipc.tx.w; i++) {
			confirmations += ipc.tx.data[i & CHIPVPN_IPC_BUFFER_MASK] == '\n';
		}
		ipc.tx.r = ipc.tx.w;

		bool same = initiations == expect.initiation && keepalives == expect.keepalive && confirmations == expect.confirmation;
		if(!same) {
			printf("    sent %zu initiations, %zu keepalives, %zu confirmations, the model %d, %d, %d\n",
				initiations, keepalives, confirmations, expect.initiation, expect.keepalive, expect.confirmation);
			model_print(&m, peer);
		}
		TEST_ASSERT(same);

		/* the peer is left as the model says, with nothing due but an expiry, which is the device's to act on */
		expect_model(&m, peer);
		TEST_ASSERT(next == model_next(&m, mock_tick));
		TEST_ASSERT(!chipvpn_peer_rekey_due(peer) && !chipvpn_peer_keepalive_due(peer) && !chipvpn_peer_confirm_due(peer));
		TEST_ASSERT(!chipvpn_noise_keyring_prune_due(&peer->keyring));

		done[0] += initiations;
		done[1] += keepalives;
		done[2] += confirmations;
	}

	fake_initiations = false;
	printf("    %zu states, %zu initiations, %zu keepalives, %zu confirmations\n", grid_states(&grid), done[0], done[1], done[2]);

	chipvpn_peer_free(peer);
	chipvpn_queue_cleanup(&udp.tx_queue);
}

static bool all_zero(const void *data, size_t size) {
	const uint8_t *bytes = data;
	for(size_t i = 0; i < size; i++) {
		if(bytes[i] != 0U) {
			return false;
		}
	}
	return true;
}

static void test_sessions_run_out_and_are_erased_on_their_tick(void) {
	const uint64_t now       = mock_tick;
	const uint64_t created[] = { 0U, now + 1U, now, now - 1U, AROUND(now, REKEY_AFTER_TIME), AROUND(now, REJECT_AFTER_TIME) };

	/* fresh until REKEY_AFTER_TIME, used until REJECT_AFTER_TIME */
	for(size_t c = 0; c < COUNT(created); c++) {
		chipvpn_noise_session_t session = { .last_created = created[c] };
		TEST_ASSERT(chipvpn_noise_session_fresh(&session) == model_fresh(created[c], now));
		TEST_ASSERT(chipvpn_noise_session_active(&session) == model_active(created[c], now));
	}

	/* the three sessions of a keyring in every combination: erased when they run out, all of them, and only them */
	size_t keyrings = COUNT(created) * COUNT(created) * COUNT(created);

	for(size_t n = 0; n < keyrings; n++) {
		size_t  k = n;
		model_t m = {0};
		for(int s = PREV; s <= NEXT; s++) {
			m.created[s] = created[digit(&k, COUNT(created))];
		}

		/* sessions with keys and everything, so that erasing them shows */
		chipvpn_noise_keyring_t keyring;
		memset(&keyring, 0xA5, sizeof(keyring));
		chipvpn_noise_session_t *sessions[] = { &keyring.prev, &keyring.curr, &keyring.next };
		for(int s = PREV; s <= NEXT; s++) {
			sessions[s]->last_created = m.created[s];
			sessions[s]->initiator    = true;
		}

		uint64_t prune = model_prune_at(&m);
		TEST_ASSERT(chipvpn_noise_keyring_prune_at(&keyring) == prune);
		TEST_ASSERT(chipvpn_noise_keyring_prune_due(&keyring) == (now >= prune));

		chipvpn_noise_keyring_t before = keyring;
		chipvpn_noise_keyring_prune(&keyring);

		chipvpn_noise_session_t *kept[] = { &before.prev, &before.curr, &before.next };
		for(int s = PREV; s <= NEXT; s++) {
			if(m.created[s] != 0U && !model_active(m.created[s], now)) {
				TEST_ASSERT(all_zero(sessions[s], sizeof(*sessions[s])));
			} else {
				TEST_ASSERT(memcmp(sessions[s], kept[s], sizeof(*sessions[s])) == 0);
			}
		}
	}
}

/* ---- the heap, in every state it can reach ---- */

#define HEAP_TIMERS 5

/* two ticks that can tie, and one that never comes */
static const uint64_t heap_ticks[] = { 1U, 2U, CHIPVPN_TIMER_NEVER };

typedef struct {
	chipvpn_timer_node_t node;
	bool                 in;
	uint64_t             at;
} heap_timer_t;

/* a state as a number: how many are filed, which is in which slot, and the tick of each */
#define HEAP_SLOTS_CODES 3125U /* 5^5 */
#define HEAP_TICKS_CODES 243U  /* 3^5 */
#define HEAP_CODES       ((HEAP_TIMERS + 1U) * HEAP_SLOTS_CODES * HEAP_TICKS_CODES)

static size_t heap_tick_index(uint64_t at) {
	for(size_t i = 0; i < COUNT(heap_ticks); i++) {
		if(heap_ticks[i] == at) {
			return i;
		}
	}
	TEST_ASSERT(false);
	return 0;
}

static uint32_t heap_code(chipvpn_timer_t *heap, heap_timer_t *timers) {
	uint32_t slots = 0U;
	for(size_t s = heap->size; s-- > 0;) {
		slots = slots * HEAP_TIMERS + (uint32_t)((heap_timer_t *)heap->nodes[s]->value - timers);
	}

	uint32_t ticks = 0U;
	for(int t = HEAP_TIMERS; t-- > 0;) {
		ticks = ticks * (uint32_t)COUNT(heap_ticks) + (timers[t].in ? (uint32_t)heap_tick_index(timers[t].at) : 0U);
	}

	return ((uint32_t)heap->size * HEAP_SLOTS_CODES + slots) * HEAP_TICKS_CODES + ticks;
}

/* the heap and its timers as a state left them, as the heap's own functions would have */
static void heap_build(chipvpn_timer_t *heap, heap_timer_t *timers, uint32_t code) {
	uint32_t ticks = code % HEAP_TICKS_CODES;
	uint32_t slots = (code / HEAP_TICKS_CODES) % HEAP_SLOTS_CODES;
	size_t   size  = code / HEAP_TICKS_CODES / HEAP_SLOTS_CODES;

	memset(heap, 0, sizeof(*heap));
	memset(timers, 0, sizeof(*timers) * HEAP_TIMERS);

	if(size > 0) {
		heap->capacity = 16U;
		heap->size     = size;
		heap->nodes    = malloc(heap->capacity * sizeof(*heap->nodes));
		TEST_ASSERT(heap->nodes != NULL);

		for(size_t s = 0; s < size; s++) {
			heap_timer_t *timer = &timers[slots % HEAP_TIMERS];
			slots /= HEAP_TIMERS;

			heap->nodes[s]    = &timer->node;
			timer->node.slot  = s + 1U;
			timer->node.value = timer;
			timer->in         = true;
		}
	}

	for(int t = 0; t < HEAP_TIMERS; t++) {
		uint64_t at = heap_ticks[ticks % COUNT(heap_ticks)];
		ticks /= (uint32_t)COUNT(heap_ticks);

		if(timers[t].in) {
			timers[t].at      = at;
			timers[t].node.at = at;
		}
	}
}

/* the heap holds exactly the timers filed, in heap order, and hands out the earliest from its tick on */
static void heap_check(chipvpn_timer_t *heap, heap_timer_t *timers) {
	size_t   in       = 0;
	uint64_t earliest = CHIPVPN_TIMER_NEVER;

	for(int t = 0; t < HEAP_TIMERS; t++) {
		if(timers[t].in) {
			in++;
			earliest = CHIPVPN_MIN(earliest, timers[t].at);
			TEST_ASSERT(timers[t].node.slot >= 1U && timers[t].node.slot <= heap->size);
			TEST_ASSERT(heap->nodes[timers[t].node.slot - 1U] == &timers[t].node);
			TEST_ASSERT(timers[t].node.at == timers[t].at && timers[t].node.value == &timers[t]);
		} else {
			TEST_ASSERT(timers[t].node.slot == 0U);
		}
	}

	TEST_ASSERT(heap->size == in);
	TEST_ASSERT(in > 0 ? heap->nodes != NULL : heap->nodes == NULL && heap->capacity == 0U);

	for(size_t s = 1; s < heap->size; s++) {
		TEST_ASSERT(heap->nodes[(s - 1U) / 2U]->at <= heap->nodes[s]->at);
	}

	TEST_ASSERT(chipvpn_timer_next(heap) == earliest);
	TEST_ASSERT(chipvpn_timer_due(heap, 0U) == NULL);

	for(size_t i = 0; i < COUNT(heap_ticks); i++) {
		heap_timer_t *due = chipvpn_timer_due(heap, heap_ticks[i]);
		if(in > 0 && earliest <= heap_ticks[i]) {
			TEST_ASSERT(due != NULL && due->in && due->at == earliest);
		} else {
			TEST_ASSERT(due == NULL);
		}
	}
}

static void test_heap_in_every_state_it_can_reach(void) {
	static uint8_t seen[(HEAP_CODES + 7U) / 8U];

	size_t    capacity = 1024U, head = 0U, tail = 0U, moves = 0U;
	uint32_t *queue    = malloc(capacity * sizeof(*queue));
	TEST_ASSERT(queue != NULL);

	/* from the empty heap, every insert, move and remove of every timer, from every state that leads to */
	chipvpn_timer_t heap;
	heap_timer_t    timers[HEAP_TIMERS];
	heap_build(&heap, timers, 0U);
	queue[tail++] = heap_code(&heap, timers);
	seen[queue[0] / 8U] |= (uint8_t)(1U << (queue[0] % 8U));

	while(head < tail) {
		uint32_t code = queue[head++];

		for(int t = 0; t < HEAP_TIMERS; t++) {
			for(size_t op = 0; op <= COUNT(heap_ticks); op++) {
				heap_build(&heap, timers, code);

				if(op < COUNT(heap_ticks)) {
					if(timers[t].in) {
						chipvpn_timer_update(&heap, &timers[t].node, heap_ticks[op]);
					} else {
						TEST_ASSERT(chipvpn_timer_insert(&heap, &timers[t].node, heap_ticks[op], &timers[t]));
					}
					timers[t].in = true;
					timers[t].at = heap_ticks[op];
				} else {
					/* also for a timer that isn't filed, which does nothing */
					chipvpn_timer_remove(&heap, &timers[t].node);
					timers[t].in = false;
				}

				heap_check(&heap, timers);
				moves++;

				uint32_t next = heap_code(&heap, timers);
				if(!(seen[next / 8U] & (1U << (next % 8U)))) {
					seen[next / 8U] |= (uint8_t)(1U << (next % 8U));

					if(tail == capacity) {
						capacity *= 2U;
						queue = realloc(queue, capacity * sizeof(*queue));
						TEST_ASSERT(queue != NULL);
					}
					queue[tail++] = next;
				}

				free(heap.nodes);
			}
		}
	}

	printf("    %zu states, %zu operations\n", tail, moves);
	free(queue);
}

/* ---- the device, servicing peers as the main loop has it do ---- */

#define SIM_PEERS  8
#define SIM_STEPS  20000
#define SIM_EVENTS 10

typedef struct {
	chipvpn_device_t device;
	chipvpn_udp_t    udp;
	chipvpn_ipc_t    ipc;
	chipvpn_peer_t  *peer[SIM_PEERS];
	model_t          model[SIM_PEERS];
	uint64_t         rng;
} sim_t;

static uint64_t sim_random(sim_t *sim) {
	sim->rng ^= sim->rng << 13;
	sim->rng ^= sim->rng >> 7;
	sim->rng ^= sim->rng << 17;
	return sim->rng;
}

/* the peer a packet was sent to, by the port of its address or endpoint */
static int sim_owner(chipvpn_address_t *address) {
	if(address->port >= 40000U && address->port < 40000U + SIM_PEERS) {
		return address->port - 40000;
	}

	if(address->port >= 41000U && address->port < 41000U + SIM_PEERS) {
		return address->port - 41000;
	}

	return -1;
}

/* send what is queued, as the main loop does, counting the initiations and keepalives of each peer */
static void sim_send(sim_t *sim, int *initiations, int *keepalives) {
	chipvpn_queue_entry_t *entry;

	while((entry = chipvpn_queue_pop_acquire(&sim->udp.tx_queue))) {
		int owner = sim_owner(&entry->address);
		TEST_ASSERT(owner >= 0);

		if(initiations) {
			TEST_ASSERT(entry->buffer[0] == CHIPVPN_PACKET_AUTH || entry->buffer[0] == CHIPVPN_PACKET_DATA);
			if(entry->buffer[0] == CHIPVPN_PACKET_AUTH) {
				initiations[owner]++;
			} else {
				keepalives[owner]++;
			}
		}

		chipvpn_queue_pop_commit(&sim->udp.tx_queue);
	}
}

/* the lines queued for the ipc, taken out as its socket would */
static size_t sim_send_ipc(sim_t *sim) {
	size_t lines = 0;

	for(size_t i = sim->ipc.tx.r; i < sim->ipc.tx.w; i++) {
		if(sim->ipc.tx.data[i & CHIPVPN_IPC_BUFFER_MASK] == '\n') {
			lines++;
		}
	}

	sim->ipc.tx.r = sim->ipc.tx.w;
	return lines;
}

static void sim_set_endpoint(sim_t *sim, int i) {
	TEST_ASSERT(chipvpn_peer_set_endpoint(sim->peer[i], "127.0.0.2", (uint16_t)(41000 + i)));
	chipvpn_device_wake_peer(&sim->device, sim->peer[i]);
	sim->model[i].endpoint = true;
}

/* a new peer for slot i, configured as config lines would */
static void sim_add_peer(sim_t *sim, int i) {
	chipvpn_peer_t *peer = chipvpn_device_add_peer(&sim->device);
	TEST_ASSERT(peer != NULL);

	uint8_t private_key[CURVE25519_KEY_SIZE];
	TEST_ASSERT(chipvpn_noise_generate_keypair(peer->config.static_public, private_key));
	TEST_ASSERT(chipvpn_address_set_ip(&peer->address, "127.0.0.1"));
	peer->address.port = (uint16_t)(40000 + i);

	sim->peer[i] = peer;

	model_t *m = &sim->model[i];
	memset(m, 0, sizeof(*m));
	m->last_ipc_tx = mock_tick;
	m->last_ipc_rx = mock_tick;

	uint64_t r = sim_random(sim);

	if(r & 1U) {
		peer->type = CHIPVPN_PEER_EPHEMERAL;
		chipvpn_device_wake_peer(&sim->device, peer);
		m->ephemeral = true;
	}

	if(r & 2U) {
		sim_set_endpoint(sim, i);
	}

	if(r & 4U) {
		peer->config.keepalive = PERSISTENT_KEEPALIVE;
		chipvpn_device_wake_peer(&sim->device, peer);
		m->keepalive = PERSISTENT_KEEPALIVE;
	}
}

/* something a packet, the tunnel, the ipc or a config line does to peer i, with a wake where chipvpn has one */
static void sim_event(sim_t *sim, int i, int event) {
	chipvpn_peer_t *peer    = sim->peer[i];
	model_t        *m       = &sim->model[i];
	uint64_t        now     = mock_tick;
	bool            session = model_active(m->created[CURR], now);

	switch(event) {
		case 0: {
			/* the answer to our initiation: the new session is current, and a keepalive confirms it */
			chipvpn_address_t address = peer->address;
			TEST_ASSERT(chipvpn_peer_complete_handshake(peer, &sim->device, &sim->udp, &address, true));
			chipvpn_device_wake_peer(&sim->device, peer);

			m->created[PREV]     = m->created[CURR];
			m->created[CURR]     = now;
			m->created[NEXT]     = 0U;
			m->initiator         = true;
			m->last_transmission = now;
			m->ack               = CHIPVPN_PEER_ACK_IDLE;
		}
		break;
		case 1: {
			/* we answered the peer's initiation: the new session is next until the peer uses it */
			chipvpn_noise_keyring_derive(&peer->keyring, &peer->handshake, false);
			peer->last_transmission = now;
			chipvpn_peer_ack_clear(peer, CHIPVPN_PEER_ACK_OWE_RX);
			chipvpn_peer_ack_clear(peer, CHIPVPN_PEER_ACK_OWE_TX);
			chipvpn_device_wake_peer(&sim->device, peer);

			m->created[NEXT]     = now;
			m->last_transmission = now;
			m->ack               = CHIPVPN_PEER_ACK_IDLE;
		}
		break;
		case 2: {
			/* the first packet in the session we answered makes it current */
			bool promoted = chipvpn_noise_keyring_promote(&peer->keyring);
			TEST_ASSERT(promoted == model_active(m->created[NEXT], now));

			if(promoted) {
				chipvpn_device_wake_peer(&sim->device, peer);

				m->created[PREV] = m->created[CURR];
				m->created[CURR] = m->created[NEXT];
				m->created[NEXT] = 0U;
				m->initiator     = false;
			}
		}
		break;
		case 3: {
			/* a packet from the tunnel goes out in the session, an answer is owed to us from now on */
			if(session) {
				if(chipvpn_peer_ack_arm(peer, CHIPVPN_PEER_ACK_OWE_TX)) {
					chipvpn_device_wake_peer(&sim->device, peer);
				}
				peer->last_transmission = now;

				if(m->ack != CHIPVPN_PEER_ACK_OWE_TX) {
					m->ack      = CHIPVPN_PEER_ACK_OWE_TX;
					m->last_ack = now;
				}
				m->last_transmission = now;
			}
		}
		break;
		case 4: {
			/* a packet with data comes in, we owe the peer an answer from now on */
			if(session) {
				if(chipvpn_peer_ack_arm(peer, CHIPVPN_PEER_ACK_OWE_RX)) {
					chipvpn_device_wake_peer(&sim->device, peer);
				}

				if(m->ack != CHIPVPN_PEER_ACK_OWE_RX) {
					m->ack      = CHIPVPN_PEER_ACK_OWE_RX;
					m->last_ack = now;
				}
			}
		}
		break;
		case 5: {
			/* a keepalive comes in, nothing is owed to us anymore */
			chipvpn_peer_ack_clear(peer, CHIPVPN_PEER_ACK_OWE_TX);

			if(m->ack == CHIPVPN_PEER_ACK_OWE_TX) {
				m->ack = CHIPVPN_PEER_ACK_IDLE;
			}
		}
		break;
		case 6: {
			/* the ipc confirms the peer, valid:<key> */
			peer->last_ipc_rx = now;
			m->last_ipc_rx    = now;
		}
		break;
		case 7: {
			/* address:, which a peer can get but not lose */
			if(!m->endpoint) {
				sim_set_endpoint(sim, i);
			}
		}
		break;
		case 8: {
			/* keepalive:25 or keepalive:0 */
			peer->config.keepalive = peer->config.keepalive ? 0U : PERSISTENT_KEEPALIVE;
			chipvpn_device_wake_peer(&sim->device, peer);
			m->keepalive = peer->config.keepalive;
		}
		break;
		default: {
			/* remove:<key>, and a new peer in its place */
			chipvpn_device_remove_peer(&sim->device, peer);
			sim_add_peer(sim, i);
		}
		break;
	}
}

static bool sim_has_peer(sim_t *sim, chipvpn_peer_t *peer) {
	for(chipvpn_peer_t *p = chipvpn_list_front(&sim->device.peers); p; p = chipvpn_list_next(&p->node)) {
		if(p == peer) {
			return true;
		}
	}
	return false;
}

static void test_device_fires_every_timer_on_its_tick(void) {
	sim_t *sim = calloc(1, sizeof(*sim));
	TEST_ASSERT(sim != NULL);

	TEST_ASSERT(chipvpn_queue_init(&sim->udp.tx_queue, 256));
	TEST_ASSERT(chipvpn_noise_generate_keypair(sim->device.static_public, sim->device.static_private));
	sim->ipc.state = CHIPVPN_IPC_CONNECTED; /* so confirmations are sent, into the buffer the test empties */
	sim->rng       = 0x9E3779B97F4A7C15ULL;

	for(int i = 0; i < SIM_PEERS; i++) {
		sim_add_peer(sim, i);
	}
	sim_send(sim, NULL, NULL);

	size_t fired[4] = {0};

	for(int step = 0; step < SIM_STEPS; step++) {
		uint64_t r = sim_random(sim);

		/* something happens to a peer, then the packets that sent go out */
		if(r % 3U == 0U) {
			sim_event(sim, (int)((r >> 8) % SIM_PEERS), (int)((r >> 16) % SIM_EVENTS));
		}
		sim_send(sim, NULL, NULL);
		sim_send_ipc(sim);

		/* the clock moves on, but never past the earliest timer: the main loop sleeps no longer than until it */
		uint64_t next = chipvpn_timer_next(&sim->device.peers_timer);
		uint64_t wait;
		switch((r >> 24) % 4U) {
			case 0:  wait = 0U; break;
			case 1:  wait = 1U; break;
			case 2:  wait = (r >> 32) % 3000U; break;
			default: wait = next > mock_tick && next != CHIPVPN_TIMER_NEVER ? next - mock_tick - ((r >> 40) & 1U) : 1000U; break;
		}
		if(next != CHIPVPN_TIMER_NEVER && mock_tick + wait > next) {
			wait = next > mock_tick ? next - mock_tick : 0U;
		}
		mock_tick += wait;

		/* every peer is filed no later than its next deadline, so none can be missed, and the model says what is due */
		model_actions_t expect[SIM_PEERS];
		for(int i = 0; i < SIM_PEERS; i++) {
			chipvpn_peer_t *peer = sim->peer[i];
			TEST_ASSERT(CHIPVPN_LTEQ(peer->node_timer.at, chipvpn_peer_next_event(peer)));
			expect_model(&sim->model[i], peer);
			expect[i] = model_service(&sim->model[i], mock_tick);
		}

		chipvpn_device_service(&sim->device, &sim->udp, &sim->ipc);

		int initiations[SIM_PEERS] = {0};
		int keepalives[SIM_PEERS]  = {0};
		sim_send(sim, initiations, keepalives);
		size_t confirmations = sim_send_ipc(sim), expected_confirmations = 0;

		/* which peers are left, looked up before a new peer can be given the memory of a removed one */
		bool present[SIM_PEERS];
		for(int i = 0; i < SIM_PEERS; i++) {
			present[i] = sim_has_peer(sim, sim->peer[i]);
		}

		/* what was due happened, and nothing else: afterwards nothing is due and each peer waits for its next deadline */
		for(int i = 0; i < SIM_PEERS; i++) {
			TEST_ASSERT(present[i] == !expect[i].removed);
			TEST_ASSERT(initiations[i] == (expect[i].initiation ? 1 : 0));
			TEST_ASSERT(keepalives[i] == (expect[i].keepalive ? 1 : 0));

			if(expect[i].removed) {
				fired[3]++;
				sim_add_peer(sim, i);
				continue;
			}

			fired[0] += expect[i].initiation;
			fired[1] += expect[i].keepalive;
			fired[2] += expect[i].confirmation;
			expected_confirmations += expect[i].confirmation;

			chipvpn_peer_t *peer = sim->peer[i];
			expect_model(&sim->model[i], peer);
			TEST_ASSERT(CHIPVPN_GT(chipvpn_peer_next_event(peer), mock_tick));
			TEST_ASSERT(CHIPVPN_GT(peer->node_timer.at, mock_tick) && CHIPVPN_LTEQ(peer->node_timer.at, chipvpn_peer_next_event(peer)));
		}
		TEST_ASSERT(confirmations == expected_confirmations);
	}

	/* every kind of timer fired, so none was left out */
	TEST_ASSERT(fired[0] > 0 && fired[1] > 0 && fired[2] > 0 && fired[3] > 0);
	printf("    %d steps, %zu initiations, %zu keepalives, %zu confirmations, %zu removals, each on its tick\n",
		SIM_STEPS, fired[0], fired[1], fired[2], fired[3]);

	while(!chipvpn_list_empty(&sim->device.peers)) {
		chipvpn_device_remove_peer(&sim->device, chipvpn_list_front(&sim->device.peers));
	}
	TEST_ASSERT(sim->device.peers_timer.nodes == NULL);
	chipvpn_queue_cleanup(&sim->udp.tx_queue);
	free(sim);
}

int main(void) {
	TEST_ASSERT(chipvpn_address_set_ip(&endpoint_address, "203.0.113.5"));
	endpoint_address.port = 51820;

	TEST_RUN(test_every_deadline_is_the_models);
	TEST_RUN(test_servicing_a_peer_does_what_is_due_in_every_state);
	TEST_RUN(test_sessions_run_out_and_are_erased_on_their_tick);
	TEST_RUN(test_heap_in_every_state_it_can_reach);
	TEST_RUN(test_device_fires_every_timer_on_its_tick);
	TEST_SUMMARY("test_timer");
	return 0;
}
