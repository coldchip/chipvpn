#include "poly1305.h"
#include "util.h"

/* auto detect between 32bit / 64bit */
#if (defined(__SIZEOF_INT128__) && defined(__LP64__)) || \
    (defined(_MSC_VER) && defined(_M_X64)) || \
    (defined(__GNUC__) && defined(__LP64__) && ((__GNUC__ > 4) || ((__GNUC__ == 4) && (__GNUC_MINOR__ >= 4))))
#include "poly1305-m64.h"
#else
#include "poly1305-m32.h"
#endif


void chipvpn_poly1305_update(poly1305_ctx_t *ctx, const uint8_t *m, size_t bytes) {
	poly1305_state_internal_t *st = (poly1305_state_internal_t *)ctx;
	size_t i;

	/* handle leftover */
	if(st->leftover) {
		size_t want = (poly1305_block_size - st->leftover);
		if(want > bytes) {
			want = bytes;
		}

		for(i = 0; i < want; i++) {
			st->buffer[st->leftover + i] = m[i];
		}

		bytes -= want;
		m += want;
		st->leftover += want;

		if(st->leftover < poly1305_block_size) {
			return;
		}

		chipvpn_poly1305_blocks(st, st->buffer, poly1305_block_size);
		st->leftover = 0;
	}

	/* process full blocks */
	if(bytes >= poly1305_block_size) {
		size_t want = (bytes & ~(poly1305_block_size - 1));
		chipvpn_poly1305_blocks(st, m, want);
		m += want;
		bytes -= want;
	}

	/* store leftover */
	if(bytes) {
		for(i = 0; i < bytes; i++) {
			st->buffer[st->leftover + i] = m[i];
		}
		st->leftover += bytes;
	}
}

void chipvpn_poly1305_auth(uint8_t *mac, const uint8_t *m, size_t bytes, const uint8_t *key) {
	poly1305_ctx_t ctx;
	chipvpn_poly1305_init(&ctx, key);
	chipvpn_poly1305_update(&ctx, m, bytes);
	chipvpn_poly1305_finish(&ctx, mac);
}
