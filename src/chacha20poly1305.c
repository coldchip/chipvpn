#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <stdint.h>
#include <stddef.h>
#include "chacha20poly1305.h"
#include "chacha20.h"
#include "poly1305.h"
#include "util.h"

static const uint8_t chipvpn_chacha20_poly1305_pad0[16] = {0};

bool chipvpn_chacha20_poly1305_encrypt(const uint8_t *key, uint8_t *dst, const uint8_t *src, size_t src_size, uint64_t counter, const uint8_t *aad, size_t aad_size) {
	chipvpn_chacha20_t chacha20_ctx;
	chipvpn_poly1305_t poly1305_ctx;
	uint8_t  nonce[CHACHA20_NONCE_SIZE];
	uint8_t  block0[64];

	/* create 96bit nonce from 64bit counter by copying to 33-96bit region */
	memset(nonce, 0, 4);
	for(int i = 0; i < 8; i++) {
		nonce[4 + i] = (uint8_t)(counter >> (8 * i));
	}

	/* initialize chacha20 from key and nonce */
	chipvpn_chacha20_init(&chacha20_ctx, key, nonce);

	/* generate poly1305 key from key and nonce, internal counter = 0 */
	memset(block0, 0, sizeof(block0));
	chipvpn_chacha20_xcrypt(&chacha20_ctx, (uint8_t *)block0, sizeof(block0));

	/* encrypt payload into dst, internal counter = 1..2.. and so on */
	if(dst != src) {
		memcpy(dst, src, src_size);
	}
	chipvpn_chacha20_xcrypt(&chacha20_ctx, dst, src_size);

	/* initialize poly1305 with the one-time key in block0 */
	chipvpn_poly1305_init(&poly1305_ctx, block0);

	/* update poly1305 with aad */
	chipvpn_poly1305_update(&poly1305_ctx, aad, aad_size);
	chipvpn_poly1305_update(&poly1305_ctx, chipvpn_chacha20_poly1305_pad0, (0x10 - aad_size) & 0xf);

	/* update poly1305 with the ciphertext */
	chipvpn_poly1305_update(&poly1305_ctx, dst, src_size);
	chipvpn_poly1305_update(&poly1305_ctx, chipvpn_chacha20_poly1305_pad0, (0x10 - src_size) & 0xf);

	/* update poly1305 with size */
	uint64_t aad_size_64  = htole64((uint64_t)aad_size);
	uint64_t data_size_64 = htole64((uint64_t)src_size);

	chipvpn_poly1305_update(&poly1305_ctx, (const uint8_t *)&aad_size_64, sizeof(aad_size_64));
	chipvpn_poly1305_update(&poly1305_ctx, (const uint8_t *)&data_size_64, sizeof(data_size_64));

	/* compute poly1305, the tag goes right after the ciphertext */
	chipvpn_poly1305_finish(&poly1305_ctx, dst + src_size);

	return true;
}

bool chipvpn_chacha20_poly1305_decrypt(const uint8_t *key, uint8_t *dst, const uint8_t *src, size_t src_size, uint64_t counter, const uint8_t *aad, size_t aad_size) {
	chipvpn_chacha20_t chacha20_ctx;
	chipvpn_poly1305_t poly1305_ctx;
	uint8_t  computed_mac[16];
	uint8_t  nonce[CHACHA20_NONCE_SIZE];
	uint8_t  block0[64];

	/* the last 16 bytes of src are the tag, the rest is the ciphertext */
	if(src_size < POLY1305_MAC_SIZE) {
		return false;
	}

	size_t data_size = CHACHA20_POLY1305_DEC_LEN(src_size);

	/* create 96bit nonce from 64bit counter by copying to 33-96bit region */
	memset(nonce, 0, 4);
	for(int i = 0; i < 8; i++) {
		nonce[4 + i] = (uint8_t)(counter >> (8 * i));
	}

	/* initialize chacha20 from key and nonce */
	chipvpn_chacha20_init(&chacha20_ctx, key, nonce);

	/* generate poly1305 key from key and nonce, internal counter = 0 */
	memset(block0, 0, sizeof(block0));
	chipvpn_chacha20_xcrypt(&chacha20_ctx, (uint8_t *)block0, sizeof(block0));

	/* initialize poly1305 with the one-time key in block0 */
	chipvpn_poly1305_init(&poly1305_ctx, block0);

	/* update poly1305 with aad */
	chipvpn_poly1305_update(&poly1305_ctx, aad, aad_size);
	chipvpn_poly1305_update(&poly1305_ctx, chipvpn_chacha20_poly1305_pad0, (0x10 - aad_size) & 0xf);

	/* update poly1305 with the ciphertext */
	chipvpn_poly1305_update(&poly1305_ctx, src, data_size);
	chipvpn_poly1305_update(&poly1305_ctx, chipvpn_chacha20_poly1305_pad0, (0x10 - data_size) & 0xf);

	/* update poly1305 with size */
	uint64_t aad_size_64  = htole64((uint64_t)aad_size);
	uint64_t data_size_64 = htole64((uint64_t)data_size);

	chipvpn_poly1305_update(&poly1305_ctx, (const uint8_t *)&aad_size_64, sizeof(aad_size_64));
	chipvpn_poly1305_update(&poly1305_ctx, (const uint8_t *)&data_size_64, sizeof(data_size_64));

	/* compute poly1305 and output to mac */
	chipvpn_poly1305_finish(&poly1305_ctx, computed_mac);

	/* compare computed mac against the tag after the ciphertext */
	if(chipvpn_secure_memcmp(computed_mac, src + data_size, 16) != 0) {
		return false;
	}

	/* finally, if mac matches, decrypt payload into dst, internal counter = 1..2.. and so on */
	if(dst != src) {
		memcpy(dst, src, data_size);
	}
	chipvpn_chacha20_xcrypt(&chacha20_ctx, dst, data_size);

	return true;
}

bool chipvpn_xchacha20_poly1305_encrypt(const uint8_t *key, uint8_t *dst, const uint8_t *src, size_t src_size, const uint8_t *nonce, const uint8_t *aad, size_t aad_size) {
	uint8_t  subkey[CHACHA20_KEY_SIZE];
	uint64_t counter;

	/* derive subkey from the first 16 bytes of the 24 byte nonce, the last 8 bytes become the counter */
	chipvpn_hchacha20(subkey, key, nonce);
	memcpy(&counter, nonce + 16, sizeof(counter));

	bool success = chipvpn_chacha20_poly1305_encrypt(subkey, dst, src, src_size, le64toh(counter), aad, aad_size);

	chipvpn_secure_zero(subkey, sizeof(subkey));

	return success;
}

bool chipvpn_xchacha20_poly1305_decrypt(const uint8_t *key, uint8_t *dst, const uint8_t *src, size_t src_size, const uint8_t *nonce, const uint8_t *aad, size_t aad_size) {
	uint8_t  subkey[CHACHA20_KEY_SIZE];
	uint64_t counter;

	/* derive subkey from the first 16 bytes of the 24 byte nonce, the last 8 bytes become the counter */
	chipvpn_hchacha20(subkey, key, nonce);
	memcpy(&counter, nonce + 16, sizeof(counter));

	bool success = chipvpn_chacha20_poly1305_decrypt(subkey, dst, src, src_size, le64toh(counter), aad, aad_size);

	chipvpn_secure_zero(subkey, sizeof(subkey));

	return success;
}
