#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <stdint.h>
#include <stddef.h>
#include "chacha20poly1305.h"
#include "chacha20.h"
#include "poly1305.h"
#include "util.h"

static const uint8_t pad0[16] = {0};

bool chipvpn_crypto_chacha20_poly1305_encrypt(const uint8_t *key, uint8_t *data, size_t data_size, uint64_t counter, const uint8_t *aad, size_t aad_size, uint8_t *mac) {
	chacha20_t chacha20_ctx;
	poly1305_ctx_t poly1305_ctx;
	uint8_t  nonce[CHACHA20_NONCE_SIZE];
	uint8_t  block0[64];

	// Create 96bit nonce from 64bit counter by copying to 33-96bit region 
	memset(nonce, 0, 4);
	for(int i = 0; i < 8; i++) {
		nonce[4 + i] = (uint8_t)(counter >> (8 * i));
	}

	// Initialize chacha20 from key and nonce
	chipvpn_chacha20_init(&chacha20_ctx, key, nonce);

	// Generate poly1305 key from key and nonce, internal counter = 0
	memset(block0, 0, sizeof(block0));
	chipvpn_chacha20_xcrypt(&chacha20_ctx, (uint8_t*)block0, sizeof(block0));

	// Encrypt payload, internal counter = 1..2.. and so on
	chipvpn_chacha20_xcrypt(&chacha20_ctx, (uint8_t*)data, data_size);

	// Update poly1305 with data and padding
	chipvpn_poly1305_init(&poly1305_ctx, (unsigned char*)&block0);

	// Update poly1305 with aad
	chipvpn_poly1305_update(&poly1305_ctx, (const unsigned char*)aad, aad_size);
	chipvpn_poly1305_update(&poly1305_ctx, (const unsigned char*)pad0, (0x10 - aad_size) & 0xf);

	// Update poly1305 with data
	chipvpn_poly1305_update(&poly1305_ctx, (unsigned char*)data, data_size);
	chipvpn_poly1305_update(&poly1305_ctx, (const unsigned char*)pad0, (0x10 - data_size) & 0xf);

	// Update poly1305 with size
	uint64_t aad_size_64  = htole64((uint64_t)aad_size);
	uint64_t data_size_64 = htole64((uint64_t)data_size);

	chipvpn_poly1305_update(&poly1305_ctx, (unsigned char*)&aad_size_64, sizeof(aad_size_64));
	chipvpn_poly1305_update(&poly1305_ctx, (unsigned char*)&data_size_64, sizeof(data_size_64));

	// Compute poly1305 and output to mac
	chipvpn_poly1305_finish(&poly1305_ctx, (unsigned char*)mac);

	return true;
}

bool chipvpn_crypto_chacha20_poly1305_decrypt(const uint8_t *key, uint8_t *data, size_t data_size, uint64_t counter, const uint8_t *aad, size_t aad_size, const uint8_t *mac) {
	chacha20_t chacha20_ctx;
	poly1305_ctx_t poly1305_ctx;
	uint8_t  computed_mac[16];
	uint8_t  nonce[CHACHA20_NONCE_SIZE];
	uint8_t  block0[64];

	// Create 96bit nonce from 64bit counter by copying to 33-96bit region 
	memset(nonce, 0, 4);
	for(int i = 0; i < 8; i++) {
		nonce[4 + i] = (uint8_t)(counter >> (8 * i));
	}

	// Initialize chacha20 from key and nonce
	chipvpn_chacha20_init(&chacha20_ctx, key, nonce);

	// Generate poly1305 key from key and nonce, internal counter = 0
	memset(block0, 0, sizeof(block0));
	chipvpn_chacha20_xcrypt(&chacha20_ctx, (uint8_t*)block0, sizeof(block0));

	// Update poly1305 with data and padding
	chipvpn_poly1305_init(&poly1305_ctx, (unsigned char*)&block0);

	// Update poly1305 with aad
	chipvpn_poly1305_update(&poly1305_ctx, (const unsigned char*)aad, aad_size);
	chipvpn_poly1305_update(&poly1305_ctx, (const unsigned char*)pad0, (0x10 - aad_size) & 0xf);

	// Update poly1305 with data
	chipvpn_poly1305_update(&poly1305_ctx, (unsigned char*)data, data_size);
	chipvpn_poly1305_update(&poly1305_ctx, (const unsigned char*)pad0, (0x10 - data_size) & 0xf);

	// Update poly1305 with size
	uint64_t aad_size_64  = htole64((uint64_t)aad_size);
	uint64_t data_size_64 = htole64((uint64_t)data_size);

	chipvpn_poly1305_update(&poly1305_ctx, (unsigned char*)&aad_size_64, sizeof(aad_size_64));
	chipvpn_poly1305_update(&poly1305_ctx, (unsigned char*)&data_size_64, sizeof(data_size_64));

	// Compute poly1305 and output to mac
	chipvpn_poly1305_finish(&poly1305_ctx, (unsigned char*)computed_mac);

	// Compare computed mac against input mac
	if(chipvpn_secure_memcmp(computed_mac, mac, 16) != 0) {
		return false;
	}

	// Finally, if mac matches, decrypt payload, internal counter = 1..2.. and so on
	chipvpn_chacha20_xcrypt(&chacha20_ctx, (uint8_t*)data, data_size);

	return true;
}

bool chipvpn_crypto_xchacha20_poly1305_encrypt(const uint8_t *key, uint8_t *data, size_t data_size, const uint8_t *nonce, const uint8_t *aad, size_t aad_size, uint8_t *mac) {
	uint8_t  subkey[CHACHA20_KEY_SIZE];
	uint64_t counter;

	// Derive subkey from the first 16 bytes of the 24 byte nonce, the last 8 bytes become the counter
	chipvpn_hchacha20(subkey, key, nonce);
	memcpy(&counter, nonce + 16, sizeof(counter));

	bool success = chipvpn_crypto_chacha20_poly1305_encrypt(subkey, data, data_size, le64toh(counter), aad, aad_size, mac);

	chipvpn_secure_zero(subkey, sizeof(subkey));

	return success;
}

bool chipvpn_crypto_xchacha20_poly1305_decrypt(const uint8_t *key, uint8_t *data, size_t data_size, const uint8_t *nonce, const uint8_t *aad, size_t aad_size, const uint8_t *mac) {
	uint8_t  subkey[CHACHA20_KEY_SIZE];
	uint64_t counter;

	// Derive subkey from the first 16 bytes of the 24 byte nonce, the last 8 bytes become the counter
	chipvpn_hchacha20(subkey, key, nonce);
	memcpy(&counter, nonce + 16, sizeof(counter));

	bool success = chipvpn_crypto_chacha20_poly1305_decrypt(subkey, data, data_size, le64toh(counter), aad, aad_size, mac);

	chipvpn_secure_zero(subkey, sizeof(subkey));

	return success;
}
