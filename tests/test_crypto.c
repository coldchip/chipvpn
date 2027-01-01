#include <stdint.h>
#include <string.h>
#include "test.h"
#include "chacha20.h"
#include "poly1305.h"
#include "chacha20poly1305.h"
#include "blake2s.h"
#include "curve25519.h"
#include "base64.h"
#include "noise.h"
#include "util.h"

static void test_chacha20_rfc8439(void) {
	/* RFC 8439 Section 2.4.2 */
	static const uint8_t key[32] = {
		0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
		0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
		0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
		0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
	};
	static const uint8_t nonce[12] = {
		0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x4a,
		0x00,0x00,0x00,0x00
	};
	static const char plain[] =
		"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
	static const uint8_t expected_first32[32] = {
		0x6e,0x2e,0x35,0x9a,0x25,0x68,0xf9,0x80,
		0x41,0xba,0x07,0x28,0xdd,0x0d,0x69,0x81,
		0xe9,0x7e,0x7a,0xec,0x1d,0x43,0x60,0xc2,
		0x0a,0x27,0xaf,0xcc,0xfd,0x9f,0xae,0x0b
	};

	uint8_t buf[sizeof(plain) - 1];
	memcpy(buf, plain, sizeof(buf));

	chipvpn_chacha20_t ctx;
	chipvpn_chacha20_init(&ctx, key, nonce);
	chipvpn_chacha20_set_counter(&ctx, 1);
	chipvpn_chacha20_xcrypt(&ctx, buf, sizeof(buf));
	TEST_ASSERT(memcmp(buf, expected_first32, sizeof(expected_first32)) == 0);

	/* decrypt back */
	chipvpn_chacha20_init(&ctx, key, nonce);
	chipvpn_chacha20_set_counter(&ctx, 1);
	chipvpn_chacha20_xcrypt(&ctx, buf, sizeof(buf));
	TEST_ASSERT(memcmp(buf, plain, sizeof(buf)) == 0);
}

static void test_chacha20_streaming_chunks(void) {
	const uint8_t key[32] = {0x11, 0x22, 0x33, 0x44};
	const uint8_t nonce[12] = {0x99, 0x88, 0x77};
	uint8_t oneshot[330];
	uint8_t chunked[330];

	for(size_t i = 0; i < sizeof(oneshot); i++) {
		oneshot[i] = (uint8_t)(i & 0xFFU);
		chunked[i] = (uint8_t)(i & 0xFFU);
	}

	chipvpn_chacha20_t ctx1, ctx2;
	chipvpn_chacha20_init(&ctx1, key, nonce);
	chipvpn_chacha20_xcrypt(&ctx1, oneshot, sizeof(oneshot));

	/* encrypt in irregular chunk sizes crossing 64-byte block boundaries */
	static const size_t steps[] = {1, 3, 60, 1, 63, 64, 65, 73};
	chipvpn_chacha20_init(&ctx2, key, nonce);
	size_t off = 0;
	for(size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		chipvpn_chacha20_xcrypt(&ctx2, chunked + off, steps[i]);
		off += steps[i];
	}
	TEST_ASSERT(off == sizeof(chunked));
	TEST_ASSERT(memcmp(oneshot, chunked, sizeof(oneshot)) == 0);
}

static void test_poly1305_rfc8439(void) {
	/* RFC 8439 Section 2.5.2 */
	static const uint8_t key[32] = {
		0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,
		0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8,
		0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,
		0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b
	};
	static const char msg[] = "Cryptographic Forum Research Group";
	static const uint8_t expected[16] = {
		0xa8,0x06,0x1d,0xc1,0x30,0x51,0x36,0xc6,
		0xc2,0x2b,0x8b,0xaf,0x0c,0x01,0x27,0xa9
	};

	uint8_t mac1[16], mac2[16];
	chipvpn_poly1305_auth(mac1, (const uint8_t *)msg, sizeof(msg) - 1, key);
	TEST_ASSERT(memcmp(mac1, expected, sizeof(expected)) == 0);

	/* multi-part streaming update */
	chipvpn_poly1305_t ctx;
	chipvpn_poly1305_init(&ctx, key);
	chipvpn_poly1305_update(&ctx, (const uint8_t *)msg, 5);
	chipvpn_poly1305_update(&ctx, (const uint8_t *)msg + 5, 19);
	chipvpn_poly1305_update(&ctx, (const uint8_t *)msg + 24, (sizeof(msg) - 1) - 24);
	chipvpn_poly1305_finish(&ctx, mac2);
	TEST_ASSERT(memcmp(mac2, expected, sizeof(expected)) == 0);
}

static void test_hchacha20_vector(void) {
	/* draft-irtf-cfrg-xchacha Section 2.2.1 */
	static const uint8_t key[32] = {
		0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
		0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
		0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
		0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
	};
	static const uint8_t nonce[16] = {
		0x00,0x00,0x00,0x09,0x00,0x00,0x00,0x4a,
		0x00,0x00,0x00,0x00,0x31,0x41,0x59,0x27
	};
	static const uint8_t expected[32] = {
		0x82,0x41,0x3b,0x42,0x27,0xb2,0x7b,0xfe,
		0xd3,0x0e,0x42,0x50,0x8a,0x87,0x7d,0x73,
		0xa0,0xf9,0xe4,0xd5,0x8a,0x74,0xa8,0x53,
		0xc1,0x2e,0xc4,0x13,0x26,0xd3,0xec,0xdc
	};

	uint8_t out[32];
	chipvpn_hchacha20(out, key, nonce);
	TEST_ASSERT(memcmp(out, expected, sizeof(expected)) == 0);
}

static void test_chacha20_poly1305_rfc8439(void) {
	/* RFC 8439 Appendix A.5, its nonce 00000000 0102030405060708 is counter 0x0807060504030201 */
	static const uint8_t key[32] = {
		0x1c,0x92,0x40,0xa5,0xeb,0x55,0xd3,0x8a,
		0xf3,0x33,0x88,0x86,0x04,0xf6,0xb5,0xf0,
		0x47,0x39,0x17,0xc1,0x40,0x2b,0x80,0x09,
		0x9d,0xca,0x5c,0xbc,0x20,0x70,0x75,0xc0
	};
	static const uint8_t aad[12] = {
		0xf3,0x33,0x88,0x86,0x00,0x00,0x00,0x00,0x00,0x00,0x4e,0x91
	};
	static const char plain[] =
		"Internet-Drafts are draft documents valid for a maximum of six months and may be updated, replaced, or "
		"obsoleted by other documents at any time. It is inappropriate to use Internet-Drafts as reference material "
		"or to cite them other than as /\xe2\x80\x9cwork in progress./\xe2\x80\x9d";
	static const uint8_t expected_head[16] = {
		0x64,0xa0,0x86,0x15,0x75,0x86,0x1a,0xf4,
		0x60,0xf0,0x62,0xc7,0x9b,0xe6,0x43,0xbd
	};
	static const uint8_t expected_mac[16] = {
		0xee,0xad,0x9d,0x67,0x89,0x0c,0xbb,0x22,
		0x39,0x23,0x36,0xfe,0xa1,0x85,0x1f,0x38
	};

	const size_t n = sizeof(plain) - 1;
	uint8_t buf[CHACHA20_POLY1305_ENC_LEN(sizeof(plain) - 1)];
	memcpy(buf, plain, n);

	/* the ciphertext goes first, the tag right after it */
	TEST_ASSERT(chipvpn_chacha20_poly1305_encrypt(key, buf, buf, n, 0x0807060504030201ULL, aad, sizeof(aad)));
	TEST_ASSERT(memcmp(buf, expected_head, sizeof(expected_head)) == 0);
	TEST_ASSERT(memcmp(buf + n, expected_mac, sizeof(expected_mac)) == 0);

	TEST_ASSERT(chipvpn_chacha20_poly1305_decrypt(key, buf, buf, sizeof(buf), 0x0807060504030201ULL, aad, sizeof(aad)));
	TEST_ASSERT(memcmp(buf, plain, n) == 0);
}

static void test_chacha20_poly1305_aead(void) {
	const uint8_t key[32] = {0x42, 0x90, 0xbc, 0xb1, 0x54, 0x17, 0x35, 0x31};
	uint8_t aad[12] = {0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};
	static const char msg[] = "WireGuard transport AEAD test payload";
	const size_t n = sizeof(msg) - 1;
	uint8_t buf[CHACHA20_POLY1305_ENC_LEN(sizeof(msg) - 1)];
	uint8_t *mac = buf + n;

	/* in place: the ciphertext overwrites the message */
	memcpy(buf, msg, n);
	TEST_ASSERT(chipvpn_chacha20_poly1305_encrypt(key, buf, buf, n, 77ULL, aad, sizeof(aad)));
	TEST_ASSERT(memcmp(buf, msg, n) != 0);

	/* from one buffer into another gives the same bytes */
	uint8_t copy[sizeof(buf)];
	TEST_ASSERT(chipvpn_chacha20_poly1305_encrypt(key, copy, (const uint8_t *)msg, n, 77ULL, aad, sizeof(aad)));
	TEST_ASSERT(memcmp(copy, buf, sizeof(buf)) == 0);

	/* reject tampered tag, AAD, counter, or ciphertext */
	mac[0] ^= 0x01;
	TEST_ASSERT(!chipvpn_chacha20_poly1305_decrypt(key, buf, buf, sizeof(buf), 77ULL, aad, sizeof(aad)));
	mac[0] ^= 0x01;

	aad[3] ^= 0x80;
	TEST_ASSERT(!chipvpn_chacha20_poly1305_decrypt(key, buf, buf, sizeof(buf), 77ULL, aad, sizeof(aad)));
	aad[3] ^= 0x80;

	TEST_ASSERT(!chipvpn_chacha20_poly1305_decrypt(key, buf, buf, sizeof(buf), 78ULL, aad, sizeof(aad)));

	buf[5] ^= 0x40;
	TEST_ASSERT(!chipvpn_chacha20_poly1305_decrypt(key, buf, buf, sizeof(buf), 77ULL, aad, sizeof(aad)));
	buf[5] ^= 0x40;

	/* shorter than a tag, nothing to decrypt */
	TEST_ASSERT(!chipvpn_chacha20_poly1305_decrypt(key, buf, buf, POLY1305_MAC_SIZE - 1, 77ULL, aad, sizeof(aad)));

	/* a failed decrypt into another buffer leaves it alone */
	uint8_t out[sizeof(msg) - 1];
	memset(out, 0xee, sizeof(out));
	TEST_ASSERT(!chipvpn_chacha20_poly1305_decrypt(key, out, buf, sizeof(buf), 78ULL, aad, sizeof(aad)));
	for(size_t i = 0; i < sizeof(out); i++) {
		TEST_ASSERT(out[i] == 0xee);
	}

	/* valid decrypt, into another buffer and in place */
	TEST_ASSERT(chipvpn_chacha20_poly1305_decrypt(key, out, buf, sizeof(buf), 77ULL, aad, sizeof(aad)));
	TEST_ASSERT(memcmp(out, msg, n) == 0);
	TEST_ASSERT(chipvpn_chacha20_poly1305_decrypt(key, buf, buf, sizeof(buf), 77ULL, aad, sizeof(aad)));
	TEST_ASSERT(memcmp(buf, msg, n) == 0);
}

static void test_chacha20_poly1305_empty_keepalive(void) {
	/* WireGuard Type 4 keepalive uses 0-byte plaintext and 0-byte AAD */
	const uint8_t key[32] = {0xAA, 0xBB, 0xCC};
	uint8_t tag[CHACHA20_POLY1305_ENC_LEN(0)];

	TEST_ASSERT(chipvpn_chacha20_poly1305_encrypt(key, tag, tag, 0, 1ULL, NULL, 0));
	TEST_ASSERT(!chipvpn_chacha20_poly1305_decrypt(key, tag, tag, sizeof(tag), 2ULL, NULL, 0));
	TEST_ASSERT(chipvpn_chacha20_poly1305_decrypt(key, tag, tag, sizeof(tag), 1ULL, NULL, 0));
}

static void test_xchacha20_poly1305_vector(void) {
	/* draft-irtf-cfrg-xchacha Appendix A.3.1 */
	static const uint8_t key[32] = {
		0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,
		0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
		0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,
		0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
	};
	static const uint8_t aad[12] = {
		0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7
	};
	static const uint8_t nonce[24] = {
		0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,
		0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,
		0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57
	};
	static const char plain[] =
		"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
	static const uint8_t expected_mac[16] = {
		0xc0,0x87,0x59,0x24,0xc1,0xc7,0x98,0x79,
		0x47,0xde,0xaf,0xd8,0x78,0x0a,0xcf,0x49
	};

	const size_t n = sizeof(plain) - 1;
	uint8_t buf[CHACHA20_POLY1305_ENC_LEN(sizeof(plain) - 1)];
	memcpy(buf, plain, n);

	TEST_ASSERT(chipvpn_xchacha20_poly1305_encrypt(key, buf, buf, n, nonce, aad, sizeof(aad)));
	TEST_ASSERT(memcmp(buf + n, expected_mac, sizeof(expected_mac)) == 0);

	/* tamper nonce first half (hchacha20 input) and second half (counter input) */
	uint8_t bad_nonce[24];
	memcpy(bad_nonce, nonce, sizeof(nonce));
	bad_nonce[0] ^= 0x01;
	TEST_ASSERT(!chipvpn_xchacha20_poly1305_decrypt(key, buf, buf, sizeof(buf), bad_nonce, aad, sizeof(aad)));
	memcpy(bad_nonce, nonce, sizeof(nonce));
	bad_nonce[23] ^= 0x01;
	TEST_ASSERT(!chipvpn_xchacha20_poly1305_decrypt(key, buf, buf, sizeof(buf), bad_nonce, aad, sizeof(aad)));

	TEST_ASSERT(chipvpn_xchacha20_poly1305_decrypt(key, buf, buf, sizeof(buf), nonce, aad, sizeof(aad)));
	TEST_ASSERT(memcmp(buf, plain, n) == 0);
}

static void test_blake2s_rfc7693(void) {
	/* BLAKE2s-256("") */
	static const uint8_t expected_empty[32] = {
		0x69,0x21,0x7a,0x30,0x79,0x90,0x80,0x94,
		0xe1,0x11,0x21,0xd0,0x42,0x35,0x4a,0x7c,
		0x1f,0x55,0xb6,0x48,0x2c,0xa1,0xa5,0x1e,
		0x1b,0x25,0x0d,0xfd,0x1e,0xd0,0xee,0xf9
	};
	/* RFC 7693 Appendix A: BLAKE2s-256("abc") */
	static const uint8_t expected_abc[32] = {
		0x50,0x8c,0x5e,0x8c,0x32,0x7c,0x14,0xe2,
		0xe1,0xa7,0x2b,0xa3,0x4e,0xeb,0x45,0x2f,
		0x37,0x45,0x8b,0x20,0x9e,0xd6,0x3a,0x29,
		0x4d,0x99,0x9b,0x4c,0x86,0x67,0x59,0x82
	};

	uint8_t out[32];
	TEST_ASSERT(chipvpn_blake2s(out, sizeof(out), NULL, 0, "", 0) == 0);
	TEST_ASSERT(memcmp(out, expected_empty, sizeof(expected_empty)) == 0);

	TEST_ASSERT(chipvpn_blake2s(out, sizeof(out), NULL, 0, "abc", 3) == 0);
	TEST_ASSERT(memcmp(out, expected_abc, sizeof(expected_abc)) == 0);

	/* multi-block (>128 bytes) streaming vs one-shot keyed BLAKE2s */
	uint8_t data[200];
	for(size_t i = 0; i < sizeof(data); i++) {
		data[i] = (uint8_t)i;
	}
	const uint8_t key[32] = {1, 2, 3, 4, 5};
	uint8_t tag1[16], tag2[16];
	chipvpn_blake2s_t ctx;
	TEST_ASSERT(chipvpn_blake2s(tag1, sizeof(tag1), key, sizeof(key), data, sizeof(data)) == 0);
	TEST_ASSERT(chipvpn_blake2s_init(&ctx, sizeof(tag2), key, sizeof(key)) == 0);
	chipvpn_blake2s_update(&ctx, data, 17);
	chipvpn_blake2s_update(&ctx, data + 17, 99);
	chipvpn_blake2s_update(&ctx, data + 116, sizeof(data) - 116);
	chipvpn_blake2s_final(&ctx, tag2);
	TEST_ASSERT(memcmp(tag1, tag2, sizeof(tag1)) == 0);
}

static void test_blake2s_hmac_and_noise_kdf(void) {
	const uint8_t ck[32] = {0x07, 0x08, 0x09};
	const uint8_t in[32] = {0xAA, 0xBB, 0xCC};
	uint8_t t1[32], t2[32], t3[32], t1_again[32];

	chipvpn_noise_kdf3(t1, t2, t3, ck, in, sizeof(in));
	chipvpn_noise_kdf1(t1_again, ck, in, sizeof(in));

	/* kdf1 matches first output of kdf3; all three outputs are domain-separated */
	TEST_ASSERT(memcmp(t1, t1_again, 32) == 0);
	TEST_ASSERT(memcmp(t1, t2, 32) != 0);
	TEST_ASSERT(memcmp(t2, t3, 32) != 0);
	TEST_ASSERT(memcmp(t1, t3, 32) != 0);

	/* long HMAC key (> 64 bytes) path in chipvpn_blake2s_hmac */
	uint8_t long_key[100];
	memset(long_key, 0x5A, sizeof(long_key));
	uint8_t d1[32], d2[32];
	chipvpn_blake2s_hmac(d1, long_key, sizeof(long_key), (const uint8_t *)"msg", 3);
	chipvpn_blake2s_hmac(d2, long_key, sizeof(long_key), (const uint8_t *)"msg", 3);
	TEST_ASSERT(memcmp(d1, d2, 32) == 0);
}

static void test_curve25519_rfc7748(void) {
	/* RFC 7748 Section 6.1 */
	static const uint8_t alice_priv[32] = {
		0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,
		0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
		0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,
		0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
	};
	static const uint8_t alice_pub[32] = {
		0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,
		0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a,
		0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,
		0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a
	};
	static const uint8_t bob_pub[32] = {
		0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,
		0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37,
		0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,
		0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f
	};
	static const uint8_t expected_shared[32] = {
		0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,
		0x72,0x8e,0x3b,0xf4,0x80,0x35,0x0f,0x25,
		0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,
		0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42
	};

	uint8_t shared[32];
	TEST_ASSERT(chipvpn_curve25519(shared, alice_priv, bob_pub));
	TEST_ASSERT(memcmp(shared, expected_shared, sizeof(expected_shared)) == 0);

	/* Public key from the base point */
	uint8_t pub[32];
	TEST_ASSERT(chipvpn_curve25519_derive_public(pub, alice_priv));
	TEST_ASSERT(memcmp(pub, alice_pub, sizeof(alice_pub)) == 0);

	/* Keypair clamping + DH commutativity */
	uint8_t pub1[32], priv1[32], pub2[32], priv2[32], s1[32], s2[32];
	TEST_ASSERT(chipvpn_noise_generate_keypair(pub1, priv1));
	TEST_ASSERT((priv1[0] & 7U) == 0U);
	TEST_ASSERT((priv1[31] & 128U) == 0U && (priv1[31] & 64U) == 64U);

	TEST_ASSERT(chipvpn_noise_generate_keypair(pub2, priv2));
	TEST_ASSERT(chipvpn_curve25519(s1, priv1, pub2));
	TEST_ASSERT(chipvpn_curve25519(s2, priv2, pub1));
	TEST_ASSERT(memcmp(s1, s2, 32) == 0);
}

/* RFC 4648 Section 10 */
static void test_base64_rfc4648_vectors(void) {
	static const char *const vectors[][2] = {
		{"",       ""},
		{"f",      "Zg=="},
		{"fo",     "Zm8="},
		{"foo",    "Zm9v"},
		{"foob",   "Zm9vYg=="},
		{"fooba",  "Zm9vYmE="},
		{"foobar", "Zm9vYmFy"}
	};

	for(size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
		const char *raw = vectors[i][0];
		const char *b64 = vectors[i][1];
		size_t      len = strlen(raw);
		char        enc[16];
		uint8_t     dec[8];

		TEST_ASSERT(chipvpn_base64_encode(enc, sizeof(enc), (const uint8_t *)raw, len));
		TEST_ASSERT(strcmp(enc, b64) == 0 && strlen(enc) == CHIPVPN_BASE64_LEN(len));
		TEST_ASSERT(chipvpn_base64_decode(dec, len, b64));
		TEST_ASSERT(memcmp(dec, raw, len) == 0);
	}
}

static void test_base64_every_length_round_trips(void) {
	uint8_t raw[192];
	uint8_t dec[sizeof(raw) + 1];
	char    enc[CHIPVPN_BASE64_LEN(sizeof(raw)) + 1];

	for(size_t len = 0; len <= sizeof(raw); len++) {
		for(size_t i = 0; i < len; i++) {
			raw[i] = (uint8_t)(i * 37U + len * 101U);
		}

		TEST_ASSERT(chipvpn_base64_encode(enc, sizeof(enc), raw, len));
		TEST_ASSERT(strlen(enc) == CHIPVPN_BASE64_LEN(len));
		TEST_ASSERT(chipvpn_base64_decode(dec, len, enc));
		TEST_ASSERT(memcmp(raw, dec, len) == 0);

		/* the text is the base64 of exactly len bytes, not one more or one fewer */
		TEST_ASSERT(!chipvpn_base64_decode(dec, len + 1, enc));
		TEST_ASSERT(len == 0 || !chipvpn_base64_decode(dec, len - 1, enc));
	}

	/* a key is 44 characters */
	TEST_ASSERT(CHIPVPN_BASE64_LEN(CURVE25519_KEY_SIZE) == 44U);
}

static void test_base64_every_character(void) {
	static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

	/* each six bits encode to their character */
	for(unsigned int bits = 0; bits < 64; bits++) {
		const uint8_t raw[3] = { (uint8_t)(bits << 2), 0, 0 };
		char enc[5];

		TEST_ASSERT(chipvpn_base64_encode(enc, sizeof(enc), raw, sizeof(raw)));
		TEST_ASSERT(enc[0] == alphabet[bits] && strcmp(enc + 1, "AAA") == 0);
	}

	/* of all 256 byte values, only the 64 characters decode, each to its own six bits */
	for(unsigned int c = 1; c < 256; c++) {
		const char  text[5] = { (char)c, 'A', 'A', 'A', '\0' };
		const char *at      = strchr(alphabet, (int)c);
		uint8_t     dec[3]  = { 0xEE, 0xEE, 0xEE };

		TEST_ASSERT(chipvpn_base64_decode(dec, sizeof(dec), text) == (at != NULL));
		TEST_ASSERT(dec[0] == (at ? (uint8_t)((at - alphabet) << 2) : 0xEE));
	}
}

static void test_base64_strict_decoding(void) {
	static const struct {
		const char *text;
		size_t      size;
	} wrong[] = {
		{"Zm9",      2},   /* short */
		{"Zm8=Zg",   3},
		{"Zm9vYg",   4},   /* no padding */
		{"Zm9vY===", 4},
		{"Zm9v=",    3},   /* long */
		{"Zg==Zm9v", 4},   /* padding in the middle */
		{"Zm9!",     3},   /* not base64 characters */
		{"Zm 9",     3},
		{"Zm9\n",    3},
		{"-_-_",     3},   /* the url-safe alphabet */
		{"Zh==",     1},   /* bits set past the last byte, the same byte as Zg== */
		{"Zm9=",     2},   /* the same two bytes as Zm8= */
		{"Z===",     1},
		{"====",     1},
		{"Zm8=",     3},   /* padding where a byte belongs */
		{"Zm9v",     2}    /* a byte where padding belongs */
	};

	for(size_t i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
		uint8_t dec[8];
		memset(dec, 0xEE, sizeof(dec));

		/* refused, and dec left as it was */
		TEST_ASSERT(!chipvpn_base64_decode(dec, wrong[i].size, wrong[i].text));
		for(size_t k = 0; k < sizeof(dec); k++) {
			TEST_ASSERT(dec[k] == 0xEE);
		}
	}

	/* a key's 44 characters without the padding: the old decoder wrote 33 bytes into the 32 of the key */
	char    key_b64[45];
	uint8_t key[CURVE25519_KEY_SIZE];
	memset(key_b64, 'A', 44);
	key_b64[44] = '\0';
	memset(key, 0xEE, sizeof(key));
	TEST_ASSERT(!chipvpn_base64_decode(key, sizeof(key), key_b64));
	for(size_t k = 0; k < sizeof(key); k++) {
		TEST_ASSERT(key[k] == 0xEE);
	}

	/* the output has room for the NUL or nothing is encoded */
	const uint8_t raw[CURVE25519_KEY_SIZE] = {0};
	char          small[44];
	char          fits[45];
	TEST_ASSERT(!chipvpn_base64_encode(small, sizeof(small), raw, sizeof(raw)) && small[0] == '\0');
	TEST_ASSERT(chipvpn_base64_encode(fits, sizeof(fits), raw, sizeof(raw)) && strlen(fits) == 44U);
}

static void test_util_crypto_primitives(void) {
	uint8_t a[32], b[32];
	TEST_ASSERT(chipvpn_secure_random(a, sizeof(a)));
	memcpy(b, a, sizeof(a));

	TEST_ASSERT(chipvpn_secure_memcmp(a, b, sizeof(a)) == 0);
	for(size_t i = 0; i < sizeof(a); i++) {
		b[i] ^= 0x01;
		TEST_ASSERT(chipvpn_secure_memcmp(a, b, sizeof(a)) != 0);
		b[i] ^= 0x01;
	}

	chipvpn_secure_zero(a, sizeof(a));
	static const uint8_t zeros[32] = {0};
	TEST_ASSERT(memcmp(a, zeros, sizeof(zeros)) == 0);
}

int main(void) {
	TEST_RUN(test_chacha20_rfc8439);
	TEST_RUN(test_chacha20_streaming_chunks);
	TEST_RUN(test_poly1305_rfc8439);
	TEST_RUN(test_hchacha20_vector);
	TEST_RUN(test_chacha20_poly1305_rfc8439);
	TEST_RUN(test_chacha20_poly1305_aead);
	TEST_RUN(test_chacha20_poly1305_empty_keepalive);
	TEST_RUN(test_xchacha20_poly1305_vector);
	TEST_RUN(test_blake2s_rfc7693);
	TEST_RUN(test_blake2s_hmac_and_noise_kdf);
	TEST_RUN(test_curve25519_rfc7748);
	TEST_RUN(test_base64_rfc4648_vectors);
	TEST_RUN(test_base64_every_length_round_trips);
	TEST_RUN(test_base64_every_character);
	TEST_RUN(test_base64_strict_decoding);
	TEST_RUN(test_util_crypto_primitives);
	TEST_SUMMARY("test_crypto");
	return 0;
}
