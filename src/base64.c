#include <string.h>
#include "base64.h"
#include "util.h"

/*
 * the helpers below take bytes, 0 to 255, and work their answer out with arithmetic rather than a branch or a table
 * indexed by the byte, so they take the same time for every byte: a table indexed by a key byte reads a different
 * cache line for a different key.
 */

/* 0xff when a < b, else 0 */
static inline uint32_t chipvpn_base64_below(uint32_t a, uint32_t b) {
	return ((a - b) >> 8) & 0xffU;
}

/* 0xff when lo <= c <= hi, else 0 */
static inline uint32_t chipvpn_base64_within(uint32_t c, uint32_t lo, uint32_t hi) {
	return chipvpn_base64_below(c, hi + 1U) & (chipvpn_base64_below(c, lo) ^ 0xffU);
}

/* the character for six bits: A-Z, a-z, 0-9, + and / */
static inline char chipvpn_base64_char(uint32_t bits) {
	uint32_t c = 'A' + bits;

	c += chipvpn_base64_below(25U, bits) & 6U;    /* 26 to 51 are a to z */
	c -= chipvpn_base64_below(51U, bits) & 75U;   /* 52 to 61 are 0 to 9 */
	c -= chipvpn_base64_below(61U, bits) & 15U;   /* 62 is + */
	c += chipvpn_base64_below(62U, bits) & 3U;    /* 63 is / */

	return (char)c;
}

/* the six bits character c stands for, 0x100 or more when it isn't one of the 64 */
static inline uint32_t chipvpn_base64_bits(uint32_t c) {
	uint32_t upper = chipvpn_base64_within(c, 'A', 'Z');
	uint32_t lower = chipvpn_base64_within(c, 'a', 'z');
	uint32_t digit = chipvpn_base64_within(c, '0', '9');
	uint32_t plus  = chipvpn_base64_within(c, '+', '+');
	uint32_t slash = chipvpn_base64_within(c, '/', '/');

	uint32_t bits  = (upper & (c - 'A')) | (lower & (c - 'a' + 26U)) | (digit & (c - '0' + 52U)) | (plus & 62U) | (slash & 63U);
	uint32_t known = upper | lower | digit | plus | slash;

	return bits | ((known ^ 0xffU) << 8);
}

/* 0 for the padding character, 0x100 or more for anything else */
static inline uint32_t chipvpn_base64_pad(uint32_t c) {
	return (chipvpn_base64_within(c, '=', '=') ^ 0xffU) << 8;
}

/* the most bytes there can be, so CHIPVPN_BASE64_LEN() and the NUL after it fit in a size_t */
#define CHIPVPN_BASE64_MAX ((SIZE_MAX / 4U - 1U) * 3U)

/* the base64 of size bytes into out, with a NUL. false, and out an empty string, when out_size can't hold it */
bool chipvpn_base64_encode(char *out, size_t out_size, const uint8_t *in, size_t size) {
	if(size > CHIPVPN_BASE64_MAX || out_size < CHIPVPN_BASE64_LEN(size) + 1U) {
		if(out_size > 0U) {
			out[0] = '\0';
		}
		return false;
	}

	/* three bytes into four characters, the last group padded with = */
	for(size_t i = 0; i < size; i += 3, out += 4) {
		size_t   bytes = CHIPVPN_MIN(size - i, 3U);
		uint32_t group = (uint32_t)in[i] << 16;

		if(bytes > 1) {
			group |= (uint32_t)in[i + 1] << 8;
		}

		if(bytes > 2) {
			group |= in[i + 2];
		}

		out[0] = chipvpn_base64_char((group >> 18) & 63U);
		out[1] = chipvpn_base64_char((group >> 12) & 63U);
		out[2] = bytes > 1 ? chipvpn_base64_char((group >> 6) & 63U) : '=';
		out[3] = bytes > 2 ? chipvpn_base64_char(group & 63U) : '=';
	}

	*out = '\0';
	return true;
}

/*
 * the bytes in stands for into out, or only checked when out is NULL. nonzero when a character is neither base64 nor
 * padding where padding belongs, or the last group has bits set past its last byte
 */
static uint32_t chipvpn_base64_walk(uint8_t *out, size_t size, const char *in) {
	uint32_t wrong = 0U;

	for(size_t i = 0; i < size; i += 3, in += 4) {
		size_t bytes = CHIPVPN_MIN(size - i, 3U);

		/* past the last byte, a group is padded */
		uint32_t a = chipvpn_base64_bits((uint8_t)in[0]);
		uint32_t b = chipvpn_base64_bits((uint8_t)in[1]);
		uint32_t c = bytes > 1 ? chipvpn_base64_bits((uint8_t)in[2]) : chipvpn_base64_pad((uint8_t)in[2]);
		uint32_t d = bytes > 2 ? chipvpn_base64_bits((uint8_t)in[3]) : chipvpn_base64_pad((uint8_t)in[3]);

		uint32_t group = (a & 63U) << 18 | (b & 63U) << 12 | (c & 63U) << 6 | (d & 63U);

		/* bits set past the last byte would give the bytes a second encoding */
		wrong |= (a | b | c | d) >> 8;
		wrong |= group & (0xffffffU >> (8U * bytes));

		for(size_t k = 0; out && k < bytes; k++) {
			out[i + k] = (uint8_t)(group >> (16U - 8U * k));
		}
	}

	return wrong;
}

/* the size bytes in is the base64 of, into out. false, and out left as it was, when in is anything else */
bool chipvpn_base64_decode(uint8_t *out, size_t size, const char *in) {
	/* the length only depends on size, so checking it first gives nothing away */
	if(size > CHIPVPN_BASE64_MAX || strlen(in) != CHIPVPN_BASE64_LEN(size)) {
		return false;
	}

	/* all of it is checked before any of it is written */
	if(chipvpn_base64_walk(NULL, size, in) != 0U) {
		return false;
	}

	chipvpn_base64_walk(out, size, in);
	return true;
}
