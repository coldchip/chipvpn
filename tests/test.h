#ifndef CHIPVPN_TEST_H
#define CHIPVPN_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_count = 0;

#define TEST_ASSERT(expr) do { \
	if(!(expr)) { \
		fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
		exit(1); \
	} \
} while(0)

#define TEST_RUN(fn) do { \
	fn(); \
	test_count++; \
	printf("  [PASS] %s\n", #fn); \
} while(0)

#define TEST_SUMMARY(suite) do { \
	printf("[%s] all %d test(s) passed\n", (suite), test_count); \
} while(0)

#endif
