#define _GNU_SOURCE
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <math.h>
#include <unistd.h>
#include <signal.h>
#include <sys/time.h>
#include <sys/wait.h>
#include "test.h"
#include "util.h"

/*
 * Statistical and contract tests for chipvpn_secure_random.
 *
 * Statistical tests can only show that output looks uniform and independent; they
 * cannot prove it is unpredictable (a non-cryptographic generator can pass all of
 * them). The contract tests below cover what statistics can't: that every byte is
 * written, nothing past the buffer is touched, the short-read loop works, calls
 * don't repeat, and a forked child doesn't replay the parent's output.
 *
 * Every statistical check accepts within 6 standard deviations, so a correct
 * generator fails any one check with probability ~2e-9 and the whole suite with
 * probability below 1e-7. A real bias still shows up easily: with 4 MiB of output,
 * 6 sigma on the bit balance is a bias of about 0.05%.
 */

#define SAMPLE_BYTES (4U * 1024U * 1024U)
#define Z_LIMIT      6.0

/* sizes the daemon actually asks for (index, keys, nonce, secret) plus loop boundaries */
static const int chunk_sizes[] = { 4, 16, 24, 32, 1, 7, 255, 256, 257, 4096 };

/* fill a sample using many small calls, the way the daemon calls it */
static uint8_t *sample_fill(size_t total) {
	uint8_t *buf = malloc(total);
	TEST_ASSERT(buf != NULL);

	size_t off = 0, k = 0;
	while(off < total) {
		size_t n = (size_t)chunk_sizes[k++ % (sizeof(chunk_sizes) / sizeof(chunk_sizes[0]))];
		if(n > total - off) {
			n = total - off;
		}
		TEST_ASSERT(chipvpn_secure_random(buf + off, (int)n));
		off += n;
	}

	return buf;
}

/* Wilson-Hilferty acceptance range for a chi-square statistic, both tails, at z sigma */
static void chi2_bounds(double df, double z, double *lo, double *hi) {
	double a = 2.0 / (9.0 * df);
	double s = sqrt(a);
	*lo = df * pow(1.0 - a - z * s, 3.0);
	*hi = df * pow(1.0 - a + z * s, 3.0);
}

static void test_random_argument_contract(void) {
	uint8_t buf[64];

	/* size 0 succeeds and writes nothing */
	memset(buf, 0xAA, sizeof(buf));
	TEST_ASSERT(chipvpn_secure_random(buf, 0));
	for(size_t i = 0; i < sizeof(buf); i++) {
		TEST_ASSERT(buf[i] == 0xAA);
	}

	/* negative size is rejected and writes nothing */
	TEST_ASSERT(!chipvpn_secure_random(buf, -1));
	for(size_t i = 0; i < sizeof(buf); i++) {
		TEST_ASSERT(buf[i] == 0xAA);
	}
}

static void test_random_fills_exactly_size(void) {
	/*
	 * For each size, over 8 calls every byte inside the buffer must come out nonzero
	 * at least once (an unwritten byte stays 0; a written one is 0 all 8 times with
	 * probability 2^-64), and the guard bytes after it must never change.
	 */
	enum { GUARD = 32, TRIALS = 8, MAX = 300 };

	for(int size = 1; size <= MAX; size++) {
		uint8_t *buf = malloc((size_t)size + GUARD);
		uint8_t seen[MAX] = {0};
		TEST_ASSERT(buf != NULL);

		for(int t = 0; t < TRIALS; t++) {
			memset(buf, 0x00, (size_t)size);
			memset(buf + size, 0x5C, GUARD);
			TEST_ASSERT(chipvpn_secure_random(buf, size));

			for(int i = 0; i < size; i++) {
				seen[i] |= buf[i];
			}
			for(int i = 0; i < GUARD; i++) {
				TEST_ASSERT(buf[size + i] == 0x5C);
			}
		}

		for(int i = 0; i < size; i++) {
			TEST_ASSERT(seen[i] != 0);
		}

		free(buf);
	}
}

static volatile sig_atomic_t alarm_hits = 0;

static void on_alarm(int sig) {
	(void)sig;
	alarm_hits++;
}

static void test_random_large_request_loops(void) {
	/*
	 * getrandom returns early, with a short count, when a signal arrives during a
	 * large request. Fire a timer every 100 us during a 32 MiB request so that
	 * happens, and require the short-read loop to fill everything: no aligned
	 * 16-byte block may still be all zero (probability 2^-128 per written block).
	 */
	const size_t size = 32U * 1024U * 1024U;
	uint8_t *buf = calloc(size, 1);
	TEST_ASSERT(buf != NULL);

	struct sigaction sa, old_sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_alarm; /* no SA_RESTART, so the read is interrupted */
	sigemptyset(&sa.sa_mask);
	TEST_ASSERT(sigaction(SIGALRM, &sa, &old_sa) == 0);

	struct itimerval tick = { { 0, 100 }, { 0, 100 } }, off = { { 0, 0 }, { 0, 0 } }, old_it;
	TEST_ASSERT(setitimer(ITIMER_REAL, &tick, &old_it) == 0);

	bool ok = chipvpn_secure_random(buf, (int)size);

	TEST_ASSERT(setitimer(ITIMER_REAL, &off, NULL) == 0);
	TEST_ASSERT(sigaction(SIGALRM, &old_sa, NULL) == 0);

	printf("    %d timer signal(s) during the request\n", (int)alarm_hits);
	TEST_ASSERT(ok);

	static const uint8_t zero[16] = {0};
	for(size_t pos = 0; pos + 16 <= size; pos += 16) {
		TEST_ASSERT(memcmp(buf + pos, zero, 16) != 0);
	}

	free(buf);
}

static void test_random_byte_frequency(void) {
	uint8_t *buf = sample_fill(SAMPLE_BYTES);
	uint64_t count[256] = {0};

	for(size_t i = 0; i < SAMPLE_BYTES; i++) {
		count[buf[i]]++;
	}

	/* chi-square over 256 byte values; the low tail catches output that is too even, like a counter */
	double expected = (double)SAMPLE_BYTES / 256.0;
	double chi2 = 0.0;
	uint64_t max = 0;
	double shannon = 0.0;

	for(int v = 0; v < 256; v++) {
		double d = (double)count[v] - expected;
		chi2 += d * d / expected;

		if(count[v] > max) {
			max = count[v];
		}

		if(count[v] > 0) {
			double p = (double)count[v] / (double)SAMPLE_BYTES;
			shannon -= p * log2(p);
		}
	}

	double lo, hi;
	chi2_bounds(255.0, Z_LIMIT, &lo, &hi);
	double min_entropy = -log2((double)max / (double)SAMPLE_BYTES);

	printf("    byte chi-square %.1f (accept %.1f..%.1f, df 255)\n", chi2, lo, hi);
	printf("    shannon entropy %.6f bits/byte, min-entropy %.4f bits/byte\n", shannon, min_entropy);

	TEST_ASSERT(chi2 > lo && chi2 < hi);
	/* 8 bits is the maximum; a 4 MiB sample of a uniform source lands within 1e-4 of it */
	TEST_ASSERT(shannon > 7.999);
	/* most common byte would need to be ~9 sigma over its expected count to fail this */
	TEST_ASSERT(min_entropy > 7.9);

	free(buf);
}

static void test_random_bit_balance(void) {
	uint8_t *buf = sample_fill(SAMPLE_BYTES);

	/*
	 * Per bit position inside a 32-bit word, since indexes are 4-byte values and a
	 * stuck or biased bit at one position would make them collide more often.
	 */
	uint64_t ones[32] = {0};
	uint64_t total_ones = 0;
	const size_t words = SAMPLE_BYTES / 4;

	for(size_t w = 0; w < words; w++) {
		for(int b = 0; b < 32; b++) {
			uint8_t bit = (buf[w * 4 + (size_t)(b / 8)] >> (b % 8)) & 1U;
			ones[b] += bit;
			total_ones += bit;
		}
	}

	/* z = (ones - n/2) / sqrt(n/4) */
	double n = (double)SAMPLE_BYTES * 8.0;
	double z_all = ((double)total_ones - n / 2.0) / sqrt(n / 4.0);
	double z_worst = 0.0;

	for(int b = 0; b < 32; b++) {
		double z = ((double)ones[b] - (double)words / 2.0) / sqrt((double)words / 4.0);
		if(fabs(z) > fabs(z_worst)) {
			z_worst = z;
		}
		TEST_ASSERT(fabs(z) < Z_LIMIT);
	}

	printf("    all bits z %.2f, worst of 32 bit positions z %.2f (accept |z| < %.0f)\n", z_all, z_worst, Z_LIMIT);
	TEST_ASSERT(fabs(z_all) < Z_LIMIT);

	free(buf);
}

static void test_random_runs(void) {
	uint8_t *buf = sample_fill(SAMPLE_BYTES);
	const double n = (double)SAMPLE_BYTES * 8.0;

	/* NIST SP 800-22 runs test, plus the longest run of equal bits */
	uint64_t ones = 0, runs = 1, run = 1, longest = 1;
	int prev = buf[0] >> 7;

	for(size_t i = 0; i < SAMPLE_BYTES; i++) {
		for(int b = 7; b >= 0; b--) {
			int bit = (buf[i] >> b) & 1;
			ones += (uint64_t)bit;

			if(i == 0 && b == 7) {
				continue;
			}

			if(bit == prev) {
				if(++run > longest) {
					longest = run;
				}
			} else {
				runs++;
				run = 1;
				prev = bit;
			}
		}
	}

	double pi = (double)ones / n;
	double z = ((double)runs - 2.0 * n * pi * (1.0 - pi)) / (2.0 * sqrt(2.0 * n) * pi * (1.0 - pi));

	/* a run of length L or more starts somewhere with probability about n * 2^-L */
	const uint64_t max_run = (uint64_t)log2(n) + 32;

	printf("    runs z %.2f (accept |z| < %.0f), longest run %llu bits (accept < %llu)\n",
		z, Z_LIMIT, (unsigned long long)longest, (unsigned long long)max_run);

	TEST_ASSERT(fabs(z) < Z_LIMIT);
	TEST_ASSERT(longest < max_run);

	free(buf);
}

static void test_random_serial_pairs(void) {
	uint8_t *buf = sample_fill(SAMPLE_BYTES);

	/* chi-square over non-overlapping byte pairs: catches dependence between neighbouring bytes */
	const size_t pairs = SAMPLE_BYTES / 2;
	uint32_t *count = calloc(65536, sizeof(uint32_t));
	TEST_ASSERT(count != NULL);

	for(size_t i = 0; i < pairs; i++) {
		count[((uint32_t)buf[2 * i] << 8) | buf[2 * i + 1]]++;
	}

	double expected = (double)pairs / 65536.0;
	double chi2 = 0.0;
	for(size_t v = 0; v < 65536; v++) {
		double d = (double)count[v] - expected;
		chi2 += d * d / expected;
	}

	double lo, hi;
	chi2_bounds(65535.0, Z_LIMIT, &lo, &hi);
	printf("    byte-pair chi-square %.1f (accept %.1f..%.1f, df 65535)\n", chi2, lo, hi);
	TEST_ASSERT(chi2 > lo && chi2 < hi);

	free(count);
	free(buf);
}

static void test_random_serial_correlation(void) {
	uint8_t *buf = sample_fill(SAMPLE_BYTES);

	/* correlation between each byte and the next; for independent bytes r has sd 1/sqrt(N) */
	double mean = 0.0;
	for(size_t i = 0; i < SAMPLE_BYTES; i++) {
		mean += buf[i];
	}
	mean /= (double)SAMPLE_BYTES;

	double cov = 0.0, var = 0.0;
	for(size_t i = 0; i < SAMPLE_BYTES; i++) {
		double a = buf[i] - mean;
		double b = buf[(i + 1) % SAMPLE_BYTES] - mean;
		cov += a * b;
		var += a * a;
	}

	double r = cov / var;
	double z = r * sqrt((double)SAMPLE_BYTES);

	printf("    serial correlation %.6f (z %.2f, accept |z| < %.0f), mean byte %.3f\n", r, z, Z_LIMIT, mean);
	TEST_ASSERT(fabs(z) < Z_LIMIT);

	free(buf);
}

static int cmp16(const void *a, const void *b) {
	return memcmp(a, b, 16);
}

static void test_random_no_repeats(void) {
	/*
	 * 65536 separate 16-byte calls must all differ (a collision has probability
	 * about 2^-97). Catches a generator that repeats state between calls.
	 */
	enum { CALLS = 65536 };
	uint8_t *vals = malloc((size_t)CALLS * 16);
	TEST_ASSERT(vals != NULL);

	for(size_t i = 0; i < CALLS; i++) {
		TEST_ASSERT(chipvpn_secure_random(vals + i * 16, 16));
	}

	qsort(vals, CALLS, 16, cmp16);
	for(size_t i = 1; i < CALLS; i++) {
		TEST_ASSERT(memcmp(vals + (i - 1) * 16, vals + i * 16, 16) != 0);
	}

	free(vals);
}

static void test_random_fork_independence(void) {
	/*
	 * main.c forks, so a child must never replay the parent's output. Only matters
	 * if chipvpn_secure_random ever keeps state in user space, but then it matters a lot.
	 */
	uint8_t warm[32];
	TEST_ASSERT(chipvpn_secure_random(warm, sizeof(warm)));

	int fds[2];
	TEST_ASSERT(pipe(fds) == 0);

	pid_t pid = fork();
	TEST_ASSERT(pid >= 0);

	if(pid == 0) {
		uint8_t child[32] = {0};
		if(!chipvpn_secure_random(child, sizeof(child))) {
			memset(child, 0, sizeof(child));
		}
		ssize_t w = write(fds[1], child, sizeof(child));
		_exit(w == (ssize_t)sizeof(child) ? 0 : 1);
	}

	close(fds[1]);

	uint8_t parent[32], child[32];
	TEST_ASSERT(chipvpn_secure_random(parent, sizeof(parent)));
	TEST_ASSERT(read(fds[0], child, sizeof(child)) == (ssize_t)sizeof(child));
	close(fds[0]);

	int status = 0;
	TEST_ASSERT(waitpid(pid, &status, 0) == pid);
	TEST_ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);

	static const uint8_t zero[32] = {0};
	TEST_ASSERT(memcmp(child, zero, sizeof(child)) != 0);
	TEST_ASSERT(memcmp(child, parent, sizeof(child)) != 0);
}

static void test_random_bit_distribution(void) {
	static const uint8_t pop4[16] = {
		0, 1, 1, 2, 1, 2, 2, 3,
		1, 2, 2, 3, 2, 3, 3, 4
	};
	enum { BLOCK = 16, BITS = BLOCK * 8, LO = 44, HI = 84, HEIGHT = 12 };

	uint8_t *buf = sample_fill(SAMPLE_BYTES);
	const size_t blocks = SAMPLE_BYTES / BLOCK;
	uint64_t hist[BITS + 1] = {0};

	for(size_t i = 0; i < blocks; i++) {
		int ones = 0;
		const uint8_t *p = buf + i * BLOCK;
		for(size_t j = 0; j < BLOCK; j++) {
			ones += pop4[p[j] & 0x0F] + pop4[p[j] >> 4];
		}
		hist[ones]++;
	}

	/* exact Binomial(128, 0.5) expected counts and chi-square (tails folded at LO/HI) */
	double exp_bin[BITS + 1] = {0};
	double log_n_fact = lgamma((double)(BITS + 1));
	double log_denom  = (double)BITS * log(2.0);
	double peak = 0.0;

	for(int k = 0; k <= BITS; k++) {
		double p = exp(log_n_fact - lgamma((double)(k + 1)) - lgamma((double)(BITS - k + 1)) - log_denom);
		exp_bin[k] = (double)blocks * p;
		if(exp_bin[k] > peak) {
			peak = exp_bin[k];
		}
		if((double)hist[k] > peak) {
			peak = (double)hist[k];
		}
	}

	uint64_t obs_lo = 0, obs_hi = 0;
	double exp_lo = 0.0, exp_hi = 0.0;
	double chi2 = 0.0;

	for(int k = 0; k <= BITS; k++) {
		if(k < LO) {
			obs_lo += hist[k];
			exp_lo += exp_bin[k];
		} else if(k > HI) {
			obs_hi += hist[k];
			exp_hi += exp_bin[k];
		} else {
			double d = (double)hist[k] - exp_bin[k];
			chi2 += d * d / exp_bin[k];
		}
	}
	chi2 += ((double)obs_lo - exp_lo) * ((double)obs_lo - exp_lo) / exp_lo;
	chi2 += ((double)obs_hi - exp_hi) * ((double)obs_hi - exp_hi) / exp_hi;

	double lo, hi;
	double df = (double)(HI - LO + 2); /* (HI - LO + 1) central bins + 2 tail bins - 1 */
	chi2_bounds(df, Z_LIMIT, &lo, &hi);
	printf("    128-bit popcount chi-square %.1f (accept %.1f..%.1f, df %.0f)\n", chi2, lo, hi, df);

	/* render ASCII bell curve (# = observed, * = expected Binomial curve) */
	for(int row = HEIGHT; row >= 1; row--) {
		uint64_t tick = (uint64_t)llround(peak * (double)row / (double)HEIGHT);
		printf("    %6llu | ", (unsigned long long)tick);
		for(int k = LO; k <= HI; k++) {
			int obs_h = (int)llround((double)hist[k] / peak * (double)HEIGHT);
			int exp_h = (int)llround(exp_bin[k] / peak * (double)HEIGHT);

			if(row == exp_h) {
				putchar('*');
			} else if(row <= obs_h) {
				putchar('#');
			} else if(row == 1 && hist[k] > 0) {
				putchar('.');
			} else {
				putchar(' ');
			}
		}
		putchar('\n');
	}
	printf("           +-+---------+---------+---------+---------+\n");
	printf("             44        54        64        74        84 (ones / 128 bits)\n");

	TEST_ASSERT(chi2 > lo && chi2 < hi);
	free(buf);
}

int main(void) {
	TEST_RUN(test_random_argument_contract);
	TEST_RUN(test_random_fills_exactly_size);
	TEST_RUN(test_random_large_request_loops);
	TEST_RUN(test_random_byte_frequency);
	TEST_RUN(test_random_bit_balance);
	TEST_RUN(test_random_runs);
	TEST_RUN(test_random_serial_pairs);
	TEST_RUN(test_random_serial_correlation);
	TEST_RUN(test_random_no_repeats);
	TEST_RUN(test_random_fork_independence);
	TEST_RUN(test_random_bit_distribution);
	TEST_SUMMARY("test_random");
	return 0;
}
