AUTOMAKE_OPTIONS = subdir-objects foreign serial-tests
ACLOCAL_AMFLAGS = -I m4 ${ACLOCAL_FLAGS}

AM_CPPFLAGS = -I$(top_srcdir)/src -I$(top_srcdir)/tests

LIB_SOURCES = \
	src/address.c \
	src/base64.c \
	src/bitmap.c \
	src/blake2s.c \
	src/chacha20.c \
	src/chacha20poly1305.c \
	src/chipvpn.c \
	src/config.c \
	src/cookie.c \
	src/curve25519.c \
	src/device.c \
	src/trie.c \
	src/hashtable.c \
	src/timer.c \
	src/ipc.c \
	src/list.c \
	src/log.c \
	src/noise.c \
	src/packet.c \
	src/peer.c \
	src/poly1305.c \
	src/queue.c \
	src/ratelimit.c \
	src/udp.c \
	src/util.c

bin_PROGRAMS = chipvpn
chipvpn_SOURCES = src/main.c $(LIB_SOURCES)

check_PROGRAMS = tests/test_crypto tests/test_noise tests/test_network tests/test_protocol tests/test_random tests/test_timer
TESTS = $(check_PROGRAMS)

tests_test_crypto_SOURCES   = tests/test_crypto.c $(LIB_SOURCES)
tests_test_noise_SOURCES    = tests/test_noise.c $(LIB_SOURCES)
tests_test_noise_LDFLAGS    = -Wl,--wrap=chipvpn_get_tick -Wl,--wrap=chipvpn_tai64n -Wl,--wrap=chipvpn_secure_random
tests_test_timer_SOURCES    = tests/test_timer.c $(LIB_SOURCES)
tests_test_timer_LDFLAGS    = -Wl,--wrap=chipvpn_get_tick -Wl,--wrap=chipvpn_noise_produce_connect
tests_test_network_SOURCES  = tests/test_network.c $(LIB_SOURCES)
tests_test_protocol_SOURCES = tests/test_protocol.c $(LIB_SOURCES)
tests_test_random_SOURCES   = tests/test_random.c $(LIB_SOURCES)
tests_test_random_LDADD     = -lm

CFLAGS  = -O3 -std=gnu99 -Wall -Wextra
LDFLAGS = -s
LDADD =

MAINTAINERCLEANFILES =                                  \
        aclocal.m4 config.guess config.xml              \
        config.h.in config.sub configure install-sh     \
        ltconfig ltmain.sh missing mkinstalldirs        \
        stamp-h.in

distclean-local:
	-(cd $(top_srcdir) && rm -rf autom4te*.cache autoscan.*)
	-(cd $(top_srcdir) && rm -rf $(PACKAGE)-*)

mrproper: distclean-local clean
	-(cd $(top_srcdir) && rm -rf autom4te.cache config.h config.log)
	-(cd $(top_srcdir) && rm -rf config.status libtool stamp-h1)
	-(cd $(top_srcdir) && rm -rf auxdir)
	-(cd $(top_srcdir) && rm -f configure configure.ac~)
	-(cd $(top_srcdir) && rm -f aclocal.m4 config.h.in config.h.in~)
	-(cd $(top_srcdir)/m4 && rm -f libtool.m4 ltoptions.m4)
	-(cd $(top_srcdir)/m4 && rm -f ltsugar.m4 ltversion.m4)
	-(cd $(top_srcdir)/m4 && rm -f lt~obsolete.m4)
	-find $(top_srcdir)/ -name "Makefile" -exec rm {} \;
	-find $(top_srcdir)/ -name "Makefile.in" -exec rm {} \;
	-find $(top_srcdir)/ -name ".dirstamp" -exec rm {} \;
	-find $(top_srcdir) -depth -name ".deps" -exec rm -rf {} \;