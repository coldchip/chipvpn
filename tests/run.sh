#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "${BUILD_DIR}"' EXIT

CC="${CC:-gcc}"
CFLAGS=(-O2 -g -fsanitize=address -std=gnu99 -Wall -Wextra -I"${ROOT_DIR}/src" -I"${ROOT_DIR}/tests")

LIB_SOURCES=()
for src in "${ROOT_DIR}"/src/*.c; do
	if [[ "$(basename "${src}")" != "main.c" ]]; then
		LIB_SOURCES+=("${src}")
	fi
done

echo "==> Building & running test_crypto (ASan)"
"${CC}" "${CFLAGS[@]}" "${ROOT_DIR}/tests/test_crypto.c" "${LIB_SOURCES[@]}" -o "${BUILD_DIR}/test_crypto"
"${BUILD_DIR}/test_crypto"

echo "==> Building & running test_noise (ASan + simulated clock)"
"${CC}" "${CFLAGS[@]}" -Wl,--wrap=chipvpn_get_tick -Wl,--wrap=chipvpn_tai64n -Wl,--wrap=chipvpn_secure_random "${ROOT_DIR}/tests/test_noise.c" "${LIB_SOURCES[@]}" -o "${BUILD_DIR}/test_noise"
"${BUILD_DIR}/test_noise"

echo "==> Building & running test_network (ASan)"
"${CC}" "${CFLAGS[@]}" "${ROOT_DIR}/tests/test_network.c" "${LIB_SOURCES[@]}" -o "${BUILD_DIR}/test_network"
"${BUILD_DIR}/test_network"

echo "==> Building & running test_protocol (ASan)"
"${CC}" "${CFLAGS[@]}" "${ROOT_DIR}/tests/test_protocol.c" "${LIB_SOURCES[@]}" -o "${BUILD_DIR}/test_protocol"
"${BUILD_DIR}/test_protocol"

echo "==> Building & running test_random (ASan)"
"${CC}" "${CFLAGS[@]}" "${ROOT_DIR}/tests/test_random.c" "${LIB_SOURCES[@]}" -lm -o "${BUILD_DIR}/test_random"
"${BUILD_DIR}/test_random"

echo "==> Building & running test_timer (ASan + simulated clock)"
"${CC}" "${CFLAGS[@]}" -Wl,--wrap=chipvpn_get_tick -Wl,--wrap=chipvpn_noise_produce_connect "${ROOT_DIR}/tests/test_timer.c" "${LIB_SOURCES[@]}" -o "${BUILD_DIR}/test_timer"
"${BUILD_DIR}/test_timer"

echo "==> All 6 test suites passed!"
