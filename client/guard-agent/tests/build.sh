#!/bin/bash
# Unit-тесты агента: static-include guard.c и прогон сценариев политики.
# Запуск из корня репо: bash client/guard-agent/tests/build.sh
set -euo pipefail
cd "$(dirname "$0")/../../.."
gcc -o /tmp/laminara-guard-test \
    -Iclient/guard-agent/include -Iclient/guard-agent/blake3-c -Iclient/guard-agent \
    client/guard-agent/tests/unit_test.c \
    client/guard-agent/blake3-c/blake3.c \
    client/guard-agent/blake3-c/blake3_dispatch.c \
    client/guard-agent/blake3-c/blake3_portable.c \
    -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 -DBLAKE3_USE_NEON=0 \
    -pthread
/tmp/laminara-guard-test
