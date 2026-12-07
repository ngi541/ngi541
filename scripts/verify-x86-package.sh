#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
if [ "$#" -ne 3 ]; then
    echo "Usage: bash scripts/verify-x86-package.sh BUILD ISA full|install-only" >&2
    exit 2
fi
SRC="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$(cd "$1" && pwd)"
ISA="$2"
MODE="$3"
case "$ISA" in AESNI|VAES256|VAES512) ;; *) exit 2;; esac
case "$MODE" in full|install-only) ;; *) exit 2;; esac
# Never accidentally qualify an unrelated build tree.
grep -Fx "CMAKE_HOME_DIRECTORY:INTERNAL=$SRC" "$BUILD/CMakeCache.txt"
grep -Fx "NGI541_X86_ISA:STRING=$ISA" "$BUILD/CMakeCache.txt"
grep -Fx 'CMAKE_BUILD_TYPE:STRING=Release' "$BUILD/CMakeCache.txt"
ROOT="$(mktemp -d "${BUILD}/package-check.XXXXXX")"
ctest --test-dir "$BUILD" --show-only=json-v1 > "$ROOT/tests.json"
python3 - "$ROOT/tests.json" <<'PYTEST'
import json,sys
from pathlib import Path
entries=json.loads(Path(sys.argv[1]).read_text())["tests"]
tests={t['name']:t for t in entries}
required={'support.x86_isa_qualification','host.x86_isa_qualification','core.compile','core.aes_partial','public.prepared_concurrency_stack512k','robustness.prepared_geometry','differential.aes_gcm'}
assert required <= tests.keys(), required-tests.keys()
for name,t in tests.items():
    props={p['name']:p['value'] for p in t.get('properties',[])}
    if name == 'host.x86_isa_qualification':
        assert 'ngi541_host_isa' in props.get('FIXTURES_SETUP',[]), name
    elif name != 'support.x86_isa_qualification':
        assert 'ngi541_host_isa' in props.get('FIXTURES_REQUIRED',[]), name
print(f'PASS: {len(tests)} tests and host fixtures')
PYTEST
ctest --test-dir "$BUILD" --no-tests=error -R '^support\.x86_isa_qualification$' --output-on-failure
RC=0
"$BUILD/ngi541-isa-check" || RC=$?
if [ "$RC" -ne 0 ]; then
    if [ "$RC" -ne 1 ] || [ "$ISA" = AESNI ]; then exit 1; fi
    NEG=0
    ctest --test-dir "$BUILD" --no-tests=error -R '^core\.compile$' -V > "$ROOT/negative.log" 2>&1 || NEG=$?
    cat "$ROOT/negative.log"
    test "$NEG" -ne 0
    grep -E 'core\.compile.*Not Run' "$ROOT/negative.log"
    grep -E 'host\.x86_isa_qualification.*Failed' "$ROOT/negative.log"
    echo "PASS: $ISA unsupported-host negative gate"
    echo "DEFERRED: $ISA native runtime"
elif [ "$MODE" = full ]; then
    ctest --test-dir "$BUILD" --no-tests=error --output-on-failure
    echo "PASS: $ISA full runtime"
fi
PREFIX="$ROOT/install"
cmake --install "$BUILD" --prefix "$PREFIX"
IR=0
"$PREFIX/bin/ngi541-isa-check" || IR=$?
test "$IR" -eq "$RC"
CONFIG="$(find "$PREFIX" -name NGI541Config.cmake -type f -print)"
test -f "$CONFIG"
mkdir "$ROOT/consumer"
cp "$SRC/tests/public/aes_gcm_kat.c" "$ROOT/consumer/main.c"
cat > "$ROOT/consumer/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.20)
project(NGI541InstalledConsumer LANGUAGES C)
find_package(NGI541 CONFIG REQUIRED)
foreach(kind engine engine_shared)
    add_executable(${kind}_kat main.c)
    target_link_libraries(${kind}_kat PRIVATE NGI541::${kind})
endforeach()
CMAKE
cmake -S "$ROOT/consumer" -B "$ROOT/consumer-build" \
    -DCMAKE_BUILD_TYPE=Release -DNGI541_DIR="$(dirname "$CONFIG")"
cmake --build "$ROOT/consumer-build" --parallel 2
if [ "$RC" -eq 0 ]; then
    "$ROOT/consumer-build/engine_kat"
    "$ROOT/consumer-build/engine_shared_kat"
    echo "PASS: $ISA installed static/shared AES-GCM KAT"
else
    echo "DEFERRED: $ISA installed static/shared execution (link PASS)"
fi
echo "PASS: $ISA installed package verification"
