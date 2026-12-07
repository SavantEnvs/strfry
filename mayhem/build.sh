#!/usr/bin/env bash
#
# mayhem/build.sh — build strfry's fuzz targets and its functional-test binary.
#
#  1. Oracle: upstream's own `make` (golpe code generators + all objects) with clang and the
#     project's normal flags -> ./strfry and build/subid_tests (upstream's `test-subid`), which
#     mayhem/test.sh drives. Also generates build/*.
#  2. Fuzz: every strfry source compiled again, out of tree in mayhem/build-fuzz/, with
#     $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link; build/main.cpp gets -Dmain=strfry_main
#     so mayhem/harnesses/strfry_driver.cpp can call the real CLI.
#  3. Harnesses -> mayhem/out/: strfry_driver (file input), fuzz_negentropy (+ -standalone).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# 1) Upstream build, normal flags (LDFLAGS emptied: upstream's -flto needs the gold/LLVM plugin).
make -j"$MAYHEM_JOBS" CXX="$CXX" OPT="-O2 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" strfry build/subid_tests

# 2) Sanitized, coverage-instrumented objects, out of tree.
OUT="$SRC/mayhem/out"
OBJ="$SRC/mayhem/build-fuzz"
mkdir -p "$OUT" "$OBJ"
INCS="-Iinclude -Ibuild -Isrc -Igolpe/external -Igolpe/external/lmdbxx/include -Igolpe/external/config/include \
 -Igolpe/external/json/include -Igolpe/external/PEGTL/include -Igolpe/external/hoytech-cpp -Igolpe/external/docopt.cpp \
 -Igolpe/external/loguru -Igolpe/external/parallel-hashmap -Igolpe/external/session-token-cpp/include \
 -Iexternal/negentropy/cpp"
FUZZ_CXXFLAGS="-std=c++20 -O1 -fPIC -DDOCOPT_HEADER_ONLY $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
export INCS FUZZ_CXXFLAGS OBJ

SRCS="golpe/logging.cpp build/main.cpp build/config.cpp $(ls src/*.cpp src/apps/dbutils/*.cpp src/apps/relay/*.cpp src/apps/mesh/*.cpp)"
compile_one() {
    local s="$1" o="$OBJ/$(echo "$1" | tr / _).o" extra=""
    [ "$s" = build/main.cpp ] && extra="-Dmain=strfry_main"
    # Recompile only when the object is missing or older than its source or any generated header.
    if [ ! -f "$o" ] || [ "$s" -nt "$o" ] || [ -n "$(find src build golpe/*.h include -newer "$o" -name '*.h' 2>/dev/null | head -1)" ]; then
        # shellcheck disable=SC2086
        $CXX $FUZZ_CXXFLAGS $extra $INCS -c "$s" -o "$o"
    fi
}
export -f compile_one
printf '%s\n' $SRCS | xargs -P "$MAYHEM_JOBS" -I{} bash -c 'compile_one "$@"' _ {}
OBJS=""
for s in $SRCS; do OBJS="$OBJS $OBJ/$(echo "$s" | tr / _).o"; done

LIBS="golpe/external/uWebSockets/libuWS.a -llmdb -lcrypto -lssl -lz -lsecp256k1 -lzstd -ldl -pthread"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c -x c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"

# 3a) strfry_driver: file-input wrapper around the real CLI (import / import --fried / scan).
# shellcheck disable=SC2086
$CXX $FUZZ_CXXFLAGS -c mayhem/harnesses/strfry_driver.cpp -o "$OBJ/strfry_driver.o"
# shellcheck disable=SC2086
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link "$OBJ/strfry_driver.o" $OBJS "$OBJ/lsan_off.o" $LIBS \
    -o "$OUT/strfry_driver"

# 3b) negentropy reconcile harness (header-only library).
# shellcheck disable=SC2086
$CXX $FUZZ_CXXFLAGS $INCS -c mayhem/harnesses/fuzz_negentropy.cpp -o "$OBJ/fuzz_negentropy.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/fuzz_negentropy.o" "$OBJ/lsan_off.o" -lcrypto \
    -o "$OUT/fuzz_negentropy"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/fuzz_negentropy.o" "$OBJ/standalone_main.o" "$OBJ/lsan_off.o" -lcrypto \
    -o "$OUT/fuzz_negentropy-standalone"

ls -l "$OUT"
