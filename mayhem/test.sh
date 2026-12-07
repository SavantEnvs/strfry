#!/usr/bin/env bash
#
# mayhem/test.sh — runs the strfry binary that mayhem/build.sh built (./strfry, upstream make,
# normal flags) through two suites, each case counted as one CTRF test:
#  1. Known-answer tests: import events, query them back with nostr filters, and round-trip them
#     through `export --fried` / `import --fried`. Each case compares the exact event ids returned.
#  2. Upstream's own suite: every step of test/runTests.sh (what upstream CI runs) and the
#     Makefile's `test-subid` (build/subid_tests).
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

BIN="$SRC/strfry"
if [ ! -x "$BIN" ]; then echo "missing $BIN — run mayhem/build.sh first" >&2; emit_ctrf strfry-tests 0 1; exit 1; fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/strfry-test-XXXXXX")
trap 'rm -rf "$WORK"' EXIT

newdb() {  # newdb <name> -> prints config path
  mkdir -p "$WORK/$1"
  # relay.nofiles = 0: by default every strfry command raises RLIMIT_NOFILE to 1000000 and exits
  # when the hard limit is lower (e.g. GitHub's buildkit), which would fail every case.
  printf 'db = "%s/"\ndbParams {\n  mapsize = 268435456\n}\nrelay {\n  nofiles = 0\n}\n' "$WORK/$1" > "$WORK/$1.conf"
  echo "$WORK/$1.conf"
}
ids() { grep -o '"id":"[0-9a-f]*"' | sed 's/"id":"//;s/"//' | sed 's/^0*//' | sort | tr '\n' ' ' | sed 's/ $//'; }

H=0000000000000000000000000000000000000000000000000000000000000000
ev() {  # ev <id-suffix> <pubkey-suffix> <created_at> <kind> <tags-json> <content>
  local id="${H:0:$((64-${#1}))}$1" pk="aa${H:0:$((62-${#2}))}$2"
  printf '{"id":"%s","pubkey":"%s","created_at":%s,"kind":%s,"tags":%s,"content":"%s","sig":"00"}\n' "$id" "$pk" "$3" "$4" "$5" "$6"
}
EVENTS="$( ev 1 1 1700000001 1 '[["t","nostr"]]' hello
           ev 2 2 1700000002 1 '[["t","other"],["p","aa00000000000000000000000000000000000000000000000000000000000001"]]' world
           ev 3 1 1700000003 0 '[]' meta-old
           ev 4 1 1700000004 0 '[]' meta-new
           ev 5 3 1700000005 30023 '[["d","a"],["t","nostr"]]' article
           ev 6 3 1700000006 30023 '[["d","a"]]' article2 )"

CONF=$(newdb main)
printf '%s\n' "$EVENTS" | "$BIN" --config "$CONF" import --no-verify >"$WORK/import.log" 2>&1

passed=0; failed=0
check() {  # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then passed=$((passed+1)); echo "PASS $1";
  else failed=$((failed+1)); echo "FAIL $1: expected [$2] got [$3]"; fi
}
scan() { "$BIN" --config "$1" scan "$2" 2>/dev/null | ids; }

# Replaceable kind 0 and parameterized-replaceable 30023 keep only the newest event.
check all-events        "1 2 4 6"  "$(scan "$CONF" '{}')"
check kind-filter       "1 2"      "$(scan "$CONF" '{"kinds":[1]}')"
check replaceable-k0    "4"        "$(scan "$CONF" '{"kinds":[0]}')"
check param-replaceable "6"        "$(scan "$CONF" '{"kinds":[30023]}')"
check tag-filter        "1"        "$(scan "$CONF" '{"#t":["nostr"]}')"
check author-filter     "2"        "$(scan "$CONF" '{"authors":["aa00000000000000000000000000000000000000000000000000000000000002"]}')"
check since-until       "2 4"      "$(scan "$CONF" '{"since":1700000002,"until":1700000004}')"
check limit             "6"        "$(scan "$CONF" '{"limit":1}')"
check ids-filter        "1"        "$(scan "$CONF" '{"ids":["0000000000000000000000000000000000000000000000000000000000000001"]}')"
check count             "2"        "$("$BIN" --config "$CONF" scan --count '{"kinds":[1]}' 2>/dev/null | tr -dc '0-9')"

# export --fried / import --fried round trip into a fresh DB.
"$BIN" --config "$CONF" export --fried > "$WORK/fried.jsonl" 2>/dev/null
check fried-has-field   "4"        "$(grep -c '"fried":"' "$WORK/fried.jsonl")"
CONF2=$(newdb fried)
"$BIN" --config "$CONF2" import --fried < "$WORK/fried.jsonl" >"$WORK/import2.log" 2>&1
check fried-roundtrip   "1 2 4 6"  "$(scan "$CONF2" '{}')"
check fried-tag-index   "1"        "$(scan "$CONF2" '{"#t":["nostr"]}')"

# A malformed line is rejected, the valid one is kept.
CONF3=$(newdb bad)
{ echo '{"id":"zz"}'; ev 7 4 1700000007 1 '[]' ok; } | "$BIN" --config "$CONF3" import --no-verify >"$WORK/import3.log" 2>&1
check reject-malformed  "7"        "$(scan "$CONF3" '{}')"

[ "$failed" -eq 0 ] || for l in "$WORK"/import*.log; do echo "--- $l"; tail -n 20 "$l"; done

# ---- 2. Upstream's suite -------------------------------------------------------------------------
# test/runTests.sh, one step per test. It runs in a scratch copy of the tree (the binary, test/ and a
# root strfry.conf) so its databases never land in /mayhem, and with two environment changes that
# keep upstream's commands as they are:
#  - filterFuzzTest.pl runs `./strfry export|scan|monitor` without --config, so the ROOT strfry.conf
#    applies, which sets relay.nofiles = 524288: strfry raises RLIMIT_NOFILE to that and exits if
#    the hard limit is lower. The scratch copy sets nofiles = 0, as test/cfgs/*.conf and newdb() do.
#  - for the same reason the scratch root strfry.conf points `db` at ./strfry-db-test/, the DB the
#    seed import fills and filterFuzzTest.pl draws its filter values from (its own `--config
#    test/cfgs/test.conf` read). Upstream's root config uses ./strfry-db/, which would leave both
#    sides of every comparison empty, so those steps could not fail. A guard after the seed import
#    fails the run if that DB holds no events.
#  - the node packages come from the Dockerfile's `npm ci` in $NODE_DEPS (outside the tree, which
#    `git clean -ffdX` would empty), linked in as test/node_modules.
NODE_DEPS=/opt/toolchains/deps/strfry-test-node/node_modules
T="$WORK/tree"
mkdir -p "$T"
ln -s "$BIN" "$T/strfry"
cp -r "$SRC/test" "$T/test"
rm -rf "$T/test/node_modules"
ln -s "$NODE_DEPS" "$T/test/node_modules"
sed -e 's/^\( *nofiles *= *\)[0-9][0-9]*/\10/' -e 's|^db *= *"[^"]*"|db = "./strfry-db-test/"|' "$SRC/strfry.conf" > "$T/strfry.conf"
grep -q '^ *nofiles = 0' "$T/strfry.conf" || { echo "FAIL could not set nofiles = 0 in the scratch strfry.conf"; failed=$((failed+1)); }
grep -q '^db = "./strfry-db-test/"' "$T/strfry.conf" || { echo "FAIL could not point db at ./strfry-db-test/ in the scratch strfry.conf"; failed=$((failed+1)); }
mkdir -p "$T/strfry-db-test"

step() {  # step <name> <command...>: one upstream test; passes iff the command exits 0
  local name="$1"; shift
  local log="$WORK/step-$(echo "$name" | tr -c 'A-Za-z0-9.-' _).log"
  local rc=0
  ( cd "$T" && timeout 1800 "$@" ) >"$log" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then passed=$((passed+1)); echo "PASS $name";
  else failed=$((failed+1)); echo "FAIL $name (exit $rc)"; tail -n 30 "$log"; fi
}
need() { command -v "$1" >/dev/null || { echo "missing $1 — install it in mayhem/Dockerfile" >&2; failed=$((failed+1)); }; }
need node; need jq; perl -MJSON::XS -e1 2>/dev/null || { echo "missing perl JSON::XS" >&2; failed=$((failed+1)); }
[ -d "$NODE_DEPS/ws" ] || { echo "missing $NODE_DEPS — the Dockerfile's npm ci did not run" >&2; failed=$((failed+1)); }

step writeTest.js            node ./test/tests/writeTest.js
step readRestrictTest.js     node ./test/tests/readRestrictTest.js
step seed-import             bash -c 'set -o pipefail; perl ./test/utils/generate-seed-data.pl -o - | ./strfry --config ./test/cfgs/test.conf import --no-verify'
# The filterFuzzTest steps below read the DB through the root strfry.conf: it must hold the seed.
SEEDED=$( cd "$T" && ./strfry export 2>/dev/null | wc -l )
if [ "${SEEDED:-0}" -gt 0 ]; then echo "seeded DB (root strfry.conf) holds $SEEDED events";
else echo "FAIL the DB the root strfry.conf names is empty: filterFuzzTest would compare nothing"; failed=$((failed+1)); fi
step filterFuzzTest-scan       perl ./test/tests/filterFuzzTest.pl scan
step filterFuzzTest-scan-limit perl ./test/tests/filterFuzzTest.pl scan-limit
step filterFuzzTest-monitor    perl ./test/tests/filterFuzzTest.pl monitor
step runSyncTests.pl         perl ./test/tests/runSyncTests.pl
step subid_tests             "$SRC/build/subid_tests"

emit_ctrf strfry-tests "$passed" "$failed"
