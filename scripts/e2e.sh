#!/usr/bin/env bash
# End-to-end smoke test against the real binary: server + client in both modes.
set -euo pipefail

BIN="$(cd "$(dirname "$0")/.." && pwd)/bin/swe-swe-url"
HANDLER="$(cd "$(dirname "$0")" && pwd)/e2e-handler.sh"
WORK="$(mktemp -d)"
SRV_PORT="${E2E_SERVER_PORT:-18190}"
APP_PORT="${E2E_APP_PORT:-18191}"
BASE="http://127.0.0.1:$SRV_PORT"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- logs in $WORK"; tail -n 20 "$WORK"/*.log || true; exit 1; }
wait_for() { for _ in $(seq 50); do eval "$1" >/dev/null 2>&1 && return 0; sleep 0.1; done; fail "timed out: $1"; }

cd "$WORK"
"$BIN" keygen --key ./id > line.txt 2>/dev/null
FP="$(cut -c1-26 line.txt)"

mkdir www && echo "hello from --to" > www/index.html
python3 -m http.server "$APP_PORT" --bind 127.0.0.1 -d www > app.log 2>&1 & PIDS+=($!)

ALLOWED_KEYS="$(cat line.txt)" PUBLIC_BASE_URL="$BASE" LISTEN_ADDR="127.0.0.1:$SRV_PORT" \
  env -u PORT "$BIN" server > server.log 2>&1 & PIDS+=($!)
wait_for "curl -sf $BASE/healthz"
wait_for "curl -sf http://127.0.0.1:$APP_PORT/"

# 1. --to mode
"$BIN" connect --server "$BASE" --key ./id --to "127.0.0.1:$APP_PORT" > to.log 2>&1 & TO=$!; PIDS+=($TO)
wait_for "grep -q 'public URL: $BASE/$FP/' to.log"
got="$(curl -s "$BASE/$FP/index.html")"
[ "$got" = "hello from --to" ] || fail "--to mode returned: $got"
echo "ok  --to mode"
kill "$TO"; wait "$TO" 2>/dev/null || true

# 2. stdio mode with a jq responder
"$BIN" connect --server "$BASE" --key ./id --decode -- "$HANDLER" > stdio.log 2>&1 & ST=$!; PIDS+=($ST)
wait_for "grep -q 'public URL:' stdio.log"
got="$(curl -s -X POST -H 'Content-Type: application/json' -d '{"a":1}' "$BASE/$FP/hook?x=1")"
[ "$got" = 'echo POST /hook?x=1 {"a":1}' ] || fail "stdio mode returned: $got"
got="$(printf 'zipped' | gzip | curl -s -X POST -H 'Content-Type: text/plain' -H 'Content-Encoding: gzip' --data-binary @- "$BASE/$FP/z")"
[ "$got" = 'echo POST /z zipped' ] || fail "stdio --decode returned: $got"
echo "ok  stdio mode (+ gzip decode)"
kill "$ST"; wait "$ST" 2>/dev/null || true

# 3. offline + denied
wait_for "[ \"\$(curl -s -o /dev/null -w '%{http_code}' $BASE/$FP/x)\" = 502 ]"
echo "ok  offline client -> 502"
"$BIN" keygen --key ./id2 > /dev/null 2>&1
set +e; "$BIN" connect --server "$BASE" --key ./id2 --to 127.0.0.1:1 > denied.log 2>&1; code=$?; set -e
[ "$code" = 2 ] && grep -q "Send this line" denied.log || fail "denied key: exit $code"
echo "ok  unknown key -> exit 2 with allowlist line"
echo "e2e passed"
