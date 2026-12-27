#!/usr/bin/env bash
# deploy/load-smoke.sh - periodic light load smoke through the local fronts.
#
# Runs servertest/stress.sh once per front (http/https/socks5) with a modest
# request count, appends one summary line per front to the load-smoke log and
# exits non-zero when any front misses the PASS verdict. Credentials are read
# from the running config and passed via env (never printed or put in URLs).
set -u
export LC_ALL=C

REPO="${PROTATOR_REPO:-/opt/proj}"
CFG="${PROTATOR_CONFIG:-/opt/protator-soak/config.toml}"
LOG="${PROTATOR_LOAD_LOG:-/opt/protator-soak/data/load-smoke.log}"
STRESS="${PROTATOR_STRESS_SCRIPT:-$REPO/servertest/stress.sh}"
REQUESTS="${REQUESTS:-200}"
CONC="${CONC:-20}"
TIMEOUT="${TIMEOUT:-25}"
SETTLE="${SETTLE:-5}"
FRONTS="${FRONTS:-http https socks5}"

if [ ! -f "$CFG" ]; then
    echo "load-smoke: config not found: $CFG" >&2
    exit 2
fi
if [ ! -f "$STRESS" ]; then
    echo "load-smoke: stress script not found: $STRESS" >&2
    exit 2
fi

secval() {
    # secval <section-without-brackets> <key> -> first matching string value.
    awk -v sec="[$1]" -v key="$2" '
        /^\[/ { insec = ($0 == sec); next }
        insec && $0 ~ ("^" key "[ \t]*=") {
            line = $0
            sub(/^[^=]*=[ \t]*/, "", line)
            gsub(/^"|"[ \t]*$/, "", line)
            print line
            exit
        }' "$CFG"
}

norm() {
    case "$1" in
        0.0.0.0:*) echo "127.0.0.1:${1#0.0.0.0:}" ;;
        "[::]:"*)  echo "127.0.0.1:${1#\[::\]:}" ;;
        :*)        echo "127.0.0.1:${1#:}" ;;
        *)         echo "$1" ;;
    esac
}

T=$(sed -n 's/^admin_token[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' "$CFG" | head -n 1)
PA=$(sed -n 's/^proxy_auth[[:space:]]*=[[:space:]]*\["\([^"]*\)".*/\1/p' "$CFG" | head -n 1)

HTTP_ADDR=$(norm "$(secval server listen)");     HTTP_ADDR=${HTTP_ADDR:-127.0.0.1:8888}
HTTPS_ADDR=$(norm "$(secval server listen_https)"); HTTPS_ADDR=${HTTPS_ADDR:-127.0.0.1:8443}
ADMIN_ADDR=$(norm "$(secval server admin_listen)"); ADMIN_ADDR=${ADMIN_ADDR:-127.0.0.1:9090}
SOCKS_ADDR=$(norm "$(secval socks5 listen)");     SOCKS_ADDR=${SOCKS_ADDR:-127.0.0.1:1080}

export HTTP_FRONT="http://$HTTP_ADDR"
export HTTPS_FRONT="https://$HTTPS_ADDR"
export SOCKS="$SOCKS_ADDR"
export ADMIN="http://$ADMIN_ADDR"
export ADMIN_TOKEN="$T"
export PROXY_AUTH="$PA"
export REQUESTS CONC TIMEOUT SETTLE

alert_fail() {
    # Best-effort webhook copy of a FAIL verdict: PROTATOR_ALERT_WEBHOOK wins,
    # otherwise [alerts] webhook_url from the running config; empty = log only.
    # The URL is a secret and is never printed.
    local msg="$1" url="${PROTATOR_ALERT_WEBHOOK:-}"
    [ -n "$url" ] || url=$(secval alerts webhook_url)
    [ -n "$url" ] || return 0
    ALERT_URL="$url" ALERT_MSG="$msg" python3 - <<'PY' 2>/dev/null || echo "load-smoke: alert delivery failed" >&2
import json, os, time, urllib.request
payload = json.dumps({
    "kind": "load_smoke",
    "severity": "critical",
    "message": os.environ["ALERT_MSG"],
    "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}).encode("utf-8")
req = urllib.request.Request(
    os.environ["ALERT_URL"], data=payload, method="POST",
    headers={"Content-Type": "application/json"},
)
urllib.request.urlopen(req, timeout=5).close()
PY
}

mkdir -p "$(dirname "$LOG")" 2>/dev/null || true
ts=$(date -Iseconds)
rc=0
failed=""
for front in $FRONTS; do
    out=$(FRONT="$front" bash "$STRESS" 2>&1)
    ok=$(printf '%s\n' "$out" | awk -F': ' '/^success/{print $2; exit}')
    lat=$(printf '%s\n' "$out" | awk -F': ' '/^latency ms/{print $2; exit}')
    verdict=$(printf '%s\n' "$out" | awk '/^VERDICT /{print $1" "$2; exit}')
    printf '%s front=%s success=%s latency=%s %s\n' \
        "$ts" "$front" "${ok:-?}" "${lat:-?}" "${verdict:-NO_VERDICT}" >> "$LOG"
    echo "load-smoke: front=$front success=${ok:-?} latency=${lat:-?} ${verdict:-NO_VERDICT}"
    if [ "${verdict:-}" = "VERDICT PASS" ]; then
        :
    else
        rc=1
        failed="$failed $front"
    fi
done
if [ "$rc" -ne 0 ]; then
    alert_fail "load-smoke: front(s) failed the PASS verdict:${failed}; see $LOG"
fi
exit "$rc"
