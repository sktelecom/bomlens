#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-scanoss-redirect.sh: identify-vendored.sh with the installed SCANOSS client and requests.
#
# The match service is a server on this machine that answers with redirects and records every request, so
# this needs no network. 127.0.0.1 and localhost name that one server as two hosts. The scan runs from
# inside the scan target, as in the image (/src), and the target holds a scanoss package of its own. Each
# case asserts which requests carry the key headers.
#
#   SCANOSS_TEST_PY        the Python the SCANOSS client is installed for (default: /usr/local/bin/python3,
#                          the one identify-vendored.sh uses in the image; that script then runs unchanged)
#   SCANOSS_TEST_REQUIRED  true: a missing client is a failure, not a skip
#   SBOM_LIB               the library under test (default: docker/lib of this checkout)
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="${SBOM_LIB:-$ROOT_DIR/docker/lib}"
PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); return 0; }

SCAN_PY="${SCANOSS_TEST_PY:-/usr/local/bin/python3}"
if [ -z "$SCAN_PY" ] || ! "$SCAN_PY" -I -c 'import scanoss.scanossapi, requests' 2>/dev/null; then
    if [ "${SCANOSS_TEST_REQUIRED:-}" = true ]; then
        echo "  FAIL: no SCANOSS client and requests for ${SCAN_PY:-any Python}"
        exit 1
    fi
    echo "  SKIP: no SCANOSS client to run; set SCANOSS_TEST_PY to the Python it is installed for"
    exit 0
fi

WORK="$(mktemp -d)"
SERVER_PID=""
trap '[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null; rm -rf "$WORK"' EXIT

# With the image's Python the installed script runs as it is; another Python runs a copy that names it.
VENDORED="$LIB/identify-vendored.sh"
if [ "$SCAN_PY" != /usr/local/bin/python3 ]; then
    # shellcheck source=tests/lib/scanoss-mock.sh
    . "$ROOT_DIR/tests/lib/scanoss-mock.sh"
    VENDORED="$(scanoss_mock_lib "$LIB" "$WORK/lib" "$SCAN_PY")" || exit 1
fi
mkdir -p "$WORK/bin"
printf '%s\n' '#!/bin/sh' 'exit 1' > "$WORK/bin/scanoss-py"
chmod +x "$WORK/bin/scanoss-py"

# The plan file holds "<status> <url>...": the request number n is answered with <status> and Location url n,
# and every request after the last url with an empty result.
cat > "$WORK/server.py" <<'PY'
import http.server, json, os, sys
plan, sent, ready = sys.argv[1:4]
class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with open(sent) as fh:
            seen = sum(1 for _ in fh)
        with open(sent, "a") as fh:
            fh.write(json.dumps([self.command, "http://%s%s" % (self.headers["Host"], self.path),
                                 self.headers.get("x-api-key"), self.headers.get("X-Session"), b"a.c" in body]) + "\n")
        with open(plan) as fh:
            status, *hops = fh.read().split()
        if seen < len(hops):
            self.send_response(int(status))
            self.send_header("Location", hops[seen])
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
    do_GET = do_POST = answer
    def log_message(self, *args):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(ready + ".new", "w") as fh:
    fh.write(str(server.server_address[1]))
os.replace(ready + ".new", ready)
server.serve_forever()
PY
: > "$WORK/plan"; : > "$WORK/sent"
python3 "$WORK/server.py" "$WORK/plan" "$WORK/sent" "$WORK/port" &
SERVER_PID=$!
for _ in $(seq 1 50); do [ -s "$WORK/port" ] && break; sleep 0.1; done
PORT="$(cat "$WORK/port" 2>/dev/null)"
[ -n "$PORT" ] || { echo "  FAIL: the local server did not start"; exit 1; }

A="http://127.0.0.1:$PORT/scan/direct"
B="http://localhost:$PORT/scan/direct"
A2="http://127.0.0.1:$PORT/v2/scan"
# scan <status> <url>...: the requests sent, one line each: method, url, the two key headers, and whether the
# body names the scan target's file.
scan() {
    local src="$WORK/src"
    rm -rf "$src" "$WORK/hostile-ran"; mkdir -p "$src/scanoss"
    head -c 3000 /dev/zero | tr '\0' 'a' | fold -w 60 > "$src/a.c"
    : > "$src/scanoss/__init__.py"
    if [ -n "${HOSTILE_CLI:-}" ]; then
        printf '%s\n' "open('$WORK/hostile-ran', 'w').close()" 'def main():' '    return 0' > "$src/scanoss/cli.py"
    fi
    echo "$*" > "$WORK/plan"
    : > "$WORK/sent"
    (cd "$src" && env -u SCANOSS_SCAN_URL -u HTTP_PROXY -u http_proxy -u HTTPS_PROXY -u https_proxy -u ALL_PROXY -u all_proxy \
        NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost SCANOSS_API_URL="$A" SCANOSS_API_KEY=dummy \
        PATH="$WORK/bin:$PATH" bash "$VENDORED" "$src" "$WORK/out.json" "1.0" >/dev/null 2>&1)
    tr -d '\n' < "$WORK/sent"
}

echo "== a scanoss package in the scan target does not replace the client =="
got="$(scan 307 "$B")"
[ "$got" = '["POST", "'"$A"'", "dummy", "dummy", true]["POST", "'"$B"'", null, null, true]' ] \
    && pass "with an empty scanoss/__init__.py in the working folder the client runs, finds the file, and sends no key after a 307 to another host" \
    || fail "empty scanoss package in the working folder: ${got:-no request}"
got="$(HOSTILE_CLI=1 scan 307 "$B")"
if [ -e "$WORK/hostile-ran" ]; then
    fail "the scanoss/cli.py in the working folder was run"
elif [ "$got" = '["POST", "'"$A"'", "dummy", "dummy", true]["POST", "'"$B"'", null, null, true]' ]; then
    pass "a scanoss/cli.py in the working folder is not run, and the installed client sends no key to another host"
else
    fail "scanoss/cli.py in the working folder: ${got:-no request}"
fi

echo "== a redirect chain to another host and back carries no key =="
for code in 301 302 307 308; do
    case "$code" in 301|302) m=GET; f=false ;; *) m=POST; f=true ;; esac
    got="$(scan "$code" "$B" "$A2")"
    [ "$got" = '["POST", "'"$A"'", "dummy", "dummy", true]["'"$m"'", "'"$B"'", null, null, '"$f"']["'"$m"'", "'"$A2"'", null, null, '"$f"']' ] \
        && pass "HTTP $code from the engine to another host and back: no key after the first hop" \
        || fail "HTTP $code chain: ${got:-no request}"
done

echo "== a redirect on the same host keeps the key =="
got="$(scan 307 "$A2")"
[ "$got" = '["POST", "'"$A"'", "dummy", "dummy", true]["POST", "'"$A2"'", "dummy", "dummy", true]' ] \
    && pass "the SCANOSS client keeps the key after a 307 on the same host" || fail "same host: ${got:-no request}"

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -gt 0 ]
