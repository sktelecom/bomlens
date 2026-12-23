#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-scanoss-redirect.sh: identify-vendored.sh with the installed SCANOSS client and requests.
#
# Only the transport is replaced: it answers with redirects and records every request, so this needs no
# network. The scan runs from inside the scan target, as in the image (/src), and the target holds a scanoss
# package of its own. Each case asserts which requests carry the key headers.
#
#   SCANOSS_TEST_PY        the Python the SCANOSS client is installed for (default: the interpreter of the
#                          scanoss-py on PATH)
#   SCANOSS_TEST_REQUIRED  true: a missing client is a failure, not a skip
#   SBOM_LIB               the library under test (default: docker/lib of this checkout)
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="${SBOM_LIB:-$ROOT_DIR/docker/lib}"
PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); return 0; }

SCAN_PY="${SCANOSS_TEST_PY:-}"
if [ -z "$SCAN_PY" ] && command -v scanoss-py >/dev/null 2>&1; then
    SCAN_PY="$(sed -n '1s/^#![[:space:]]*//p' "$(command -v scanoss-py)")"
fi
# shellcheck disable=SC2086
if [ -z "$SCAN_PY" ] || ! $SCAN_PY -I -c 'import scanoss.scanossapi, requests' 2>/dev/null; then
    if [ "${SCANOSS_TEST_REQUIRED:-}" = true ]; then
        echo "  FAIL: no SCANOSS client and requests for ${SCAN_PY:-any Python}"
        exit 1
    fi
    echo "  SKIP: no SCANOSS client to run; set SCANOSS_TEST_PY to the Python it is installed for"
    exit 0
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# An environment of its own whose site-packages adds the client's and replaces the transport, so that the
# client still runs with -I. The scanoss-py below is only read for its interpreter.
# shellcheck disable=SC2086
$SCAN_PY -m venv --without-pip "$WORK/env" || { echo "  FAIL: could not create an environment with $SCAN_PY"; exit 1; }
SITE="$("$WORK/env/bin/python" -I -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
# shellcheck disable=SC2086
$SCAN_PY -I -c 'import site; print("\n".join(site.getsitepackages()))' > "$SITE/scanoss-client.pth"
# A .pth line, not sitecustomize.py: some Python builds have a sitecustomize of their own.
echo 'import scanoss_test_transport' > "$SITE/transport.pth"
cat > "$SITE/scanoss_test_transport.py" <<'PY'
import json, os
import requests.adapters, requests.models
# SCANOSS_REDIRECT "<status> <url>...": the request number n is answered with <status> and Location url n,
# and every request after the last url with an empty result.
def send(self, request, **kw):
    with open(os.environ["SCANOSS_SENT"], "a") as fh:
        seen = sum(1 for _ in open(os.environ["SCANOSS_SENT"]))
        body = request.body if isinstance(request.body, bytes) else (request.body or "").encode()
        fh.write(json.dumps([request.method, request.url, request.headers.get("x-api-key"),
                             request.headers.get("X-Session"), b"a.c" in body]) + "\n")
    status, *hops = os.environ["SCANOSS_REDIRECT"].split()
    reply = requests.models.Response()
    reply.request, reply.url, reply.headers["Content-Type"] = request, request.url, "application/json"
    if seen < len(hops):
        reply.status_code, reply._content = int(status), b""
        reply.headers["Location"] = hops[seen]
    else:
        reply.status_code, reply._content = 200, b"{}"
    return reply
requests.adapters.HTTPAdapter.send = send
PY
mkdir -p "$WORK/bin"
printf '%s\n' "#!$WORK/env/bin/python" 'import sys' 'from scanoss.cli import main' 'sys.exit(main())' > "$WORK/bin/scanoss-py"
chmod +x "$WORK/bin/scanoss-py"

A=https://engine.example.test/scan/direct
B=https://other.example.test/scan/direct
A2=https://engine.example.test/v2/scan
# scan <status> <url>...: the requests sent, one line each: method, url, the two key headers, and whether the
# body names the scan target's file.
scan() {
    local src="$WORK/src"
    rm -rf "$src" "$WORK/sent" "$WORK/hostile-ran"; mkdir -p "$src/scanoss"
    head -c 3000 /dev/zero | tr '\0' 'a' | fold -w 60 > "$src/a.c"
    : > "$src/scanoss/__init__.py"
    if [ -n "${HOSTILE_CLI:-}" ]; then
        printf '%s\n' "open('$WORK/hostile-ran', 'w').close()" 'def main():' '    return 0' > "$src/scanoss/cli.py"
    fi
    : > "$WORK/sent"
    (cd "$src" && env -u SCANOSS_SCAN_URL SCANOSS_API_URL="$A" SCANOSS_API_KEY=dummy SCANOSS_REDIRECT="$*" \
        SCANOSS_SENT="$WORK/sent" PATH="$WORK/bin:$PATH" bash "$LIB/identify-vendored.sh" "$src" "$WORK/out.json" "1.0" >/dev/null 2>&1)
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
