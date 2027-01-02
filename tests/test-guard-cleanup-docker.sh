#!/bin/bash
# Copyright 2027 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-guard-cleanup-docker.sh: the web UI finishes what an earlier,
# interrupted source scan of a folder left, before the scan starts, with a
# real cleanup container and the real lock.
#
# A web UI container runs from the scanner image with --network none and the
# engine socket. The scanned folder is examples/nodejs (its package-lock.json
# is read as it is: no build, no download). A leftover-cleanup record is
# planted in the guard-state folder with a snapshot: the saved package-lock.json
# (the one in the folder is cut down) and many new files the cleanup removes,
# so the cleanup container runs for a few seconds.
#
#   - A scan cancelled while the cleanup runs keeps the folder's lock until the
#     cleanup container has exited; a second scan started meanwhile waits,
#     then finds the folder put back.
#   - With BOMLENS_GUARD_RESTORE_WAIT=2 the lock is freed while the cleanup
#     still runs and the record names it; the next scan waits for it there.
#   - A record under the key written now, under the older key (the path as
#     written) or under both is put back before the scan: the components equal
#     those of a scan with no record.
#   - Two records (one under each key) are put back newest snapshot first.
#   - A cleanup container left Created is removed before the next cleanup.
#   - A record for a temporary copy that is gone and whose container does not
#     run goes at the web UI's start and at the end of a scan; a record for a
#     user folder that is gone stays; a scan of a copy the web UI made
#     (--exclude) leaves none.
#   - The second scan run from the command line (scripts/bomlens.sh) waits
#     for the lock as well (BOMLENS_GUARD_CLI=1, needs the image to match this
#     checkout's scripts).
#
# Requirements: docker, jq, python3 and a scanner image (SBOM_E2E_IMAGE,
# default bomlens-full:local); nothing is pulled. Without any of them the test
# says so and exits 0; BOMLENS_PARITY_REQUIRE=1 (set in CI) makes that a
# failure. BOMLENS_PARITY_MOUNT_CODE=1 mounts this checkout's server.py,
# entrypoint.sh and docker/lib over the image.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${SBOM_E2E_IMAGE:-bomlens-full:local}"
SOCK=/var/run/docker.sock
SLOW_FILES="${BOMLENS_GUARD_SLOW_FILES:-4000}"
PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }
skip_all() {
    if [ "${BOMLENS_PARITY_REQUIRE:-}" = "1" ]; then
        echo "FAIL: $1 (BOMLENS_PARITY_REQUIRE=1)"; exit 1
    fi
    echo "[SKIP] $1"; exit 0
}

command -v docker >/dev/null 2>&1 || skip_all "docker is not installed."
command -v jq >/dev/null 2>&1 || skip_all "jq is not installed."
command -v python3 >/dev/null 2>&1 || skip_all "python3 is not installed."
docker info >/dev/null 2>&1 || skip_all "the Docker engine cannot be reached."
case "${DOCKER_HOST:-unix://$SOCK}" in
    "unix://$SOCK") ;;
    *) skip_all "the engine is not reached at $SOCK (DOCKER_HOST=${DOCKER_HOST:-})." ;;
esac
[ -S "$SOCK" ] || skip_all "$SOCK is not a socket."
docker image inspect "$IMAGE" >/dev/null 2>&1 || skip_all "scanner image '$IMAGE' is not present (set SBOM_E2E_IMAGE)."

WORK="$(mktemp -d "${TMPDIR:-$HOME}/.bomlens-guard.XXXXXX")"
WORK="$(cd "$WORK" && pwd -P)"
RUN_PREFIX="bomlens-guardtest-$$"
UI="$RUN_PREFIX-ui"
cleanup() {
    docker ps -aq --filter "name=^${RUN_PREFIX}-" | xargs -r docker rm -f >/dev/null 2>&1
    # Cleanup containers of this test's records (labelled with their key).
    local k
    for k in "$WORK"/keys/*; do
        [ -e "$k" ] || continue
        docker ps -aq --filter "label=bomlens.guard=${k##*/}" | xargs -r docker rm -f >/dev/null 2>&1
    done
    # Files the cleanup container (root) wrote.
    docker run --rm --network none --name "$RUN_PREFIX-clean" -v "$WORK:/w" \
        --entrypoint sh "$IMAGE" -c 'rm -rf /w/* /w/.[!.]* 2>/dev/null' >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

code_mounts=()
if [ "${BOMLENS_PARITY_MOUNT_CODE:-}" = 1 ]; then
    code_mounts=(-v "$ROOT_DIR/docker/web/server.py:/usr/local/lib/sbom-web/server.py:ro"
                 -v "$ROOT_DIR/docker/entrypoint.sh:/usr/local/bin/run-scan:ro"
                 -v "$ROOT_DIR/docker/lib:/usr/local/lib/sbom:ro")
fi
SOCK_GID="$(stat -c %g "$SOCK")"
PROJ="$WORK/proj"
STATE="$WORK/xdg/bomlens/scan-guard"   # also the command line's (XDG_STATE_HOME)
mkdir -p "$PROJ" "$STATE" "$WORK/out" "$WORK/keys" "$WORK/orig"
cp "$ROOT_DIR/examples/nodejs/package.json" "$ROOT_DIR/examples/nodejs/package-lock.json" \
   "$ROOT_DIR/examples/nodejs/index.js" "$PROJ/"
cp "$PROJ/package-lock.json" "$WORK/orig/package-lock.json"

# key_new PATH / key_old PATH: the record keys (source_lock_key; the SHA-256
# of the path as written).
key_new() { python3 - "$1" <<'PY'
import hashlib, sys
p = sys.argv[1].replace("\\", "/")
while len(p) > 1 and p.endswith("/"):
    p = p[:-1]
print(hashlib.sha256(p.encode()).hexdigest())
PY
}
key_old() { printf '%s' "$1" | sha256sum | awk '{print $1}'; }

# start_ui [VAR=value...]: the web UI, the scanned folder at /src. HOSTDIR is
# the folder's host path as the UI is told it.
HOSTDIR="$PROJ"
start_ui() {
    docker rm -f "$UI" >/dev/null 2>&1
    local extra=() kv grace=3
    for kv in "$@"; do
        case "$kv" in BOMLENS_CANCEL_GRACE=*) grace="${kv#*=}" ;; *) extra+=(-e "$kv") ;; esac
    done
    docker run -d --name "$UI" --network none --user "$(id -u):$(id -g)" --group-add "$SOCK_GID" \
        -v "$SOCK:$SOCK" -v "$PROJ:/src" -v "$WORK/out:/host-output" -v "$STATE:/bomlens-state" \
        -e MODE=UI -e UI_PORT=8080 -e SBOM_UI_HOST_DIR="$HOSTDIR" -e SBOM_UI_OUTPUT_HOST_DIR="$WORK/out" \
        -e BOMLENS_REATTACH_GRACE=1 -e "BOMLENS_CANCEL_GRACE=$grace" "${extra[@]}" \
        "${code_mounts[@]}" "$IMAGE" >/dev/null || return 1
    local _
    for _ in $(seq 1 60); do
        docker exec "$UI" curl -fsS http://127.0.0.1:8080/capabilities >/dev/null 2>&1 && return 0
        sleep 0.5
    done
    return 1
}

# plant KEY [slow [COUNT]]: a record an interrupted scan left, its container
# gone, with a snapshot: the saved package-lock.json (the folder's is cut
# down) and, with slow, COUNT (SLOW_FILES) new requirements.txt files the
# cleanup removes.
plant() {
    local key="$1" d="$STATE/$1"
    : > "$WORK/keys/$key"
    mkdir -p "$d/snap/tree"
    echo "bomlens-sib-gone-$RANDOM" > "$d/owner"; echo "$HOSTDIR" > "$d/path"; echo "$IMAGE" > "$d/image"
    printf './package-lock.json\n' > "$d/snap/files.before"; : > "$d/snap/dirs.before"
    cp "$WORK/orig/package-lock.json" "$d/snap/tree/package-lock.json"
    echo 6 > "$d/snap/names.version"
    jq '.packages |= with_entries(select(.key == ""))' "$WORK/orig/package-lock.json" > "$PROJ/package-lock.json"
    if [ "${2:-}" = slow ]; then
        python3 - "$PROJ" "${3:-$SLOW_FILES}" <<'PY'
import os, sys
root, n = sys.argv[1], int(sys.argv[2])
for i in range(n):
    os.makedirs(os.path.join(root, "m%d" % i), exist_ok=True)
    open(os.path.join(root, "m%d" % i, "requirements.txt"), "w").close()
PY
    fi
}
# The cleanup removes the new files, not the folders they are in (those are
# not build folders): the empty folders are removed here.
tree_clean() {
    cmp -s "$PROJ/package-lock.json" "$WORK/orig/package-lock.json" \
        && [ -z "$(find "$PROJ" -mindepth 2 -maxdepth 2 -name requirements.txt -print -quit)" ] \
        && { find "$PROJ" -mindepth 1 -maxdepth 1 -type d -name 'm[0-9]*' -empty -delete; true; }
}
lock_held() { [ -d "$STATE/$(key_new "$HOSTDIR").lock" ]; }
guard_running() { [ -n "$(docker ps -q --filter "label=bomlens.guard=$1" --filter status=running)" ]; }

# scan_start NAME: a current-dir scan in the UI, its stream in out/NAME.sse;
# scan_cancel NAME closes that stream; scan_wait NAME waits for its end.
scan_start() {
    docker exec -d "$UI" sh -c 'echo $$ > "/tmp/$1.pid"; exec curl -sN --max-time 900 "http://127.0.0.1:8080/scan-stream?project=g&version=$1&source=current-dir&security=false&notice=false" > "/host-output/$1.sse"' _ "$1"
}
scan_cancel() { docker exec "$UI" sh -c 'kill "$(cat "/tmp/$1.pid")"' _ "$1"; }
scan_wait() {
    local _
    for _ in $(seq 1 600); do
        grep -q '^event: done' "$WORK/out/$1.sse" 2>/dev/null && return 0
        sleep 0.5
    done
    return 1
}
scan_ok() { grep -A1 '^event: done' "$WORK/out/$1.sse" 2>/dev/null | grep -q '"ok": true'; }
components_of() { jq -c '[.components[]? | [.name, .version, .purl]] | sort' "$WORK/out/g_$1/g_$1_bom.json" 2>/dev/null; }
wait_guard_start() {
    local _
    for _ in $(seq 1 120); do guard_running "$1" && return 0; sleep 0.25; done
    return 1
}

echo "== leftover cleanup with a real cleanup container ($IMAGE) =="
if ! start_ui; then
    fail "the web UI did not start" "$(docker logs "$UI" 2>&1 | tail -5)"; exit 1
fi
KEY="$(key_new "$HOSTDIR")"

# The components with no record.
scan_start base; scan_wait base
BASE="$(components_of base)"
if scan_ok base && [ -n "$BASE" ] && [ "$BASE" != "[]" ]; then
    pass "a scan with no record gives $(jq length <<<"$BASE") components"
else
    fail "the scan with no record failed" "$(grep -A1 'event: error' "$WORK/out/base.sse" | head -2)"
fi

# 1. A cancel while the cleanup runs: the lock stays until the cleanup
# container exits; a second scan started meanwhile waits, then finds the
# folder put back.
plant "$KEY" slow
scan_start a1
if wait_guard_start "$KEY"; then
    scan_cancel a1
    sleep 0.5
    scan_start a2
    held=1; polls=0
    while guard_running "$KEY"; do
        lock_held || held=0
        polls=$((polls + 1)); sleep 0.2
    done
    gone=0
    for _ in $(seq 1 60); do [ -e "$WORK/out/.cancelled/g_a1.json" ] && { gone=1; break; }; sleep 0.25; done
    clean_before=0; tree_clean && clean_before=1
    scan_wait a2
    if [ "$held" = 1 ] && [ "$polls" -gt 2 ] && [ "$gone" = 1 ]; then
        pass "a scan cancelled during the cleanup kept the lock while the cleanup container ran ($polls checks), then was recorded as cancelled"
    else
        fail "the lock during a cancelled cleanup" "held=$held polls=$polls cancelled=$gone"
    fi
    if [ "$clean_before" = 1 ] && grep -q '^event: waiting' "$WORK/out/a2.sse" && scan_ok a2 \
       && [ "$(components_of a2)" = "$BASE" ] && tree_clean; then
        pass "the second scan waited for the lock, then found the folder put back and gave the same components"
    else
        fail "the second scan after a cancelled cleanup" "clean=$clean_before $(grep -c '^event: waiting' "$WORK/out/a2.sse") $(grep -A1 'event: error' "$WORK/out/a2.sse" | head -2)"
    fi
else
    fail "the cleanup container did not start" "$(grep -h 'data:' "$WORK/out/a1.sse" | tail -3)"
    scan_cancel a1 2>/dev/null
fi

# 2. The cap: with BOMLENS_GUARD_RESTORE_WAIT=2 the lock is freed while the
# cleanup runs and the record names it; the next scan waits for it there.
start_ui BOMLENS_GUARD_RESTORE_WAIT=2 BOMLENS_CANCEL_GRACE=1 || fail "the web UI did not start again"
plant "$KEY" slow $((SLOW_FILES * 2))
scan_start b1
if wait_guard_start "$KEY"; then
    scan_cancel b1
    freed=0
    while guard_running "$KEY"; do
        if ! lock_held && [ -e "$WORK/out/.cancelled/g_b1.json" ]; then freed=1; break; fi
        sleep 0.2
    done
    owner="$(cat "$STATE/$KEY/owner" 2>/dev/null)"
    if [ "$freed" = 1 ] && guard_running "$KEY"; then
        case "$owner" in bomlens-guard-*) named=1 ;; *) named=0 ;; esac
        scan_start b2; scan_wait b2
        if [ "$named" = 1 ] && grep -q "Another scan container is still working in this folder ($owner)" "$WORK/out/b2.sse" \
           && scan_ok b2 && [ "$(components_of b2)" = "$BASE" ] && tree_clean; then
            pass "past BOMLENS_GUARD_RESTORE_WAIT the lock was freed with the record naming the running cleanup, and the next scan waited for it"
        else
            fail "the next scan after the cap" "owner=$owner $(grep -h 'Another scan\|event: error' -A1 "$WORK/out/b2.sse" | head -3)"
        fi
    else
        fail "the lock was not freed at the cap while the cleanup ran" "freed=$freed owner=$owner"
        while guard_running "$KEY"; do sleep 0.5; done
    fi
else
    fail "the cleanup container did not start (cap)"
    scan_cancel b1 2>/dev/null
fi

# 3. Records under the key written now, the older key, and both: put back
# before the scan, the components as with no record. The older key differs
# from the new one for a path written with a trailing slash.
HOSTDIR="$PROJ/"
start_ui || fail "the web UI did not start (trailing slash)"
KNEW="$(key_new "$HOSTDIR")"; KOLD="$(key_old "$HOSTDIR")"
for which in new old both; do
    case "$which" in
        new) plant "$KNEW" ;;
        old) plant "$KOLD" ;;
        both) plant "$KOLD"; plant "$KNEW" ;;
    esac
    scan_start "c$which"; scan_wait "c$which"
    if scan_ok "c$which" && [ "$(components_of "c$which")" = "$BASE" ] && tree_clean \
       && [ ! -e "$STATE/$KNEW" ] && [ ! -e "$STATE/$KOLD" ]; then
        pass "a record under the $which key is put back before the scan, which gives the same components"
    else
        fail "a record under the $which key" "$(ls "$STATE"; grep -h 'event: error' -A1 "$WORK/out/c$which.sse" | head -2)"
    fi
done

# Two records, the one under each key the newer in turn: the newer snapshot
# (it saved the lock file the older scan left, L1) is put back first, then
# the older one (the original), so the tree ends as it was before both.
plant_two() {  # plant_two <older key> <newer key>
    plant "$1"; plant "$2"
    jq '.packages |= with_entries(select(.key == "" or (.key | startswith("node_modules/e"))))' \
        "$WORK/orig/package-lock.json" > "$STATE/$2/snap/tree/package-lock.json"
    touch -d '2026-12-01 10:00' "$STATE/$1/snap/files.before"
    touch -d '2026-12-02 10:00' "$STATE/$2/snap/files.before"
    jq '.packages |= with_entries(select(.key == "" or (.key | startswith("node_modules/b"))))' \
        "$WORK/orig/package-lock.json" > "$PROJ/package-lock.json"
}
for order in old-older new-older; do
    if [ "$order" = old-older ]; then plant_two "$KOLD" "$KNEW"; else plant_two "$KNEW" "$KOLD"; fi
    scan_start "o$order"; scan_wait "o$order"
    if scan_ok "o$order" && [ "$(components_of "o$order")" = "$BASE" ] && tree_clean \
       && [ ! -e "$STATE/$KNEW" ] && [ ! -e "$STATE/$KOLD" ]; then
        pass "two records ($order) are put back newest snapshot first: the original lock file and the same components"
    else
        fail "two records ($order)" "$(ls "$STATE"; grep -h 'event: error' -A1 "$WORK/out/o$order.sse" | head -2)"
    fi
done

# 4. A cleanup container left Created is removed before the next cleanup.
HOSTDIR="$PROJ"
start_ui || fail "the web UI did not start (created)"
docker create --name "bomlens-guard-1-$$" --label "bomlens.guard=$KEY" --network none \
    --entrypoint true "$IMAGE" >/dev/null
plant "$KEY"
scan_start d1; scan_wait d1
if scan_ok d1 && [ -z "$(docker ps -aq --filter "name=^bomlens-guard-1-$$\$")" ] && tree_clean; then
    pass "a cleanup container left Created was removed before the cleanup, which then put the folder back"
else
    fail "the Created cleanup container" "$(docker ps -a --filter "name=bomlens-guard-1-$$" --format '{{.Names}} {{.Status}}')"
    docker rm -f "bomlens-guard-1-$$" >/dev/null 2>&1
fi

# 5. The second scan from the command line: it waits for the web UI's lock,
# then scans the folder put back (needs the image to match these scripts).
if [ "${BOMLENS_GUARD_CLI:-}" = 1 ]; then
    plant "$KEY" slow
    scan_start e1
    if wait_guard_start "$KEY"; then
        scan_cancel e1
        sleep 0.5
        ( cd "$PROJ" && XDG_STATE_HOME="$WORK/xdg" SBOM_SCANNER_IMAGE="$IMAGE" SBOM_PULL=never FETCH_LICENSE=false \
            bash "$ROOT_DIR/scripts/bomlens.sh" --project g --version cli --output-dir "$WORK/cliout" \
            --detection static --no-report ) > "$WORK/cli.log" 2>&1
        cli_rc=$?
        cli_bom="$(find "$WORK/cliout" -name 'g_cli_bom.json' | head -1)"
        if [ "$cli_rc" = 0 ] && grep -q "Another scan of this folder is running (a web UI scan)" "$WORK/cli.log" \
           && [ -n "$cli_bom" ] && [ "$(jq -c '[.components[]? | [.name, .version, .purl]] | sort' "$cli_bom")" = "$BASE" ] \
           && tree_clean; then
            pass "a command-line scan of the folder waited for the web UI's lock, then found the folder put back"
        else
            fail "the command-line scan after a cancelled cleanup" "rc=$cli_rc $(grep -i 'wait\|error' "$WORK/cli.log" | head -4)"
        fi
    else
        fail "the cleanup container did not start (command line)"
        scan_cancel e1 2>/dev/null
    fi
fi

# 6. A record for a temporary copy that is gone (one a cancelled scan left)
# and whose container does not run is removed at the end of the next scan
# and at the web UI's start; one whose folder is there stays, and so does one
# for a user folder that is gone (a disk not plugged in). The web UI writes
# no record for a copy it makes itself (--exclude copies the folder).
HOSTDIR="$PROJ"
GONECOPY="$WORK/out/.srccopy/srccopy-00000000000000ff"
KGONE="$(key_new "$GONECOPY")"; KHERE="$(key_new "$WORK/out")"; KUSER="$(key_new "$WORK/unplugged/proj")"
orphan() {  # <key> <path>
    mkdir -p "$STATE/$1/snap"; : > "$STATE/$1/snap/files.before"
    echo "bomlens-sib-gone-$RANDOM" > "$STATE/$1/owner"; echo "$2" > "$STATE/$1/path"; echo "$IMAGE" > "$STATE/$1/image"
}
orphan "$KGONE" "$GONECOPY"; orphan "$KHERE" "$WORK/out"; orphan "$KUSER" "$WORK/unplugged/proj"
start_ui || fail "the web UI did not start (orphan records)"
ui_start_swept=no; [ -e "$STATE/$KGONE" ] || ui_start_swept=yes
orphan "$KGONE" "$GONECOPY"
docker exec "$UI" curl -sN --max-time 300 "http://127.0.0.1:8080/scan-stream?project=g&version=x1&source=current-dir&exclude=index.js&security=false&notice=false" > "$WORK/out/x1.sse"
if [ "$ui_start_swept" = yes ] && scan_ok x1 && [ ! -e "$STATE/$KGONE" ] && [ -d "$STATE/$KHERE" ] \
   && [ -f "$STATE/$KUSER/snap/files.before" ] && ! grep -rqs --include=path "/.srccopy/" "$STATE"; then
    pass "a record for a copy that is gone goes at the web UI's start and at a scan's end, one whose folder is there or for a user folder that is gone stays, and a scan of a copy leaves none"
else
    fail "records whose folder is gone" "start=$ui_start_swept $(ls "$STATE"; grep -A1 'event: error' "$WORK/out/x1.sse" | head -2)"
fi
rm -rf "${STATE:?}/$KHERE" "${STATE:?}/$KUSER"

docker rm -f "$UI" >/dev/null 2>&1
left="$(docker ps -aq --filter "label=bomlens.guard=$KEY"; docker ps -aq --filter "name=^${RUN_PREFIX}-")"
if [ -z "$left" ]; then
    pass "no container is left"
else
    fail "containers are left" "$left"
fi

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
