#!/bin/bash
# Copyright 2027 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-source-input-parity.sh: a source archive or repository the web UI
# prepares in a container of its own (the UI holds the engine socket) scans to
# the same components as one the UI prepares itself (no socket).
#
# Two web UI containers run from the scanner image with --network none, one
# with the engine socket and one without. Each scans examples/nodejs as a zip
# upload, as a tarball upload and as a file:// git repository, with the lock
# file read as it is (no build, no download). The components'
# [name, version, purl] must be the same, the UI with the socket must have
# started one input container per scan and the one without none. A third UI
# with the socket runs as root (the launchers' default) for the zip (git
# refuses a repository another user owns, in the UI process too); its results
# are removed through the scanner image.
#
# Requirements: docker, jq, and a scanner image (SBOM_E2E_IMAGE, default
# bomlens-full:local); nothing is pulled. Without any of them, or with an
# engine not reached at /var/run/docker.sock, the test says so and exits 0.
#
# BOMLENS_PARITY_MOUNT_CODE=1 mounts this checkout's docker/web/server.py
# over the image, to try a change against a published image.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${SBOM_E2E_IMAGE:-bomlens-full:local}"
SOCK=/var/run/docker.sock
PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }
# BOMLENS_PARITY_REQUIRE=1 (set in CI) turns a skip into a failure.
skip_all() {
    if [ "${BOMLENS_PARITY_REQUIRE:-}" = "1" ]; then
        echo "FAIL: $1 (BOMLENS_PARITY_REQUIRE=1)"; exit 1
    fi
    echo "[SKIP] $1"; exit 0
}

command -v docker >/dev/null 2>&1 || skip_all "docker is not installed."
command -v jq >/dev/null 2>&1 || skip_all "jq is not installed."
command -v git >/dev/null 2>&1 || skip_all "git is not installed."
docker info >/dev/null 2>&1 || skip_all "the Docker engine cannot be reached."
case "${DOCKER_HOST:-unix://$SOCK}" in
    "unix://$SOCK") ;;
    *) skip_all "the engine is not reached at $SOCK (DOCKER_HOST=${DOCKER_HOST:-})." ;;
esac
[ -S "$SOCK" ] || skip_all "$SOCK is not a socket."
docker image inspect "$IMAGE" >/dev/null 2>&1 || skip_all "scanner image '$IMAGE' is not present (set SBOM_E2E_IMAGE)."

WORK="$(mktemp -d "${HOME}/.bomlens-srcparity.XXXXXX")"
RUN_PREFIX="bomlens-srcparity-$$"
cleanup() {
    docker ps -aq --filter "name=^${RUN_PREFIX}-" | xargs -r docker rm -f >/dev/null 2>&1
    [ -d "$WORK/root" ] && docker run --rm --network none --name "$RUN_PREFIX-clean" \
        -v "$WORK:/w" --entrypoint rm "$IMAGE" -rf /w/root >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

code_mounts=()
if [ "${BOMLENS_PARITY_MOUNT_CODE:-}" = 1 ]; then
    code_mounts=(-v "$ROOT_DIR/docker/web/server.py:/usr/local/lib/sbom-web/server.py:ro")
fi
SOCK_GID="$(stat -c %g "$SOCK")"

# The inputs: examples/nodejs (its package-lock.json is read as it is) as a
# zip, a tarball and a git repository in the start folder.
mkdir -p "$WORK/in/proj"
cp "$ROOT_DIR/examples/nodejs/package.json" "$ROOT_DIR/examples/nodejs/package-lock.json" \
   "$ROOT_DIR/examples/nodejs/index.js" "$WORK/in/proj/"
(cd "$WORK/in" && python3 -c 'import sys,zipfile,os
with zipfile.ZipFile("proj.zip","w") as z:
    for n in sorted(os.listdir("proj")): z.write(os.path.join("proj",n))' && tar -czf proj.tar.gz proj)
if ! { git init -q "$WORK/in/proj" && git -C "$WORK/in/proj" add -A \
        && git -C "$WORK/in/proj" -c user.name=parity -c user.email=parity@example.invalid commit -qm parity; }; then
    fail "could not make the git repository"; exit 1
fi

# start_ui <label> <socket|none|root>: a web UI container, with the start
# folder at /src and its own results folder at /host-output; root runs as
# root with the socket, the others as this user.
start_ui() {
    local label="$1" how="$2" out="$WORK/$1/out"
    mkdir -p "$out"
    local user=(--user "$(id -u):$(id -g)")
    [ "$how" = root ] && user=()
    local args=(-d --name "$RUN_PREFIX-$label" --network none "${user[@]}"
                -v "$WORK/in:/src" -v "$out:/host-output"
                -e MODE=UI -e UI_PORT=8080 -e SBOM_UI_HOST_DIR="$WORK/in" -e SBOM_UI_OUTPUT_HOST_DIR="$out"
                "${code_mounts[@]}")
    [ "$how" = socket ] && args+=(--group-add "$SOCK_GID")
    [ "$how" = none ] || args+=(-v "$SOCK:$SOCK")
    docker run "${args[@]}" "$IMAGE" >/dev/null || return 1
    local _
    for _ in $(seq 1 60); do
        docker exec "$RUN_PREFIX-$label" curl -fsS http://127.0.0.1:8080/capabilities >/dev/null 2>&1 && return 0
        sleep 0.5
    done
    return 1
}

# scan <label> <project> <query pairs...>: the scan stream, in $WORK/<label>/<project>.sse.
scan() {
    local label="$1" project="$2"; shift 2
    local args=() kv
    for kv in "$@"; do args+=(--data-urlencode "$kv"); done
    docker exec "$RUN_PREFIX-$label" curl -sN --max-time 600 --get \
        --data-urlencode "project=$project" --data-urlencode version=1.0 \
        --data-urlencode security=false --data-urlencode notice=false \
        "${args[@]}" http://127.0.0.1:8080/scan-stream > "$WORK/$label/$project.sse"
}

upload() {
    docker exec "$RUN_PREFIX-$1" curl -fsS -F "kind=zip" -F "file=@/src/$2" \
        "http://127.0.0.1:8080/upload?kind=zip" | jq -r '.token // empty'
}

components_of() {
    jq -c '[.components[]? | [.name, .version, .purl]] | sort' "$1" 2>/dev/null
}

echo "== source input parity ($IMAGE) =="
SINCE="$(date +%s)"; OWNER=""; ROOT_OWNER=""
for label in socket none root; do
    if ! start_ui "$label" "$label"; then
        fail "the web UI ($label) did not start" "$(docker logs "$RUN_PREFIX-$label" 2>&1 | tail -5)"
        continue
    fi
    scan "$label" pzip source=zip-upload "token=$(upload "$label" proj.zip)"
    [ "$label" = root ] || scan "$label" ptar source=zip-upload "token=$(upload "$label" proj.tar.gz)"
    [ "$label" = root ] || scan "$label" pgit source=git-url target=file:///src/proj
    [ "$label" = socket ] && OWNER="$(docker inspect -f '{{.Config.Hostname}}' "$RUN_PREFIX-$label")"
    [ "$label" = root ] && ROOT_OWNER="$(docker inspect -f '{{.Config.Hostname}}' "$RUN_PREFIX-$label")"
    docker rm -f "$RUN_PREFIX-$label" >/dev/null 2>&1
done
UNTIL="$(date +%s)"

for p in pzip ptar pgit; do
    s="$WORK/socket/out/${p}_1.0/${p}_1.0_bom.json"
    n="$WORK/none/out/${p}_1.0/${p}_1.0_bom.json"
    if [ ! -s "$s" ] || [ ! -s "$n" ]; then
        fail "$p: a scan wrote no SBOM" "$(grep -h -A1 'event: error' "$WORK/socket/$p.sse" "$WORK/none/$p.sse" 2>/dev/null | head -4)"
        continue
    fi
    a="$(components_of "$s")"; b="$(components_of "$n")"
    if [ -n "$a" ] && [ "$a" != "[]" ] && [ "$a" = "$b" ]; then
        pass "$p: prepared in its own container, it scans to the same $(jq length <<<"$a") components"
    else
        fail "$p: the components differ" "socket $a, none $b"
    fi
done

p=pzip
r="$WORK/root/out/${p}_1.0/${p}_1.0_bom.json"
n="$WORK/none/out/${p}_1.0/${p}_1.0_bom.json"
if [ -s "$r" ] && [ -s "$n" ] && [ "$(components_of "$r")" = "$(components_of "$n")" ]; then
    pass "$p: prepared in its own container by a UI running as root, it scans to the same components"
else
    fail "$p: the UI running as root gave other components or none" \
        "$(grep -h -A1 'event: error' "$WORK/root/$p.sse" 2>/dev/null | head -2)"
fi
rstarted="$(docker events --since "$SINCE" --until "$UNTIL" --filter event=start \
    --filter "label=bomlens.owner=${ROOT_OWNER:-none}" --format '{{.Actor.Attributes.name}}' 2>/dev/null | grep -c -- '-input$')"
if [ "$rstarted" = 1 ]; then
    pass "the UI running as root prepared its input in a container of its own"
else
    fail "expected 1 input container from the UI running as root, saw $rstarted"
fi

# One input container per scan for the UI with the socket, none for the other.
started="$(docker events --since "$SINCE" --until "$UNTIL" --filter event=start \
    --filter "label=bomlens.owner=${OWNER:-none}" --format '{{.Actor.Attributes.name}}' 2>/dev/null | grep -c -- '-input$')"
if [ "$started" = 3 ]; then
    pass "the UI with the socket prepared each input in a container of its own (3 started)"
else
    fail "expected 3 input containers, saw $started"
fi

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
