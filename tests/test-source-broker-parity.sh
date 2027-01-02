#!/bin/bash
# Copyright 2027 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-source-broker-parity.sh: a source scan the web UI runs in a container
# without the engine socket, with the build container started by the web UI
# (the build broker, BOMLENS_SOURCE_BROKER=1), finds the same components and
# writes the same log as the same scan run in the web UI process (no broker).
#
# For each case two web UI containers run from the scanner image as root (the
# launchers' default) with the engine socket and a guard-state folder, one
# with the broker on. Each scans the same copy of an example project:
#   node    examples/nodejs, its lock file read as it is (no build)
#   nodebuild examples/nodejs with the build asked for (detection=build), in
#           the Node build image
#   maven   examples/java-maven, built in the Java build image
#   deepcve examples/java-maven with deep CVE matching, in the deep CVE image
#           (SBOM_DEEP_CVE_IMAGE, here the scanner image itself)
# The components' [name, version, purl] and the log lines (times, ids and the
# web UI's own [ui] lines left out) must be the same. For the builds the
# build container's PROJECT_NAME, PROJECT_VERSION and FETCH_LICENSE, read with
# docker inspect while it runs, must be the same on both sides. The broker
# side must have run its scan in a container of its own and its build in a
# container the web UI started.
#
# Requirements: docker, jq, the scanner image (SBOM_E2E_IMAGE, default
# bomlens-full:local) and the Node and Java build images (ghcr.io/cdxgen/...
# at the tag source-detect.sh names) for the builds. Nothing is pulled unless
# BOMLENS_PARITY_PULL is 1 (every build image a case needs) or a list of
# build-images.txt rows as kind:key ("lang:node", CI on a pull request). A
# case whose build image is missing is skipped with the reason; with
# BOMLENS_PARITY_REQUIRE=1 (CI) any skip fails.
#
# BOMLENS_PARITY_M2=<folder> gives that Maven local repository to both sides
# read-only (the maven-repository mount) and points the builds at a proxy
# that answers nothing, so the Maven build runs without the network.
# A last case, cancel, stops a broker build midway and checks that its
# containers, the broker folder and the folder's lock are gone and the
# scanned folder is as it was.
#
# BOMLENS_PARITY_CASES limits the cases (default "node nodebuild maven deepcve
# cancel");
# BOMLENS_PARITY_LOGS=<folder> keeps each side's log there.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${SBOM_E2E_IMAGE:-bomlens-full:local}"
SOCK=/var/run/docker.sock
CASES="${BOMLENS_PARITY_CASES:-node nodebuild maven deepcve cancel}"
PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"; FAIL=$((FAIL + 1)); return 0; }
skip_all() {
    if [ "${BOMLENS_PARITY_REQUIRE:-}" = "1" ]; then
        echo "FAIL: $1 (BOMLENS_PARITY_REQUIRE=1)"; exit 1
    fi
    echo "[SKIP] $1"; exit 0
}
skip_case() {
    if [ "${BOMLENS_PARITY_REQUIRE:-}" = "1" ]; then
        fail "$1 (BOMLENS_PARITY_REQUIRE=1)"
    else
        echo "  SKIP: $1"
    fi
}

command -v docker >/dev/null 2>&1 || skip_all "docker is not installed."
command -v jq >/dev/null 2>&1 || skip_all "jq is not installed."
docker info >/dev/null 2>&1 || skip_all "the Docker engine cannot be reached."
case "${DOCKER_HOST:-unix://$SOCK}" in
    "unix://$SOCK") ;;
    *) skip_all "the engine is not reached at $SOCK (DOCKER_HOST=${DOCKER_HOST:-})." ;;
esac
[ -S "$SOCK" ] || skip_all "$SOCK is not a socket."
docker image inspect "$IMAGE" >/dev/null 2>&1 || skip_all "scanner image '$IMAGE' is not present (set SBOM_E2E_IMAGE)."
[ "$(docker image inspect -f '{{index .Config.Labels "com.sktelecom.sbom.build-broker"}}' "$IMAGE" 2>/dev/null)" = 1 ] \
    || skip_all "scanner image '$IMAGE' does not carry the build broker (an image built before it)."

# shellcheck disable=SC2016  # a sed pattern, not a shell expression
TAG="$(sed -n 's/^CDXGEN_TAG="\${CDXGEN_TAG:-\([^}]*\)}".*/\1/p' "$ROOT_DIR/docker/lib/source-detect.sh")"
PREFIX="ghcr.io/cdxgen/"
build_image() { # <lang|jdk> <key>
    local name
    name="$(awk -v k="$1" -v n="$2" '$1 == k && $2 == n { print $3 }' "$ROOT_DIR/docker/lib/build-images.txt")"
    [ -n "$name" ] && echo "$PREFIX$name:$TAG"
}
DEFAULT_JDK="$(awk '$1 == "default-jdk" { print $2 }' "$ROOT_DIR/docker/lib/build-images.txt")"
JAVA_IMAGE="$(build_image jdk "$DEFAULT_JDK")"
NODE_IMAGE="$(build_image lang node)"
image_ready() { # <image> <kind:key in build-images.txt>
    docker image inspect "$1" >/dev/null 2>&1 && return 0
    case " ${BOMLENS_PARITY_PULL:-} " in
        " 1 "|*" $2 "*) docker pull -q "$1" >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

WORK="$(mktemp -d "${TMPDIR:-/tmp}/bomlens-brokerparity.XXXXXX")"
RUN_PREFIX="bomlens-brokerparity-$$"
cleanup() {
    docker ps -aq --filter "name=^${RUN_PREFIX}-" | xargs -r docker rm -f >/dev/null 2>&1
    # The scans ran as root: their files are removed through the scanner image.
    docker run --rm --network none --name "$RUN_PREFIX-clean" -v "$WORK:/w" \
        --entrypoint sh "$IMAGE" -c 'rm -rf /w/* /w/.[!.]*' >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

m2_mount=() offline_env=()
if [ -n "${BOMLENS_PARITY_M2:-}" ]; then
    [ -d "$BOMLENS_PARITY_M2" ] || skip_all "BOMLENS_PARITY_M2 ($BOMLENS_PARITY_M2) is not a folder."
    m2_mount=(-v "$BOMLENS_PARITY_M2:/bomlens-settings/m2/repository:ro")
    offline_env=(-e HTTPS_PROXY=http://127.0.0.1:9 -e HTTP_PROXY=http://127.0.0.1:9
                 -e https_proxy=http://127.0.0.1:9 -e http_proxy=http://127.0.0.1:9
                 -e "NO_PROXY=127.0.0.1,localhost" -e "no_proxy=127.0.0.1,localhost")
fi

# start_ui <name> <project folder> <broker 0|1> [env...]: a web UI container.
start_ui() {
    local name="$1" proj="$2" broker="$3"; shift 3
    local out="$WORK/$name/out" state="$WORK/$name/state"
    mkdir -p "$out" "$state"
    local args=(-d --name "$RUN_PREFIX-$name" --network none
                -v "$SOCK:$SOCK" -v "$proj:/src" -v "$out:/host-output" -v "$state:/bomlens-state"
                "${m2_mount[@]}" "${offline_env[@]}"
                -e MODE=UI -e UI_PORT=8080 -e SBOM_UI_HOST_DIR="$proj" -e SBOM_UI_OUTPUT_HOST_DIR="$out"
                -e SBOM_PULL=never -e "SBOM_DEEP_CVE_IMAGE=$IMAGE")
    [ "$broker" = 1 ] && args+=(-e BOMLENS_SOURCE_BROKER=1)
    local kv; for kv in "$@"; do args+=(-e "$kv"); done
    docker run "${args[@]}" "$IMAGE" >/dev/null || return 1
    local _
    for _ in $(seq 1 60); do
        docker exec "$RUN_PREFIX-$name" curl -fsS http://127.0.0.1:8080/capabilities >/dev/null 2>&1 && return 0
        sleep 0.5
    done
    return 1
}

# watch_builds <owner> <file> <scan file>: while it runs, the environment of
# each build container the web UI starts (named bomlens-sib-<n>-<n>), one JSON
# a line, and the mounts of each scan container (any other bomlens-sib-*
# name), as source->destination words, one line each.
watch_builds() {
    local owner="$1" file="$2" scans="$3" c n seen=" "
    while :; do
        for c in $(docker ps -q --filter "label=bomlens.owner=$owner" 2>/dev/null); do
            case "$seen" in *" $c "*) continue ;; esac
            n="$(docker inspect -f '{{.Name}}' "$c" 2>/dev/null)"
            if grep -Eq '^/bomlens-sib-[0-9]+-[0-9]+$' <<<"$n"; then
                docker inspect -f '{{json .Config.Env}}' "$c" >> "$file" 2>/dev/null && seen="$seen$c "
            elif [ "${n#/bomlens-sib-}" != "$n" ]; then
                docker inspect -f '{{range .Mounts}}{{.Source}}->{{.Destination}} {{end}}' "$c" >> "$scans" 2>/dev/null \
                    && seen="$seen$c "
            fi
        done
        sleep 0.3
    done
}

# scan <name> <project> [query pairs...]: the scan stream into $WORK/<name>/scan.sse.
scan() {
    local name="$1" project="$2"; shift 2
    local args=() kv
    for kv in "$@"; do args+=(--data-urlencode "$kv"); done
    docker exec "$RUN_PREFIX-$name" curl -sN --max-time 1800 --get \
        --data-urlencode "project=$project" --data-urlencode version=1.0 \
        --data-urlencode source=current-dir \
        --data-urlencode security=false --data-urlencode notice=false \
        "${args[@]}" http://127.0.0.1:8080/scan-stream > "$WORK/$name/scan.sse"
}

components_of() {
    jq -c '[.components[]? | [.name, .version, .purl]] | sort' "$1" 2>/dev/null
}

# The log lines of a scan stream, without what differs from run to run or
# belongs to the web UI rather than the scan: times, durations, ids, temp
# paths and container names, and the [ui] lines.
log_of() {
    jq -r 'select(.event == "log") | .data' "$1" 2>/dev/null \
    | grep -v '^\[ui\] ' \
    | sed -E -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9:]{4,5})?/<time>/g' \
             -e 's/\b[0-9]+(\.[0-9]+)? ?(ms|s|sec|seconds|min|m)\b/<dur>/g' \
             -e 's/\b[0-9a-f]{12,64}\b/<id>/g' \
             -e 's/bomlens-sib-[0-9A-Za-z_-]+/<name>/g' \
             -e 's#/tmp/[A-Za-z0-9._-]+#<tmp>#g' \
             -e 's/[0-9]+(\.[0-9]+)? ?(KB|MB|GB|KiB|MiB|GiB|B)\b/<size>/g'
}

# sse_events <file>: the stream as one JSON object a line ({event, data}).
sse_json() {
    python3 - "$1" > "$1.jsonl" <<'PY'
import json, sys
ev, data = None, []
with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.rstrip("\n")
        if line.startswith("event: "):
            ev = line[7:]
        elif line.startswith("data: "):
            data.append(line[6:])
        elif line == "" and ev is not None:
            raw = "\n".join(data)
            try:
                d = json.loads(raw)
            except ValueError:
                d = raw
            print(json.dumps({"event": ev, "data": d}))
            ev, data = None, []
PY
}

# run_case <case> <project folder> <query pairs...>
run_case() {
    local case="$1" src="$2"; shift 2
    local side owner
    for side in old broker; do
        local name="$case-$side" proj="$WORK/$case-$side-proj"
        rm -rf "$proj"; cp -a "$src" "$proj"
        if ! start_ui "$name" "$proj" "$([ "$side" = broker ] && echo 1 || echo 0)"; then
            fail "$case: the web UI ($side) did not start" "$(docker logs "$RUN_PREFIX-$name" 2>&1 | tail -5)"
            return
        fi
        owner="$(docker inspect -f '{{.Config.Hostname}}' "$RUN_PREFIX-$name")"
        : > "$WORK/$name/builds.jsonl"; : > "$WORK/$name/scans.txt"
        watch_builds "$owner" "$WORK/$name/builds.jsonl" "$WORK/$name/scans.txt" &
        local watcher=$!
        local since; since="$(date +%s)"
        scan "$name" "p$case" "$@"
        kill "$watcher" 2>/dev/null; wait "$watcher" 2>/dev/null
        docker events --since "$since" --until "$(date +%s)" --filter event=start \
            --filter "label=bomlens.owner=$owner" --format '{{.Actor.Attributes.name}}' \
            > "$WORK/$name/started.txt" 2>/dev/null
        docker rm -f "$RUN_PREFIX-$name" >/dev/null 2>&1
        sse_json "$WORK/$name/scan.sse"
    done
    # The scans ran as root: their results are made readable here.
    docker run --rm --network none --name "$RUN_PREFIX-chmod" -v "$WORK:/w" --entrypoint chmod "$IMAGE" \
        -R a+rX "/w/$case-old/out" "/w/$case-broker/out" >/dev/null 2>&1
    local so="$WORK/$case-old/out/p${case}_1.0/p${case}_1.0_bom.json"
    local sb="$WORK/$case-broker/out/p${case}_1.0/p${case}_1.0_bom.json"
    local jo="$WORK/$case-old/scan.sse.jsonl" jb="$WORK/$case-broker/scan.sse.jsonl"
    local oko okb
    oko="$(jq -r 'select(.event == "done") | .data.ok' "$jo" 2>/dev/null)"
    okb="$(jq -r 'select(.event == "done") | .data.ok' "$jb" 2>/dev/null)"
    if [ "$oko" != true ] || [ "$okb" != true ] || [ ! -s "$so" ] || [ ! -s "$sb" ]; then
        fail "$case: a scan did not finish (in the web UI: $oko, with the broker: $okb)" \
            "$(jq -r 'select(.event == "error") | .data.detail' "$jo" "$jb" 2>/dev/null | head -3)"
        return
    fi
    local a b
    a="$(components_of "$so")"; b="$(components_of "$sb")"
    if [ -n "$a" ] && [ "$a" != "[]" ] && [ "$a" = "$b" ]; then
        pass "$case: the same $(jq length <<<"$a") components with the broker as in the web UI"
    else
        fail "$case: the components differ or there are none (web UI $(jq length <<<"$a"), broker $(jq length <<<"$b"))" \
            "$(diff <(jq -c '.[]' <<<"$a") <(jq -c '.[]' <<<"$b") | head -10)"
    fi
    log_of "$jo" > "$WORK/$case-old/log.txt"; log_of "$jb" > "$WORK/$case-broker/log.txt"
    # BOMLENS_PARITY_LOGS=<folder>: keep both logs there, as streamed.
    if [ -n "${BOMLENS_PARITY_LOGS:-}" ] && mkdir -p "$BOMLENS_PARITY_LOGS"; then
        jq -r 'select(.event == "log") | .data' "$jo" > "$BOMLENS_PARITY_LOGS/$case-old.log" 2>/dev/null
        jq -r 'select(.event == "log") | .data' "$jb" > "$BOMLENS_PARITY_LOGS/$case-broker.log" 2>/dev/null
    fi
    if diff -q "$WORK/$case-old/log.txt" "$WORK/$case-broker/log.txt" >/dev/null; then
        pass "$case: the same $(wc -l < "$WORK/$case-old/log.txt") log lines"
    else
        fail "$case: the log lines differ (< in the web UI, > with the broker)" \
            "$(diff "$WORK/$case-old/log.txt" "$WORK/$case-broker/log.txt" | head -30)"
    fi
    # The broker side: its scan in a container of its own with /dev/null
    # where the socket was and the broker folder, and no fallback.
    local sm; sm="$(cat "$WORK/$case-broker/scans.txt")"
    if [[ "$sm" == *"/dev/null->/var/run/docker.sock "* ]] && [[ "$sm" == *"->/bomlens-broker "* ]] \
       && [[ "$sm" != *"->/bomlens-state "* ]] \
       && ! grep -q 'build broker is not used\|does not carry the build broker' <(jq -r 'select(.event == "log") | .data' "$jb"); then
        pass "$case: with the broker the scan ran in a container of its own, without the socket or the guard-state folder"
    else
        fail "$case: with the broker the scan container was not the socketless one" \
            "mounts: ${sm:-none seen} / $(jq -r 'select(.event == "log") | .data' "$jb" | grep -i 'broker' | head -3)"
    fi
}

# compare_builds <case>: the build containers' environment on both sides.
compare_builds() {
    local case="$1" side vals=()
    for side in old broker; do
        local f="$WORK/$case-$side/builds.jsonl"
        if [ ! -s "$f" ]; then
            fail "$case: no build container was seen on the $side side"
            return
        fi
        vals+=("$(head -1 "$f" | jq -r '[.[] | select(test("^(PROJECT_NAME|PROJECT_VERSION|FETCH_LICENSE)="))] | sort | join(" ")')")
    done
    if [ -n "${vals[0]}" ] && [ "${vals[0]}" = "${vals[1]}" ]; then
        pass "$case: the build container gets the same ${vals[0]}"
    else
        fail "$case: the build container's project name, version or FETCH_LICENSE differ" "web UI: ${vals[0]} / broker: ${vals[1]}"
    fi
}

# cancel_case: with the broker, a cancel while the build runs stops the build
# container (build-prep.sh puts the tree back in its grace time), removes the
# scan's containers and the broker folder, and frees the folder's lock.
cancel_case() {
    local name=cancel-broker proj="$WORK/cancel-proj" orig="$WORK/cancel-orig"
    rm -rf "$proj" "$orig"; cp -a "$ROOT_DIR/examples/java-maven" "$proj"; cp -a "$proj" "$orig"
    if ! start_ui "$name" "$proj" 1; then
        fail "cancel: the web UI did not start" "$(docker logs "$RUN_PREFIX-$name" 2>&1 | tail -5)"
        return
    fi
    local owner; owner="$(docker inspect -f '{{.Config.Hostname}}' "$RUN_PREFIX-$name")"
    scan "$name" pcancel &
    local scanner=$! build="" _
    for _ in $(seq 1 240); do
        build="$(docker ps --filter "label=bomlens.owner=$owner" --format '{{.Names}}' | grep -E '^bomlens-sib-[0-9]+-[0-9]+$' | head -1)"
        [ -n "$build" ] && break
        sleep 0.25
    done
    if [ -z "$build" ]; then
        fail "cancel: no build container started"
        kill "$scanner" 2>/dev/null; docker rm -f "$RUN_PREFIX-$name" >/dev/null 2>&1; return
    fi
    sleep 2
    docker exec "$RUN_PREFIX-$name" curl -fsS -X POST "http://127.0.0.1:8080/scan-cancel?id=pcancel_1.0" >/dev/null 2>&1
    wait "$scanner" 2>/dev/null
    local left="" gone=0
    for _ in $(seq 1 120); do
        left="$(docker ps -a --filter "label=bomlens.owner=$owner" --format '{{.Names}}')"
        [ -z "$left" ] && { gone=1; break; }
        sleep 0.5
    done
    sse_json "$WORK/$name/scan.sse"
    local cancelled; cancelled="$(jq -r 'select(.event == "done") | .data.cancelled' "$WORK/$name/scan.sse.jsonl" 2>/dev/null)"
    if [ "$gone" = 1 ] && [ "$cancelled" = true ]; then
        pass "cancel: the scan ended as cancelled and its scan and build containers are gone"
    else
        fail "cancel: cancelled=$cancelled, containers left: ${left:-none}"
    fi

    if [ -z "$(docker exec "$RUN_PREFIX-$name" sh -c 'ls -A /bomlens-state/broker 2>/dev/null; ls -d /bomlens-state/*.lock 2>/dev/null')" ]; then
        pass "cancel: the broker folder is removed and the folder's lock is freed"
    else
        fail "cancel: something is left in the guard-state folder" "$(docker exec "$RUN_PREFIX-$name" ls -la /bomlens-state /bomlens-state/broker 2>&1 | head -10)"
    fi
    docker rm -f "$RUN_PREFIX-$name" >/dev/null 2>&1
    docker run --rm --network none --name "$RUN_PREFIX-chmod" -v "$WORK:/w" --entrypoint chmod "$IMAGE" \
        -R a+rX /w/cancel-proj >/dev/null 2>&1
    if diff -r "$orig" "$proj" >/dev/null 2>&1; then
        pass "cancel: the scanned folder is as it was before the scan"
    else
        fail "cancel: the scanned folder changed" "$(diff -rq "$orig" "$proj" 2>&1 | head -5)"
    fi

}

echo "== source scan parity: build broker vs the web UI process ($IMAGE) =="
for case in $CASES; do
    case "$case" in
        node)
            # The lock file is read as it is: no build image is used.
            run_case node "$ROOT_DIR/examples/nodejs" ;;
        nodebuild)
            if ! image_ready "$NODE_IMAGE" lang:node; then skip_case "nodebuild: $NODE_IMAGE is not present"; continue; fi
            run_case nodebuild "$ROOT_DIR/examples/nodejs" detection=build
            compare_builds nodebuild ;;
        maven)
            if ! image_ready "$JAVA_IMAGE" "jdk:$DEFAULT_JDK"; then skip_case "maven: $JAVA_IMAGE is not present"; continue; fi
            run_case maven "$ROOT_DIR/examples/java-maven"
            compare_builds maven ;;
        deepcve)
            if ! image_ready "$JAVA_IMAGE" "jdk:$DEFAULT_JDK"; then skip_case "deepcve: $JAVA_IMAGE is not present"; continue; fi
            run_case deepcve "$ROOT_DIR/examples/java-maven" deep_cve=true
            compare_builds deepcve ;;
        cancel)
            if ! image_ready "$JAVA_IMAGE" "jdk:$DEFAULT_JDK"; then skip_case "cancel: $JAVA_IMAGE is not present"; continue; fi
            cancel_case ;;
        *) fail "unknown case $case" ;;
    esac
done

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
