#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-image-save-parity.sh: an image the web UI saves from the Docker engine
# and hands to the scan container as an archive (TARGET_IMAGE_ARCHIVE) is
# named as syft's read from the engine names it.
#
# For alpine:latest, a local tag with a version (made here with docker tag,
# removed at the end) and alpine by its repository digest, the scanner image
# runs MODE=IMAGE twice with --network none: once reading the image through
# the engine socket, once reading `docker save` of it with the socket
# covered. The container components' [name, version, purl] must be the same.
# A syft update that changes how it names an image read from the engine
# fails here.
#
# Requirements: docker, jq, a scanner image (SBOM_E2E_IMAGE, default
# bomlens-full:local) and alpine:latest already present; nothing is pulled.
# Without any of them, or with an engine not reached at /var/run/docker.sock,
# the test says so and exits 0.
#
# BOMLENS_PARITY_MOUNT_CODE=1 mounts this checkout's docker/entrypoint.sh and
# docker/lib over the image, to try a change against a published image.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${SBOM_E2E_IMAGE:-bomlens-full:local}"
BASE_REF="alpine:latest"
SOCK=/var/run/docker.sock
PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }
# BOMLENS_PARITY_REQUIRE=1 (set in CI) turns a skip into a failure, so the
# check cannot pass unrun on a day a prerequisite is missing.
skip_all() {
    if [ "${BOMLENS_PARITY_REQUIRE:-}" = "1" ]; then
        echo "FAIL: $1 (BOMLENS_PARITY_REQUIRE=1)"; exit 1
    fi
    echo "[SKIP] $1"; exit 0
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
docker image inspect "$BASE_REF" >/dev/null 2>&1 || skip_all "$BASE_REF is not present; this test does not pull it."

WORK="$(mktemp -d "${HOME}/.bomlens-parity.XXXXXX")"
LOCAL_REF="bomlens-parity-$$:1.0"
RUN_PREFIX="bomlens-parity-$$"
cleanup() {
    docker ps -aq --filter "name=^${RUN_PREFIX}-" | xargs -r docker rm -f >/dev/null 2>&1
    docker image rm "$LOCAL_REF" >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

docker tag "$BASE_REF" "$LOCAL_REF" || { fail "docker tag $BASE_REF $LOCAL_REF"; exit 1; }
DIGEST_REF="$(docker image inspect "$BASE_REF" --format '{{join .RepoDigests "\n"}}' | head -n 1)"

code_mounts=()
if [ "${BOMLENS_PARITY_MOUNT_CODE:-}" = 1 ]; then
    code_mounts=(-e BOMLENS_LIBDIR=/parity/lib
                 -v "$ROOT_DIR/docker/entrypoint.sh:/usr/local/bin/run-scan:ro"
                 -v "$ROOT_DIR/docker/lib:/parity/lib:ro")
fi
SOCK_GID="$(stat -c %g "$SOCK")"

# containers_of <bom>: the container components, [name, version, purl], sorted.
containers_of() {
    jq -c '[.components[]? | select(.type == "container") | [.name, .version, .purl]] | sort' "$1" 2>/dev/null
}

# read_image <label> <ref> <engine|archive>: runs the scan, prints the BOM path.
read_image() {
    local label="$1" ref="$2" how="$3" out="$WORK/$1/$3" engine_ref id digests tags
    mkdir -p "$out"
    local args=(--rm --name "$RUN_PREFIX-$label-$how" --network none --user "$(id -u):$(id -g)"
                -v "$out:$out" -w "$out" -e HOST_OUTPUT_DIR="$out"
                -e MODE=IMAGE -e TARGET_IMAGE="$ref" -e PROJECT_NAME=parity -e PROJECT_VERSION=1
                -e UPLOAD_ENABLED=false -e GENERATE_SECURITY=false -e SECURITY_ENRICH=false
                -e ENRICH_MALICIOUS=false -e GENERATE_NOTICE=false -e GENERATE_REPORT=false
                -e BOMLENS_ARTIFACT_CLEANUP=1 "${code_mounts[@]}")
    if [ "$how" = engine ]; then
        args+=(--group-add "$SOCK_GID" -v "$SOCK:$SOCK")
    else
        engine_ref="${ref#docker:}"
        id="$(docker image inspect "$engine_ref" --format '{{.Id}}')" || return 1
        digests="$(docker image inspect "$engine_ref" --format '{{join .RepoDigests " "}}')"
        tags="$(docker image inspect "$engine_ref" --format '{{join .RepoTags " "}}')"
        mkdir -p "$WORK/$label/save"
        docker save -o "$WORK/$label/save/image.tar" "$id" || return 1
        args+=(--mount "type=bind,source=/dev/null,target=$SOCK"
               -v "$WORK/$label/save/image.tar:$WORK/$label/save/image.tar:ro"
               -e TARGET_IMAGE_ARCHIVE="$WORK/$label/save/image.tar"
               -e TARGET_IMAGE_REPO_DIGESTS="$digests" -e TARGET_IMAGE_REPO_TAGS="$tags")
    fi
    docker run "${args[@]}" "$IMAGE" > "$WORK/$label-$how.log" 2>&1
    local rc=$?
    rm -f "$WORK/$label/save/image.tar"
    [ "$rc" -eq 0 ] || return 1
    echo "$out/parity_1_bom.json"
}

echo "== saved-image naming parity ($IMAGE, syft from that image) =="
cases=("latest|$BASE_REF" "tag|$LOCAL_REF")
if [ -n "$DIGEST_REF" ]; then
    cases+=("digest|$DIGEST_REF")
else
    echo "  SKIP: $BASE_REF has no repository digest here, so the @digest case does not run"
fi
for c in "${cases[@]}"; do
    label="${c%%|*}"; ref="${c#*|}"
    if ! a_bom="$(read_image "$label" "$ref" engine)"; then
        fail "$ref read through the engine failed" "$(tail -5 "$WORK/$label-engine.log")"; continue
    fi
    if ! c_bom="$(read_image "$label" "$ref" archive)"; then
        fail "$ref read from the saved archive failed" "$(tail -5 "$WORK/$label-archive.log")"; continue
    fi
    a="$(containers_of "$a_bom")"; s="$(containers_of "$c_bom")"
    echo "    engine:  $a"
    echo "    archive: $s"
    if [ -n "$a" ] && [ "$a" != "[]" ] && [ "$a" = "$s" ]; then
        pass "$ref: the saved archive gives the engine read's name, version and purl"
    else
        fail "$ref: the saved archive is named differently from the engine read" "engine $a, archive $s"
    fi
done

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
