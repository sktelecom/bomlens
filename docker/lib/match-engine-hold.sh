#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# match-engine-hold.sh: the web UI's way to run the local match engine for one
# scan. It runs inside the UI container, with the Docker socket, and uses the
# same functions as the command line (match-db.sh, match-engine.sh).
#
#   run    --image IMG --ui-id ID [--join CONTAINER] [--snippets true|false]
#          Prepares the engine and prints one JSON line. Then it keeps the engine
#          while its standard input is open, and removes everything on end of
#          input, SIGTERM, SIGINT or SIGHUP. A dead server closes the pipe, so a
#          dead server cleans up too.
#   sweep  [--own] --image IMG --ui-id ID
#          Removes engines of UI containers that are gone or stopped. With --own, also those this
#          container's id owns (for a start, when no scan of this run can hold one yet).
#   lookup --image IMG
#          Prints one JSON line about the installed database, read from the
#          volume labels; it starts no container.
#
# State in the JSON: local, none, unavailable, unsupported, off or invalid.

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOCKER_ENV=()
log_error() { echo "[ERROR] $*" >&2; }
log_warn() { echo "[WARN] $*" >&2; }
hostpath() { printf '%s' "$1"; }
# shellcheck source=docker/lib/match-db.sh
. "$LIB_DIR/match-db.sh"
# shellcheck source=docker/lib/match-engine.sh
. "$LIB_DIR/match-engine.sh"

CMD="${1:-}"; [ "$#" -eq 0 ] || shift
IMAGE=""; UI_ID=""; JOIN=""; SNIPPETS="false"; OWN=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --image) IMAGE="${2:-}"; shift 2 ;;
        --ui-id) UI_ID="${2:-}"; shift 2 ;;
        --join) JOIN="${2:-}"; shift 2 ;;
        --snippets) SNIPPETS="${2:-false}"; shift 2 ;;
        --own) OWN=1; shift ;;
        *) echo "unknown option $1" >&2; exit 64 ;;
    esac
done
[ -n "$IMAGE" ] || { echo "--image is required" >&2; exit 64; }

# Each Docker call runs in the background and is waited for: a signal then ends the helper at
# once, where a foreground command (an image pull, say) would hold the trap back until it ended.
HOLD_CMD=""; HOLD_WHAT=""
_md_docker() {
    local rc
    "${DOCKER_ENV[@]}" docker "$@" 7>&- &
    HOLD_CMD=$!; HOLD_WHAT="$1 ${2:-}"
    wait "$HOLD_CMD"; rc=$?
    HOLD_CMD=""
    return "$rc"
}

MD_STEPS_IN_IMAGE=1
MD_STEPS="$LIB_DIR/match-db-steps.sh"
MD_SCANNER="$IMAGE"
ME_UI_ID="$UI_ID"

# json_out <state> <messages file> [why]: the one line on standard output.
json_out() {
    local msgs="[]"
    [ ! -s "$2" ] || msgs="$(jq -Rs 'split("\n") | map(select(length > 0))' "$2")"
    jq -nc --arg state "$1" --arg why "${3:-}" --arg address "$ME_ADDRESS" --arg network "$ME_NET" --arg engine "$ME_ENG" \
        --arg edition "$ME_DB_ED" --arg version "$ME_DB_VER" --arg index "$ME_IDX_VOL" --arg drop "${ME_DROP_SNIPPETS:-}" --arg run "${ME_RUN_ID:-}" --arg ui "${ME_UI_ID:-}" --argjson messages "$msgs" \
        '{state: $state, why: $why, address: $address, network: $network, engine: $engine, edition: $edition, version: $version,
          indexVolume: $index, runId: $run, uiId: $ui, dropSnippets: ($drop == "1"), messages: $messages}'
}

case "$CMD" in
    sweep)
        [ -n "$UI_ID" ] || exit 64
        [ -z "$OWN" ] || ME_SWEEP_OWN="$UI_ID"
        _me_sweep
        exit 0 ;;
    lookup)
        # Labels only: no container runs, so the form can ask as often as it likes.
        MSG="$(mktemp)"; trap 'rm -f "$MSG"' EXIT
        MD_INST=""
        if ! command -v docker >/dev/null 2>&1 || ! _md_docker info >/dev/null 2>&1; then
            : > "$MSG"; json_out unavailable "$MSG" "Cannot reach the Docker engine."; exit 0
        fi
        for k in db index; do
            vols="$(_md_vols "$k")" || { : > "$MSG"; json_out unavailable "$MSG" "Docker could not list its volumes."; exit 0; }
            for v in $vols; do
                # A volume that cannot be read is not "none": that would mean the public service.
                if ! ed="$(_md_vlabel "$v" edition)" || ! ver="$(_md_vlabel "$v" version)" || [ -z "$ed" ] || [ -z "$ver" ]; then
                    [ "$k" = db ] || continue
                    : > "$MSG"; json_out unavailable "$MSG" "The labels of the database volume could not be read."; exit 0
                fi
                MD_INST="$MD_INST$k $ed $ver - $v
"
            done
        done
        if _me_choose; then
            : > "$MSG"; json_out local "$MSG"
        else
            : > "$MSG"; json_out none "$MSG"
        fi
        exit 0 ;;
    run) ;;
    *) echo "usage: match-engine-hold.sh run|sweep|lookup ..." >&2; exit 64 ;;
esac

[ -n "$UI_ID" ] || { echo "--ui-id is required" >&2; exit 64; }
MSG="$(mktemp)"
# Nothing of the server's own settings may steer the address or send a key.
unset SCANOSS_API_URL SCANOSS_API_KEY SCANOSS_VERSION_INDEX SCANOSS_SCAN_URL
export IDENTIFY_VENDORED=true
SCANOSS_SNIPPETS="$SNIPPETS"
ME_DROP_SNIPPETS=""
HOLD_CAT=""

finish() {
    # Ignored, not reset: a second signal must not cut the cleanup short.
    trap - EXIT
    trap '' TERM INT HUP
    [ -z "$HOLD_CAT" ] || kill "$HOLD_CAT" 2>/dev/null
    if [ -n "$HOLD_CMD" ]; then
        # A request that Docker already has is waited for, up to 3 seconds: with its client
        # killed, the network or the engine could still appear after the cleanup.
        case "$HOLD_WHAT" in
            "network "*|"run -d")
                ( sleep 3; kill "$HOLD_CMD" ) >/dev/null 2>&1 &
                wait "$HOLD_CMD" 2>/dev/null ;;
            *) kill "$HOLD_CMD" 2>/dev/null ;;
        esac
    fi
    me_cleanup || true
    rm -f "$MSG"
    exit "${1:-0}"
}
trap 'finish 0' TERM INT HUP
trap 'finish 0' EXIT

if ! me_validate_setting 2>"$MSG"; then
    json_out invalid "$MSG" "$(head -n 1 "$MSG")"
    finish 2
fi
if [ "${BOMLENS_MATCH_ENGINE:-}" = off ]; then
    : > "$MSG"; json_out off "$MSG"; finish 0
fi

[ -z "$JOIN" ] || ME_INTERNAL=1
me_prepare "$IMAGE" </dev/null >"$MSG" 2>&1 || true
if [ "$ME_STATE" = local ] && [ -n "$JOIN" ]; then
    # The process that identifies runs in the UI container itself: it joins the scan's network for the scan.
    # Set first: a signal in the middle of the connect still makes the cleanup disconnect.
    ME_JOINED="$JOIN"
    if ! _me_docker network connect "$ME_NET" "$JOIN" >/dev/null 2>&1; then
        ME_JOINED=""
        _me_unavailable "this container could not join the engine's network (a host network, for instance)" >>"$MSG" 2>&1
    fi
fi
if [ "$SNIPPETS" = true ] && [ -z "$SCANOSS_SNIPPETS" ]; then ME_DROP_SNIPPETS=1; fi
[ -n "$ME_STATE" ] || ME_STATE=unavailable
json_out "$ME_STATE" "$MSG" "$ME_WHY"
# Without an engine there is nothing to hold.
case "$ME_STATE" in local) ;; *) finish 0 ;; esac
# Hold until the server closes our input or signals us. The copy of the input is a
# background job because `wait` returns at once for a trapped signal, a read does not.
cat <&0 >/dev/null &
HOLD_CAT=$!
wait "$HOLD_CAT" 2>/dev/null
finish 0
