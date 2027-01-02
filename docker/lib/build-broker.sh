#!/bin/bash
# Copyright 2027 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# build-broker.sh: the scan side of the web UI's build broker. With
# BOMLENS_BUILD_BROKER naming a folder, a source scan that has no container
# engine of its own asks the web UI for the few engine operations it needs,
# one request file at a time, and the web UI checks each request and runs the
# operation itself (BuildBroker in server.py):
#
#   image-present <image>   is the image on the engine
#   engine-info             the engine's memory and free disk space
#   pull <image>            pull the Java image a Gradle build asked for
#   build <image> <spec> <reachability>
#                           run stage 1 (build-prep.sh and cdxgen) in that
#                           image, on the scanned tree; the web UI chooses
#                           the folders, the environment and the script
#
# A request is req-<n>.json in the folder (n counts up from 1 for the whole
# scan); the answer is resp-<n>.json, and a pull or build writes its output
# to log-<n>.txt while it runs. Sourced by entrypoint.sh only; the functions
# here never run docker.

# The file the build writes the SBOM to, in the scan's working folder. The web
# UI names it (it is not part of the request); the caller moves it into place.
# shellcheck disable=SC2034  # read by entrypoint.sh
BROKER_BOM_NAME="bomlens-build.cdx.json"

# broker_on: true when the build broker is on for this scan.
broker_on() {
    [ -n "${BOMLENS_BUILD_BROKER:-}" ]
}

# broker_next_id: the next request number. Kept in a file, not a variable,
# so a request made in a command substitution or a pipeline (a subshell)
# still gets a number no earlier request used: the web UI refuses one it has
# seen.
broker_next_id() {
    local f="${BROKER_SEQ_FILE:-}" n=0
    [ -n "$f" ] || return 1
    n=$(cat "$f" 2>/dev/null) || n=0
    case "$n" in ''|*[!0-9]*) n=0 ;; esac
    n=$((n + 1))
    printf '%s\n' "$n" > "$f" 2>/dev/null || return 1
    echo "$n"
}

# broker_copy_new <file> <offset>: print what <file> holds past <offset>
# bytes and echo nothing else; the new offset goes to BROKER_LOG_OFFSET.
broker_copy_new() {
    local size
    size=$(wc -c < "$1" 2>/dev/null) || return 0
    size=${size//[!0-9]/}
    [ -n "$size" ] && [ "$size" -gt "$2" ] || return 0
    tail -c +"$(($2 + 1))" "$1" 2>/dev/null | head -c "$((size - $2))"
    BROKER_LOG_OFFSET="$size"
}

# broker_request <wait seconds> <json> [stream]: hand one request to the web
# UI and wait for its answer, which goes to BROKER_RESPONSE. With stream, the
# operation's output (log-<n>.txt) is copied to standard output as it grows.
# A wait of 0 has no limit once the web UI has taken the request (its output
# file is there); until then it waits as long as a query. Returns 1, with a
# warning, when the request could not be handed over, no answer came in time,
# or the web UI refused it.
broker_request() {
    local wait="$1" body="$2" stream="${3:-}" d="${BOMLENS_BUILD_BROKER:-}" n tmp resp log ticks=0 why
    BROKER_RESPONSE=""; BROKER_LOG_OFFSET=0
    [ -n "$d" ] && [ -d "$d" ] || return 1
    n=$(broker_next_id) || { echo "[WARN] build broker: could not number the request." >&2; return 1; }
    tmp="$d/.req-$n.$$"; resp="$d/resp-$n.json"; log="$d/log-$n.txt"
    if ! { printf '%s\n' "$body" > "$tmp" && mv -f "$tmp" "$d/req-$n.json"; } 2>/dev/null; then
        rm -f "$tmp" 2>/dev/null
        echo "[WARN] build broker: could not write the request to $d." >&2
        return 1
    fi
    local limit="$wait"
    [ "$limit" -gt 0 ] || limit=$(broker_query_wait)
    while [ ! -f "$resp" ]; do
        if [ -n "$stream" ] && [ -f "$log" ]; then
            broker_copy_new "$log" "$BROKER_LOG_OFFSET"
            [ "$wait" -gt 0 ] || limit=0
        fi
        if [ "$limit" -gt 0 ] && [ "$ticks" -ge $((limit * 5)) ]; then
            echo "[WARN] build broker: the web UI did not answer request $n within $limit seconds." >&2
            return 1
        fi
        sleep 0.2; ticks=$((ticks + 1))
    done
    [ -z "$stream" ] || [ ! -f "$log" ] || broker_copy_new "$log" "$BROKER_LOG_OFFSET"
    BROKER_RESPONSE=$(cat "$resp" 2>/dev/null)
    rm -f "$resp" "$log" 2>/dev/null
    if [ "$(printf '%s' "$BROKER_RESPONSE" | jq -r '.ok' 2>/dev/null)" != true ]; then
        why=$(printf '%s' "$BROKER_RESPONSE" | jq -r '.error // empty' 2>/dev/null)
        echo "[WARN] build broker: the web UI refused request $n (${why:-no reason given})." >&2
        return 1
    fi
}

# broker_query_wait: how long a query waits for its answer, in seconds.
broker_query_wait() {
    case "${BOMLENS_BROKER_QUERY_WAIT:-}" in
        [1-9]|[1-9][0-9]|[1-9][0-9][0-9]) echo "$BOMLENS_BROKER_QUERY_WAIT" ;;
        *) echo 120 ;;
    esac
}

# broker_image_present <image>: true when the web UI reports the image is on
# the engine.
broker_image_present() {
    broker_request "$(broker_query_wait)" "$(jq -nc --arg i "$1" '{op: "image-present", image: $i}')" || return 1
    [ "$(printf '%s' "$BROKER_RESPONSE" | jq -r '.present' 2>/dev/null)" = true ]
}

# broker_engine_value <memBytes|freeMb>: one number from engine-info, or
# nothing (and 1) when the engine did not report it.
broker_engine_value() {
    local v
    case "$1" in memBytes|freeMb) ;; *) return 1 ;; esac
    broker_request "$(broker_query_wait)" '{"op":"engine-info"}' || return 1
    v=$(printf '%s' "$BROKER_RESPONSE" | jq -r --arg k "$1" '.[$k] // empty' 2>/dev/null)
    case "$v" in ''|*[!0-9]*) return 1 ;; esac
    echo "$v"
}

# broker_pull <image>: ask the web UI to pull the image, with docker's own
# output copied here. True when it is on the engine afterwards.
broker_pull() {
    broker_request 0 "$(jq -nc --arg i "$1" '{op: "pull", image: $i}')" stream || return 1
    [ "$(printf '%s' "$BROKER_RESPONSE" | jq -r '.pulled' 2>/dev/null)" = true ]
}

# broker_build <image> <spec version> <reachability true|false> <result file>:
# ask the web UI to run stage 1, with its output copied here as it runs. The
# answer (the exit code, whether the engine killed it for memory, and the
# nonce stage 1 was given for --reachability) goes to <result file> as JSON;
# nothing is written there when the request failed.
broker_build() {
    local body
    body=$(jq -nc --arg i "$1" --arg s "$2" --argjson r "$([ "$3" = true ] && echo true || echo false)" \
        '{op: "build", image: $i, spec: $s, reachability: $r}') || return 1
    broker_request 0 "$body" stream || return 1
    printf '%s\n' "$BROKER_RESPONSE" > "$4"
}
