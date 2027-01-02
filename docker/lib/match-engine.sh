#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# match-engine.sh: starts the local match engine for a command line scan with
# --identify-vendored. Sourced by scripts/bomlens.sh after match-db.sh, whose
# helpers it uses. Functions only; nothing runs when this file is sourced.
# One engine and one private network per scan, removed when the scan ends.
# Written for bash 3.2 (macOS) and Git Bash.
# shellcheck disable=SC2034  # ME_STATE and ME_WHY are read by match-engine-hold.sh

ME_RUN_ID=""; ME_NET=""; ME_ENG=""; ME_SCAN_NAME=""; ME_FLAGS=""
ME_DB_VOL=""; ME_DB_ED=""; ME_DB_VER=""; ME_IDX_VOL=""; ME_ENG_ERR=""; ME_VOLS=""
ME_GIVEN_URL=""; ME_GIVEN_SNIPPETS=""; ME_TOOK_OVER=0
# The web UI starts the engine through match-engine-hold.sh: ME_UI_ID is the id of
# the UI container that owns the run (empty on the command line), ME_JOINED the
# container that was connected to the scan's network, ME_STATE and ME_WHY the
# outcome of me_prepare (local, none, unavailable, unsupported, or empty).
ME_UI_ID=""; ME_JOINED=""; ME_STATE=""; ME_WHY=""
# ME_INTERNAL=1 makes the network internal (no way out). The web UI sets it when its own container joins:
# Docker gives the published ports to the first network by name, and "bomlens-match-..." comes before
# "bridge", so a normal network would cut the connections of the running page. An internal one never does.
ME_INTERNAL=""
# Set by the web UI at its start: the id of the container whose own leftovers a sweep may remove.
ME_SWEEP_OWN=""
ME_ADDRESS="http://match-engine:5443/scan/direct"
ME_INDEX_DIR="/vendored-in/match-index"

# BOMLENS_MATCH_ENGINE: empty (automatic) or off.
me_validate_setting() {
    case "${BOMLENS_MATCH_ENGINE:-}" in
        ''|off) return 0 ;;
    esac
    log_error "BOMLENS_MATCH_ENGINE=$BOMLENS_MATCH_ENGINE is not a valid value."
    echo "        Leave it unset to use an installed match database, or set it to off to never start the local engine." >&2
    return 1
}

_me_docker() { _md_docker "$@"; }

_me_host() { hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown; }

# Labels that the leftover check reads: who owns this engine and where the scan runs.
_me_labels() {
    printf '%s\n' --label "$MD_LBL.kind=scan" --label "$MD_LBL.run=$ME_RUN_ID" --label "$MD_LBL.owner=$$" \
        --label "$MD_LBL.host=$(_me_host)" --label "$MD_LBL.scanner=$ME_SCAN_NAME"
    # A UI run belongs to the UI container, not to a process id that means nothing outside it.
    [ -z "$ME_UI_ID" ] || printf '%s\n' --label "$MD_LBL.ui=$ME_UI_ID"
}

# _me_ask <seconds>: the scanner image asks the engine from inside the network.
_me_ask() {
    _md_steps_args
    _me_docker run --rm --network "$ME_NET" --read-only --tmpfs /tmp:rw,size=16m --cap-drop ALL --security-opt no-new-privileges \
        --label "$MD_LBL.kind=scan" --label "$MD_LBL.run=$ME_RUN_ID" -e HOME=/tmp -e TMPDIR=/tmp --user 10001:10001 \
        ${MD_STEPS_V[@]+"${MD_STEPS_V[@]}"} --entrypoint sh "$MD_SCANNER" "$MD_STEPS_C" ask "$ME_ADDRESS" "$1" >/dev/null 2>"$MD_TMP/ask.err" || {
        ME_ENG_ERR="$(tail -n 1 "$MD_TMP/ask.err" 2>/dev/null)"; return 1; }
    return 0
}

# Removes this run's engine and network, and the empty volumes Docker made for
# it: one left behind would stop a later install. Safe to call more than once.
me_cleanup() {
    local c v
    if [ -n "$ME_RUN_ID" ]; then
        for c in $(_me_docker ps -aq --filter "label=$MD_LBL.run=$ME_RUN_ID" 2>/dev/null); do
            _me_docker rm -f "$c" >/dev/null 2>&1 || true
        done
        # The UI container leaves the network first: a network with a member cannot be removed.
        if [ -n "$ME_JOINED" ] && [ -n "$ME_NET" ]; then _me_docker network disconnect -f "$ME_NET" "$ME_JOINED" >/dev/null 2>&1 || true; fi
        ME_JOINED=""
        [ -z "$ME_NET" ] || _me_docker network rm "$ME_NET" >/dev/null 2>&1 || true
        for v in $ME_VOLS; do _md_drop_recreated "$v" || true; done
        ME_RUN_ID=""; ME_NET=""; ME_ENG=""; ME_VOLS=""
    fi
    [ -z "${MD_TMP:-}" ] || rm -rf "$MD_TMP"
    MD_TMP=""
    return 0
}

# True when a process is alive, whoever owns it.
_me_alive() { kill -0 "$1" 2>/dev/null || ps -p "$1" >/dev/null 2>&1; }

# Removes the engine and network of a scan that was killed: the owner process
# is gone and its scan container is not running. Another machine's, or one
# that cannot be read, stays.
_me_sweep() {
    local n pid host sc run c ui st
    for n in $(_me_docker network ls --filter "label=$MD_LBL.kind=scan" --format '{{.Name}}' 2>/dev/null); do
        # A web UI run: removed only when its UI container is gone or stopped, from here or from a later UI.
        ui="$(_me_docker network inspect -f "{{index .Labels \"$MD_LBL.ui\"}}" "$n" 2>/dev/null)" || continue
        if [ -n "$ui" ]; then
            run="$(_me_docker network inspect -f "{{index .Labels \"$MD_LBL.run\"}}" "$n" 2>/dev/null)" || continue
            [ -n "$run" ] && [ "$run" != "$ME_RUN_ID" ] || continue
            st="$(_me_docker inspect -f '{{.State.Running}}' "$ui" 2>&1)" || true
            st="$(printf '%s' "$st" | tr '[:upper:]' '[:lower:]')"
            if [ -n "$ME_SWEEP_OWN" ] && [ "$ui" = "$ME_SWEEP_OWN" ]; then
                :   # the caller is that container, at its start: what it left is its own
            else
                # Only "not there" or "stopped" count. Any other answer (no such file, no such host, a timeout) is unknown.
                case "$st" in
                    false|*"no such object"*|*"no such container"*) ;;   # the wording differs between Docker versions
                    *) continue ;;
                esac
            fi
            for c in $(_me_docker ps -aq --filter "label=$MD_LBL.run=$run" 2>/dev/null); do
                _me_docker rm -f "$c" >/dev/null 2>&1
            done
            # A running container that still belongs to the network (its own earlier run) leaves it first.
            _me_docker network disconnect -f "$n" "$ui" >/dev/null 2>&1 || true
            _me_docker network rm "$n" >/dev/null 2>&1
            continue
        fi
        pid="$(_me_docker network inspect -f "{{index .Labels \"$MD_LBL.owner\"}}" "$n" 2>/dev/null)" || continue
        host="$(_me_docker network inspect -f "{{index .Labels \"$MD_LBL.host\"}}" "$n" 2>/dev/null)" || continue
        sc="$(_me_docker network inspect -f "{{index .Labels \"$MD_LBL.scanner\"}}" "$n" 2>/dev/null)" || continue
        run="$(_me_docker network inspect -f "{{index .Labels \"$MD_LBL.run\"}}" "$n" 2>/dev/null)" || continue
        case "$pid" in ''|*[!0-9]*) continue ;; esac
        [ -n "$run" ] && [ "$run" != "$ME_RUN_ID" ] || continue
        [ "$host" = "$(_me_host)" ] || continue
        if _me_alive "$pid"; then continue; fi
        if [ -n "$sc" ] && [ "$(_me_docker inspect -f '{{.State.Running}}' "$sc" 2>/dev/null)" = true ]; then continue; fi
        for c in $(_me_docker ps -aq --filter "label=$MD_LBL.run=$run" 2>/dev/null); do
            _me_docker rm -f "$c" >/dev/null 2>&1
        done
        _me_docker network rm "$n" >/dev/null 2>&1
    done
    return 0
}

# Picks the database and index volumes from MD_INST: the full edition before
# the file edition, the newest version, and an index of the same version.
_me_choose() {
    local k e v vol rank best_rank=0 best_ver=""
    ME_DB_VOL=""; ME_DB_ED=""; ME_DB_VER=""; ME_IDX_VOL=""
    while read -r k e v _ vol; do
        [ "$k" = db ] || continue
        case "$e" in full) rank=2 ;; file) rank=1 ;; *) continue ;; esac
        if [ "$rank" -gt "$best_rank" ] || { [ "$rank" -eq "$best_rank" ] && _md_ver_gt "$v" "$best_ver"; }; then
            best_rank="$rank"; best_ver="$v"; ME_DB_VOL="$vol"; ME_DB_ED="$e"; ME_DB_VER="$v"
        fi
    done <<EOF
$MD_INST
EOF
    [ -n "$ME_DB_VOL" ] || return 1
    while read -r k e v _ vol; do
        [ "$k" = index ] && [ "$v" = "$ME_DB_VER" ] && ME_IDX_VOL="$vol"
    done <<EOF
$MD_INST
EOF
    return 0
}

# Starts the engine on the chosen volumes. Returns 0 when it answered, 1 when
# not, and 2 when the database volume was gone (Docker made an empty one).
_me_start() {
    local i=0 st="" l secs="${BOMLENS_MATCH_READY_SECS:-60}" mounts=() lab=()
    case "$secs" in ''|*[!0-9]*) secs=60 ;; esac
    secs=$((10#$secs))
    [ "$secs" -ge 5 ] || secs=5
    while IFS= read -r l; do lab+=("$l"); done <<EOF
$(_me_labels)
EOF
    [ -z "$ME_IDX_VOL" ] || mounts=(-v "$ME_IDX_VOL":/match-index:ro)
    ME_ENG_ERR=""; ME_VOLS="$ME_DB_VOL $ME_IDX_VOL"
    _me_docker run -d --name "$ME_ENG" "${lab[@]}" --network "$ME_NET" --network-alias match-engine --read-only --tmpfs /tmp:rw,size=64m \
        --cap-drop ALL --security-opt no-new-privileges -v "$ME_DB_VOL":/var/lib/ldb:ro ${mounts[@]+"${mounts[@]}"} "$MD_ENGINE" >/dev/null 2>"$MD_TMP/eng.err" \
        || { ME_ENG_ERR="$(tail -n 1 "$MD_TMP/eng.err")"; return 1; }
    while [ "$i" -lt $((secs / 5)) ]; do
        _me_ask 5 && return 0
        st="$(_me_docker inspect -f '{{.State.Status}}' "$ME_ENG" 2>/dev/null)"
        [ "$st" = running ] || break
        i=$((i + 1))
    done
    if [ "$st" != running ]; then
        ME_ENG_ERR="$(_me_docker logs --tail 2 "$ME_ENG" 2>&1 | tail -n 1)"
        # The database volume now has no labels: it was removed and Docker made an empty one.
        if [ -z "$(_md_vlabel "$ME_DB_VOL" kind)" ] && _me_docker volume inspect "$ME_DB_VOL" >/dev/null 2>&1; then return 2; fi
    fi
    return 1
}

# The scan container asks the local engine, and no key goes to it.
_me_take_over() {
    ME_GIVEN_URL="${SCANOSS_API_URL:-}"; ME_GIVEN_SNIPPETS="${SCANOSS_SNIPPETS:-}"; ME_TOOK_OVER=1
    SCANOSS_API_URL="$ME_ADDRESS"
    unset SCANOSS_API_KEY
}

# Before bomlens.sh starts itself again with exec, which runs no trap and keeps
# the process id: removes the engine and puts the user's settings back.
me_reset() {
    me_cleanup || true
    if [ "$ME_TOOK_OVER" = 1 ]; then SCANOSS_API_URL="$ME_GIVEN_URL"; SCANOSS_SNIPPETS="$ME_GIVEN_SNIPPETS"; fi
    ME_TOOK_OVER=0; ME_FLAGS=""
}

# Say why the engine is not used, and make the scan container record that the
# identification was not done (not an empty result).
_me_unavailable() { # <why>
    echo "[vendored] WARN: the local match engine is not available ($1); vendored identification will not be done in this scan." >&2
    ME_STATE=unavailable; ME_WHY="$1"
    ME_FLAGS=" -e BOMLENS_MATCH_SOURCE=local -e BOMLENS_MATCH_UNAVAILABLE=1"
    # The address of the engine that is not there, not an empty one: a scanner image that
    # does not know the variables above would send the fingerprints to the public service.
    _me_take_over
    me_cleanup
    return 0
}

# me_prepare <scanner image>: decides where --identify-vendored sends the
# fingerprints and, for the local engine, starts it. Sets ME_FLAGS (words for
# the scan container's docker run; empty when nothing changes), and for the
# local engine also SCANOSS_API_URL and SCANOSS_SNIPPETS. Never fails the scan.
me_prepare() {
    local attempt rc idx_ver="" drop_snippets="" mtu k e v vol opt=() ui_label=()
    ME_FLAGS=""; ME_STATE=""; ME_WHY=""
    [ "${IDENTIFY_VENDORED:-false}" = "true" ] || return 0
    # An address wins, whether or not it works; then a key (the commercial service).
    [ -z "${SCANOSS_API_URL:-}" ] || return 0
    [ -z "${SCANOSS_API_KEY:-}" ] || return 0
    [ "${BOMLENS_MATCH_ENGINE:-}" != off ] || return 0

    MD_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    MD_STEPS="$MD_LIB_DIR/match-db-steps.sh"
    MD_SCANNER="$1"
    MD_ENGINE="${BOMLENS_MATCH_ENGINE_IMAGE:-ghcr.io/sktelecom/bomlens-match-engine:$MATCH_ENGINE_IMAGE_TAG}"
    # From here on nothing may end without an address: an empty one is the public service.
    if [ ! -f "$MD_STEPS" ]; then _me_unavailable "docker/lib/match-db-steps.sh is missing from this installation"; return 0; fi
    case "$MD_ENGINE$MD_SCANNER" in *[[:space:]]*) _me_unavailable "an image name contains a space"; return 0 ;; esac
    if ! _md_runtime_problem; then
        # Docker that does not answer now may hold a database; Podman and rootless Docker never do.
        case "$MD_RT_WHY" in "Cannot reach"*) _me_unavailable "$MD_RT_WHY"; return 0 ;; esac
        ME_STATE=unsupported; ME_WHY="$MD_RT_WHY"
        echo "[vendored] The local match engine is not used: $MD_RT_WHY" >&2
        return 0
    fi
    MD_TMP="$(mktemp -d "${TMPDIR:-/tmp}/bomlens-match.XXXXXX")" || { MD_TMP=""; _me_unavailable "no temporary folder could be made"; return 0; }
    ME_RUN_ID="$(date +%s)-$$-$RANDOM"
    ME_SCAN_NAME="bomlens-scan-$$-$RANDOM"
    ME_NET="bomlens-match-$ME_RUN_ID"; ME_ENG="bomlens-match-engine-$ME_RUN_ID"
    # Several UI scans can run at once and the UI container joins each network: the unique name is the address.
    if [ -n "$ME_UI_ID" ]; then ME_ADDRESS="http://$ME_ENG:5443/scan/direct"; ui_label=(--label "$MD_LBL.ui=$ME_UI_ID"); fi

    _me_sweep
    if ! _md_scan_installed; then
        _me_unavailable "the installed database could not be read"; return 0
    fi
    if ! _me_choose; then
        me_cleanup
        ME_STATE=none
        echo "[vendored] No local match database is installed; install it with: bomlens.sh --install-match-db (or set SCANOSS_API_URL)." >&2
        return 0
    fi
    if ! _md_ensure_image "$MD_ENGINE" >"$MD_TMP/pull.out" 2>&1; then
        _me_unavailable "the engine image $MD_ENGINE is missing and could not be pulled"; return 0
    fi
    # Docker's own bridge may have a smaller packet size set (VPN and cloud hosts); a new network does not take it over.
    mtu="$(_me_docker network inspect -f '{{index .Options "com.docker.network.driver.mtu"}}' bridge 2>/dev/null)" || mtu=""
    case "$mtu" in ''|1500|*[!0-9]*) ;; *) opt=(-o "com.docker.network.driver.mtu=$mtu") ;; esac
    if ! _me_docker network create ${ME_INTERNAL:+--internal} ${opt[@]+"${opt[@]}"} --label "$MD_LBL.kind=scan" --label "$MD_LBL.run=$ME_RUN_ID" --label "$MD_LBL.owner=$$" \
            --label "$MD_LBL.host=$(_me_host)" --label "$MD_LBL.scanner=$ME_SCAN_NAME" ${ui_label[@]+"${ui_label[@]}"} "$ME_NET" >/dev/null 2>&1; then
        _me_unavailable "Docker could not create a network"; return 0
    fi
    for attempt in 1 2; do
        rc=0; _me_start || rc=$?
        [ "$rc" -ne 0 ] || break
        _me_docker rm -f "$ME_ENG" >/dev/null 2>&1
        if [ "$rc" -eq 2 ] && [ "$attempt" -eq 1 ]; then
            # Removed between the choice and the start (an install or remove): clear Docker's empty copy, choose again.
            for v in $ME_VOLS; do _md_drop_recreated "$v" || true; done
            if _md_scan_installed && _me_choose; then continue; fi
        fi
        _me_unavailable "${ME_ENG_ERR:-the engine did not answer}"; return 0
    done
    # The line index volume is checked after the start: the engine holds it, so it
    # stays. An empty one that Docker made goes in me_cleanup, after the engine.
    if [ -n "$ME_IDX_VOL" ] && [ -z "$(_md_vlabel "$ME_IDX_VOL" kind)" ]; then
        ME_IDX_VOL=""
        echo "[vendored] The line index was removed while the scan started; versions are as the engine gives them." >&2
    fi

    echo "[INFO] Vendored identification: local match engine on the $ME_DB_ED database $ME_DB_VER (no data leaves this machine)."
    if [ -n "${SCANOSS_VERSION_INDEX:-}" ]; then
        echo "[vendored] Using the line index given in SCANOSS_VERSION_INDEX." >&2
    elif [ -n "$ME_IDX_VOL" ]; then
        ME_FLAGS="$ME_FLAGS -v $(printf '%q' "$ME_IDX_VOL"):$ME_INDEX_DIR:ro -e SCANOSS_VERSION_INDEX=$ME_INDEX_DIR/versions.sqlite3"
    else
        while read -r k e v _ vol; do [ "$k" = index ] && idx_ver="$v"; done <<EOF
$MD_INST
EOF
        if [ -n "$idx_ver" ]; then
            echo "[vendored] The installed line index is version $idx_ver, not $ME_DB_VER; it is not used, so versions are as the engine gives them." >&2
        else
            echo "[vendored] No line index is installed (--install-match-db installs it); versions are as the engine gives them." >&2
        fi
    fi
    if [ "$ME_DB_ED" = file ] && [ "${SCANOSS_SNIPPETS:-}" = "true" ]; then
        echo "[vendored] The file edition of the database has no partial-match data, so SCANOSS_SNIPPETS does not apply; whole files only." >&2
        drop_snippets=1
    fi
    _me_take_over
    [ -z "$drop_snippets" ] || SCANOSS_SNIPPETS=""
    ME_FLAGS=" --network $(printf '%q' "$ME_NET") -e BOMLENS_MATCH_SOURCE=local$ME_FLAGS"
    ME_STATE=local
    return 0
}
