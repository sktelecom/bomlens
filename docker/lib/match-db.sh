#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# match-db.sh: host side of --install-match-db and --remove-match-db. Sourced by
# scripts/bomlens.sh, which provides log_warn, log_error, hostpath, DOCKER_ENV,
# POSTPROCESS_IMAGE and REPO_DIR. The steps that run inside containers are in
# match-db-steps.sh. Functions only; nothing runs when this file is sourced.
# Written for bash 3.2 (macOS) and Git Bash: nothing newer than bash 3 syntax.

# ---- Constants to review before the first release -----------------------------
# The repository that publishes the match database bundles, and the signature
# identity derived from it. The repository name is not decided yet; change the
# name here and the identity follows.
MATCH_DB_DATA_REPO="sktelecom/bomlens-match-data"
MATCH_DB_OIDC_ISSUER="https://token.actions.githubusercontent.com"
# Engine image tag that goes with this BomLens version.
MATCH_ENGINE_IMAGE_TAG="1.0.0"
# The line index is installed with the database unless --no-match-index is given.
MATCH_DB_INDEX_DEFAULT="true"
# Sizes assumed for the line index (unpacked, and its archive while staged) when a download is checked for space
# before they are known. The real 2027.01 index is 8.65 GB unpacked in a 1.23 GB archive.
MATCH_DB_INDEX_ESTIMATE_BYTES=9000000000
MATCH_DB_INDEX_ARCHIVE_ESTIMATE_BYTES=1300000000
# ---------------------------------------------------------------------------------
MATCH_DB_ENGINE_FAMILY="ldb-4.1"
# Free space kept on top of the unpacked size (probe, logs, rounding).
MATCH_DB_SLACK_BYTES=1073741824

MATCH_DB_ACTION=""
MATCH_DB_INDEX="$MATCH_DB_INDEX_DEFAULT"
MATCH_DB_FROM=()

MD_LBL="com.sktelecom.bomlens.match"
MD_LOCK="bomlens-match-install"
MD_RUN_ID=""; MD_TMP=""; MD_STAGE_VOL=""; MD_NEW_VOL=""; MD_NEW_READY=0; MD_NET=""; MD_SEQ=0
MD_STEPS_V=(); MD_STEPS_C=/match-db-steps.sh
MD_INDEX_EXTRA=0; MD_SOURCES_PLAN=""
MD_RT_WHY=""; MD_RT_NEXT=""; MD_OUT=""; MD_CAUSE=""; MD_INST=""; MD_SOURCES=""; MD_SCANNER=""; MD_ENGINE=""; MD_STEPS=""; MD_IDENTITY_RE=""

match_db_no_index() { MATCH_DB_INDEX="false"; }

# ---- Arguments -----------------------------------------------------------------

_md_fail() { # <cause> [next step]
    log_error "$1"
    [ -z "${2:-}" ] || echo "        $2" >&2
}

# match_db_prescan <all arguments>: run before the option loop when an install
# or remove option is present. Any mix of install, remove and other options is
# an error, and so is a value that cannot be a folder.
match_db_prescan() {
    local install=0 remove=0 index=0 from=0 other="" help=0 path
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --install-match-db) install=1 ;;
            --remove-match-db) remove=1 ;;
            --no-match-index) index=1 ;;
            --match-db-from)
                from=1
                if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                    _md_fail "--match-db-from needs a folder." "Example: --install-match-db --match-db-from /path/to/bundle"; return 1
                fi
                case "$2" in --*)
                    _md_fail "--match-db-from needs a folder, but the next word is the option $2." "Example: --install-match-db --match-db-from /path/to/bundle"; return 1 ;;
                esac
                path="$2"
                if command -v cygpath >/dev/null 2>&1; then path="$(cygpath -u -- "$path" 2>/dev/null || printf '%s' "$path")"; fi
                [ -d "$path" ] || { _md_fail "--match-db-from: not a folder: $2" "Give the folder that holds SHA256SUMS, or a folder with file, full or index subfolders."; return 1; }
                shift ;;
            --help) help=1 ;;
            *) other="${other:+$other }$1" ;;
        esac
        shift
    done
    [ "$help" -eq 0 ] || [ -n "$other" ] || return 0
    if [ "$install" -eq 1 ] && [ "$remove" -eq 1 ]; then
        _md_fail "--install-match-db and --remove-match-db cannot be used together." "Run them one after the other."; return 1
    fi
    if [ "$install" -eq 0 ] && [ "$remove" -eq 0 ]; then
        _md_fail "--no-match-index and --match-db-from work only with --install-match-db." "Add --install-match-db."; return 1
    fi
    if [ "$remove" -eq 1 ] && { [ "$index" -eq 1 ] || [ "$from" -eq 1 ]; }; then
        _md_fail "--no-match-index and --match-db-from work only with --install-match-db." "Remove takes no other option."; return 1
    fi
    if [ -n "$other" ]; then
        _md_fail "--install-match-db and --remove-match-db cannot be combined with scan or UI options (found: ${other%% *})." "Run the install or remove command on its own, then the scan."; return 1
    fi
    return 0
}

# ---- Docker helpers --------------------------------------------------------------

# Where the steps script comes from: a mount of the host's copy (the command
# line), or, with MD_STEPS_IN_IMAGE set, the copy inside the scanner image (the
# web UI's container has no host path of its own). Sets MD_STEPS_V and MD_STEPS_C.
_md_steps_args() {
    if [ -n "${MD_STEPS_IN_IMAGE:-}" ]; then
        MD_STEPS_V=(); MD_STEPS_C=/usr/local/lib/sbom/match-db-steps.sh
    else
        MD_STEPS_V=(-v "$(hostpath "$MD_STEPS")":/match-db-steps.sh:ro); MD_STEPS_C=/match-db-steps.sh
    fi
}

# fd 7 carries the lock (see _md_locked); a docker client must not inherit it.
_md_docker() { "${DOCKER_ENV[@]}" docker "$@" 7>&-; }

_md_env_proxy_args() {
    local v
    for v in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; do
        [ -z "${!v:-}" ] || printf '%s\n' "-e" "$v"
    done
}

# Sets MD_RT_WHY and MD_RT_NEXT and returns 1 when the local match engine cannot
# run on this Docker (not installed, not answering, Podman, rootless).
_md_runtime_problem() {
    MD_RT_WHY=""; MD_RT_NEXT=""
    command -v docker >/dev/null 2>&1 || { MD_RT_WHY="Docker is not installed, or not on PATH."; MD_RT_NEXT="Install Docker Desktop, Colima or docker-ce, then run this again."; return 1; }
    local sec rc=0 ver
    sec="$(_md_docker info --format '{{json .SecurityOptions}}' 2>/dev/null)" || rc=$?
    if [ "$rc" -ne 0 ] && ! _md_docker info >/dev/null 2>&1; then
        MD_RT_WHY="Cannot reach the Docker engine."; MD_RT_NEXT="Start Docker, wait until it is ready (docker info), then run this again."; return 1
    fi
    ver="$(_md_docker --version 2>&1 || true)"
    case "$ver" in *[Pp]odman*)
        MD_RT_WHY="The local match engine does not support Podman."; MD_RT_NEXT="Use Docker Desktop, Colima or docker-ce in its default (rootful) mode."; return 1 ;;
    esac
    if [ "$rc" -eq 0 ]; then
        case "$sec" in *rootless*)
            MD_RT_WHY="The local match engine does not support rootless Docker."; MD_RT_NEXT="Use Docker Desktop, Colima or docker-ce in its default (rootful) mode."; return 1 ;;
        esac
    elif [ "$(_md_docker info --format '{{.Host.Security.Rootless}}' 2>/dev/null || true)" = true ]; then
        MD_RT_WHY="The local match engine does not support rootless container engines."; MD_RT_NEXT="Use Docker Desktop, Colima or docker-ce in its default (rootful) mode."; return 1
    fi
    return 0
}

_md_check_runtime() {
    _md_runtime_problem || { _md_fail "$MD_RT_WHY" "$MD_RT_NEXT"; return 1; }
    return 0
}

# The match engine image of a version may not be published yet; the registry then answers "denied".
_md_pull_hint() {
    case "$1" in
        ghcr.io/sktelecom/bomlens-match-engine:*)
            printf '%s' "This image may not be published yet: see https://sktelecom.github.io/bomlens/guides/identify-vendored/. Otherwise: " ;;
    esac
}

# _md_ensure_image <image>: SBOM_PULL as for the other images (missing, always, never).
_md_ensure_image() {
    local img="$1"
    case "${SBOM_PULL:-missing}" in
        never)
            _md_docker image inspect "$img" >/dev/null 2>&1 \
                || { _md_fail "Image not found and SBOM_PULL=never (no network is touched): $img" "Pull it once first: docker pull $img"; return 1; } ;;
        always)
            echo "[INFO] Pulling $img (SBOM_PULL=always)..."
            _md_docker pull "$img" >/dev/null || { _md_fail "Failed to pull $img." "$(_md_pull_hint "$img")Check the image name, the network and the registry sign-in, then run this again."; return 1; } ;;
        *)
            if ! _md_docker image inspect "$img" >/dev/null 2>&1; then
                echo "[INFO] Downloading $img (first use)..."
                _md_docker pull "$img" >/dev/null || { _md_fail "Failed to pull $img." "$(_md_pull_hint "$img")Check the network and the registry sign-in, or set BOMLENS_MATCH_ENGINE_IMAGE / SBOM_SCANNER_IMAGE to an image you have."; return 1; }
            fi ;;
    esac
}

# Seconds since 1970 for an RFC 3339 UTC time such as 2027-01-01T11:00:50.123456789Z.
_md_epoch() {
    local s="${1%%.*}" y m d H M S era yoe doy doe
    s="${s%Z}"
    y=$((10#${s:0:4})); m=$((10#${s:5:2})); d=$((10#${s:8:2}))
    H=$((10#${s:11:2})); M=$((10#${s:14:2})); S=$((10#${s:17:2}))
    [ "$m" -gt 2 ] || y=$((y - 1))
    era=$((y / 400)); yoe=$((y - era * 400))
    if [ "$m" -gt 2 ]; then doy=$(((153 * (m - 3) + 2) / 5 + d - 1)); else doy=$(((153 * (m + 9) + 2) / 5 + d - 1)); fi
    doe=$((yoe * 365 + yoe / 4 - yoe / 100 + doy))
    echo $(((era * 146097 + doe - 719468) * 86400 + H * 3600 + M * 60 + S))
}

# ---- The lock --------------------------------------------------------------------

# Clears what an earlier command left under the lock's name; returns 1 when the
# lock is really held by someone else. A container still in state "created" is
# removed only when it is older than a minute.
_md_lock_precheck() {
    local i=0 st id created age
    while [ "$i" -lt 8 ]; do
        st="$(_md_docker inspect -f '{{.State.Status}}|{{.Created}}|{{.Id}}' "$MD_LOCK" 2>/dev/null)" || return 0
        # Removed by id: by now the name may belong to the lock of another command.
        id="${st##*|}"; st="${st%|*}"
        case "${st%%|*}" in
            created)
                created="${st#*|}"; age=$(( $(date +%s) - $(_md_epoch "$created") ))
                if [ "$age" -ge 60 ]; then _md_docker rm -f "$id" >/dev/null 2>&1; else i=8; fi ;;
            running|paused|restarting) ;;
            *) _md_docker rm -f "$id" >/dev/null 2>&1 ;;
        esac
        i=$((i + 1)); sleep 0.5
    done
    _md_docker inspect "$MD_LOCK" >/dev/null 2>&1 || return 0
    _md_fail "Another --install-match-db or --remove-match-db is running (container $MD_LOCK)." \
        "Wait until it finishes and run this again. If none is running, remove the container: docker rm -f $MD_LOCK"
    return 1
}

# True once the lock container is running and carries this command's id.
_md_lock_wait() {
    local i=0 out
    while [ "$i" -lt 150 ]; do
        out="$(_md_docker inspect -f "{{.State.Running}} {{index .Config.Labels \"$MD_LBL.lock\"}}" "$MD_LOCK" 2>/dev/null)" || out=""
        case "$out" in
            "true $MD_RUN_ID") return 0 ;;
            "false $MD_RUN_ID") ;;      # ours, not started yet
            "true "*|"false "*)
                _md_fail "Another --install-match-db or --remove-match-db is running (container $MD_LOCK)." \
                    "Wait until it finishes and run this again."; return 1 ;;
        esac
        if [ -z "$out" ] && grep -qiE 'conflict|already in use|error response|unable to find|no such image|docker:' "$MD_TMP/lock.err" 2>/dev/null; then
            _md_fail "Could not start the lock container: $(tail -n 1 "$MD_TMP/lock.err")" "Check the scanner image ($MD_SCANNER) and Docker, then run this again."; return 1
        fi
        i=$((i + 1)); sleep 0.2
    done
    _md_fail "The lock container did not start in 30 seconds." "Check Docker, then run this again."
    return 1
}

# Asked before each step that deletes or finishes something: without the lock
# (its container was removed) another command may be working on the same volumes.
_md_lock_held() {
    [ "$(_md_docker inspect -f "{{.State.Running}} {{index .Config.Labels \"$MD_LBL.lock\"}}" "$MD_LOCK" 2>/dev/null)" = "true $MD_RUN_ID" ] && return 0
    _md_fail "The lock container $MD_LOCK is gone, so this command stops." "Run it again."
    return 1
}

# _md_locked <function> [args]: runs the function while the lock container is
# alive. The function runs on the left of a pipe that feeds `cat` in the
# container; the container ends when the left side ends, even after kill -9.
_md_locked() {
    local rc
    _md_lock_precheck || return 1
    : > "$MD_TMP/lock.err"
    exec 8>&1
    {
        exec 7>&1 1>&8 8>&-
        _md_lock_wait || exit 1
        trap '_md_cleanup' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        "$@"
        exit $?
    } | _md_docker run -i --rm --name "$MD_LOCK" --label "$MD_LBL.lock=$MD_RUN_ID" --network none --read-only \
            --cap-drop ALL --security-opt no-new-privileges --user 10001:10001 --entrypoint cat "$MD_SCANNER" \
            2>"$MD_TMP/lock.err" >/dev/null 8>&-
    rc="${PIPESTATUS[0]}"
    exec 8>&-
    return "$rc"
}

# ---- Cleanup and recovery --------------------------------------------------------

_md_rm_by_label() { # <label=value>
    local c
    for c in $(_md_docker ps -aq --filter "label=$1" 2>/dev/null); do _md_docker rm -f "$c" >/dev/null 2>&1; done
}

# What this run made. Safe to call more than once.
_md_cleanup() {
    [ -n "$MD_RUN_ID" ] || return 0
    _md_rm_by_label "$MD_LBL.run=$MD_RUN_ID"
    [ -z "$MD_NET" ] || _md_docker network rm "$MD_NET" >/dev/null 2>&1
    [ -z "$MD_STAGE_VOL" ] || _md_docker volume rm -f "$MD_STAGE_VOL" >/dev/null 2>&1
    if [ -n "$MD_NEW_VOL" ] && [ "$MD_NEW_READY" -ne 1 ] && [ "$(_md_vlabel "$MD_NEW_VOL" run)" = "$MD_RUN_ID" ]; then _md_docker volume rm -f "$MD_NEW_VOL" >/dev/null 2>&1; fi
    return 0
}

# Names of the volumes of one kind; fails when Docker cannot list them.
_md_vols() { _md_docker volume ls -q --filter "label=$MD_LBL.kind=$1" 2>/dev/null; }

_md_vlabel() { _md_docker volume inspect -f "{{index .Labels \"$MD_LBL.$2\"}}" "$1" 2>/dev/null; }

# Prints the recorded bundle hash of a volume. Returns 1 when the volume was read
# and has no READY, and 2 when it could not be read (Docker or the disk failed),
# which says nothing about the volume: only 1 allows deleting it.
_md_ready_hash() {
    local out
    _md_steps_args
    out="$(_md_docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 10001:10001 \
        -v "$1":/v:ro ${MD_STEPS_V[@]+"${MD_STEPS_V[@]}"} --entrypoint sh "$MD_SCANNER" "$MD_STEPS_C" state /v 2>/dev/null)" || return 2
    case "$out" in
        READY=none) return 1 ;;
        READY=*) printf '%s' "${out#READY=}" ;;
        *) return 2 ;;
    esac
}

# A volume that was listed with our labels and now has none was made empty by
# Docker when a container asked for it. Only such an empty volume is removed.
_md_drop_recreated() { # <volume>
    local kind
    _md_steps_args
    _md_docker volume inspect "$1" >/dev/null 2>&1 || return 0
    kind="$(_md_vlabel "$1" kind)" || return 1
    [ -z "$kind" ] || return 1
    _md_docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 10001:10001 \
        -v "$1":/v:ro ${MD_STEPS_V[@]+"${MD_STEPS_V[@]}"} --entrypoint sh "$MD_SCANNER" "$MD_STEPS_C" empty /v 2>/dev/null \
        | grep -qx 'EMPTY=yes' || return 1
    _md_docker volume rm "$1" >/dev/null 2>&1
}

# MD_INST: one line per finished volume: "<kind> <edition> <version> <sha256> <volume>".
# Fails when a volume cannot be read.
_md_scan_installed() {
    local k v h ed ver rc vols
    MD_INST=""
    for k in db index; do
        vols="$(_md_vols "$k")" || { _md_fail "Docker could not list its volumes." "Check Docker, then run this again."; return 1; }
        for v in $vols; do
            rc=0; h="$(_md_ready_hash "$v")" || rc=$?
            if [ "$rc" -eq 2 ]; then
                _md_fail "Could not read the installed volume $v." "Check Docker and the free disk space, then run this again."; return 1
            fi
            # Removed between the listing and the read: the read made an empty volume of that name.
            [ "$rc" -eq 0 ] || { _md_drop_recreated "$v" || true; continue; }
            # An empty version would make this volume look like another version, which an install deletes.
            if ! ed="$(_md_vlabel "$v" edition)" || ! ver="$(_md_vlabel "$v" version)" || [ -z "$ed" ] || [ -z "$ver" ]; then
                _md_fail "Could not read the labels of the installed volume $v." "Check Docker, then run this again."; return 1
            fi
            MD_INST="$MD_INST$k $ed $ver $h $v
"
        done
    done
    return 0
}

# Removes what interrupted runs left: containers and networks of a dead run,
# staging volumes, and database volumes that never got READY. Under the lock.
_md_recover() {
    local c n v k rc gone=0
    for k in step probe; do
        for c in $(_md_docker ps -aq --filter "label=$MD_LBL.kind=$k" 2>/dev/null); do
            _md_docker rm -f "$c" >/dev/null 2>&1 && gone=1
        done
    done
    for n in $(_md_docker network ls -q --filter "label=$MD_LBL.kind=probe" 2>/dev/null); do
        _md_docker network rm "$n" >/dev/null 2>&1 && gone=1
    done
    for v in $(_md_docker volume ls -q --filter "label=$MD_LBL.kind=stage" 2>/dev/null); do
        _md_docker volume rm -f "$v" >/dev/null 2>&1 && gone=1
    done
    for k in db index; do
        for v in $(_md_vols "$k"); do
            rc=0; _md_ready_hash "$v" >/dev/null 2>&1 || rc=$?
            [ "$rc" -eq 1 ] || continue
            _md_lock_held || return 1
            _md_docker volume rm -f "$v" >/dev/null 2>&1 && gone=1
        done
    done
    [ "$gone" -eq 0 ] || echo "[INFO] Removed leftovers of an interrupted install."
    return 0
}

# ---- Container steps -------------------------------------------------------------

# _md_run <docker run arguments>: stdout in MD_OUT; on failure MD_CAUSE holds one line.
_md_run() {
    local rc=0 ef="$MD_TMP/err" l
    # Without --init the step ignores Ctrl-C, as the first process of a container
    # does; the variable passes the signal on to the running command as well.
    MD_OUT="$(_md_docker run --rm --init -e TINI_KILL_PROCESS_GROUP=1 --label "$MD_LBL.kind=step" --label "$MD_LBL.run=$MD_RUN_ID" "$@" 2>"$ef")" || rc=$?
    while IFS= read -r l; do
        case "$l" in "NOTE: "*) log_warn "${l#NOTE: }" ;; esac
    done < "$ef"
    if [ "$rc" -ne 0 ]; then
        MD_CAUSE="$(grep '^ERROR: ' "$ef" | tail -n 1 | sed 's/^ERROR: //')"
        [ -n "$MD_CAUSE" ] || MD_CAUSE="$(tail -n 1 "$ef")"
        [ -n "$MD_CAUSE" ] || MD_CAUSE="the container step failed (docker exit $rc)"
    fi
    return "$rc"
}

# _md_step <image> <user> [docker args] -- <script arguments>: runs the mounted
# script in a container with a read-only root, no capabilities and, unless
# MD_STEP_NET says otherwise, no network.
_md_step() {
    local img="$1" user="$2" extra=()
    shift 2
    while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do extra+=("$1"); shift; done
    shift
    _md_run --network "${MD_STEP_NET:-none}" --read-only --tmpfs /tmp:rw,size=64m --cap-drop ALL --security-opt no-new-privileges \
        -e HOME=/tmp -e TMPDIR=/tmp --user "$user" ${extra[@]+"${extra[@]}"} \
        -v "$(hostpath "$MD_STEPS")":/match-db-steps.sh:ro --entrypoint sh "$img" /match-db-steps.sh "$@"
}

# Gigabytes (10^9) with one decimal.
_md_gb() { local t=$((($1 * 10 + 500000000) / 1000000000)); echo "$((t / 10)).$((t % 10))"; }

# Is version $1 newer than $2? Compared part by part, as numbers when both are.
_md_ver_gt() {
    local a="$1" b="$2" x y
    while [ -n "$a$b" ]; do
        x="${a%%.*}"; y="${b%%.*}"
        case "$a" in *.*) a="${a#*.}" ;; *) a="" ;; esac
        case "$b" in *.*) b="${b#*.}" ;; *) b="" ;; esac
        case "$x$y" in
            *[!0-9]*) [ "$x" = "$y" ] || { [ "$x" \> "$y" ]; return; } ;;
            *) x="${x:-0}"; y="${y:-0}"; [ "$((10#$x))" -eq "$((10#$y))" ] || { [ "$((10#$x))" -gt "$((10#$y))" ]; return; } ;;
        esac
    done
    return 1
}

# ---- Install ---------------------------------------------------------------------

# MD_SOURCES: "<edition>|<folder>" per line. The edition is a guess from the
# unverified manifest; the verified manifest decides.
_md_resolve_sources() {
    local d abs sub ed found
    MD_SOURCES=""
    for d in "${MATCH_DB_FROM[@]}"; do
        if command -v cygpath >/dev/null 2>&1; then d="$(cygpath -u -- "$d" 2>/dev/null || printf '%s' "$d")"; fi
        abs="$(cd "$d" && pwd)" || { _md_fail "Cannot open $d"; return 1; }
        found=0
        if [ -f "$abs/SHA256SUMS" ]; then
            ed="$(sed -n 's/.*"edition"[[:space:]]*:[[:space:]]*"\([a-z]*\)".*/\1/p' "$abs/manifest.json" 2>/dev/null | head -n 1)"
            MD_SOURCES="$MD_SOURCES${ed:-unknown}|$abs
"; found=1
        else
            for sub in file full index; do
                [ -f "$abs/$sub/SHA256SUMS" ] || continue
                MD_SOURCES="$MD_SOURCES$sub|$abs/$sub
"; found=1
            done
        fi
        [ "$found" -eq 1 ] || { _md_fail "No bundle found in $d (no SHA256SUMS there or in a file, full or index subfolder)." "Give the folder that holds SHA256SUMS, or a folder with file, full or index subfolders."; return 1; }
    done
    case "$MD_SOURCES" in
        *"index|"*)
            if [ "$MATCH_DB_INDEX" != true ]; then
                MD_SOURCES="$(printf '%s' "$MD_SOURCES" | grep -v '^index|')
"
                echo "[INFO] Not installing the index bundle (--no-match-index)."
            fi ;;
        *)
            [ "$MATCH_DB_INDEX" != true ] || log_warn "No index bundle was given, so only the database is installed. Matches then carry the version the engine names; the line index would name the release a match comes from. Install it later with --install-match-db --match-db-from <folder with the index bundle>, or set SCANOSS_VERSION_INDEX to an index file." ;;
    esac
    case "$(printf '%s' "$MD_SOURCES" | tr -d '\n')" in '') _md_fail "Nothing to install: only an index bundle was given, and --no-match-index leaves it out." "Give the database bundle, or drop --no-match-index."; return 1 ;; esac
    return 0
}

_md_drop_stage() {
    [ -z "$MD_STAGE_VOL" ] || _md_docker volume rm -f "$MD_STAGE_VOL" >/dev/null 2>&1
    MD_STAGE_VOL=""
}

# Space-separated versions of the finished database volumes (from MD_INST).
_md_db_versions() {
    local k e v h vol out=""
    while read -r k e v h vol; do
        [ "$k" = db ] && out="$out $v"
    done <<EOF
$MD_INST
EOF
    printf '%s' "${out# }"
}

# Removes the other versions of the same kind (and edition); one a scan still
# uses is left for the next install or remove.
_md_prune_old() { # <kind> <edition> <version to keep>
    local k e v h vol
    [ -n "$3" ] || return 0
    _md_scan_installed || return 0
    _md_lock_held || return 0
    while read -r k e v h vol; do
        [ "$k" = "$1" ] || continue
        [ "$1" = index ] || [ "$e" = "$2" ] || continue
        [ "$v" != "$3" ] || continue
        if _md_docker volume rm "$vol" >/dev/null 2>&1; then
            echo "[INFO] Removed the older $k version $v."
        else
            log_warn "The older $k version $v ($vol) is in use; the next install or remove deletes it."
        fi
    done <<EOF
$MD_INST
EOF
    return 0
}

# Starts the engine on the new database in a private network and asks it about
# the files the manifest names.
_md_probe() { # <edition> <volume>
    local ed="$1" vol="$2" eng="bomlens-match-engine-$MD_RUN_ID" i=0 st=""
    MD_NET="bomlens-match-$MD_RUN_ID"
    _md_docker network create --internal --label "$MD_LBL.kind=probe" --label "$MD_LBL.run=$MD_RUN_ID" "$MD_NET" >/dev/null \
        || { _md_fail "Could not create a Docker network for the check."; return 1; }
    _md_docker run -d --name "$eng" --label "$MD_LBL.kind=probe" --label "$MD_LBL.run=$MD_RUN_ID" \
        --network "$MD_NET" --network-alias match-engine --read-only --tmpfs /tmp:rw,size=64m \
        --cap-drop ALL --security-opt no-new-privileges -v "$vol":/var/lib/ldb:ro "$MD_ENGINE" >/dev/null 2>"$MD_TMP/eng.err" \
        || { _md_fail "Could not start the engine: $(tail -n 1 "$MD_TMP/eng.err")" "The database was not installed."; return 1; }
    while [ "$i" -lt 3 ]; do
        st="$(_md_docker inspect -f '{{.State.Status}}' "$eng" 2>/dev/null)"
        [ "$st" = running ] || break
        i=$((i + 1)); sleep 0.3
    done
    if [ "$st" != running ]; then
        _md_fail "The engine does not start on the new database: $(_md_docker logs --tail 2 "$eng" 2>&1 | tail -n 1)" "The database was not installed."; return 1
    fi
    MD_STEP_NET="$MD_NET" _md_step "$MD_SCANNER" 10001:10001 -v "$MD_STAGE_VOL":/stage:ro -- probe /stage http://match-engine:5443/scan/direct "$ed" \
        || { _md_fail "The engine check failed: $MD_CAUSE" "The database was not installed."; return 1; }
    _md_docker rm -f "$eng" >/dev/null 2>&1
    _md_docker network rm "$MD_NET" >/dev/null 2>&1; MD_NET=""
    return 0
}

# Fills the staging volume. Download: asks first whether the latest bundle is
# already installed (only the list is fetched), then fetches everything.
# Returns 0 when staged, 2 when there is nothing to do.
_md_stage() { # <mode> <edition guess> <folder>
    local mode="$1" guess="$2" src="$3" a px=() tag sha kind=index
    if [ "$mode" = from ]; then
        echo "[INFO] Copying the bundle from $src ..."
        _md_step "$MD_SCANNER" 0:0 --cap-add DAC_READ_SEARCH -v "$(hostpath "$src")":/in:ro -v "$MD_STAGE_VOL":/stage -- copy /in /stage \
            || { _md_fail "Copying the bundle failed: $MD_CAUSE" "Check the folder and the free disk space, then run this again."; return 1; }
        return 0
    fi
    echo "[INFO] Looking for the latest $guess bundle on github.com/$MATCH_DB_DATA_REPO ..."
    while IFS= read -r a; do px+=("$a"); done < <(_md_env_proxy_args)
    # The only step with a network, and it mounts nothing but the script and the staging volume.
    _md_run --read-only --tmpfs /tmp:rw,size=64m --cap-drop ALL --security-opt no-new-privileges --user 0:0 -e HOME=/tmp \
        ${px[@]+"${px[@]}"} -v "$(hostpath "$MD_STEPS")":/match-db-steps.sh:ro -v "$MD_STAGE_VOL":/stage \
        --entrypoint sh "$MD_SCANNER" /match-db-steps.sh download "$MATCH_DB_DATA_REPO" "$guess" /stage list \
        || {
            if [ "$guess" = index ]; then
                case "$MD_CAUSE" in *"bundle is not part of release"*)
                    log_warn "The latest release has no index bundle, so only the database is installed. Matches then carry the version the engine names; the line index would name the release a match comes from."
                    _md_drop_stage; return 2 ;;
                esac
            fi
            _md_fail "$MD_CAUSE" "Without internet, download the bundle on another machine and use --match-db-from <folder>."; return 1
        }
    tag="$(printf '%s\n' "$MD_OUT" | sed -n 's/^TAG=//p' | head -n 1)"
    sha="$(printf '%s\n' "$MD_OUT" | sed -n 's/^LIST_SHA=//p' | head -n 1)"
    _md_scan_installed || return 1
    case "$MD_INST" in *" $sha "*)
        echo "[INFO] The latest $guess bundle ($tag) is already installed; nothing to do."; _md_drop_stage
        # An older version that was in use last time may be free now.
        [ "$guess" = index ] || kind=db
        _md_prune_old "$kind" "$guess" "$(printf '%s' "$MD_INST" | awk -v s="$sha" '$4 == s { print $3; exit }')"
        return 2 ;;
    esac
    echo "[INFO] Downloading release $tag (this can take a while) ..."
    _md_run --read-only --tmpfs /tmp:rw,size=64m --cap-drop ALL --security-opt no-new-privileges --user 0:0 -e HOME=/tmp \
        ${px[@]+"${px[@]}"} -v "$(hostpath "$MD_STEPS")":/match-db-steps.sh:ro -v "$MD_STAGE_VOL":/stage \
        --entrypoint sh "$MD_SCANNER" /match-db-steps.sh download "$MATCH_DB_DATA_REPO" "$guess" /stage \
        || { _md_fail "$MD_CAUSE" "Run this again, or download the bundle yourself and use --match-db-from <folder>."; return 1; }
    return 0
}

_md_install_one() { # <mode from|download> <edition guess> <folder>
    local mode="$1" guess="$2" src="$3" line ed="" ver="" bytes="" sha="" payload="" need free kind volname rc installed
    local k e v h vol same=0 differ=0 newer="" what
    MD_SEQ=$((MD_SEQ + 1))
    MD_STAGE_VOL="bomlens-match-stage-$MD_RUN_ID-$MD_SEQ"
    _md_docker volume create --label "$MD_LBL.kind=stage" --label "$MD_LBL.run=$MD_RUN_ID" "$MD_STAGE_VOL" >/dev/null \
        || { _md_fail "Could not create a Docker volume." "Check Docker and the free disk space of Docker's storage."; return 1; }
    rc=0; _md_stage "$mode" "$guess" "$src" || rc=$?
    if [ "$rc" -ne 0 ]; then [ "$rc" -eq 2 ] && return 0; return 1; fi

    echo "[INFO] Checking the signature and the files ..."
    _md_step "$MD_SCANNER" 10001:10001 -v "$MD_STAGE_VOL":/stage:ro -- verify /stage "$MATCH_DB_ENGINE_FAMILY" "$MD_IDENTITY_RE" "$MATCH_DB_OIDC_ISSUER" \
        || { _md_fail "The bundle was not accepted: $MD_CAUSE" "Nothing from this bundle was installed. Get it again from its source."; return 1; }
    while IFS= read -r line; do
        case "$line" in
            EDITION=*) ed="${line#EDITION=}" ;;
            VERSION=*) ver="${line#VERSION=}" ;;
            UNPACKED_BYTES=*) bytes="${line#UNPACKED_BYTES=}" ;;
            BUNDLE_SHA=*) sha="${line#BUNDLE_SHA=}" ;;
            PAYLOAD=*) payload="${line#PAYLOAD=}" ;;
        esac
    done <<EOF
$MD_OUT
EOF
    case "$ed" in file|full|index) ;; *) _md_fail "The verification step returned no edition."; return 1 ;; esac
    case "$ver" in ''|[!0-9A-Za-z]*|*[!0-9A-Za-z._-]*) _md_fail "The verification step returned a bad version."; return 1 ;; esac
    case "$bytes" in ''|*[!0-9]*) _md_fail "The verification step returned a bad size."; return 1 ;; esac
    case "$sha" in *[!0-9a-f]*|'') _md_fail "The verification step returned a bad hash."; return 1 ;; esac
    [ "${#sha}" -eq 64 ] || { _md_fail "The verification step returned a bad hash."; return 1; }
    case "$payload" in ''|*[!A-Za-z0-9._\ -]*) _md_fail "The verification step returned bad file names."; return 1 ;; esac
    if [ "$guess" != unknown ] && [ "$guess" != "$ed" ]; then
        _md_fail "The bundle's manifest says edition $ed, not $guess." "This bundle was not installed."; return 1
    fi
    kind=db; [ "$ed" != index ] || kind=index
    if [ "$kind" = index ] && [ "$MATCH_DB_INDEX" != true ]; then
        echo "[INFO] Not installing the index bundle (--no-match-index)."; _md_drop_stage; return 0
    fi

    _md_scan_installed || return 1
    if [ "$kind" = index ]; then
        installed="$(_md_db_versions)"
        case " $installed " in *" $ver "*) ;; *)
            _md_fail "The line index is version $ver, but the installed database is version ${installed:-none}." \
                "Install a database and an index of the same version together. The index was not installed."; return 1 ;;
        esac
    fi
    while read -r k e v h vol; do
        [ "$k" = "$kind" ] || continue
        [ "$kind" = index ] || [ "$e" = "$ed" ] || continue
        if [ "$v" = "$ver" ]; then
            if [ "$h" = "$sha" ]; then same=1; else differ=1; fi
        elif _md_ver_gt "$v" "$ver"; then
            newer="$v"
        fi
    done <<EOF
$MD_INST
EOF
    if [ "$same" -eq 1 ]; then
        echo "[INFO] $ed $ver is already installed from this bundle; nothing to do."; _md_drop_stage
        _md_prune_old "$kind" "$ed" "$ver"; return 0
    fi
    [ "$differ" -eq 0 ] || { _md_fail "Version $ver of the $ed edition is installed from a different bundle." "Run --remove-match-db first, then install this bundle."; return 1; }
    [ -z "$newer" ] || log_warn "Installing $ed $ver, which is older than the installed $newer; the older one replaces it."

    need=$((bytes + MATCH_DB_SLACK_BYTES))
    # Per step: what is on disk now (the staged archive is, and is not counted again) plus what is written. The
    # database step also makes room for the index that follows (its archive, staged later, and its unpacked
    # size), so the install does not stop half way; the index step then checks its own unpacked size again.
    [ "$kind" != db ] || need=$((need + MD_INDEX_EXTRA))
    _md_step "$MD_SCANNER" 10001:10001 -v "$MD_STAGE_VOL":/s:ro -- space /s \
        || { _md_fail "Could not measure the free space: $MD_CAUSE"; return 1; }
    free="$(printf '%s\n' "$MD_OUT" | sed -n 's/^FREE_BYTES=//p' | head -n 1)"
    case "$free" in
        ''|*[!0-9]*) log_warn "Could not measure the free space of Docker's storage; going on." ;;
        *) if [ "$free" -lt "$need" ]; then
               what="$ed $ver"; [ "$MD_INDEX_EXTRA" -eq 0 ] || [ "$kind" != db ] || what="the database and the line index"
               if printf '%s' "$MD_INST" | awk -v k="$kind" '$1 == k { f = 1 } END { exit !f }'; then
                   _md_fail "Not enough free space in Docker's storage for $what: $(_md_gb "$need") GB needed, $(_md_gb "$free") GB free. An update keeps the installed version until the new one works, so it needs room for both." \
                       "Run --remove-match-db first (it frees the installed version), then --install-match-db again, or free disk space. Nothing from this bundle was installed."
               else
                   _md_fail "Not enough free space in Docker's storage for $what: $(_md_gb "$need") GB needed, $(_md_gb "$free") GB free." \
                       "Free disk space, then run this again$([ "$kind" != db ] || [ "$MD_INDEX_EXTRA" -eq 0 ] || echo ', or add --no-match-index to leave out the line index'). Nothing from this bundle was installed."
               fi
               return 1
           fi ;;
    esac

    if [ "$kind" = db ]; then volname="bomlens-match-db-$ed-$ver"; else volname="bomlens-match-index-$ver"; fi
    # `docker volume create` accepts a name that exists, so an existing volume would be written over.
    if _md_docker volume inspect "$volname" >/dev/null 2>&1; then
        _md_fail "The volume $volname already exists and is not a finished install of BomLens." "Remove it if you do not need it (docker volume rm $volname), then run this again."; return 1
    fi
    _md_lock_held || return 1
    _md_docker volume create --label "$MD_LBL.run=$MD_RUN_ID" --label "$MD_LBL.kind=$kind" --label "$MD_LBL.edition=$ed" --label "$MD_LBL.version=$ver" "$volname" >/dev/null \
        || { _md_fail "Could not create the volume $volname."; return 1; }
    # Made by someone else since the check above: not ours to write to or delete.
    [ "$(_md_vlabel "$volname" run)" = "$MD_RUN_ID" ] || { _md_fail "The volume $volname was created by another program at the same moment." "Run this again."; return 1; }
    MD_NEW_VOL="$volname"; MD_NEW_READY=0
    echo "[INFO] Unpacking $ed $ver ($(_md_gb "$bytes") GB) ..."
    # Root only to write the new volume, with no capabilities and no network.
    # shellcheck disable=SC2086  # payload holds plain file names
    _md_step "$MD_ENGINE" 0:0 -v "$MD_STAGE_VOL":/stage:ro -v "$volname":/v -- unpack /stage /v "$ed" $payload \
        || { _md_fail "Unpacking failed: $MD_CAUSE" "The installed database was not changed. Run this again."; return 1; }
    if [ "$ed" != index ]; then
        echo "[INFO] Checking the new database with the engine ..."
        _md_probe "$ed" "$volname" || return 1
    fi
    _md_lock_held || return 1
    _md_step "$MD_ENGINE" 0:0 -v "$volname":/v -- ready /v "$sha" \
        || { _md_fail "Could not finish the install: $MD_CAUSE"; return 1; }
    MD_NEW_READY=1
    echo "[INFO] Installed $ed $ver (volume $volname)."
    _md_drop_stage
    _md_prune_old "$kind" "$ed" "$ver"
    MD_NEW_VOL=""
    return 0
}

# What the database step leaves room for, so that the install does not stop half way: the index bundle's
# archive (staged after the database's own stage is gone) and its unpacked size. 0 for an index that
# is not wanted, is already installed in that version, or that the release does not have. From a folder
# the sizes are the manifest's and the archive's on disk; for a download, the release is asked for the
# index list first (one small file) and the sizes are estimates. Sets MD_INDEX_EXTRA, and MD_SOURCES_PLAN
# without the index line when the release has none.
_md_index_plan() { # <sources>
    local ed dir n v packed line px=() code
    MD_INDEX_EXTRA=0; MD_SOURCES_PLAN="$1"
    [ "$MATCH_DB_INDEX" = true ] || return 0
    if [ "${#MATCH_DB_FROM[@]}" -eq 0 ]; then
        printf '%s' "$1" | grep -q '^index|' || return 0
        while IFS= read -r a; do px+=("$a"); done < <(_md_env_proxy_args)
        code=0
        _md_run --read-only --tmpfs /tmp:rw,size=64m --tmpfs /stage:rw,size=4m --cap-drop ALL --security-opt no-new-privileges --user 0:0 -e HOME=/tmp \
            ${px[@]+"${px[@]}"} -v "$(hostpath "$MD_STEPS")":/match-db-steps.sh:ro \
            --entrypoint sh "$MD_SCANNER" /match-db-steps.sh download "$MATCH_DB_DATA_REPO" index /stage list || code=$?
        if [ "$code" -ne 0 ]; then
            case "$MD_CAUSE" in
                *"bundle is not part of release"*)
                    log_warn "The latest release has no index bundle, so only the database is installed. Matches then carry the version the engine names; the line index would name the release a match comes from."
                    MD_SOURCES_PLAN="$(printf '%s' "$1" | grep -v '^index|')
"
                    return 0 ;;
            esac
            MD_INDEX_EXTRA=$((MATCH_DB_INDEX_ESTIMATE_BYTES + MATCH_DB_INDEX_ARCHIVE_ESTIMATE_BYTES))
            return 0       # the index step itself reports the failure
        fi
        line="$(printf '%s\n' "$MD_OUT" | sed -n 's/^LIST_SHA=//p' | head -n 1)"
        if [ -n "$line" ] && printf '%s' "$MD_INST" | awk -v s="$line" '$1 == "index" && $4 == s { f = 1 } END { exit !f }'; then return 0; fi
        MD_INDEX_EXTRA=$((MATCH_DB_INDEX_ESTIMATE_BYTES + MATCH_DB_INDEX_ARCHIVE_ESTIMATE_BYTES))
        return 0
    fi
    while IFS='|' read -r ed dir; do
        [ "$ed" = index ] || continue
        v="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([0-9A-Za-z._-]*\)".*/\1/p' "$dir/manifest.json" 2>/dev/null | head -n 1)"
        if [ -n "$v" ] && printf '%s' "$MD_INST" | awk -v v="$v" '$1 == "index" && $3 == v { f = 1 } END { exit !f }'; then return 0; fi
        n="$(sed -n 's/.*"unpackedBytes"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$dir/manifest.json" 2>/dev/null | head -n 1)"
        case "$n" in ''|*[!0-9]*) n="$MATCH_DB_INDEX_ESTIMATE_BYTES" ;; esac
        packed="$(ls -ln "$dir" 2>/dev/null | awk '/^-/ { s += $5 } END { print s + 0 }')"
        MD_INDEX_EXTRA=$((n + packed))
    done <<EOT
$1
EOT
}

_md_install_all() {
    local phase ed dir mode=from sources="$MD_SOURCES" k e v h vol rc
    _md_recover || return 1
    if [ "${#MATCH_DB_FROM[@]}" -eq 0 ]; then
        mode=download
        sources="file|
"
        [ "$MATCH_DB_INDEX" != true ] || sources="${sources}index|
"
    fi
    _md_scan_installed || return 1
    _md_index_plan "$sources"
    sources="$MD_SOURCES_PLAN"
    for phase in db index; do
        while IFS='|' read -r ed dir; do
            [ -n "$ed" ] || continue
            if [ "$phase" = index ]; then [ "$ed" = index ] || continue; else [ "$ed" != index ] || continue; fi
            rc=0; _md_install_one "$mode" "$ed" "$dir" || rc=$?
            if [ "$rc" -ne 0 ]; then
                if [ "$phase" = index ] && _md_scan_installed 2>/dev/null && [ -n "$(_md_db_versions)" ]; then
                    log_warn "The database is installed and can be used; only the line index was not installed. Run --install-match-db again to retry it, or add --no-match-index to go without it."
                fi
                return 1
            fi
        done <<EOT
$sources
EOT
    done
    if _md_scan_installed 2>/dev/null; then
        while read -r k e v h vol; do
            [ "$k" = index ] || continue
            case " $(_md_db_versions) " in
                *" $v "*)
                    [ "$MATCH_DB_INDEX" = true ] || echo "[INFO] The installed line index (version $v) was left as it is (--no-match-index)." ;;
                *)
                    log_warn "The installed line index is version $v, which matches no installed database. Run --install-match-db to install the index of the database's version." ;;
            esac
        done <<EOT
$MD_INST
EOT
    fi
    echo "[INFO] Done."
    return 0
}

# ---- Remove ----------------------------------------------------------------------

_md_remove_all() {
    local k v left="" n=0 vols
    _md_recover || return 1
    for k in db index; do
        vols="$(_md_vols "$k")" || { _md_fail "Docker could not list its volumes." "Check Docker, then run --remove-match-db again."; return 1; }
        for v in $vols; do
            _md_lock_held || return 1
            if _md_docker volume rm "$v" >/dev/null 2>&1; then
                echo "[INFO] Removed $v."; n=$((n + 1))
            else
                left="$left $v"
            fi
        done
    done
    if [ -n "$left" ]; then
        _md_fail "Could not remove:$left (in use by a container)." \
            "Stop the scan or the container that uses it, then run --remove-match-db again."
        return 1
    fi
    [ "$n" -gt 0 ] || echo "[INFO] No match database is installed."
    return 0
}

# ---- Entry point -----------------------------------------------------------------

match_db_main() {
    local re rc=0
    set +e
    MD_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    MD_STEPS="$MD_LIB_DIR/match-db-steps.sh"
    [ -f "$MD_STEPS" ] || { _md_fail "docker/lib/match-db-steps.sh is missing from this installation." "Install BomLens again."; return 1; }
    MD_SCANNER="$POSTPROCESS_IMAGE"
    MD_ENGINE="${BOMLENS_MATCH_ENGINE_IMAGE:-ghcr.io/sktelecom/bomlens-match-engine:$MATCH_ENGINE_IMAGE_TAG}"
    case "$MD_ENGINE$MD_SCANNER" in *[[:space:]]*) _md_fail "An image name holds a space." "Check BOMLENS_MATCH_ENGINE_IMAGE and SBOM_SCANNER_IMAGE."; return 1 ;; esac
    re="${MATCH_DB_DATA_REPO//./\\.}"
    MD_IDENTITY_RE="^https://github\\.com/${re}/\\.github/workflows/[A-Za-z0-9._-]+\\.ya?ml@refs/(heads/main|tags/.+)\$"
    MD_TMP="$(mktemp -d "${TMPDIR:-/tmp}/bomlens-match.XXXXXX")" || { _md_fail "Cannot create a temporary folder."; return 1; }
    trap 'rm -rf "$MD_TMP"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    MD_RUN_ID="$(date +%s)-$$-$RANDOM"
    if [ "$MATCH_DB_ACTION" = install ] && [ "${#MATCH_DB_FROM[@]}" -gt 0 ]; then _md_resolve_sources || return 1; fi
    _md_check_runtime || return 1
    _md_ensure_image "$MD_SCANNER" || return 1
    if [ "$MATCH_DB_ACTION" = remove ]; then
        _md_locked _md_remove_all; return $?
    fi
    _md_ensure_image "$MD_ENGINE" || return 1
    _md_locked _md_install_all; rc=$?
    return "$rc"
}
