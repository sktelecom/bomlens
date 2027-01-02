#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# result-folders.sh - the BomLens result folders inside a scanned source tree.
#
# A scan of the current folder writes its results into a subfolder of that
# folder (<project>_<version>/), so the next scan of the same folder finds the
# earlier results there. They are not the project's source. Sourced by
# entrypoint.sh, which works the list out once for a source scan and passes it
# in BOMLENS_RESULT_FOLDERS, and by the steps that read the source tree file by
# file (source-file-tree.sh, deep-license.sh, identify-vendored.sh), which
# leave these folders out and say so in the log. A step run on its own (the
# CLI runs deep-license.sh in an image of its own) works the list out itself.
#
# Only two places are looked at, the places a BomLens scan writes to:
#   - a folder directly under the tree's top folder (where the CLI writes
#     <project>_<version>/ by default), not a link, named <prefix> or
#     <prefix>_<YYYYmmdd-HHMMSS>[-N] (the CLI's --timestamp, the web UI's run
#     folders and their counter), that holds at its top
#       .scanmeta.json, a JSON object with a string project and version whose
#         <project>_<version> in the CLI's form (characters other than letters,
#         digits, "." and "-" become "_") is <prefix>, or
#       bomlens-result.json, a result manifest (contract.name "bomlens-engine")
#         whose outputs are all files of this run (see below), at least one of
#         them present;
#     each such file a regular file of at most 1 MiB, and nothing else at the
#     folder's top than what a scan writes there: files named <prefix>_*,
#     .scanmeta.json, bomlens-result.json, bomlens-plan.json,
#     bomlens-events.jsonl, bomlens-stage1-config.json and
#     .declared-components.cdx.json (the web UI's copy of the declared
#     components), and the work folders a scan leaves there, each holding
#     only what that scan writes in it:
#       bomlens-plan/ (an execution plan's copies of the stage 1 files):
#         build-prep.sh, identify-conda.py and read-python-venv.py;
#       .bomlens-scan-<folder>.lock/ (the CLI's scan lock): pid;
#       .bomlens-input.<folder>.<letters and digits>/ (the CLI's copies of
#         inputs it replaces): run, and folders named by a number holding
#         r<n>.path, r<n>.kind, r<n>.link and data/, which holds files named
#         <prefix>_*;
#     every entry there a regular file, not a link, or one of those folders.
#     No other folder: nothing BomLens writes makes a <prefix>_* folder, the
#     runner keeps bomlens-review/ beside the result folder and never in it,
#     and the CLI removes .scan-view/ (its copy of the tree for --exclude)
#     when it ends, so one that is left holds a copy of source. One file or
#     folder of any other name or content (a main.c, a src/, a
#     bomlens-plan/core.c) and the folder is source, whatever its markers say.
#   - the output folder of the running scan (HOST_OUTPUT_DIR), when it lies
#     inside the tree: a run of entrypoint.sh without the CLI writes neither
#     file there until it ends.
# A folder deeper down is never one, and neither is the tree's own top folder.
# Without jq nothing is found by its files.

RESULT_FOLDER_MAX_BYTES=1048576

# _result_marker_ok <file>: a regular file, not a link, of at most 1 MiB.
_result_marker_ok() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    [ "$(wc -c < "$1" 2>/dev/null | tr -d '[:space:]')" -le "$RESULT_FOLDER_MAX_BYTES" ] 2>/dev/null
}

# _result_file_name_ok <prefix> <name>: a file name a scan writes at the top of its folder.
_result_file_name_ok() {
    case "$2" in
        "$1"_?*|.scanmeta.json|bomlens-result.json|bomlens-plan.json|bomlens-events.jsonl) return 0 ;;
        bomlens-stage1-config.json|.declared-components.cdx.json) return 0 ;;
    esac
    return 1
}

# _result_dir_holds <dir> <check> [args]: <dir> is a folder, not a link, and
# <check> <path> [args] takes every entry in it.
_result_dir_holds() {
    local dir="$1" check="$2" e
    shift 2
    [ -d "$dir" ] && [ ! -L "$dir" ] || return 1
    for e in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
        [ -e "$e" ] || [ -L "$e" ] || continue
        "$check" "$e" "$@" || return 1
    done
    return 0
}

# _result_plain_file <path>: a regular file, not a link.
_result_plain_file() {
    [ -f "$1" ] && [ ! -L "$1" ]
}

# _result_plan_entry <path>: one of the stage 1 files make-plan.sh copies into bomlens-plan/.
_result_plan_entry() {
    case "${1##*/}" in build-prep.sh|identify-conda.py|read-python-venv.py) _result_plain_file "$1" ;; *) return 1 ;; esac
}

# _result_lock_entry <path>: the process id file of the CLI's scan lock.
_result_lock_entry() {
    [ "${1##*/}" = pid ] && _result_plain_file "$1"
}

# _result_input_entry <path> <prefix>: the record or a slot of the CLI's input copies.
_result_input_entry() {
    case "${1##*/}" in
        run) _result_plain_file "$1" ;;
        ''|*[!0-9]*) return 1 ;;
        *) _result_dir_holds "$1" _result_slot_entry "$2" ;;
    esac
}

# _result_slot_entry <path> <prefix>: what one slot holds, the copy in data/ and where it goes back.
_result_slot_entry() {
    local n="${1##*/}" i
    case "$n" in
        data) _result_dir_holds "$1" _result_copy_entry "$2" ;;
        r?*.path|r?*.kind|r?*.link)
            i="${n#r}"; i="${i%.*}"
            case "$i" in *[!0-9]*) return 1 ;; esac
            _result_plain_file "$1" ;;
        *) return 1 ;;
    esac
}

# _result_copy_entry <path> <prefix>: a copied input, which the CLI only makes of a file named <prefix>_*.
_result_copy_entry() {
    case "${1##*/}" in "$2"_?*) _result_plain_file "$1" ;; *) return 1 ;; esac
}

# _result_folder_top_ok <dir> <prefix>: nothing in <dir> but what a scan writes there.
_result_folder_top_ok() {
    local dir="$1" prefix="$2" folder e n
    folder="${dir##*/}"
    for e in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
        [ -e "$e" ] || [ -L "$e" ] || continue
        n="${e##*/}"
        if [ -d "$e" ] && [ ! -L "$e" ]; then
            case "$n" in
                bomlens-plan) _result_dir_holds "$e" _result_plan_entry && continue ;;
                .bomlens-scan-"$folder".lock) _result_dir_holds "$e" _result_lock_entry && continue ;;
                .bomlens-input."$folder".?*)
                    case "${n#.bomlens-input."$folder".}" in *[!A-Za-z0-9]*) return 1 ;; esac
                    _result_dir_holds "$e" _result_input_entry "$prefix" && continue ;;
            esac
            return 1
        fi
        _result_file_name_ok "$prefix" "$n" || return 1
    done
    return 0
}

# result_folder_is <dir>: 0 when <dir> is a BomLens result folder by its files.
result_folder_is() {
    local dir="$1" name prefix p any
    name="${dir##*/}"
    command -v jq >/dev/null 2>&1 || return 1
    prefix="$name"
    if [[ "$name" =~ ^(.+)_[0-9]{8}-[0-9]{6}(-[0-9]+)?$ ]]; then prefix="${BASH_REMATCH[1]}"; fi
    _result_folder_top_ok "$dir" "$prefix" || return 1
    if _result_marker_ok "$dir/.scanmeta.json" \
       && jq -e --arg prefix "$prefix" '
            def safe: gsub("[^a-zA-Z0-9.-]"; "_") | gsub("_+"; "_") | ltrimstr("_") | rtrimstr("_");
            def cut($p; $v):
              if ($p | length) + 1 + ($v | length) > 170
              then ($v[0:64] | rtrimstr("_")) as $w | [($p[0:(169 - ($w | length))] | rtrimstr("_")), $w]
              else [$p, $v] end;
            type == "object" and (.project | type) == "string" and (.version | type) == "string"
            and ((cut(.project | safe; .version | safe) | join("_")) == $prefix
                 or ((.project | safe) + "_" + (.version | safe)) == $prefix)
          ' "$dir/.scanmeta.json" >/dev/null 2>&1; then
        return 0
    fi
    _result_marker_ok "$dir/bomlens-result.json" || return 1
    # Every output a file of this run, by its name, and one of them present.
    any=1
    while IFS= read -r p; do
        case "$p" in */*|.|..) return 1 ;; esac
        case "$p" in bomlens-plan.json|bomlens-events.jsonl) ;; "$prefix"_?*) ;; *) return 1 ;; esac
        if [ -f "$dir/$p" ] && [ ! -L "$dir/$p" ]; then any=0; fi
    done < <(jq -r '
        if type == "object" and (.contract | type) == "object" and .contract.name == "bomlens-engine"
           and (.outputs | type) == "array"
        then .outputs[] | (.path? // "") | if type == "string" then . else "" end
        else "/" end' "$dir/bomlens-result.json" 2>/dev/null || echo /)
    return "$any"
}

# result_folders <root>: one path per line, relative to <root>, without a
# leading "./". A path with a line break in it is left out of the list.
result_folders() {
    local root="$1" real out d
    [ -n "$root" ] && [ -d "$root" ] || return 0
    real="$(cd "$root" 2>/dev/null && pwd -P)" || return 0
    {
        for d in "$real"/* "$real"/.[!.]* "$real"/..?*; do
            [ -d "$d" ] && [ ! -L "$d" ] || continue
            case "${d##*/}" in *$'\n'*) continue ;; esac
            result_folder_is "$d" && printf '%s\n' "${d##*/}"
        done
        if [ -n "${HOST_OUTPUT_DIR:-}" ] && [ -d "$HOST_OUTPUT_DIR" ]; then
            out="$(cd "$HOST_OUTPUT_DIR" 2>/dev/null && pwd -P)" || out=""
            case "$out" in
                *$'\n'*) ;;
                "$real"/?*) printf '%s\n' "${out#"$real"/}" ;;
            esac
        fi
    } | LC_ALL=C sort -u
}

# result_folders_given [root]: the list entrypoint.sh passed in
# BOMLENS_RESULT_FOLDERS when it is set (even empty), else result_folders
# <root>. Entries that are empty, absolute or that climb out ("..") are dropped.
result_folders_given() {
    local list rel
    if [ -n "${BOMLENS_RESULT_FOLDERS+set}" ]; then
        list="$BOMLENS_RESULT_FOLDERS"
    else
        list="$(result_folders "${1:-}")"
    fi
    while IFS= read -r rel; do
        case "/$rel/" in //|/*/../*|/../*|*/./*) continue ;; esac
        case "$rel" in /*) continue ;; esac
        printf '%s\n' "$rel"
    done <<< "$list"
}

# result_folders_note <step> <list>: one [INFO] line per folder left out.
result_folders_note() {
    local rel
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        echo "[INFO] $1: left out $rel/, a BomLens result folder (an earlier scan's results or this scan's output), not source."
    done <<< "$2"
}

# find_glob_escape <text>: <text> as a find -path pattern that matches only
# itself (fnmatch(3): a backslash quotes the next character).
find_glob_escape() {
    printf '%s' "$1" | sed 's/[][\\*?]/\\&/g'
}

# fnmatch_glob_escape <text>: the same for Python's fnmatch (scancode
# --ignore), which has no backslash quoting: [ ] * ? each go into a bracket.
fnmatch_glob_escape() {
    printf '%s' "$1" | sed 's/[][*?]/[&]/g'
}
