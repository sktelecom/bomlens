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
#     <project>_<version>/ by default), not a link, that holds at its top
#       .scanmeta.json, a JSON object with a string project and version, the
#         folder being named <project>_<version>[_<YYYYmmdd-HHMMSS>] in the
#         CLI's form (characters other than letters, digits, "." and "-"
#         become "_"), or
#       bomlens-result.json, a result manifest (contract.name "bomlens-engine")
#         that lists at least one output present in the folder;
#     each file a regular file of at most 1 MiB;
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

# result_folder_is <dir>: 0 when <dir> is a BomLens result folder by its files.
result_folder_is() {
    local dir="$1" name p
    name="${dir##*/}"
    command -v jq >/dev/null 2>&1 || return 1
    if _result_marker_ok "$dir/.scanmeta.json" \
       && jq -e --arg name "$name" '
            def safe: gsub("[^a-zA-Z0-9.-]"; "_") | gsub("_+"; "_") | ltrimstr("_") | rtrimstr("_");
            if type == "object" and (.project | type) == "string" and (.version | type) == "string" then
                ((.project | safe) + "_" + (.version | safe)) as $run
                | ($name == $run)
                  or (($name | startswith($run + "_")) and ($name[($run | length) + 1:] | test("^[0-9]{8}-[0-9]{6}$")))
            else false end
          ' "$dir/.scanmeta.json" >/dev/null 2>&1; then
        return 0
    fi
    _result_marker_ok "$dir/bomlens-result.json" || return 1
    while IFS= read -r p; do
        case "$p" in ''|*/*|.|..) continue ;; esac
        [ -f "$dir/$p" ] && [ ! -L "$dir/$p" ] && return 0
    done < <(jq -r '
        select(type == "object" and (.contract | type) == "object" and .contract.name == "bomlens-engine")
        | .outputs[]? | .path? | strings' "$dir/bomlens-result.json" 2>/dev/null)
    return 1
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
