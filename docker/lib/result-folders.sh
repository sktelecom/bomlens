#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# result-folders.sh - the BomLens result folders inside a scanned source tree.
#
# A scan of the current folder writes its results into a subfolder of that
# folder (<project>_<version>/), so the next scan of the same folder finds the
# earlier results there. They are not the project's source. Sourced by the
# steps that read the source tree file by file (source-file-tree.sh,
# deep-license.sh, identify-vendored.sh), which leave these folders out.
#
# A folder counts as a result folder when it holds, at its top, a regular file
# named .scanmeta.json (written by the CLI and the web UI before a scan starts)
# or bomlens-result.json (the result manifest the image writes when a run
# ends, a failed one included). The folder's name is not used, so a folder of
# the user's that only looks like <project>_<version> stays in the tree. The
# output folder of the running scan (HOST_OUTPUT_DIR), when it lies inside the
# tree, counts too: a run of entrypoint.sh without the CLI writes neither file
# there until it ends. The tree's own top folder is never one.

# result_folders <root>: one path per line, relative to <root>, without a
# leading "./". .git and node_modules are not searched. A path with a line
# break in it is left out of the list.
result_folders() {
    local root="$1" real out f rel
    [ -n "$root" ] && [ -d "$root" ] || return 0
    real="$(cd "$root" 2>/dev/null && pwd -P)" || return 0
    {
        find "$real" -mindepth 2 \( -type d \( -name .git -o -name node_modules \) -prune \) -o \
            \( -type f \( -name .scanmeta.json -o -name bomlens-result.json \) -print0 \) 2>/dev/null \
            | while IFS= read -r -d '' f; do
                rel="${f#"$real"/}"
                rel="${rel%/*}"
                case "$rel" in *$'\n'*) continue ;; esac
                printf '%s\n' "$rel"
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

# glob_escape <text>: <text> as a glob pattern that matches only itself, for
# find -path and scancode --ignore. Each of [ ] * ? goes into a bracket of its
# own, the one form both fnmatch(3) and Python's fnmatch read the same way.
glob_escape() {
    printf '%s' "$1" | sed 's/[][*?]/[&]/g'
}
