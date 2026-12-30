#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# source-file-tree.sh — emit a ScanCode-shaped file inventory for the source view.
#
# Usage: source-file-tree.sh <source_dir> <out_file> [exclude_dir_name]
#
# SOURCE_TREE_SKIP_RESULTS=1 also leaves out the BomLens result folders in the
# tree (see result-folders.sh).
#
# exclude_dir_name is the run's own output subfolder name (e.g. "MyApp_1.0.0"),
# passed only when the caller (bomlens.sh, via entrypoint.sh) has established
# that the output base sits inside the directory being scanned: a "current
# folder" scan whose output base defaults to the folder being scanned. Without
# this, that subfolder is a real child of SRC by the time this script runs
# (earlier post-processing steps already wrote into it), so the source view
# would show the scan's own output alongside what it actually scanned.
#
# The web UI's source-tree panel parses ScanCode output (`_scancode.json`), but
# ScanCode (deep-license) is opt-in and off by default, so most scans show no
# tree even though the scanned files are right there. This walks the scanned
# source directory and writes the SAME `{"files":[{"path","type"}, …]}` shape
# ScanCode emits — just without license fields — so the frontend's parseScanCode
# consumes it unchanged and the tree shows structure with empty license columns.
#
# Paths are relative to the source root (no leading "/"), matching ScanCode.
# Common noise (.git, node_modules, build outputs) is excluded and the entry
# count is capped so a giant tree can't bloat the artifact; truncation is logged
# (never silent). Best-effort: any failure leaves no file and never breaks a scan.
set -e

SRC="$1"
OUT="$2"
EXCLUDE_DIR="$3"

[ -n "$SRC" ] && [ -d "$SRC" ] || exit 0
[ -n "$OUT" ] || exit 0
command -v find >/dev/null 2>&1 || exit 0

# Cap on emitted entries (files + directories). A typical source tree is far
# below this; the cap only guards against a pathological monorepo / vendored
# bundle bloating the JSON. Override via SOURCE_TREE_MAX for testing.
MAX_ENTRIES="${SOURCE_TREE_MAX:-20000}"

# Directories whose contents are noise for a "what's in my source" view: VCS
# metadata, dependency caches, and common build outputs. Pruned wholesale so we
# don't walk into them at all. EXCLUDE_DIR (this run's own output subfolder,
# see the usage note above) is appended the same way when the caller passed one.
PRUNE_DIRS=".git node_modules .svn .hg .venv venv __pycache__ \
.gradle .mvn target build dist out vendor bower_components .next .nuxt \
.tox .pytest_cache .mypy_cache .idea .vscode .terraform .cache"
[ -n "$EXCLUDE_DIR" ] && PRUNE_DIRS="$PRUNE_DIRS $EXCLUDE_DIR"

# Individual files that are OS/Finder/Explorer bookkeeping, not source: they
# show up in every scan of a folder anyone has browsed on their desktop, carry
# no license or SBOM information, and have nothing to do with the project.
# Directory pruning above does not touch these — they are files, not
# directories.
EXCLUDE_FILES=".DS_Store Thumbs.db desktop.ini .directory"

# Build the find prune expression: -name X -o -name Y … wrapped in ( ) -prune.
prune_expr=()
first=1
for d in $PRUNE_DIRS; do
    if [ "$first" -eq 1 ]; then
        prune_expr+=(-name "$d"); first=0
    else
        prune_expr+=(-o -name "$d")
    fi
done

# BomLens result folders inside the tree (result-folders.sh, the list in
# BOMLENS_RESULT_FOLDERS when entrypoint.sh gives one): an earlier scan's
# results, or this run's own output folder, are pruned by their path, so a
# folder elsewhere with the same name stays, and each is named in the log. Only when the caller asks
# (SOURCE_TREE_SKIP_RESULTS=1, a source scan): an image or a root filesystem is
# listed as it is.
if [ "${SOURCE_TREE_SKIP_RESULTS:-}" = "1" ]; then
    # shellcheck source=docker/lib/result-folders.sh
    . "$(dirname "$0")/result-folders.sh"
    result_list="$(result_folders_given "$SRC")"
    result_folders_note source-file-tree "$result_list"
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        prune_expr+=(-o -path "./$(find_glob_escape "$rel")")
    done <<< "$result_list"
fi

# The container stores a root filesystem scan left out (container-stores.sh,
# the list in BOMLENS_CONTAINER_STORES_EXCLUDED that entrypoint.sh sets), by
# their path under the tree.
# shellcheck source=docker/lib/container-stores.sh
. "$(dirname "$0")/container-stores.sh"
# Read as bytes (LC_ALL=C), as container-stores.sh writes them.
add_store_prunes() {
    local rel
    local -x LC_ALL=C
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        prune_expr+=(-o -path "./$(container_store_glob_escape "$rel")")
    done <<< "${BOMLENS_CONTAINER_STORES_EXCLUDED:-}"
}
add_store_prunes

# Same shape, for the file-name exclusion below.
exclude_files_expr=()
first=1
for f in $EXCLUDE_FILES; do
    if [ "$first" -eq 1 ]; then
        exclude_files_expr+=(-name "$f"); first=0
    else
        exclude_files_expr+=(-o -name "$f")
    fi
done

# Collect "<type>\t<relpath>" lines (relative to SRC). cd into SRC so find emits
# "./path"; we strip the leading "./" to keep paths root-relative. Two passes
# (directories, then files) avoid GNU-only -printf — portable across BSD find.
tmp=$(mktemp 2>/dev/null) || exit 0
trap 'rm -f "$tmp"' EXIT

(
    cd "$SRC" 2>/dev/null || exit 0
    # Directories: prune the noise dirs (so we don't descend into them) and tag
    # the survivors with "d". -mindepth 1 skips "." (the root itself).
    find . -mindepth 1 \
        \( -type d \( "${prune_expr[@]}" \) -prune \) -o \
        \( -type d -print \) 2>/dev/null \
        | sed -e 's#^\./##' -e '/^$/d' -e 's/^/d\t/'
    # Files: same directory prune, plus the OS-bookkeeping filename exclusion,
    # then tag with "f".
    find . -mindepth 1 \
        \( -type d \( "${prune_expr[@]}" \) -prune \) -o \
        \( -type f \( "${exclude_files_expr[@]}" \) -prune \) -o \
        \( -type f -print \) 2>/dev/null \
        | sed -e 's#^\./##' -e '/^$/d' -e 's/^/f\t/'
    # Symlinks, tagged "l". Without these a container image or a firmware rootfs
    # loses most of its contents: an Alpine image is 90 regular files against 334
    # symlinks (nearly every command in /bin points at busybox), so omitting them
    # shows a tree in which /bin/cat does not exist. Their targets are read
    # later; the link itself is never followed.
    find . -mindepth 1 \
        \( -type d \( "${prune_expr[@]}" \) -prune \) -o \
        \( -type l -print \) 2>/dev/null \
        | sed -e 's#^\./##' -e '/^$/d' -e 's/^/l\t/'
) > "$tmp" || true

total=$(wc -l < "$tmp" 2>/dev/null | tr -d ' ')
total="${total:-0}"
truncated=0
if [ "$total" -gt "$MAX_ENTRIES" ]; then
    truncated=1
    head -n "$MAX_ENTRIES" "$tmp" > "$tmp.cut" 2>/dev/null && mv "$tmp.cut" "$tmp"
fi

# Emit the ScanCode files subset. Prefer jq for correct JSON escaping; fall back
# to a minimal escaper if jq is unavailable (the scanner image always has jq).
if command -v jq >/dev/null 2>&1; then
    if ! jq -R -s '
        {files: (
            split("\n")
            | map(select(length > 0) | split("\t"))
            | map({
                path: .[1],
                type: (if .[0] == "d" then "directory"
                       elif .[0] == "l" then "symlink"
                       else "file" end)
              })
        )}
    ' "$tmp" > "$OUT" 2>/dev/null; then
        echo "[WARN] source-file-tree: jq failed; no file tree emitted." >&2
        rm -f "$OUT"
        exit 0
    fi
else
    echo "[WARN] source-file-tree: jq unavailable; no file tree emitted." >&2
    exit 0
fi

emitted=$(jq '.files | length' "$OUT" 2>/dev/null || echo 0)
echo "[INFO] source-file-tree: wrote $emitted entr$([ "$emitted" = "1" ] && echo y || echo ies) to $(basename "$OUT")."
if [ "$truncated" -eq 1 ]; then
    echo "[WARN] source-file-tree: truncated at $MAX_ENTRIES entries (source tree larger than the cap); the file view is partial."
fi
exit 0
