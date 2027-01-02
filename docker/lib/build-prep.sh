#!/bin/sh
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# build-prep.sh — run INSIDE a cdxgen image (mounted from host): augment the
# build so transitive deps surface, then invoke cdxgen.
#
#   Usage: sh build-prep.sh <SRC_DIR> <OUTPUT_FILE> [SPEC_VERSION]
#
# Why: cdxgen does not auto-resolve transitive deps for some ecosystems
# (notably Rust, Go). Generating the lockfile / downloading modules first lets
# cdxgen surface the full dependency graph. cdxgen's binary path differs between
# images (all-in-one /opt/bin/cdxgen vs language images /opt/cdxgen/bin/cdxgen.js),
# so we auto-detect it here.
#
# POSIX sh (cdxgen images ship /bin/sh). Best-effort: never fail on prep.
set +e

SRC="${1:-/app}"
OUT="${2:-$SRC/bom.json}"
# 1.6 default: this file is bind-mounted alone into the cdxgen container
# (isolated from the rest of docker/lib/), so it cannot source
# docker/lib/cdx-version.sh -- kept in manual sync with CDX_SPEC_VERSION there.
# Both real callers (docker/entrypoint.sh, scripts/bomlens.sh) pass it
# explicitly as $3, so this default is a last resort, not the normal path.
SPEC="${3:-1.6}"
# Ensure HOME exists & is writable (maven/cargo/etc. caches) for any base user.
mkdir -p "${HOME:-/tmp/sbomhome}" 2>/dev/null || true
cd "$SRC" 2>/dev/null || exit 0

log() { echo "[build-prep] $*"; }

# The swift cdxgen images set SWIFT_SIGNING_KEY (the public key their toolchain
# was verified with). It is not a secret, but cdxgen's environment audit lists
# any variable named like a credential and printed a "Credential Exposure"
# table in every Swift scan log. Nothing here reads it.
unset SWIFT_SIGNING_KEY

# pip and uv keep each wheel they download in a cache under HOME (in /tmp),
# beside the copy they install, and cdxgen installs the requirements again in
# a virtual environment of its own. With large wheels (torch with its CUDA
# libraries) the copies together filled a 16 GiB temporary volume. A scan
# installs each package once per tool and does not reuse the cache, so it is
# off unless the caller set it.
[ -n "${PIP_NO_CACHE_DIR+x}" ] || { PIP_NO_CACHE_DIR=1; export PIP_NO_CACHE_DIR; }
[ -n "${UV_NO_CACHE+x}" ] || { UV_NO_CACHE=1; export UV_NO_CACHE; }

# The BOMLENS_* opt-out switches count as set only for 1 or true, as documented.
opted_out() { case "$1" in 1|true) return 0 ;; esac; return 1; }

# Build tool for a root that holds both pom.xml and build.gradle(.kts):
# BOMLENS_BUILD_TOOL=auto|maven|gradle. auto keeps Gradle (the long-standing
# behavior), maven and gradle read only the named tool's files. The tool not
# chosen is left out of cdxgen's search (--exclude below) and, for Maven, the
# Gradle steps are skipped. BUILD_TOOL_CHOSEN stays empty without a tie, so a
# project with one build tool is never touched by this setting.
BUILD_TOOL_CHOSEN=""; BUILD_TOOL_WHY=""; BUILD_TOOL_EXCLUDE=""
if [ -f pom.xml ] && { [ -f build.gradle ] || [ -f build.gradle.kts ]; }; then
    case "${BOMLENS_BUILD_TOOL:-auto}" in
        maven)
            BUILD_TOOL_CHOSEN=maven; BUILD_TOOL_WHY="requested with --build-tool maven"
            BUILD_TOOL_EXCLUDE="**/build.gradle **/build.gradle.kts **/settings.gradle **/settings.gradle.kts" ;;
        gradle)
            BUILD_TOOL_CHOSEN=gradle; BUILD_TOOL_WHY="requested with --build-tool gradle"
            BUILD_TOOL_EXCLUDE="**/pom.xml" ;;
        auto|"")
            BUILD_TOOL_CHOSEN=gradle; BUILD_TOOL_WHY="pom.xml and build.gradle both found; Gradle is the default (--build-tool maven reads pom.xml instead)" ;;
        *)
            echo "[build-prep] WARN: BOMLENS_BUILD_TOOL=${BOMLENS_BUILD_TOOL} is not auto, maven or gradle; using auto." >&2
            BUILD_TOOL_CHOSEN=gradle; BUILD_TOOL_WHY="pom.xml and build.gradle both found; Gradle is the default (--build-tool maven reads pom.xml instead)" ;;
    esac
    echo "[build-prep] build tool: pom.xml and build.gradle both found; reading $BUILD_TOOL_CHOSEN ($BUILD_TOOL_WHY)"
fi

# A Gradle root with no settings.gradle takes its project name from the folder
# name, and Gradle refuses a name that starts or ends with a dot ("The project
# name must not start or end with a '.'"). A scan of a copy named .srccopy-<hex>
# then resolved the root project alone. A settings file naming the project after
# the folder, without the dots, gives Gradle a name it accepts. Only that case is
# touched: a project with its own settings file, or a folder name that is fine,
# is left as it is.
gradle_dot_root_settings() {
    _gd_dir="${1:-.}"
    [ -f "$_gd_dir/build.gradle" ] || [ -f "$_gd_dir/build.gradle.kts" ] || return 0
    if [ -f "$_gd_dir/settings.gradle" ] || [ -f "$_gd_dir/settings.gradle.kts" ]; then return 0; fi
    _gd_base="$(basename "$(cd "$_gd_dir" && pwd -P)")"
    case "$_gd_base" in .*|*.) ;; *) return 0 ;; esac
    _gd_name="$(printf '%s' "$_gd_base" | sed 's/^\.*//; s/\.*$//; s/[^A-Za-z0-9_-]/-/g')"
    [ -n "$_gd_name" ] || _gd_name="project"
    printf "rootProject.name = '%s'\n" "$_gd_name" > "$_gd_dir/settings.gradle" 2>/dev/null || return 0
    log "Gradle: the folder name '$_gd_base' is not a valid project name; using '$_gd_name' (settings.gradle written in the scan copy)."
}
if [ "$BUILD_TOOL_CHOSEN" != maven ]; then gradle_dot_root_settings .; fi

# ---------------------------------------------------------------------------
# Source-tree guard — hand the scanned project back exactly as we found it.
#
# The resolve steps below run IN the mounted source tree, because the build
# tools need the real sources: `go mod tidy` rewrites go.mod and creates go.sum,
# `cargo generate-lockfile` writes Cargo.lock, `bundle lock` writes Gemfile.lock,
# `swift package resolve` writes Package.resolved, and gradle/maven leave their
# build directories behind. Scanning a checkout therefore left the user's
# working tree dirty (go.mod gained ~30 lines of indirect requires, go.sum
# appeared). A scan must not change what it measures, and in CI the diff the
# scan itself created is worse still.
#
# So we snapshot the resolver-owned files before the run and put the tree back
# afterwards: snapshotted files are restored byte for byte, and files or build
# directories that were NOT there before are removed (composer's vendor/ and
# dotnet's obj/ and bin/ included). Outside a git work tree nothing beyond these
# names is considered; in one, the ignored paths git lists are compared as well
# (see guard_git_list). Nothing that already existed is deleted, so a committed
# lockfile or a pre-existing build/ is never lost. The names in play are
# versioned and recorded with the snapshot (names.version): a snapshot written
# by an older script never listed vendor/obj/bin or composer.json, so finishing
# it must not treat the user's own ones as new.
# BOMLENS_KEEP_BUILD_OUTPUT=1 opts out (leave the resolved tree in place, e.g.
# to inspect what a resolution produced).
# ---------------------------------------------------------------------------
GUARD_DIR=""
GUARD_NOEXEC=""
# The host-persistent guard-state mount. BOMLENS_GUARD_STATE_ROOT names
# another folder (tests only).
GUARD_STATE_ROOT="${BOMLENS_GUARD_STATE_ROOT:-/bomlens-state}"

# Resolver-owned paths, relative to $SRC. maxdepth 4 covers multi-module trees
# (app/build, services/api/go.mod) without walking a whole monorepo; .git and
# node_modules are pruned because nothing we run resolves inside them.
# The name set grows over time: 1 = original, 2 adds vendor/obj/bin directories,
# 3 adds composer.json (rewritten during the PHP resolve), 4 adds *.egg-info
# directories (left by a Python source install), 5 adds requirements.txt
# (written for a Poetry project with no lock). guard_paths takes the
# version to list, so a snapshot is always compared with the names it was written
# under. 6 lists the names of 5 and adds the git list below (git.before).
GUARD_NAMES_VERSION=6

# Git list (version 6): build tasks also write outside the names above (a
# gradlew that downloads gradle/wrapper/gradle-wrapper.jar, a task that fills
# docs/generated/). In a git work tree the snapshot records every path git
# knows here: tracked, untracked and ignored (git.before). After stage 1, a path
# git lists as ignored that git.before does not hold is removed (guard_restore).
# A new path that is untracked but not ignored is only reported: it can be a
# source file the user saved during a long scan. git collapses a folder whose
# content is all untracked or all ignored into one "dir/" entry, so a large
# node_modules/ or build/ is one line, and a folder that was listed before keeps
# whatever stage 1 added to it. Lines are git's own quoting
# (core.quotePath=false: only a name with a control character, a double quote
# or a backslash is quoted), so every line is one path; a quoted one is
# compared but never removed. When a list is longer than GUARD_GIT_MAX_PATHS
# (GUARD_GIT_MAX_TRACKED for the tracked one), or git fails or takes longer than
# GUARD_GIT_TIMEOUT seconds, the pass is skipped for this run. The restore-only
# mode (an earlier run's snapshot, finished maybe days later) never uses it:
# what the user made since then would read as new.
GUARD_GIT_MAX_PATHS=20000
GUARD_GIT_MAX_TRACKED=300000
GUARD_GIT_TIMEOUT=60
guard_git() {  # guard_git ARGS: git on the scanned tree, bounded in time
    if command -v timeout >/dev/null 2>&1; then
        timeout "$GUARD_GIT_TIMEOUT" git -c safe.directory='*' -c core.quotePath=false \
            -c core.fsmonitor=false -c core.untrackedCache=false -c core.hooksPath=/dev/null "$@"
    else
        git -c safe.directory='*' -c core.quotePath=false \
            -c core.fsmonitor=false -c core.untrackedCache=false -c core.hooksPath=/dev/null "$@"
    fi
}
# guard_git_list FILE untracked|ignored|tracked [FILE...]: the paths of the
# kinds named, here, sorted into FILE. Fails (and leaves no FILE) when git
# fails, times out or a list is over its limit.
guard_git_list() {
    _gl_f="$1"; shift
    rm -f "$_gl_f" "$_gl_f.tmp" "$_gl_f.one"
    : > "$_gl_f.tmp" 2>/dev/null || return 1
    for _gl_k in "$@"; do
        _gl_max="$GUARD_GIT_MAX_PATHS"
        case "$_gl_k" in
            untracked) guard_git ls-files --others --exclude-standard --directory > "$_gl_f.one" 2>/dev/null ;;
            ignored) guard_git ls-files --others --ignored --exclude-standard --directory > "$_gl_f.one" 2>/dev/null ;;
            tracked) _gl_max="$GUARD_GIT_MAX_TRACKED"; guard_git ls-files > "$_gl_f.one" 2>/dev/null ;;
            *) false ;;
        esac || { rm -f "$_gl_f.tmp" "$_gl_f.one"; return 1; }
        if [ "$(wc -l < "$_gl_f.one")" -gt "$_gl_max" ]; then
            rm -f "$_gl_f.tmp" "$_gl_f.one"; return 1
        fi
        cat "$_gl_f.one" >> "$_gl_f.tmp"
    done
    rm -f "$_gl_f.one"
    LC_ALL=C sort -u "$_gl_f.tmp" > "$_gl_f" 2>/dev/null || { rm -f "$_gl_f" "$_gl_f.tmp"; return 1; }
    rm -f "$_gl_f.tmp"
}
# guard_git_names FILE: the first five lines of FILE, comma-separated, and how
# many more.
guard_git_names() {
    _gn_n=$(wc -l < "$1" | tr -d ' ')
    _gn_s=$(head -n 5 "$1" | awk 'NR > 1 { printf ", " } { printf "%s", $0 }')
    [ "$_gn_n" -le 5 ] || _gn_s="$_gn_s and $((_gn_n - 5)) more"
    printf '%s' "$_gn_s"
}
# guard_git_new BEFORE AFTER: the AFTER lines that are new. A line is not new
# when the same path, a folder above it, or a path below it is in BEFORE (a
# folder git lists whole now and listed file by file before stays).
guard_git_new() {
    awk -v before="$1" '
        function key(p) { sub(/\/+$/, "", p); return p }
        FILENAME == before {
            k = key($0); if (k == "") next
            seen[k] = 1
            while ((i = match(k, /\/[^\/]*$/)) > 0) { k = substr(k, 1, i - 1); under[k] = 1 }
            next
        }
        {
            k = key($0); if (k == "" || k == ".") next
            if ((k in seen) || (k in under)) next
            a = k; old = 0
            while ((i = match(a, /\/[^\/]*$/)) > 0) { a = substr(a, 1, i - 1); if (a in seen) { old = 1; break } }
            if (!old) print k
        }' "$1" "$2"
}
# guard_git_keep PATH OUTREL: true for a path the git pass must leave: the SBOM
# (OUTREL, relative to the tree), a folder that holds it, or a file of the same
# run named after it (<prefix>_conda.cdx.json, <bom>.tmp).
guard_git_keep() {
    [ -n "$2" ] || return 1
    case "$2" in "$1"|"$1"/*) return 0 ;; esac
    case "$1" in "${2%_bom.json}"_*|"$2".*) return 0 ;; esac
    return 1
}

# The lists hold one path per line, so a name with a newline in it would
# split into two entries, and the second could name another file. POSIX sh
# (dash, busybox ash: whichever the cdxgen image has) cannot read
# NUL-separated input, so find leaves out every path that holds a newline:
# such a path is never copied, put back or removed. guard_entry_ok then checks
# every entry again before it is used, which also covers a list written by an
# older script.

# guard_entry_ok PATH: true for a ./-relative entry of the lists that stays
# inside the tree: no absolute path, no . or .. component, no trailing slash,
# no newline, and the folder that holds it resolves (pwd -P) inside
# $_src_real, the real tree root. Sets _ge_par to that resolved folder and
# _ge_base to the last name, which the callers act on from inside _ge_par.
# Run from the tree root.
guard_entry_ok() {
    case "$1" in ./?*) ;; *) return 1 ;; esac
    case "${1#./}" in
        .|..|/*|../*|./*|*/..|*/../*|*/.|*/./*|*/|*'
'*) return 1 ;;
    esac
    [ -n "${_src_real:-}" ] || return 1
    _ge_par=$(cd "$(dirname "$1")" 2>/dev/null && pwd -P) || return 1
    _ge_base=$(basename "$1")
    case "$_ge_base" in ''|.|..) return 1 ;; esac
    case "$_ge_par" in "$_src_real"|"$_src_real"/*) return 0 ;; esac
    return 1
}

# guard_put_back SAVED: copy the saved regular file SAVED over $_ge_base in
# $_ge_par (both set by guard_entry_ok). The copy goes to a new file in the
# same folder first and is then renamed over the name, so a link found there
# is replaced, not written through.
guard_put_back() {
    ( cd "$_ge_par" 2>/dev/null || exit 1
      _gpb_tmp=".$_ge_base.bomlens-guard.$$"
      rm -f -- "$_gpb_tmp" 2>/dev/null
      if cp -p "$1" "$_gpb_tmp" 2>/dev/null && mv -f -- "$_gpb_tmp" "$_ge_base" 2>/dev/null; then
          exit 0
      fi
      rm -f -- "$_gpb_tmp" 2>/dev/null
      exit 1 )
}

# guard_saved_ok SAVED: true when SAVED (a file under the snapshot's tree/) is
# a regular file, not a link, and the folder that holds it resolves inside
# $_g_tree_real, the snapshot's own tree/ folder.
guard_saved_ok() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    [ -n "${_g_tree_real:-}" ] || return 1
    _gs_par=$(cd "$(dirname "$1")" 2>/dev/null && pwd -P) || return 1
    case "$_gs_par" in "$_g_tree_real"|"$_g_tree_real"/*) return 0 ;; esac
    return 1
}

# guard_paths_out: what find prints, as guard_paths returns it: the list
# sorted, or (nl) how many NUL-separated paths came in.
guard_paths_out() {
    if [ "$_gact" = -print0 ]; then
        tr -dc '\000' | wc -c | tr -d ' '
    else
        LC_ALL=C sort
    fi
}

# guard_paths f|d [version] [nl]: the resolver-owned files (f) or build
# folders (d), one per line. With nl, instead the number of such paths whose
# names hold a newline (the ones the lists leave out).
guard_paths() {
    _gv="${2:-$GUARD_NAMES_VERSION}"
    _gnl='
'
    if [ "${3:-}" = nl ]; then
        _gnot=""; _gact=-print0
    else
        _gnot=1; _gact=-print
    fi
    if [ "$1" = "f" ]; then
        if [ "$_gv" -ge 5 ]; then
            find . -maxdepth 4 \( -name .git -o -name node_modules -o -name vendor \) -prune -o -type f ${_gnot:+"!"} -path "*$_gnl*" \
                \( -name go.mod -o -name go.sum -o -name Cargo.lock -o -name Gemfile.lock \
                   -o -name Package.resolved -o -name package-lock.json \
                   -o -name composer.lock -o -name composer.json -o -name requirements.txt \) "$_gact" 2>/dev/null | guard_paths_out
        elif [ "$_gv" -ge 3 ]; then
            find . -maxdepth 4 \( -name .git -o -name node_modules -o -name vendor \) -prune -o -type f ${_gnot:+"!"} -path "*$_gnl*" \
                \( -name go.mod -o -name go.sum -o -name Cargo.lock -o -name Gemfile.lock \
                   -o -name Package.resolved -o -name package-lock.json \
                   -o -name composer.lock -o -name composer.json \) "$_gact" 2>/dev/null | guard_paths_out
        else
            find . -maxdepth 4 \( -name .git -o -name node_modules \) -prune -o -type f ${_gnot:+"!"} -path "*$_gnl*" \
                \( -name go.mod -o -name go.sum -o -name Cargo.lock -o -name Gemfile.lock \
                   -o -name Package.resolved -o -name package-lock.json \
                   -o -name composer.lock \) "$_gact" 2>/dev/null | guard_paths_out
        fi
    else
        # Directory names accumulate by version; "$@" carries them into one find.
        set -- -name .gradle -o -name .build -o -name build -o -name target \
               -o -name node_modules -o -name __pycache__ -o -name .venv
        [ "$_gv" -lt 2 ] || set -- "$@" -o -name vendor -o -name obj -o -name bin
        [ "$_gv" -lt 4 ] || set -- "$@" -o -name '*.egg-info'
        find . -maxdepth 4 -name .git -prune -o -type d ${_gnot:+"!"} -path "*$_gnl*" \( "$@" \) \
            "$_gact" -prune 2>/dev/null | guard_paths_out
    fi
}

# guard_dir_remove DIR: remove a snapshot folder. When the folder itself
# cannot go, because it is a mount point (the web UI and entrypoint.sh mount
# the record at $GUARD_STATE_ROOT/<key>), only its contents are removed and
# the folder stays, empty, without an error line. A link is removed as a link.
guard_dir_remove() {
    [ -n "$1" ] || return 0
    if [ -L "$1" ] || [ ! -d "$1" ]; then
        rm -rf -- "$1"
        return 0
    fi
    rm -rf -- "${1:?}"/* "${1:?}"/.[!.]* "${1:?}"/..?*
    rmdir -- "$1" 2>/dev/null || true
}

guard_snapshot() {
    opted_out "${BOMLENS_KEEP_BUILD_OUTPUT:-}" && { log "source-tree guard off (BOMLENS_KEEP_BUILD_OUTPUT)"; return 0; }
    # Host-persistent guard state (BOMLENS_GUARD_ID, /bomlens-state -- see the
    # restore-only branch near the bottom of this file): when the caller wired
    # both up, this snapshot survives a SIGKILL that never lets guard_restore
    # run, so a later invocation can finish the restore. Falls back to the
    # normal ephemeral dir when either is absent (unset key, older caller,
    # no /bomlens-state mount) -- unchanged from before this existed.
    if [ -n "${BOMLENS_GUARD_ID:-}" ] && [ -d "$GUARD_STATE_ROOT" ]; then
        GUARD_DIR="$GUARD_STATE_ROOT/$BOMLENS_GUARD_ID"
        mkdir -p "$GUARD_DIR" 2>/dev/null || GUARD_DIR=""
    fi
    [ -n "$GUARD_DIR" ] || GUARD_DIR=$(mktemp -d 2>/dev/null) || { GUARD_DIR=""; return 0; }
    # Wrappers without the executable bit: cdxgen sets the bit before it runs
    # them, so the restore clears it again.
    GUARD_NOEXEC=""
    for _w in gradlew mvnw; do
        [ -f "$_w" ] && [ ! -x "$_w" ] && GUARD_NOEXEC="$GUARD_NOEXEC $_w"
    done
    guard_paths f > "$GUARD_DIR/files.before" 2>/dev/null
    guard_paths d > "$GUARD_DIR/dirs.before" 2>/dev/null
    _src_real=$(pwd -P)
    # A tree/ left in a reused state folder is not this snapshot's.
    rm -rf "$GUARD_DIR/tree" 2>/dev/null
    while IFS= read -r _f; do
        guard_entry_ok "$_f" || continue
        mkdir -p "$GUARD_DIR/tree/$(dirname "$_f")" 2>/dev/null
        cp -p "$_f" "$GUARD_DIR/tree/$_f" 2>/dev/null
    done < "$GUARD_DIR/files.before"
    # The git list, and the SBOM path it must leave (the restore-only mode has
    # no SBOM path of its own). Skipped for version 5 and below, and when this
    # is not a git work tree or git cannot list it in time.
    rm -f "$GUARD_DIR/git.before" "$GUARD_DIR/git.out" 2>/dev/null
    if [ "$GUARD_NAMES_VERSION" -ge 6 ] && command -v git >/dev/null 2>&1 \
       && [ "$(git -c safe.directory='*' -c core.fsmonitor=false -c core.hooksPath=/dev/null rev-parse --is-inside-work-tree 2>/dev/null)" = "true" ]; then
        if guard_git_list "$GUARD_DIR/git.before" tracked untracked ignored; then
            printf '%s\n' "$OUT" > "$GUARD_DIR/git.out" 2>/dev/null
        else
            log "source-tree guard: git could not list the files here (failed, took over ${GUARD_GIT_TIMEOUT}s or a list over its limit); only resolver-owned files and build folders are put back"
        fi
    elif [ "$GUARD_NAMES_VERSION" -ge 6 ] && { [ -e .git ] || [ -L .git ]; }; then
        # A worktree or submodule checkout: its .git file names a folder that
        # is not in this container.
        log "source-tree guard: .git is here but git cannot read it (a worktree or submodule whose git folder is not mounted, or no git in this image); only resolver-owned files and build folders are put back"
    fi
    # Written last: the restore-only mode below finishes a snapshot only when
    # this file is there, so a run stopped while the lists were being written
    # leaves nothing it would act on.
    echo "$GUARD_NAMES_VERSION" > "$GUARD_DIR/names.version" 2>/dev/null
}

# guard_git_tracked PATH: true when PATH (relative to the current folder) is
# tracked by git. Used only to keep a path the restore would otherwise remove;
# without git, or outside a work tree, nothing counts as tracked.
# safe.directory: the tree is often owned by another uid than this container's.
guard_git_tracked() {
    [ "${_g_git:-0}" = 1 ] || return 1
    git -c safe.directory='*' -c core.fsmonitor=false -c core.hooksPath=/dev/null \
        ls-files --error-unmatch -- "$1" >/dev/null 2>&1
}

# Idempotent: clears GUARD_DIR first, so the explicit call and the trap that
# covers an abort (docker stop, cdxgen crash) cannot both run the restore.
guard_restore() {
    [ -n "$GUARD_DIR" ] || return 0
    _g="$GUARD_DIR"; GUARD_DIR=""
    cd "$SRC" 2>/dev/null || { guard_dir_remove "$_g"; return 0; }
    for _w in ${GUARD_NOEXEC:-}; do
        [ -x "$_w" ] && chmod a-x "$_w" 2>/dev/null
    done
    GUARD_NOEXEC=""
    # Without both lists there is nothing to compare with: every resolver-owned
    # path would read as new and be removed. Drop the state instead.
    if [ ! -f "$_g/files.before" ] || [ ! -f "$_g/dirs.before" ]; then
        log "source-tree snapshot incomplete; nothing restored or removed"
        guard_dir_remove "$_g"
        return 0
    fi
    _g_git=0
    if command -v git >/dev/null 2>&1 \
       && [ "$(git -c safe.directory='*' -c core.fsmonitor=false -c core.hooksPath=/dev/null rev-parse --is-inside-work-tree 2>/dev/null)" = "true" ]; then
        _g_git=1
    fi
    _rst=0; _del=0
    # _gskip: list entries left as they are (outside the tree, or not a
    # plain relative path). _gbad: saved copies that are not regular files.
    _gskip=0; _gbad=0
    _src_real=$(pwd -P)
    # tree/ itself must be the snapshot's own folder, not a link to another.
    _g_tree_real=$(cd "$_g/tree" 2>/dev/null && pwd -P) || _g_tree_real=""
    [ "$_g_tree_real" = "$(cd "$_g" 2>/dev/null && pwd -P)/tree" ] && [ ! -L "$_g/tree" ] || _g_tree_real=""
    while IFS= read -r _f; do
        [ -n "$_f" ] || continue
        guard_entry_ok "$_f" || { _gskip=$((_gskip + 1)); continue; }
        [ -e "$_g/tree/$_f" ] || [ -L "$_g/tree/$_f" ] || continue
        guard_saved_ok "$_g/tree/$_f" || { _gbad=$((_gbad + 1)); continue; }
        # Untouched file: leave it alone (keeps the log honest and the mtime
        # stable). Without cmp we simply copy back — same result, noisier count.
        if [ ! -L "$_f" ] && command -v cmp >/dev/null 2>&1 && cmp -s "$_g/tree/$_f" "$_f" 2>/dev/null; then
            continue
        fi
        guard_put_back "$_g/tree/$_f" && _rst=$((_rst + 1))
    done < "$_g/files.before"
    # A snapshot written by an older script has no version file (1) and is
    # finished with the names it was written under.
    _gnv=$(cat "$_g/names.version" 2>/dev/null)
    case "$_gnv" in ''|*[!0-9]*) _gnv=1 ;; esac
    guard_paths f "$_gnv" > "$_g/files.after" 2>/dev/null
    while IFS= read -r _f; do
        [ -n "$_f" ] || continue
        guard_entry_ok "$_f" || { _gskip=$((_gskip + 1)); continue; }
        # Never the SBOM itself: the web-UI path asks cdxgen to write it inside
        # the tree when the run folder is not on a shared mount.
        [ "$SRC/${_f#./}" = "$OUT" ] && continue
        grep -qxF "$_f" "$_g/files.before" 2>/dev/null && continue
        if guard_git_tracked "$_f"; then
            log "WARN: $_f is tracked by git; left in place"
            continue
        fi
        ( cd "$_ge_par" 2>/dev/null && rm -f -- "$_ge_base" 2>/dev/null ) && _del=$((_del + 1))
    done < "$_g/files.after"
    guard_paths d "$_gnv" > "$_g/dirs.after" 2>/dev/null
    while IFS= read -r _d; do
        [ -n "$_d" ] || continue
        guard_entry_ok "$_d" || { _gskip=$((_gskip + 1)); continue; }
        # find lists no links, but one can take a folder's place after the
        # list was made: the link itself is removed below, never its target.
        [ -d "$_d" ] || [ -L "$_d" ] || continue
        grep -qxF "$_d" "$_g/dirs.before" 2>/dev/null && continue
        if guard_git_tracked "$_d"; then
            log "WARN: $_d holds files tracked by git; left in place"
            continue
        fi
        ( cd "$_ge_par" 2>/dev/null && rm -rf -- "$_ge_base" 2>/dev/null ) && _del=$((_del + 1))
        # Drop the parents the run created on the way (gradle's app/build leaves
        # an empty app/ behind when the module dir itself is new). rmdir refuses
        # a non-empty directory, so a real module dir survives; the tree root (.)
        # is never a candidate.
        _p=$(dirname "$_d")
        [ "$_p" != "." ] && rmdir -p "$_p" 2>/dev/null
    done < "$_g/dirs.after"
    # The git list (version 6, see guard_git_list): what git lists as ignored
    # now and did not know before is removed; what is untracked and new is only
    # reported. Only a snapshot that has git.before is compared, so one written
    # by an older script, or one taken outside a work tree, is finished with the
    # names above alone, as is every snapshot in the restore-only mode.
    _gdel=""; _gquoted=0
    if [ -f "$_g/git.before" ] && [ "$_gnv" -ge 6 ] && [ "${GUARD_RESTORE_ONLY_RUN:-0}" = 1 ]; then
        log "source-tree guard: finishing an earlier run's snapshot; the git comparison is skipped, only resolver-owned files and build folders were put back"
    elif [ -f "$_g/git.before" ] && [ "$_gnv" -ge 6 ] && [ "$_g_git" = 1 ]; then
        if guard_git_list "$_g/git.ignored" ignored && guard_git_list "$_g/git.untracked" untracked; then
            _gdel=0
            _gout=$(cat "$_g/git.out" 2>/dev/null); [ -n "$_gout" ] || _gout="$OUT"
            case "$_gout" in
                "$SRC"/*) _gout="${_gout#"$SRC"/}" ;;
                "$_src_real"/*) _gout="${_gout#"$_src_real"/}" ;;
                *) _gout="" ;;
            esac
            guard_git_new "$_g/git.before" "$_g/git.ignored" > "$_g/git.new" 2>/dev/null
            : > "$_g/git.removed"
            while IFS= read -r _p; do
                case "$_p" in
                    '"'*) _gquoted=$((_gquoted + 1)); continue ;;
                    ''|.|..|/*|../*|*/..|*/../*|./*|*/./*) continue ;;
                esac
                guard_git_keep "$_p" "$_gout" && continue
                case "$_g" in "$SRC/$_p"|"$SRC/$_p"/*|"$_src_real/$_p"|"$_src_real/$_p"/*) continue ;; esac
                [ -e "./$_p" ] || [ -L "./$_p" ] || continue
                guard_git_tracked "$_p" && continue
                # The folder that holds it must be inside the tree (no link
                # out of it on the way).
                _gpar=$(cd "./$(dirname "./$_p")" 2>/dev/null && pwd -P) || continue
                case "$_gpar" in "$_src_real"|"$_src_real"/*) ;; *) continue ;; esac
                _gbase=$(basename "./$_p")
                case "$_gbase" in ''|.|..) continue ;; esac
                if ( cd "$_gpar" 2>/dev/null && rm -rf -- "$_gbase" 2>/dev/null ); then
                    _gdel=$((_gdel + 1))
                    printf '%s\n' "$_p" >> "$_g/git.removed"
                fi
            done < "$_g/git.new"
            # New and untracked, not ignored: possibly the user's own work.
            guard_git_new "$_g/git.before" "$_g/git.untracked" \
                | while IFS= read -r _p; do guard_git_keep "$_p" "$_gout" || printf '%s\n' "$_p"; done \
                > "$_g/git.kept" 2>/dev/null
        else
            log "source-tree guard: git could not list the files after the scan (failed, took over ${GUARD_GIT_TIMEOUT}s or a list over its limit); only resolver-owned files and build folders were put back"
        fi
    fi
    if [ -n "$_gdel" ]; then
        [ "$_rst" -gt 0 ] || [ "$_del" -gt 0 ] || [ "$_gdel" -gt 0 ] \
            && log "source tree restored ($_rst file(s) put back, $_del build artifact(s) removed, $_gdel other new path(s) removed)"
        [ "$_gdel" -eq 0 ] || log "new ignored paths removed: $(guard_git_names "$_g/git.removed")"
        [ "$_gquoted" -eq 0 ] || log "WARN: $_gquoted new ignored path(s) whose names git quotes were left in place"
        if [ -s "$_g/git.kept" ]; then
            log "WARN: $(wc -l < "$_g/git.kept" | tr -d ' ') new untracked path(s) appeared during the scan and were left in place (not ignored by git, so possibly your own): $(guard_git_names "$_g/git.kept")"
        fi
    else
        [ "$_rst" -gt 0 ] || [ "$_del" -gt 0 ] \
            && log "source tree restored ($_rst file(s) put back, $_del build artifact(s) removed)"
    fi
    _gnlf=$(guard_paths f "$_gnv" nl 2>/dev/null); _gnld=$(guard_paths d "$_gnv" nl 2>/dev/null)
    _gskip=$((_gskip + ${_gnlf:-0} + ${_gnld:-0}))
    [ "$_gskip" -eq 0 ] || log "WARN: $_gskip path(s) in the source tree were left as they are: the name holds a line break, or the path leads outside the scanned folder"
    [ "$_gbad" -eq 0 ] || log "WARN: $_gbad saved file(s) in the source-tree snapshot were not regular files and were not put back"
    guard_dir_remove "$_g"
    return 0
}

# ---------------------------------------------------------------------------
# Supervised execution — run a resolver command so an interrupt can actually
# stop it, instead of the interrupt being deferred until the command finishes
# on its own.
#
# A shell only runs a trap once it regains control; while it is blocked
# waiting on a foreground command, a caught signal does not preempt that wait
# (confirmed by measurement: `docker stop` with a 5-minute grace never let
# INT/TERM-based cleanup run against a plain foreground cdxgen invocation).
# Backgrounding the command and waiting on it explicitly changes that: the
# `wait` returns as soon as the signal arrives, so the trap can act right
# away — it just has to stop the command itself first.
#
# setsid gives the command its own process group (pgid == its own pid), so
# stopping it reaches the whole subtree it spawns (language tool -> package
# manager -> git clone, etc.) with one signal instead of depending on each
# level to forward it to the next. Confirmed present in these cdxgen images
# (debian-rust/golang124/ruby34/php84/dotnet9/swift, temurin-java21,
# python312, node20, the all-in-one image), and not checked in the other Java
# images source-detect.sh can pick (temurin-java8, java11, java17,
# temurin-java24, temurin-java25). Where it is missing, falls back to a
# /proc-based tree walk.
#
# _cg_pid / _cg_pgid track whatever is currently supervised, so stop_supervised
# and a trap can act on it without either needing to be passed the details.
_cg_pid=""
_cg_pgid=""
_have_setsid=0
command -v setsid >/dev/null 2>&1 && _have_setsid=1

_proc_kill_tree() {
    _pkt_root="$1"; _pkt_sig="$2"
    for _pkt_p in /proc/[0-9]*; do
        _pkt_pid=${_pkt_p#/proc/}
        [ -r "$_pkt_p/stat" ] || continue
        _pkt_ppid=$(awk '{print $4}' "$_pkt_p/stat" 2>/dev/null)
        [ "$_pkt_ppid" = "$_pkt_root" ] && _proc_kill_tree "$_pkt_pid" "$_pkt_sig"
    done
    kill "-$_pkt_sig" "$_pkt_root" 2>/dev/null
}

_supervised_alive() {
    if [ -n "$_cg_pgid" ]; then
        kill -0 "-$_cg_pgid" 2>/dev/null
    else
        kill -0 "$_cg_pid" 2>/dev/null
    fi
}

# Run CMD... in the background (its own process group via setsid when
# available) and block until it finishes, returning its exit code. Sets
# _cg_pid/_cg_pgid so stop_supervised (from a trap, or a caller's own
# deadline) can stop it.
run_supervised() {
    if [ "$_have_setsid" = 1 ]; then
        setsid "$@" &
        _cg_pid=$!
        _cg_pgid="$_cg_pid"
    else
        "$@" &
        _cg_pid=$!
        _cg_pgid=""
    fi
    wait "$_cg_pid"
    return $?
}

# Same as run_supervised, but returns 124 (matching the `timeout` command's
# convention) and stops the command itself if it is still running after
# TIMEOUT_SECONDS, instead of waiting for it indefinitely. Does not exit the
# script and does not touch GUARD_DIR — a caller times out one step and keeps
# going, distinct from the whole-script abort the INT/TERM traps below do.
run_supervised_timeout() {
    _rst_timeout="$1"; shift
    if [ "$_have_setsid" = 1 ]; then
        setsid "$@" &
        _cg_pid=$!
        _cg_pgid="$_cg_pid"
    else
        "$@" &
        _cg_pid=$!
        _cg_pgid=""
    fi
    _rst_n=0
    while kill -0 "$_cg_pid" 2>/dev/null; do
        if [ "$_rst_n" -ge "$_rst_timeout" ]; then
            stop_supervised
            return 124
        fi
        sleep 1
        _rst_n=$((_rst_n + 1))
    done
    wait "$_cg_pid"
    return $?
}

# Stop whatever run_supervised/run_supervised_timeout is currently tracking:
# TERM, wait for it to actually exit (not just accept that we asked), then
# KILL if it hasn't. Blocks (bounded) until the whole tree is confirmed gone,
# so a caller running guard_restore right after is not racing a resolver
# process still writing files. Idempotent; a no-op when nothing is tracked.
stop_supervised() {
    [ -n "$_cg_pid" ] || return 0
    if [ -n "$_cg_pgid" ]; then
        kill -TERM "-$_cg_pgid" 2>/dev/null
    else
        _proc_kill_tree "$_cg_pid" TERM
    fi
    _ss_n=0
    while [ "$_ss_n" -lt 50 ] && _supervised_alive; do
        sleep 0.2
        _ss_n=$((_ss_n + 1))
    done
    if _supervised_alive; then
        if [ -n "$_cg_pgid" ]; then
            kill -KILL "-$_cg_pgid" 2>/dev/null
        else
            _proc_kill_tree "$_cg_pid" KILL
        fi
        _ss_n=0
        while [ "$_ss_n" -lt 25 ] && _supervised_alive; do
            sleep 0.2
            _ss_n=$((_ss_n + 1))
        done
    fi
    _cg_pid=""; _cg_pgid=""
}

# The AI usage pass runs its mcp step in a background subshell (_au_bg) that
# supervises its own cdxgen. A trap asks it to stop first
# (signal_background_pass), stops the foreground command (stop_supervised)
# while it does, and then waits for it (wait_background_pass), so the two
# shutdowns overlap.
_au_bg=""
signal_background_pass() {
    [ -z "$_au_bg" ] || kill -TERM "$_au_bg" 2>/dev/null
}
wait_background_pass() {
    [ -n "$_au_bg" ] || return 0
    wait "$_au_bg" 2>/dev/null
    _au_bg=""
}

# Gradle daemon. The Gradle runs below use a daemon (GRADLE_DAEMON_ARG), and
# cdxgen, which runs Gradle with --daemon too, then reuses it instead of
# starting a JVM and Gradle again. GRADLE_USE_DAEMON, cdxgen's own setting,
# turns cdxgen's daemon off when it is false, 1 or default (the image's
# GRADLE_OPTS has org.gradle.daemon=false), and then these runs go without
# one as well, so no daemon waits unused while cdxgen runs.
case "${GRADLE_USE_DAEMON:-}" in
    false|1|default) GRADLE_DAEMON_ARG=--no-daemon ;;
    *) GRADLE_DAEMON_ARG=--daemon ;;
esac
# GRADLE_DAEMON_DIR, GRADLE_DAEMON_SH and GRADLE_DAEMON_CMD: the folder and the
# Gradle command (gradle_daemon_begin) that can stop the daemon; empty until a
# run may have started one. _gd_before: the Gradle daemons already running
# then, which are not ours to stop.
GRADLE_DAEMON_DIR=""; GRADLE_DAEMON_SH=""; GRADLE_DAEMON_CMD=""; _gd_before=""

# The process ids of the Gradle daemons running now, one per line. The class
# name is matched through [.] so that grep's own command line does not match.
# Globbing is turned on for the /proc pattern (a trap can fire inside a set -f
# stretch) and put back as it was.
gradle_daemon_pids() {
    [ -d /proc/self ] || return 0
    case $- in *f*) _gdp_f=1; set +f ;; *) _gdp_f="" ;; esac
    grep -alsE 'launcher[.]daemon[.]bootstrap[.]GradleDaemon' /proc/[0-9]*/cmdline 2>/dev/null \
        | sed -n 's|^/proc/\([0-9]*\)/cmdline$|\1|p'
    [ -z "$_gdp_f" ] || set -f
    return 0
}

# The Gradle daemons started since gradle_daemon_begin (by these runs, by
# cdxgen, by the R8 build), whatever Gradle version each runs.
gradle_daemon_ours() {
    gradle_daemon_pids | while read -r _gdo_p; do
        case " $_gd_before " in *" $_gdo_p "*) ;; *) echo "$_gdo_p" ;; esac
    done
}

gradle_daemon_begin() {
    [ "$GRADLE_DAEMON_ARG" = --daemon ] || return 0
    [ -z "$GRADLE_DAEMON_CMD" ] || return 0
    _gd_before=$(gradle_daemon_pids | tr '\n' ' ')
    GRADLE_DAEMON_DIR=$(pwd); GRADLE_DAEMON_SH="$GRADLEW_SH"; GRADLE_DAEMON_CMD="$GRADLEW"
}

# Stop the Gradle daemons this scan started, so none outlives the scan or
# keeps writing to the tree while guard_restore puts it back: `gradle --stop`
# with the Gradle that started it, for at most 5 seconds, then TERM and, after
# 2 seconds, KILL for any daemon still there (another Gradle version, a
# --stop that did not finish). With "now" (the traps) the --stop is left out
# and TERM comes at once, so a cancel stays within its grace time. Nothing
# runs when no daemon of ours is left (cdxgen stops its own after its run).
# Safe to call more than once.
gradle_daemon_stop() {
    [ -n "$GRADLE_DAEMON_CMD" ] || return 0
    _gds_left=$(gradle_daemon_ours)
    [ -n "$_gds_left" ] || return 0
    if [ "${1:-}" != now ]; then
        ( cd "$GRADLE_DAEMON_DIR" 2>/dev/null \
            && exec ${GRADLE_DAEMON_SH:+"$GRADLE_DAEMON_SH"} "$GRADLE_DAEMON_CMD" --stop ) >/dev/null 2>&1 &
        _gds_pid=$!
        _gds_n=0
        while kill -0 "$_gds_pid" 2>/dev/null && [ "$_gds_n" -lt 25 ]; do
            sleep 0.2; _gds_n=$((_gds_n + 1))
        done
        kill -KILL "$_gds_pid" 2>/dev/null
        wait "$_gds_pid" 2>/dev/null
        _gds_left=$(gradle_daemon_ours)
    fi
    if [ -n "$_gds_left" ]; then
        # shellcheck disable=SC2086  # one process id per word
        kill -TERM $_gds_left 2>/dev/null
        _gds_n=0
        while [ -n "$(gradle_daemon_ours)" ] && [ "$_gds_n" -lt 10 ]; do
            sleep 0.2; _gds_n=$((_gds_n + 1))
        done
        _gds_left=$(gradle_daemon_ours)
        # shellcheck disable=SC2086  # one process id per word
        [ -z "$_gds_left" ] || kill -KILL $_gds_left 2>/dev/null
    fi
    return 0
}

# After a Gradle step that ran out of time (rc 124): its client is stopped,
# but the daemon may still be busy with the build, and the next run would
# start a second one beside it.
gradle_daemon_timed_out() {
    [ "$1" -ne 124 ] || gradle_daemon_stop
    return 0
}
# --- end gradle daemon ---

# Time limits for the resolution steps below, run through prep_step. A first
# Gradle resolve (empty cache) can legitimately take well over 15 minutes, and
# losing dependencies to a timeout is worse than a slow scan, so Gradle steps
# get a longer budget than the rest. BOMLENS_PREP_TIMEOUT overrides both.
PREP_TIMEOUT_DEFAULT="${BOMLENS_PREP_TIMEOUT:-900}"
PREP_TIMEOUT_GRADLE="${BOMLENS_PREP_TIMEOUT:-1800}"

# Run one resolution step (LABEL, a timeout in seconds, then the command and
# its args) under run_supervised_timeout, so it is stopped like the rest if the
# scan is interrupted. Failure or a timeout (rc 124) is logged with the
# command's own stderr (last 20 lines) and recorded in PREP_FAILED, a
# space-separated list of labels a caller stamps onto the SBOM once cdxgen has
# run. Every label this scan actually calls, success or failure, also lands in
# PREP_APPLIED regardless of outcome: a manifest this project does not have
# (e.g. no go.mod) never calls prep_step at all, so PREP_APPLIED is what tells
# a reader "this ecosystem's step ran here" apart from "it never applied" --
# PREP_FAILED alone cannot, since both look the same (absent) to it. Never
# aborts the script; returns the command's exit code.
PREP_FAILED=""
PREP_APPLIED=""
prep_step() {
    _ps_label="$1"; _ps_timeout="$2"; shift 2
    case " $PREP_APPLIED " in
        *" $_ps_label "*) ;;
        *) PREP_APPLIED="${PREP_APPLIED:+$PREP_APPLIED }$_ps_label" ;;
    esac
    _ps_err=$(mktemp)
    run_supervised_timeout "$_ps_timeout" "$@" 2>"$_ps_err"
    _ps_rc=$?
    if [ "$_ps_rc" -ne 0 ]; then
        if [ "$_ps_rc" -eq 124 ]; then
            echo "[build-prep] $_ps_label: timed out after ${_ps_timeout}s" >&2
        else
            echo "[build-prep] $_ps_label: failed (rc=$_ps_rc)" >&2
        fi
        if [ -s "$_ps_err" ]; then
            # Gradle's own error (its "* What went wrong:" block) comes first:
            # the last lines of a long failure are often only a list of
            # dependency paths and "BUILD FAILED".
            _ps_wrong=$(gradle_what_went_wrong "$_ps_err" 2>/dev/null)
            if [ -n "$_ps_wrong" ]; then
                echo "[build-prep] $_ps_label: Gradle reported:" >&2
                printf '%s\n' "$_ps_wrong" | sed 's/^/[build-prep]   /' >&2
                prep_cause "$_ps_label" "$(gradle_error_cause "$_ps_err")"
                if grep -q 'android\.useAndroidX' "$_ps_err" 2>/dev/null; then
                    prep_hint android-useandroidx-missing
                    echo "[build-prep] $_ps_label: the build uses AndroidX libraries, but android.useAndroidX=true is not set. Add the line android.useAndroidX=true to gradle.properties in the project's top-level folder and scan again." >&2
                fi
            fi
            echo "[build-prep] $_ps_label said (last 20 lines):" >&2
            tail -20 "$_ps_err" | sed 's/^/[build-prep]   /' >&2
        fi
        # A Gradle toolchain this image has no JDK for. The marker line is
        # what the caller reads (java_retry_image in source-detect.sh) to run
        # this step again in the cdxgen image with that JDK.
        case "$_ps_label" in gradle-*)
            _ps_jdk=$(grep -oE '(Cannot find a Java installation on your machine|No (compatible|matching) toolchains found for request(ed)? (specification|filter))[^{]*\{languageVersion=[0-9]+' "$_ps_err" 2>/dev/null \
                | grep -oE '[0-9]+$' | grep -E '^[0-9]{1,3}$' | sort -n | tail -1)
            if [ -n "$_ps_jdk" ]; then
                echo "[build-prep] $_ps_label: Gradle asked for a Java $_ps_jdk toolchain, which this image does not have (java-toolchain-missing=$_ps_jdk)" >&2
            fi ;;
        esac
        case " $PREP_FAILED " in
            *" $_ps_label "*) ;;
            *) PREP_FAILED="${PREP_FAILED:+$PREP_FAILED }$_ps_label" ;;
        esac
    fi
    rm -f "$_ps_err"
    return "$_ps_rc"
}

# Record LABEL into PREP_APPLIED directly, with no command to run: for a
# manifest whose lock evidence is a file we only check for (a committed
# Gemfile.lock/Package.resolved/composer.lock/packages.lock.json), not a
# command whose failure prep_step would capture. Never touches PREP_FAILED --
# there is nothing here that can fail.
# Record a step as failed that does not run through prep_step (one that
# decides failure itself). Same list, recorded on the SBOM the same way.
mark_prep_failed() {
    case " $PREP_FAILED " in
        *" $1 "*) ;;
        *) PREP_FAILED="${PREP_FAILED:+$PREP_FAILED }$1" ;;
    esac
}

# Why a failed step failed, for the person reading the result. PREP_CAUSES
# holds one "label: sentence" line per step (the first cause found for it),
# PREP_HINTS a space-separated list of hint codes, each naming a cause with a
# fix of its own (resolutionHints in completeness-reasons.json). Both are
# recorded on the SBOM with the failed steps (bomlens:pipeline-step-cause,
# bomlens:resolution-hint), so the completeness result can name the cause and
# its fix in place of the general advice.
PREP_CAUSES=""
PREP_HINTS=""
prep_cause() {  # prep_cause <label> <sentence>
    [ -n "$2" ] || return 0
    _pc_nl='
'
    case "$_pc_nl$PREP_CAUSES" in *"$_pc_nl$1: "*) return 0 ;; esac
    PREP_CAUSES="${PREP_CAUSES:+$PREP_CAUSES$_pc_nl}$1: $2"
}
prep_hint() {
    case " $PREP_HINTS " in
        *" $1 "*) ;;
        *) PREP_HINTS="${PREP_HINTS:+$PREP_HINTS }$1" ;;
    esac
}

# The "* What went wrong:" block of a Gradle failure in FILE, up to its first
# blank line or "* Try:", at most 12 lines (a long list of dependency paths
# is cut there). Nothing when the file has no such block.
gradle_what_went_wrong() {
    awk '
        /^\* What went wrong:/ { on = 1; next }
        on && (/^[[:space:]]*$/ || /^\* (Try|Exception is|Get more help)/) { exit }
        on { if (++n > 12) { print "..."; exit } print }
    ' "$1" 2>/dev/null
}

# One sentence that names the cause of a Gradle failure in FILE: the first
# line of its "* What went wrong:" block and, when that line only says where
# it failed (a task, a configuration, a project), the first nested "> " line
# under it that says why (the last one when every one only says where).
# Control characters taken out, at most 300 characters.
gradle_error_cause() {
    gradle_what_went_wrong "$1" | awk '
        function where(x) { return x ~ /^(Execution failed for task|Could not resolve all (files|dependencies|artifacts|task dependencies) for configuration|A problem occurred (configuring|evaluating)|Could not determine the dependencies of task)/ }
        NR == 1 { first = $0; generic = where($0); next }
        generic && /^[[:space:]]*> / {
            why = $0; sub(/^[[:space:]]*> /, "", why)
            if (!where(why)) exit
        }
        END {
            s = first
            if (why != "") s = s " " why
            gsub(/[[:cntrl:]]/, " ", s); gsub(/[[:space:]]+/, " ", s)
            sub(/^ /, "", s); sub(/ $/, "", s)
            print substr(s, 1, 300)
        }'
}

# Take LABEL off PREP_FAILED: a step that failed once and then succeeded
# another way (the java-gradle runtime classpath read, then the plain warm-up).
unmark_prep_failed() {
    _upf=""
    for _upf_l in $PREP_FAILED; do
        [ "$_upf_l" = "$1" ] || _upf="${_upf:+$_upf }$_upf_l"
    done
    PREP_FAILED="$_upf"
}

# The user's Gradle settings (mounted read-only under $SETTINGS_ROOT/gradle)
# reach Gradle through a Gradle user home of this scan's own, a new folder
# under $TMPDIR (/tmp) that GRADLE_USER_HOME then names. gradle.properties,
# init.gradle, init.gradle.kts and init.d/* there are symbolic links to the
# mounted files; every other entry but daemon (wrapper, jdks, native, .tmp,
# notifications and the rest) links to the Gradle home the scan would
# otherwise use, the cache-gradle mount or $GRADLE_USER_HOME, so downloads
# still land in that home. caches is a folder of the scan's own, and so is
# each caches/<Gradle version> (those the home has, and the versions the
# wrapper and GRADLE_HOME name, made first with their transforms folder).
# These stay in the scan's folders (gradle_settings_local): the build cache,
# caches/build-cache-*, whose entries are task outputs; the configuration
# cache key, caches/<version>/cc-keystore; and, with a mounted init script,
# the build and init scripts Gradle compiles (string literals included), in
# caches/<version>/groovy-dsl and kotlin-dsl (scripts and scripts-remapped in
# older releases) and in caches/jars-*. Every other entry there, as it is
# when the scan starts (modules-2 always), is linked; a folder Gradle makes
# beside them during the scan (a transforms-*, modules-* or jars-* folder in
# caches, any other folder in caches/<version>) is copied into the home's
# caches at the end when the home has none by then. The mounted files are not copied
# into the home. A settings file the home already has is linked instead and
# the mounted one is not used (cache-gradle may be a user's own ~/.gradle);
# init.d gets the home's scripts and the mounted ones whose names the home
# does not use. The folder is removed on any exit, and goes with the
# container.
# Earlier releases copied the mounted files into the home, each scan listing
# what it copied, with checksums and its start time, in
# .bomlens-settings-copied.<run id> and removing them on exit, under a lock (a
# folder, .bomlens-settings.lock, taken over when older than two minutes). A
# file such a list names is a copy, not the user's own, so it is never
# linked. A list older than a day is cleaned up as if its scan had ended,
# here too, so a killed scan of an earlier release leaves nothing behind.
GRADLE_SETTINGS_HOME=""
GRADLE_SETTINGS_OVERLAY=""
GRADLE_SETTINGS_INIT="" # 1 when an init script is mounted
GRADLE_SETTINGS_STALE_SECS=86400
GRADLE_SETTINGS_LOCK_SECS=120
GRADLE_SETTINGS_FILES="gradle.properties init.gradle init.gradle.kts"

# --- cache hand-back helpers ------------------------------------------------
# cache_chown_has_effect DIR: probe whether a chown to HOST_UID:HOST_GID in DIR
# sticks. Makes a scratch file in DIR, chowns it, reads the owner back, removes
# it. Returns 0 when the owner changed, 1 when it did not (a mount that keeps
# its own owner mapping, a non-root user), and 0 as well when the probe cannot
# be run (no scratch file, no stat), so an unclear case keeps the hand-back.
cache_chown_has_effect() {
    _cp_f=$(mktemp "$1/.bomlens-chown-probe.XXXXXX" 2>/dev/null) || return 0
    chown "${HOST_UID}:${HOST_GID}" "$_cp_f" 2>/dev/null
    _cp_o=$(stat -c '%u:%g' "$_cp_f" 2>/dev/null || stat -f '%u:%g' "$_cp_f" 2>/dev/null)
    rm -f "$_cp_f"; _cp_f=""
    [ -n "$_cp_o" ] || return 0
    [ "$_cp_o" = "${HOST_UID}:${HOST_GID}" ]
}
# cache_handback_wanted DIR MOUNTINFO: should DIR be walked and chowned? No when
# it is not a mount point listed in MOUNTINFO (the cache was not mounted),
# when HOST_UID and HOST_GID are both 0 (root is already the owner the host wants), or when the
# probe shows chown has no effect there. Yes otherwise.
cache_handback_wanted() {
    [ -d "$1" ] && [ -r "$2" ] || return 1
    awk -v p="$1" '$5 == p { f = 1 } END { exit !f }' "$2" 2>/dev/null || return 1
    [ "${HOST_UID:-0}" != 0 ] || [ "${HOST_GID:-0}" != 0 ] || return 1
    cache_chown_has_effect "$1"
}
# userns_remapped: the same check as owner-handback.sh in the post-process
# image (this script runs alone in a language image, so it carries a copy).
userns_remapped() {
    _um_f="${BOMLENS_UID_MAP:-/proc/self/uid_map}"
    [ -r "$_um_f" ] || return 1
    awk '$1 == 0 { f = ($2 != 0) } END { exit !f }' "$_um_f" 2>/dev/null
}
# prep_handback: hand the build tree back to the host user. This image runs as
# root (-u 0:0), so the build steps (npm install, cargo/go fetch, the bom
# write) leave root-owned files in the mounted source dir. On Linux the host
# user then cannot clean its own project folder or the git/zip ingestion temp
# dir. HOST_UID/GID arrive via `docker run -e`; best-effort, never fail the
# prep on this. Run at the end, and before stage 1 stops early (exit 78).
prep_handback() {
    # In a user namespace (rootless engine, userns-remap) a chown to HOST_UID would
    # give the tree to a subordinate uid (owner-handback.sh).
    if [ -n "${HOST_UID:-}" ] && [ -n "${HOST_GID:-}" ] && userns_remapped; then
        echo "[INFO] This container runs in a user namespace (a rootless engine or userns-remap): the project folder's ownership is left as the engine maps it." >&2
    elif [ -n "${HOST_UID:-}" ] && [ -n "${HOST_GID:-}" ]; then
        chown -R "${HOST_UID}:${HOST_GID}" "$SRC" 2>/dev/null || true
        # The Maven and Gradle caches are host folders too (cache-maven,
        # cache-gradle): hand back what this run wrote there. Only a mounted one,
        # and only the files not already the host user's. A mount where a chown
        # from in here does not change the owner the host sees is left alone
        # (cache_handback_wanted).
        _co_acct="$( (getent passwd "$(id -u)" 2>/dev/null || true) | cut -d: -f6)"
        for _co_d in "$HOME/.m2" "${_co_acct:-/root}/.gradle"; do
            cache_handback_wanted "$_co_d" /proc/self/mountinfo || continue
            find "$_co_d" \( ! -user "$HOST_UID" -o ! -group "$HOST_GID" \) \
                -exec chown -h "${HOST_UID}:${HOST_GID}" {} + 2>/dev/null || true
        done
    fi
}
# --- end cache hand-back helpers --------------------------------------------

# What became of each settings file the caller mounted (the maven-settings,
# maven-settings-security, gradle-properties, gradle-init-script(-kts),
# gradle-init and npm-userconfig roles), for the result manifest: bomlens-stage1-config.json in
# the output folder, which stage 2 reads (docs/reference/engine-contract.md,
# "Caller configuration"). One line per file in CALLER_CONFIG_STATE:
# role, path (for a file of gradle-init), status and reason, tab-separated.
# BOMLENS_CALLER_CONFIG_ROLES names the roles the caller mounted, so a role
# whose file is not there is reported too; without it only the files present
# are. With BOMLENS_REQUIRE_CALLER_CONFIG=1 (or true) a file that could not be
# applied stops stage 1 with exit code 78 once the record is written.
CALLER_CONFIG_ROLES="maven-settings maven-settings-security gradle-properties gradle-init-script gradle-init-script-kts gradle-init npm-userconfig"
CALLER_CONFIG_STATE=""
CALLER_CONFIG_FILE="$(dirname "$OUT")/bomlens-stage1-config.json"
CALLER_CONFIG_EXIT=78

caller_config_required() {
    case "${BOMLENS_REQUIRE_CALLER_CONFIG:-}" in 1|true) return 0 ;; esac
    return 1
}

caller_config_declared() {
    case " ${BOMLENS_CALLER_CONFIG_ROLES:-} " in *" $1 "*) return 0 ;; esac
    return 1
}

# caller_config_set <role> <path> <status> [reason]: add or replace the entry.
# The values reach awk through the environment, which keeps a backslash as it
# is (-v would read it as an escape); a tab or line break in a file name, which
# would split the entry, is replaced.
caller_config_set() {
    [ -n "$CALLER_CONFIG_STATE" ] || return 0
    _ccs_tmp="$CALLER_CONFIG_STATE.new"
    _ccs_p="$(printf '%s' "$2" | tr '\t\n\r' '???')"
    # In place, so the entries keep the order they were first recorded in.
    CCS_ROLE="$1" CCS_PATH="$_ccs_p" CCS_LINE="$1	$_ccs_p	$3	${4:-}" awk -F '\t' '
        $1 == ENVIRON["CCS_ROLE"] && $2 == ENVIRON["CCS_PATH"] { print ENVIRON["CCS_LINE"]; done = 1; next } { print }
        END { if (!done) print ENVIRON["CCS_LINE"] }' "$CALLER_CONFIG_STATE" > "$_ccs_tmp" 2>/dev/null \
        && mv "$_ccs_tmp" "$CALLER_CONFIG_STATE"
    caller_config_write
}

# Write the record (a temporary file, then a rename, so stage 2 never reads a
# half-written one). Nothing is written when no settings file was mounted or
# declared, so a scan without one leaves its output folder as before.
caller_config_write() {
    [ -n "$CALLER_CONFIG_STATE" ] && [ -s "$CALLER_CONFIG_STATE" ] || return 0
    _ccw_req=false; caller_config_required && _ccw_req=true
    awk -F '\t' -v req="$_ccw_req" '
        function js(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/[\001-\037]/, "?", s); return "\"" s "\"" }
        { e = "{\"role\":" js($1) (($2 != "") ? ",\"path\":" js($2) : "") ",\"status\":" js($3) \
              ",\"reason\":" (($4 != "") ? js($4) : "null") "}"
          out = out (NR > 1 ? "," : "") e }
        END { printf "{\"version\":1,\"required\":%s,\"entries\":[%s]}\n", req, out }' \
        "$CALLER_CONFIG_STATE" > "$CALLER_CONFIG_FILE.tmp" 2>/dev/null \
        && mv -f "$CALLER_CONFIG_FILE.tmp" "$CALLER_CONFIG_FILE" 2>/dev/null \
        || rm -f "$CALLER_CONFIG_FILE.tmp" 2>/dev/null
    return 0
}

# Whether an entry is one the caller can act on: anything but applied and
# not_used (the tree has no build that reads the file).
caller_config_failures() {
    [ -n "$CALLER_CONFIG_STATE" ] && [ -f "$CALLER_CONFIG_STATE" ] || return 0
    awk -F '\t' -v only="${1:-}" '$3 != "applied" && $3 != "not_used" && (only == "" || $4 != only) {
        print $1 ($2 != "" ? " (" $2 ")" : "") ": " $3 ($4 != "" ? " (" $4 ")" : "") }' "$CALLER_CONFIG_STATE"
}

# Stop stage 1 when the caller asked for every mounted file to be applied and
# one was not. $1 is a reason left out of the check (not-reached, for the
# early check, which runs before the Gradle step).
caller_config_enforce() {
    caller_config_required || return 0
    _cce="$(caller_config_failures "${1:-}")"
    [ -n "$_cce" ] || return 0
    printf '%s\n' "$_cce" | while IFS= read -r _cce_l; do
        echo "[ERROR] a mounted settings file was not applied: $_cce_l" >&2
    done
    echo "[ERROR] BOMLENS_REQUIRE_CALLER_CONFIG is set, so stage 1 stops here (exit $CALLER_CONFIG_EXIT). Check that each settings file is mounted, is a readable file and, for Gradle, is not already in the Gradle user home; an npm user config may hold only //host/ credentials, registry, @scope:registry and resolution settings." >&2
    rc=$CALLER_CONFIG_EXIT
    # The exit skips the end of the script: the tree is put back and handed to
    # the host user first, as it is there.
    gradle_settings_remove; guard_restore; prep_handback
    exit "$CALLER_CONFIG_EXIT"
}

# caller_config_file_status <path>: not_found, unreadable or empty (usable).
caller_config_file_status() {
    if [ ! -e "$1" ]; then echo "not_found"
    elif [ ! -f "$1" ]; then echo "unreadable not-a-file"
    elif [ ! -r "$1" ]; then echo "unreadable no-read-permission"
    fi
}

# caller_config_split "<status> [reason]": into _cc_s and _cc_r.
caller_config_split() {
    _cc_s="${1%% *}"; _cc_r=""
    case "$1" in *" "*) _cc_r="${1#* }" ;; esac
}

gradle_settings_lock() {
    _gl_dir="$GRADLE_SETTINGS_HOME/.bomlens-settings.lock"
    _gl_tries=0
    while ! mkdir "$_gl_dir" 2>/dev/null; do
        _gl_tries=$((_gl_tries + 1))
        if [ -n "$(find "$_gl_dir" -maxdepth 0 -mmin +$((GRADLE_SETTINGS_LOCK_SECS / 60)) 2>/dev/null)" ] \
            || [ "$_gl_tries" -ge "$GRADLE_SETTINGS_LOCK_SECS" ]; then
            log "gradle: taking over a settings lock left in $GRADLE_SETTINGS_HOME"
            rmdir "$_gl_dir" 2>/dev/null
            mkdir "$_gl_dir" 2>/dev/null && return 0
        fi
        sleep 1
    done
}

gradle_settings_unlock() {
    rmdir "$GRADLE_SETTINGS_HOME/.bomlens-settings.lock" 2>/dev/null || true
}

# Whether a list other than $1 names the file $2.
gradle_settings_shared() {
    for _gh_m in "$GRADLE_SETTINGS_HOME"/.bomlens-settings-copied.*; do
        [ -f "$_gh_m" ] && [ "$_gh_m" != "$1" ] || continue
        awk -v p="$2" 'NR > 1 && $2 == p { f = 1 } END { exit !f }' "$_gh_m" && return 0
    done
    return 1
}

# Drop the list $1 and remove each file it names that still holds what was
# copied and that no other list names. Called under the lock.
gradle_settings_release() {
    [ -f "$1" ] || return 0
    awk 'NR > 1 { print $1 " " $2 }' "$1" | while IFS=' ' read -r _gr_sum _gr_f; do
        case "$_gr_f" in ""|/*|*..*) continue ;; esac
        [ -f "$GRADLE_SETTINGS_HOME/$_gr_f" ] || continue
        gradle_settings_shared "$1" "$_gr_f" && continue
        if [ "$(cksum < "$GRADLE_SETTINGS_HOME/$_gr_f" | tr ' ' '-')" = "$_gr_sum" ]; then
            rm -f "$GRADLE_SETTINGS_HOME/$_gr_f"
        else
            log "gradle: $GRADLE_SETTINGS_HOME/$_gr_f changed since it was copied; left in place"
        fi
    done
    rm -f "$1"
}

# Link $1 (an entry of the Gradle home or a mounted file) as $2 in this
# scan's Gradle home.
gradle_settings_ln() {
    ln -s "$1" "$GRADLE_SETTINGS_OVERLAY/$2" 2>/dev/null \
        || log "gradle: could not link $1 into this scan's Gradle home"
}

# The home's settings file $1 (relative): the user's own when it exists and
# no list of an earlier release names it.
gradle_settings_own() {
    { [ -e "$GRADLE_SETTINGS_HOME/$1" ] || [ -L "$GRADLE_SETTINGS_HOME/$1" ]; } \
        && ! gradle_settings_shared "" "$1"
}

# Whether a caches entry named $1 stays in the scan's Gradle home: the build
# cache (caches/build-cache-*), the configuration cache key
# (caches/<Gradle version>/cc-keystore), a copy another scan has not finished
# (gradle_settings_keep), and with a mounted init script
# (GRADLE_SETTINGS_INIT) the compiled build and init scripts
# (caches/<Gradle version>/groovy-dsl and kotlin-dsl; scripts and
# scripts-remapped in older Gradle releases; caches/jars-*).
gradle_settings_local() {
    case "$1" in
        build-cache-*|cc-keystore|.bomlens-copy.*) return 0 ;;
        groovy-dsl|kotlin-dsl|scripts|scripts-remapped|jars-*) [ -n "$GRADLE_SETTINGS_INIT" ] && return 0 ;;
    esac
    return 1
}

# The Gradle versions this scan may run, as far as they are known before the
# first Gradle run: the project's wrapper and the image's Gradle (GRADLE_HOME).
gradle_settings_versions() {
    if [ -f gradle/wrapper/gradle-wrapper.properties ]; then
        sed -n 's/^[[:space:]]*distributionUrl[[:space:]]*[=:].*gradle-\([0-9][0-9A-Za-z.]*\(-rc-[0-9]*\)\{0,1\}\)-[a-z]*\.zip.*/\1/p' \
            gradle/wrapper/gradle-wrapper.properties | head -1
    fi
    case "${GRADLE_HOME:-}" in */[0-9]*.[0-9]*) printf '%s\n' "${GRADLE_HOME##*/}" ;; esac
}

# Copy the folder $1 to the name $2 (absent) beside where it goes: into a new
# temporary folder there, without following links, then renamed with mv -T
# (GNU coreutils and busybox, in every image), which never enters a folder
# another scan made meanwhile. Anything that fails is left out.
gradle_settings_keep() {
    _gk_tmp=$(mktemp -d "${2%/*}/.bomlens-copy.XXXXXX" 2>/dev/null) || return 0
    if cp -a "$1/." "$_gk_tmp/" 2>/dev/null && chmod 755 "$_gk_tmp" 2>/dev/null \
        && [ ! -e "$2" ] && mv -T "$_gk_tmp" "$2" 2>/dev/null; then
        log "gradle: the new ${2#"$GRADLE_SETTINGS_HOME/"} kept in $GRADLE_SETTINGS_HOME"
    fi
    rm -rf "$_gk_tmp"
}

gradle_settings_link() {
    [ -z "$GRADLE_SETTINGS_HOME" ] || return 0
    GRADLE_SETTINGS_HOME="${GRADLE_USER_HOME:-}"
    if [ -z "$GRADLE_SETTINGS_HOME" ]; then
        _gs_acct="$( (getent passwd "$(id -u)" 2>/dev/null || true) | cut -d: -f6)"
        GRADLE_SETTINGS_HOME="${_gs_acct:-/root}/.gradle"
    fi
    _gs_mounted=""
    for _gs_p in $GRADLE_SETTINGS_FILES; do
        [ -f "${SETTINGS_ROOT:-}/gradle/$_gs_p" ] && _gs_mounted=1
    done
    for _gs_p in "${SETTINGS_ROOT:-}/gradle/init.d/"*; do
        [ -f "$_gs_p" ] && _gs_mounted=1
    done
    # Nothing mounted and no list to look at: nothing to do.
    if [ -z "$_gs_mounted" ]; then
        set -- "$GRADLE_SETTINGS_HOME"/.bomlens-settings-copied.*
        [ -f "$1" ] || return 0
    fi
    if ! mkdir -p "$GRADLE_SETTINGS_HOME" 2>/dev/null; then
        log "gradle: $GRADLE_SETTINGS_HOME cannot be written; the mounted Gradle settings are not used"
        caller_config_gradle_all ignored home-not-writable
        caller_config_enforce
        return 0
    fi
    # Lists a day old: their scans are taken to have ended.
    set -- "$GRADLE_SETTINGS_HOME"/.bomlens-settings-copied.*
    if [ -f "$1" ]; then
        _gs_now=$(date +%s)
        gradle_settings_lock
        for _gs_m in "$GRADLE_SETTINGS_HOME"/.bomlens-settings-copied.*; do
            [ -f "$_gs_m" ] || continue
            _gs_t=$(awk 'NR == 1 && $1 == "time" { print $2 }' "$_gs_m")
            case "$_gs_t" in ""|*[!0-9]*) _gs_t=0 ;; esac
            [ $((_gs_now - _gs_t)) -gt "$GRADLE_SETTINGS_STALE_SECS" ] && gradle_settings_release "$_gs_m"
        done
        gradle_settings_unlock
    fi
    [ -n "$_gs_mounted" ] || return 0
    if ! GRADLE_SETTINGS_OVERLAY=$(mktemp -d "${TMPDIR:-/tmp}/bomlens-gradle-home.XXXXXX" 2>/dev/null); then
        GRADLE_SETTINGS_OVERLAY=""
        log "gradle: no folder for this scan's Gradle home could be made; the mounted Gradle settings are not used"
        caller_config_gradle_all ignored link-failed
        caller_config_enforce
        return 0
    fi
    # What Gradle keeps in its home, made in the cache first so that it is
    # linked and what Gradle downloads stays there.
    for _gs_d in caches caches/modules-2 jdks native wrapper .tmp notifications; do
        mkdir -p "$GRADLE_SETTINGS_HOME/$_gs_d" 2>/dev/null || true
    done
    for _gs_d in $(gradle_settings_versions); do
        mkdir -p "$GRADLE_SETTINGS_HOME/caches/$_gs_d/transforms" 2>/dev/null || true
    done
    # Copies a scan could not finish (gradle_settings_keep), a day old.
    find "$GRADLE_SETTINGS_HOME/caches" -mindepth 1 -maxdepth 2 -type d -name '.bomlens-copy.*' -mmin +1440 \
        -prune -exec rm -rf {} + 2>/dev/null || true
    # A mounted init script: Gradle compiles it into the caches.
    GRADLE_SETTINGS_INIT=""
    for _gs_p in "${SETTINGS_ROOT:-}/gradle/init.gradle" "${SETTINGS_ROOT:-}/gradle/init.gradle.kts" \
            "${SETTINGS_ROOT:-}/gradle/init.d/"*; do
        [ -f "$_gs_p" ] && GRADLE_SETTINGS_INIT=1
    done
    for _gs_e in "$GRADLE_SETTINGS_HOME"/* "$GRADLE_SETTINGS_HOME"/.[!.]* "$GRADLE_SETTINGS_HOME"/..?*; do
        { [ -e "$_gs_e" ] || [ -L "$_gs_e" ]; } || continue
        _gs_n="${_gs_e##*/}"
        case " $GRADLE_SETTINGS_FILES init.d " in *" $_gs_n "*) continue ;; esac
        # The daemon's registry and logs stay in the scan's home: build-prep
        # stops its daemon at the end, so there is nothing to reuse.
        case "$_gs_n" in .bomlens-settings-copied.*|.bomlens-settings.lock|daemon) continue ;; esac
        if [ "$_gs_n" = caches ] && [ -d "$_gs_e" ]; then
            mkdir "$GRADLE_SETTINGS_OVERLAY/caches"
            for _gs_c in "$_gs_e"/* "$_gs_e"/.[!.]*; do
                { [ -e "$_gs_c" ] || [ -L "$_gs_c" ]; } || continue
                _gs_cn="${_gs_c##*/}"
                case "$_gs_cn" in
                    [0-9]*.[0-9]*)
                        # caches/<Gradle version>: its own folder, every
                        # entry linked but those gradle_settings_local keeps.
                        if [ -d "$_gs_c" ] && [ ! -L "$_gs_c" ]; then
                            mkdir "$GRADLE_SETTINGS_OVERLAY/caches/$_gs_cn"
                            for _gs_v in "$_gs_c"/* "$_gs_c"/.[!.]*; do
                                { [ -e "$_gs_v" ] || [ -L "$_gs_v" ]; } || continue
                                gradle_settings_local "${_gs_v##*/}" && continue
                                gradle_settings_ln "$_gs_v" "caches/$_gs_cn/${_gs_v##*/}"
                            done
                        fi
                        continue ;;
                esac
                gradle_settings_local "$_gs_cn" && continue
                gradle_settings_ln "$_gs_c" "caches/$_gs_cn"
            done
            continue
        fi
        gradle_settings_ln "$_gs_e" "$_gs_n"
    done
    for _gs_f in $GRADLE_SETTINGS_FILES; do
        if gradle_settings_own "$_gs_f"; then
            gradle_settings_ln "$GRADLE_SETTINGS_HOME/$_gs_f" "$_gs_f"
            [ ! -f "$SETTINGS_ROOT/gradle/$_gs_f" ] \
                || log "gradle: $GRADLE_SETTINGS_HOME/$_gs_f already exists; the mounted one is not used"
            [ ! -f "$SETTINGS_ROOT/gradle/$_gs_f" ] \
                || caller_config_gradle_linked "$_gs_f" "$SETTINGS_ROOT/gradle/$_gs_f" ignored already-present
        elif [ -f "$SETTINGS_ROOT/gradle/$_gs_f" ]; then
            gradle_settings_ln "$SETTINGS_ROOT/gradle/$_gs_f" "$_gs_f"
            log "gradle: using the mounted $_gs_f"
            caller_config_gradle_linked "$_gs_f" "$SETTINGS_ROOT/gradle/$_gs_f"
        fi
    done
    if [ -d "$GRADLE_SETTINGS_HOME/init.d" ] || [ -d "$SETTINGS_ROOT/gradle/init.d" ]; then
        mkdir "$GRADLE_SETTINGS_OVERLAY/init.d"
        for _gs_e in "$GRADLE_SETTINGS_HOME/init.d"/* "$GRADLE_SETTINGS_HOME/init.d"/.[!.]*; do
            { [ -e "$_gs_e" ] || [ -L "$_gs_e" ]; } || continue
            gradle_settings_own "init.d/${_gs_e##*/}" || continue
            gradle_settings_ln "$_gs_e" "init.d/${_gs_e##*/}"
        done
        for _gs_p in "$SETTINGS_ROOT/gradle/init.d/"*; do
            [ -f "$_gs_p" ] || continue
            _gs_f="init.d/${_gs_p##*/}"
            if [ -e "$GRADLE_SETTINGS_OVERLAY/$_gs_f" ] || [ -L "$GRADLE_SETTINGS_OVERLAY/$_gs_f" ]; then
                log "gradle: $GRADLE_SETTINGS_HOME/$_gs_f already exists; the mounted one is not used"
                caller_config_gradle_linked "$_gs_f" "$_gs_p" ignored already-present
            else
                gradle_settings_ln "$_gs_p" "$_gs_f"
                log "gradle: using the mounted $_gs_f"
                caller_config_gradle_linked "$_gs_f" "$_gs_p"
            fi
        done
    fi
    export GRADLE_USER_HOME="$GRADLE_SETTINGS_OVERLAY"
    caller_config_enforce
}

# The record entry of one Gradle settings file, by its name under
# $SETTINGS_ROOT/gradle: caller_config_gradle_file <name> <status> [reason].
caller_config_gradle_file() {
    case "$1" in
        gradle.properties) caller_config_set gradle-properties "" "$2" "${3:-}" ;;
        init.gradle) caller_config_set gradle-init-script "" "$2" "${3:-}" ;;
        init.gradle.kts) caller_config_set gradle-init-script-kts "" "$2" "${3:-}" ;;
        # Gradle runs only these from init.d.
        init.d/*.gradle|init.d/*.gradle.kts) caller_config_set gradle-init "$1" "$2" "${3:-}" ;;
    esac
}

# Set every Gradle entry still waiting for the Gradle step (not-reached).
caller_config_gradle_all() {
    [ -n "$CALLER_CONFIG_STATE" ] && [ -f "$CALLER_CONFIG_STATE" ] || return 0
    awk -F '\t' '$1 ~ /^gradle-/ && $4 == "not-reached" { print $1 "\t" $2 }' "$CALLER_CONFIG_STATE" \
        | while IFS="$(printf '\t')" read -r _cga_r _cga_p; do
            caller_config_set "$_cga_r" "$_cga_p" "$1" "${2:-}"
        done
}

# The record entry of a mounted Gradle file at the link step:
# caller_config_gradle_linked <name> <mounted path> [status reason]. Without a
# status, applied when this scan's Gradle home links to it, else ignored
# (link-failed). A file the early check found unreadable keeps that entry.
caller_config_gradle_linked() {
    [ -r "$2" ] || return 0
    if [ -n "${3:-}" ]; then
        caller_config_gradle_file "$1" "$3" "${4:-}"
    elif [ "$(readlink "$GRADLE_SETTINGS_OVERLAY/$1" 2>/dev/null)" = "$2" ]; then
        caller_config_gradle_file "$1" applied
    else
        caller_config_gradle_file "$1" ignored link-failed
    fi
}

# This scan's Gradle home goes. rm does not follow the links, so what they
# point at stays. A Gradle process still ending may write into it meanwhile,
# so it is tried a few times. Safe to call more than once.
gradle_settings_remove() {
    [ -n "${GRADLE_SETTINGS_OVERLAY:-}" ] || return 0
    # A data cache the home did not have when the scan started goes into the
    # home's caches (gradle_settings_keep): a transforms-*, modules-* or
    # jars-* folder in the scan's own caches, and a folder in its
    # caches/<Gradle version>, other than those gradle_settings_local keeps.
    # One the home has by then is left, and so is everything
    # gradle_settings_local names.
    if [ -d "$GRADLE_SETTINGS_OVERLAY/caches" ] && [ ! -L "$GRADLE_SETTINGS_OVERLAY/caches" ] \
        && [ -d "$GRADLE_SETTINGS_HOME/caches" ]; then
        for _gsr_c in "$GRADLE_SETTINGS_OVERLAY/caches"/transforms-* "$GRADLE_SETTINGS_OVERLAY/caches"/jars-* \
                "$GRADLE_SETTINGS_OVERLAY/caches"/modules-* "$GRADLE_SETTINGS_OVERLAY/caches"/[0-9]*.[0-9]*/*; do
            [ -d "$_gsr_c" ] && [ ! -L "$_gsr_c" ] || continue
            gradle_settings_local "${_gsr_c##*/}" && continue
            _gsr_to="$GRADLE_SETTINGS_HOME/caches/${_gsr_c#"$GRADLE_SETTINGS_OVERLAY/caches/"}"
            { [ -e "$_gsr_to" ] || [ -L "$_gsr_to" ]; } && continue
            case "${_gsr_to%/*}" in
                "$GRADLE_SETTINGS_HOME/caches") ;;
                *) [ ! -L "${_gsr_to%/*}" ] && mkdir -p "${_gsr_to%/*}" 2>/dev/null || continue ;;
            esac
            gradle_settings_keep "$_gsr_c" "$_gsr_to"
        done
    fi
    _gsr_n=0
    while [ -e "$GRADLE_SETTINGS_OVERLAY" ] && [ "$_gsr_n" -lt 5 ]; do
        rm -rf "$GRADLE_SETTINGS_OVERLAY" 2>/dev/null || sleep 1
        _gsr_n=$((_gsr_n + 1))
    done
    [ ! -e "$GRADLE_SETTINGS_OVERLAY" ] || log "gradle: $GRADLE_SETTINGS_OVERLAY could not be removed"
    return 0
}

# The lock files written for a Node.js tree installed with no lock file
# committed ("Node.js installed on this machine" below), absolute paths, one per
# line. Removed before the tree is handed back, and by the exit traps.
NODE_INSTALLED_LOCKS=""
NODE_INSTALLED_LOCK_SOURCES="" # the installed lock files read, relative to $SRC, one per line
NODE_INSTALLED_ROOT=""         # npm or pnpm when the scan root's own lock is one of them
node_installed_lock_remove() {
    [ -n "$NODE_INSTALLED_LOCKS" ] || return 0
    printf '%s\n' "$NODE_INSTALLED_LOCKS" | while IFS= read -r _nil_f; do
        [ -n "$_nil_f" ] && rm -f "$_nil_f"
    done
    NODE_INSTALLED_LOCKS=""
}

mark_prep_applied() {
    case " $PREP_APPLIED " in
        *" $1 "*) ;;
        *) PREP_APPLIED="${PREP_APPLIED:+$PREP_APPLIED }$1" ;;
    esac
}

# Cleanup-only invocation (BOMLENS_GUARD_RESTORE_ONLY=1): a prior run recorded
# its snapshot at /bomlens-state/$BOMLENS_GUARD_ID and never got to restore
# it -- SIGKILL, OOM, a host crash, anything that skips the traps below. The
# caller (bomlens.sh / entrypoint.sh) already confirmed that run's container
# is gone before asking us to finish what it started; this reuses
# guard_restore's own diff logic instead of reimplementing it host-side. No
# resolvers, no cdxgen -- filesystem cleanup only, and fast.
# Only a snapshot taken in full (both lists and names.version, which
# guard_snapshot writes last) is finished. A record without one, such as the
# one a scan whose cdxgen container never started leaves, is removed and
# nothing in the tree is touched.
if opted_out "${BOMLENS_GUARD_RESTORE_ONLY:-}"; then
    if [ -n "${BOMLENS_GUARD_ID:-}" ] && [ -d "$GUARD_STATE_ROOT/$BOMLENS_GUARD_ID" ]; then
        GUARD_DIR="$GUARD_STATE_ROOT/$BOMLENS_GUARD_ID"
        if [ -f "$GUARD_DIR/files.before" ] && [ -f "$GUARD_DIR/dirs.before" ] \
           && [ -f "$GUARD_DIR/names.version" ]; then
            GUARD_RESTORE_ONLY_RUN=1
            guard_restore
        else
            log "no complete source-tree snapshot for this folder; removing the record without touching the tree"
            guard_dir_remove "$GUARD_DIR"
            GUARD_DIR=""
        fi
    fi
    exit 0
fi

# An extra CA bundle (BOMLENS_EXTRA_CA_CERTS, a proxy that inspects TLS):
# trusted by every package manager and JVM started below. A copy of
# extra_ca_trust in docker/lib/extra-ca.sh (this file runs alone in the
# cdxgen container); tests/test-postprocess.sh checks the copies stay equal.
extra_ca_trust() {
    _ec_src="${BOMLENS_EXTRA_CA_CERTS:-}"
    [ -n "$_ec_src" ] || return 0
    # Applied once per container: a scan started inside this one inherits it.
    [ "${BOMLENS_EXTRA_CA_APPLIED:-}" != "$_ec_src" ] || return 0
    if [ ! -f "$_ec_src" ] || [ ! -r "$_ec_src" ]; then
        echo "[WARN] BOMLENS_EXTRA_CA_CERTS=$_ec_src is not a readable file in this container, so no extra CA is trusted. Mount the PEM bundle and point the variable at its path inside the container." >&2
        return 0
    fi
    if ! grep -q -- '-----BEGIN CERTIFICATE-----' "$_ec_src" 2>/dev/null; then
        echo "[WARN] BOMLENS_EXTRA_CA_CERTS=$_ec_src holds no PEM certificate (no -----BEGIN CERTIFICATE----- line), so no extra CA is trusted." >&2
        return 0
    fi
    if ! _ec_dir="$(mktemp -d /tmp/bomlens-ca.XXXXXX 2>/dev/null)"; then
        echo "[WARN] /tmp cannot be written, so the CA bundle in BOMLENS_EXTRA_CA_CERTS is not trusted. Mount a writable /tmp." >&2
        return 0
    fi
    # The certificates only: a private key in the same file is left behind.
    # Blanks around each line are removed: keytool reads a PEM line with a
    # trailing space or tab as an error in some JDKs (8 and 25 measured).
    if ! tr -d '\r' < "$_ec_src" | awk '{ sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
            /-----BEGIN CERTIFICATE-----/ { p = 1 } p { print } /-----END CERTIFICATE-----/ { p = 0 }' \
            > "$_ec_dir/extra.pem"; then
        echo "[WARN] could not read the certificates in BOMLENS_EXTRA_CA_CERTS=$_ec_src, so no extra CA is trusted." >&2
        return 0
    fi
    _ec_n="$(grep -c -- '-----BEGIN CERTIFICATE-----' "$_ec_dir/extra.pem" 2>/dev/null)" || _ec_n=0
    # Extended, not replaced: a bundle the image or the caller already names
    # comes first, the system bundle only when there is none.
    _ec_base=""
    for _ec_f in "${SSL_CERT_FILE:-}" "${REQUESTS_CA_BUNDLE:-}" /etc/ssl/certs/ca-certificates.crt \
            /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem \
            /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem; do
        if [ -n "$_ec_f" ] && [ -f "$_ec_f" ] && [ -r "$_ec_f" ] && [ -s "$_ec_f" ]; then _ec_base="$_ec_f"; break; fi
    done
    {
        if [ -n "$_ec_base" ]; then cat "$_ec_base"; echo; fi
        cat "$_ec_dir/extra.pem"
    } > "$_ec_dir/bundle.pem" 2>/dev/null || true
    if [ -z "$_ec_base" ]; then
        echo "[WARN] no CA bundle found in this image: only the certificates in BOMLENS_EXTRA_CA_CERTS are trusted for TLS outside Java and Node.js." >&2
    fi
    SSL_CERT_FILE="$_ec_dir/bundle.pem"
    REQUESTS_CA_BUNDLE="$_ec_dir/bundle.pem"
    CURL_CA_BUNDLE="$_ec_dir/bundle.pem"
    CARGO_HTTP_CAINFO="$_ec_dir/bundle.pem"
    GIT_SSL_CAINFO="$_ec_dir/bundle.pem"
    PIP_CERT="$_ec_dir/bundle.pem"
    export SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE CARGO_HTTP_CAINFO GIT_SSL_CAINFO PIP_CERT
    # Node.js adds these to its own roots. One the image already names is kept.
    if [ -n "${NODE_EXTRA_CA_CERTS:-}" ] && [ -r "$NODE_EXTRA_CA_CERTS" ]; then
        { cat "$NODE_EXTRA_CA_CERTS"; echo; cat "$_ec_dir/extra.pem"; } > "$_ec_dir/node-extra.pem" 2>/dev/null || true
        NODE_EXTRA_CA_CERTS="$_ec_dir/node-extra.pem"
    else
        NODE_EXTRA_CA_CERTS="$_ec_dir/extra.pem"
    fi
    export NODE_EXTRA_CA_CERTS
    # Java. The trust store JAVA_TOOL_OPTIONS already names (with its password
    # and type, when given) is the one extended; the other options are kept.
    _ec_java=""
    _ec_ts_old=""; _ec_ts_pw=""; _ec_ts_type=""; _ec_jto_rest=""
    case "$-" in *f*) _ec_glob_off=1 ;; *) _ec_glob_off="" ;; esac
    set -f
    for _ec_w in ${JAVA_TOOL_OPTIONS:-}; do
        case "$_ec_w" in
            -Djavax.net.ssl.trustStore=*) _ec_ts_old="${_ec_w#*=}" ;;
            -Djavax.net.ssl.trustStorePassword=*) _ec_ts_pw="${_ec_w#*=}" ;;
            -Djavax.net.ssl.trustStoreType=*) _ec_ts_type="${_ec_w#*=}" ;;
            *) _ec_jto_rest="${_ec_jto_rest:+$_ec_jto_rest }$_ec_w" ;;
        esac
    done
    [ -n "$_ec_glob_off" ] || set +f
    _ec_jh="${JAVA_HOME:-}"
    if [ -z "$_ec_jh" ] && command -v java >/dev/null 2>&1; then
        _ec_jbin="$(readlink -f "$(command -v java)" 2>/dev/null)" || _ec_jbin=""
        [ -z "$_ec_jbin" ] || _ec_jh="$(dirname "$(dirname "$_ec_jbin")")"
    fi
    _ec_store=""; _ec_store_pw="changeit"; _ec_store_type=""
    if [ -n "$_ec_ts_old" ] && [ -f "$_ec_ts_old" ] && [ -r "$_ec_ts_old" ]; then
        _ec_store="$_ec_ts_old"; _ec_store_pw="${_ec_ts_pw:-changeit}"; _ec_store_type="$_ec_ts_type"
    elif [ -n "$_ec_jh" ]; then
        for _ec_f in "$_ec_jh/lib/security/cacerts" "$_ec_jh/jre/lib/security/cacerts"; do
            if [ -f "$_ec_f" ]; then _ec_store="$_ec_f"; break; fi
        done
    fi
    _ec_keytool=""
    if [ -n "$_ec_jh" ] && [ -x "$_ec_jh/bin/keytool" ]; then
        _ec_keytool="$_ec_jh/bin/keytool"
    elif command -v keytool >/dev/null 2>&1; then
        _ec_keytool="$(command -v keytool)"
    fi
    if [ -n "$_ec_store" ] && [ -z "$_ec_keytool" ]; then
        echo "[WARN] there is a Java trust store ($_ec_store) but no keytool in this image, so Java builds do not trust the certificates in BOMLENS_EXTRA_CA_CERTS." >&2
    elif [ -n "$_ec_store" ]; then
        _ec_java="no"
        # The JVM each keytool starts must not read a trust store set by an
        # earlier call, so JAVA_TOOL_OPTIONS is cleared for it.
        if JAVA_TOOL_OPTIONS="" "$_ec_keytool" -importkeystore -noprompt \
                -srckeystore "$_ec_store" -srcstorepass "$_ec_store_pw" ${_ec_store_type:+-srcstoretype "$_ec_store_type"} \
                -destkeystore "$_ec_dir/cacerts" -deststoretype JKS -deststorepass changeit >/dev/null 2>&1; then
            chmod 600 "$_ec_dir/cacerts" 2>/dev/null || true
            awk -v d="$_ec_dir" '/-----BEGIN CERTIFICATE-----/ { n++; f = sprintf("%s/cert-%d.pem", d, n) }
                f != "" { print > f } /-----END CERTIFICATE-----/ { if (f != "") close(f); f = "" }' "$_ec_dir/extra.pem" 2>/dev/null || true
            # A certificate the store already holds (a public root in a
            # corporate bundle) is not imported again. One keytool call lists
            # the store: its aliases, and the SHA-256 fingerprints of its
            # trusted certificates (not those in a private key's chain). The
            # bundle's come from the DER, decoded by base64 (or by openssl); a
            # certificate whose DER cannot be read for sure is imported.
            JAVA_TOOL_OPTIONS="" "$_ec_keytool" -J-Duser.language=en -list -v -keystore "$_ec_dir/cacerts" \
                    -storetype JKS -storepass changeit 2>/dev/null \
                | tr -d '\r' | awk '
                    /^Alias name: / { a = substr($0, 13); print "A " tolower(a); t = 0; next }
                    /^Entry type: / { t = ($0 ~ /trustedCertEntry/); next }
                    t && /^[[:space:]]*SHA256:/ {
                        sub(/^[[:space:]]*SHA256:[[:space:]]*/, ""); gsub(/[:[:space:]]/, "")
                        print "F " tolower($0); t = 0 }' > "$_ec_dir/store.list" 2>/dev/null || : > "$_ec_dir/store.list"
            sed -n 's/^F //p' "$_ec_dir/store.list" > "$_ec_dir/store.fp" 2>/dev/null || : > "$_ec_dir/store.fp"
            # Aliases the store does not use yet: keytool -importkeystore
            # replaces an entry of the same name without a word, so a store
            # that already holds bomlens-extra-ca-* (an earlier run, or the
            # store JAVA_TOOL_OPTIONS names) gets the next free prefix.
            _ec_pfx="bomlens-extra-ca-"; _ec_k=1
            while grep -q -- "^A $_ec_pfx" "$_ec_dir/store.list" 2>/dev/null; do
                _ec_k=$((_ec_k + 1)); _ec_pfx="bomlens-extra-ca-$_ec_k-"
            done
            _ec_fptool=""
            if command -v sha256sum >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1; then
                _ec_fptool="sha256sum"
            elif command -v openssl >/dev/null 2>&1; then
                _ec_fptool="openssl"
            fi
            _ec_i=0; _ec_ok=0; _ec_have=0; _ec_todo=""
            set --
            : > "$_ec_dir/todo.pem"
            while [ -f "$_ec_dir/cert-$((_ec_i + 1)).pem" ]; do
                _ec_i=$((_ec_i + 1))
                _ec_f="$_ec_dir/cert-$_ec_i.pem"
                _ec_fp=""
                if [ "$_ec_fptool" = "sha256sum" ]; then
                    # Every blank removed first: GNU base64 stops at a
                    # trailing space and hashes only what came before it.
                    if grep -v -- '-----' "$_ec_f" | tr -d ' \t\r\n' | base64 -d > "$_ec_dir/cert.der" 2>/dev/null \
                            && [ -s "$_ec_dir/cert.der" ]; then
                        _ec_fp="$(sha256sum "$_ec_dir/cert.der" 2>/dev/null)" || _ec_fp=""
                        _ec_fp="${_ec_fp%% *}"
                    fi
                    rm -f "$_ec_dir/cert.der"
                elif [ "$_ec_fptool" = "openssl" ]; then
                    _ec_fp="$(openssl x509 -in "$_ec_f" -noout -fingerprint -sha256 2>/dev/null)" || _ec_fp=""
                    _ec_fp="$(printf '%s' "${_ec_fp#*=}" | tr -d ':' | tr 'ABCDEF' 'abcdef')"
                fi
                case "$_ec_fp" in *[!0-9a-f]*) _ec_fp="" ;; esac
                [ "${#_ec_fp}" -eq 64 ] || _ec_fp=""
                if [ -n "$_ec_fp" ] && grep -qx -- "$_ec_fp" "$_ec_dir/store.fp" 2>/dev/null; then
                    _ec_have=$((_ec_have + 1))
                    rm -f "$_ec_f"
                    continue
                fi
                [ -z "$_ec_fp" ] || echo "$_ec_fp" >> "$_ec_dir/store.fp"
                _ec_todo="$_ec_todo $_ec_i"
                cat "$_ec_f" >> "$_ec_dir/todo.pem"
                set -- "$@" -caname "$_ec_pfx$_ec_i"
            done
            # The rest in one keytool call, through a PKCS12 file whose
            # certificates OpenSSL 3.2 or later marks as trusted for Java
            # (-jdktrust). The store is restored if that import is short, and
            # then each certificate is imported on its own.
            if [ -n "$_ec_todo" ] && command -v openssl >/dev/null 2>&1 \
                    && openssl pkcs12 -export -nokeys -in "$_ec_dir/todo.pem" -jdktrust anyExtendedKeyUsage "$@" \
                        -passout pass:changeit -out "$_ec_dir/todo.p12" >/dev/null 2>&1 \
                    && cp "$_ec_dir/cacerts" "$_ec_dir/cacerts.before" 2>/dev/null; then
                # shellcheck disable=SC2086 # a list of numbers
                set -- $_ec_todo
                _ec_out="$(JAVA_TOOL_OPTIONS="" "$_ec_keytool" -J-Duser.language=en -importkeystore -noprompt \
                    -srckeystore "$_ec_dir/todo.p12" -srcstoretype PKCS12 -srcstorepass changeit \
                    -destkeystore "$_ec_dir/cacerts" -deststoretype JKS -deststorepass changeit 2>&1)" || _ec_out=""
                _ec_out="$(printf '%s\n' "$_ec_out" | sed -n 's/^Import command completed:[[:space:]]*\([0-9][0-9]*\) entr.*/\1/p')"
                if [ "${_ec_out:-0}" = "$#" ]; then
                    _ec_ok="$#"; _ec_todo=""
                    rm -f "$_ec_dir/cacerts.before"
                else
                    mv -f "$_ec_dir/cacerts.before" "$_ec_dir/cacerts" 2>/dev/null || true
                fi
            fi
            rm -f "$_ec_dir/todo.pem" "$_ec_dir/todo.p12" "$_ec_dir/store.fp" "$_ec_dir/store.list"
            for _ec_i in $_ec_todo; do
                if JAVA_TOOL_OPTIONS="" "$_ec_keytool" -importcert -noprompt -trustcacerts \
                        -alias "$_ec_pfx$_ec_i" -file "$_ec_dir/cert-$_ec_i.pem" \
                        -keystore "$_ec_dir/cacerts" -storetype JKS -storepass changeit >/dev/null 2>&1; then
                    _ec_ok=$((_ec_ok + 1))
                fi
            done
            rm -f "$_ec_dir"/cert-*.pem
            if [ $((_ec_ok + _ec_have)) -gt 0 ]; then
                JAVA_TOOL_OPTIONS="${_ec_jto_rest:+$_ec_jto_rest }-Djavax.net.ssl.trustStore=$_ec_dir/cacerts -Djavax.net.ssl.trustStorePassword=changeit -Djavax.net.ssl.trustStoreType=JKS"
                export JAVA_TOOL_OPTIONS
                _ec_java="yes"
            fi
        fi
        if [ "$_ec_java" != "yes" ]; then
            echo "[WARN] could not import the certificates in BOMLENS_EXTRA_CA_CERTS into a copy of $_ec_store (keytool failed, or the store password is wrong); Java builds do not trust them." >&2
        elif [ "${_ec_have:-0}" -gt 0 ]; then
            _ec_java="yes, $_ec_have already in it"
        fi
    fi
    BOMLENS_EXTRA_CA_APPLIED="$_ec_src"
    export BOMLENS_EXTRA_CA_APPLIED
    echo "[INFO] Trusting $_ec_n extra CA certificate(s) from $_ec_src${_ec_java:+ (Java trust store: $_ec_java)}." >&2
    return 0
}
extra_ca_trust

guard_snapshot
# _pg_dir: the Poetry dependency-graph run's scratch folder, while it exists.
# gradle_settings_remove: this scan's own Gradle home (gradle_settings_link).
# MAVEN_FALLBACK_DIR: the Maven unpacked for a refused pom.xml (Maven section).
MAVEN_FALLBACK_DIR=""
trap 'signal_background_pass; stop_supervised; wait_background_pass; gradle_daemon_stop now; node_installed_lock_remove; guard_restore; gradle_settings_remove; [ -z "${CALLER_CONFIG_STATE:-}" ] || rm -f "$CALLER_CONFIG_STATE"; [ -z "${NPM_CA_BUNDLE:-}" ] || rm -f "$NPM_CA_BUNDLE"; [ -z "${_pg_dir:-}" ] || rm -rf "$_pg_dir"; [ -z "${MAVEN_FALLBACK_DIR:-}" ] || rm -rf "$MAVEN_FALLBACK_DIR"; [ -z "${_cp_f:-}" ] || rm -f "$_cp_f"' EXIT
trap 'signal_background_pass; stop_supervised; wait_background_pass; gradle_daemon_stop now; node_installed_lock_remove; guard_restore; gradle_settings_remove; [ -z "${CALLER_CONFIG_STATE:-}" ] || rm -f "$CALLER_CONFIG_STATE"; [ -z "${NPM_CA_BUNDLE:-}" ] || rm -f "$NPM_CA_BUNDLE"; [ -z "${_pg_dir:-}" ] || rm -rf "$_pg_dir"; [ -z "${MAVEN_FALLBACK_DIR:-}" ] || rm -rf "$MAVEN_FALLBACK_DIR"; [ -z "${_cp_f:-}" ] || rm -f "$_cp_f"; exit 130' INT
trap 'signal_background_pass; stop_supervised; wait_background_pass; gradle_daemon_stop now; node_installed_lock_remove; guard_restore; gradle_settings_remove; [ -z "${CALLER_CONFIG_STATE:-}" ] || rm -f "$CALLER_CONFIG_STATE"; [ -z "${NPM_CA_BUNDLE:-}" ] || rm -f "$NPM_CA_BUNDLE"; [ -z "${_pg_dir:-}" ] || rm -rf "$_pg_dir"; [ -z "${MAVEN_FALLBACK_DIR:-}" ] || rm -rf "$MAVEN_FALLBACK_DIR"; [ -z "${_cp_f:-}" ] || rm -f "$_cp_f"; exit 143' TERM

# Non-shipped trees: manifests under test, fixture, example, benchmark and demo
# folders, the GitHub Actions workflows and the Gradle wrapper jar are left out
# of the SBOM because none of it ships with the product. The lists below are
# copies of the ones in source-detect.sh (this file runs alone in the cdxgen
# container); tests/test-postprocess.sh checks they stay equal.
# NON_SHIPPED_PATHS are folder paths left out at any depth;
# NON_SHIPPED_PATH_FILE_RE names the files under them that are recorded in
# bomlens:excluded-manifests.
# BOMLENS_INCLUDE_NON_SHIPPED=1 (or true) keeps everything. Defined here,
# ahead of every ecosystem block below, because the lock-evidence check each
# one may run (mark_prep_applied / _lock_evidence_found) needs it too, not
# just the cdxgen --exclude flags built from it further down.
NON_SHIPPED_DIRS="test tests spec fixtures testdata __tests__ e2e example examples sample samples bench benches benchmark benchmarks demo demos playground"
NON_SHIPPED_MANIFEST_RE='(^|/)(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile|Pipfile\.lock|setup\.py|setup\.cfg|environment\.ya?ml|pom\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|gradle\.lockfile|go\.mod|go\.sum|Cargo\.toml|Cargo\.lock|Gemfile|Gemfile\.lock|[^/]+\.gemspec|composer\.json|composer\.lock|[^/]+\.(cs|fs|vb)proj|packages\.config|packages\.lock\.json|Directory\.Packages\.props|Package\.swift|Package\.resolved|Podfile|Podfile\.lock|conanfile\.txt|conanfile\.py|vcpkg\.json|METADATA|PKG-INFO)$'
NON_SHIPPED_PATHS=".github/workflows gradle/wrapper"
NON_SHIPPED_PATH_FILE_RE='(^|/)(\.github/workflows/[^/]+\.ya?ml|gradle/wrapper/[^/]+\.jar)$'
NON_SHIPPED_FILE_GLOBS="vendor/**/package-lock.json"
EXCLUDE_NON_SHIPPED=1
if opted_out "${BOMLENS_INCLUDE_NON_SHIPPED:-}"; then
    EXCLUDE_NON_SHIPPED=""
    log "non-shipped trees kept (BOMLENS_INCLUDE_NON_SHIPPED)"
fi

# True when a lockfile named $1 exists anywhere under the scan root, outside
# .git/node_modules/vendor (a dependency's OWN lockfile is not evidence about
# THIS project) and the non-shipped test/fixture/example trees above (a
# lockfile bundled as a fixture for testing unrelated tooling is not evidence
# either -- and unpruned, this walks vendor/node_modules in full on every
# call, which is slow on a real monorepo). Used by the Swift/PHP/.NET lock-
# evidence checks below. Uses its own positional parameters, not "$@" (which
# for most of this script's later ecosystem blocks is cdxgen's own argument
# list being built) -- a function's `set --` only reassigns its own scope in
# POSIX sh, so this never leaks into the caller's "$@".
_lock_evidence_found() {
    _lef_name="$1"
    set -- -name .git -o -name node_modules -o -name vendor
    if [ -n "$EXCLUDE_NON_SHIPPED" ]; then
        for _lef_d in $NON_SHIPPED_DIRS; do set -- "$@" -o -name "$_lef_d"; done
    fi
    find . \( "$@" \) -prune -o -type f -name "$_lef_name" -print 2>/dev/null | grep -q .
}

# Rust — cdxgen does NOT auto-run cargo; lockfile is essential for transitive deps.
# A committed Cargo.lock is used as it is: `cargo generate-lockfile` resolves
# afresh and moves every crate to the newest compatible release, so the SBOM
# would list versions the project does not build with. Like a committed
# Gemfile.lock, it is recorded as lock evidence without being re-resolved.
if [ -f Cargo.toml ]; then
    if [ -f Cargo.lock ]; then
        mark_prep_applied cargo-lock-committed
    elif command -v cargo >/dev/null 2>&1; then
        log "cargo generate-lockfile (no committed Cargo.lock)"
        prep_step cargo-lockfile "$PREP_TIMEOUT_DEFAULT" cargo generate-lockfile
    fi
fi

# Go — complete go.sum so cdxgen's default-readonly `go list -deps` resolves the
# full transitive graph. Plain `go mod download` leaves go.sum missing entries
# that readonly `go list` requires (it then fails and cdxgen falls back to parsing
# go.mod = direct deps only). `go mod tidy` populates go.sum fully; fall back to
# download if tidy can't run (e.g. no network to fix an inconsistent go.mod).
#
# Target platform of the Go build graph: cdxgen's `go list -deps` and the
# scope step below read the packages GOOS and GOARCH compile in, and without
# them the image's own platform (arm64 on an Apple silicon or Graviton host)
# decides, so the same tree gave different modules on different hosts.
# BOMLENS_GO_TARGET_PLATFORM=<goos>/<goarch> (default linux/amd64) names the
# platform the product is built for; a value of another form is ignored.
GO_TARGET_PLATFORM="linux/amd64"
if command -v go >/dev/null 2>&1; then
    if [ -n "${BOMLENS_GO_TARGET_PLATFORM:-}" ]; then
        if printf '%s' "$BOMLENS_GO_TARGET_PLATFORM" | grep -Eq '^[a-z0-9]+/[a-z0-9]+$'; then
            GO_TARGET_PLATFORM="$BOMLENS_GO_TARGET_PLATFORM"
        else
            echo "[build-prep] go: ignoring BOMLENS_GO_TARGET_PLATFORM: not of the form <goos>/<goarch> (e.g. linux/arm64); using linux/amd64." >&2
        fi
    fi
    export GOOS="${GO_TARGET_PLATFORM%/*}" GOARCH="${GO_TARGET_PLATFORM#*/}"
fi

# The cdxgen Go image pins GOTOOLCHAIN=local, so a go.mod that asks for a newer
# Go than the image carries fails every go command, cdxgen's `go list` included.
# Exported (not per-command) so cdxgen, started later from this shell, inherits
# it. `auto` fetches the requested toolchain through the module proxy, the same
# network path the module downloads already use. The caller passes the host's
# GOTOOLCHAIN as HOST_GOTOOLCHAIN: inside the image GOTOOLCHAIN is always set, so
# a user's own `local` could not be told apart from the image default.
if [ -f go.mod ] && command -v go >/dev/null 2>&1; then
    export GOTOOLCHAIN="${HOST_GOTOOLCHAIN:-auto}"
    if ! _gv=$(go version 2>&1); then
        echo "[build-prep] go: could not get the Go toolchain go.mod requires; dependency resolution will be incomplete." >&2
        echo "[build-prep] go: $(printf '%s\n' "$_gv" | tail -1)" >&2
        echo "[build-prep] go: allow access to proxy.golang.org (or your GOPROXY) from the Docker engine and re-scan." >&2
    fi
    log "go mod tidy"
    prep_step go-mod-tidy "$PREP_TIMEOUT_DEFAULT" sh -c 'GOFLAGS="-mod=mod" go mod tidy || GOFLAGS="-mod=mod" go mod download'
fi

# Ruby — ensure a lockfile exists (cdxgen ruby images usually auto-resolve,
# but a Gemfile.lock makes it deterministic). A Gemfile.lock already committed
# is itself positive lock evidence -- record it the same as a step we ran
# ourselves succeeding, without re-resolving over the network.
if [ -f Gemfile ]; then
    if [ -f Gemfile.lock ]; then
        mark_prep_applied bundle-lock
    elif command -v bundle >/dev/null 2>&1; then
        log "bundle lock"
        prep_step bundle-lock "$PREP_TIMEOUT_DEFAULT" sh -c 'bundle lock || bundle install'
    fi
fi

# PHP (Composer): resolve a lockfile when the root manifest has none.
# Unlike Ruby/Cargo/Go/Python above, cdxgen never resolves composer.json on
# its own: a root manifest with no committed composer.lock (a library-shaped
# package that does not commit one at all, confirmed against Symfony's
# HttpFoundation component) has nothing for cdxgen to read and the scan
# comes back with zero components, no different from a project that
# genuinely has no dependencies. --no-dev keeps the resolve at deployable
# scope, the same principle PHP_SCOPE_FILTER below applies when a lock is
# already there. composer.lock already committed at the root, or found
# nested under a monorepo component with none at the root, is unaffected --
# that positive lock evidence is recorded further down this file
# (composer-lock-committed), unchanged by this step.
if [ -f composer.json ] && [ ! -f composer.lock ] && command -v composer >/dev/null 2>&1; then
    log "composer update"
    # `--no-dev` only skips installing require-dev; composer still resolves it,
    # and a library whose dev tools require the library itself or PHP extensions
    # the image lacks fails to resolve at all, leaving no lock and an empty SBOM.
    # A library may also set config.lock=false, so composer writes no lock even
    # when it resolves. The deployable scope needs none of that, so resolve a
    # manifest without require-dev and config.lock, and ignore platform
    # requirements (nothing runs here; a project pinned to an older PHP than the
    # image still resolves, though a dependency version needing a newer PHP can
    # then be picked). BOMLENS_PHP_FULL_GRAPH or BOMLENS_INCLUDE_DEV_DEPENDENCIES
    # keeps the full manifest. The
    # original is copied outside the tree, written back in place (so a symlinked
    # composer.json stays a link) right after the resolve, and is also covered
    # by the source-tree guard if the run is killed in between. php is always
    # there where composer is; jq covers a stub or an unusual image.
    _cj_orig=""; _cj_new=""
    if ! opted_out "${BOMLENS_PHP_FULL_GRAPH:-}" && ! opted_out "${BOMLENS_INCLUDE_DEV_DEPENDENCIES:-}"; then
        _cj_orig=$(mktemp 2>/dev/null) && _cj_new=$(mktemp 2>/dev/null) || { rm -f "$_cj_orig" "$_cj_new"; _cj_orig=""; }
    fi
    if [ -n "$_cj_orig" ] && cp -p composer.json "$_cj_orig" 2>/dev/null; then
        _cj_ok=""
        if command -v php >/dev/null 2>&1; then
            php -r '$j = json_decode(file_get_contents("composer.json")); if (!is_object($j)) exit(1); unset($j->{"require-dev"}); if (isset($j->config) && is_object($j->config)) unset($j->config->lock); echo json_encode($j, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);' > "$_cj_new" 2>/dev/null && _cj_ok=1
        elif command -v jq >/dev/null 2>&1; then
            jq 'del(."require-dev") | del(.config.lock)' composer.json > "$_cj_new" 2>/dev/null && _cj_ok=1
        fi
        if [ -n "$_cj_ok" ] && [ -s "$_cj_new" ] && cat "$_cj_new" > composer.json 2>/dev/null; then
            _cj_rewritten=1
        else
            _cj_rewritten=""
        fi
    fi
    prep_step composer-install "$PREP_TIMEOUT_DEFAULT" composer update --no-dev --no-scripts --no-interaction --ignore-platform-reqs
    [ -z "${_cj_rewritten:-}" ] || cat "$_cj_orig" > composer.json 2>/dev/null
    rm -f "${_cj_orig:-}" "${_cj_new:-}"
fi

# Maven dependency graph: cdxgen invokes maven itself (dependency:tree / the
# cyclonedx plugin) to build the full transitive graph, so no resolve step is
# needed for the graph. An earlier `mvn dependency:resolve` here was dropped for
# that reason; called by its prefix it also printed a NoPluginFoundForPrefix
# error on every Java scan. The jar fetch below calls the plugin by its full
# coordinates, so prefix resolution does not come into it.
#
# Maven scope over-scan: cdxgen keeps EVERY resolved node, so a deployed app's
# SBOM also carries its test/provided toolchain (junit, lombok, ...) as if it
# shipped them. This is the Maven analogue of the Android/npm over-scan. cdxgen
# already tags each node with its resolved scope (compile/runtime -> "required",
# test -> "optional", provided/system -> "excluded"), so we post-filter the BOM
# to the deployable set using those tags near the end of this script, so the
# filter itself needs no maven run.
# Caveat: cdxgen maps both test scope and <optional>true</optional> to "optional",
# so a rare optional=true runtime dep is dropped too; BOMLENS_MAVEN_FULL_GRAPH=1
# opts out (keep the full graph, unchanged behavior).
MAVEN_SCOPE_FILTER=""
if [ -f pom.xml ] && ! opted_out "${BOMLENS_MAVEN_FULL_GRAPH:-}"; then
    MAVEN_SCOPE_FILTER=1
fi

# User settings mounted read-only outside the caches (the maven-settings,
# maven-settings-security, gradle-properties, gradle-init-script(-kts) and
# gradle-init roles), so no mount point is ever created inside a cache folder.
# Maven gets the settings file three ways, since none reaches every Maven:
# on the command line of the jar fetch below (MAVEN_SETTINGS_ARGS), in
# MVN_ARGS for cdxgen (it adds them to every Maven it runs, a project's mvnw
# included), and in MAVEN_ARGS for any other mvn of Maven 3.9 or later (an
# older Maven ignores it). Maven takes a repeated -s as one. settings.security
# goes in MAVEN_OPTS, which every Maven reads. A settings.xml in the
# cache-maven folder applies when none is mounted. Gradle's are copied into
# its user home, before the first Gradle run below.
# Extra Maven arguments from the caller (BOMLENS_MAVEN_ARGS, for example
# "-Pprod -Dskip.tests"), checked here as the CLI checks them before stage 1
# (maven_args_problem in docker/lib/source-detect.sh; this file is mounted
# alone, so it keeps its own copy, and tests/test-maven-build-env.sh checks the
# two agree). They go in MVN_ARGS for cdxgen and MAVEN_ARGS for any other Maven
# 3.9 or later, and on the command line of the jar fetch (MAVEN_USER_ARGS)
# because a project's older mvnw ignores MAVEN_ARGS. The one Maven that runs
# outside the project (maven_fetch_fallback) gets MAVEN_ARGS_NO_USER instead.
# The value is split on spaces and never passed to a shell.
maven_args_problem() {
    _ma_a="${1:-}"; _ma_want=""; _ma_n=0
    case "$_ma_a" in
        *[!A-Za-z0-9\ _.,:=@/+!-]*)
            echo "it holds a character that is not allowed (only letters, digits, space and _ . , : = @ / + ! - are; shell characters such as ; | & \$ \` quotes < > ( ) * ? are refused)"
            return 0 ;;
    esac
    set -f
    for _ma_t in $_ma_a; do
        _ma_n=$((_ma_n + 1))
        if [ -n "$_ma_want" ]; then
            case "$_ma_t" in -*) set +f; echo "$_ma_want needs a value, not another option (argument $_ma_n)"; return 0 ;; esac
            _ma_want=""; continue
        fi
        case "$_ma_t" in
            -P|--activate-profiles) _ma_want="$_ma_t" ;;
            -pl|--projects) _ma_want="$_ma_t" ;;
            -P?*|--activate-profiles=?*|-pl?*|--projects=?*) ;;
            -am|-amd|-N|-o|--offline|-U|-nsu) ;;
            -s|-s?*|--settings*|-gs|-gs?*|--global-settings*|-t|-t?*|--toolchains*|-gt|-gt?*|--global-toolchains*|-f|-f?*|--file*|-l|-l?*|--log-file*)
                set +f; echo "'${_ma_t%%=*}' is refused: the scan sets the Maven settings, toolchains, pom and log itself"; return 0 ;;
            -D?*)
                _ma_name="${_ma_t#-D}"; _ma_name="${_ma_name%%=*}"
                case "$_ma_name" in
                    '') set +f; echo "-D needs a property name (-D<name>[=<value>], argument $_ma_n)"; return 0 ;;
                    *[!A-Za-z0-9_.-]*) set +f; echo "a -D property name has a character that is not allowed (-D<name>[=<value>], argument $_ma_n)"; return 0 ;;
                    maven.repo.*|maven.home*|maven.multiModule*|maven.ext.*|maven.user.*|maven.installation.*|maven.project.*|settings.*|user.*|java.home*|java.io.tmpdir*)
                        set +f; echo "'-D$_ma_name' is refused: it moves a folder the scan manages (the Maven local repository, settings or home)"; return 0 ;;
                    mdep.*|cyclonedx.*|quarkus.dependency.sbom.*|quarkus.analytics.*|skip|includes|excludes|outputEncoding|outputFile|outputType|outputName|outputFormat|outputDirectory|outputAbsoluteArtifactFilename|appendOutput|artifact|schemaVersion|projectType|scope|verbose|tokens|sort|silent|includeScope|excludeScope|includeCompileScope|includeProvidedScope|includeRuntimeScope|includeSystemScope|includeTestScope|excludeTransitive|includeTypes|excludeTypes|includeClassifiers|excludeClassifiers|includeArtifactIds|excludeArtifactIds|includeGroupIds|excludeGroupIds|excludeTestProject|includeLicenseText|includeBomSerialNumber|skipNotDeployed)
                        set +f; echo "'-D$_ma_name' is refused: it sets what the Maven goals the scan runs write, skip or include (output file and format, scopes, skip flags)"; return 0 ;;
                esac ;;
            -*) set +f; echo "'${_ma_t%%=*}' is not accepted (accepted: -P, -pl, -am, -amd, -N, -D<name>[=<value>], -o, -U, -nsu)"; return 0 ;;
            *) set +f; echo "argument $_ma_n is not an option; goals and phases are not accepted (the scan runs its own goals)"; return 0 ;;
        esac
    done
    set +f
    [ -z "$_ma_want" ] || echo "$_ma_want needs a value"
    return 0
}
MAVEN_USER_ARGS=""
MAVEN_ARGS_NO_USER="${MAVEN_ARGS:-}"
if [ -n "${BOMLENS_MAVEN_ARGS:-}" ]; then
    _ma_why="$(maven_args_problem "$BOMLENS_MAVEN_ARGS")"
    if [ -n "$_ma_why" ]; then
        log "maven: WARN: BOMLENS_MAVEN_ARGS is refused and not used: $_ma_why"
    else
        MAVEN_USER_ARGS="$(set -f; echo $BOMLENS_MAVEN_ARGS)"
        MAVEN_ARGS="${MAVEN_ARGS:+$MAVEN_ARGS }$MAVEN_USER_ARGS"
        MVN_ARGS="${MVN_ARGS:+$MVN_ARGS }$MAVEN_USER_ARGS"
        export MAVEN_ARGS MVN_ARGS
        # A -D value can be a secret, so the log names the property alone.
        _ma_shown=""
        for _ma_t in $MAVEN_USER_ARGS; do
            case "$_ma_t" in -D?*) _ma_t="${_ma_t%%=*}" ;; esac
            _ma_shown="${_ma_shown:+$_ma_shown }$_ma_t"
        done
        log "maven: extra arguments from BOMLENS_MAVEN_ARGS: $_ma_shown (-D values are not logged)"
    fi
fi
SETTINGS_ROOT="${PREP_SETTINGS_ROOT:-/bomlens-settings}"
MAVEN_SETTINGS_ARGS=""
if [ -f "$SETTINGS_ROOT/m2/settings.xml" ]; then
    MAVEN_SETTINGS_ARGS="-s $SETTINGS_ROOT/m2/settings.xml"
    MAVEN_ARGS="${MAVEN_ARGS:+$MAVEN_ARGS }$MAVEN_SETTINGS_ARGS"
    MVN_ARGS="${MVN_ARGS:+$MVN_ARGS }$MAVEN_SETTINGS_ARGS"
    export MAVEN_ARGS MVN_ARGS
    log "maven: using the mounted settings.xml"
fi
if [ -f "$SETTINGS_ROOT/m2/settings-security.xml" ]; then
    MAVEN_SETTINGS_ARGS="${MAVEN_SETTINGS_ARGS:+$MAVEN_SETTINGS_ARGS }-Dsettings.security=$SETTINGS_ROOT/m2/settings-security.xml"
    MAVEN_OPTS="${MAVEN_OPTS:+$MAVEN_OPTS }-Dsettings.security=$SETTINGS_ROOT/m2/settings-security.xml"
    export MAVEN_OPTS
fi

# The npm user config the caller mounted (the npm-userconfig role), read-only
# at $SETTINGS_ROOT/npm/npmrc. npm reads it through NPM_CONFIG_USERCONFIG,
# and pnpm reads its credentials from there too; build-prep's own npm runs
# and cdxgen's npm and pnpm installs inherit the variable. It is never
# copied, so it reaches neither a cache mount nor the source tree. Yarn reads
# its own settings files, not this one.
# The file is checked before it is used, and refused as a whole on the first
# setting below that is not accepted. Lines end at a CR or an LF, as npm's
# ini reader splits them; a byte outside printable ASCII and tab (past a
# leading byte order mark) refuses the line.
#   npmrc-unscoped-token    _authToken, _auth, username or _password without
#                           a //host/ prefix, which npm would send to
#                           whichever registry the project names
#   npmrc-strict-ssl-off    strict-ssl set to anything but true
#   npmrc-tls-override      ca, cafile, cert or key (the scan's CA bundle is
#                           BOMLENS_EXTRA_CA_CERTS)
#   npmrc-registry-insecure a registry or @scope:registry over http://
#   npmrc-proxy             proxy, https-proxy, http-proxy, noproxy (the
#                           scan's proxy is HTTPS_PROXY and NO_PROXY)
#   npmrc-registry-invalid  a registry that is not an https URL, or holds a
#                           login
#   npmrc-auth-invalid      a //host/:_auth that is not base64 of
#                           user:password (npm and pnpm reject it)
#   npmrc-unsupported-key   any other key, a [section], a key that names an
#                           environment variable, a byte outside printable
#                           ASCII, or a //host/ key other than _authToken,
#                           _auth, username, _password, email and always-auth
# Accepted: those //host/ keys, registry and @scope:registry, and the
# settings that only change how npm resolves (fetch retries and timeouts,
# maxsockets, peer dependency handling, audit, fund, loglevel and the like).
# Neither a value nor a key is ever logged: a //host/ key names a host.
# npm_userconfig_problem <file>: prints the reason, or nothing when accepted.
npm_userconfig_problem() {
    tr '\r' '\n' < "$1" 2>/dev/null | LC_ALL=C awk '
        function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
        function unquote(s,  f) {
            f = substr(s, 1, 1)
            if (length(s) >= 2 && (f == "\"" || f == sq) && substr(s, length(s)) == f) s = substr(s, 2, length(s) - 2)
            return s
        }
        function found(r) { if (!(r in rank)) return; if (best == "" || rank[r] < rank[best]) best = r }
        # 1 when v is base64 of user:password with both parts non-empty.
        function userpass(v,  n, i, j, c, q, bits, nbits, byte, nb, colon, pad) {
            n = length(v)
            if (n == 0 || n % 4 != 0) return 0
            pad = 0; if (substr(v, n, 1) == "=") pad++; if (substr(v, n - 1, 1) == "=") pad++
            bits = 0; nbits = 0; nb = 0; colon = 0
            for (i = 1; i <= n - pad; i++) {
                q = index(b64, substr(v, i, 1)); if (q == 0) return 0
                bits = bits * 64 + (q - 1); nbits += 6
                if (nbits >= 8) {
                    nbits -= 8; byte = int(bits / p2[nbits]); bits -= byte * p2[nbits]; nb++
                    if (byte == 58 && colon == 0) colon = nb
                }
            }
            return colon > 1 && colon < nb
        }
        BEGIN {
            b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            p2[0] = 1; for (i = 1; i <= 8; i++) p2[i] = p2[i - 1] * 2
            sq = sprintf("%c", 39); bom = sprintf("%c%c%c", 239, 187, 191)
            rank["npmrc-unscoped-token"] = 1; rank["npmrc-strict-ssl-off"] = 2; rank["npmrc-tls-override"] = 3
            rank["npmrc-registry-insecure"] = 4; rank["npmrc-proxy"] = 5; rank["npmrc-registry-invalid"] = 6
            rank["npmrc-auth-invalid"] = 7; rank["npmrc-unsupported-key"] = 8
            n = split("always-auth email fetch-retries fetch-retry-factor fetch-retry-mintimeout fetch-retry-maxtimeout " \
                      "fetch-timeout maxsockets prefer-offline prefer-online legacy-peer-deps strict-peer-deps " \
                      "auto-install-peers engine-strict audit fund update-notifier progress loglevel " \
                      "save-exact save-prefix", a, " ")
            for (i = 1; i <= n; i++) plain[a[i]] = 1
            n = split("_authtoken _auth username _password email always-auth", a, " ")
            for (i = 1; i <= n; i++) scoped[a[i]] = 1
            n = split("_authtoken _auth username _password", a, " ")
            for (i = 1; i <= n; i++) token[a[i]] = 1
            n = split("ca cafile cert key", a, " ")
            for (i = 1; i <= n; i++) tls[a[i]] = 1
            n = split("proxy https-proxy http-proxy noproxy no-proxy", a, " ")
            for (i = 1; i <= n; i++) proxy[a[i]] = 1
            best = ""
        }
        {
            line = $0
            if (NR == 1 && substr(line, 1, 3) == bom) line = substr(line, 4)
            if (line ~ /[^\t -~]/) { found("npmrc-unsupported-key"); next }
            line = trim(line)
            if (line == "" || line ~ /^[;#]/) next
            if (line ~ /^\[/) { found("npmrc-unsupported-key"); next }
            eq = index(line, "=")
            if (eq) {
                key = trim(substr(line, 1, eq - 1)); value = trim(substr(line, eq + 1)); f = substr(value, 1, 1)
                # An inline comment ends a value that is not quoted, as npm reads it.
                if (f != "\"" && f != sq) { sub(/[;#].*$/, "", value); value = trim(value) }
                value = unquote(value)
            }
            else { key = line; value = "true" }
            key = unquote(key); sub(/\[\]$/, "", key)
            lk = tolower(key)
            if (index(key, "$") || key == "") { found("npmrc-unsupported-key"); next }
            if (substr(key, 1, 2) == "//") {
                c = key; name = ""
                while ((p = index(c, ":")) > 0) { name = substr(c, p + 1); c = substr(c, p + 1) }
                url = substr(key, 1, length(key) - length(name) - 1)
                if (name == "" || url !~ /^\/\/[A-Za-z0-9._-]+(:[0-9]+)?(\/[^ \t:@]*)?$/ || !(tolower(name) in scoped))
                    found("npmrc-unsupported-key")
                else if (tolower(name) == "_auth" && !userpass(value)) found("npmrc-auth-invalid")
                next
            }
            if (lk == "registry" || key ~ /^@[^:\/ \t]+:registry$/) {
                if (tolower(value) ~ /^http:\/\//) found("npmrc-registry-insecure")
                else if (value !~ /^[Hh][Tt][Tt][Pp][Ss]:\/\/[^\/@ \t$]+(\/[^ \t@$]*)?$/) found("npmrc-registry-invalid")
                next
            }
            if (lk in token) { found("npmrc-unscoped-token"); next }
            if (lk == "strict-ssl") { if (tolower(value) != "true") found("npmrc-strict-ssl-off"); next }
            if (lk in tls) { found("npmrc-tls-override"); next }
            if (lk in proxy) { found("npmrc-proxy"); next }
            if (!(lk in plain)) found("npmrc-unsupported-key")
        }
        END { if (best != "") print best }'
}
# npm_userconfig_hosts <file>: the hosts (host or host:port, lower case)
# that the accepted file's //host/ keys name, one per line.
npm_userconfig_hosts() {
    tr '\r' '\n' < "$1" 2>/dev/null | LC_ALL=C awk '
        BEGIN { sq = sprintf("%c", 39); bom = sprintf("%c%c%c", 239, 187, 191) }
        { line = $0; if (NR == 1 && substr(line, 1, 3) == bom) line = substr(line, 4)
          sub("^[ \t\"" sq "]+", "", line)
          if (substr(line, 1, 2) != "//") next
          h = substr(line, 3); sub(/[\/:].*$/, "", h); p = substr(line, 3 + length(h))
          if (p ~ /^:[0-9]+/) { q = p; sub(/^:/, "", q); sub(/[^0-9].*$/, "", q); h = h ":" q }
          if (h != "") print tolower(h) }' | sort -u
}
# The project's own npm and pnpm settings files: every .npmrc and
# pnpm-workspace.yaml in the tree outside node_modules and .git, links
# included (a link is read as the file it points to).
npm_project_files() {
    find . \( -name .git -o -name node_modules \) -prune -o \( -name .npmrc -o -name pnpm-workspace.yaml \) -print 2>/dev/null \
        | while IFS= read -r _npf_f; do [ -f "$_npf_f" ] && [ -r "$_npf_f" ] && printf '%s\n' "$_npf_f"; done
}
# npm_project_guarded_keys: the TLS and proxy keys those files set, by name,
# for the log line alone (what stage 1 sets does not depend on it).
npm_project_guarded_keys() {
    npm_project_files | while IFS= read -r _npk_f; do tr '\r' '\n' < "$_npk_f" 2>/dev/null; echo; done | LC_ALL=C awk '
        BEGIN { sq = sprintf("%c", 39); bom = sprintf("%c%c%c", 239, 187, 191) }
        { line = $0; gsub(bom, "", line); gsub(/[^ -~]/, " ", line); sub("^[ \t\"" sq "-]+", "", line)
          if (line == "" || line ~ /^[;#]/) next
          key = line; sub("[ \t\"" sq "]*[=:].*$", "", key); sub(/\[\]$/, "", key); k = tolower(key)
          gsub(/_/, "-", k)
          if (k == "strictssl") k = "strict-ssl"; if (k == "httpsproxy") k = "https-proxy"
          if (k == "httpproxy") k = "http-proxy"; if (k == "noproxy" || k == "no-proxy") k = "noproxy"
          if (k ~ /^(strict-ssl|proxy|https-proxy|http-proxy|noproxy|ca|cafile)$/ && !(k in seen)) { seen[k] = 1; out = out (out == "" ? "" : " ") k } }
        END { print out }'
}
# npm_project_pnpm_used: 0 when pnpm may install the tree: a pnpm-lock.yaml
# or pnpm-workspace.yaml, a node_modules/.pnpm, or a package.json that
# mentions pnpm anywhere once read as JSON (its packageManager, an engines
# entry, a dependency, a script), or that node cannot read. Without node, a
# package.json that holds pnpm or a \u escape counts.
npm_project_pnpm_used() {
    [ -n "$(find . \( -name .git -o -name node_modules \) -prune -o \( -name pnpm-lock.yaml -o -name pnpm-workspace.yaml \) -print 2>/dev/null | head -n 1)" ] && return 0
    [ -d node_modules/.pnpm ] && return 0
    find . \( -name .git -o -name node_modules \) -prune -o -name package.json -print 2>/dev/null \
        | while IFS= read -r _npp_f; do
              if command -v node >/dev/null 2>&1; then
                  node -e '
                      let c;
                      try { c = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); } catch { process.exit(0); }
                      process.exit(JSON.stringify(c).toLowerCase().includes("pnpm") ? 0 : 1);' "$_npp_f" 2>/dev/null
              else
                  grep -qi -e 'pnpm' -e '\\u' "$_npp_f" 2>/dev/null
              fi && { echo y; break; }
          done | grep -q y
}
# npm_project_npm_insecure <hosts>: asks npm itself. In the scan root and in
# every folder of the tree that holds a .npmrc, `npm config list --json`
# reports the settings npm resolves there (the project's .npmrc, the npm user
# config, the image's own and the npm_config_* environment, with npm's own
# unquoting, escapes and ${VAR} expansion). Returns 0 when the registry or an
# @scope:registry there is an http:// URL for one of the hosts, 1 when none
# is, and 2 when npm does not report its settings. The settings are read by
# node and never printed.
npm_project_npm_insecure() {
    command -v npm >/dev/null 2>&1 && command -v node >/dev/null 2>&1 || return 1
    [ -n "$1" ] || return 1
    _nni_rc=1
    _nni_to=""; command -v timeout >/dev/null 2>&1 && _nni_to="timeout 60"
    _nni_dirs="$( { echo .; npm_project_files | while IFS= read -r _nni_f; do case "$_nni_f" in */.npmrc|.npmrc) dirname "$_nni_f" ;; esac; done; } | sort -u)"
    _nni_old_ifs="$IFS"; IFS='
'
    for _nni_d in $_nni_dirs; do
        IFS="$_nni_old_ifs"
        _nni_json="$(cd "$_nni_d" 2>/dev/null && NPM_CONFIG_UPDATE_NOTIFIER=false NPM_CONFIG_LOGLEVEL=silent $_nni_to npm config list --json 2>/dev/null)" || { _nni_rc=2; break; }
        printf '%s' "$_nni_json" | NPM_HOSTS="$1" node -e '
            const hosts = new Set((process.env.NPM_HOSTS || "").split(" ").filter(Boolean));
            let s = "";
            process.stdin.on("data", d => { s += d; }).on("end", () => {
                let c;
                try { c = JSON.parse(s); } catch { process.exit(2); }
                if (!c || typeof c !== "object") process.exit(2);
                for (const [k, v] of Object.entries(c)) {
                    if (!(k === "registry" || /^@[^:]+:registry$/.test(k)) || typeof v !== "string") continue;
                    let u;
                    try { u = new URL(v.trim()); } catch { continue; }
                    if (u.protocol !== "http:") continue;
                    const h = u.hostname.toLowerCase();
                    if (hosts.has(h) || hosts.has(h + ":" + (u.port || "80"))) process.exit(0);
                }
                process.exit(1);
            });' 2>/dev/null
        _nni_one=$?
        [ "$_nni_one" -eq 1 ] || { _nni_rc=$_nni_one; break; }
        IFS='
'
    done
    IFS="$_nni_old_ifs"
    return "$_nni_rc"
}
# npm_project_pnpm_problem <hosts>: for a tree pnpm may install. pnpm cannot
# be asked (the image's pnpm is a corepack shim that downloads pnpm first),
# so its settings files are read here, and only in their plainest form:
# a pnpm-workspace.yaml may hold only a packages: list of plain entries, and
# a .npmrc only key=value lines of printable ASCII with no \, {, }, ?, $ or
# quote in the key and no \, {, }, ? or $ in the value (blank lines and ;
# or # comments aside), and none of use-node-version, node-version or
# node-mirror*. Prints the reason the npm user config is not used,
# or nothing:
#   project-pnpm-unverified           a file holds anything else
#   project-npmrc-insecure-registry   a registry or @scope:registry over
#                                     http:// for one of the hosts
#   project-pnpm-tls                  ca or cafile, also for one registry
#                                     (//host/:ca, //host/:cafile), or the
#                                     same in pnpm_config_* of the environment
npm_project_pnpm_problem() {
    { npm_project_files | while IFS= read -r _npq_f; do
          case "$_npq_f" in *.yaml) printf 'Y\n' ;; *) printf 'N\n' ;; esac
          tr '\r' '\n' < "$_npq_f" 2>/dev/null | sed 's/^/L/'
      done
      env | LC_ALL=C grep -i '^pnpm_config_' | sed 's/^/E/'
    } | LC_ALL=C awk -v hosts="$1" '
        # The host of an http URL as a URL parser reads it: tabs dropped, any
        # number of / or \ after "http:" (http:host/ and http:/host/ too).
        function host_of(v,  h) {
            v = tolower(v); gsub(/\t/, "", v); sub(/^[ ]+/, "", v)
            if (substr(v, 1, 5) != "http:") return ""
            h = substr(v, 6); sub(/^[\/\\]+/, "", h); sub(/[\/\\?#].*$/, "", h); sub(/^[^@]*@/, "", h); return h
        }
        function wanted(h,  b) { if (h == "") return 0; b = h; sub(/:[0-9]+$/, "", b); return (h in want) || (b in want) || ((b ":80") in want) }
        function found(r) { if (r == "project-npmrc-insecure-registry" || best == "") best = r; else if (r == "project-pnpm-unverified" && best == "project-pnpm-tls") best = r }
        BEGIN {
            sq = sprintf("%c", 39); dq = "\""
            n = split(hosts, a, " "); for (i = 1; i <= n; i++) want[a[i]] = 1
            best = ""
        }
        /^Y$/ { kind = "yaml"; next }
        /^N$/ { kind = "npmrc"; next }
        /^E/ {
            line = substr($0, 2); eq = index(line, "="); k = tolower(substr(line, 1, eq - 1)); v = substr(line, eq + 1)
            gsub(/-/, "_", k)
            if (k ~ /^pnpm_config_(ca|cafile)$/ && v != "") found("project-pnpm-tls")
            if (k ~ /^pnpm_config_(use_node_version|node_version|node_mirror)/) found("project-pnpm-unverified")
            if (k ~ /registr/ && wanted(host_of(v))) found("project-npmrc-insecure-registry")
            next
        }
        {
            line = substr($0, 2)
            if (line ~ /[^\t -~]/) { found("project-pnpm-unverified"); next }
            if (line ~ /^[ \t]*$/) next
            if (kind == "yaml") {
                if (line ~ /^[ \t]*#/ || line ~ /^packages:[ \t]*$/) next
                if (line ~ /^[ \t]+-[ \t]+[A-Za-z0-9._\/][A-Za-z0-9._\/*+@-]*[ \t]*$/) next
                q = "^[ \t]+-[ \t]+(" sq "[A-Za-z0-9._/*+@! -]*" sq "|" dq "[A-Za-z0-9._/*+@! -]*" dq ")[ \t]*$"
                if (line ~ q) next
                found("project-pnpm-unverified"); next
            }
            if (line ~ /^[ \t]*[;#]/) next
            eq = index(line, "=")
            if (!eq) { found("project-pnpm-unverified"); next }
            key = substr(line, 1, eq - 1); value = substr(line, eq + 1)
            sub(/^[ \t]+/, "", key); sub(/[ \t]+$/, "", key)
            if (key !~ /^[A-Za-z0-9@\/:._-]+$/ || value ~ /[\\{}?$]/) { found("project-pnpm-unverified"); next }
            sub(/^[ \t]+/, "", value)
            f = substr(value, 1, 1)
            if (f == dq || f == sq) {
                sub(/[ \t]+$/, "", value)
                if (length(value) < 2 || substr(value, length(value)) != f) { found("project-pnpm-unverified"); next }
                value = substr(value, 2, length(value) - 2)
            } else { sub(/[;#].*$/, "", value); sub(/[ \t]+$/, "", value) }
            k = tolower(key)
            # Settings that have pnpm download and run a Node.js of their choosing.
            if (k ~ /^(use-node-version|node-version|node-mirror)/) { found("project-pnpm-unverified"); next }
            if (k == "ca" || k == "cafile" || k ~ /:(ca|cafile)$/) found("project-pnpm-tls")
            if ((k == "registry" || k ~ /^@[^:\/]+:registry$/) && wanted(host_of(value))) found("project-npmrc-insecure-registry")
        }
        END { print best }'
}
# While the npm user config is applied, the project's own settings must not
# weaken TLS or send the requests that carry its credentials elsewhere. npm
# ranks npm_config_* in its environment above the project's .npmrc, and pnpm
# ranks pnpm_config_* above pnpm-workspace.yaml and .npmrc, so both get, for
# every scan the file is applied to and whatever the project's files say:
# strict-ssl=true; proxy and https-proxy null, which has them take
# HTTPS_PROXY, HTTP_PROXY and NO_PROXY from the environment (the caller's
# proxy) as without a setting; noproxy the caller's NO_PROXY, else ".invalid",
# which matches no host (an empty value would leave the project's in place);
# cafile a bundle of the CAs the scan trusts (SSL_CERT_FILE, which holds
# BOMLENS_EXTRA_CA_CERTS, else the system bundle, with NODE_EXTRA_CA_CERTS
# added), which npm uses in place of a project's ca. pnpm takes cafile only
# from .npmrc files, never from its environment, so a project's own ca or
# cafile cannot be replaced for pnpm. With that environment in place the
# file is still not used (ignored) when npm resolves, in the project, a
# registry or @scope:registry over http:// for a host the file holds
# credentials for (project-npmrc-insecure-registry), or does not report what
# it resolves (project-npm-unresolved); when pnpm may install the tree and its
# files set ca or cafile (project-pnpm-tls), name such a host over http://, or
# hold anything stage 1 does not read with certainty (project-pnpm-unverified);
# or when the image has no CA bundle (no-ca-bundle). Stage 1 may still run the
# project's own build code, as with Maven and Gradle builds, which can read the
# file. The log names the project's keys, never their values.
NPM_USERCONFIG_FILE="$SETTINGS_ROOT/npm/npmrc"
NPM_USERCONFIG_REFUSED=""
NPM_USERCONFIG_IGNORED=""
NPM_CA_BUNDLE=""
if [ -f "$NPM_USERCONFIG_FILE" ] && [ -r "$NPM_USERCONFIG_FILE" ]; then
    NPM_USERCONFIG_REFUSED="$(npm_userconfig_problem "$NPM_USERCONFIG_FILE")"
    if [ -n "$NPM_USERCONFIG_REFUSED" ]; then
        log "npm: WARN: the mounted npm user config is refused and not used ($NPM_USERCONFIG_REFUSED); it may hold only //host/ credentials, an https registry, @scope:registry and resolution settings"
    else
        _nug_hosts="$(npm_userconfig_hosts "$NPM_USERCONFIG_FILE" | tr '\n' ' ')"
        _nug_base=""
        for _nug_f in "${SSL_CERT_FILE:-}" /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt \
                /etc/ssl/ca-bundle.pem /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem; do
            if [ -n "$_nug_f" ] && [ -f "$_nug_f" ] && [ -r "$_nug_f" ] && [ -s "$_nug_f" ]; then _nug_base="$_nug_f"; break; fi
        done
        if [ -n "$_nug_base" ] && NPM_CA_BUNDLE="$(mktemp "${TMPDIR:-/tmp}/bomlens-npm-ca.XXXXXX" 2>/dev/null)" \
           && { cat "$_nug_base"; echo; if [ -n "${NODE_EXTRA_CA_CERTS:-}" ] && [ -r "$NODE_EXTRA_CA_CERTS" ]; then cat "$NODE_EXTRA_CA_CERTS"; fi; } > "$NPM_CA_BUNDLE" 2>/dev/null; then
            _nug_np="${NO_PROXY:-${no_proxy:-}}"
            [ -n "$_nug_np" ] || _nug_np=".invalid"
            NPM_CONFIG_USERCONFIG="$NPM_USERCONFIG_FILE"
            NPM_CONFIG_STRICT_SSL=true; NPM_CONFIG_PROXY=null; NPM_CONFIG_HTTPS_PROXY=null
            NPM_CONFIG_NOPROXY="$_nug_np"; NPM_CONFIG_CAFILE="$NPM_CA_BUNDLE"
            export NPM_CONFIG_USERCONFIG NPM_CONFIG_STRICT_SSL NPM_CONFIG_PROXY NPM_CONFIG_HTTPS_PROXY NPM_CONFIG_NOPROXY NPM_CONFIG_CAFILE
            pnpm_config_strict_ssl=true; pnpm_config_proxy=null; pnpm_config_http_proxy=null; pnpm_config_https_proxy=null
            pnpm_config_no_proxy="$_nug_np"; pnpm_config_noproxy="$_nug_np"
            export pnpm_config_strict_ssl pnpm_config_proxy pnpm_config_http_proxy pnpm_config_https_proxy pnpm_config_no_proxy pnpm_config_noproxy
            # With that environment in place, what npm resolves, then for a
            # tree pnpm may install what its files say.
            npm_project_npm_insecure "$_nug_hosts"
            case $? in
                0) NPM_USERCONFIG_IGNORED=project-npmrc-insecure-registry ;;
                2) NPM_USERCONFIG_IGNORED=project-npm-unresolved ;;
                *) if npm_project_pnpm_used; then NPM_USERCONFIG_IGNORED="$(npm_project_pnpm_problem "$_nug_hosts")"; fi ;;
            esac
        else
            [ -z "$NPM_CA_BUNDLE" ] || rm -f "$NPM_CA_BUNDLE"
            NPM_CA_BUNDLE=""
            NPM_USERCONFIG_IGNORED=no-ca-bundle
        fi
        case "$NPM_USERCONFIG_IGNORED" in
            "") log "npm: using the mounted npm user config (NPM_CONFIG_USERCONFIG)"
                _nug_keys="$(npm_project_guarded_keys)"
                [ -z "$_nug_keys" ] || log "npm: the project's .npmrc or pnpm-workspace.yaml sets $_nug_keys; while the mounted npm user config is applied, stage 1 sets strict-ssl=true, the proxy from HTTPS_PROXY, HTTP_PROXY and NO_PROXY, and for npm the CA bundle the scan trusts in their place"
                ;;
            *)  unset NPM_CONFIG_USERCONFIG NPM_CONFIG_STRICT_SSL NPM_CONFIG_PROXY NPM_CONFIG_HTTPS_PROXY NPM_CONFIG_NOPROXY NPM_CONFIG_CAFILE \
                    pnpm_config_strict_ssl pnpm_config_proxy pnpm_config_http_proxy pnpm_config_https_proxy pnpm_config_no_proxy pnpm_config_noproxy
                [ -z "$NPM_CA_BUNDLE" ] || rm -f "$NPM_CA_BUNDLE"
                NPM_CA_BUNDLE=""
                case "$NPM_USERCONFIG_IGNORED" in
                    project-npmrc-insecure-registry) _nug_why="the project's settings name a registry it holds credentials for over http://" ;;
                    project-npm-unresolved) _nug_why="npm did not report the settings it resolves in the project" ;;
                    project-pnpm-tls) _nug_why="the project sets ca or cafile for pnpm, which pnpm would use in place of the CAs the scan trusts" ;;
                    project-pnpm-unverified) _nug_why="pnpm may install the tree, and a .npmrc or pnpm-workspace.yaml of the project holds settings stage 1 does not read with certainty" ;;
                    *) _nug_why="this image has no CA bundle to give npm in place of a project's own" ;;
                esac
                log "npm: WARN: the mounted npm user config is not used ($NPM_USERCONFIG_IGNORED): $_nug_why"
                ;;
        esac
    fi
fi

# The record of the mounted settings files (caller_config_set above). Maven's
# are applied here, for every Maven stage 1 runs, or are not used when the
# tree has no pom.xml or Gradle was chosen over Maven; Gradle's wait for the
# Gradle step (not-reached until then), or are not used when the tree has no
# root Gradle build for that step to copy them for. The npm user config is
# applied when the tree has a package.json (outside node_modules), and is
# refused with the reason its check gave.
rm -f "$CALLER_CONFIG_FILE" "$CALLER_CONFIG_FILE.tmp" 2>/dev/null
CALLER_CONFIG_STATE="$(mktemp "${TMPDIR:-/tmp}/bomlens-caller-config.XXXXXX" 2>/dev/null)" || CALLER_CONFIG_STATE=""
if [ -n "$CALLER_CONFIG_STATE" ]; then
    _cc_gradle_build=""
    if { [ -f build.gradle ] || [ -f build.gradle.kts ] || [ -f settings.gradle ] || [ -f settings.gradle.kts ]; } \
       && [ "$BUILD_TOOL_CHOSEN" != maven ]; then
        _cc_gradle_build=1
    fi
    _cc_maven_build=""
    if [ "$BUILD_TOOL_CHOSEN" != gradle ] \
       && [ -n "$(find . \( -name .git -o -name node_modules \) -prune -o -type f -name pom.xml -print 2>/dev/null | head -1)" ]; then
        _cc_maven_build=1
    fi
    _cc_npm_build=""
    if [ -n "$(find . \( -name .git -o -name node_modules \) -prune -o -type f -name package.json -print 2>/dev/null | head -1)" ]; then
        _cc_npm_build=1
    fi
    for _cc_role in $CALLER_CONFIG_ROLES; do
        case "$_cc_role" in
            maven-settings) _cc_p="$SETTINGS_ROOT/m2/settings.xml" ;;
            maven-settings-security) _cc_p="$SETTINGS_ROOT/m2/settings-security.xml" ;;
            gradle-properties) _cc_p="$SETTINGS_ROOT/gradle/gradle.properties" ;;
            gradle-init-script) _cc_p="$SETTINGS_ROOT/gradle/init.gradle" ;;
            gradle-init-script-kts) _cc_p="$SETTINGS_ROOT/gradle/init.gradle.kts" ;;
            gradle-init) _cc_p="$SETTINGS_ROOT/gradle/init.d" ;;
            npm-userconfig) _cc_p="$NPM_USERCONFIG_FILE" ;;
        esac
        if [ "$_cc_role" = gradle-init ]; then
            # A folder: one entry per file in it.
            [ -e "$_cc_p" ] || { caller_config_declared "$_cc_role" && caller_config_set "$_cc_role" "" not_found; continue; }
            if [ ! -d "$_cc_p" ] || [ ! -r "$_cc_p" ] || [ ! -x "$_cc_p" ]; then
                caller_config_set "$_cc_role" "" unreadable "$([ -d "$_cc_p" ] && echo no-read-permission || echo not-a-folder)"
                continue
            fi
            _cc_n=0
            for _cc_f in "$_cc_p"/*; do
                # Gradle runs the *.gradle and *.gradle.kts files of init.d
                # and nothing in a folder below it.
                [ -e "$_cc_f" ] && [ ! -d "$_cc_f" ] || continue
                case "$_cc_f" in *.gradle|*.gradle.kts) ;; *) continue ;; esac
                _cc_n=$((_cc_n + 1))
                _cc_rel="init.d/${_cc_f##*/}"
                caller_config_split "$(caller_config_file_status "$_cc_f")"
                if [ -n "$_cc_s" ]; then caller_config_set "$_cc_role" "$_cc_rel" "$_cc_s" "$_cc_r"
                elif [ -n "$_cc_gradle_build" ]; then caller_config_set "$_cc_role" "$_cc_rel" ignored not-reached
                else caller_config_set "$_cc_role" "$_cc_rel" not_used no-gradle-build
                fi
            done
            [ "$_cc_n" -gt 0 ] || ! caller_config_declared "$_cc_role" || caller_config_set "$_cc_role" "" not_found empty-folder
            continue
        fi
        caller_config_split "$(caller_config_file_status "$_cc_p")"
        if [ "$_cc_s" = not_found ]; then
            caller_config_declared "$_cc_role" && caller_config_set "$_cc_role" "" not_found
        elif [ -n "$_cc_s" ]; then
            caller_config_set "$_cc_role" "" "$_cc_s" "$_cc_r"
        else
            case "$_cc_role" in
                maven-*) if [ -n "$_cc_maven_build" ]; then caller_config_set "$_cc_role" "" applied
                         else caller_config_set "$_cc_role" "" not_used no-maven-build; fi ;;
                npm-userconfig)
                    if [ -n "$NPM_USERCONFIG_REFUSED" ]; then caller_config_set "$_cc_role" "" refused "$NPM_USERCONFIG_REFUSED"
                    elif [ -n "$NPM_USERCONFIG_IGNORED" ]; then caller_config_set "$_cc_role" "" ignored "$NPM_USERCONFIG_IGNORED"
                    elif [ -n "$_cc_npm_build" ]; then caller_config_set "$_cc_role" "" applied
                    else caller_config_set "$_cc_role" "" not_used no-npm-build; fi ;;
                *) if [ -n "$_cc_gradle_build" ]; then caller_config_set "$_cc_role" "" ignored not-reached
                   else caller_config_set "$_cc_role" "" not_used no-gradle-build; fi ;;
            esac
        fi
    done
    caller_config_enforce not-reached
fi

# The user's own Maven local repository (the maven-repository role), mounted
# read-only at $SETTINGS_ROOT/m2/repository: a machine that has built the
# project holds every artifact there, so a project whose repositories the
# container cannot reach (a company repository, no network) still resolves.
# Maven 3.9 and later read it after this run's own repository
# (-Dmaven.repo.local.tail) and never write to it; what they download goes to
# the own repository as before. The property goes everywhere the settings file
# goes above (an older Maven, as a project's mvnw may run, ignores it). cdxgen
# reads POMs, licences and jars (the component hashes) from MAVEN_CACHE_DIR
# first and then from the -Dmaven.repo.local in MAVEN_OPTS; the jar count
# and the parent-POM licence step below look in both as well.
#
# Offline mode (-o) is added only when the repository Maven would use does
# not answer (maven_repository_probe), so a scan that reaches it runs as
# before. Without -o Maven would still try to download what the tail already
# holds (it checks the remote for the metadata), and fail.
# BOMLENS_MAVEN_USER_REPOSITORY=false leaves the mount unused. An empty mount
# (a folder the Docker engine cannot see is mounted as an empty one) is not
# used either.
MAVEN_USER_REPO=""
MAVEN_USER_REPO_OFFLINE=""
MAVEN_PROBE_TIMEOUT="${BOMLENS_MAVEN_PROBE_TIMEOUT:-5}"
case "$MAVEN_PROBE_TIMEOUT" in ""|*[!0-9]*|0) MAVEN_PROBE_TIMEOUT=5 ;; esac

# The text of an XML file with its comments taken out, on one line.
xml_without_comments() {
    awk 'BEGIN { RS = "\001" }
        {
            s = $0; out = ""
            while ((i = index(s, "<!--")) > 0) {
                out = out substr(s, 1, i - 1); s = substr(s, i + 4)
                j = index(s, "-->"); if (j == 0) { s = ""; break }
                s = substr(s, j + 3)
            }
            gsub(/[\r\n\t]/, " ", out); gsub(/[\r\n\t]/, " ", s)
            print out s
        }' "$1" 2>/dev/null
}

# The text of a <tag> element in the given one-line XML (the last one when
# there are several), trimmed. Called on one <mirror> or <proxy> at a time.
xml_first() {
    printf '%s\n' "$1" | sed -n "s|.*<$2>[[:space:]]*\([^<]*[^<[:space:]]\)[[:space:]]*</$2>.*|\1|p" | head -1
}

# The repository the Maven runs here would download from: the URL of the first
# <mirror> in the mounted settings.xml (a company mirror, usually), else Maven
# Central. With an active <proxy> in the same file, its address as
# "protocol://host:port" on a second line (no credentials: any answer from the
# proxy, a request for a login included, means it is there).
maven_repository_target() {
    _mrt_url=""; _mrt_proxy=""
    if [ -f "$SETTINGS_ROOT/m2/settings.xml" ]; then
        _mrt_xml="$(xml_without_comments "$SETTINGS_ROOT/m2/settings.xml")"
        # The first <mirror> inside <mirrors>: the part up to its </mirror>.
        _mrt_mirror="$(printf '%s\n' "$_mrt_xml" | sed -n 's|.*<mirrors>\(.*\)</mirrors>.*|\1|p' | sed 's|</mirror>.*||')"
        [ -z "$_mrt_mirror" ] || _mrt_url="$(xml_first "$_mrt_mirror" url)"
        _mrt_proxies="$(printf '%s\n' "$_mrt_xml" | sed -n 's|.*<proxies>\(.*\)</proxies>.*|\1|p')"
        if [ -n "$_mrt_proxies" ]; then
            # The first <proxy> that is not <active>false</active>.
            _mrt_rest="$_mrt_proxies"
            while :; do
                case "$_mrt_rest" in *"<proxy>"*) ;; *) break ;; esac
                _mrt_rest="${_mrt_rest#*<proxy>}"
                _mrt_one="${_mrt_rest%%</proxy>*}"
                _mrt_rest="${_mrt_rest#*</proxy>}"
                [ "$(xml_first "$_mrt_one" active)" = "false" ] && continue
                _mrt_host="$(xml_first "$_mrt_one" host)"
                [ -n "$_mrt_host" ] || continue
                _mrt_port="$(xml_first "$_mrt_one" port)"
                _mrt_proto="$(xml_first "$_mrt_one" protocol)"
                _mrt_proxy="${_mrt_proto:-http}://$_mrt_host:${_mrt_port:-8080}"
                break
            done
        fi
    fi
    case "$_mrt_url" in http://*|https://*) ;; *) _mrt_url="https://repo.maven.apache.org/maven2/" ;; esac
    printf '%s\n' "$_mrt_url"
    [ -z "$_mrt_proxy" ] || printf '%s\n' "$_mrt_proxy"
}

# Ask the repository above once, within MAVEN_PROBE_TIMEOUT seconds. Prints
# "host<TAB>why" and returns 1 when it cannot be reached: no name lookup, no
# connection, no answer in time. Any HTTP answer, an error status or a login
# request included, and a TLS certificate this probe does not trust, count as
# reachable: Maven's Java has its own trust store and decides for itself, so
# the probe never turns a scan offline that Maven could have run online. Node
# trusts the CA bundle cdxgen trusts (NODE_EXTRA_CA_CERTS, extra_ca_trust
# above) and the proxy variables (NODE_USE_ENV_PROXY); a <proxy> in
# settings.xml takes their place, as it does for Maven. Without node (or a node
# without fetch) nothing is decided and 0 is returned.
maven_repository_probe() {
    command -v node >/dev/null 2>&1 || return 0
    _mrp_target="$(maven_repository_target)"
    _mrp_url="$(printf '%s\n' "$_mrp_target" | sed -n 1p)"
    _mrp_proxy="$(printf '%s\n' "$_mrp_target" | sed -n 2p)"
    _mrp_js="$(mktemp)" || return 0
    cat > "$_mrp_js" <<'MAVEN_PROBE_JS'
const [limit, url] = process.argv.slice(2);
if (typeof fetch !== "function" || typeof AbortSignal.timeout !== "function") process.exit(0);
let host = url;
try { host = new URL(url).host; } catch (e) { process.exit(0); }
// No route to the repository; anything else (an HTTP answer, a TLS error) is a
// repository that answered.
const DOWN = new Set(["ENOTFOUND", "EAI_AGAIN", "EAI_FAIL", "EAI_NONAME", "ECONNREFUSED", "ECONNRESET",
  "ENETUNREACH", "EHOSTUNREACH", "EHOSTDOWN", "ENETDOWN", "ETIMEDOUT", "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_SOCKET"]);
fetch(url, { method: "HEAD", redirect: "manual", signal: AbortSignal.timeout(Number(limit) * 1000),
  headers: { "user-agent": "bomlens-maven-probe" } })
  .then(async (res) => { try { await res.body?.cancel(); } catch (e) { /* nothing to read */ } process.exit(0); })
  .catch((err) => {
    if (err && (err.name === "TimeoutError" || err.name === "AbortError")) {
      process.stdout.write(host + "\tit did not answer within " + limit + "s\n");
      process.exit(1);
    }
    let e = err;
    while (e && e.cause && !e.code) e = e.cause;
    const code = (e && e.code) || "";
    if (!DOWN.has(code)) process.exit(0);
    process.stdout.write(host + "\tit could not be reached (" + code + ")\n");
    process.exit(1);
  });
MAVEN_PROBE_JS
    if [ -n "$_mrp_proxy" ]; then
        _mrp_out="$(HTTPS_PROXY="$_mrp_proxy" HTTP_PROXY="$_mrp_proxy" https_proxy="$_mrp_proxy" http_proxy="$_mrp_proxy" \
            NO_PROXY="" no_proxy="" NODE_USE_ENV_PROXY=1 node "$_mrp_js" "$MAVEN_PROBE_TIMEOUT" "$_mrp_url" 2>/dev/null)"
    else
        _mrp_out="$(NODE_USE_ENV_PROXY=1 node "$_mrp_js" "$MAVEN_PROBE_TIMEOUT" "$_mrp_url" 2>/dev/null)"
    fi
    _mrp_rc=$?
    rm -f "$_mrp_js"
    [ "$_mrp_rc" -eq 1 ] && [ -n "$_mrp_out" ] || return 0
    printf '%s\n' "$_mrp_out" | tr -cd 'A-Za-z0-9_ .:()\t\n/-' | head -1
    return 1
}

if [ -d "$SETTINGS_ROOT/m2/repository" ] \
   && [ -n "$(find . \( -name .git -o -name node_modules \) -prune -o -type f -name pom.xml -print 2>/dev/null | head -1)" ]; then
    _mur_off=""
    case "${BOMLENS_MAVEN_USER_REPOSITORY:-}" in false|0) _mur_off=1 ;; esac
    if [ -n "$_mur_off" ]; then
        log "maven: BOMLENS_MAVEN_USER_REPOSITORY=${BOMLENS_MAVEN_USER_REPOSITORY}, so your Maven local repository is not read"
    elif [ -z "$(ls -A "$SETTINGS_ROOT/m2/repository" 2>/dev/null | head -1)" ]; then
        log "maven: the mounted Maven local repository is empty (the Docker engine may not share its folder), so it is not read"
    else
        MAVEN_USER_REPO="$SETTINGS_ROOT/m2/repository"
        MAVEN_TAIL_ARG="-Dmaven.repo.local.tail=$MAVEN_USER_REPO"
        MAVEN_SETTINGS_ARGS="${MAVEN_SETTINGS_ARGS:+$MAVEN_SETTINGS_ARGS }$MAVEN_TAIL_ARG"
        MAVEN_ARGS="${MAVEN_ARGS:+$MAVEN_ARGS }$MAVEN_TAIL_ARG"
        MVN_ARGS="${MVN_ARGS:+$MVN_ARGS }$MAVEN_TAIL_ARG"
        MAVEN_CACHE_DIR="$MAVEN_USER_REPO"
        export MAVEN_ARGS MVN_ARGS MAVEN_CACHE_DIR
        log "maven: reading your Maven local repository (read-only) after BomLens's own"
        case " ${MAVEN_ARGS:-} ${MVN_ARGS:-} " in
            *" -o "*|*" --offline "*) MAVEN_USER_REPO_OFFLINE=settings ;;
        esac
        if [ -z "$MAVEN_USER_REPO_OFFLINE" ] && [ -f "$SETTINGS_ROOT/m2/settings.xml" ] \
           && grep -q '<offline>[[:space:]]*true[[:space:]]*</offline>' "$SETTINGS_ROOT/m2/settings.xml"; then
            MAVEN_USER_REPO_OFFLINE=settings
        fi
        if [ -z "$MAVEN_USER_REPO_OFFLINE" ]; then
            if ! _mur_why="$(maven_repository_probe)"; then
                MAVEN_USER_REPO_OFFLINE=probe
                MAVEN_SETTINGS_ARGS="$MAVEN_SETTINGS_ARGS -o"
                MAVEN_ARGS="$MAVEN_ARGS -o"
                MVN_ARGS="$MVN_ARGS -o"
                export MAVEN_ARGS MVN_ARGS
                log "maven: offline mode (-o): ${_mur_why%%	*}: ${_mur_why#*	}; dependencies resolve from your Maven local repository"
            fi
        fi
    fi
fi

# Maven component hashes: cdxgen computes a component's hashes from its jar,
# looked up only at $HOME/.m2/repository/<group>/<artifact>/<version>/, and
# its dependency:tree run downloads poms, not jars. On a fresh repository every
# Maven component therefore came out without hashes. Fetch the jars into the
# same local repository first. dependency:resolve has Maven resolve the test
# classpath before the goal runs, so it fetches the jars of every scope; the
# scope filter above still drops the test-only components from the SBOM. The
# plugin is named by its full coordinates (no prefix lookup) and the run uses
# --fail-never, so a module that fails (an unbuilt reactor sibling) does not
# stop the others. Best-effort: a failure (no network) only costs the hashes,
# so it is logged. The jars this run resolved are listed (-DoutputFile); when
# the run reports an error and none of them is in the local repository (the
# cache may hold others from earlier scans), it is recorded as a failed step
# (maven-dependency-jars), otherwise only the count is logged. Skipped when
# the root also has a Gradle build, which cdxgen reads instead. The wrapper is
# used only when its .mvn/wrapper files are there; otherwise mvn. A mvnw
# without the executable bit runs through sh, as cdxgen runs it too.
#
# A POM that declares the same dependency twice: Maven 3.10 and later refuse
# it ("'dependencies.dependency.(groupId:artifactId:type:classifier)' must be
# unique", or the same for dependencyManagement), Maven 3.9 and earlier only
# warn. The cdxgen images ship Maven 3.10, so cdxgen's dependency tree fails
# and it lists only the dependencies written in pom.xml. The jar fetch reads
# the same POM, so its output shows the error before cdxgen runs. Then
# Apache Maven $MAVEN_FALLBACK_VERSION is tried. The retry counts only when it
# exits 0 and prints no [ERROR] line at all. It is fetched through the image's
# mvn (its settings apply: mirror, proxy, credentials, offline; the archive
# stays in the local repository for the next scan), or from Maven Central
# with curl when that fails and Maven is not offline. The archive must match
# the SHA-512 checksum pinned below, or it is not used. It is unpacked under
# $HOME and passed to cdxgen as MVN_CMD.
# cdxgen 13.5.0 still prefers a project's mvnw over MVN_CMD. Only
# CDXGEN_JVM_TOOL_PINNED=true makes it take MVN_CMD, and that also makes it
# skip every Gradle wrapper. So it is set only when the tree has no Gradle
# build outside the non-shipped folders. With a Gradle build, the Gradle
# wrappers are left working (losing them would break those builds with no
# sign of it), cdxgen may run the mvnw that refuses the POM, a warning says
# so, and the step is recorded as failed.
# When no Maven reads the POM, the step is recorded as failed
# (maven-dependency-tree) in place of maven-dependency-jars, MVN_CMD is not
# set, and the SBOM shows that its transitive Maven dependencies are missing.
MAVEN_DEPENDENCY_PLUGIN="org.apache.maven.plugins:maven-dependency-plugin:3.11.0"
MAVEN_REPO_LOCAL="$HOME/.m2/repository"
case " ${MAVEN_OPTS:-} " in
    *" -Dmaven.repo.local="*)
        MAVEN_REPO_LOCAL=$(printf '%s\n' " $MAVEN_OPTS " | sed 's/.* -Dmaven\.repo\.local=\([^ ]*\) .*/\1/') ;;
esac
MAVEN_FALLBACK_VERSION="3.9.16"
MAVEN_FALLBACK_SHA512="831a8591fe20c8243b1dbe7d71e3244f31d1665b0804b2e825e38cbbe5ce0cafb8338851f90780735568773e0a6cd07bbec107cda0b896b008b861075358b6f6"
MAVEN_FALLBACK_URL="https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/$MAVEN_FALLBACK_VERSION/apache-maven-$MAVEN_FALLBACK_VERSION-bin.tar.gz"
MAVEN_FALLBACK_DIR=""
MAVEN_FALLBACK_CMD=""
# The error lines of a POM refused for a repeated dependency.
MAVEN_DUPLICATE_ERROR='^\[ERROR\].*dependenc[^ ]*\.dependency.*must be unique'
# Run the jar fetch with the Maven command given: output in $_mvn_err, the
# resolved list in $_mvn_list, the exit code in $_mvn_rc.
maven_resolve_jars() {
    : > "$_mvn_list"
    _mvn_rc=0
    # shellcheck disable=SC2086 # MAVEN_SETTINGS_ARGS and MAVEN_USER_ARGS are lists of options
    run_supervised_timeout "$PREP_TIMEOUT_DEFAULT" "$@" -q -B --fail-never $MAVEN_SETTINGS_ARGS $MAVEN_USER_ARGS \
        "$MAVEN_DEPENDENCY_PLUGIN:resolve" -DoutputFile="$_mvn_list" -DappendOutput=true \
        >"$_mvn_err" 2>&1 || _mvn_rc=$?
}
# The last run refused pom.xml for a dependency declared twice.
maven_model_rejected() {
    grep -q "$MAVEN_DUPLICATE_ERROR" "$_mvn_err"
}
# The last run went through: exit 0 and no [ERROR] line.
maven_run_clean() {
    [ "$_mvn_rc" -eq 0 ] && ! grep -q '^\[ERROR\]' "$_mvn_err"
}
# Log why the last retry did not count (its first error lines).
maven_log_retry_failure() {
    log "maven: $1 did not read pom.xml cleanly (rc=$_mvn_rc):"
    { grep '^\[ERROR\]' "$_mvn_err" || tail -3 "$_mvn_err"; } | head -3 | sed 's/^/[build-prep]   /'
}
# Maven runs offline: -o in MAVEN_ARGS or MVN_ARGS, or <offline>true</offline>
# in the settings file it reads.
maven_offline() {
    case " ${MAVEN_ARGS:-} ${MVN_ARGS:-} " in *" -o "*|*" --offline "*) return 0 ;; esac
    for _mo_s in "${SETTINGS_ROOT:-/bomlens-settings}/m2/settings.xml" "$HOME/.m2/settings.xml"; do
        [ -f "$_mo_s" ] && grep -q '<offline>[[:space:]]*true[[:space:]]*</offline>' "$_mo_s" && return 0
    done
    return 1
}
# A Gradle build in the tree, outside .git, node_modules and (unless that is
# turned off) the non-shipped folders.
maven_tree_has_gradle() {
    _mtg_prune="-name .git -o -name node_modules"
    if [ -n "${EXCLUDE_NON_SHIPPED:-}" ]; then
        for _mtg_d in ${NON_SHIPPED_DIRS:-}; do _mtg_prune="$_mtg_prune -o -name $_mtg_d"; done
    fi
    # shellcheck disable=SC2086 # _mtg_prune is a list of find operands
    [ -n "$(find . -maxdepth 8 -type d \( $_mtg_prune \) -prune -o -type f \
        \( -name build.gradle -o -name build.gradle.kts -o -name settings.gradle -o -name settings.gradle.kts \) \
        -print 2>/dev/null | head -1)" ]
}
# The Maven version the project's wrapper runs: the version in the
# distributionUrl of .mvn/wrapper/maven-wrapper.properties, or nothing when
# there is none to read.
maven_wrapper_version() {
    sed -n -E 's#^[[:space:]]*distributionUrl[[:space:]]*[=:].*/apache-maven-([0-9]+\.[0-9]+[0-9A-Za-z.-]*)-bin\.(zip|tar\.gz)[[:space:]]*$#\1#p' \
        .mvn/wrapper/maven-wrapper.properties 2>/dev/null | head -n 1
}
# Whether a Maven version is older than 3.9, which is the first to read
# maven.repo.local.tail.
maven_version_below_39() {
    _mvb_major=${1%%.*}; _mvb_rest=${1#*.}; _mvb_minor=${_mvb_rest%%[!0-9]*}
    case "$_mvb_major$_mvb_minor" in ""|*[!0-9]*) return 1 ;; esac
    [ "$_mvb_major" -lt 3 ] || { [ "$_mvb_major" -eq 3 ] && [ "$_mvb_minor" -lt 9 ]; }
}
# Whether cdxgen's dependency:tree can run offline from the user's Maven local
# repository or BomLens's own: maven-dependency-plugin must be in one of them,
# and so must the plugin group's prefix data (a maven-metadata*.xml under
# org/apache/maven/plugins/ naming the prefix "dependency"), which Maven needs
# to turn dependency:tree into the plugin. Returns 0 when both are there, 1
# when the plugin is not, 2 when the plugin is there but the prefix data is
# not (a repository filled by a Maven older than 3.9 leaves none).
maven_dependency_plugin_present() {
    _mdp_jar=""; _mdp_meta=""
    for _mdp_r in "${MAVEN_USER_REPO:-}" "$MAVEN_REPO_LOCAL"; do
        [ -n "$_mdp_r" ] && [ -d "$_mdp_r/org/apache/maven/plugins" ] || continue
        if [ -z "$_mdp_jar" ] && [ -d "$_mdp_r/org/apache/maven/plugins/maven-dependency-plugin" ] \
           && [ -n "$(find "$_mdp_r/org/apache/maven/plugins/maven-dependency-plugin" -maxdepth 2 -type f -name 'maven-dependency-plugin-*.jar' 2>/dev/null | head -n 1)" ]; then
            _mdp_jar=1
        fi
        if [ -z "$_mdp_meta" ]; then
            for _mdp_m in "$_mdp_r"/org/apache/maven/plugins/maven-metadata*.xml; do
                [ -f "$_mdp_m" ] || continue
                if grep -q '<prefix>[[:space:]]*dependency[[:space:]]*</prefix>' "$_mdp_m" 2>/dev/null; then
                    _mdp_meta=1; break
                fi
            done
        fi
    done
    [ -n "$_mdp_jar" ] || return 1
    [ -n "$_mdp_meta" ] || return 2
    return 0
}
# The coordinates of one POM as group:artifact:version, with the group and
# version taken from its <parent> when the POM leaves them out; a version
# written with a property (${revision}) prints as *. The project's own
# elements are read before the first section that holds other coordinates
# (dependencies, build, profiles and the like). Nothing when no artifactId is
# read.
maven_pom_coords() {
    xml_without_comments "$1" | awk '
        function tag(x, name,   i, j, v) {
            i = index(x, "<" name ">"); if (i == 0) return ""
            v = substr(x, i + length(name) + 2)
            j = index(v, "</" name ">"); if (j == 0) return ""
            v = substr(v, 1, j - 1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
            return v
        }
        {
            s = $0; p = ""
            i = index(s, "<parent>"); j = index(s, "</parent>")
            if (i > 0 && j > i) { p = substr(s, i + 8, j - i - 8); s = substr(s, 1, i - 1) substr(s, j + 9) }
            n = split("dependencies dependencyManagement build profiles properties modules reporting repositories pluginRepositories distributionManagement", sec, " ")
            cut = length(s) + 1
            for (k = 1; k <= n; k++) if (match(s, "<" sec[k] "[ >/]") && RSTART < cut) cut = RSTART
            s = substr(s, 1, cut - 1)
            a = tag(s, "artifactId"); if (a == "") exit
            g = tag(s, "groupId"); if (g == "") g = tag(p, "groupId")
            v = tag(s, "version"); if (v == "") v = tag(p, "version")
            if (v == "" || index(v, "${") > 0) v = "*"
            if (g != "" && index(g, "${") == 0) print g ":" a ":" v
        }'
}
# The coordinates of the POMs of this build (maven_pom_coords), one per line:
# pom.xml files eight folders deep, outside .git, node_modules, build output
# (target) and source folders (a POM under src/ is test data, not a module).
maven_reactor_coords() {
    find . -maxdepth 8 \( -name .git -o -name node_modules -o -name target -o -name src \) -prune -o -type f -name pom.xml -print 2>/dev/null \
        | while IFS= read -r _mrc; do maven_pom_coords "$_mrc"; done | LC_ALL=C sort -u
}
# The artifacts Maven named in the [ERROR] lines of FILE, each once, as
# "R <artifactId>" for a module of this build (maven_reactor_coords) and
# "X <coordinates>" for any other. The project an error is about ("for project
# ...") and the plugin a goal failed in are not counted.
maven_error_artifacts() {
    _mea_coords=$(mktemp)
    maven_reactor_coords > "$_mea_coords"
    grep '^\[ERROR\]' "$1" 2>/dev/null \
        | sed -E 's/Failed to execute goal [^ ]+ \([^)]*\)//; s/for project [A-Za-z0-9_.:-]+//' \
        | grep -oE '[A-Za-z0-9_.-]+(:[A-Za-z0-9_.-]+){2,4}' \
        | awk -v coords="$_mea_coords" '
            BEGIN { while ((getline l < coords) > 0) { split(l, c, ":"); ga[c[1] ":" c[2]] = c[3] } }
            {
                n = split($0, f, ":")
                key = f[1] ":" f[2]; v = f[n]
                if ((key in ga) && (ga[key] == "*" || ga[key] == v)) out = "R " f[2]; else out = "X " $0
                if (!(out in seen)) { seen[out] = 1; print out }
            }'
    rm -f "$_mea_coords"
}
# Whether every artifact Maven could not resolve (FILE, maven_error_artifacts)
# is a module of this build, which a run without a build cannot fetch from a
# repository: a sibling module is looked up in the repositories only because
# it has not been built. Prints the artifactIds of those modules on one line.
# Returns 1 when an error names any other artifact, when it names none (a
# failure this cannot judge), or when no error says a dependency was not
# resolved.
maven_errors_reactor_only() {
    grep -Eq 'Could not resolve dependencies|Could not find artifact|could not be resolved' "$1" 2>/dev/null || return 1
    _mer_list=$(maven_error_artifacts "$1")
    [ -n "$_mer_list" ] || return 1
    ! printf '%s\n' "$_mer_list" | grep -q '^X ' || return 1
    printf '%s\n' "$_mer_list" | sed -n 's/^R //p' | tr '\n' ',' | sed 's/,$//; s/,/, /g'
    echo
}
# The project pom.xml names a parent POM by a relative path (Maven's default
# is ../pom.xml) that leads out of the scanned folder, and Maven could not
# read that parent: prints "group:artifact:version<TAB>path". An empty
# <relativePath/> means the parent comes from a repository, which is not this.
maven_parent_outside() {
    grep -q 'Non-resolvable parent POM' "$1" 2>/dev/null || return 1
    xml_without_comments pom.xml | awk '
        function tag(x, name,   i, j, v) {
            if (index(x, "<" name "/>") > 0 || index(x, "<" name " />") > 0) return "\001"
            i = index(x, "<" name ">"); if (i == 0) return ""
            v = substr(x, i + length(name) + 2)
            j = index(v, "</" name ">"); if (j == 0) return ""
            v = substr(v, 1, j - 1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
            return v
        }
        {
            i = index($0, "<parent>"); j = index($0, "</parent>")
            if (i == 0 || j <= i) exit 1
            p = substr($0, i + 8, j - i - 8)
            r = tag(p, "relativePath")
            if (r == "\001") exit 1
            if (r == "") r = "../pom.xml"
            if (r !~ /^\.\.(\/|$)/) exit 1
            print tag(p, "groupId") ":" tag(p, "artifactId") ":" tag(p, "version") "\t" r
            found = 1
        }
        END { exit found ? 0 : 1 }'
}
sha512_tool() {
    for _st in sha512sum shasum openssl; do
        if command -v "$_st" >/dev/null 2>&1; then echo "$_st"; return 0; fi
    done
    return 1
}
file_sha512() {
    case "$(sha512_tool)" in
        sha512sum) sha512sum "$1" | cut -d' ' -f1 ;;
        shasum) shasum -a 512 "$1" | cut -d' ' -f1 ;;
        openssl) openssl dgst -sha512 -r "$1" | cut -d' ' -f1 ;;
    esac
}
# Fetch, check and unpack Apache Maven $MAVEN_FALLBACK_VERSION; on success
# MAVEN_FALLBACK_CMD is its mvn. The folder is removed on exit.
maven_fetch_fallback() {
    MAVEN_FALLBACK_CMD=""
    _mf_name="apache-maven-$MAVEN_FALLBACK_VERSION"
    if ! command -v tar >/dev/null 2>&1 || ! command -v gzip >/dev/null 2>&1; then
        log "maven: tar or gzip is not in this image, so Maven $MAVEN_FALLBACK_VERSION cannot be unpacked; not downloaded"
        return 1
    fi
    if ! sha512_tool >/dev/null; then
        log "maven: no SHA-512 tool in this image (sha512sum, shasum or openssl), so Maven $MAVEN_FALLBACK_VERSION cannot be checked; not downloaded"
        return 1
    fi
    MAVEN_FALLBACK_DIR=$(mktemp -d "$HOME/bomlens-maven.XXXXXX" 2>/dev/null) || { MAVEN_FALLBACK_DIR=""; return 1; }
    _mf_tgz="$MAVEN_FALLBACK_DIR/$_mf_name-bin.tar.gz"
    _mf_offline=""
    maven_offline && _mf_offline=1
    if command -v mvn >/dev/null 2>&1; then
        # Run outside the project, so Maven does not read the refused pom.xml.
        _mf_pwd=$(pwd)
        if cd "$MAVEN_FALLBACK_DIR"; then
            # shellcheck disable=SC2086 # MAVEN_SETTINGS_ARGS is a list of options
            # The caller's -P or -pl names nothing outside the project, so MAVEN_ARGS
            # goes without them here.
            run_supervised_timeout "$PREP_TIMEOUT_DEFAULT" env MAVEN_ARGS="$MAVEN_ARGS_NO_USER" mvn -q -B ${_mf_offline:+-o} $MAVEN_SETTINGS_ARGS \
                "$MAVEN_DEPENDENCY_PLUGIN:copy" \
                -Dartifact="org.apache.maven:apache-maven:$MAVEN_FALLBACK_VERSION:tar.gz:bin" \
                -DoutputDirectory="$MAVEN_FALLBACK_DIR" >/dev/null 2>&1
            cd "$_mf_pwd" || return 1
        fi
    fi
    if [ ! -s "$_mf_tgz" ] && [ -z "$_mf_offline" ] && command -v curl >/dev/null 2>&1; then
        run_supervised_timeout "$PREP_TIMEOUT_DEFAULT" curl -fsSL --connect-timeout 20 \
            -o "$_mf_tgz" "$MAVEN_FALLBACK_URL" >/dev/null 2>&1
    fi
    if [ ! -s "$_mf_tgz" ]; then
        if [ -n "$_mf_offline" ]; then
            log "maven: Maven runs offline and Maven $MAVEN_FALLBACK_VERSION is not in the local repository, so it cannot be used"
        else
            log "maven: could not download Maven $MAVEN_FALLBACK_VERSION from the configured Maven repository or $MAVEN_FALLBACK_URL"
        fi
    elif [ "$(file_sha512 "$_mf_tgz")" != "$MAVEN_FALLBACK_SHA512" ]; then
        log "maven: the downloaded $_mf_name-bin.tar.gz does not match its pinned SHA-512 checksum; not used"
    elif tar xzf "$_mf_tgz" -C "$MAVEN_FALLBACK_DIR" 2>/dev/null && [ -x "$MAVEN_FALLBACK_DIR/$_mf_name/bin/mvn" ]; then
        rm -f "$_mf_tgz"
        MAVEN_FALLBACK_CMD="$MAVEN_FALLBACK_DIR/$_mf_name/bin/mvn"
        return 0
    else
        log "maven: could not unpack $_mf_name-bin.tar.gz"
    fi
    rm -rf "$MAVEN_FALLBACK_DIR"; MAVEN_FALLBACK_DIR=""
    return 1
}
# The shell for a wrapper without the executable bit: bash when its first line
# (the shebang) names bash and bash is installed, otherwise sh.
wrapper_shell() {
    case "$(head -n 1 "$1" 2>/dev/null)" in
        '#!'*bash*) command -v bash >/dev/null 2>&1 && { echo bash; return 0;} ;;
    esac
    echo sh
}
if [ -f pom.xml ] && { { [ ! -f build.gradle ] && [ ! -f build.gradle.kts ]; } || [ "$BUILD_TOOL_CHOSEN" = maven ]; }; then
    _mvn_cmd=""; _mvn_sh=""
    if [ -f ./mvnw ] && [ -d .mvn/wrapper ]; then
        _mvn_cmd=./mvnw
        [ -x ./mvnw ] || _mvn_sh=$(wrapper_shell ./mvnw)
    elif command -v mvn >/dev/null 2>&1; then _mvn_cmd=mvn
    fi
    _mvn_tree_failed=""; _mvn_skip_fetch=""
    # Offline with the user's Maven local repository: a wrapper Maven older
    # than 3.9 ignores maven.repo.local.tail, so the image's mvn runs in its
    # place (cdxgen too, through MVN_CMD and CDXGEN_JVM_TOOL_PINNED, unless a
    # Gradle build in the tree needs its wrappers). And cdxgen's
    # dependency:tree needs maven-dependency-plugin in a local repository.
    if [ -n "${MAVEN_USER_REPO_OFFLINE:-}" ]; then
        _mvn_wv=""
        [ "$_mvn_cmd" != ./mvnw ] || _mvn_wv=$(maven_wrapper_version)
        if [ -n "$_mvn_wv" ] && maven_version_below_39 "$_mvn_wv"; then
            _mvn_old="maven: the project's mvnw runs Maven $_mvn_wv, which offline cannot read your Maven local repository (maven.repo.local.tail needs Maven 3.9 or later)"
            if ! command -v mvn >/dev/null 2>&1; then
                log "$_mvn_old, and this image has no mvn to run instead, so the dependency tree is missing. Point .mvn/wrapper/maven-wrapper.properties at Maven 3.9 or later, or let the scan reach the Maven repository, and scan again"
                _mvn_tree_failed=1
                mark_prep_failed maven-dependency-tree
            elif maven_tree_has_gradle; then
                _mvn_cmd=mvn; _mvn_sh=""
                log "$_mvn_old. cdxgen is not told to skip mvnw (CDXGEN_JVM_TOOL_PINNED), because it would then also skip the Gradle wrappers of the Gradle builds in this tree, so the Maven dependency tree may be missing. Point .mvn/wrapper/maven-wrapper.properties at Maven 3.9 or later and scan again"
                _mvn_tree_failed=1
                mark_prep_failed maven-dependency-tree
            else
                _mvn_cmd=mvn; _mvn_sh=""
                MVN_CMD=mvn; CDXGEN_JVM_TOOL_PINNED=true
                export MVN_CMD CDXGEN_JVM_TOOL_PINNED
                log "$_mvn_old; the image's mvn runs in its place, for cdxgen too"
            fi
        fi
        if [ -z "$_mvn_tree_failed" ]; then
            _mvn_pp=0
            maven_dependency_plugin_present || _mvn_pp=$?
            if [ "$_mvn_pp" -eq 1 ]; then
                log "maven: Maven runs offline, and neither your Maven local repository nor BomLens's Maven cache holds maven-dependency-plugin (org/apache/maven/plugins/maven-dependency-plugin), so the dependency tree cannot be built and the SBOM may list only the dependencies written in pom.xml. This scan needs maven-dependency-plugin in your Maven local repository: run 'mvn dependency:tree' once in the project on this machine, then scan again"
            elif [ "$_mvn_pp" -eq 2 ]; then
                log "maven: Maven runs offline, and your Maven local repository holds maven-dependency-plugin but not Maven's plugin prefix data (org/apache/maven/plugins/maven-metadata-*.xml naming the prefix dependency, which a Maven older than 3.9 does not leave), so the dependency tree cannot be built and the SBOM may list only the dependencies written in pom.xml. Run 'mvn dependency:tree' once in the project on this machine with Maven 3.9 or later, then scan again"
            fi
            if [ "$_mvn_pp" -ne 0 ]; then
                _mvn_tree_failed=1; _mvn_skip_fetch=1
                mark_prep_failed maven-dependency-tree
            fi
        fi
    fi
    if [ "$MAVEN_REPO_LOCAL" != "$HOME/.m2/repository" ]; then
        log "maven: local repository $MAVEN_REPO_LOCAL is not $HOME/.m2/repository; cdxgen will not find jars for hashes"
    elif [ -n "$_mvn_cmd" ] && [ -z "$_mvn_skip_fetch" ]; then
        _mvn_err=$(mktemp); _mvn_list=$(mktemp)
        maven_resolve_jars ${_mvn_sh:+"$_mvn_sh"} "$_mvn_cmd"
        if maven_model_rejected; then
            log "maven: $_mvn_cmd refused pom.xml:"
            grep "$MAVEN_DUPLICATE_ERROR" "$_mvn_err" | head -1 | sed 's/^/[build-prep]   /'
            log "maven: Maven 3.10 and later refuse a dependency declared twice in one POM; earlier versions only warn"
            _mvn_tree_ok=""
            if maven_fetch_fallback; then
                log "maven: retrying with Maven $MAVEN_FALLBACK_VERSION"
                maven_resolve_jars "$MAVEN_FALLBACK_CMD"
                if ! maven_run_clean; then
                    maven_log_retry_failure "Maven $MAVEN_FALLBACK_VERSION"
                    rm -rf "$MAVEN_FALLBACK_DIR"; MAVEN_FALLBACK_DIR=""
                elif [ -f ./mvnw ] && maven_tree_has_gradle; then
                    # MVN_CMD still serves cdxgen if the wrapper does not start.
                    MVN_CMD="$MAVEN_FALLBACK_CMD"
                    export MVN_CMD
                    echo "[build-prep] WARN: maven: Maven $MAVEN_FALLBACK_VERSION reads pom.xml, but cdxgen prefers the project's mvnw, which runs a Maven that refuses it. cdxgen is not told to skip mvnw (CDXGEN_JVM_TOOL_PINNED), because cdxgen 13.5.0 would then also skip the Gradle wrappers of the Gradle builds in this tree. The Maven dependency tree may be missing; remove the repeated <dependency> entries from pom.xml, or point .mvn/wrapper/maven-wrapper.properties at Maven 3.9, and re-scan." >&2
                    _mvn_tree_failed=1
                    mark_prep_failed maven-dependency-tree
                    _mvn_tree_ok=warned
                else
                    _mvn_tree_ok=1
                    MVN_CMD="$MAVEN_FALLBACK_CMD"
                    export MVN_CMD
                    if [ -f ./mvnw ]; then
                        CDXGEN_JVM_TOOL_PINNED=true
                        export CDXGEN_JVM_TOOL_PINNED
                    fi
                    log "maven: cdxgen runs Maven $MAVEN_FALLBACK_VERSION ($MAVEN_FALLBACK_CMD) for the dependency tree"
                fi
            fi
            if [ -z "$_mvn_tree_ok" ]; then
                log "maven: the dependency tree cannot be built, so the SBOM lists only the dependencies written in pom.xml (no transitive dependencies). Remove the repeated <dependency> entries from pom.xml and re-scan."
                _mvn_tree_failed=1
                mark_prep_failed maven-dependency-tree
            fi
        fi
        # Each resolved jar, as its path in a local repository:
        # group:artifact:jar[:classifier]:version:scope. A jar Maven took from
        # the user's repository (the tail) stays there and is not copied.
        _mvn_counts=$(awk '
            /^[[:space:]]+[^[:space:]:]+:[^[:space:]:]+:/ {
                n = split($1, c, ":")
                if (c[3] != "jar" || (n != 5 && n != 6)) next
                v = (n == 6) ? c[5] : c[4]; cl = (n == 6) ? "-" c[4] : ""
                g = c[1]; gsub(/\./, "/", g)
                print g "/" c[2] "/" v "/" c[2] "-" v cl ".jar"
            }' "$_mvn_list" 2>/dev/null | sort -u | {
                _t=0; _h=0
                while IFS= read -r _j; do
                    _t=$((_t + 1))
                    if [ -f "$MAVEN_REPO_LOCAL/$_j" ] || { [ -n "$MAVEN_USER_REPO" ] && [ -f "$MAVEN_USER_REPO/$_j" ]; }; then
                        _h=$((_h + 1))
                    fi
                done
                echo "$_t $_h"
            })
        _mvn_total=${_mvn_counts% *}; _mvn_have=${_mvn_counts#* }
        if [ "$_mvn_rc" -eq 0 ] && ! grep -q '^\[ERROR\]' "$_mvn_err"; then
            log "maven: fetched dependency jars for component hashes ($_mvn_have of $_mvn_total in the local repository)"
        elif _mvn_parent=$(maven_parent_outside "$_mvn_err"); then
            # A module scanned without the folder of its parent POM: Maven
            # cannot read the project at all, so there is no dependency tree.
            _mvn_parent_path=$(printf '%s\n' "$_mvn_parent" | cut -f2)
            _mvn_parent=$(printf '%s\n' "$_mvn_parent" | cut -f1)
            echo "[build-prep] maven: [WARN] pom.xml names the parent POM $_mvn_parent at $_mvn_parent_path, outside the scanned folder, and no repository has it, so Maven cannot read the project: the dependency tree is missing and the SBOM lists only the dependencies written in pom.xml. Scan the top-level folder of the multi-module build (the one that holds the parent POM) instead." >&2
            grep '^\[ERROR\]' "$_mvn_err" | grep 'Non-resolvable parent POM' | head -1 | sed 's/^/[build-prep]   /'
            _mvn_tree_failed=1
            mark_prep_failed maven-dependency-tree
            prep_cause maven-dependency-tree "Non-resolvable parent POM $_mvn_parent ($_mvn_parent_path is outside the scanned folder)"
            prep_hint maven-parent-outside-scan
        elif _mvn_reactor=$(maven_errors_reactor_only "$_mvn_err"); then
            # The errors name only modules of this build: a sibling module a
            # module depends on is not built by this run, so Maven looks for
            # it in the repositories. cdxgen reads the modules from the
            # reactor, so nothing is missing from the SBOM.
            log "maven: fetched dependency jars for component hashes ($_mvn_have of $_mvn_total in the local repository); the modules of this build ($_mvn_reactor) are not built by the scan, so they are not fetched"
        elif [ -n "${MAVEN_USER_REPO_OFFLINE:-}" ] && [ "${_mvn_total:-0}" -gt 0 ] && [ "${_mvn_have:-0}" -eq 0 ] && [ -z "$_mvn_tree_failed" ]; then
            # Offline, a run that found none of its jars in either repository
            # cannot have found the POMs the dependency tree needs either.
            log "maven: Maven runs offline and none of the $_mvn_total resolved jars is in your Maven local repository or BomLens's Maven cache, so the dependency tree is missing and the SBOM may list only the dependencies written in pom.xml. Build the project once on this machine (for example 'mvn dependency:tree'), or let the scan reach the Maven repository, and scan again"
            grep '^\[ERROR\]' "$_mvn_err" | head -5 | sed 's/^/[build-prep]   /'
            _mvn_tree_failed=1
            mark_prep_failed maven-dependency-tree
        else
            log "maven: could not fetch every dependency jar; $_mvn_have of $_mvn_total resolved jars are in the local repository, so some components will have no hashes (non-fatal)"
            grep '^\[ERROR\]' "$_mvn_err" | head -5 | sed 's/^/[build-prep]   /'
            # None of this run's jars there: recorded like a failed resolver
            # step, so the result manifest shows it. Some there: the log is enough.
            # A refused pom.xml is already recorded as maven-dependency-tree.
            [ -n "$_mvn_tree_failed" ] || [ "${_mvn_have:-0}" -gt 0 ] || mark_prep_failed maven-dependency-jars
            # A dependency Maven could not find or download is a missing
            # component, not only a missing hash, whatever else was fetched:
            # recorded so the reports say the dependency set is incomplete.
            if grep -Eq 'Could not (find|transfer) artifact|Could not resolve dependencies|Failed to collect dependencies' "$_mvn_err"; then
                log "maven: a dependency could not be found or downloaded, so the SBOM may lack it and its transitive dependencies; check the repository address and credentials (settings.xml)"
                mark_prep_failed maven-dependency-resolve
                _mvn_ext=$(maven_error_artifacts "$_mvn_err" | sed -n 's/^X //p' | head -3 | tr '\n' ',' | sed 's/,$//; s/,/, /g')
                [ -z "$_mvn_ext" ] || prep_cause maven-dependency-resolve "Maven could not resolve $_mvn_ext"
            fi
        fi
        rm -f "$_mvn_err" "$_mvn_list"
    fi
fi

# PHP/Composer scope over-scan: the same mechanism as the Maven filter above.
# cdxgen already tags each composer component's resolved scope (require ->
# required, require-dev -> optional), so no composer run or second resolve is
# needed here either, confirmed against the pinned cdxgen PHP image and not
# just assumed from cdxgen's own upstream behavior. BOMLENS_PHP_FULL_GRAPH=1 or
# BOMLENS_INCLUDE_DEV_DEPENDENCIES=1 opts out (keep the require+require-dev
# superset).
PHP_SCOPE_FILTER=""
if [ -f composer.json ] && opted_out "${BOMLENS_INCLUDE_DEV_DEPENDENCIES:-}"; then
    log "php: require-dev kept (BOMLENS_INCLUDE_DEV_DEPENDENCIES)"
elif [ -f composer.json ] && ! opted_out "${BOMLENS_PHP_FULL_GRAPH:-}"; then
    PHP_SCOPE_FILTER=1
fi

# --- gradle user cache ---
# The user's own Gradle dependency cache, mounted read-only (the gradle-cache
# role: the host folder that holds modules-2, $GRADLE_USER_HOME/caches or
# ~/.gradle/caches) at $GRADLE_USER_CACHE_DIR. Gradle reads it as its shared
# read-only dependency cache (GRADLE_RO_DEP_CACHE), and so does cdxgen for jars,
# hashes and POMs. A project the user built on this machine then resolves from
# what that build downloaded. Gradle reads the metadata of the cache layout it
# writes itself (modules-2/metadata-2.NNN), so a cache filled by a Gradle with
# another layout gives it nothing but the jars.
# --offline is added only when no repository the build names answers: the probe
# below asks each once, with a short time limit. An online scan stays as it was
# apart from the read-only cache. BOMLENS_GRADLE_USER_CACHE=false leaves the
# mount unused (the launchers do not mount it then either). A GRADLE_RO_DEP_CACHE
# the caller set is kept.
# GRADLE_USER_CACHE_STATE is what the SBOM records (bomlens:gradle-user-cache):
# online or offline, or empty when the cache was not read. GRADLE_OFFLINE_ARG
# is --offline or empty, for the Gradle runs below.
GRADLE_USER_CACHE_ROOT="${PREP_USER_CACHE_ROOT:-/bomlens-user-cache}"
GRADLE_USER_CACHE_DIR="$GRADLE_USER_CACHE_ROOT/gradle"
GRADLE_USER_WRAPPER_DIR="$GRADLE_USER_CACHE_ROOT/gradle-wrapper"
GRADLE_USER_CACHE_STATE=""
GRADLE_OFFLINE_ARG=""
GRADLE_PROBE_TIMEOUT=5

# The repositories the build names, one URL per line: a url or maven("...") in
# the build and settings files (three folders deep, build output and
# dependency folders left out) and in the user's init scripts, and the
# well-known ones it calls by name (mavenCentral(), google(),
# gradlePluginPortal(); a plugins block resolves from the plugin portal by
# default). With none found, Maven Central and the plugin portal. The user's
# mounted settings (init scripts, init.d, gradle.properties) are there to point
# Gradle at a mirror, often through a variable, a property or code that swaps
# repositories, so every http(s) address written in them counts, whatever the
# shape, and they come first so the limit never leaves them out.
gradle_repository_urls() {
    command -v node >/dev/null 2>&1 || return 0
    _gru_js=$(mktemp) || return 0
    cat > "$_gru_js" <<'GRADLE_REPO_URLS_JS'
const fs = require('fs');
const path = require('path');
const [root, settingsDir] = process.argv.slice(2);
const SKIP = new Set(['.git', '.gradle', 'build', 'node_modules', 'out', 'target']);
const files = [];
const walk = (dir, depth) => {
  let entries = [];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (depth < 3 && !SKIP.has(e.name)) walk(p, depth + 1); }
    else if (/^(build|settings)\.gradle(\.kts)?$/.test(e.name)) files.push(p);
  }
};
walk(root, 0);
const settings = ['init.gradle', 'init.gradle.kts', 'gradle.properties'].map((f) => path.join(settingsDir, f));
try { for (const f of fs.readdirSync(path.join(settingsDir, 'init.d')).sort()) settings.push(path.join(settingsDir, 'init.d', f)); } catch (e) { /* none */ }
const urls = new Set();
for (const f of settings.slice(0, 50)) {
  let t = '';
  try { t = fs.readFileSync(f, 'utf8'); } catch (e) { continue; }
  t = t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:"'\\])\/\/.*$/gm, '$1').replace(/^\s*[#!].*$/gm, '');
  // gradle.properties escapes ':' and '=' with a backslash. An address runs
  // up to a quote, a space or the start of a Groovy/Kotlin expression.
  t = t.replace(/\\([:=])/g, '$1');
  const re = /https?:\/\/[^"'\s$<>{}()\\,;]+/g;
  let m;
  while ((m = re.exec(t)) !== null) urls.add(m[0]);
}
files.push(...settings);
let central = false, google = false, portal = false;
for (const f of files.slice(0, 250)) {
  let t = '';
  try { t = fs.readFileSync(f, 'utf8'); } catch (e) { continue; }
  t = t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:"'])\/\/.*$/gm, '$1');
  const re = /\b(?:url\s*(?:=\s*)?(?:uri\s*)?\(?|maven\s*\(\s*(?:url\s*=\s*)?(?:uri\s*\(\s*)?)\s*["'](https?:\/\/[^"'\s$]+)["']/g;
  let m;
  while ((m = re.exec(t)) !== null) urls.add(m[1]);
  if (/\bmavenCentral\s*\(/.test(t)) central = true;
  if (/\bgoogle\s*\(\s*\)/.test(t)) google = true;
  if (/\bgradlePluginPortal\s*\(/.test(t) || /\bplugins\s*\{[^}]*\bversion\b/.test(t)) portal = true;
}
if (central) urls.add('https://repo.maven.apache.org/maven2/');
if (google) urls.add('https://dl.google.com/dl/android/maven2/');
if (portal) urls.add('https://plugins.gradle.org/m2/');
if (urls.size === 0) { urls.add('https://repo.maven.apache.org/maven2/'); urls.add('https://plugins.gradle.org/m2/'); }
process.stdout.write([...urls].slice(0, 12).join('\n') + '\n');
GRADLE_REPO_URLS_JS
    node "$_gru_js" . "$SETTINGS_ROOT/gradle" 2>/dev/null
    rm -f "$_gru_js"
}

# Ask each repository once (Node's fetch, so the CA bundle of extra_ca_trust and
# the proxy variables apply, as for cdxgen). Any HTTP answer, an error status
# included, counts as reachable. Returns 0 when one answers, or when it cannot
# tell (no node, no fetch, no URL); 1, with "<host> <cause>" on stdout, when
# none does.
gradle_repository_probe() {
    command -v node >/dev/null 2>&1 || return 0
    _grp_urls=$(gradle_repository_urls)
    [ -n "$_grp_urls" ] || return 0
    _grp_js=$(mktemp) || return 0
    cat > "$_grp_js" <<'GRADLE_REPO_PROBE_JS'
const [limit, ...urls] = process.argv.slice(2);
if (typeof fetch !== 'function' || typeof AbortSignal.timeout !== 'function') process.exit(0);
const probe = async (url) => {
  let host = url;
  try { host = new URL(url).host; } catch (e) { return { host, why: 'not a URL' }; }
  try {
    const res = await fetch(url, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(Number(limit) * 1000),
      headers: { 'user-agent': 'bomlens-repository-probe' } });
    try { await res.body?.cancel(); } catch (e) { /* nothing to read */ }
    return null;
  } catch (err) {
    if (err && (err.name === 'TimeoutError' || err.name === 'AbortError')) return { host, why: 'no answer within ' + limit + 's' };
    let e = err;
    while (e && e.cause && !e.code) e = e.cause;
    return { host, why: String((e && e.code) || (e && e.message) || err) };
  }
};
Promise.all(urls.map(probe)).then((results) => {
  if (results.some((r) => r === null)) process.exit(0);
  process.stdout.write(results.map((r) => r.host + ' (' + r.why + ')').join(', ') + '\n');
  process.exit(1);
});
GRADLE_REPO_PROBE_JS
    set -f
    # shellcheck disable=SC2086  # one URL per word; none holds a space
    _grp_out=$(NODE_USE_ENV_PROXY=1 node "$_grp_js" "$GRADLE_PROBE_TIMEOUT" $_grp_urls 2>/dev/null)
    _grp_rc=$?
    set +f
    rm -f "$_grp_js"
    [ "$_grp_rc" -eq 1 ] || return 0
    printf '%s' "$_grp_out" | tr -cd 'A-Za-z0-9_ .:,()/-' | cut -c1-400
    return 1
}

# Offline, a project's wrapper cannot download its Gradle. When BomLens's
# Gradle home has no copy of the distribution it names, one from the user's
# wrapper folder (the gradle-wrapper role, ~/.gradle/wrapper/dists, read-only)
# is copied in: the wrapper takes a lock file beside the distribution, so it
# cannot use a read-only folder as it is. The folder is the one the wrapper
# looks in, the MD5 of the distribution URL in base 36 (Gradle's PathAssembler).
# With neither, the image's Gradle runs instead of the wrapper (cdxgen too,
# through CDXGEN_JVM_TOOL_PINNED), which can resolve differently from the
# project's own Gradle.
gradle_wrapper_seed() {  # gradle_wrapper_seed <prefix of the log lines>
    _gwo_pre="$1"
    [ "$GRADLEW" = ./gradlew ] || return 0
    _gwo_p=gradle/wrapper/gradle-wrapper.properties
    [ -f "$_gwo_p" ] || return 0
    _gwo_prop() { sed -n "s/^[[:space:]]*$1[[:space:]]*[=:][[:space:]]*//p" "$_gwo_p" | head -1 | sed 's/\\\(.\)/\1/g; s/[[:space:]]*$//' | tr -d '\r'; }
    _gwo_url=$(_gwo_prop distributionUrl)
    case "$(_gwo_prop distributionBase)" in ""|GRADLE_USER_HOME) ;; *) return 0 ;; esac
    case "$(_gwo_prop distributionPath)" in ""|wrapper/dists) ;; *) return 0 ;; esac
    _gwo_name=$(basename "$_gwo_url" .zip)
    case "$_gwo_name" in gradle-*) ;; *) return 0 ;; esac
    case "$_gwo_name$_gwo_url" in *[!A-Za-z0-9._:/%+@=?~-]*) return 0 ;; esac
    _gwo_hash=$(node -e 'process.stdout.write(BigInt("0x" + require("crypto").createHash("md5").update(process.argv[1]).digest("hex")).toString(36))' "$_gwo_url" 2>/dev/null)
    [ -n "$_gwo_hash" ] || return 0
    _gwo_home="${GRADLE_USER_HOME:-}"
    if [ -z "$_gwo_home" ]; then
        _gwo_acct="$( (getent passwd "$(id -u)" 2>/dev/null || true) | cut -d: -f6)"
        _gwo_home="${_gwo_acct:-/root}/.gradle"
    fi
    _gwo_own="$_gwo_home/wrapper/dists/$_gwo_name/$_gwo_hash"
    if [ -f "$_gwo_own/$_gwo_name.zip.ok" ]; then
        log "gradle: ${_gwo_pre}the wrapper's $_gwo_name is in BomLens's Gradle cache"
        return 0
    fi
    _gwo_user="$GRADLE_USER_WRAPPER_DIR/$_gwo_name/$_gwo_hash"
    set -- "$_gwo_user"/gradle-*/
    if [ -f "$_gwo_user/$_gwo_name.zip.ok" ] && [ "$#" -eq 1 ] && [ -d "$1/lib" ]; then
        _gwo_tmp="$_gwo_home/wrapper/dists/$_gwo_name/.bomlens-copy.$$"
        rm -rf "$_gwo_tmp"
        # A copy left without its marker by an earlier scan is replaced; the
        # wrapper itself would delete it and download again.
        [ -f "$_gwo_own/$_gwo_name.zip.ok" ] || rm -rf "$_gwo_own"
        if mkdir -p "$_gwo_tmp" 2>/dev/null && cp -R "${1%/}" "$_gwo_tmp/" 2>/dev/null \
            && chmod -R u+w "$_gwo_tmp" 2>/dev/null \
            && : > "$_gwo_tmp/$_gwo_name.zip.ok" && mv "$_gwo_tmp" "$_gwo_own" 2>/dev/null; then
            log "gradle: ${_gwo_pre}the wrapper's $_gwo_name copied from your Gradle wrapper folder into BomLens's Gradle cache"
            return 0
        fi
        rm -rf "$_gwo_tmp"
        [ ! -f "$_gwo_own/$_gwo_name.zip.ok" ] || return 0
    fi
    return 1
}

# Offline: with no copy anywhere, the image's Gradle runs instead.
gradle_wrapper_offline() {
    gradle_wrapper_seed "offline; " && return 0
    if command -v gradle >/dev/null 2>&1; then
        GRADLEW=gradle; GRADLEW_SH=""
        CDXGEN_JVM_TOOL_PINNED=true; export CDXGEN_JVM_TOOL_PINNED
        log "gradle: [WARN] offline, and the wrapper's $_gwo_name is neither in BomLens's Gradle cache nor in your Gradle wrapper folder; the image's Gradle runs instead of the wrapper. Run ./gradlew once on this machine, or scan with network access, to use the project's own Gradle."
    fi
}

# Online: a Gradle home with no copy of the wrapper's distribution (a new one,
# as when each scan has its own) gets the mounted one, so the wrapper does not
# download it, which fails where only a package mirror answers. A wrapper that
# names a checksum (distributionSha256Sum) downloads as before, since it checks
# it only on a download. With nothing to copy the wrapper runs as it would.
gradle_wrapper_online() {
    case "${BOMLENS_GRADLE_USER_CACHE:-}" in false|0) return 0 ;; esac
    [ -d "$GRADLE_USER_WRAPPER_DIR" ] || return 0
    ! grep -q '^[[:space:]]*distributionSha256Sum[[:space:]]*[=:]' gradle/wrapper/gradle-wrapper.properties 2>/dev/null || return 0
    gradle_wrapper_seed "" || true
}

if { [ -f build.gradle ] || [ -f build.gradle.kts ] || [ -f settings.gradle ] || [ -f settings.gradle.kts ]; } \
    && [ "$BUILD_TOOL_CHOSEN" != maven ] && [ -d "$GRADLE_USER_CACHE_DIR/modules-2" ]; then
    if [ "${BOMLENS_GRADLE_USER_CACHE:-}" = false ] || [ "${BOMLENS_GRADLE_USER_CACHE:-}" = 0 ]; then
        log "gradle: your Gradle cache is mounted but not read (BOMLENS_GRADLE_USER_CACHE=${BOMLENS_GRADLE_USER_CACHE})"
    elif [ -n "${GRADLE_RO_DEP_CACHE:-}" ]; then
        log "gradle: GRADLE_RO_DEP_CACHE is already set ($GRADLE_RO_DEP_CACHE); your mounted Gradle cache is not used"
    else
        GRADLE_RO_DEP_CACHE="$GRADLE_USER_CACHE_DIR"; export GRADLE_RO_DEP_CACHE
        if _gu_why=$(gradle_repository_probe); then
            GRADLE_USER_CACHE_STATE=online
            log "gradle: reading your Gradle cache as a read-only dependency cache (GRADLE_RO_DEP_CACHE)"
        else
            GRADLE_USER_CACHE_STATE=offline
            GRADLE_OFFLINE_ARG=--offline
            GRADLE_ARGS="${GRADLE_ARGS:+$GRADLE_ARGS }--offline"; export GRADLE_ARGS
            log "gradle: no repository the build names answered: $_gu_why; Gradle runs --offline and resolves from your Gradle cache"
        fi
    fi
fi
# --- end gradle user cache ---

# Gradle (java-gradle / Android) — resolve so cdxgen sees the full graph.
# For Android, ANDROID_HOME is set in the android-sdk image, enabling AGP.
#
# ANDROID_RELEASE_SET, when set below, points at a file of "group:artifact:version"
# lines (the deployable release runtime classpath). The post-cdxgen step near the
# end of this script filters the generated SBOM down to that set.
# GRADLE_RUNTIME_SET is the same for a java-gradle build: the runtime classpath
# of every project.
# ANDROID_RELEASE_UNRESOLVED=1 when the Gradle build of an Android app failed
# before its release runtime classpath was read: the same filter then keeps no
# component a Gradle configuration gave (only the app's own modules).
ANDROID_RELEASE_SET=""
ANDROID_RELEASE_FILES=""
ANDROID_RELEASE_UNRESOLVED=""
# ANDROID_RELEASE_PAIRS: the "<project path> <configuration>" lines the
# release runtime set was read from, for the R8 step (BOMLENS_ANDROID_R8).
ANDROID_RELEASE_PAIRS=""
GRADLE_RUNTIME_SET=""

# The tree holds an Android Gradle build: a build file that applies an Android
# Gradle plugin (by id or through a version catalog alias), or a module with
# src/main/AndroidManifest.xml. Three folders deep, build output left out.
android_build_in_tree() {
    find . -maxdepth 3 \( -name .git -o -name build -o -name node_modules -o -name .gradle \) -prune -o -type f \
        \( -name build.gradle -o -name build.gradle.kts \) -print 2>/dev/null \
        | while IFS= read -r _abt; do
            grep -lE 'com\.android\.(application|library|dynamic-feature|test)|plugins\.android\.(application|library|dynamic[.-]feature|test)' "$_abt" 2>/dev/null
        done | grep -q . && return 0
    [ -n "$(find . -maxdepth 4 \( -name .git -o -name build -o -name node_modules \) -prune -o -type f -path '*/src/main/AndroidManifest.xml' -print 2>/dev/null | head -1)" ]
}

# awk function shared by the two readers below: one dependency line of a
# Gradle `dependencies` report to group:artifact:version, or "" for a line that
# names no resolved external module ((c) constraint, (n) unresolved
# declaration, a project of the build). After "->" Gradle prints what was
# selected: a version only (a conflict or a dynamic version resolved), or a
# whole group:artifact:version when a module was substituted
# (commons-logging:commons-logging:1.2 -> org.slf4j:jcl-over-slf4j:2.0.9), or
# a project. A rich version ({strictly 2.0.9}, {require 1.0; reject 1.1})
# without "->" gives its first version.
GRADLE_DEP_AWK='
function gradle_gav(line,    i, left, right, nl, l, nr, r, g, a, v) {
    sub(/^.*[+\\]--- /, "", line)
    if (line ~ /\(c\)|\(n\)/ || line ~ /^project /) return ""
    sub(/ \(\*\)$/, "", line)
    sub(/ FAILED$/, "", line)
    right = ""
    i = index(line, " -> ")
    if (i > 0) { left = substr(line, 1, i - 1); right = substr(line, i + 4) } else left = line
    nl = split(left, l, ":")
    g = l[1]; a = l[2]; v = (nl >= 3) ? l[3] : ""
    if (v ~ /^\{/) {
        gsub(/[{}]/, "", v); sub(/^(strictly|require|prefer) /, "", v); sub(/;.*$/, "", v)
    }
    sub(/ .*$/, "", v)
    if (right != "") {
        if (right ~ /^project /) return ""
        sub(/ .*$/, "", right)
        nr = split(right, r, ":")
        if (nr >= 3) { g = r[1]; a = r[2]; v = r[3] }
        else if (nr == 1) v = r[1]
    }
    if (g == "" || a == "" || v == "" || v ~ /[][{}(),]/) return ""
    return g ":" a ":" v
}'

# The entries a Gradle `dependencies` report marks FAILED (Gradle could not
# resolve them, from no repository answering or none having them), one
# requested coordinate per line, each once. Gradle still exits 0 for them.
gradle_report_failed() {
    grep -E '[+\\]--- .* FAILED$' "$1" 2>/dev/null | sed 's/^.*[+\\]--- //; s/ FAILED$//' | LC_ALL=C sort -u
}

# Record LABEL as failed when the file LIST (one unresolved entry per line)
# is not empty, and name how many there were and the first few. A report that
# looks complete otherwise (the direct dependencies are still listed, by what
# was asked for) is short of everything they depend on.
gradle_unresolved() {
    [ -s "$2" ] || return 0
    _gu_n=$(LC_ALL=C sort -u "$2" | wc -l | tr -d ' ')
    _gu_first=$(LC_ALL=C sort -u "$2" | head -3 | tr '\n' ',' | sed 's/,$//; s/,/, /g')
    [ "$_gu_n" -le 3 ] || _gu_first="$_gu_first, ..."
    echo "[build-prep] $1: [WARN] Gradle could not resolve $_gu_n dependency entries ($_gu_first); the SBOM lacks them and what they depend on. Check that the build's repositories can be reached from the scan, or build the project once on this machine so its Gradle cache holds them." >&2
    mark_prep_failed "$1"
}

# java-gradle runtime classpath. cdxgen keeps every configuration's
# components, so one only on a compile classpath (a compileOnly dependency, or
# one a library's Gradle module metadata gives to compile only, as guava 33.0.0
# does j2objc-annotations) or only on a test classpath is listed as if the
# build shipped it. One Gradle run, the same count as the cache warm-up it
# replaces. An init script adds a task to every project that resolves the
# project's own configurations and writes the coordinates to a file (one file
# per project), so nothing is read from Gradle's console output: with the
# configuration cache on, Gradle runs the projects' tasks in parallel and
# their console output mixes. The run is made with --no-configuration-cache
# because a task action cannot resolve configurations under it (a stored
# configuration would also skip the init script's own listing); Gradle older
# than 6.6 does not know the option, the run fails, and the root warm-up below
# runs instead. The files give GRADLE_RUNTIME_SET, which the filter near the
# end applies to cdxgen's BOM:
# - a project with a runtimeClasspath gives that configuration;
# - a project with none (Kotlin Multiplatform, a root with only jacoco or
#   kover) gives what its other configurations resolve, except test ones and
#   build tool ones (coverage, lint, compilers, documentation, annotation
#   processors), so nothing it ships is lost.
# The full graph is kept when the build includes other builds (includeBuild,
# or GRADLE_INCLUDED_BUILDS: cdxgen reads their reports too, and they are not
# in this run), when a configuration could not be resolved, when the files are
# incomplete, or when nothing was read. A build included only through
# pluginManagement { includeBuild(...) } is a plugin build: it cannot replace a
# dependency and, as a rule, nothing it needs at build time ships, so it does
# not keep the full graph (a plugin that copies a library of its own into the
# output is the exception; BOMLENS_GRADLE_FULL_GRAPH=1 keeps it). That holds when the settings tell it from a build included for
# its code (a directory with more inclusions than pluginManagement ones is
# both), and when no project's graph holds a project of another build. Settings
# that cannot be read leave every included build counting as one included for
# its code. A run that fails for another reason
# than the time limit is followed by the root project's dependencies task, as
# the warm-up was before.
gradle_runtime_classpath() {
    _gr_dir=$(mktemp -d); _gr_init="$_gr_dir/bomlens-init.gradle"
    _gr_out="$_gr_dir/out"; _gr_set="$_gr_dir/set.txt"
    mkdir -p "$_gr_out"
    cat > "$_gr_init" <<'GRADLE_INIT'
// bomlens: write what every project of the build resolves, one file per project.
if (gradle.parent == null) {
    def outDir = System.getProperty('bomlens.gradle.out')
    // Test configurations, and the configurations of build tools (coverage,
    // lint, compilers, documentation), are not what a project ships.
    def skipCfg = { String n ->
        n ==~ /^(test|androidTest)([A-Z].*)?$/ ||
        n ==~ /^.*[A-Za-z0-9_]Test(Fixtures)?(Compile|Runtime|Implementation|Api|Only|AnnotationProcessor|Classpath).*$/ ||
        n.contains('-test-') ||
        n ==~ /^(jacoco|kover|checkstyle|pmd|spotbugs|codenarc|detekt|ktlint|errorprone|annotationProcessor|kapt|ksp|dokka|lint|_internal|kotlinCompiler|kotlinNativeCompiler|kotlinKlib|kotlinBuildToolsApi|kotlinScripting).*$/ ||
        n ==~ /^.*AnnotationProcessor(Classpath)?$/ ||
        // Deprecated configurations Gradle 6 and 7 warn about when they are resolved.
        n == 'archives' || n == 'default'
    }
    // Gradle lists a build included through pluginManagement { includeBuild(...) }
    // in gradle.includedBuilds like one included for its code, and does not say
    // which it is. The settings keep one spec per inclusion: settings.includedBuilds
    // has all of them, settings.pluginManagement.includedBuilds those made through
    // pluginManagement. A directory that has no more inclusions than pluginManagement
    // ones is a plugin build only. These classes are Gradle's internal ones, so
    // anything that cannot be read leaves every included build counting as one
    // included for its code.
    def pluginOnlyDirs = null
    gradle.settingsEvaluated { s ->
        try {
            def count = { specs ->
                def m = [:]
                specs.each { sp -> def k = sp.rootDir.canonicalPath; m[k] = (m[k] ?: 0) + 1 }
                m
            }
            def all = count(s.includedBuilds)
            def only = new HashSet()
            count(s.pluginManagement.includedBuilds).each { k, n -> if (all[k] == n) { only << k } }
            pluginOnlyDirs = only
        } catch (Throwable e) {
            pluginOnlyDirs = null
        }
    }
    // Whether a project component belongs to another build of the composite.
    // buildTreePath (Gradle 8.2 on) is the project path for a project of the
    // root build; before that the build identifier says. Unreadable: not another build.
    def inOtherBuild = { id ->
        try { return id.buildTreePath != id.projectPath } catch (Throwable e) { }
        try { return !id.build.currentBuild } catch (Throwable e) { }
        false
    }
    gradle.allprojects { p ->
        def path = p.path
        p.tasks.register('bomlensResolve') { t ->
            t.doLast {
                def lines = ["P\t" + path]
                def failure = null
                // What went wrong, with its causes: a toolchain Gradle cannot find is
                // named in a cause, and build-prep reads it from the build's stderr.
                def why = { Throwable err ->
                    def parts = []
                    while (err != null && parts.size() < 6) { if (err.message) { parts << err.message }; err = err.cause }
                    parts.join(' | ')
                }
                def gavs = { cfg ->
                    def found = new TreeSet()
                    def res = cfg.incoming.resolutionResult
                    // Two kinds of module ship nothing of their own and are not components
                    // of the build. A BOM (a platform) is selected as a platform variant and
                    // has no artifact. The root module of a Kotlin Multiplatform library
                    // (okio, kotlinx-coroutines-core) redirects to the module that holds the
                    // jar (okio-jvm): its variant has an external variant. The redirect target
                    // stays. Unreadable variants (an older Gradle): the component stays.
                    def ships = { c ->
                        try {
                            def vs = c.variants
                            if (vs.isEmpty()) { return true }
                            def cats = vs.collect { v ->
                                def cat = v.attributes.keySet().find { k -> k.name == 'org.gradle.category' }
                                cat == null ? '' : v.attributes.getAttribute(cat).toString()
                            }
                            if (cats.every { it in ['platform', 'enforced-platform'] }) { return false }
                            if (vs.every { v -> v.externalVariant.isPresent() }) { return false }
                        } catch (Throwable e) { }
                        true
                    }
                    res.allComponents.each { c ->
                        def id = c.id
                        if (id instanceof org.gradle.api.artifacts.component.ModuleComponentIdentifier) {
                            if (ships(c)) { found << (id.group + ':' + id.module + ':' + id.version) }
                        } else if (id instanceof org.gradle.api.artifacts.component.ProjectComponentIdentifier && inOtherBuild(id)) {
                            lines << ("F\t" + path + "\t" + id.displayName)
                        }
                    }
                    // A dependency that did not resolve is still named by what asked for it,
                    // and listed (U) so the step is recorded as failed: Gradle does not fail
                    // the run for it, and what it depends on is missing.
                    res.allDependencies.each { d ->
                        if (d instanceof org.gradle.api.artifacts.result.UnresolvedDependencyResult) {
                            def s = d.requested
                            lines << ("U\t" + path + "\t" + s.displayName)
                            if (s instanceof org.gradle.api.artifacts.component.ModuleComponentSelector && s.version) {
                                found << (s.group + ':' + s.module + ':' + s.version)
                            }
                        }
                    }
                    found
                }
                def rt = p.configurations.findByName('runtimeClasspath')
                if (rt != null && rt.canBeResolved) {
                    lines << ("H\t" + path)
                    try {
                        gavs(rt).each { lines << ("R\t" + path + "\t" + it) }
                    } catch (Throwable e) {
                        lines << ("X\t" + path + "\truntimeClasspath")
                        failure = "bomlens: could not resolve runtimeClasspath of project " + path + ": " + why(e)
                    }
                } else {
                    p.configurations.toList().each { cfg ->
                        if (cfg.canBeResolved && !skipCfg(cfg.name)) {
                            try {
                                gavs(cfg).each { lines << ("O\t" + path + "\t" + it) }
                            } catch (Throwable e) {
                                lines << ("X\t" + path + "\t" + cfg.name)
                                def msg = why(e)
                                System.err.println("bomlens: could not resolve " + cfg.name + " of project " + path + ": " + msg)
                                // A toolchain no JDK matches fails the run here too (a project with
                                // no runtimeClasspath, a Kotlin Multiplatform root), so the stage 1
                                // rerun in the right JDK image can follow; any other reason does not.
                                if (failure == null && msg =~ /Cannot find a Java installation|No (compatible|matching) toolchains found/) {
                                    failure = "bomlens: could not resolve " + cfg.name + " of project " + path + ": " + msg
                                }
                            }
                        }
                    }
                }
                new File(outDir, java.net.URLEncoder.encode(path, 'UTF-8') + '.txt').text = lines.join('\n') + '\n'
                // A runtimeClasspath that cannot be resolved fails the run, so the step is
                // recorded as failed and its message reaches the log (a missing toolchain
                // is recognised there); the shell would otherwise only see an X line.
                if (failure != null) { throw new org.gradle.api.GradleException(failure) }
            }
        }
    }
    gradle.rootProject { root ->
        root.tasks.register('bomlensRuntime') { t ->
            t.dependsOn { root.allprojects.collect { it.tasks.named('bomlensResolve') } }
            t.doLast {
                def lines = []
                // I: an included build that keeps the full graph, J: a plugin build only.
                gradle.includedBuilds.each { ib ->
                    def pluginOnly = false
                    try { pluginOnly = pluginOnlyDirs != null && pluginOnlyDirs.contains(ib.projectDir.canonicalPath) } catch (Throwable e) { }
                    lines << ((pluginOnly ? "J\t" : "I\t") + ib.name)
                }
                lines << ("Z\t" + root.allprojects.size())
                new File(outDir, '_meta.txt').text = lines.join('\n') + '\n'
            }
        }
    }
}
GRADLE_INIT
    log "gradle dependencies (runtime classpath of each project)"
    # prep_step's own stderr (the failure text and the java-toolchain-missing
    # marker) is kept to see whether the same failure would repeat, then shown.
    _gr_err="$_gr_dir/err.txt"
    # The run turns the configuration cache off (see above). A build that has
    # Isolated Projects on (org.gradle.unsafe.isolated-projects or
    # org.gradle.isolated-projects in gradle.properties) cannot: Gradle refuses
    # with "Configuration Cache cannot be disabled", so the option is left out
    # there. A build that turns Isolated Projects on some other way (the command
    # line, another properties file) is caught by that same message and the run
    # is made once more without the option.
    _gr_cc="--no-configuration-cache"
    if grep -Eq '^[[:space:]]*org\.gradle\.(unsafe\.)?isolated-projects[[:space:]]*[=:][[:space:]]*true' gradle.properties 2>/dev/null; then
        _gr_cc=""
        log "gradle: Isolated Projects is on in gradle.properties; the run keeps the configuration cache on"
    fi
    # shellcheck disable=SC2086  # _gr_cc is one option or nothing
    prep_step gradle-dependencies "$PREP_TIMEOUT_GRADLE" ${GRADLEW_SH:+"$GRADLEW_SH"} "$GRADLEW" "$GRADLE_DAEMON_ARG" ${GRADLE_OFFLINE_ARG:+"$GRADLE_OFFLINE_ARG"} -q --console=plain \
        $_gr_cc --init-script "$_gr_init" "-Dbomlens.gradle.out=$_gr_out" bomlensRuntime >/dev/null 2>"$_gr_err"
    _gr_rc=$?
    gradle_daemon_timed_out "$_gr_rc"
    if [ "$_gr_rc" -ne 0 ] && [ -n "$_gr_cc" ] && grep -q 'Configuration Cache cannot be disabled' "$_gr_err" 2>/dev/null; then
        cat "$_gr_err" >&2
        log "gradle: the build requires the configuration cache (Isolated Projects); running again without --no-configuration-cache"
        unmark_prep_failed gradle-dependencies
        prep_step gradle-dependencies "$PREP_TIMEOUT_GRADLE" ${GRADLEW_SH:+"$GRADLEW_SH"} "$GRADLEW" "$GRADLE_DAEMON_ARG" ${GRADLE_OFFLINE_ARG:+"$GRADLE_OFFLINE_ARG"} -q --console=plain \
            --init-script "$_gr_init" "-Dbomlens.gradle.out=$_gr_out" bomlensRuntime >/dev/null 2>"$_gr_err"
        _gr_rc=$?
        gradle_daemon_timed_out "$_gr_rc"
    fi
    cat "$_gr_err" >&2
    if [ "$_gr_rc" -eq 0 ]; then
        # Lines: I <included build>, J <build included for plugins only>,
        # Z <number of projects>, P <project>, F <project> <project of another
        # build in its graph>, H <project has a runtimeClasspath>, R <project>
        # <coordinate> (its runtimeClasspath), O <project> <coordinate>
        # (another configuration of a project with none), X <project>
        # <configuration> (not resolved).
        cat "$_gr_out"/*.txt 2>/dev/null | awk -F '\t' '
            $1 == "I" { print "!the build includes the build " $2 }
            $1 == "F" { print "!project " $2 " depends on " $3 ", a project of another build" }
            $1 == "Z" { want = $2; nz++ }
            $1 == "P" { proj[$2] = 1; np++ }
            $1 == "H" { hasrt[$2] = 1 }
            $1 == "R" { print $3 }
            $1 == "O" { other[$2] = other[$2] "\n" $3 }
            $1 == "X" { bad[$2] = $3 }
            END {
                n = 0; for (p in proj) n++
                if (nz != 1 || n != want || np != want) print "!the project files are incomplete (" np " of " want ")"
                for (p in bad) print "!could not resolve " bad[p] " of project " p
                for (p in proj) if (!(p in hasrt) && other[p] != "") print substr(other[p], 2)
            }
        ' > "$_gr_set"
        # U <project> <requested>: a dependency Gradle could not resolve.
        cat "$_gr_out"/*.txt 2>/dev/null | awk -F '\t' '$1 == "U" { print $3 }' > "$_gr_dir/unresolved.txt"
        gradle_unresolved gradle-dependencies "$_gr_dir/unresolved.txt"
        if [ -n "${GRADLE_INCLUDED_BUILDS:-}" ]; then
            log "gradle: GRADLE_INCLUDED_BUILDS is set; using full graph"
        elif grep -q '^!' "$_gr_set"; then
            log "gradle: $(sed -n 's/^!//p' "$_gr_set" | head -1); using full graph"
        elif [ -s "$_gr_set" ]; then
            GRADLE_RUNTIME_SET=$(mktemp)
            sort -u "$_gr_set" > "$GRADLE_RUNTIME_SET"
            _gr_plugin=$(cat "$_gr_out"/*.txt 2>/dev/null | awk -F '\t' '$1 == "J" { printf "%s%s", sep, $2; sep = ", " }')
            [ -z "$_gr_plugin" ] || log "gradle: included for plugins only, so not part of the graph: $_gr_plugin"
            log "gradle: runtime classpath set = $(wc -l < "$GRADLE_RUNTIME_SET") components"
        else
            log "gradle: no runtime classpath dependency found; using full graph"
        fi
    elif grep -q 'java-toolchain-missing=' "$_gr_err" 2>/dev/null; then
        log "gradle: no JDK matches the build's toolchain; the root project's dependencies would fail the same way (full graph)"
    elif [ "$_gr_rc" -ne 124 ]; then
        log "gradle: could not read every project's dependencies; resolving the root project only (full graph)"
        prep_step gradle-dependencies "$PREP_TIMEOUT_GRADLE" ${GRADLEW_SH:+"$GRADLEW_SH"} "$GRADLEW" "$GRADLE_DAEMON_ARG" ${GRADLE_OFFLINE_ARG:+"$GRADLE_OFFLINE_ARG"} dependencies > "$_gr_dir/report.txt"
        _gr_rc=$?
        gradle_daemon_timed_out "$_gr_rc"
        [ "$_gr_rc" -ne 0 ] || unmark_prep_failed gradle-dependencies
        gradle_report_failed "$_gr_dir/report.txt" > "$_gr_dir/unresolved.txt"
        gradle_unresolved gradle-dependencies "$_gr_dir/unresolved.txt"
    fi
    rm -rf "$_gr_dir"
}

if { [ -f build.gradle ] || [ -f build.gradle.kts ]; } && [ "$BUILD_TOOL_CHOSEN" != maven ] && command -v gradle >/dev/null 2>&1; then
    # A gradlew checked out without the executable bit (a 100644 entry, common
    # from Windows) still runs, through sh (bash when its first line names bash):
    # the JDK image was chosen from its wrapper version, and cdxgen runs it
    # too. GRADLEW_SH is that shell then.
    GRADLEW_SH=""
    if [ -f ./gradlew ]; then
        GRADLEW="./gradlew"
        [ -x ./gradlew ] || GRADLEW_SH=$(wrapper_shell ./gradlew)
    else
        GRADLEW="gradle"
    fi
    # Gradle keeps its files under ~/.gradle, where ~ is the account's home
    # from the password file (/root), not HOME. With a read-only root it
    # cannot unpack its native library there and every Gradle build fails at
    # once (cdxgen too, with an empty SBOM). Then it uses $HOME/.gradle. A
    # writable ~/.gradle (the CLI mounts BomLens's Gradle cache there) is
    # kept.
    if [ -z "${GRADLE_USER_HOME:-}" ]; then
        _acct_home="$( (getent passwd "$(id -u)" 2>/dev/null || true) | cut -d: -f6)"
        [ -n "$_acct_home" ] || _acct_home=/root
        if ! { mkdir -p "$_acct_home/.gradle" 2>/dev/null && [ -w "$_acct_home/.gradle" ]; }; then
            export GRADLE_USER_HOME="${HOME:-/tmp}/.gradle"
            log "gradle: $_acct_home/.gradle cannot be written; using $GRADLE_USER_HOME"
        fi
    fi
    # The user's Gradle settings, before the first Gradle run.
    gradle_settings_link
    # The wrapper's Gradle from the mounted wrapper folder (see the gradle
    # user cache above).
    if [ -n "${GRADLE_OFFLINE_ARG:-}" ]; then gradle_wrapper_offline; else gradle_wrapper_online; fi
    # Which Gradle runs: the first "Gradle X.Y" line of --version.
    _gradle_v=$(run_supervised_timeout "$PREP_TIMEOUT_GRADLE" ${GRADLEW_SH:+"$GRADLEW_SH"} "$GRADLEW" --version 2>/dev/null \
        | sed -n 's/^\(Gradle [0-9][^ ]*\).*/\1/p' | head -1)
    log "gradle: ${GRADLEW_SH:+$GRADLEW_SH }$GRADLEW runs ${_gradle_v:-a Gradle whose version could not be read}"
    gradle_daemon_begin

    # The files of the release runtime classpath, one "group:artifact:version
    # <TAB> path" line each, in ANDROID_RELEASE_FILES, for the empty-jar check
    # before the release-scope filter (android_contentless_jars). The
    # dependencies task above reads POMs only, so the jars and AARs are
    # resolved here, once per module, with an init script outside the tree.
    # It runs without prep_step: a failure or a timeout only leaves the check
    # out, and every component stays.
    android_release_files() {
        ANDROID_RELEASE_FILES=""
        [ -n "$1" ] || return 0
        _arf_init=$(mktemp).gradle
        cat > "$_arf_init" <<'ARTIFACTS_GRADLE'
allprojects { p ->
  p.tasks.register('bomlensReleaseFiles') {
    doLast {
      def c = p.configurations.findByName(System.getProperty('bomlens.cfg'))
      if (c == null) return
      def sb = new StringBuilder()
      c.incoming.artifactView { it.lenient(true) }.artifacts.each { a ->
        def id = a.id.componentIdentifier
        if (id instanceof org.gradle.api.artifacts.component.ModuleComponentIdentifier) {
          sb.append(id.group + ':' + id.module + ':' + id.version + '\t' + a.file + '\n')
        }
      }
      new File(System.getProperty('bomlens.out')).append(sb.toString())
    }
  }
}
ARTIFACTS_GRADLE
        _arf_out=$(mktemp)
        printf '%s' "$1" | while read -r _arf_s _arf_cfg; do
            [ -n "$_arf_cfg" ] || continue
            run_supervised_timeout "$PREP_TIMEOUT_GRADLE" ${GRADLEW_SH:+"$GRADLEW_SH"} "$GRADLEW" "$GRADLE_DAEMON_ARG" ${GRADLE_OFFLINE_ARG:+"$GRADLE_OFFLINE_ARG"} -q --console=plain \
                -I "$_arf_init" "-Dbomlens.cfg=$_arf_cfg" "-Dbomlens.out=$_arf_out" "${_arf_s}:bomlensReleaseFiles" >/dev/null 2>&1
            _arf_rc=$?
            gradle_daemon_timed_out "$_arf_rc"
            [ "$_arf_rc" -eq 0 ] || log "android: the release classpath files of ${_arf_s:-:} could not be listed; its jars are all kept"
        done
        rm -f "$_arf_init"
        if [ -s "$_arf_out" ]; then ANDROID_RELEASE_FILES="$_arf_out"; else rm -f "$_arf_out"; fi
    }

    # Android scope fix: cdxgen resolves EVERY Gradle configuration, so an AGP
    # project drags its build/test toolchain (androidTestUtil, Unified Test
    # Platform, lint, ddmlib, grpc/netty) into the SBOM as if it shipped in the
    # APK — and it also emits pre-resolution duplicate versions. Precision
    # collapses (~0.25 on a 3-dep app). We cannot fix this by passing
    # `--configuration <x>` to cdxgen: cdxgen runs the ROOT project's bare
    # `dependencies` task too, which has no release configuration, so a global
    # --configuration fails the whole build. Instead we resolve the deployable
    # release runtime classpath OURSELVES and post-filter cdxgen's full BOM to it.
    #
    # We DETECT the configuration name instead of hardcoding
    # "releaseRuntimeClasspath": build flavors rename it (e.g.
    # prodReleaseRuntimeClasspath). If nothing is found we leave the filter off
    # (full graph, unchanged behavior) so recall never regresses.
    # BOMLENS_ANDROID_FULL_GRAPH=1 opts out entirely (keep the build+test superset).
    if [ -n "${ANDROID_HOME:-}" ] && ! opted_out "${BOMLENS_ANDROID_FULL_GRAPH:-}"; then
        log "android: resolving deployable release runtime classpath"
        _relset=$(mktemp)
        # Both Gradle calls below share one label: to a reader they are one
        # logical step (the release classpath resolve), whether it timed out
        # listing subprojects or resolving one module's dependencies.
        # Their output goes to a file, not $(...): prep_step records the label
        # in this shell, which a command substitution's subshell would lose.
        _aout=$(mktemp); _atimeout=""; _afailed=""; _aunres=$(mktemp)
        _arel_pairs=""
        prep_step android-release-classpath "$PREP_TIMEOUT_GRADLE" ${GRADLEW_SH:+"$GRADLEW_SH"} "$GRADLEW" "$GRADLE_DAEMON_ARG" ${GRADLE_OFFLINE_ARG:+"$GRADLE_OFFLINE_ARG"} -q --console=plain projects > "$_aout"
        case "$?" in 0) ;; 124) _atimeout=1; gradle_daemon_stop ;; *) _afailed=1 ;; esac
        _subs=$(sed -n "s/.*Project '\(:[A-Za-z0-9:._-]*\)'.*/\1/p" "$_aout")
        # A project path outside those characters cannot be passed on here;
        # its module would be missing from the set, so none is made.
        _aodd=$(grep "Project '" "$_aout" | grep -v "Project '\(:[A-Za-z0-9:._-]*\)'" | head -1)
        [ -z "$_aodd" ] || { log "android: a project path this step cannot pass to Gradle ($_aodd); no release set"; _subs=""; }
        # Include the root ("") as a fallback for single-module projects.
        for _s in $_subs ""; do
            [ -z "$_aodd" ] || break
            prep_step android-release-classpath "$PREP_TIMEOUT_GRADLE" ${GRADLEW_SH:+"$GRADLEW_SH"} "$GRADLEW" "$GRADLE_DAEMON_ARG" ${GRADLE_OFFLINE_ARG:+"$GRADLE_OFFLINE_ARG"} -q --console=plain "${_s}:dependencies" > "$_aout"
            case "$?" in 0) ;; 124) _atimeout=1; gradle_daemon_stop ;; *) _afailed=1 ;; esac
            _dep=$(cat "$_aout")
            [ -n "$_dep" ] || continue
            # Pick the deployable release runtime config for this module: prefer the
            # plain releaseRuntimeClasspath, else the first flavored release variant
            # (alphabetical, e.g. freeReleaseRuntimeClasspath). Capture the candidates
            # first — piping straight into `{ grep -x … || cat; }` silently drops
            # everything when there is no exact match: grep drains stdin before it
            # exits non-zero, so `cat` then reads an already-empty pipe and the filter
            # falls back to the full build+test graph on flavored projects (reported
            # by the SCA benchmark team). Selecting from a saved variable avoids that.
            _cands=$(printf '%s\n' "$_dep" \
                     | sed -n 's/^\([A-Za-z][A-Za-z0-9]*RuntimeClasspath\) .*/\1/p' \
                     | grep -i release | grep -viE 'test|debug|lint' | sort -u)
            _cfg=$(printf '%s\n' "$_cands" | grep -x releaseRuntimeClasspath \
                   || printf '%s\n' "$_cands" | head -1)
            [ -n "$_cfg" ] || continue
            log "android: ${_s:-:} -> --configuration $_cfg"
            _arel_pairs="$_arel_pairs$_s $_cfg
"
            # Extract that config's subtree as resolved group:artifact:version
            # (gradle_gav above).
            # Entries Gradle marks FAILED go to $_aunres.
            printf '%s\n' "$_dep" | awk -v cfg="$_cfg" -v unres="$_aunres" "$GRADLE_DEP_AWK"'
                $0 ~ ("^" cfg " ") { insec=1; next }
                insec && /^[[:space:]]*$/ { insec=0 }
                insec && / FAILED$/ { u = $0; sub(/^.*[+\\]--- /, "", u); sub(/ FAILED$/, "", u); print u >> unres }
                insec && /[+\\]--- / { gav = gradle_gav($0); if (gav != "") print gav }' >> "$_relset"
        done
        rm -f "$_aout"
        gradle_unresolved android-release-classpath "$_aunres"
        rm -f "$_aunres"
        if [ -s "$_relset" ]; then
            sort -u "$_relset" -o "$_relset"
            ANDROID_RELEASE_SET="$_relset"
            log "android: release runtime set = $(wc -l < "$_relset") components"
            android_release_files "$_arel_pairs"
            ANDROID_RELEASE_PAIRS="$_arel_pairs"
        else
            rm -f "$_relset"
            # No release configuration: not an Android app (a Java Gradle
            # build scanned in the Android SDK image), so the java-gradle
            # runtime classpath applies.
            if opted_out "${BOMLENS_GRADLE_FULL_GRAPH:-}"; then
                log "android: no release runtime configuration found; using full graph"
            elif [ -n "$_atimeout" ]; then
                log "android: the release classpath step timed out; using full graph"
            elif [ -n "$_afailed" ] && android_build_in_tree; then
                # An Android app whose Gradle build failed: what cdxgen reads
                # from the configurations that still resolve is the build and
                # test tooling (the Unified Test Platform, ddmlib, androidx
                # test), not what the app ships, so none of it is kept.
                ANDROID_RELEASE_UNRESOLVED=1
                prep_hint android-release-classpath-unresolved
                echo "[build-prep] android: [WARN] Gradle failed before it resolved the app's release runtime classpath (the error is above), so the app's dependencies are not known. The SBOM does not list the components of the build's other configurations, which are build and test tooling. Fix the Gradle error and scan again." >&2
            else
                log "android: no release runtime configuration found; reading the java-gradle runtime classpath"
                gradle_runtime_classpath
            fi
        fi
    elif [ -z "${ANDROID_HOME:-}" ] && ! opted_out "${BOMLENS_GRADLE_FULL_GRAPH:-}"; then
        # java-gradle: see gradle_runtime_classpath above.
        # BOMLENS_GRADLE_FULL_GRAPH=1 opts out (keep the full graph).
        gradle_runtime_classpath
    else
        # Opted-out java-gradle or Android: resolve so cdxgen sees the full graph.
        log "gradle dependencies"
        _gd_rep=$(mktemp); _gd_unres=$(mktemp)
        prep_step gradle-dependencies "$PREP_TIMEOUT_GRADLE" ${GRADLEW_SH:+"$GRADLEW_SH"} "$GRADLEW" "$GRADLE_DAEMON_ARG" ${GRADLE_OFFLINE_ARG:+"$GRADLE_OFFLINE_ARG"} dependencies > "$_gd_rep"
        gradle_daemon_timed_out "$?"
        gradle_report_failed "$_gd_rep" > "$_gd_unres"
        gradle_unresolved gradle-dependencies "$_gd_unres"
        rm -f "$_gd_rep" "$_gd_unres"
    fi
    # With CDXGEN_JVM_TOOL_PINNED (set above for Maven or an offline wrapper)
    # cdxgen runs the image's Gradle, not the wrapper, so it cannot reuse the
    # wrapper's daemon.
    if [ "${CDXGEN_JVM_TOOL_PINNED:-}" = true ] && [ "$GRADLEW" != gradle ]; then
        gradle_daemon_stop
    fi
fi

# A root Gradle build that did not reach the Gradle step above (no gradle
# command; cdxgen may still run ./gradlew) gets the settings here.
if { [ -f build.gradle ] || [ -f build.gradle.kts ] || [ -f settings.gradle ] || [ -f settings.gradle.kts ]; } && [ "$BUILD_TOOL_CHOSEN" != maven ]; then
    gradle_settings_link
fi

# cdxgen reads the POMs Gradle downloaded (licenses when its own POM request
# fails) from $HOME/.gradle unless GRADLE_CACHE_DIR or GRADLE_USER_HOME says
# otherwise, while Gradle uses the account's home (/root, where the CLI mounts
# BomLens's Gradle cache) and HOME is /tmp/sbomhome. So it is pointed at
# Gradle's own cache, the home itself rather than this scan's links to it
# (gradle_settings_link). A GRADLE_CACHE_DIR the caller set is kept.
if [ -z "${GRADLE_CACHE_DIR:-}" ]; then
    _gcd_home="${GRADLE_USER_HOME:-}"
    [ -z "${GRADLE_SETTINGS_OVERLAY:-}" ] || _gcd_home="$GRADLE_SETTINGS_HOME"
    if [ -z "$_gcd_home" ]; then
        _gcd_acct="$( (getent passwd "$(id -u)" 2>/dev/null || true) | cut -d: -f6)"
        _gcd_home="${_gcd_acct:-/root}/.gradle"
    fi
    export GRADLE_CACHE_DIR="$_gcd_home/caches/modules-2/files-2.1"
fi

# Gradle subproject named like the root project. cdxgen runs
# `<subproject>:dependencies` only for a subproject whose purl differs from the
# root's, so a subproject with the root's name (and, through allprojects, its
# group and version) is never resolved and none of its dependencies reach the
# SBOM. cdxgen appends GRADLE_ARGS_DEPENDENCIES after every dependencies task it
# runs, so the task of each such subproject is put there: Gradle runs a task
# named twice once, and cdxgen reads that output under the subproject's path,
# as it does for any other subproject. A GRADLE_ARGS_DEPENDENCIES the caller
# set is kept, after the root's task and after each task added here. The root
# name is rootProject.name in settings.gradle(.kts), or else the folder name,
# which is Gradle's own default: under the CLI's /app mount that is `app`, so an
# Android project with `include ':app'` and no rootProject.name also gets
# `:app:dependencies` (its root and app purls are the same, so cdxgen skips it
# too). An include that may sit in a conditional (an `if (` or `when` on a line
# before it or on its own line) is not read reliably here, so then nothing is
# added and that is logged.
if { [ -f settings.gradle ] || [ -f settings.gradle.kts ]; } && command -v node >/dev/null 2>&1; then
    _gsame_js=$(mktemp)
    cat > "$_gsame_js" <<'GRADLE_SAME_NAME_JS'
const fs = require('fs');
const path = require('path');
const [dir] = process.argv.slice(2);
let text = '';
for (const f of ['settings.gradle.kts', 'settings.gradle']) {
  try { text = fs.readFileSync(path.join(dir, f), 'utf8'); break; } catch (e) { /* next */ }
}
// Comments out, so a commented include is not read.
text = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:"'])\/\/.*$/gm, '$1');
const nameMatch = /rootProject\.name\s*=\s*["']([^"']+)["']/.exec(text);
const rootName = nameMatch ? nameMatch[1] : path.basename(path.resolve(dir));
const out = new Set();
let conditional = false;
// include("a", ":b:c") / include 'a', 'b' / include(listOf("a")), across lines.
const inc = /\binclude\s*\(?\s*(?:listOf\s*\()?((?:\s*["'][^"'\n]+["']\s*,?)+)/g;
let m;
while ((m = inc.exec(text)) !== null) {
  // The text up to the end of the include's first line.
  const eol = text.indexOf('\n', m.index);
  const upTo = text.slice(0, eol < 0 ? text.length : eol);
  for (const s of m[1].match(/["'][^"'\n]+["']/g) || []) {
    let p = s.slice(1, -1).trim();
    if (!/^:?[A-Za-z0-9_.\-]+(:[A-Za-z0-9_.\-]+)*$/.test(p)) continue;
    if (!p.startsWith(':')) p = ':' + p;
    if (p.split(':').pop() !== rootName) continue;
    if (/\bif\s*\(|\bwhen\b/.test(upTo)) conditional = true;
    out.add(p);
  }
}
if (conditional) process.stdout.write('conditional');
else process.stdout.write([...out].sort().map(p => p + ':dependencies').join(' '));
GRADLE_SAME_NAME_JS
    _gsame_tasks=$(node "$_gsame_js" . 2>/dev/null)
    rm -f "$_gsame_js"
    if [ "$_gsame_tasks" = conditional ]; then
        log "gradle: a subproject has the root project's name, but its include may be conditional; its dependencies task is left to cdxgen"
    elif [ -n "$_gsame_tasks" ]; then
        log "gradle: a subproject has the root project's name; asking cdxgen for $_gsame_tasks"
        if [ -n "${GRADLE_ARGS_DEPENDENCIES:-}" ]; then
            _gsame_args="$GRADLE_ARGS_DEPENDENCIES"
            for _gsame_t in $_gsame_tasks; do _gsame_args="$_gsame_args $_gsame_t $GRADLE_ARGS_DEPENDENCIES"; done
        else
            _gsame_args="$_gsame_tasks"
        fi
        export GRADLE_ARGS_DEPENDENCIES="$_gsame_args"
    fi
fi

# --- licence lookup probe ---
# With FETCH_LICENSE on, cdxgen asks each package's registry for the licence,
# description and repository a lock file left open. Without a route to the
# registry, every request waits for its own time limit and is retried: measured
# on a 143-package npm lock file with --network none, cdxgen had not finished
# after 22 minutes (9 s with FETCH_LICENSE=false and the same components and
# licences, which the lock file carries). So the registries this tree's
# ecosystems use are asked once first, with a short time limit, and when one
# does not answer cdxgen runs with FETCH_LICENSE=false: one switch covers every
# ecosystem in cdxgen, so it cannot be turned off for the unreachable one alone.
# Licences a lock file or package manifest carries are read either way.
#
# The hosts are the ones cdxgen 13.5 asks, with the override it reads
# (ecosystems/ecosystems.js, docs/ENV.md). npm: an unscoped package is looked up
# at NPM_URL, not at the registry an .npmrc names; a scope .npmrc maps to its own
# registry is looked up there and is not probed here. Swift: the licence comes
# from the GitHub repository API. The probe is Node's fetch, so the CA bundle
# cdxgen trusts (NODE_EXTRA_CA_CERTS, set by extra_ca_trust above) applies to it
# as well, and the proxy variables cdxgen honours (NODE_USE_ENV_PROXY). Any HTTP
# answer, an error status included, counts as reachable.
LICENSE_PROBE_TIMEOUT="${BOMLENS_LICENSE_PROBE_TIMEOUT:-6}"
case "$LICENSE_PROBE_TIMEOUT" in ""|*[!0-9]*|0) LICENSE_PROBE_TIMEOUT=6 ;; esac

# The registry URLs of the ecosystems found in the current directory, one per line.
license_lookup_urls() {
    _llu_found="$(find . \( -name .git -o -name node_modules -o -name Pods -o -name vendor -o -name .build \) -prune -o -type f \
        \( -name package.json -o -name package-lock.json -o -name npm-shrinkwrap.json -o -name yarn.lock -o -name pnpm-lock.yaml \
           -o -name 'bun.lock' -o -name 'bun.lockb' \
           -o -name 'requirements*.txt' -o -name pyproject.toml -o -name Pipfile -o -name Pipfile.lock -o -name poetry.lock \
           -o -name uv.lock -o -name setup.py -o -name setup.cfg \
           -o -name pom.xml -o -name build.gradle -o -name build.gradle.kts -o -name '*.sbt' \
           -o -name go.mod -o -name Cargo.toml -o -name Cargo.lock \
           -o -name Gemfile -o -name Gemfile.lock -o -name '*.gemspec' \
           -o -name '*.csproj' -o -name '*.fsproj' -o -name '*.vbproj' -o -name packages.config -o -name packages.lock.json \
           -o -name pubspec.yaml -o -name pubspec.lock -o -name Package.swift -o -name Package.resolved \) \
        -print 2>/dev/null | sed 's|.*/||' | LC_ALL=C sort -u)"
    [ -n "$_llu_found" ] || return 0
    printf '%s\n' "$_llu_found" | while IFS= read -r _llu_f; do
        case "$_llu_f" in
            package.json|package-lock.json|npm-shrinkwrap.json|yarn.lock|pnpm-lock.yaml|bun.lock|bun.lockb)
                echo "${NPM_URL:-https://registry.npmjs.org/}" ;;
            requirements*.txt|pyproject.toml|Pipfile|Pipfile.lock|poetry.lock|uv.lock|setup.py|setup.cfg)
                echo "${PYPI_URL:-https://pypi.org/pypi/}" ;;
            pom.xml|build.gradle|build.gradle.kts|*.sbt)
                echo "${MAVEN_CENTRAL_URL:-https://repo1.maven.org/maven2/}" ;;
            go.mod) echo "${GO_PKG_URL:-https://pkg.go.dev/}" ;;
            Cargo.toml|Cargo.lock) echo "${RUST_CRATES_URL:-https://crates.io/api/v1/crates/}" ;;
            Gemfile|Gemfile.lock|*.gemspec) echo "${RUBYGEMS_V1_URL:-https://rubygems.org/api/v1/gems/}" ;;
            *.csproj|*.fsproj|*.vbproj|packages.config|packages.lock.json)
                echo "${NUGET_URL:-https://api.nuget.org/v3/index.json}" ;;
            pubspec.yaml|pubspec.lock) echo "${PUB_DEV_URL:-https://pub.dev}" ;;
            Package.swift|Package.resolved) echo "${GITHUB_API_URL:-https://api.github.com}" ;;
        esac
    done | LC_ALL=C sort -u
}

# registry_probe <url>...: ask each URL once (HEAD, LICENSE_PROBE_TIMEOUT
# seconds each, all at once). Returns 3 when one did not answer, with
# REGISTRY_PROBE_HOST and REGISTRY_PROBE_WHY naming the first such host and the
# cause in words, and REGISTRY_PROBE_REASON the cause in the words
# stage1_fail_reason uses (tls-trust for a certificate this container does not
# trust, network otherwise); 0 when every one answered, and also when the probe
# cannot run (no node, or a node without fetch), so a caller never acts on a
# guess.
registry_probe() {
    REGISTRY_PROBE_HOST=""; REGISTRY_PROBE_WHY=""; REGISTRY_PROBE_REASON=""
    command -v node >/dev/null 2>&1 || return 0
    [ "$#" -gt 0 ] || return 0
    _rp_js="$(mktemp)" || return 0
    cat > "$_rp_js" <<'LICENSE_PROBE_JS'
const [limit, ...urls] = process.argv.slice(2);
if (typeof fetch !== "function" || typeof AbortSignal.timeout !== "function") process.exit(0);
const CERT = new Set(["UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "UNABLE_TO_GET_ISSUER_CERT", "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "SELF_SIGNED_CERT_IN_CHAIN", "DEPTH_ZERO_SELF_SIGNED_CERT", "CERT_UNTRUSTED", "CERT_HAS_EXPIRED",
  "CERT_NOT_YET_VALID", "ERR_TLS_CERT_ALTNAME_INVALID", "CERT_SIGNATURE_FAILURE"]);
const cause = (err) => {
  if (err && (err.name === "TimeoutError" || err.name === "AbortError")) return { kind: "timeout", code: "" };
  let e = err;
  while (e && e.cause && !e.code) e = e.cause;
  const code = (e && e.code) || "";
  if (CERT.has(code)) return { kind: "certificate", code };
  return { kind: "unreachable", code: code || (e && e.message) || String(err) };
};
const probe = async (url) => {
  let host = url;
  try { host = new URL(url).host; } catch (e) { return null; }
  try {
    const res = await fetch(url, { method: "HEAD", redirect: "manual", signal: AbortSignal.timeout(Number(limit) * 1000),
      headers: { "user-agent": "bomlens-license-probe" } });
    try { await res.body?.cancel(); } catch (e) { /* nothing to read */ }
    return null;
  } catch (err) {
    return { host, ...cause(err) };
  }
};
Promise.all(urls.map(probe)).then((results) => {
  const bad = results.find(Boolean);
  if (!bad) process.exit(0);
  process.stdout.write(bad.kind + "\t" + bad.host + "\t" + bad.code + "\n");
  process.exit(3);
});
LICENSE_PROBE_JS
    # Every request ends at its own limit (AbortSignal.timeout) and the script
    # exits once all have, so node does not outlive the slowest of them.
    _rp_out="$(NODE_USE_ENV_PROXY=1 node "$_rp_js" "$LICENSE_PROBE_TIMEOUT" "$@" 2>/dev/null)"
    _rp_rc=$?
    rm -f "$_rp_js"
    if [ "$_rp_rc" -eq 0 ] || [ -z "$_rp_out" ]; then
        return 0
    fi
    _rp_kind="$(printf '%s' "$_rp_out" | cut -f1)"
    REGISTRY_PROBE_HOST="$(printf '%s' "$_rp_out" | cut -f2)"
    _rp_code="$(printf '%s' "$_rp_out" | cut -f3 | tr -cd 'A-Za-z0-9_ .:-' | cut -c1-120)"
    REGISTRY_PROBE_REASON=network
    [ "$_rp_kind" != certificate ] || REGISTRY_PROBE_REASON=tls-trust
    case "$_rp_kind" in
        timeout) REGISTRY_PROBE_WHY="it did not answer within ${LICENSE_PROBE_TIMEOUT}s" ;;
        certificate)
            # The same advice as tls_trust_hint in source-detect.sh.
            if [ -n "${BOMLENS_EXTRA_CA_CERTS:-}" ]; then
                REGISTRY_PROBE_WHY="its TLS certificate was not trusted ($_rp_code) even with the CA bundle in SBOM_EXTRA_CA_CERTS; check that the bundle holds the root CA your proxy signs with"
            else
                REGISTRY_PROBE_WHY="its TLS certificate was not trusted ($_rp_code); if a proxy inspects HTTPS, set SBOM_EXTRA_CA_CERTS to its CA bundle (PEM)"
            fi ;;
        *) REGISTRY_PROBE_WHY="it could not be reached${_rp_code:+ ($_rp_code)}" ;;
    esac
    return 3
}

# npm_registry_url <dir>: the registry npm uses when it runs in <dir> (its
# `npm config get registry`, which reads npm_config_registry and the .npmrc
# files), else npm_config_registry, else the public registry. A login in the
# URL is dropped: any answer counts as reachable, so the probe never needs it.
npm_registry_url() {
    _nru=""
    if command -v npm >/dev/null 2>&1; then
        # Reads configuration only; npm does not reach the network for it.
        _nru="$(cd "$1" 2>/dev/null && npm config get registry 2>/dev/null | head -n 1)"
    fi
    [ -n "$_nru" ] || _nru="${npm_config_registry:-${NPM_CONFIG_REGISTRY:-}}"
    case "$_nru" in http://*|https://*) ;; *) _nru="https://registry.npmjs.org/" ;; esac
    printf '%s\n' "$_nru" | sed -E 's#^(https?://)[^/@]*@#\1#'
}

# Ask each registry once. On the first that does not answer, FETCH_LICENSE is
# set to false (exported, so cdxgen sees it), the host and the cause are logged
# and license-fetch is recorded as a failed step on the SBOM. Returns 0 in every
# case: a scan is never stopped by the probe. No node, or a node without fetch,
# leaves the lookup as it was.
license_lookup_probe() {
    case "${FETCH_LICENSE:-}" in true|1) ;; *) return 0 ;; esac
    command -v node >/dev/null 2>&1 || return 0
    _llp_urls="$(license_lookup_urls)"
    [ -n "$_llp_urls" ] || return 0
    # One URL per word: none of the defaults or the overrides holds a space.
    set -f
    # shellcheck disable=SC2086
    registry_probe $_llp_urls
    _llp_rc=$?
    set +f
    [ "$_llp_rc" -eq 0 ] && return 0
    log "license-fetch: registry license lookup off (FETCH_LICENSE=false), $REGISTRY_PROBE_HOST: $REGISTRY_PROBE_WHY; licenses in lock files and package manifests are still read"
    FETCH_LICENSE=false
    export FETCH_LICENSE
    mark_prep_failed license-fetch
    return 0
}
# --- end licence lookup probe ---

# --- installed python environment ---
# A project that resolves from a company package index cannot be resolved here
# (no credentials, a proxy that inspects TLS), but the developer's own build has
# usually installed everything already, in .venv/ or venv/ beside the code (or
# the one other top-level folder holding a pyvenv.cfg). Each installed package
# keeps its name, version, licence fields and requirements in a *.dist-info
# folder there. When such an environment is present and resolving cannot work,
# because the package index does not answer the probe or `pip install` failed,
# read-python-venv.py lists what the project's declared dependencies reach
# through those requirements (a tool installed beside them, pytest for one,
# drops out) and that is the Python part of the SBOM: cdxgen's python cataloger
# is left out, so it does not try to install either. Otherwise nothing changes.
# The environment is only read: nothing in it is run (its python may be a
# macOS or Windows one) and nothing is written there. The SBOM records the
# folder (bomlens:python-environment), why it was read
# (bomlens:python-environment-reason: index-unreachable or pip-install-failed)
# and what could not be settled (bomlens:python-environment-unsure).
# BOMLENS_PYTHON_VENV=false (or 0) turns it off.
PY_VENV_READER="${BOMLENS_PYTHON_VENV_READER:-/tmp/read-python-venv.py}"
PY_VENV_DIR=""; PY_VENV_SITE=""; PY_VENV_USED=""; PY_VENV_REASON=""; PY_VENV_SBOM=""; PY_PIP_SKIP=""

# An installed environment is not the project's code, so cdxgen is never
# pointed at it, whether it is read here or not, and also with
# BOMLENS_INCLUDE_NON_SHIPPED: its python cataloger takes every package's
# METADATA in it for a requirement and, with the package index out of reach,
# waits on the index for each one (measured: a .venv of 191 packages beside a
# requirements.txt, --network none, no end after 25 minutes). Sets
# PY_VENV_EXCLUDE to the top-level folders holding a pyvenv.cfg (.venv/,
# venv/ and the others read-python-venv.py looks in), space-separated. A name
# with a character outside letters, digits, dot, underscore and hyphen is
# left alone: it would not survive as one glob.
PY_VENV_EXCLUDE=""
python_venv_exclude_find() {
    PY_VENV_EXCLUDE=""
    for _pvx in ./* ./.[!.]* ./..?*; do
        [ -d "$_pvx" ] && [ -f "$_pvx/pyvenv.cfg" ] || continue
        _pvx="${_pvx#./}"
        case "$_pvx" in
            -*|*[!A-Za-z0-9._-]*)
                log "python: the installed environment $_pvx/ has a name that cannot be passed to cdxgen as an exclusion; cdxgen reads it" ;;
            *) PY_VENV_EXCLUDE="${PY_VENV_EXCLUDE:+$PY_VENV_EXCLUDE }$_pvx" ;;
        esac
    done
}

# Sets PY_VENV_DIR (relative) and PY_VENV_SITE (its site-packages folders,
# colon-separated) when the tree has an installed environment.
python_venv_find() {
    case "${BOMLENS_PYTHON_VENV:-}" in
        false|0)
            if [ -f .venv/pyvenv.cfg ] || [ -f venv/pyvenv.cfg ]; then
                log "python: the installed environment is not read (BOMLENS_PYTHON_VENV=false)"
            fi
            return 0 ;;
    esac
    command -v python3 >/dev/null 2>&1 || return 0
    # conda takes the python cataloger's place below; the two are not mixed.
    if [ -f environment.yml ] || [ -f environment.yaml ]; then return 0; fi
    if [ ! -f "$PY_VENV_READER" ]; then
        if [ -f .venv/pyvenv.cfg ] || [ -f venv/pyvenv.cfg ]; then
            log "python: an installed environment is here, but read-python-venv.py was not handed to this container; it is not read"
        fi
        return 0
    fi
    _pvf="$(python3 -I "$PY_VENV_READER" find "$SRC" 2>/dev/null)" || return 0
    PY_VENV_DIR="$(printf '%s\n' "$_pvf" | sed -n 1p)"
    PY_VENV_SITE="$(printf '%s\n' "$_pvf" | sed -n '2,$p' | tr '\n' ':' | sed 's/:$//')"
    [ -n "$PY_VENV_SITE" ] || PY_VENV_DIR=""
}

# The package index pip would use: an --index-url in requirements.txt, then
# PIP_INDEX_URL, then index-url in a pip configuration file in this container,
# else PyPI. A login in the URL is dropped: any answer counts as reachable, a
# refusal included, so the probe never needs it.
python_index_url() {
    _piu=""
    if [ -f requirements.txt ]; then
        _piu="$(sed -n -E 's/^[[:space:]]*(-i|--index-url)[[:space:]=]+([^[:space:]]+).*/\2/p' requirements.txt 2>/dev/null | head -n 1)"
    fi
    [ -n "$_piu" ] || _piu="${PIP_INDEX_URL:-}"
    if [ -z "$_piu" ]; then
        for _pic in "${PIP_CONFIG_FILE:-}" "${HOME:-/root}/.config/pip/pip.conf" "${HOME:-/root}/.pip/pip.conf" /etc/pip.conf /etc/xdg/pip/pip.conf; do
            [ -n "$_pic" ] && [ -f "$_pic" ] || continue
            _piu="$(sed -n -E 's/^[[:space:]]*index[-_]url[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' "$_pic" 2>/dev/null | head -n 1)"
            [ -n "$_piu" ] && break
        done
    fi
    case "$_piu" in http://*|https://*) ;; *) _piu="https://pypi.org/simple/" ;; esac
    printf '%s\n' "$_piu" | sed -E 's#^(https?://)[^/@]*@#\1#'
}

# python_venv_use <reason> <why>: read the environment into PY_VENV_SBOM.
# Returns 1, with one line saying why, when it holds nothing to use.
python_venv_use() {
    _pvu_dir="$(mktemp -d 2>/dev/null)" || return 1
    PY_VENV_SBOM="$_pvu_dir/venv.cdx.json"
    _pvu_ns=""
    [ -n "$EXCLUDE_NON_SHIPPED" ] && _pvu_ns="$NON_SHIPPED_DIRS"
    _pvu_out="$(BOMLENS_NON_SHIPPED_DIRS="$_pvu_ns" CYCLONEDX_SPEC_VERSION="$SPEC" \
        python3 -I "$PY_VENV_READER" read "$SRC" "$PY_VENV_DIR" "$PY_VENV_SBOM" 2>"$_pvu_dir/err")"
    _pvu_rc=$?
    if [ "$_pvu_rc" -ne 0 ] || [ ! -s "$PY_VENV_SBOM" ]; then
        log "python: $2, but the installed environment $PY_VENV_DIR/ is not used: $(head -n 1 "$_pvu_dir/err" 2>/dev/null)"
        rm -rf "$_pvu_dir"
        PY_VENV_SBOM=""
        return 1
    fi
    _pvu_kept="$(printf '%s' "$_pvu_out" | cut -f1)"
    _pvu_all="$(printf '%s' "$_pvu_out" | cut -f2)"
    _pvu_unsure="$(printf '%s' "$_pvu_out" | cut -f4-)"
    PY_VENV_USED=1
    PY_VENV_REASON="$1"
    BOMLENS_PYTHON_VENV_SITE="$PY_VENV_SITE"
    export BOMLENS_PYTHON_VENV_SITE
    log "python: reading the installed environment $PY_VENV_DIR/ ($2): kept $_pvu_kept of $_pvu_all installed package(s), the ones the declared dependencies reach${_pvu_unsure:+; not settled: $_pvu_unsure}"
    mark_prep_applied python-environment
    return 0
}

# The complete Python lock file at the scan root (poetry.lock, uv.lock,
# pdm.lock or Pipfile.lock), printed when there is one. A TOML lock counts when
# it holds a [[package]] or [metadata] table, Pipfile.lock when it holds a
# "default" section; an empty or cut-off file does not.
python_lock_complete() {
    for _plc in poetry.lock uv.lock pdm.lock; do
        [ -s "$_plc" ] || continue
        if grep -qE '^\[\[package\]\]|^\[metadata\]' "$_plc" 2>/dev/null; then
            echo "$_plc"; return 0
        fi
    done
    if [ -s Pipfile.lock ] && grep -q '"default"[[:space:]]*:' Pipfile.lock 2>/dev/null; then
        echo Pipfile.lock; return 0
    fi
    return 1
}

# Before pip install: find the environment and, when there is one, probe the
# package index; one that does not answer means the environment is read. A
# complete lock file at the scan root is read instead of the environment, which
# may hold other versions than the lock. The index is still asked then: one
# that does not answer sets PY_PIP_SKIP, so pip is not run (offline it retries
# every requirement) and the lock alone is read.
python_venv_before_pip() {
    python_venv_find
    [ -n "$PY_VENV_DIR" ] || return 0
    if _pvb_lock="$(python_lock_complete)"; then
        log "python: $_pvb_lock is the authority; the installed environment $PY_VENV_DIR/ is not read"
        PY_VENV_DIR=""; PY_VENV_SITE=""
        if [ -f requirements.txt ] && ! registry_probe "$(python_index_url)"; then
            PY_PIP_SKIP=1
            log "python: $_pvb_lock is read; pip is not run because the package index $REGISTRY_PROBE_HOST did not answer ($REGISTRY_PROBE_WHY)"
        fi
        return 0
    fi
    if ! registry_probe "$(python_index_url)"; then
        python_venv_use index-unreachable "the package index $REGISTRY_PROBE_HOST did not answer, $REGISTRY_PROBE_WHY"
    fi
    return 0
}

# After pip install: a failed install (pip-install in PREP_FAILED) means the
# environment is read, and the failure is taken off the SBOM, since its Python
# part no longer comes from that install.
python_venv_after_pip() {
    if [ -z "$PY_VENV_DIR" ] || [ -n "$PY_VENV_USED" ]; then return 0; fi
    case " $PREP_FAILED " in
        *" pip-install "*)
            if python_venv_use pip-install-failed "pip install failed"; then
                unmark_prep_failed pip-install
            fi ;;
    esac
    return 0
}
# --- end installed python environment ---

# Python — install the requirements so transitive deps are visible
# (requirements.txt without a lockfile) and so the license-evidence pass near the
# end of this script has real dist-info metadata to read.
#
# `pip install -r` is all or nothing: a single pin that cannot be resolved or
# built aborts the run and installs NOTHING. With pip's stderr discarded that
# failure was also silent, and the damage reached well past the missing package:
# every other requirement's dist-info was absent too, so the license pass found
# no evidence for anything and cdxgen's PyPI-summary licenses stood unchallenged
# (numpy and pandas then carry the wrong license on a tree that scans fine
# without the bad pin). So: keep the bulk install as the fast path, surface pip's
# own error when it fails, then retry requirement by requirement so one
# unbuildable pin costs only its own evidence.
# Written to a temp file and run as its own script, not a shell function:
# prep_step backgrounds a step through setsid, which execs a real process and
# cannot see a function defined in build-prep.sh's own interpreter (setsid:
# failed to execute ...: No such file or directory, pip never ran, silently,
# because the failure still landed in PREP_FAILED). Same reason go-mod-tidy,
# bundle-lock and npm-production-set below run through sh rather than a
# function. A file rather than `sh -c "$(cat <<'EOF' ...)"`: some /bin/sh
# builds mis-parse a `case ... ;; esac` heredoc body nested inside a command
# substitution.
#
# Everything the script writes to stderr (pip's own output included, no longer
# routed through a side file) lands in prep_step's capture and its
# last-20-lines report on failure. The per-requirement "$_pf of $_pn failed"
# summary stays, since prep_step's generic message has no way to know that
# count.
_pip_script=$(mktemp 2>/dev/null) || _pip_script="${TMPDIR:-/tmp}/bomlens-pip-install.sh"
cat > "$_pip_script" <<'PIPSCRIPT'
PIP_BSP=""                       # PEP 668 needs --break-system-packages here

# One best-effort install attempt. A PEP 668 "externally managed" image
# refuses the plain call and needs --break-system-packages; that is the only
# failure worth retrying, and once seen it is remembered, so a requirement
# that simply cannot be built is attempted once rather than twice.
pip_try() {
    if [ -n "$PIP_BSP" ]; then
        pip3 install -q --break-system-packages "$@"
        return $?
    fi
    _ptry=$(mktemp 2>/dev/null) || _ptry="${TMPDIR:-/tmp}/bomlens-pip-try.err"
    pip3 install -q "$@" 2>"$_ptry"
    _prc=$?
    if [ "$_prc" -ne 0 ] && grep -q "externally-managed-environment" "$_ptry" 2>/dev/null; then
        rm -f "$_ptry"
        pip3 install -q --break-system-packages "$@" || return 1
        PIP_BSP=1
        return 0
    fi
    cat "$_ptry" >&2
    rm -f "$_ptry"
    return "$_prc"
}

if ! pip_try -r requirements.txt; then
    echo "[build-prep] pip: bulk install failed; retrying one requirement at a time" >&2
    _reqs=$(mktemp 2>/dev/null) || _reqs="${TMPDIR:-/tmp}/bomlens-reqs.txt"
    # Strip comments the way pip does: a whole-line '#', or a '#' that
    # follows whitespace. A bare '#' inside a token is left alone so a VCS
    # URL fragment (git+https://...#egg=name) survives.
    sed -e 's/^[[:space:]]*#.*$//' -e 's/[[:space:]][[:space:]]*#.*$//' \
        -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' requirements.txt > "$_reqs"
    _pn=0; _pf=0
    while IFS= read -r _req; do
        [ -n "$_req" ] || continue
        # Option lines (-r/-c/-e/--index-url/--hash/...) are not requirement
        # specifiers; installing them one by one is meaningless.
        case "$_req" in -*) continue ;; esac
        _pn=$((_pn + 1))
        pip_try "$_req" \
            || { _pf=$((_pf + 1)); echo "[build-prep] pip: could not install '$_req'" >&2; }
    done < "$_reqs"
    rm -f "$_reqs"
    if [ "$_pf" -gt 0 ]; then
        echo "[build-prep] pip: $_pf of $_pn requirement(s) failed to install" >&2
        exit 1
    fi
fi
exit 0
PIPSCRIPT

# Poetry with no lock file. cdxgen reads [tool.poetry.dependencies] only by
# running `poetry`, which the image does not have, so a Poetry project without
# poetry.lock came back with no components at all. The exact pins in that
# table (`requests = "2.31.0"` or "==2.31.0") are written to a requirements.txt
# that the step below and cdxgen both read; ranges, table forms (git, path,
# extras) and the python constraint are left out rather than guessed. Only when
# there is no poetry.lock and no requirements.txt; the source-tree guard removes
# the file again after the scan.
if [ -f pyproject.toml ] && [ ! -f poetry.lock ] && [ ! -f requirements.txt ] \
   && command -v python3 >/dev/null 2>&1; then
    _poetry_n=$(python3 - <<'PYEOF' 2>/dev/null
import re, sys
try:
    import tomllib
except ImportError:
    print("notoml")
    sys.exit(0)
try:
    with open("pyproject.toml", "rb") as fh:
        data = tomllib.load(fh)
except (OSError, ValueError):
    sys.exit(0)
tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
deps = poetry.get("dependencies") if isinstance(poetry.get("dependencies"), dict) else {}
lines, skipped = [], 0
for name, spec in deps.items():
    if name.lower() == "python":
        continue
    version = spec.strip() if isinstance(spec, str) else ""
    if version.startswith("=="):
        version = version[2:].strip()
    elif version.startswith("="):
        version = version[1:].strip()
    if re.fullmatch(r"[0-9][0-9A-Za-z.\-+!]*", version):
        lines.append(f"{name}=={version}")
    else:
        skipped += 1
if lines:
    with open("requirements.txt", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
print(f"{len(lines)} {skipped}")
PYEOF
)
    case "$_poetry_n" in
        notoml)
            log "poetry: no poetry.lock, and this image's python3 cannot read pyproject.toml (no tomllib); dependencies not resolved" ;;
        [0-9]*)
            _poetry_pins="${_poetry_n% *}"; _poetry_skip="${_poetry_n#* }"
            if [ "$_poetry_pins" -gt 0 ] 2>/dev/null; then
                log "poetry: no poetry.lock; $_poetry_pins exact pin(s) from [tool.poetry.dependencies] written to requirements.txt, $_poetry_skip range or table dependenc(ies) not resolved"
                mark_prep_applied poetry-requirements
                [ "$_poetry_skip" -gt 0 ] 2>/dev/null && mark_prep_applied poetry-requirements-partial
                POETRY_REQUIREMENTS_WRITTEN=1
            elif [ "$_poetry_skip" -gt 0 ] 2>/dev/null; then
                log "poetry: no poetry.lock and no exact pins; $_poetry_skip range or table dependenc(ies) not resolved"
            fi ;;
    esac
fi

# An installed environment is read instead when the package index does not
# answer (pip is then not run: offline it retries every requirement) or when
# pip install fails (see the installed python environment section above).
python_venv_before_pip
if [ -z "$PY_VENV_USED" ] && [ -z "$PY_PIP_SKIP" ] && [ -f requirements.txt ] && command -v pip3 >/dev/null 2>&1; then
    log "pip install requirements"
    prep_step pip-install "$PREP_TIMEOUT_DEFAULT" sh "$_pip_script"
fi
rm -f "$_pip_script"
python_venv_after_pip

# Swift / SPM — cdxgen reads Package.resolved for the resolved graph, and parses it
# offline (verified: both the v1 `object.pins` and v2 top-level `pins` formats). Only run
# `swift package resolve` when NO Package.resolved is committed: a committed lockfile is
# already the resolved truth, and re-resolving reaches the network, where a partial fetch
# leaves versions "unspecified" and drags in unrelated tooling. CocoaPods (Podfile.lock)
# needs no prep here — it is filled from the lockfile by syft in post-processing. NOTE:
# UIKit/Xcode-driven resolution needs macOS; on Linux only non-platform Swift deps resolve.
if [ -f Package.swift ] && command -v swift >/dev/null 2>&1; then
    if _lock_evidence_found Package.resolved; then
        log "swift: committed Package.resolved present; skipping network resolve"
        # A committed Package.resolved is itself positive lock evidence, the
        # same as running the resolve ourselves and it succeeding.
        mark_prep_applied swift-package-resolve
    else
        log "swift package resolve (no committed Package.resolved)"
        prep_step swift-package-resolve "$PREP_TIMEOUT_DEFAULT" swift package resolve >/dev/null
    fi
fi

# --- node installed lock ---
# Node.js installed on this machine with no lock file committed. npm 7 and later
# write the lock file of what they installed to node_modules/.package-lock.json
# (lockfile v2/v3 entries, without the root "" entry), and pnpm writes its lock
# to node_modules/.pnpm/lock.yaml (the pnpm-lock.yaml format). cdxgen reads
# neither: with no lock it runs `npm install` (which needs the registry) or, with
# only node_modules, lists the installed packages with no dependency graph. So for
# each package root with no lock file but one of those, a lock file is written
# beside package.json for this run: a package-lock.json made of the installed
# entries plus a root entry taken from package.json, or the pnpm lock copied as
# pnpm-lock.yaml. It is removed again before the tree is handed back (and by the
# exit trap). A lock that does not name every dependency package.json declares
# (package.json changed after the install) is not used, and neither is one of a
# workspace root (unverified). The installed lock records what was installed on
# that machine, so the optional packages of other platforms (esbuild's and
# rollup's per-platform builds) are not in it, unlike a committed lock.
# BOMLENS_NODE_INSTALLED_LOCK=false (or 0) turns it off.
# NODE_INSTALLED_LOCKS and node_installed_lock_remove are defined near the top of
# this file, ahead of the exit traps.
case "${BOMLENS_NODE_INSTALLED_LOCK:-}" in
    false|0) _nil_on="" ; log "node: lock files written by npm or pnpm under node_modules are not read (BOMLENS_NODE_INSTALLED_LOCK=${BOMLENS_NODE_INSTALLED_LOCK})" ;;
    *) _nil_on=1 ;;
esac
if [ -n "$_nil_on" ] && command -v node >/dev/null 2>&1 \
   && [ -n "$(find . \( -name .git -o -name vendor \) -prune -o -type d -name node_modules -print -prune 2>/dev/null | head -n 1)" ]; then
    _nil_js=$(mktemp).js
    cat > "$_nil_js" <<'NODE_INSTALLED_LOCK_JS'
// npm <package.json> <installed lock> <out>: writes a package-lock.json made of
// the installed lock's entries and a root entry from package.json.
// pnpm <package.json> <installed lock>: only checks the lock.
// Exit 0 when done, 3 when the lock lacks a dependency package.json declares
// (the names on stdout), 4 for a workspace lock, 5 when the lock file could not
// be written, 1 for anything unreadable.
const fs = require('fs');
const [mode, pkgPath, lockPath, outPath] = process.argv.slice(2);
const MAX = 64 * 1024 * 1024;
let pkg, text;
try {
  pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  if (fs.statSync(lockPath).size > MAX) process.exit(1);
  text = fs.readFileSync(lockPath, 'utf8');
} catch (e) { process.exit(1); }
if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) process.exit(1);
const declared = Object.keys(pkg.dependencies && typeof pkg.dependencies === 'object' ? pkg.dependencies : {});
const missing = names => {
  const m = declared.filter(n => !names.has(n));
  if (m.length) { process.stdout.write(m.join(' ') + '\n'); process.exit(3); }
};
if (mode === 'npm') {
  let lock;
  try { lock = JSON.parse(text); } catch (e) { process.exit(1); }
  if (!lock || (lock.lockfileVersion !== 2 && lock.lockfileVersion !== 3)) process.exit(1);
  const packages = lock.packages;
  if (!packages || typeof packages !== 'object' || Array.isArray(packages)) process.exit(1);
  // A workspace member is an entry outside node_modules (or a link to one).
  for (const [k, v] of Object.entries(packages)) {
    if (k === '') continue;
    if (!k.startsWith('node_modules/') || (v && v.link)) process.exit(4);
  }
  missing(new Set(Object.keys(packages).filter(k => !k.slice(13).includes('node_modules/')).map(k => k.slice(13))));
  const root = {};
  for (const f of ['name', 'version', 'license', 'dependencies', 'devDependencies', 'optionalDependencies',
                   'peerDependencies', 'peerDependenciesMeta', 'bin', 'engines', 'os', 'cpu']) {
    if (pkg[f] !== undefined) root[f] = pkg[f];
  }
  const out = { lockfileVersion: lock.lockfileVersion, requires: true, packages: { '': root } };
  if (typeof pkg.name === 'string') out.name = pkg.name;
  if (typeof pkg.version === 'string') out.version = pkg.version;
  for (const [k, v] of Object.entries(packages)) if (k !== '') out.packages[k] = v;
  try { fs.writeFileSync(outPath, JSON.stringify(out, null, 2) + '\n', { flag: 'wx' }); } catch (e) { process.exit(5); }
  process.exit(0);
}
if (mode === 'pnpm') {
  const lines = text.split(/\r?\n/);
  if (!lines.some(l => /^lockfileVersion:/.test(l))) process.exit(1);
  // The project's own dependency names: under importers -> "." (lockfile 6 and
  // later), else the top-level sections (lockfile 5).
  const names = new Set();
  const KEY = ind => new RegExp('^ {' + ind + '}([\'"]?)([^\'"\\s][^\'"]*?)\\1:(\\s|$)');
  const SEC = ind => new RegExp('^ {' + ind + '}(dependencies|optionalDependencies|devDependencies):\\s*$');
  const imp = lines.findIndex(l => /^importers:\s*$/.test(l));
  let i = 0, end = lines.length, depth = 0;
  if (imp >= 0) {
    let j = imp + 1;
    while (j < lines.length && !/^\S/.test(lines[j])) {
      const m = KEY(2).exec(lines[j]);
      if (m && m[2] !== '.') process.exit(4);
      j++;
    }
    const dot = lines.findIndex((l, n) => n > imp && n < j && /^ {2}(['"]?)\.\1:\s*$/.test(l));
    if (dot < 0) process.exit(1);
    i = dot + 1; end = j; depth = 4;
    for (let n = i; n < j; n++) if (/^ {2}\S/.test(lines[n])) { end = n; break; }
  }
  const secRe = SEC(depth), keyRe = KEY(depth + 2);
  let inSec = false;
  for (let n = i; n < end; n++) {
    const l = lines[n];
    if (secRe.test(l)) { inSec = true; continue; }
    if (new RegExp('^ {0,' + depth + '}\\S').test(l)) { inSec = false; continue; }
    if (!inSec) continue;
    const m = keyRe.exec(l);
    if (m) names.add(m[2]);
  }
  missing(names);
  process.exit(0);
}
process.exit(1);
NODE_INSTALLED_LOCK_JS
    _nil_prune="-name .git -o -name node_modules -o -name vendor"
    if [ -n "$EXCLUDE_NON_SHIPPED" ]; then
        for _nil_d in $NON_SHIPPED_DIRS; do _nil_prune="$_nil_prune -o -name $_nil_d"; done
    fi
    _nil_roots=$(mktemp)
    # shellcheck disable=SC2086  # _nil_prune is a list of find words with no glob characters
    find . \( $_nil_prune \) -prune -o -type f -name package.json -print 2>/dev/null | LC_ALL=C sort > "$_nil_roots"
    while IFS= read -r _nil_pj; do
        [ -n "$_nil_pj" ] || continue
        _nil_dir=$(dirname "$_nil_pj")
        _nil_rel=${_nil_dir#./}; [ "$_nil_dir" = "." ] && _nil_rel=""
        _nil_npm="$_nil_dir/node_modules/.package-lock.json"
        _nil_pnpm="$_nil_dir/node_modules/.pnpm/lock.yaml"
        [ -f "$_nil_npm" ] || [ -f "$_nil_pnpm" ] || continue
        # A lock file here or in a folder above (a workspace root) is the authority.
        _nil_locked=""
        _nil_up="$_nil_dir"
        while :; do
            for _nil_lf in package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock bun.lockb; do
                [ -f "$_nil_up/$_nil_lf" ] && _nil_locked=1
            done
            [ -z "$_nil_locked" ] && [ "$_nil_up" != "." ] || break
            _nil_up=$(dirname "$_nil_up")
        done
        [ -z "$_nil_locked" ] || continue
        # Both present: the one written last is the install that counts.
        _nil_kind=npm
        if [ ! -f "$_nil_npm" ] || { [ -f "$_nil_pnpm" ] && [ "$_nil_pnpm" -nt "$_nil_npm" ]; }; then
            _nil_kind=pnpm
        fi
        _nil_where="${_nil_rel:-the project root}"
        _nil_rc=0
        if [ "$_nil_kind" = npm ]; then
            _nil_src="${_nil_rel:+$_nil_rel/}node_modules/.package-lock.json"
            _nil_out="$_nil_dir/package-lock.json"
            if node -e 'const p=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); process.exit(p && p.workspaces ? 0 : 1)' "$_nil_pj" 2>/dev/null; then
                log "node: $_nil_where is an npm workspace root with no lock file; $_nil_src is not read (workspaces are not supported here), so the dependency relations and the workspace members' dependencies may be missing. Commit package-lock.json and scan again"
                mark_prep_failed npm-installed-lock
                continue
            fi
            _nil_msg=$(node "$_nil_js" npm "$_nil_pj" "$_nil_npm" "$_nil_out" 2>/dev/null) || _nil_rc=$?
        else
            _nil_src="${_nil_rel:+$_nil_rel/}node_modules/.pnpm/lock.yaml"
            _nil_out="$_nil_dir/pnpm-lock.yaml"
            _nil_msg=$(node "$_nil_js" pnpm "$_nil_pj" "$_nil_pnpm" 2>/dev/null) || _nil_rc=$?
        fi
        case "$_nil_rc" in
            0)
                if [ "$_nil_kind" = pnpm ] && ! cp "$_nil_pnpm" "$_nil_out" 2>/dev/null; then
                    rm -f "$_nil_out"
                    log "node: could not place a lock file in $_nil_where; $_nil_src is not read"
                    continue
                fi
                NODE_INSTALLED_LOCKS="${NODE_INSTALLED_LOCKS:+$NODE_INSTALLED_LOCKS
}$SRC/${_nil_out#./}"
                NODE_INSTALLED_LOCK_SOURCES="${NODE_INSTALLED_LOCK_SOURCES:+$NODE_INSTALLED_LOCK_SOURCES
}$_nil_src"
                [ -n "$_nil_rel" ] || NODE_INSTALLED_ROOT=$_nil_kind
                mark_prep_applied "$_nil_kind-installed-lock"
                log "node: no lock file in $_nil_where; reading the lock file $_nil_kind wrote at install ($_nil_src)" ;;
            3) log "node: $_nil_src does not list $(printf '%s' "$_nil_msg" | cut -c1-200) from package.json (installed before package.json changed); not read. Run $_nil_kind install again, or commit the lock file" ;;
            4) log "node: $_nil_src is the lock of a workspace; not read (workspaces are not supported here), so the workspace members' dependencies may be missing. Commit the lock file and scan again"
               mark_prep_failed "$_nil_kind-installed-lock" ;;
            5) log "node: could not place a lock file in $_nil_where; $_nil_src is not read" ;;
            *) log "node: $_nil_src could not be read; not used" ;;
        esac
    done < "$_nil_roots"
    rm -f "$_nil_roots" "$_nil_js"
fi
# --- end node installed lock ---

# --- node registry probe ---
# With no lock file at the root, cdxgen runs `npm install` itself in the
# project folder, which reads the project's own .npmrc. A registry that does not
# answer does not stop that install: npm asks for every dependency in turn,
# three times each (measured: 21 minutes through a proxy that never answers,
# and as long against a registry whose certificate is not trusted), and the
# result still lists nothing. So the registry npm reads from the project's
# configuration (npm_registry_url in the project folder; its login is never
# sent) is asked once first. When it does not answer, cdxgen's npm and pnpm
# installs run with --offline (NPM_INSTALL_ARGS, PNPM_INSTALL_ARGS): they
# resolve from the package manager's cache alone and end at once when it lacks
# a package, so what is listed is what node_modules or that cache holds (the
# CLI keeps npm's cache between scans: measured, a project scanned before
# resolved its 120 components this way). The cause is logged and recorded as
# the failed step npm-registry:tls-trust or npm-registry:network, taken off
# again after cdxgen when the offline install wrote a lock file, that is,
# resolved every dependency. The production set below is resolved offline too.
NODE_REGISTRY_DOWN=""
NODE_PROJECT_REGISTRY=""
if [ -f package.json ] && command -v node >/dev/null 2>&1; then
    _nrp_lock=""
    for _nrp_lf in package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock bun.lockb; do
        [ ! -f "$_nrp_lf" ] || _nrp_lock=1
    done
    if [ -z "$_nrp_lock" ]; then
        NODE_PROJECT_REGISTRY=$(npm_registry_url .)
        if ! registry_probe "$NODE_PROJECT_REGISTRY"; then
            NODE_REGISTRY_DOWN="${REGISTRY_PROBE_REASON:-network}"
            NPM_INSTALL_ARGS="${NPM_INSTALL_ARGS:+$NPM_INSTALL_ARGS }--offline"
            PNPM_INSTALL_ARGS="${PNPM_INSTALL_ARGS:+$PNPM_INSTALL_ARGS }--offline"
            export NPM_INSTALL_ARGS PNPM_INSTALL_ARGS
            log "node: no lock file, and the npm registry $REGISTRY_PROBE_HOST did not answer ($REGISTRY_PROBE_WHY); cdxgen's npm install runs offline instead of waiting for it, so only packages already in node_modules or in npm's cache can be listed. Commit a lock file, or let the scan reach the registry"
            mark_prep_failed "npm-registry:$NODE_REGISTRY_DOWN"
        fi
    fi
fi
# --- end node registry probe ---

# Node (npm) — cdxgen reads package.json's devDependencies and pulls the whole dev
# tree (jest/eslint/babel/prettier…) into the SBOM as if a deployed app shipped its
# build/test tooling. It is the npm analogue of the Android over-scan and inflates a
# 10-dependency app to ~470 components. cdxgen has no reliable prod-only mode here:
# --required-only drops the transitive graph (only ~8 direct deps survive). So we
# resolve the production dependency set OURSELVES — a lockfile-only npm resolve in a
# scratch copy (metadata only, no tarball downloads, source tree untouched) — and
# post-filter cdxgen's BOM to it near the end, mirroring the Android release-scope
# filter. BOMLENS_INCLUDE_DEV_DEPENDENCIES=1 (every ecosystem) and
# BOMLENS_NODE_FULL_GRAPH=1 (Node.js only) opt out (keep the dev+prod superset).
NODE_PROD_SET=""
if [ -f package.json ] && opted_out "${BOMLENS_INCLUDE_DEV_DEPENDENCIES:-}"; then
    log "node: development dependencies kept (BOMLENS_INCLUDE_DEV_DEPENDENCIES); the production filter is not applied"
elif [ -f package.json ] && opted_out "${BOMLENS_NODE_FULL_GRAPH:-}"; then
    log "node: full graph kept (BOMLENS_NODE_FULL_GRAPH); the production filter is not applied"
fi
# A workspace root with no package-lock.json (yarn, pnpm or bun workspaces):
# only the root package.json reaches the scratch resolve, so the members'
# production dependencies would be missing from the set and filtered out.
# Keep the full graph there.
_node_ws_nolock=""
if [ -f package.json ] && [ ! -f package-lock.json ] \
   && { [ -f pnpm-workspace.yaml ] || { command -v node >/dev/null 2>&1 \
        && node -e 'const p=JSON.parse(require("fs").readFileSync("package.json","utf8")); process.exit(p.workspaces ? 0 : 1)' 2>/dev/null; }; }; then
    _node_ws_nolock=1
    _node_ws_lock=""
    for _node_ws_lf in npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock bun.lockb; do
        [ -f "$_node_ws_lf" ] && { _node_ws_lock=$_node_ws_lf; break; }
    done
    if [ -n "$_node_ws_lock" ]; then
        log "node: workspace root with no package-lock.json; keeping the full graph from $_node_ws_lock (production filter not applied)"
    else
        log "node: workspace root with no lock file; dependency relations are not available and the production filter is not applied"
    fi
fi
if [ -f package.json ] && [ -z "$_node_ws_nolock" ] && ! opted_out "${BOMLENS_NODE_FULL_GRAPH:-}" \
   && ! opted_out "${BOMLENS_INCLUDE_DEV_DEPENDENCIES:-}" \
   && command -v npm >/dev/null 2>&1 && command -v node >/dev/null 2>&1; then
    log "node: resolving production dependency set"
    _npmtmp=$(mktemp -d)
    cp package.json "$_npmtmp/" 2>/dev/null
    # Copy a committed lockfile too so the prod resolve pins the same versions cdxgen sees.
    [ -f package-lock.json ] && cp package-lock.json "$_npmtmp/" 2>/dev/null
    # Without one (a yarn, pnpm or bun project), npm resolves package.json's
    # ranges to the newest releases while cdxgen reads the project's own lock,
    # so the versions differ and a version match would drop the production
    # packages themselves (measured: lodash 4.17.20 from yarn.lock, 4.17.21 from
    # npm, "kept 0 of 1"). The set is then compared by name only. An
    # npm-shrinkwrap.json alone counts the same: it is not copied, so npm's
    # versions would not be its versions. Name matching has known limits: a
    # dev tool sharing a name with a production package is kept, and a package
    # only an older locked version needs can be dropped.
    _node_by_name=""
    [ -f package-lock.json ] || _node_by_name=1
    _nodeset=$(mktemp)
    _npm_ok=""
    _npm_nolock=1
    for _npm_lf in package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock bun.lockb; do
        [ ! -f "$_npm_lf" ] || _npm_nolock=""
    done
    # With no lock file at all, the resolve below needs the registry for every
    # package (offline it retries for minutes, measured). Ask the registry npm
    # would use once first; one that does not answer skips the resolve. The
    # scratch copy has no .npmrc, so that is the registry configured outside
    # the project, asked again only when it is not the one the node registry
    # probe above asked. When that one did not answer, cdxgen's own install
    # runs offline, and so does this resolve (npm's cache only, no retries,
    # and not the retry loop below): it ends at once unless the cache holds
    # every package, as it does for a project scanned before.
    _npm_unreachable=""
    _npm_offline=""
    if [ -n "$_npm_nolock" ] && [ "$NODE_INSTALLED_ROOT" != npm ] && [ -n "$NODE_REGISTRY_DOWN" ]; then
        _npm_offline=" --offline"
    elif [ -n "$_npm_nolock" ] && [ "$NODE_INSTALLED_ROOT" != npm ]; then
        _npm_reg=$(npm_registry_url "$_npmtmp")
        if [ "$_npm_reg" != "$NODE_PROJECT_REGISTRY" ] && ! registry_probe "$_npm_reg"; then
            _npm_unreachable=1
            log "node: no lock file, and the npm registry $REGISTRY_PROBE_HOST did not answer ($REGISTRY_PROBE_WHY); dependency relations are not available and the production filter is not applied. Commit a lock file, or let the scan reach the registry"
            mark_prep_failed npm-production-set
        fi
    fi
    if [ -n "$_npm_unreachable" ]; then
        :
    elif [ "$NODE_INSTALLED_ROOT" = npm ] && [ -f "$_npmtmp/package-lock.json" ]; then
        # The lock npm wrote at install already marks each package dev or not, and
        # a re-resolve would ask the registry for the other platforms' optional
        # packages it lacks (measured: no answer offline). Read it as it is.
        mark_prep_applied npm-production-set
        _npm_ok=1
        log "node: production set read from the installed lock file (no npm resolve)"
    elif prep_step npm-production-set "$PREP_TIMEOUT_DEFAULT" sh -c "cd \"$_npmtmp\" && npm install$_npm_offline --omit=dev --package-lock-only --no-audit --no-fund --ignore-scripts" >/dev/null \
       && [ -f "$_npmtmp/package-lock.json" ]; then
        _npm_ok=1
    fi
    if [ -z "$_npm_ok" ] && [ -n "$_npm_offline" ]; then
        _npm_unreachable=1
        log "node: the production set is not resolved (the npm registry did not answer, and npm's cache does not hold every package); the production filter is not applied"
    fi
    # One dependency npm cannot fetch (a private git URL, a package missing from
    # the registry, a version that does not exist) fails the whole resolve, and
    # the SBOM then lists nothing. With no committed lock file, resolve again in
    # the scratch copy without that dependency, up to 5 times, hand cdxgen the
    # lock file that results (the source-tree guard removes it afterwards) and
    # name each dependency left out as a failed resolution step
    # (npm-excluded:NAME), so the result is graded partial and says which.
    # (yarn, pnpm, bun and npm-shrinkwrap projects are left to cdxgen: their lock
    # file already pins what npm cannot fetch here, and the production set above
    # is matched by name against it.)
    if [ -z "$_npm_ok" ] && [ -z "$_npm_unreachable" ] && [ -n "$_node_by_name" ] && [ -n "$_npm_nolock" ]; then
        _npmdrop=$(mktemp).js
        cat > "$_npmdrop" <<'NPMDROP_JS'
// Reads npm's error output and removes the direct dependency it names from
// package.json. Prints one line per removed name ("name", or "name<TAB>dev" when
// it was declared only in devDependencies); nothing when the error names none
// (then the resolve stops there).
const fs = require('fs');
const [pkgPath, errPath] = process.argv.slice(2);
let pkg, err;
try { pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')); err = fs.readFileSync(errPath, 'utf8'); } catch (e) { process.exit(0); }
const FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies'];
const NAME_RE = /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
const declared = new Map();
for (const f of FIELDS) for (const [n, spec] of Object.entries(pkg[f] || {})) declared.set(n, String(spec));
const found = new Set();
const add = raw => {
  let n = raw;
  try { n = decodeURIComponent(raw); } catch (e) { /* keep as is */ }
  if (declared.has(n) && NAME_RE.test(n)) found.add(n);
};
let m;
const re = [
  /No matching version found for (@?[^\s@]+(?:\/[^\s@]+)?)@/g,                 // ETARGET
  /GET https?:\/\/[^\s]+?\/(@?[^\s\/]+(?:(?:\/|%2[fF])[^\s\/]+)?) - Not found/g,   // E404
  /'(@?[^\s'@]+(?:\/[^\s'@]+)?)@[^']*' is not in this registry/g,              // E404
  /\b404 Not Found - GET https?:\/\/[^\s]+?\/(@?[^\s\/]+(?:(?:\/|%2[fF])[^\s\/]+)?)/g,
];
for (const r of re) while ((m = r.exec(err)) !== null) add(m[1]);
// A git dependency: npm names the repository, not the package. Both sides are
// reduced to host/owner/repo and compared whole, so a short repository name
// that appears elsewhere in the message does not match.
const HOSTS = { github: 'github.com', gitlab: 'gitlab.com', bitbucket: 'bitbucket.org', gist: 'gist.github.com' };
const gitKey = raw => {
  let u = String(raw).trim().toLowerCase().replace(/^git\+/, '').replace(/[.,;:'")\]]+$/, '');
  let host = '', path = '';
  let x;
  if ((x = /^(github|gitlab|bitbucket|gist):(.+)$/.exec(u))) { host = HOSTS[x[1]]; path = x[2]; }
  else if ((x = /^[a-z]+:\/\/(?:[^@\/]+@)?([^\/:]+)(?::\d+)?\/(.+)$/.exec(u))) { host = x[1]; path = x[2]; }
  else if ((x = /^(?:[^@\/\s]+@)?([^:\/\s]+):(?!\/)(.+)$/.exec(u))) { host = x[1]; path = x[2]; }
  else if (/^[\w.-]+\/[\w.-]+(#.*)?$/.test(u)) { host = 'github.com'; path = u; }
  else return '';
  path = path.replace(/[#?].*$/, '').replace(/\/+$/, '').replace(/\.git$/, '').replace(/^\/+/, '');
  return host && path ? host + '/' + path : '';
};
const isGit = s => /^(git\+|git:|ssh:|github:|gitlab:|bitbucket:|gist:)|\.git(#|$)|^[\w.-]+\/[\w.-]+(#.*)?$/.test(s) && !/^(https?:\/\/[^\s]*\.tgz|file:|link:|npm:|workspace:)/.test(s);
const errKeys = new Set();
for (const u of err.match(/(?:git\+)?[a-z][a-z0-9+.-]*:\/\/[^\s'"<>]+/gi) || []) errKeys.add(gitKey(u));
for (const u of err.match(/\b[\w.-]+@[\w.-]+:[\w.\/-]+/g) || []) errKeys.add(gitKey(u));
errKeys.delete('');
if (found.size === 0) {
  // EALLOWGIT or a failed clone: only a dependency whose own source is named.
  for (const [n, s] of declared) if (isGit(s) && NAME_RE.test(n) && errKeys.has(gitKey(s))) found.add(n);
}
if (found.size === 0) process.exit(0);
const lines = [];
for (const n of found) {
  const prod = ['dependencies', 'optionalDependencies'].some(f => pkg[f] && Object.prototype.hasOwnProperty.call(pkg[f], n));
  lines.push(prod ? n : n + '\tdev');
}
for (const f of FIELDS) if (pkg[f]) for (const n of found) delete pkg[f][n];
fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));
process.stdout.write(lines.join('\n') + '\n');
NPMDROP_JS
        _npm_dropped=""
        _npmerr=$(mktemp)
        _npmnames=$(mktemp)
        _npm_try=0
        _npm_any=""
        # One time budget for all the attempts (PREP_TIMEOUT_DEFAULT seconds),
        # each attempt getting what is left.
        _npm_t0=$(date +%s)
        while [ "$_npm_try" -lt 5 ]; do
            _npm_try=$((_npm_try + 1))
            _npm_left=$((PREP_TIMEOUT_DEFAULT - ($(date +%s) - _npm_t0)))
            if [ "$_npm_left" -lt 15 ]; then
                log "node: out of time for another npm resolve; stopping"
                break
            fi
            rm -f "$_npmtmp/package-lock.json"
            if run_supervised_timeout "$_npm_left" sh -c "cd \"$_npmtmp\" && npm install --package-lock-only --no-audit --no-fund --ignore-scripts" >/dev/null 2>"$_npmerr" \
               && [ -f "$_npmtmp/package-lock.json" ]; then
                _npm_ok=1
                break
            fi
            node "$_npmdrop" "$_npmtmp/package.json" "$_npmerr" > "$_npmnames" 2>/dev/null || : > "$_npmnames"
            [ -s "$_npmnames" ] || break
            while IFS="$(printf '\t')" read -r _npm_n _npm_dev; do
                [ -n "$_npm_n" ] || continue
                if [ -n "$_npm_dev" ]; then
                    log "node: npm could not resolve the development dependency $_npm_n; resolving again without it"
                else
                    _npm_dropped="${_npm_dropped:+$_npm_dropped }$_npm_n"
                    log "node: npm could not resolve $_npm_n; resolving again without it"
                fi
                _npm_any=1
            done < "$_npmnames"
        done
        if [ -n "$_npm_ok" ] && [ -n "${_npm_any:-}" ]; then
            cp "$_npmtmp/package-lock.json" "$_npmtmp/package-lock.full.json"
            _npm_pt=$PREP_TIMEOUT_DEFAULT
            [ "$_npm_pt" -le 300 ] || _npm_pt=300
            if prep_step npm-production-set "$_npm_pt" sh -c "cd \"$_npmtmp\" && npm install --omit=dev --package-lock-only --no-audit --no-fund --ignore-scripts" >/dev/null; then
                unmark_prep_failed npm-production-set
                cp "$_npmtmp/package-lock.full.json" package-lock.json 2>/dev/null \
                    || log "node: could not place the resolved lock file; cdxgen resolves on its own"
                # A development dependency that could not be fetched does not
                # ship, so it is logged above but is not a failed step.
                for _npm_n in $_npm_dropped; do mark_prep_failed "npm-excluded:$_npm_n"; done
                log "node: resolved without: ${_npm_dropped:-(development dependencies only)}"
            else
                _npm_ok=""
            fi
        elif [ -n "$_npm_ok" ]; then
            unmark_prep_failed npm-production-set   # the first failure did not repeat
        fi
        rm -f "$_npmdrop" "$_npmerr" "$_npmnames"
    fi
    if [ -n "$_npm_ok" ] && [ -f "$_npmtmp/package-lock.json" ]; then
        # Emit name@version for every non-dev node_modules entry in the resolved lockfile.
        node -e '
          const fs=require("fs");
          let lock; try { lock=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); } catch(e){ process.exit(0); }
          const pkgs=lock.packages||{}, out=[];
          for (const [k,v] of Object.entries(pkgs)) {
            if (!k.startsWith("node_modules/")) continue;
            if (v.dev===true || !v.version) continue;
            const name=k.replace(/^.*node_modules\//,"");
            out.push(process.argv[2]==="name" ? name : name+"@"+v.version);
          }
          const set=[...new Set(out)];
          process.stdout.write(set.join("\n")+(set.length?"\n":""));
        ' "$_npmtmp/package-lock.json" "${_node_by_name:+name}" > "$_nodeset" 2>/dev/null
    fi
    if [ -s "$_nodeset" ]; then
        NODE_PROD_SET="$_nodeset"
        log "node: production set = $(wc -l < "$_nodeset" | tr -d ' ') components${_node_by_name:+ (matched by name: no package-lock.json)}"
    else
        [ -n "$_npm_unreachable" ] || log "node: could not resolve production set; using full graph"
        rm -f "$_nodeset"
    fi
    rm -rf "$_npmtmp"
fi

# --- build the cdxgen argument list (shared across the per-image binary paths) ---
# Do NOT pass --project-name/--project-version. For npm cdxgen keeps the root purl
# (pkg:npm/<name>@<ver>) and rewires the dependency graph onto it, but for Maven and
# Gradle the override re-roots metadata.component to a generic pkg:application/<name>
# ref while the resolved-GAV root edges stay on the old pkg:maven/... ref. The new
# application root then carries an empty dependsOn, so every direct dependency is
# orphaned from the root and consumers reading the graph see them all as transitive.
# We don't need the flags for identity anyway: stamp-metadata.sh overwrites the root
# name/version post-hoc (and covers the syft fallback path), so dropping them lets
# cdxgen keep its ecosystem-correct, fully-linked root graph.
set -- -r --spec-version "$SPEC" -o "$OUT"
# CocoaPods: cdxgen's cataloger shells out to the `pod` CLI, which the swift image does
# not bundle. With a Podfile present it does not just skip — it throws
# (TypeError on an undefined `pod` stdout) and aborts the whole scan. Exclude the type so
# cdxgen resolves SPM only; BomLens fills CocoaPods from Podfile.lock via syft in
# post-processing (identify-cocoapods.sh).
if find . -name Podfile -type f 2>/dev/null | grep -q .; then
    set -- "$@" --exclude-type cocoapods
fi
# conda: cdxgen has no conda cataloger and does not know environment.yml at
# all (confirmed: neither `--type conda` against the file nor against a
# synthesized conda-meta/ install directory produces anything -- this image
# has no conda/mamba binary for it to shell out to). Left alone, cdxgen's
# python auto-detection reads whatever OTHER python manifest happens to sit
# in the same tree (setup.py, requirements.txt, ...) instead, which can be
# actively wrong rather than merely incomplete: measured on a real project,
# an unpinned setup.py install_requires resolved to that day's PyPI latest,
# with zero overlap against what environment.yml actually pins (see
# identify-conda.py's own header for the full account). Parse environment.yml
# here, before cdxgen runs, and only silence cdxgen's python cataloger when
# our own parse actually produced something to use instead -- a parse that
# comes back empty (no environment.yml, or one that does not match the shape
# identify-conda.py knows) leaves cdxgen's python step running exactly as
# before, since an inaccurate python-derived SBOM still beats an empty one.
# The CLI and the execution plan mount identify-conda.py at /tmp; the web UI
# copies it beside this script, since this container does not share its /tmp,
# and sets BOMLENS_CONDA_READER to that path.
CONDA_READER="${BOMLENS_CONDA_READER:-/tmp/identify-conda.py}"
CONDA_ENV_FILE=""
[ -f "environment.yml" ] && CONDA_ENV_FILE="environment.yml"
[ -z "$CONDA_ENV_FILE" ] && [ -f "environment.yaml" ] && CONDA_ENV_FILE="environment.yaml"
if [ -n "$CONDA_ENV_FILE" ] && command -v python3 >/dev/null 2>&1; then
    CONDA_SBOM="${OUT%_bom.json}_conda.cdx.json"
    # Written at the version cdxgen is asked for below.
    if [ ! -f "$CONDA_READER" ]; then
        log "conda: $CONDA_ENV_FILE present, but identify-conda.py was not handed to this container; leaving cdxgen's python cataloger as-is"
    elif CYCLONEDX_SPEC_VERSION="$SPEC" python3 "$CONDA_READER" "$SRC" "$CONDA_SBOM" "${PROJECT_VERSION:-unknown}"; then
        CONDA_N=$(node -e '
            try { const d = require(process.argv[1]); process.stdout.write(String((d.components||[]).length)); }
            catch (e) { process.stdout.write("0"); }
        ' "$CONDA_SBOM" 2>/dev/null || echo 0)
        if [ "${CONDA_N:-0}" -gt 0 ]; then
            log "conda: $CONDA_ENV_FILE parsed ($CONDA_N components); excluding cdxgen's python cataloger"
            set -- "$@" --exclude-type python
        else
            log "conda: $CONDA_ENV_FILE present but not parsed; leaving cdxgen's python cataloger as-is"
        fi
    fi
fi
# The installed Python environment stands in for the python cataloger (see
# the installed python environment section above).
if [ -n "$PY_VENV_USED" ]; then
    log "python: cdxgen's python cataloger left out; the installed environment $PY_VENV_DIR/ is read instead"
    set -- "$@" --exclude-type python
fi
# Installed Python environments (see python_venv_exclude_find above).
python_venv_exclude_find
for _d in $PY_VENV_EXCLUDE; do set -- "$@" --exclude "$_d/**"; done
[ -z "$PY_VENV_EXCLUDE" ] || log "python: the installed environment folder(s) $PY_VENV_EXCLUDE left out of cdxgen's search"
# Non-shipped trees: leave out manifests under test, fixture, example,
# benchmark and demo folders, the GitHub Actions workflows and the Gradle
# wrapper -- none of it ships with the product. NON_SHIPPED_DIRS/EXCLUDE_NON_SHIPPED are defined
# near the top of this file (ahead of every ecosystem block, including the
# lock-evidence checks that also read them); this is just where they get
# turned into cdxgen's own --exclude flags.
if [ -n "$EXCLUDE_NON_SHIPPED" ]; then
    for _d in $NON_SHIPPED_DIRS; do set -- "$@" --exclude "**/$_d/**"; done
    for _d in $NON_SHIPPED_PATHS; do set -- "$@" --exclude "**/$_d/**"; done
    for _d in $NON_SHIPPED_FILE_GLOBS; do set -- "$@" --exclude "**/$_d"; done
fi
# The build tool not chosen (BOMLENS_BUILD_TOOL, root with pom.xml and build.gradle).
set -f
for _d in $BUILD_TOOL_EXCLUDE; do set -- "$@" --exclude "$_d"; done
set +f
set -- "$@" "$SRC"

# PHP (Composer) / .NET - cdxgen resolves both directly with no pre-resolve step,
# and neither leaves any signal telling a real resolve apart from a degraded
# one. The only positive lock evidence available for them is a committed
# lockfile, checked the same way as Swift's Package.resolved check above (both
# use _lock_evidence_found, defined near the top of this file): a recursive,
# pruned existence check, not a command that can fail. Recursive, not
# root-only: a PHP monorepo (e.g. one lockfile per component under src/, no
# lockfile at the root) still has cdxgen's `-r` scan resolving everything from
# those nested lockfiles (measured), so a root-only check would call a
# fully-resolved monorepo unknown for no reason.
_lock_evidence_found composer.lock && mark_prep_applied composer-lock-committed
_lock_evidence_found packages.lock.json && mark_prep_applied dotnet-lock-committed

# --- correct the BSD license-name aliases cdxgen resolves against ---
# cdxgen turns a license NAME into an SPDX id through two data files, and up to
# cdxgen 12.8.2 both handed the generic BSD names to 0BSD: data/lic-mapping.json
# listed "BSD", "BSD License", "BSD-like", "new BSD" and "new BSD License" under
# its 0BSD entry, and data/license-aliases.json repeated them as lookup keys
# ("bsd", "bsdlicense", "bsdlike", "newbsd", "bsdpublicdomain"). PyPI files every
# BSD variant under the single classifier "License :: OSI Approved :: BSD
# License" and Maven poms carry names like "New BSD License", so BSD-3-Clause
# components came out as 0BSD — a license with no conditions at all, standing in
# for one that requires the copyright notice and the license text to be shipped.
# A notice built from that is missing an obligation the component carries.
#
# Both files are read from disk when cdxgen runs, so correcting them first covers
# every ecosystem that resolves a license by name. It is also the only place the
# correction can be made: once the SBOM is written the name is gone and only the
# id 0BSD remains, which post-processing cannot tell apart from a component that
# really is 0BSD (tslib, liblzma). That is why normalize-sbom.sh still leaves a
# valid upstream id alone.
#
# "new BSD" moves to BSD-3-Clause, which is what the name means, in the exact
# spelling each file matches on. "BSD", "BSD License" and "BSD-like" are dropped
# without a new home: the clause count cannot be known from those strings, and
# asserting one is the mistake being corrected here. An unmatched name passes
# through as free text, so it reaches the SBOM as a license name rather than as a
# wrong id, and generate-notice.sh marks it as unverified.
#
# Best-effort and idempotent: a missing, read-only or already-corrected file is a
# no-op. cdxgen 12.8.3 ships the same correction, and running this against those
# tables leaves both files byte-identical, so it stays in place for the images
# that are still pinned to an earlier release (CDXGEN_ALLINONE in
# source-detect.sh) and for a caller that points CDXGEN_TAG at one.
fix_lic_mapping() {
    command -v node >/dev/null 2>&1 || return 0
    _lic_dir=""
    for _c in /opt/cdxgen/data /opt/bin/data \
              /usr/local/lib/node_modules/@cdxgen/cdxgen/data \
              /usr/local/lib/node_modules/@cyclonedx/cdxgen/data; do
        [ -f "$_c/lic-mapping.json" ] && { _lic_dir="$_c"; break; }
    done
    if [ -z "$_lic_dir" ]; then
        _f=$(find /opt /usr/local/lib -maxdepth 8 -name lic-mapping.json -type f 2>/dev/null | head -1)
        [ -n "$_f" ] && _lic_dir=$(dirname "$_f")
    fi
    if [ -z "$_lic_dir" ]; then
        log "lic-mapping: not found in image; BSD names left as shipped"
        return 0
    fi
    # The images ship these read-only (444); we run as root, so take write
    # permission explicitly rather than relying on root overriding the mode.
    chmod u+w "$_lic_dir/lic-mapping.json" "$_lic_dir/license-aliases.json" 2>/dev/null
    _fix="$(mktemp).js"
    cat > "$_fix" <<'FIX_LIC_JS'
const fs = require("fs");
const dir = process.argv[2];
const dropped = [];

const read = f => {
  try { return JSON.parse(fs.readFileSync(dir + "/" + f, "utf8")); } catch (e) { return null; }
};
const write = (f, data) => fs.writeFileSync(dir + "/" + f, JSON.stringify(data, null, 2));
const isNewBsd = s => /^new[^a-z0-9]*bsd([^a-z0-9]*license)?$/i.test(s);

// lic-mapping.json: [{ exp: "0BSD", names: [...] }, ...]
const map = read("lic-mapping.json");
if (Array.isArray(map)) {
  const entry = exp => map.find(e => e && e.exp === exp && Array.isArray(e.names));
  const zero = entry("0BSD");
  const three = entry("BSD-3-Clause");
  if (zero) {
    const isZeroClause = n => /zero[\s-]*clause/i.test(n) || /^0BSD$/i.test(n);
    const gone = zero.names.filter(n => !isZeroClause(n));
    if (gone.length) {
      zero.names = zero.names.filter(isZeroClause);
      // cdxgen matches these names case-sensitively, so keep the exact spelling.
      if (three) {
        for (const n of gone) {
          if (isNewBsd(n) && !three.names.includes(n)) three.names.push(n);
        }
      }
      write("lic-mapping.json", map);
      dropped.push(...gone);
    }
  }
}

// license-aliases.json: { "<normalised name>": "<SPDX id>" }. Keys are lowercase
// and stripped of punctuation, so "BSD License" is looked up as "bsdlicense".
const aliases = read("license-aliases.json");
if (aliases && typeof aliases === "object" && !Array.isArray(aliases)) {
  const isZeroClause = k => /zeroclause/.test(k) || k === "0bsd" || k === "bsdzero";
  let touched = false;
  for (const [key, value] of Object.entries(aliases)) {
    if (value !== "0BSD" || isZeroClause(key)) continue;
    if (isNewBsd(key)) aliases[key] = "BSD-3-Clause";
    else delete aliases[key];
    dropped.push(key);
    touched = true;
  }
  if (touched) write("license-aliases.json", aliases);
}

if (!dropped.length) process.exit(0);            // already corrected upstream
process.stderr.write("[build-prep] lic-mapping: 0BSD no longer claims " +
  [...new Set(dropped)].map(d => JSON.stringify(d)).join(", ") + "\n");
FIX_LIC_JS
    node "$_fix" "$_lic_dir" || log "lic-mapping: correction skipped (non-fatal)"
    rm -f "$_fix"
}
fix_lic_mapping

# The licence lookup probe (defined ahead of the Python section, which probes
# the package index with the same function).
license_lookup_probe

# A Swift tree (Package.swift, a committed Package.resolved or an Xcode project):
# cdxgen resolves it with `swift package`, which clones every dependency, and a
# clone that waits for a login or a server that does not answer used to hold the
# scan with no output. Git is told not to ask (GIT_TERMINAL_PROMPT=0) and the run
# gets the same time limit as the other resolver steps (BOMLENS_PREP_TIMEOUT).
CDXGEN_SWIFT_TREE=""
if [ -n "$(find . \( -name .git -o -name node_modules -o -name Pods -o -name vendor -o -name .build \) -prune -o \
        \( -name Package.swift -o -name Package.resolved -o -name '*.xcodeproj' \) -print 2>/dev/null | head -n 1)" ]; then
    CDXGEN_SWIFT_TREE=1
    GIT_TERMINAL_PROMPT="${GIT_TERMINAL_PROMPT:-0}"; export GIT_TERMINAL_PROMPT
fi
# A registry that answered the probe can still stop answering. cdxgen bounds
# each request (CDXGEN_HTTP_TIMEOUT_MS, 15 s by default, and its cdxrs helper
# 120 s per request, 600 s per batch of 250) and retries each failure three
# times, but has no limit for the lookup as a whole, so a registry that accepts
# connections and then stalls costs minutes per package batch: about N/16 x 60 s
# on the JavaScript path alone. The lookup cannot be timed apart from the rest
# of the cdxgen run, so while it is on the run gets a limit sized well above a
# long legitimate run (BOMLENS_LICENSE_FETCH_TIMEOUT, 1800 s, the same budget as
# a first Gradle resolve; 0 turns it off). When it runs out, cdxgen runs again
# with the lookup off rather than the scan failing: a slow scan that ends with
# the lock file's licences beats one that does not end. A Swift tree keeps its
# own, shorter limit.
LICENSE_FETCH_TIMEOUT="${BOMLENS_LICENSE_FETCH_TIMEOUT:-1800}"
case "$LICENSE_FETCH_TIMEOUT" in ""|*[!0-9]*) LICENSE_FETCH_TIMEOUT=1800 ;; esac
CDXGEN_HTTP_TIMEOUT_MS="${CDXGEN_HTTP_TIMEOUT_MS:-15000}"; export CDXGEN_HTTP_TIMEOUT_MS
CDXGEN_LOOKUP_LIMITED=""
run_cdxgen() {
    CDXGEN_LOOKUP_LIMITED=""
    if [ -n "$CDXGEN_SWIFT_TREE" ]; then
        run_supervised_timeout "$PREP_TIMEOUT_DEFAULT" "$@"
    elif [ "$LICENSE_FETCH_TIMEOUT" -gt 0 ] && { [ "${FETCH_LICENSE:-}" = "true" ] || [ "${FETCH_LICENSE:-}" = "1" ]; }; then
        CDXGEN_LOOKUP_LIMITED=1
        run_supervised_timeout "$LICENSE_FETCH_TIMEOUT" "$@"
    else
        run_supervised "$@"
    fi
}

# --- locate cdxgen (path differs per image) and generate the SBOM ---
if command -v cdxgen >/dev/null 2>&1; then
    CDXGEN_WHERE="PATH"; set -- cdxgen "$@"
elif [ -f /opt/cdxgen/bin/cdxgen.js ]; then
    CDXGEN_WHERE="/opt/cdxgen/bin/cdxgen.js"; set -- node /opt/cdxgen/bin/cdxgen.js "$@"
elif [ -f /opt/bin/cdxgen ]; then
    CDXGEN_WHERE="/opt/bin/cdxgen"; set -- /opt/bin/cdxgen "$@"
else
    echo "[build-prep] ERROR: cdxgen not found in image" >&2
    exit 1
fi
log "cdxgen ($CDXGEN_WHERE)"
# cdxgen records in this file each step it replaced with a weaker one (read
# after the run, for the Maven fallback).
if [ -z "${CDXGEN_INTROSPECT_LEDGER:-}" ]; then
    CDXGEN_INTROSPECT_LEDGER=$(mktemp); export CDXGEN_INTROSPECT_LEDGER
fi
# The R8 build after cdxgen (BOMLENS_ANDROID_R8, below) reuses the Gradle
# daemon too: cdxgen leaves it running (GRADLE_STOP_DAEMON=false, unless the
# caller set GRADLE_STOP_DAEMON), and it is stopped after that build.
_gd_keep_for_r8=""
# Not when cdxgen runs the image's Gradle beside a wrapper (its daemon was
# stopped after the Gradle steps above), since it would leave its own.
if [ -n "$GRADLE_DAEMON_CMD" ] && [ -z "${GRADLE_STOP_DAEMON+x}" ] && [ -n "${ANDROID_RELEASE_SET:-}" ] \
   && [ -n "${ANDROID_RELEASE_PAIRS:-}" ] && [ -n "${ANDROID_RELEASE_FILES:-}" ] && opted_out "${BOMLENS_ANDROID_R8:-}" \
   && { [ "${CDXGEN_JVM_TOOL_PINNED:-}" != true ] || [ "$GRADLEW" = gradle ]; }; then
    GRADLE_STOP_DAEMON=false; export GRADLE_STOP_DAEMON
    _gd_keep_for_r8=1
fi
run_cdxgen "$@"
rc=$?
if [ "$rc" -eq 124 ] && [ -n "$CDXGEN_LOOKUP_LIMITED" ]; then
    log "license-fetch: cdxgen had not finished after ${LICENSE_FETCH_TIMEOUT}s with the registry license lookup on; running it again with FETCH_LICENSE=false (raise BOMLENS_LICENSE_FETCH_TIMEOUT to wait longer)"
    FETCH_LICENSE=false
    export FETCH_LICENSE
    mark_prep_failed license-fetch
    rm -f "$OUT"
    run_cdxgen "$@"
    rc=$?
elif [ "$rc" -eq 124 ]; then
    log "cdxgen: stopped after ${PREP_TIMEOUT_DEFAULT}s on a Swift tree (a dependency clone that does not finish is the usual cause); raise BOMLENS_PREP_TIMEOUT to wait longer"
fi
# cdxgen stops the daemon after its Gradle run; one it left (a run that did
# not reach that point) is stopped here.
[ -n "$_gd_keep_for_r8" ] || gradle_daemon_stop
# --- maven manifest fallback ---
# The Maven dependency tree failed and cdxgen read pom.xml itself, which lists
# only the direct dependencies. This covers a pom.xml in any folder, where the
# Maven checks above read the one at the root.
if grep -q 'jvm\.maven\.manifest-fallback' "${CDXGEN_INTROSPECT_LEDGER:-/dev/null}" 2>/dev/null; then
    log "maven: [WARN] the dependency tree could not be built for at least one pom.xml; only the dependencies written there are listed"
    mark_prep_failed maven-dependency-tree
fi
# --- end maven manifest fallback ---
# --- maven declared links ---
# When Maven could not read the project (a parent POM it cannot find, for
# one), cdxgen lists the dependencies written in the root pom.xml with no link
# from the project root. Those components are linked from the root here, so
# they read as direct dependencies. Only when the root is a Maven component
# that depends on nothing, and only components read from the root pom.xml that
# nothing else links to. Their own dependencies stay unknown (no entry added).
if [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && [ -f pom.xml ] && command -v node >/dev/null 2>&1; then
    _mdl_n=$(node - "$OUT" "$SRC" <<'MAVEN_DECLARED_JS'
const fs = require('fs');
const path = require('path');
const [outPath, src] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(outPath, 'utf8')); } catch (e) { process.exit(0); }
const rootRef = bom.metadata && bom.metadata.component && bom.metadata.component['bom-ref'];
if (!rootRef || !/^pkg:maven\//.test(rootRef) || !Array.isArray(bom.components)) process.exit(0);
bom.dependencies = Array.isArray(bom.dependencies) ? bom.dependencies : [];
let root = bom.dependencies.find(d => d.ref === rootRef);
if (root && Array.isArray(root.dependsOn) && root.dependsOn.length > 0) process.exit(0);
const linked = new Set();
for (const d of bom.dependencies) for (const r of d.dependsOn || []) linked.add(r);
const rel = f => { const p = path.isAbsolute(f) ? path.relative(src, f) : path.normalize(f); return p.replace(/^\.\//, ''); };
const fromRootPom = c => {
  const files = (c.properties || []).filter(p => p.name === 'internal:SrcFile' || p.name === 'SrcFile').map(p => String(p.value));
  for (const i of [].concat((c.evidence || {}).identity || [])) {
    for (const m of [].concat((i && i.methods) || [])) if (m && m.technique === 'manifest-analysis' && m.value) files.push(String(m.value));
  }
  return files.some(f => rel(f) === 'pom.xml');
};
const add = bom.components
  .filter(c => /^pkg:maven\//.test(c.purl || '') && c['bom-ref'] && c['bom-ref'] !== rootRef && !linked.has(c['bom-ref']) && fromRootPom(c))
  .map(c => c['bom-ref']);
if (!add.length) process.exit(0);
if (!root) { root = { ref: rootRef, dependsOn: [] }; bom.dependencies.push(root); }
root.dependsOn = [...new Set(add)].sort();
fs.writeFileSync(outPath + '.maven-declared.tmp', JSON.stringify(bom, null, 2));
fs.renameSync(outPath + '.maven-declared.tmp', outPath);
process.stdout.write(String(root.dependsOn.length));
MAVEN_DECLARED_JS
) || _mdl_n=""
    rm -f "$OUT.maven-declared.tmp"
    [ -z "$_mdl_n" ] || log "maven: linked the $_mdl_n dependencies written in pom.xml to the project root, which had none"
fi
# --- end maven declared links ---
# The node registry probe found the registry down and cdxgen's install ran
# offline. A lock file at the root now (there was none) means that install
# resolved every dependency from the cache, so the registry was not needed.
# Recorded as npm-offline-cache: the versions are the newest ones the cache
# holds, not necessarily the newest releases, and the CLI and the web UI say so.
if [ -n "$NODE_REGISTRY_DOWN" ] && { [ -f package-lock.json ] || [ -f pnpm-lock.yaml ]; }; then
    unmark_prep_failed "npm-registry:$NODE_REGISTRY_DOWN"
    mark_prep_applied npm-offline-cache
    log "node: cdxgen's offline npm install resolved every dependency from npm's cache; the versions are the newest cached ones that package.json allows"
fi

# The installed Python environment read above: its packages and their graph
# are added to cdxgen's SBOM, linked from the project root, with the folder and
# the reason recorded on the SBOM.
if [ -n "$PY_VENV_USED" ]; then
    if [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ]; then
        if _pvm_n="$(python3 -I "$PY_VENV_READER" merge "$OUT" "$PY_VENV_SBOM" "$PY_VENV_DIR" "$PY_VENV_REASON")"; then
            log "python: $_pvm_n package(s) from the installed environment $PY_VENV_DIR/ added to the SBOM"
        else
            log "python: the installed environment could not be added to the SBOM (non-fatal)"
        fi
    else
        log "python: cdxgen wrote no SBOM (rc=${rc:-1}); the installed environment $PY_VENV_DIR/ is not added"
    fi
    rm -rf "$(dirname "$PY_VENV_SBOM")"
    rm -f "$OUT.venv.tmp"
fi

# Poetry with no lock file, second half. With pyproject.toml present cdxgen
# takes the Poetry route (`poetry install`, which this image lacks) and never
# reads the requirements.txt written above for the dependency tree: the pins
# came through as components, with no link from the project root and none of
# their own dependencies. cdxgen reads a requirements.txt on its own fully
# (root link and dependencies), so it is run once more on a scratch folder
# holding only that file, and its dependency graph is added to the SBOM:
# components it found that the SBOM lacks, their dependencies, and the root's
# links to the pins. The source tree is not touched. Recorded as poetry-graph;
# when that run fails or finds nothing (no network, for one) the SBOM stays as
# the first run left it and poetry-graph is recorded as failed, so the graph is
# not declared complete. Not when conda took over the python cataloger above.
if [ -n "${POETRY_REQUIREMENTS_WRITTEN:-}" ] && [ "${CONDA_N:-0}" -eq 0 ] 2>/dev/null && [ -z "$PY_VENV_USED" ] \
   && [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] \
   && [ -f requirements.txt ] && command -v node >/dev/null 2>&1; then
    mark_prep_applied poetry-graph
    _pg_ok=""
    _pg_dir=$(mktemp -d 2>/dev/null) || _pg_dir=""
    if [ -z "$_pg_dir" ] || ! mkdir -p "$_pg_dir/project" || ! cp requirements.txt "$_pg_dir/project/"; then
        log "poetry: dependency graph not resolved (could not prepare a scratch folder)"
    else
        if command -v cdxgen >/dev/null 2>&1; then _pg_cmd="cdxgen"
        elif [ -f /opt/cdxgen/bin/cdxgen.js ]; then _pg_cmd="node /opt/cdxgen/bin/cdxgen.js"
        else _pg_cmd="/opt/bin/cdxgen"
        fi
        log "poetry: resolving the dependency graph of the exact pins (cdxgen on requirements.txt alone)"
        # shellcheck disable=SC2086  # _pg_cmd is a command and its script path
        run_supervised_timeout "$PREP_TIMEOUT_DEFAULT" $_pg_cmd -r -t python --spec-version "$SPEC" \
            -o "$_pg_dir/graph.json" "$_pg_dir/project" > "$_pg_dir/log" 2>&1
        _pg_rc=$?
        if [ "$_pg_rc" -eq 0 ] && [ -s "$_pg_dir/graph.json" ]; then
            node - "$OUT" "$_pg_dir/graph.json" "$(basename "$_pg_dir")" <<'POETRY_GRAPH_JS'
const fs = require("fs");
const [outPath, graphPath, scratchName] = process.argv.slice(2);
let main, graph;
try { main = JSON.parse(fs.readFileSync(outPath, "utf8")); }
catch (e) { process.stderr.write("[build-prep] poetry: could not read the SBOM: " + e.message + "\n"); process.exit(1); }
try { graph = JSON.parse(fs.readFileSync(graphPath, "utf8")); }
catch (e) { process.stderr.write("[build-prep] poetry: could not read the second run's SBOM: " + e.message + "\n"); process.exit(1); }
const mainRoot = main.metadata && main.metadata.component && main.metadata.component["bom-ref"];
const graphRoot = graph.metadata && graph.metadata.component && graph.metadata.component["bom-ref"];
const rootEntry = (graph.dependencies || []).find(d => d.ref === graphRoot);
const graphRefs = new Set((graph.components || []).map(c => c["bom-ref"]).filter(Boolean));
const rootLinks = (rootEntry ? (rootEntry.dependsOn || []) : []).filter(r => graphRefs.has(r));
if (!mainRoot || !rootLinks.length) {
  process.stderr.write("[build-prep] poetry: the second run found no dependency graph; SBOM left as it was\n");
  process.exit(2);
}
// File locations name the scratch copy of requirements.txt, written absolute
// or relative; the file sits at the top of the source tree, which is what
// the first run writes too.
const scratchPath = new RegExp("[^\"]*" + scratchName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "/project/", "g");
const clean = c => JSON.parse(JSON.stringify(c).replace(scratchPath, ""));
// bom-refs anywhere in the SBOM, nested components included.
const have = new Set();
const walk = list => { for (const c of list || []) { if (c["bom-ref"]) have.add(c["bom-ref"]); walk(c.components); } };
main.components = main.components || [];
walk(main.components);
let added = 0;
for (const c of graph.components || []) {
  if (!c["bom-ref"] || have.has(c["bom-ref"])) continue;
  main.components.push(clean(c));
  have.add(c["bom-ref"]);
  added++;
}
main.dependencies = main.dependencies || [];
const byRef = new Map(main.dependencies.map(d => [d.ref, d]));
let edges = 0;
const link = (ref, targets) => {
  targets = targets.filter(t => have.has(t));
  let d = byRef.get(ref);
  if (!d) { d = { ref, dependsOn: [] }; main.dependencies.push(d); byRef.set(ref, d); }
  const before = (d.dependsOn || []).length;
  d.dependsOn = [...new Set([...(d.dependsOn || []), ...targets])].sort();
  edges += d.dependsOn.length - before;
};
for (const d of graph.dependencies || []) {
  if (d.ref === graphRoot || !have.has(d.ref)) continue;
  link(d.ref, d.dependsOn || []);
}
link(mainRoot, rootLinks);
// Written next to the SBOM and moved over it, so a failed write cannot leave
// it cut short.
try {
  fs.writeFileSync(outPath + ".poetry-graph.tmp", JSON.stringify(main, null, 2));
  fs.renameSync(outPath + ".poetry-graph.tmp", outPath);
} catch (e) {
  process.stderr.write("[build-prep] poetry: could not write the SBOM: " + e.message + "\n");
  process.exit(1);
}
process.stderr.write("[build-prep] poetry: dependency graph added (" + added + " component(s), " + edges + " new edge(s))\n");
POETRY_GRAPH_JS
            [ $? -eq 0 ] && _pg_ok=1
            rm -f "$OUT.poetry-graph.tmp"
        else
            log "poetry: dependency graph not resolved (cdxgen on requirements.txt exited $_pg_rc); the pins stay without their dependencies"
        fi
        # Why the second run gave nothing (offline, cdxgen exits 0 with an
        # empty graph): the end of its own log.
        [ -n "$_pg_ok" ] || tail -5 "$_pg_dir/log" 2>/dev/null | sed 's/^/[build-prep]   /' >&2
    fi
    [ -n "$_pg_ok" ] || mark_prep_failed poetry-graph
    [ -z "$_pg_dir" ] || rm -rf "$_pg_dir"
    _pg_dir=""
fi

# cdxgen's pyproject.toml route reads its own virtual environment when it
# cannot install the project, and writes a package it could not name there
# as pkg:pypi/unknown@latest, linked from the root. It is no package of the
# project: a real one has a version. Dropped with every link to it, after the
# Poetry graph above so that cannot bring it back, and the count kept on the
# SBOM (bomlens:unnamed-packages-dropped) so the result manifest says that
# something cdxgen saw could not be named.
if [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1 \
   && grep -q '"pkg:pypi/unknown@latest"' "$OUT" 2>/dev/null; then
    node - "$OUT" <<'PYPI_UNKNOWN_JS' || log "python: could not drop pkg:pypi/unknown@latest (non-fatal)"
const fs = require("fs");
const p = process.argv[2];
const bom = JSON.parse(fs.readFileSync(p, "utf8"));
const ref = "pkg:pypi/unknown@latest";
const root = (bom.metadata && bom.metadata.component) || {};
// A project cdxgen itself could only call that is left alone.
if (root.purl === ref || root["bom-ref"] === ref) process.exit(0);
const gone = new Set([ref]);
let dropped = 0;
const keep = list => (list || []).filter(c => {
  if (c.purl === ref || c["bom-ref"] === ref) {
    if (c["bom-ref"]) gone.add(c["bom-ref"]);
    dropped++;
    return false;
  }
  if (c.components) c.components = keep(c.components);
  return true;
});
bom.components = keep(bom.components);
let links = 0;
bom.dependencies = (bom.dependencies || []).filter(d => !gone.has(d.ref) || (links++, false))
  .map(d => {
    const on = (d.dependsOn || []).filter(x => !gone.has(x));
    links += (d.dependsOn || []).length - on.length;
    return { ...d, dependsOn: on };
  });
if (dropped === 0 && links === 0) process.exit(0);
if (dropped > 0) {
  bom.metadata = bom.metadata || {};
  bom.metadata.properties = (bom.metadata.properties || []).filter(x => x.name !== "bomlens:unnamed-packages-dropped");
  bom.metadata.properties.push({ name: "bomlens:unnamed-packages-dropped", value: String(dropped) });
}
fs.writeFileSync(p + ".unknown.tmp", JSON.stringify(bom, null, 2));
fs.renameSync(p + ".unknown.tmp", p);
process.stderr.write("[build-prep] python: dropped pkg:pypi/unknown@latest (" + dropped + " component(s), " + links + " link(s)), a package cdxgen could not name in its own environment\n");
PYPI_UNKNOWN_JS
    rm -f "$OUT.unknown.tmp"
fi

# Rust licenses. cdxgen reads only Cargo.lock for a Rust project, and a lock file
# carries no license, so nearly every crate came through without one. `cargo
# metadata` downloads the crates and reports each one's declared license, so the
# gap is filled from that: a component with no license takes the license its crate
# declares in its own Cargo.toml (a workspace member or path crate included, whose
# manifest is local). A license the SBOM already has is never replaced, a crate
# that declares none stays empty, and every value set is stamped
# bomlens:licenseSource. Cargo's older "MIT/Apache-2.0" spelling is written as an
# SPDX expression, and a value that is not one (or names an id that is not on the
# SPDX list) is kept as a plain license name. With no route to the registry `cargo
# metadata` fails: the step is recorded as failed on the SBOM below, and the
# licenses stay as cdxgen left them. It runs before that recording so a failure
# reaches the SBOM. FETCH_LICENSE=false (the switch that turns off network license
# lookups, also set by --byte-stable) skips it; so does BOMLENS_NO_CARGO_LICENSE=1
# (or true). Unlike the workspace-member filter further down, which uses
# --no-deps --offline to avoid it, this needs the crates' sources, so it costs a
# download (about 8 seconds for 150 crates).
if opted_out "${BOMLENS_NO_CARGO_LICENSE:-}"; then
    log "cargo: license pass off (BOMLENS_NO_CARGO_LICENSE)"
elif [ "${FETCH_LICENSE:-true}" = "false" ]; then
    log "cargo: license pass off (FETCH_LICENSE=false)"
elif [ "${rc:-1}" -eq 0 ] && [ -f Cargo.toml ] && [ -f "$OUT" ] \
     && command -v node >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1 \
     && grep -q '"pkg:cargo/' "$OUT" 2>/dev/null; then
    log "cargo: reading the licenses crates declare (cargo metadata)"
    _clmeta=$(mktemp)
    if prep_step cargo-license-metadata "$PREP_TIMEOUT_DEFAULT" sh -c 'cargo metadata --format-version 1 > "$1"' _ "$_clmeta" \
       && [ -s "$_clmeta" ]; then
        _clspdx=""
        for _c in /opt/cdxgen/data /opt/bin/data \
                  /usr/local/lib/node_modules/@cdxgen/cdxgen/data \
                  /usr/local/lib/node_modules/@cyclonedx/cdxgen/data; do
            [ -f "$_c/spdx-licenses.json" ] && { _clspdx="$_c/spdx-licenses.json"; break; }
        done
        _cljs=$(mktemp)
        cat > "$_cljs" <<'CARGO_LIC'
const fs = require('fs');
const [bomPath, metaPath] = process.argv.slice(2);
let bom, meta;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
try { meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components) || !Array.isArray(meta.packages)) process.exit(0);

// The SPDX ids (and exceptions) cdxgen ships. Without the list nothing can be
// vouched for as an id, so every value is kept as a plain license name.
let known = new Set();
try {
  const list = JSON.parse(fs.readFileSync(process.env.BOMLENS_SPDX_LIST || '', 'utf8'));
  if (Array.isArray(list)) known = new Set(list);
} catch (e) { /* no list */ }

// name@version -> the license the crate declares (path and workspace crates too).
const declared = new Map();
for (const p of meta.packages) {
  if (p.name && p.version && typeof p.license === 'string' && p.license.trim()) {
    declared.set(p.name + '@' + p.version, p.license.trim());
  }
}

// Cargo's older spelling separates alternatives with a slash: "MIT/Apache-2.0".
// Free text that merely contains a slash (a URL) is left alone.
const ID = '[A-Za-z0-9.+-]+';
function spdx(text) {
  const t = text.replace(/\s+/g, ' ');
  return new RegExp('^' + ID + '( ?/ ?' + ID + ')+$').test(t) ? t.replace(/ ?\/ ?/g, ' OR ') : t;
}
// An SPDX expression alternates ids and OR/AND/WITH, every id on the SPDX list.
function tokens(t) {
  const tok = t.replace(/[()]/g, ' ').trim().split(/\s+/);
  const ok = tok.length % 2 === 1 && tok.every((w, i) => i % 2 === 1
    ? /^(OR|AND|WITH)$/.test(w) : known.has(w.replace(/\+$/, '')));
  return ok ? tok : null;
}
// A flat OR (or AND) list is written in a fixed order, so the same pair of
// licenses is one entry in the NOTICE whichever way a crate spells it.
function ordered(t, tok) {
  if (/[()]/.test(t)) return t;
  const ops = new Set(tok.filter((w, i) => i % 2 === 1));
  if (ops.size !== 1 || ops.has('WITH')) return t;
  const words = tok.filter((w, i) => i % 2 === 0).sort();
  return words.join(' ' + [...ops][0] + ' ');
}
function licenseEntry(text) {
  const t = spdx(text);
  const tok = tokens(t);
  if (!tok) return { license: { name: t } };
  if (tok.length === 1) return known.has(tok[0]) ? { license: { id: tok[0] } } : { expression: tok[0] };
  return { expression: ordered(t, tok) };
}
// Any evidence at all (an id, name, expression, url or text) means the component
// already has a license and is left alone; a malformed field is left alone too.
const hasLicense = c => c.licenses !== undefined && (!Array.isArray(c.licenses)
  || c.licenses.some(e => e && (e.expression
    || (e.license && (e.license.id || e.license.name || e.license.url || e.license.text)))));

let changed = 0;
for (const c of bom.components) {
  if (!String(c.purl || '').startsWith('pkg:cargo/') || hasLicense(c)) continue;
  const text = declared.get(c.name + '@' + c.version);
  if (!text) continue;
  c.licenses = [licenseEntry(text)];
  c.properties = (c.properties || []).filter(p => p.name !== 'bomlens:licenseSource')
    .concat([{ name: 'bomlens:licenseSource', value: 'cargo metadata' }]);
  changed++;
}
if (changed) {
  fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
  process.stderr.write('[build-prep] cargo: filled ' + changed + ' component license(s) from the crates\' own manifests\n');
}
CARGO_LIC
        BOMLENS_SPDX_LIST="$_clspdx" node "$_cljs" "$OUT" "$_clmeta" || log "cargo: license pass skipped (non-fatal)"
        rm -f "$_cljs"
    else
        log "cargo: could not read crate licenses (cargo metadata failed, is the registry reachable?); licenses left as the generator resolved them"
    fi
    rm -f "$_clmeta"
fi

# Conan. cdxgen reads conanfile.txt line by line: [tool_requires] (the Conan 2
# name for build tools) is not told apart from [requires], so a build tool such
# as ninja or cmake came through as a required component. The CMake files
# beside it add an unversioned pkg:generic component for each find_package()
# name, so fmt came through twice (pkg:conan/fmt@11.2.0 and pkg:generic/fmt).
# Here a package listed only under [tool_requires], [build_requires] or
# [test_requires] is removed, and an unversioned pkg:generic component read
# from a CMake or Meson file is removed when a pkg:conan component has the same
# name, compared without case or punctuation and with an optional "lib" prefix
# (PNG and libpng, BZip2 and bzip2); edges to it move to the Conan package.
# A dependency a recipe adds (libpng requires zlib) needs the Conan graph,
# which the BomLens image resolves afterwards (conan-graph.py).
if [ "${rc:-1}" -eq 0 ] && [ -f conanfile.txt ] && [ -f "$OUT" ] \
   && command -v node >/dev/null 2>&1 && grep -q '"pkg:conan/' "$OUT" 2>/dev/null; then
    _cn_dir=$(mktemp -d)
    cat > "$_cn_dir/pass.js" <<'CONAN_PASS'
const fs = require('fs');
const [bomPath, conanfilePath] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components)) process.exit(0);

// pkg:conan/<name>@<version>?<qualifiers>: the name and version, decoded.
function conanCoords(purl) {
  const m = /^pkg:conan\/(?:[^@?#]*\/)?([^/@?#]+)@([^?#]+)/.exec(String(purl || ''));
  if (!m) return null;
  try { return { name: decodeURIComponent(m[1]), version: decodeURIComponent(m[2]) }; } catch (e) { return null; }
}
const key = (n, v) => String(n).toLowerCase() + '@' + String(v);
const conanComps = () => bom.components.filter(c => conanCoords(c.purl));
const removed = new Map();   // bom-ref -> bom-ref that replaces it ('' for none)

// conanfile.txt sections: a package only under a build or test section goes.
let text = '';
try { text = fs.readFileSync(conanfilePath, 'utf8'); } catch (e) { /* none */ }
let section = '';
const req = new Set(), tool = new Set();
for (const raw of text.split(/\r?\n/)) {
  const line = raw.replace(/#.*$/, '').trim();
  const h = /^\[([A-Za-z_]+)\]$/.exec(line);
  if (h) { section = h[1].toLowerCase(); continue; }
  const m = /^([^\s/@#:]+)\/([^\s@#:]+)/.exec(line);
  if (!m) continue;
  if (section === 'requires') req.add(key(m[1], m[2]));
  else if (/^(tool_requires|build_requires|test_requires)$/.test(section)) tool.add(key(m[1], m[2]));
}
for (const c of conanComps()) {
  const co = conanCoords(c.purl), k = key(co.name, co.version);
  if (tool.has(k) && !req.has(k)) removed.set(c['bom-ref'] || c.purl, '');
}
bom.components = bom.components.filter(c => !removed.has(c['bom-ref'] || c.purl) || !conanCoords(c.purl));

// The unversioned pkg:generic name a CMake or Meson file gave the same package.
const norm = s => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
const conanByName = new Map();
for (const c of conanComps()) {
  const n = norm(conanCoords(c.purl).name);
  if (!conanByName.has(n)) conanByName.set(n, c['bom-ref'] || c.purl);
}
const fromBuildFile = c => !c.version || [].concat((c.evidence && c.evidence.identity) || [])
  .some(i => i && /(CMakeLists\.txt|\.cmake|meson\.build)$/.test(String(i.concludedValue || '')));
let deduped = 0;
bom.components = bom.components.filter(c => {
  if (!/^pkg:generic\//.test(String(c.purl || '')) || !fromBuildFile(c)) return true;
  const n = norm(c.name);
  const hit = conanByName.get(n) || conanByName.get('lib' + n) || (n.startsWith('lib') ? conanByName.get(n.slice(3)) : undefined);
  if (!hit) return true;
  removed.set(c['bom-ref'] || c.purl, hit);
  deduped++;
  return false;
});

if (removed.size) {
  const mapRef = r => removed.has(r) ? removed.get(r) : r;
  if (Array.isArray(bom.dependencies)) {
    const merged = new Map();
    for (const d of bom.dependencies) {
      const ref = mapRef(d.ref);
      if (!ref) continue;
      const list = (d.dependsOn || []).map(mapRef).filter(x => x && x !== ref);
      merged.set(ref, [...new Set((merged.get(ref) || []).concat(list))]);
    }
    bom.dependencies = [...merged].map(([ref, dependsOn]) => ({ ref, dependsOn }));
  }
}
const dropped = removed.size - deduped;
if (removed.size) {
  fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
  const parts = [];
  if (dropped) parts.push('removed ' + dropped + ' build or test requirement(s)');
  if (deduped) parts.push('removed ' + deduped + ' CMake/Meson name(s) already listed as Conan packages');
  process.stderr.write('[build-prep] conan: ' + parts.join(', ') + '\n');
}
CONAN_PASS
    node "$_cn_dir/pass.js" "$OUT" "$SRC/conanfile.txt" || log "conan: section pass skipped (non-fatal)"
    rm -rf "$_cn_dir"
fi

# Gradle build with no Gradle-resolved package. A build file that declares
# external dependencies (an implementation, api, compileOnly, runtimeOnly,
# compile, runtime, annotationProcessor, kapt or ksp line that is not a
# dependency on a project of the build, on local files or on Gradle itself)
# should give at least one
# pkg:maven component from Gradle's resolution. cdxgen marks every component it
# reads from a dependencies task with cdx:gradle:GradleRootPath and, under the
# configuration it came from, internal:GradleProfileName (GradleProfileName in
# older releases); a jar found in the tree carries neither. When the SBOM has
# no such component, cdxgen resolved nothing for the build (a task it skipped,
# a build that did not configure), whatever other files added: recorded as the
# gradle-packages step failing, so the generate step reads degraded and the
# SBOM is not taken as complete. The build files are searched like the
# non-shipped exclusion cdxgen is given, and not under build/ or .gradle/.
# Only for a build cdxgen was in a position to resolve: a Gradle build at the
# scan root, with ./gradlew and java or with gradle on PATH, or a folder below
# it that has its own gradlew next to its settings or build file, with java.
# A build file beside the scanned language (the android/ folder of a Flutter
# or JavaScript app with no gradlew, read in an image without Gradle) is left
# alone. buildSrc, build-logic and the builds settings.gradle(.kts) names in
# includeBuild(...) hold build logic, not the product, and are not searched.
# Dependencies on other projects of the build (project(...), projects.<name>,
# a platform of one) and on Gradle itself (gradleApi(), localGroovy(),
# gradleTestKit()) are not external. When gradle-dependencies already failed,
# that label explains the gap and this one is not added.
_gpk_skip=""
case " $PREP_FAILED " in *" gradle-dependencies "*) _gpk_skip=1 ;; esac
if [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && [ -z "$_gpk_skip" ] && command -v node >/dev/null 2>&1; then
    _gpk_has_java=""; command -v java >/dev/null 2>&1 && _gpk_has_java=1
    _gpk_has_gradle=""; command -v gradle >/dev/null 2>&1 && _gpk_has_gradle=1
    # The folders to leave out of a search from $1: the fixed names, the
    # non-shipped ones, and the included builds its settings file names.
    gpk_prune_args() {
        set -- "$1" -name build -o -name .gradle -o -name node_modules -o -name buildSrc -o -name build-logic -o -name '.?*'
        _gpk_r="$1"; shift
        if [ -n "$EXCLUDE_NON_SHIPPED" ]; then
            for _gpk_x in $NON_SHIPPED_DIRS; do set -- "$@" -o -name "$_gpk_x"; done
            for _gpk_x in $NON_SHIPPED_PATHS; do set -- "$@" -o -path "$_gpk_r/$_gpk_x"; done
        fi
        for _gpk_x in $(cat "$_gpk_r/settings.gradle" "$_gpk_r/settings.gradle.kts" 2>/dev/null \
                        | sed 's#//.*##' \
                        | grep -oE 'includeBuild[[:space:]]*\(?[[:space:]]*["'"'"'][A-Za-z0-9_./-]+["'"'"']' \
                        | sed -E 's/^includeBuild[[:space:]]*\(?[[:space:]]*["'"'"']//; s/["'"'"']$//; s#^\./##; s#/$##'); do
            case "$_gpk_x" in ''|/*|..|../*|*/../*|*/..) continue ;; esac
            set -- "$@" -o -path "$_gpk_r/$_gpk_x"
        done
        for _gpk_x in "$@"; do printf '%s\n' "$_gpk_x"; done
    }
    # The Gradle builds to check, one folder per line.
    _gpk_roots=""
    if { [ -f build.gradle ] || [ -f build.gradle.kts ] || [ -f settings.gradle ] || [ -f settings.gradle.kts ]; } && [ "$BUILD_TOOL_CHOSEN" != maven ]; then
        if { [ -f ./gradlew ] && [ -n "$_gpk_has_java" ]; } || [ -n "$_gpk_has_gradle" ]; then
            _gpk_roots="."
        fi
    elif [ -n "$_gpk_has_java" ]; then
        _gpk_args=$(gpk_prune_args .)
        _gpk_old_ifs="$IFS"; IFS='
'
        # shellcheck disable=SC2086 # one find argument per line, globbing off
        set -f; set -- $_gpk_args; set +f
        IFS="$_gpk_old_ifs"
        _gpk_roots=$(find . -type d \( "$@" \) ! -path . -prune -o -type f -name gradlew -print 2>/dev/null \
            | sed 's#/gradlew$##' | while IFS= read -r _gpk_d; do
                if [ -f "$_gpk_d/settings.gradle" ] || [ -f "$_gpk_d/settings.gradle.kts" ] \
                   || [ -f "$_gpk_d/build.gradle" ] || [ -f "$_gpk_d/build.gradle.kts" ]; then
                    printf '%s\n' "$_gpk_d"
                fi
            done | LC_ALL=C sort)
        set --
    fi
    _gpk_decl=$(printf '%s\n' "$_gpk_roots" | while IFS= read -r _gpk_root; do
        [ -n "$_gpk_root" ] || continue
        _gpk_args=$(gpk_prune_args "$_gpk_root")
        _gpk_old_ifs="$IFS"; IFS='
'
        # shellcheck disable=SC2086 # one find argument per line, globbing off
        set -f; set -- $_gpk_args; set +f
        IFS="$_gpk_old_ifs"
        find "$_gpk_root" -type d \( "$@" \) ! -path "$_gpk_root" -prune -o -type f \( -name build.gradle -o -name build.gradle.kts \) -print 2>/dev/null
    done | while IFS= read -r _gpk_f; do
            if sed 's#//.*##' "$_gpk_f" 2>/dev/null \
                | grep -E '^[[:space:]]*(implementation|api|compileOnly|runtimeOnly|compile|runtime|annotationProcessor|kapt|ksp)([[:space:]]*[("'"'"']|[[:space:]]+[a-zA-Z])' \
                | grep -vqE '^[[:space:]]*[a-zA-Z]+[[:space:]]*\(?[[:space:]]*((enforcedPlatform|platform)[[:space:]]*\(?[[:space:]]*)?(project[[:space:]]*\(|projects\.|files[[:space:]]*\(|fileTree[[:space:]]*\(|gradleApi[[:space:]]*\(|localGroovy[[:space:]]*\(|gradleTestKit[[:space:]]*\()'; then
                printf '%s\n' "${_gpk_f#./}"
            fi
        done | LC_ALL=C sort -u | head -n 5)
    if [ -n "$_gpk_decl" ]; then
        _gpk_js=$(mktemp)
        cat > "$_gpk_js" <<'GRADLE_PACKAGES_JS'
const fs = require('fs');
let bom;
try { bom = JSON.parse(fs.readFileSync(process.argv[2], 'utf8')); } catch (e) { process.exit(0); }
const ORIGIN = new Set(['cdx:gradle:GradleRootPath', 'internal:GradleProfileName', 'GradleProfileName']);
const fromGradle = c => String(c.purl || '').startsWith('pkg:maven/')
  && (c.properties || []).some(p => p && ORIGIN.has(p.name));
const any = list => (list || []).some(c => c && (fromGradle(c) || any(c.components)));
process.stdout.write(any(bom.components) ? 'yes' : 'no');
GRADLE_PACKAGES_JS
        _gpk_found=$(node "$_gpk_js" "$OUT" 2>/dev/null)
        rm -f "$_gpk_js"
        if [ "$_gpk_found" = "no" ]; then
            _gpk_list=$(printf '%s\n' "$_gpk_decl" | tr '\n' ',' | sed 's/,$//; s/,/, /g')
            echo "[build-prep] gradle: [WARN] the build declares dependencies ($_gpk_list) but cdxgen resolved no Gradle package; the SBOM lacks them." >&2
            echo "[build-prep] gradle: run './gradlew dependencies' for each subproject to see what Gradle reports, or re-scan with CDXGEN_DEBUG_MODE=debug." >&2
            mark_prep_failed gradle-packages
        fi
    fi
fi

# --- node declared only ---
# With no lock file, a failed `npm install` leaves the SBOM without any package
# of that project, although its package.json (at the root or in a subfolder)
# says what it depends on. Then the
# direct dependencies it declares are listed, with no version (a range is not
# an installed version, and its lower bound would draw vulnerabilities the
# project may not have), marked bomlens:evidenceGrade=declared-only, and linked
# from the root. A dependency that names a local folder, a workspace package or
# a repository address is left out, since the npm registry name would not be
# what is used. Development dependencies are added only with
# BOMLENS_INCLUDE_DEV_DEPENDENCIES. The step is recorded as failed, and the
# hint npm-declared-only makes the result unreliable.
if [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _nd=$(mktemp).js
    cat > "$_nd" <<'NPM_DECLARED_JS'
const fs = require('fs');
const path = require('path');
const [bomPath, includeDev, skipDirs] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
// Every package.json of the project, the root's first.
const skip = new Set(['node_modules', 'vendor', ...String(skipDirs || '').split(' ').filter(Boolean)]);
const LOCKS = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'];
const projects = [];
const local = new Set(); // names a workspace refers to by name
const walk = (dir, depth, locked) => {
  let entries = [];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
  const here = locked || entries.some(e => LOCKS.includes(e.name));
  if (entries.some(e => e.name === 'package.json' && !e.isDirectory())) {
    const file = path.join(dir, 'package.json');
    try {
      const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (depth > 0 && pkg.name) local.add(pkg.name);
      // A lock file here or in a folder above lists the project's packages.
      if (!here) projects.push({ file, pkg });
    } catch (err) { /* not a package */ }
  }
  for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (e.isDirectory() && depth < 8 && !skip.has(e.name) && !e.name.startsWith('.')) walk(path.join(dir, e.name), depth + 1, here);
  }
};
walk('.', 0, false);
const resolved = new Set();
const collect = list => {
  for (const c of list || []) {
    const m = /^pkg:npm\/([^?#]+)/.exec(String((c && c.purl) || ''));
    if (m) {
      const id = m[1].replace(/%40/gi, '@');
      const at = id.lastIndexOf('@');
      resolved.add((at > 0 ? id.slice(0, at) : id).toLowerCase());
    }
    collect(c && c.components);
  }
};
collect(bom.components);
const NAME = /^(@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/i;
const sections = ['dependencies', 'optionalDependencies'];
if (includeDev) sections.push('devDependencies');
const declared = new Map();
for (const { file, pkg } of projects) {
  const own = [];
  for (const section of sections) {
    for (const [key, value] of Object.entries(pkg[section] || {})) {
      let name = key;
      let spec = String(value);
      // "alias": "npm:real-name@range" uses the package real-name.
      const alias = /^npm:((?:@[^@/]+\/)?[^@]+)(?:@(.*))?$/.exec(spec);
      if (alias) { name = alias[1]; spec = alias[2] || '*'; }
      // A folder, workspace, repository or URL: not a registry package.
      if (/[:/\\]/.test(spec)) continue;
      if (!NAME.test(name) || local.has(name)) continue;
      own.push({ name, spec, section });
    }
  }
  // A project is unresolved when none of what it declares is in the SBOM. An
  // SBOM that has npm packages is changed only for a project with a required
  // dependency: optional or development ones alone can be left out on purpose.
  if (own.some(d => resolved.has(d.name.toLowerCase()))) continue;
  if (resolved.size && !own.some(d => d.section === 'dependencies')) continue;
  for (const d of own) if (!declared.has(d.name)) declared.set(d.name, { spec: d.spec, file });
}
if (declared.size === 0) process.exit(0);
bom.components = bom.components || [];
const refs = [];
for (const [name, { spec, file }] of [...declared].sort((a, b) => a[0].localeCompare(b[0]))) {
  const slash = name.startsWith('@') ? name.indexOf('/') : -1;
  const group = slash > 0 ? name.slice(0, slash) : '';
  const short = slash > 0 ? name.slice(slash + 1) : name;
  const purl = 'pkg:npm/' + (group ? '%40' + group.slice(1) + '/' : '') + short;
  const comp = {
    type: 'library', name: short, purl, 'bom-ref': purl,
    properties: [
      { name: 'internal:SrcFile', value: file },
      { name: 'bomlens:evidenceGrade', value: 'declared-only' },
      { name: 'bomlens:declaredRange', value: spec.slice(0, 100) },
    ],
  };
  if (group) comp.group = group;
  bom.components.push(comp);
  refs.push(purl);
}
const root = bom.metadata && bom.metadata.component && bom.metadata.component['bom-ref'];
if (root) {
  bom.dependencies = bom.dependencies || [];
  let node = bom.dependencies.find(d => d.ref === root);
  if (!node) { node = { ref: root, dependsOn: [] }; bom.dependencies.push(node); }
  node.dependsOn = [...new Set([...(node.dependsOn || []), ...refs])];
}
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stdout.write(String(refs.length));
NPM_DECLARED_JS
    _nd_dev=""
    if opted_out "${BOMLENS_INCLUDE_DEV_DEPENDENCIES:-}"; then _nd_dev=1; fi
    _nd_skip=""
    [ -z "$EXCLUDE_NON_SHIPPED" ] || _nd_skip="$NON_SHIPPED_DIRS"
    _nd_n=$(node "$_nd" "$OUT" "$_nd_dev" "$_nd_skip" 2>/dev/null)
    rm -f "$_nd"
    if [ -n "$_nd_n" ]; then
        log "node: [WARN] no package of a package.json with no lock file was resolved; listing the $_nd_n direct dependencies declared there, without versions, so none of them is checked for vulnerabilities"
        mark_prep_failed npm-production-set
        prep_hint npm-declared-only
    fi
fi
# --- end node declared only ---

# --- android R8 ---
# BOMLENS_ANDROID_R8=1 (off by default): R8 removes from a minified release
# build the classes the app does not reach, so a library on the release
# runtime classpath can put no code in the APK. After cdxgen, the release
# variant the scan chose is built with R8 (an init script outside the tree
# adds a task that runs the variant's R8 task; the source-tree guard removes
# the build output), and the original class names in R8's mapping file are
# compared with the classes of each jar and AAR on the release classpath. A
# library none of whose classes R8 kept is left out by the release-scope
# filter below and recorded in bomlens:excluded-components. A variant with
# minification off, a build that fails or times out (recorded as the
# android-r8-build step) or a missing mapping file leaves every component.

# The original class names of the R8 mapping files listed in $1 (one path a
# line), sorted, to the file $2: the lines that start with no white space,
# "original.Name -> obfuscated:".
android_r8_kept_classes() {
    : > "$2"
    while IFS= read -r _akc_map; do
        [ -f "$_akc_map" ] || continue
        sed -n 's/^\([^#[:space:]][^[:space:]]*\) -> [^[:space:]]*:$/\1/p' "$_akc_map" >> "$2"
    done < "$1"
    sort -u "$2" -o "$2"
}

# The classes of a jar ($1), or of the classes.jar and libs/*.jar of an AAR,
# as dotted names, one a line (module-info left out). Nothing when unzip
# cannot read it.
android_r8_classes() {
    case "$1" in
        *.aar)
            _arc_dir=$(mktemp -d) || return 0
            unzip -q -o "$1" classes.jar 'libs/*.jar' -d "$_arc_dir" >/dev/null 2>&1
            for _arc_jar in "$_arc_dir"/classes.jar "$_arc_dir"/libs/*.jar; do
                [ -f "$_arc_jar" ] && unzip -Z1 "$_arc_jar" 2>/dev/null
            done
            rm -rf "$_arc_dir" ;;
        *) unzip -Z1 "$1" 2>/dev/null ;;
    esac | sed -n 's#^\(META-INF/versions/[0-9][0-9]*/\)\{0,1\}\(.*\)\.class$#\2#p' \
         | grep -v 'module-info$' | tr '/' '.'
}

# The group:artifact:version of each release classpath jar or AAR ($1: the
# "group:artifact:version <TAB> path" lines of android_release_files) that
# holds a class and none of the classes listed in $2
# (android_r8_kept_classes), sorted, to the file $3. One with no class (an
# AAR of resources only), a file that is not there or one unzip cannot read
# is kept.
android_r8_unshipped() {
    : > "$3"
    [ -s "$1" ] && [ -s "$2" ] || return 0
    command -v unzip >/dev/null 2>&1 || return 0
    _aru_tab=$(printf '\t')
    _aru_cls=$(mktemp)
    while IFS="$_aru_tab" read -r _aru_gav _aru_file; do
        [ -f "$_aru_file" ] || continue
        android_r8_classes "$_aru_file" > "$_aru_cls"
        [ -s "$_aru_cls" ] || continue
        awk 'NR == FNR { k[$0] = 1; next } ($0 in k) { found = 1; exit } END { exit !found }' "$2" "$_aru_cls" \
            || printf '%s\n' "$_aru_gav" >> "$3"
    done < "$1"
    rm -f "$_aru_cls"
    sort -u "$3" -o "$3"
}

# Build the release variant of each project in $1 ("<project path>
# <configuration>" lines, as ANDROID_RELEASE_PAIRS) with R8, and write the
# mapping file of each Android application project to the file $2, one path a
# line. A project without the Android application plugin is skipped. $2 stays
# empty, so every component is kept, when an application's variant does not
# minify (it has no R8 task) or R8 wrote no mapping file. Returns non-zero,
# with the reason on stderr, when the build fails or times out.
android_r8_build() {
    : > "$2"
    _arb_vars=""; _arb_tasks=""
    while read -r _arb_s _arb_cfg; do
        # The root project's line starts with the configuration.
        if [ -z "$_arb_cfg" ]; then _arb_cfg="$_arb_s"; _arb_s=""; fi
        case "$_arb_cfg" in *RuntimeClasspath) ;; *) continue ;; esac
        _arb_vars="$_arb_vars${_arb_vars:+;}${_arb_s:-:}=${_arb_cfg%RuntimeClasspath}"
        _arb_tasks="$_arb_tasks ${_arb_s}:bomlensR8"
    done <<ARB_PAIRS
$1
ARB_PAIRS
    [ -n "$_arb_tasks" ] || return 0
    _arb_init=$(mktemp).gradle
    cat > "$_arb_init" <<'R8_GRADLE'
  def variants = [:]
  (System.getProperty('bomlens.r8.variants') ?: '').split(';').each { e ->
    def i = e.indexOf('=')
    if (i > 0) variants[e.substring(0, i)] = e.substring(i + 1)
  }
  def outPath = System.getProperty('bomlens.out')
  allprojects { p ->
    def variant = variants[p.path]
    if (variant == null) return
    def r8Task = 'minify' + variant.substring(0, 1).toUpperCase() + variant.substring(1) + 'WithR8'
    def isApp = { p.plugins.hasPlugin('com.android.application') }
    p.tasks.register('bomlensR8') { t ->
      t.dependsOn { isApp() && p.tasks.names.contains(r8Task) ? [p.tasks.named(r8Task)] : [] }
      t.doLast {
        def app = isApp()
        def minified = app && p.tasks.names.contains(r8Task)
        def f = p.layout.buildDirectory.file('outputs/mapping/' + variant + '/mapping.txt').get().asFile
        new File(outPath).append(p.path + '\t' + (app ? 'app' : 'not-app') + '\t' + (minified ? 'minified' : 'not-minified')
          + '\t' + (minified && f.isFile() ? f.path : '') + '\n')
      }
    }
  }
R8_GRADLE
    _arb_out=$(mktemp)
    # As for the runtime classpath run: no configuration cache, unless the
    # build has Isolated Projects on.
    _arb_cc="--no-configuration-cache"
    grep -Eq '^[[:space:]]*org\.gradle\.(unsafe\.)?isolated-projects[[:space:]]*[=:][[:space:]]*true' gradle.properties 2>/dev/null && _arb_cc=""
    log "android: building the release variant with R8 (BOMLENS_ANDROID_R8)"
    # shellcheck disable=SC2086  # _arb_cc is one option or nothing; _arb_tasks are project paths
    prep_step android-r8-build "$PREP_TIMEOUT_GRADLE" ${GRADLEW_SH:+"$GRADLEW_SH"} "$GRADLEW" "$GRADLE_DAEMON_ARG" ${GRADLE_OFFLINE_ARG:+"$GRADLE_OFFLINE_ARG"} -q --console=plain \
        $_arb_cc -I "$_arb_init" "-Dbomlens.r8.variants=$_arb_vars" "-Dbomlens.out=$_arb_out" $_arb_tasks >/dev/null
    _arb_rc=$?
    rm -f "$_arb_init"
    if [ "$_arb_rc" -ne 0 ]; then
        if [ "$_arb_rc" -eq 124 ]; then _arb_why="timed out after ${PREP_TIMEOUT_GRADLE}s (BOMLENS_PREP_TIMEOUT)"; else _arb_why="failed (the error is above)"; fi
        echo "[build-prep] android: [WARN] the R8 build of the release variant $_arb_why, so the SBOM lists the release runtime classpath without the R8 check (BOMLENS_ANDROID_R8)" >&2
        rm -f "$_arb_out"
        return 1
    fi
    # Lines: <project> <TAB> app|not-app <TAB> minified|not-minified <TAB> <mapping file, or nothing>
    _arb_why=$(awk -F '\t' '
        $2 == "app" && $3 != "minified" { print "the release variant of " $1 " is not minified"; exit }
        $2 == "app" && $4 == "" { print "R8 wrote no mapping file for " $1; exit }' "$_arb_out")
    if [ -n "$_arb_why" ]; then
        log "android: $_arb_why; every component is kept (BOMLENS_ANDROID_R8)"
    else
        awk -F '\t' '$2 == "app" { print $4 }' "$_arb_out" > "$2"
        [ -s "$2" ] || log "android: no Android application project to build with R8; every component is kept (BOMLENS_ANDROID_R8)"
    fi
    rm -f "$_arb_out"
    return 0
}

# ANDROID_R8_DROP: the group:artifact:version of each release classpath
# library R8 kept no class of, for the release-scope filter.
ANDROID_R8_DROP=""
if [ "${rc:-1}" -eq 0 ] && [ -n "${ANDROID_RELEASE_SET:-}" ] && [ -n "${ANDROID_RELEASE_PAIRS:-}" ] \
   && opted_out "${BOMLENS_ANDROID_R8:-}"; then
    if [ -z "${ANDROID_RELEASE_FILES:-}" ]; then
        log "android: the release classpath files could not be listed; every component is kept (BOMLENS_ANDROID_R8)"
    else
        _r8_maps=$(mktemp)
        if android_r8_build "$ANDROID_RELEASE_PAIRS" "$_r8_maps" && [ -s "$_r8_maps" ]; then
            _r8_kept=$(mktemp)
            android_r8_kept_classes "$_r8_maps" "$_r8_kept"
            if [ -s "$_r8_kept" ]; then
                ANDROID_R8_DROP=$(mktemp)
                android_r8_unshipped "$ANDROID_RELEASE_FILES" "$_r8_kept" "$ANDROID_R8_DROP"
                log "android: R8 kept $(wc -l < "$_r8_kept" | tr -d ' ') classes; $(wc -l < "$ANDROID_R8_DROP" | tr -d ' ') release classpath libraries have none of them"
            else
                log "android: the R8 mapping file lists no class; every component is kept (BOMLENS_ANDROID_R8)"
            fi
            rm -f "$_r8_kept"
        fi
        rm -f "$_r8_maps"
    fi
fi
gradle_daemon_stop
# --- end android R8 ---

# Record each prep_step that failed or timed out (PREP_FAILED, space-separated
# labels) on the SBOM, one bomlens:pipeline-step-failed property per label,
# the same shape docker/lib/pipeline-step.sh's mark_pipeline_warning writes.
# This file is bind-mounted alone (see the header comment), so the property is
# appended inline with node rather than sourcing that script.
if [ "${rc:-1}" -eq 0 ] && [ -n "$PREP_FAILED" ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _pf=$(mktemp).js
    cat > "$_pf" <<'PREPFAIL_JS'
const fs = require('fs');
const [bomPath, labels] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
bom.metadata = bom.metadata || {};
const props = bom.metadata.properties || [];
const list = labels.split(' ').filter(Boolean);
for (const label of list) {
  props.push({ name: 'bomlens:pipeline-step-failed', value: label });
}
// The cause each failed step reported, and the hint codes for causes with a
// fix of their own (PREP_CAUSES, PREP_HINTS), for a step on the list only.
const clean = (t, n) => String(t).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, n);
for (const line of (process.env.BOMLENS_PREP_CAUSES || '').split('\n')) {
  const i = line.indexOf(': ');
  if (i > 0 && list.includes(line.slice(0, i)) && line.slice(i + 2).trim()) {
    props.push({ name: 'bomlens:pipeline-step-cause', value: clean(line, 400) });
  }
}
for (const hint of (process.env.BOMLENS_PREP_HINTS || '').split(' ').filter(Boolean)) {
  if (/^[a-z0-9-]{1,60}$/.test(hint)) props.push({ name: 'bomlens:resolution-hint', value: hint });
}
bom.metadata.properties = props;
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] recorded ' + list.length + ' failed preprocessing step(s) on the SBOM: ' + list.join(', ') + '\n');
PREPFAIL_JS
    BOMLENS_PREP_CAUSES="$PREP_CAUSES" BOMLENS_PREP_HINTS="$PREP_HINTS" \
        node "$_pf" "$OUT" "$PREP_FAILED" || log "prep-failed: recording skipped (non-fatal)"
    rm -f "$_pf"
fi

# Record every prep_step this scan actually called (PREP_APPLIED, space-separated
# labels, success or failure) on the SBOM, one bomlens:prep-step-applied property
# per label -- the "this ecosystem's lock step ran here" signal a reader combines
# with the absence of the matching bomlens:pipeline-step-failed label above to
# tell "resolved" apart from "never applicable" when compositions.aggregate is
# later decided from this SBOM's properties.
if [ "${rc:-1}" -eq 0 ] && [ -n "$PREP_APPLIED" ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _pa=$(mktemp).js
    cat > "$_pa" <<'PREPAPPLIED_JS'
const fs = require('fs');
const [bomPath, labels] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
bom.metadata = bom.metadata || {};
const props = bom.metadata.properties || [];
const list = labels.split(' ').filter(Boolean);
for (const label of list) {
  props.push({ name: 'bomlens:prep-step-applied', value: label });
}
bom.metadata.properties = props;
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] recorded ' + list.length + ' applied preprocessing step(s) on the SBOM: ' + list.join(', ') + '\n');
PREPAPPLIED_JS
    node "$_pa" "$OUT" "$PREP_APPLIED" || log "prep-applied: recording skipped (non-fatal)"
    rm -f "$_pa"
fi

# Record that Maven read the user's local repository (bomlens:maven-user-repository
# = read-only) and whether it ran offline (bomlens:maven-offline: "probe" when
# the repository did not answer and -o was added, "settings" when the user's
# own settings or MVN_ARGS already asked for it, "false" otherwise).
if [ "${rc:-1}" -eq 0 ] && [ -n "$MAVEN_USER_REPO" ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _mu=$(mktemp).js
    cat > "$_mu" <<'MAVEN_USER_REPO_JS'
const fs = require('fs');
const [bomPath, offline] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
bom.metadata = bom.metadata || {};
const props = (bom.metadata.properties || [])
  .filter(p => p.name !== 'bomlens:maven-user-repository' && p.name !== 'bomlens:maven-offline');
props.push({ name: 'bomlens:maven-user-repository', value: 'read-only' });
props.push({ name: 'bomlens:maven-offline', value: offline || 'false' });
bom.metadata.properties = props;
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
MAVEN_USER_REPO_JS
    node "$_mu" "$OUT" "$MAVEN_USER_REPO_OFFLINE" || log "maven: recording the user repository on the SBOM skipped (non-fatal)"
    rm -f "$_mu"
fi

# Record the lock files npm or pnpm wrote at install that this scan read in place
# of a committed one (bomlens:node-lock-source, one per file, relative to the
# scan root).
if [ "${rc:-1}" -eq 0 ] && [ -n "$NODE_INSTALLED_LOCK_SOURCES" ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _nls=$(mktemp).js
    cat > "$_nls" <<'NODE_LOCK_SOURCE_JS'
const fs = require('fs');
const [bomPath, list] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
bom.metadata = bom.metadata || {};
const props = (bom.metadata.properties || []).filter(p => p.name !== 'bomlens:node-lock-source');
for (const f of list.split('\n').filter(Boolean)) props.push({ name: 'bomlens:node-lock-source', value: f });
bom.metadata.properties = props;
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
NODE_LOCK_SOURCE_JS
    node "$_nls" "$OUT" "$NODE_INSTALLED_LOCK_SOURCES" || log "node: recording the installed lock file on the SBOM skipped (non-fatal)"
    rm -f "$_nls"
fi

# Install-directory filter. cdxgen 13.3.x and later (the nightly-rebuilt v13
# images since 2026-10-05) report every directory holding a LICENSE or COPYING
# file as an unversioned pkg:generic component (cdx:vendored:path), and every
# CMake subproject as another (cdx:cmake:subprojectDir). Under a package
# manager's install directory (node_modules/, Composer's or Go's vendor/,
# SwiftPM's .build/, CocoaPods' Pods/, a Python virtualenv ...) each of those is
# a package the ecosystem's own cataloger already reported with its name and
# version, so it only doubled the list (examples/nodejs went from 120 to 554
# components). Drop those, and their dependency entries. A directory in the
# project's own tree (third_party/zlib, a C project's vendor/ with no package
# manager behind it) is real vendored code and stays. BomLens's own vendored
# identification runs later and marks its results bomlens:layer=vendored, so it
# is not affected by this.
if [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _idb=$(mktemp)
    _idf="$_idb.js"
    cat > "$_idf" <<'INSTDIR_JS'
const fs = require('fs');
const path = require('path');
const [bomPath, root] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components)) process.exit(0);
// Directory names that only ever hold what a package manager installed.
const ALWAYS = new Set(['node_modules', 'bower_components', 'jspm_packages', '.build',
  'Pods', 'Carthage', '.venv', 'site-packages', 'dist-packages', '__pypackages__',
  '.tox', '.gradle', '.m2']);
const exists = p => { try { fs.statSync(p); return true; } catch (e) { return false; } };
// vendor/ is an install directory only when a package manager owns it:
// Composer (composer.json next to it, or its autoloader inside), Go
// (vendor/modules.txt) or Bundler (vendor/bundle).
const managedVendor = (parent, next) => {
  const base = path.join(root || '.', ...parent);
  return next === 'bundle'
    || exists(path.join(base, 'composer.json')) || exists(path.join(base, 'composer.lock'))
    || exists(path.join(base, 'vendor', 'autoload.php'))
    || exists(path.join(base, 'vendor', 'composer', 'installed.json'))
    || exists(path.join(base, 'vendor', 'modules.txt'));
};
const underInstallDir = v => {
  const seg = String(v || '').replace(/\\/g, '/').replace(/^\.\//, '').split('/').filter(Boolean);
  for (let i = 0; i < seg.length; i++) {
    if (ALWAYS.has(seg[i])) return true;
    if (seg[i] === 'vendor' && managedVendor(seg.slice(0, i), seg[i + 1])) return true;
  }
  return false;
};
const drop = c => (c.properties || []).some(p =>
  (p.name === 'cdx:vendored:path' || p.name === 'cdx:cmake:subprojectDir') && underInstallDir(p.value));
const before = bom.components.length;
const dropped = new Set();
bom.components = bom.components.filter(c => {
  if (!drop(c)) return true;
  if (c['bom-ref']) dropped.add(c['bom-ref']);
  if (c.purl) dropped.add(c.purl);
  return false;
});
if (bom.components.length === before) process.exit(0);
const refOf = c => c['bom-ref'] || c.purl;
const kept = new Set(bom.components.map(refOf));
const gone = r => dropped.has(r) && !kept.has(r);
if (Array.isArray(bom.dependencies)) {
  bom.dependencies = bom.dependencies
    .filter(d => !gone(d.ref))
    .map(d => Array.isArray(d.dependsOn)
      ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => !gone(r)) })
      : d);
}
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] dropped ' + (before - bom.components.length)
  + ' license-file/subproject component(s) found inside package-manager install directories\n');
INSTDIR_JS
    node "$_idf" "$OUT" "$SRC" || log "install-dir filter skipped (non-fatal)"
    rm -f "$_idb" "$_idf"
fi

# Android release-scope filter: keep only components in the deployable release
# runtime classpath resolved earlier; drop the build/test toolchain and the
# pre-resolution duplicate versions cdxgen emits from the other configurations.
# Match on maven group:artifact:version; keep non-maven components and the app's
# own modules (root project group). Prune the dependency graph to the kept refs.
# A java-gradle build's runtime classpath set (GRADLE_RUNTIME_SET) goes through
# the same filter, which then also keeps a Maven component cdxgen did not read
# from a Gradle dependencies task (none of the marks the gradle-packages check
# above reads: cdx:gradle:GradleRootPath, internal:GradleProfileName,
# GradleProfileName): a jar found in the tree is on no resolved classpath, so
# the set says nothing about it.
# An Android app whose release runtime classpath could not be read
# (ANDROID_RELEASE_UNRESOLVED) goes through it with an empty set: every
# component a Gradle configuration gave is dropped.
# A jar on the release classpath that holds nothing the app packaging takes
# (no class file and no Java resource outside META-INF, except
# META-INF/services; Kotlin .kotlin_metadata files are left out of an APK too)
# puts nothing in the APK: kotlin-stdlib-jdk7 and -jdk8 from Kotlin 1.8 on are
# empty, and kotlin-stdlib-common holds Kotlin metadata only. $1 holds
# "group:artifact:version <TAB> path" lines (android_release_files); the
# group:artifact:version of each such jar is written to the file named by $2.
# An AAR, a file that is not there, or a jar unzip cannot list is kept.
android_contentless_jars() {
    : > "$2"
    [ -n "$1" ] && [ -s "$1" ] || return 0
    command -v unzip >/dev/null 2>&1 || return 0
    _acj_tab=$(printf '\t')
    while IFS="$_acj_tab" read -r _acj_gav _acj_jar; do
        case "$_acj_jar" in *.jar) ;; *) continue ;; esac
        [ -f "$_acj_jar" ] || continue
        _acj_list=$(unzip -Z1 "$_acj_jar" 2>/dev/null) || continue
        [ -n "$_acj_list" ] || continue
        if ! printf '%s\n' "$_acj_list" | grep -v '/$' | grep -v '\.kotlin_metadata$' \
                | grep -v '^META-INF/' | grep -q . \
           && ! printf '%s\n' "$_acj_list" | grep -q '^META-INF/services/[^/][^/]*$'; then
            printf '%s\n' "$_acj_gav" >> "$2"
        fi
    done < "$1"
}

_flt_set=""; _flt_label=""
if [ -n "${ANDROID_RELEASE_SET:-}" ]; then
    _flt_set="$ANDROID_RELEASE_SET"; _flt_label=android
elif [ -n "${ANDROID_RELEASE_UNRESOLVED:-}" ]; then
    _flt_set=/dev/null; _flt_label=android-unresolved
elif [ -n "${GRADLE_RUNTIME_SET:-}" ]; then
    _flt_set="$GRADLE_RUNTIME_SET"; _flt_label=gradle
fi
if [ "${rc:-1}" -eq 0 ] && [ -n "$_flt_set" ] && { [ -s "$_flt_set" ] || [ "$_flt_label" = android-unresolved ]; } \
   && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    if [ "$_flt_label" = android ]; then
        log "android: filtering SBOM to release runtime scope"
    elif [ "$_flt_label" = android-unresolved ]; then
        log "android: leaving out the components of the build's other configurations (no release runtime classpath)"
    else
        log "gradle: filtering SBOM to the runtime classpath"
    fi
    _flt=$(mktemp).js
    cat > "$_flt" <<'FILTER_JS'
const fs = require('fs');
const [bomPath, relPath, label, emptyPath, r8Path] = process.argv.slice(2);
const readList = f => (f ? (() => { try { return fs.readFileSync(f, 'utf8').split('\n').filter(Boolean); } catch (e) { return []; } })() : []);
// Release classpath jars that put nothing in the APK (android_contentless_jars).
const empty = new Set(readList(emptyPath));
const emptyDropped = [];
// Release classpath libraries R8 kept no class of (BOMLENS_ANDROID_R8).
const r8 = new Set(readList(r8Path));
const r8Dropped = [];
const GRADLE_ORIGIN = new Set(['cdx:gradle:GradleRootPath', 'internal:GradleProfileName', 'GradleProfileName']);
const fromGradle = c => (c.properties || []).some(p => GRADLE_ORIGIN.has(p.name));
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
const rel = new Set(fs.readFileSync(relPath, 'utf8').split('\n').filter(Boolean));
if ((!rel.size && label !== 'android-unresolved') || !Array.isArray(bom.components)) process.exit(0);
const gav = p => {
  const m = /^pkg:maven\/([^/]+)\/([^@?]+)@([^?]+)/.exec(p || '');
  return m ? m[1] + ':' + m[2] + ':' + decodeURIComponent(m[3]) : null;
};
const mc = bom.metadata && bom.metadata.component;
const rootGroup = (/^pkg:maven\/([^/@?]+)/.exec((mc && mc.purl) || '') || [])[1];
const keep = c => {
  const p = c.purl || '';
  if (!p.startsWith('pkg:maven/')) return true;   // non-maven: leave alone
  const g = gav(p);
  if (!g) return true;                            // app root (single segment)
  if (rootGroup && g.split(':')[0] === rootGroup) return true; // first-party modules
  if ((label === 'gradle' || label === 'android-unresolved') && !fromGradle(c)) return true; // not from a Gradle resolve
  if (!rel.has(g)) return false;
  // The text report lists a version-alignment BOM and a Kotlin Multiplatform
  // root module as if they shipped. A BOM has no artifact; a root whose
  // -jvm or -android module is in the same set is replaced by that module.
  if (label === 'android') {
    const [grp, art, ver] = g.split(':');
    if (/-bom$/.test(art)) return false;
    if (rel.has(grp + ':' + art + '-jvm:' + ver) || rel.has(grp + ':' + art + '-android:' + ver)) return false;
    if (empty.has(g)) { emptyDropped.push(g); return false; }
    if (r8.has(g)) { r8Dropped.push(p); return false; }
  }
  return true;
};
const before = bom.components.length;
bom.components = bom.components.filter(keep);
// cdxgen takes a component's scope from the first configuration it appears
// under, so one on the runtime classpath set that also sits under a test
// configuration sorted before it comes out optional. On the set it ships.
// A component with no scope stays without one.
let rescoped = 0;
for (const c of bom.components) {
  const g = gav(c.purl);
  if (g && rel.has(g) && c.scope && c.scope !== 'required') { c.scope = 'required'; rescoped++; }
}
const refOf = c => c['bom-ref'] || c.purl;
const keptRefs = new Set(bom.components.map(refOf));
if (mc) keptRefs.add(mc['bom-ref'] || mc.purl);
// The sub-projects of a mixed or multi-module tree are not in components.
(((bom.metadata && bom.metadata.component) || {}).components || []).forEach(c => keptRefs.add(c['bom-ref'] || c.purl));
if (Array.isArray(bom.dependencies)) {
  bom.dependencies = bom.dependencies
    .filter(d => keptRefs.has(d.ref))
    .map(d => Array.isArray(d.dependsOn)
      ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => keptRefs.has(r)) })
      : d);
}
if (r8Dropped.length) {
  const mergeCapped = (existing, additions, limit) => {
    let shown = [];
    let priorTotal = 0;
    if (existing) {
      const m = /^(.*?)(?: \(\+(\d+) more\))?$/.exec(existing);
      shown = m[1] ? m[1].split(', ').filter(Boolean) : [];
      priorTotal = shown.length + (m[2] ? parseInt(m[2], 10) : 0);
    }
    const merged = shown.concat(additions);
    const total = priorTotal + additions.length;
    let val = merged.slice(0, limit).join(', ');
    const hidden = total - Math.min(limit, merged.length);
    if (hidden > 0) val += ' (+' + hidden + ' more)';
    return val;
  };
  bom.metadata = bom.metadata || {};
  const props = bom.metadata.properties || [];
  const prior = (props.find(x => x.name === 'bomlens:excluded-components') || {}).value || null;
  bom.metadata.properties = props.filter(x => x.name !== 'bomlens:excluded-components')
    .concat([{ name: 'bomlens:excluded-components', value: mergeCapped(prior, [...new Set(r8Dropped)].sort(), 50) }]);
}
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] ' + (label === 'android-unresolved' ? 'android' : (label || 'android')) + ': kept ' + bom.components.length + ' of ' + before + ' components'
  + (rescoped ? ', ' + rescoped + ' on the runtime classpath set to scope required' : '') + '\n');
if (emptyDropped.length) process.stderr.write('[build-prep] android: left out ' + emptyDropped.length
  + ' release classpath jar(s) with no class file or resource the APK takes: ' + [...new Set(emptyDropped)].sort().join(', ') + '\n');
if (r8Dropped.length) process.stderr.write('[build-prep] android: left out ' + r8Dropped.length
  + ' release classpath librar' + (r8Dropped.length === 1 ? 'y' : 'ies') + ' R8 kept no class of in the release build (BOMLENS_ANDROID_R8): '
  + [...new Set(r8Dropped)].sort().join(', ') + '\n');
FILTER_JS
    _flt_empty=""
    if [ "$_flt_label" = android ]; then
        _flt_empty=$(mktemp)
        android_contentless_jars "${ANDROID_RELEASE_FILES:-}" "$_flt_empty"
    fi
    _flt_r8=""
    [ "$_flt_label" != android ] || _flt_r8="${ANDROID_R8_DROP:-}"
    node "$_flt" "$OUT" "$_flt_set" "$_flt_label" "$_flt_empty" "$_flt_r8" || log "$_flt_label: filter skipped (non-fatal)"
    rm -f "$_flt" ${_flt_empty:+"$_flt_empty"}
fi
rm -f ${ANDROID_R8_DROP:+"$ANDROID_R8_DROP"}
rm -f ${ANDROID_RELEASE_SET:+"$ANDROID_RELEASE_SET"} ${GRADLE_RUNTIME_SET:+"$GRADLE_RUNTIME_SET"} ${ANDROID_RELEASE_FILES:+"$ANDROID_RELEASE_FILES"}

# Node production-scope filter: keep only npm components in the resolved production
# set; drop the devDependencies tree cdxgen pulls in from package.json. Keep non-npm
# components and the app root, and prune the dependency graph to the kept refs.
if [ "${rc:-1}" -eq 0 ] && [ -n "${NODE_PROD_SET:-}" ] && [ -s "$NODE_PROD_SET" ] \
   && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    log "node: filtering SBOM to production scope"
    _nflt=$(mktemp).js
    cat > "$_nflt" <<'NFILTER_JS'
const fs = require('fs');
const [bomPath, setPath] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
const prod = new Set(fs.readFileSync(setPath, 'utf8').split('\n').filter(Boolean));
if (!prod.size || !Array.isArray(bom.components)) process.exit(0);
const mc = bom.metadata && bom.metadata.component;
const rootRef = mc && (mc['bom-ref'] || mc.purl);
const nameOf = c => (c.group ? c.group + '/' + c.name : c.name);
// A set written by name only (no package-lock.json to pin versions) holds no
// '@' after the first character; match those by name.
const byName = [...prod].every(e => e.lastIndexOf('@') <= 0);
const keep = c => {
  if (!(c.purl || '').startsWith('pkg:npm/')) return true;   // non-npm: leave alone
  return byName ? prod.has(nameOf(c)) : prod.has(nameOf(c) + '@' + (c.version || ''));
};
const before = bom.components.length;
const refOf = c => c['bom-ref'] || c.purl;
const wanted = new Set(bom.components.filter(keep).map(refOf));
// By name, npm's newest releases stand for the locked ones, and a package only
// the locked version needs is not in the set. Keep what a kept package reaches.
if (byName) {
  const next = new Map((bom.dependencies || []).map(d => [d.ref, d.dependsOn || []]));
  const queue = bom.components.filter(c => (c.purl || '').startsWith('pkg:npm/') && wanted.has(refOf(c))).map(refOf);
  while (queue.length) {
    for (const ref of next.get(queue.pop()) || []) {
      if (!wanted.has(ref)) { wanted.add(ref); queue.push(ref); }
    }
  }
}
bom.components = bom.components.filter(c => wanted.has(refOf(c)));
const keptRefs = new Set(bom.components.map(refOf));
if (rootRef) keptRefs.add(rootRef);
// The sub-projects of a mixed or multi-module tree are not in components.
(((bom.metadata && bom.metadata.component) || {}).components || []).forEach(c => keptRefs.add(c['bom-ref'] || c.purl));
if (Array.isArray(bom.dependencies)) {
  bom.dependencies = bom.dependencies
    .filter(d => keptRefs.has(d.ref))
    .map(d => Array.isArray(d.dependsOn)
      ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => keptRefs.has(r)) })
      : d);
}
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] node: kept ' + bom.components.length + ' of ' + before + ' components\n');
NFILTER_JS
    node "$_nflt" "$OUT" "$NODE_PROD_SET" || log "node: filter skipped (non-fatal)"
    rm -f "$_nflt" "$NODE_PROD_SET"
fi

# npm workspace-member filter: the file-level exclusion above (the --exclude
# globs built from NON_SHIPPED_DIRS) does not reach an npm workspace member
# registered in package-lock.json, since cdxgen reads that file directly. A
# member whose own directory sits under an excluded tree is dropped, along
# with a dependency only that member reaches (any way at all -- dependencies,
# devDependencies and optionalDependencies alike), unless a kept member
# reaches it too. BOMLENS_INCLUDE_NON_SHIPPED=1 (the same switch the
# file-level exclusion above uses) opts out.
#
# Reads package-lock.json's own "packages" map directly: a workspace member
# is any key that is not the root ("") and does not contain "node_modules/"
# -- the same distinction Cargo.lock draws between a path member (no
# `source`) and a registry crate (`source` present), just expressed in
# npm's own lockfile shape. Resolving one package's dependency name to the
# entry it actually gets replays npm's own directory-nesting resolution
# (walk up from the requiring package's own key, node_modules at a time,
# same as Node's own runtime `require` resolution) rather than trusting a
# declared semver range, and follows a workspace member's own `"link":
# true` node_modules entry through to its real packages/... key. A name
# that resolves nowhere is common and expected here (an optional or
# platform-specific dependency simply not installed) and is just not
# traversed further, unlike Cargo.lock, where every declared dependency
# item is a byte someone else's tooling wrote and MUST resolve, so a miss
# there means the parse itself is wrong.
if [ "${rc:-1}" -eq 0 ] && [ -f package.json ] && [ -f package-lock.json ] \
   && [ -n "$EXCLUDE_NON_SHIPPED" ] \
   && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _nwmf=$(mktemp).js
    cat > "$_nwmf" <<'NWMF_JS'
const fs = require('fs');
const path = require('path');
const [bomPath, lockPath, dirsStr] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components) || !Array.isArray(bom.dependencies)) process.exit(0);

const LOCK_MAX_BYTES = 16 * 1024 * 1024;
const BUDGET_MS = 3000;
let lockText;
try {
  const st = fs.statSync(lockPath);
  if (st.size > LOCK_MAX_BYTES) process.exit(0);
  lockText = fs.readFileSync(lockPath, 'utf8');
} catch (e) { process.exit(0); }
let lock;
try { lock = JSON.parse(lockText); } catch (e) { process.exit(0); }
if (lock.lockfileVersion !== 2 && lock.lockfileVersion !== 3) process.exit(0);
const packages = lock.packages;
if (!packages || typeof packages !== 'object') process.exit(0);

const deadline = Date.now() + BUDGET_MS;
let steps = 0;
function overBudget() { return (++steps & 0xfff) === 0 && Date.now() > deadline; }

const NON_SHIPPED_DIRS = new Set((dirsStr || '').split(/\s+/).filter(Boolean));
const keys = Object.keys(packages);
const isMember = k => k !== '' && !k.includes('node_modules/');
const memberKeys = keys.filter(isMember);
if (memberKeys.length === 0) process.exit(0);

function underExcludedTree(key) {
  return key.split('/').some(seg => NON_SHIPPED_DIRS.has(seg));
}
const excludedMembers = memberKeys.filter(underExcludedTree);
if (excludedMembers.length === 0) process.exit(0);
const keptMembers = memberKeys.filter(k => !underExcludedTree(k));
if (keptMembers.length === 0) process.exit(0);

// Resolve a link entry (a workspace member's own node_modules alias) through
// to the real packages/... key it points at.
function resolveLink(key) {
  let cur = key;
  let hops = 0;
  while (packages[cur] && packages[cur].link && typeof packages[cur].resolved === 'string') {
    if (++hops > 20) return null;   // a link cycle: cannot determine
    cur = packages[cur].resolved;
  }
  return packages[cur] ? cur : null;
}

// Every "node_modules/<name>" suffix anywhere in the lockfile, regardless of
// which directory it hangs off of -- whether a declared dependency has any
// installation trace at all, not just one reachable via the walk-up below.
const installedNames = new Set();
for (const k of keys) {
  const i = k.lastIndexOf('node_modules/');
  if (i !== -1) installedNames.add(k.slice(i + 'node_modules/'.length));
}

function isOptionalDecl(entry, name) {
  if (entry.optionalDependencies && Object.prototype.hasOwnProperty.call(entry.optionalDependencies, name)) return true;
  const pm = entry.peerDependenciesMeta;
  return !!(pm && pm[name] && pm[name].optional === true);
}

function depNamesOf(entry) {
  return Object.keys(Object.assign({},
    entry.dependencies, entry.devDependencies, entry.optionalDependencies, entry.peerDependencies));
}

function resolveDep(fromKey, name) {
  let dir = fromKey;
  for (;;) {
    const candidate = dir === '' ? 'node_modules/' + name : dir + '/node_modules/' + name;
    if (packages[candidate]) return resolveLink(candidate);
    if (dir === '') return null;
    const idx = dir.lastIndexOf('/');
    dir = idx === -1 ? '' : dir.slice(0, idx);
  }
}

// adj holds only the edges that resolved. unresolved holds, per key, the
// declared names that did not -- except an optional (or optional peer) one
// with no installation trace anywhere, which is simply not installed and
// carries no risk either way. A name that failed to resolve is not dropped
// silently: whichever BFS below actually walks through the key that
// declared it decides what that means for the filter (see the comment on
// the kept-side walk).
const adj = new Map();
const unresolved = new Map();
for (const k of keys) {
  if (overBudget()) process.exit(0);
  const entry = packages[k];
  if (!entry || (entry.link && typeof entry.resolved === 'string')) continue;   // links carry no deps of their own
  const targets = [];
  const missing = [];
  for (const name of depNamesOf(entry)) {
    const t = resolveDep(k, name);
    if (t) { targets.push(t); continue; }
    if (isOptionalDecl(entry, name) && !installedNames.has(name)) continue;   // never installed anywhere: not a gap
    missing.push(name);
  }
  adj.set(k, targets);
  if (missing.length) unresolved.set(k, missing);
}

function bfs(starts) {
  const seen = new Set(starts);
  const queue = starts.slice();
  while (queue.length) {
    if (overBudget()) return null;
    const cur = queue.shift();
    for (const next of (adj.get(cur) || [])) if (!seen.has(next)) { seen.add(next); queue.push(next); }
  }
  return seen;
}
const reachedFromKeep = bfs(keptMembers);
const reachedFromExclude = bfs(excludedMembers);
if (!reachedFromKeep || !reachedFromExclude) process.exit(0);

// A name a kept-reachable package declares but this pass could not resolve
// (something other than an optional dependency never installed at all) is
// not a "this drops" signal and not a "this stays" signal either -- it is a
// missing edge in OUR OWN view of a graph that plainly does reach further,
// since something in the kept tree asked for it. Treat every component
// under that name, wherever it sits, as reachable from a kept root: dropping
// it would risk cutting a component a kept member genuinely uses. An
// unresolved name met walking the excluded side is not given the same
// treatment -- skipping it there only leaves something in the SBOM that
// might not have needed to stay, the safe direction. Too many protected
// names at once means this pass cannot really tell what is going on, so it
// stands down entirely rather than lean on a growing exception list.
const PROTECTED_NAME_LIMIT = 50;
const protectedNames = new Set();
for (const k of reachedFromKeep) {
  for (const name of (unresolved.get(k) || [])) protectedNames.add(name);
}
if (protectedNames.size > PROTECTED_NAME_LIMIT) process.exit(0);

const dropKeys = new Set(excludedMembers);
for (const k of reachedFromExclude) if (!reachedFromKeep.has(k)) dropKeys.add(k);
if (dropKeys.size === 0) process.exit(0);

// purl matching carries name@version, not the installed path, so collapse to
// name@version pairs the same conservative way the Cargo filter does: a pair
// reached from a kept root under ANY of its installed locations counts as
// kept.
function nvOf(k) {
  const entry = packages[k];
  if (!entry) return null;
  const name = entry.name || k.slice(k.lastIndexOf('node_modules/') + 'node_modules/'.length);
  return entry.version ? name + '@' + entry.version : null;
}
const keptNV = new Set([...reachedFromKeep].map(nvOf).filter(Boolean));
const dropNV = new Set();
for (const k of dropKeys) {
  const entry = packages[k];
  if (entry && entry.name && protectedNames.has(entry.name)) continue;   // a kept root's own unresolved edge named this
  const nv = nvOf(k);
  if (nv && !keptNV.has(nv)) dropNV.add(nv);
}
if (dropNV.size === 0) process.exit(0);

const refOf = c => c['bom-ref'] || c.purl;
const nvOfPurl = purl => {
  const m = /^pkg:npm\/([^@]+)@([^?]+)/.exec(purl || '');
  return m ? decodeURIComponent(m[1]) + '@' + decodeURIComponent(m[2]) : null;
};
const droppedPurls = [];
const keep = c => {
  const nv = nvOfPurl(c.purl);
  if (!nv || !dropNV.has(nv)) return true;
  droppedPurls.push(c.purl);
  return false;
};
const before = bom.components.length;
bom.components = bom.components.filter(keep);
if (droppedPurls.length === 0) process.exit(0);

const mc = bom.metadata && bom.metadata.component;
const keptRefs = new Set(bom.components.map(refOf));
if (mc) keptRefs.add(mc['bom-ref'] || mc.purl);
// The sub-projects of a mixed or multi-module tree are not in components.
(((bom.metadata && bom.metadata.component) || {}).components || []).forEach(c => keptRefs.add(c['bom-ref'] || c.purl));
bom.dependencies = bom.dependencies
  .filter(d => keptRefs.has(d.ref))
  .map(d => Array.isArray(d.dependsOn) ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => keptRefs.has(r)) }) : d);

function mergeCapped(existing, additions, limit) {
  let shown = [];
  let priorTotal = 0;
  if (existing) {
    const m = /^(.*?)(?: \(\+(\d+) more\))?$/.exec(existing);
    shown = m[1] ? m[1].split(', ').filter(Boolean) : [];
    priorTotal = shown.length + (m[2] ? parseInt(m[2], 10) : 0);
  }
  const merged = shown.concat(additions);
  const total = priorTotal + additions.length;
  let val = merged.slice(0, limit).join(', ');
  const hidden = total - Math.min(limit, merged.length);
  if (hidden > 0) val += ' (+' + hidden + ' more)';
  return val;
}
const LIMIT = 50;
bom.metadata = bom.metadata || {};
const existingProps = bom.metadata.properties || [];
const priorMembers = (existingProps.find(p => p.name === 'bomlens:excluded-members') || {}).value || null;
const priorComponents = (existingProps.find(p => p.name === 'bomlens:excluded-components') || {}).value || null;
const memberList = excludedMembers.map(k => {
  const entry = packages[k];
  const name = (entry && entry.name) || k.split('/').pop();
  return 'npm:' + k + ' (' + name + ')';
});
const props = existingProps.filter(p => p.name !== 'bomlens:excluded-members' && p.name !== 'bomlens:excluded-components');
props.push({ name: 'bomlens:excluded-members', value: mergeCapped(priorMembers, memberList, LIMIT) });
props.push({ name: 'bomlens:excluded-components', value: mergeCapped(priorComponents, droppedPurls, LIMIT) });
bom.metadata.properties = props;

fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] npm: excluded ' + excludedMembers.length + ' workspace member(s), dropped ' + (before - bom.components.length) + ' of ' + before + ' components\n');
NWMF_JS
    node "$_nwmf" "$OUT" package-lock.json "$NON_SHIPPED_DIRS" || log "npm: workspace-member filter skipped (non-fatal)"
    rm -f "$_nwmf"
fi

# Go scope: cdxgen sets scope "optional" on every module go.mod marks
# `// indirect` (it reads the flag as direct vs indirect, and keeps it in the
# cdx:go:indirect property too), and when its own `go list -deps` fails it
# reads go.mod and go.sum, which also name modules the program never compiles
# in (test-only modules, unused packages, another operating system's code).
# So the build graph is listed here with `go list -e -deps ./...` (the ./...
# package pattern cdxgen runs, default flags, so the same readonly or vendor
# mode and the same go.work), once per go.mod as cdxgen's own search finds
# them, for the target platform GO_TARGET_PLATFORM (linux/amd64 unless
# BOMLENS_GO_TARGET_PLATFORM names another; CGO_ENABLED 0 and 1) and for
# whichever of linux/amd64, darwin/amd64 and windows/amd64 it is not. Then,
# for each pkg:golang/ component:
#   - in the target platform's build: scope optional becomes required
#     (cdx:go:indirect is left as it is);
#   - built only for one of the other platforms: scope excluded, with them in
#     bomlens:go-build-platforms (kept, as the code is there for them);
#   - in none of these builds (a module path no build compiles in): dropped
#     and recorded in bomlens:excluded-components, as Maven test scope is.
# -e keeps the modules of the packages that did load. A package that did not
# load (a module that could not be downloaded, a go.sum entry missing after a
# failed go-mod-tidy) says nothing of what it imports, so its module (the
# longest module path of the build list it falls under) counts as built, and
# every module path its module reaches in `go mod graph` is left as cdxgen
# gave it. Nothing is excluded or dropped when that cannot be worked out (the
# package belongs to no listed module or to a main module, go mod graph
# failed), when a listing failed or timed out, when there are more than
# _gscope_max go.mod files, or with BOMLENS_INCLUDE_DEV_DEPENDENCIES=1;
# promotion to required still applies. A module whose path is in the build at
# another version is left alone. A replaced module is listed under the module
# that replaces it, the name cdxgen gives the component (a local replacement
# keeps the original path and has no version, and is never dropped).
_gscope_max=20
_gscope_timeout=120
_gscope_tidy_failed=""
case " $PREP_FAILED " in *" go-mod-tidy "*) _gscope_tidy_failed=1 ;; esac
if [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && command -v go >/dev/null 2>&1 \
   && command -v node >/dev/null 2>&1 && grep -q '"pkg:golang/' "$OUT" 2>/dev/null; then
    [ -z "$_gscope_tidy_failed" ] || log "go: go-mod-tidy failed; packages that do not load are traced through the module graph"
    set -- -name vendor -o -name node_modules -o -name build -o -name test-fixtures -o -name '.?*'
    if [ -n "$EXCLUDE_NON_SHIPPED" ]; then
        for _gscope_x in $NON_SHIPPED_DIRS; do set -- "$@" -o -name "$_gscope_x"; done
        for _gscope_x in $NON_SHIPPED_PATHS; do set -- "$@" -o -path "./$_gscope_x"; done
    fi
    _gscope_all=$(find . -type d \( "$@" \) ! -path . -prune -o -type f -name go.mod -print 2>/dev/null \
        | sed 's|/go\.mod$||' | LC_ALL=C sort)
    set --
    _gscope_mods=$(printf '%s\n' "$_gscope_all" | head -n "$_gscope_max")
    _gscope_list=$(mktemp)
    _gscope_one=$(mktemp)
    _gscope_dir=$(mktemp)
    _gscope_ok=0
    if [ "$(printf '%s\n' "$_gscope_all" | grep -c .)" -gt "$_gscope_max" ]; then
        echo "X more than $_gscope_max go.mod files" >> "$_gscope_list"
    fi
    # One line per package: E <import path> "<error>" when it did not load,
    # MAIN <path> for a main module, M <path>@<version> (and M <path>@ and the
    # replacement's M <path>@<version>) for a dependency.
    # The target platform with cgo off and on, then the other platforms a
    # module may be built only for, each with cgo off.
    _gscope_plats="$GO_TARGET_PLATFORM/0 $GO_TARGET_PLATFORM/1"
    for _gscope_x in linux/amd64 darwin/amd64 windows/amd64; do
        [ "$_gscope_x" = "$GO_TARGET_PLATFORM" ] || _gscope_plats="$_gscope_plats O:$_gscope_x/0"
    done
    _gscope_tmpl='{{if .Error}}E {{.ImportPath}} {{printf "%q" .Error.Err}}{{"\n"}}{{end}}{{with .Module}}{{if .Main}}MAIN {{.Path}}{{else}}M {{.Path}}@{{.Version}}{{"\n"}}M {{.Path}}@{{with .Replace}}{{if .Version}}{{"\n"}}M {{.Path}}@{{.Version}}{{end}}{{end}}{{end}}{{end}}'
    while IFS= read -r _gscope_d; do
        [ -n "$_gscope_d" ] || continue
        _gscope_dok=1
        : > "$_gscope_dir"
        for _gscope_p in $_gscope_plats; do
            _gscope_cgo=${_gscope_p##*/}; _gscope_pf=${_gscope_p%/*}
            _gscope_tag="T"
            case "$_gscope_pf" in O:*) _gscope_pf=${_gscope_pf#O:}; _gscope_tag="O $_gscope_pf" ;; esac
            run_supervised_timeout "$_gscope_timeout" sh -c 'cd "$1" && GOOS="${2%/*}" GOARCH="${2#*/}" CGO_ENABLED="$3" go list -e -deps -f "$4" ./... > "$5" 2>/dev/null' \
                _ "$_gscope_d" "$_gscope_pf" "$_gscope_cgo" "$_gscope_tmpl" "$_gscope_one"
            _gscope_rc=$?
            if [ "$_gscope_rc" -eq 0 ]; then
                sed -e '/^[[:space:]]*$/d' -e "s|^|$_gscope_tag |" "$_gscope_one" >> "$_gscope_dir"
            else
                echo "X go list -e -deps failed in $_gscope_d for $_gscope_pf (rc=$_gscope_rc)" >> "$_gscope_list"
                _gscope_dok=""
                log "go: could not list the build graph of $_gscope_d for $_gscope_pf (go list -e -deps rc=$_gscope_rc); modules outside the build graph are kept"
            fi
        done
        [ -z "$_gscope_dok" ] || _gscope_ok=$((_gscope_ok + 1))
        cat "$_gscope_dir" >> "$_gscope_list"
        # A package that did not load: the module list and the module graph
        # tell which module it belongs to and what that module can reach.
        if grep -q '^[TO].* E ' "$_gscope_dir" 2>/dev/null; then
            if run_supervised_timeout "$_gscope_timeout" sh -c 'cd "$1" && go list -m -e -f "{{.Path}}@{{.Version}}" all > "$2" 2>/dev/null' _ "$_gscope_d" "$_gscope_one"; then
                sed -e '/^[[:space:]]*$/d' -e 's|^|MOD |' "$_gscope_one" >> "$_gscope_list"
            else
                echo "X go list -m all failed in $_gscope_d" >> "$_gscope_list"
            fi
            if run_supervised_timeout "$_gscope_timeout" sh -c 'cd "$1" && go mod graph > "$2" 2>/dev/null' _ "$_gscope_d" "$_gscope_one"; then
                sed -e '/^[[:space:]]*$/d' -e 's|^|G |' "$_gscope_one" >> "$_gscope_list"
            else
                echo "X go mod graph failed in $_gscope_d" >> "$_gscope_list"
            fi
        fi
    done <<EOF
$_gscope_mods
EOF
    if [ "$_gscope_ok" -gt 0 ]; then
        _gscope_drop=1
        if opted_out "${BOMLENS_INCLUDE_DEV_DEPENDENCIES:-}"; then
            _gscope_drop=""
            log "go: modules outside the build graph kept (BOMLENS_INCLUDE_DEV_DEPENDENCIES)"
        fi
        _gscope_js=$(mktemp)
        cat > "$_gscope_js" <<'GOSCOPE_JS'
const fs = require('fs');
const [bomPath, listPath, dropArg, targetArg] = process.argv.slice(2);
const target = targetArg || 'linux/amd64';
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components)) process.exit(0);
// The listing build-prep.sh wrote: T <line> for the target platform, O <os/arch>
// <line> for another platform, where <line> is M <path>@<version>, MAIN
// <path> or E <import path> "<error>"; MOD <path>@<version> (go list -m all),
// G <from> <to> (go mod graph), X <why> when something could not be listed.
// Module paths are compared in lower case, as purls are written.
const built = new Set(), builtPaths = new Set(), mains = new Set(), mods = new Map();
const other = new Map(), graph = new Map(), errored = [], blockers = [];
const pathOf = k => k.slice(0, k.lastIndexOf('@'));
for (const raw of fs.readFileSync(listPath, 'utf8').split('\n')) {
  const l = raw.trim();
  let m;
  if (!l) continue;
  if ((m = /^X (.*)$/.exec(l))) { blockers.push(m[1]); continue; }
  if ((m = /^MOD (\S+)@(\S*)$/.exec(l))) { mods.set(m[1].toLowerCase(), m[2]); continue; }
  if ((m = /^G (\S+) (\S+)$/.exec(l))) {
    const from = m[1].split('@')[0].toLowerCase(), to = m[2].split('@')[0].toLowerCase();
    if (!graph.has(from)) graph.set(from, new Set());
    graph.get(from).add(to);
    continue;
  }
  if (!(m = /^(T|O (\S+)) (.*)$/.exec(l))) continue;
  const platform = m[2], rest = m[3];
  if ((m = /^MAIN (\S+)$/.exec(rest))) { mains.add(m[1].toLowerCase()); continue; }
  if ((m = /^E (\S+) (.*)$/.exec(rest))) {
    // A package with no file for this platform is simply not in its build.
    if (!/build constraints exclude all Go files/.test(m[2])) errored.push(m[1].toLowerCase());
    continue;
  }
  if (!(m = /^M (\S+@\S*)$/.exec(rest))) continue;
  const key = m[1].toLowerCase();
  if (!platform) { built.add(key); builtPaths.add(pathOf(key)); continue; }
  if (!other.has(key)) other.set(key, new Set());
  other.get(key).add(platform);
}
// A package that did not load: its module is in the build, and what that
// module reaches in the module graph may be too.
const maybe = new Set();
for (const imp of new Set(errored)) {
  const owners = [...mods.keys(), ...mains].filter(p => imp === p || imp.startsWith(p + '/'));
  if (owners.length === 0) { blockers.push('package ' + imp + ' did not load and no module of the build list provides it'); continue; }
  const owner = owners.sort((a, b) => b.length - a.length)[0];
  if (mains.has(owner)) { blockers.push('package ' + imp + ' of a main module did not load'); continue; }
  if (mods.get(owner)) { built.add(owner + '@' + mods.get(owner).toLowerCase()); builtPaths.add(owner); }
  owners.forEach(o => maybe.add(o));
}
const todo = [...maybe];
while (todo.length) {
  for (const next of graph.get(todo.pop()) || []) if (!maybe.has(next)) { maybe.add(next); todo.push(next); }
}
// pkg:golang/<path>@<version>[?qualifiers][#subpath], percent-encoded.
function keyOf(purl) {
  const m = /^pkg:golang\/([^?#]+)/.exec(purl || '');
  if (!m) return null;
  const body = m[1];
  const at = body.lastIndexOf('@');
  let name = at >= 0 ? body.slice(0, at) : body;
  let version = at >= 0 ? body.slice(at + 1) : '';
  try { name = decodeURIComponent(name); version = decodeURIComponent(version); } catch (e) { return null; }
  return (name + '@' + version).toLowerCase();
}
const drop = dropArg === '1' && blockers.length === 0 && builtPaths.size > 0;
let promoted = 0, excluded = 0;
const dropped = new Set(), droppedPurls = [];
const visit = (list, top) => {
  for (const c of list || []) {
    if (!c) continue;
    const k = keyOf(c.purl);
    if (k) {
      const p = pathOf(k), v = k.slice(p.length + 1);
      if (built.has(k)) {
        if (c.scope === 'optional') { c.scope = 'required'; promoted++; }
      } else if (drop && top && v && p.includes('.') && !builtPaths.has(p) && !maybe.has(p) && !mains.has(p)) {
        const platforms = [...(other.get(k) || [])].sort();
        if (platforms.length) {
          c.scope = 'excluded';
          c.properties = (c.properties || []).filter(x => x.name !== 'bomlens:go-build-platforms')
            .concat({ name: 'bomlens:go-build-platforms', value: platforms.join(',') });
          excluded++;
        } else {
          dropped.add(c['bom-ref'] || c.purl);
          droppedPurls.push(c.purl);
        }
      }
    }
    if (Array.isArray(c.components)) visit(c.components, false);
  }
};
visit(bom.components, true);
if (dropArg === '1' && blockers.length) {
  process.stderr.write('[build-prep] go: modules outside the build graph are kept, as the graph is not complete: ' + blockers[0] + '\n');
}
if (promoted === 0 && excluded === 0 && dropped.size === 0) process.exit(0);
if (dropped.size) {
  bom.components = bom.components.filter(c => !(c && dropped.has(c['bom-ref'] || c.purl)));
  if (Array.isArray(bom.dependencies)) {
    bom.dependencies = bom.dependencies
      .filter(d => !dropped.has(d.ref))
      .map(d => Array.isArray(d.dependsOn) ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => !dropped.has(r)) }) : d);
  }
  function mergeCapped(existing, additions, limit) {
    let shown = [];
    let priorTotal = 0;
    if (existing) {
      const m = /^(.*?)(?: \(\+(\d+) more\))?$/.exec(existing);
      shown = m[1] ? m[1].split(', ').filter(Boolean) : [];
      priorTotal = shown.length + (m[2] ? parseInt(m[2], 10) : 0);
    }
    const merged = shown.concat(additions);
    const total = priorTotal + additions.length;
    let val = merged.slice(0, limit).join(', ');
    const hidden = total - Math.min(limit, merged.length);
    if (hidden > 0) val += ' (+' + hidden + ' more)';
    return val;
  }
  bom.metadata = bom.metadata || {};
  const props = bom.metadata.properties || [];
  const prior = (props.find(p => p.name === 'bomlens:excluded-components') || {}).value || null;
  bom.metadata.properties = props.filter(p => p.name !== 'bomlens:excluded-components')
    .concat([{ name: 'bomlens:excluded-components', value: mergeCapped(prior, droppedPurls, 50) }]);
}
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] go: ' + promoted + ' indirect module(s) in the ' + target + ' build graph marked required (cdx:go:indirect kept), '
  + excluded + ' built only for another platform marked excluded, ' + dropped.size + ' in no build dropped\n');
GOSCOPE_JS
        node "$_gscope_js" "$OUT" "$_gscope_list" "$_gscope_drop" "$GO_TARGET_PLATFORM" || log "go: scope correction skipped (non-fatal)"
        rm -f "$_gscope_js"
    elif [ -n "$_gscope_mods" ]; then
        log "go: no build graph could be listed; indirect modules keep scope optional"
    fi
    rm -f "$_gscope_list" "$_gscope_one" "$_gscope_dir"
fi

# BOMLENS_MAVEN_INCLUDE_PROVIDED=1 keeps Maven's provided and system
# dependencies, and what they bring in, marked bomlens:mavenScope=provided or
# system.
# Scope filter (Maven, PHP/Composer): cdxgen tags each component's resolved
# scope itself (Maven: compile/runtime -> required, test -> optional,
# provided/system -> excluded; Composer: require -> required, require-dev ->
# optional). Both ecosystems reduce to the same post-filter: drop the
# non-deployable nodes under the ecosystem's own purl prefix, keeping every
# other component, the app root, and anything cdxgen left unscoped, then prune
# the dependency graph to what remains. Guard: only act when cdxgen actually
# populated scopes (at least one node of that purl prefix marked "required")
# -- the syft fallback path emits no scope, and dropping there would gut the
# BOM, so we leave it untouched and recall never regresses. A third argument,
# "any", lets any of the three scope values count: Maven passes it, because when
# cdxgen's dependency tree fails it lists the dependencies written in pom.xml,
# and those carry a scope only when the POM names one (a test or provided one
# then, while a compile dependency usually has none), so "required" is often
# missing although the scopes are there.
run_scope_filter() {
    _sf_purl_prefix="$1"
    _sf_label="$2"
    _sf_guard="${3:-required}"
    [ "${rc:-1}" -eq 0 ] || return 0
    [ -f "$OUT" ] || return 0
    command -v node >/dev/null 2>&1 || return 0
    log "$_sf_label: filtering SBOM to deployable scope"
    _sflt=$(mktemp).js
    cat > "$_sflt" <<'SFILTER_JS'
const fs = require('fs');
const path = require('path');
const [bomPath, purlPrefix, guard, includeProvided] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components)) process.exit(0);
const isTarget = c => (c.purl || '').startsWith(purlPrefix);
const guardScopes = guard === 'any' ? ['required', 'optional', 'excluded'] : ['required'];
const hasScopes = bom.components.some(c => isTarget(c) && guardScopes.includes(c.scope));
if (!hasScopes) process.exit(0);   // scopes not populated (e.g. syft fallback): leave as-is
// Maven: cdxgen writes "excluded" for both provided and system. Maven leaves a
// system dependency off the runtime classpath, so the war and ear plugins, the
// assembly descriptors built on the runtime scope and Spring Boot's repackage
// do not package it: like a provided one, the environment the artifact is
// deployed to supplies it. The one packaging that takes it by a switch is
// Spring Boot's repackage with <includeSystemScope>true</includeSystemScope>;
// a POM that sets it keeps its system dependencies. They are read from the
// pom.xml files here.
const system = new Set();
let systemShipped = false;
const readPoms = (dir, depth) => {
  let entries = [];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
  for (const e of entries) {
    if (e.isDirectory()) {
      if (depth < 8 && !['.git', 'node_modules', 'target', 'src'].includes(e.name)) readPoms(path.join(dir, e.name), depth + 1);
    } else if (e.name === 'pom.xml') {
      let xml = '';
      try { xml = fs.readFileSync(path.join(dir, e.name), 'utf8').replace(/<!--[\s\S]*?-->/g, ''); } catch (err) { continue; }
      if (/<includeSystemScope>\s*true\s*<\/includeSystemScope>/.test(xml)) systemShipped = true;
      for (const block of xml.match(/<dependency>[\s\S]*?<\/dependency>/g) || []) {
        const own = block.replace(/<exclusions>[\s\S]*?<\/exclusions>/g, '');
        const value = tag => ((new RegExp('<' + tag + '>\\s*([^<]*?)\\s*</' + tag + '>').exec(own)) || [])[1];
        if (value('scope') === 'system') system.add(value('groupId') + ':' + value('artifactId'));
      }
    }
  }
};
const maven = purlPrefix === 'pkg:maven/';
if (maven) readPoms('.', 0);
const mark = (c, value) => {
  c.properties = (c.properties || []).filter(p => p.name !== 'bomlens:mavenScope').concat({ name: 'bomlens:mavenScope', value });
};
if (maven) {
  for (const c of bom.components) {
    if (!isTarget(c) || c.scope !== 'excluded') continue;
    const isSystem = system.has(c.group + ':' + c.name);
    if (isSystem && systemShipped) { c.scope = 'required'; mark(c, 'system'); }
    else if (includeProvided) mark(c, isSystem ? 'system' : 'provided');
  }
}
const keep = c => !isTarget(c) || (c.scope !== 'optional'
  && (c.scope !== 'excluded' || (maven && Boolean(includeProvided))));
const before = bom.components.length;
bom.components = bom.components.filter(keep);
const mc = bom.metadata && bom.metadata.component;
const refOf = c => c['bom-ref'] || c.purl;
const keptRefs = new Set(bom.components.map(refOf));
if (mc) keptRefs.add(mc['bom-ref'] || mc.purl);
// The sub-projects of a mixed or multi-module tree are not in components.
(((bom.metadata && bom.metadata.component) || {}).components || []).forEach(c => keptRefs.add(c['bom-ref'] || c.purl));
if (Array.isArray(bom.dependencies)) {
  bom.dependencies = bom.dependencies
    .filter(d => keptRefs.has(d.ref))
    .map(d => Array.isArray(d.dependsOn)
      ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => keptRefs.has(r)) })
      : d);
}
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] ' + purlPrefix + ': kept ' + bom.components.length + ' of ' + before + ' components\n');
SFILTER_JS
    _sf_provided=""
    if opted_out "${BOMLENS_MAVEN_INCLUDE_PROVIDED:-}"; then _sf_provided=1; fi
    node "$_sflt" "$OUT" "$_sf_purl_prefix" "$_sf_guard" "$_sf_provided" || log "$_sf_label: filter skipped (non-fatal)"
    rm -f "$_sflt"
}
if [ -n "${MAVEN_SCOPE_FILTER:-}" ]; then
    run_scope_filter "pkg:maven/" "maven" any
fi
if [ -n "${PHP_SCOPE_FILTER:-}" ]; then
    run_scope_filter "pkg:composer/" "php"
fi

# Development-marker filter: cdxgen marks a development-only component with a
# property of its own ecosystem (npm, pnpm, yarn and bun:
# cdx:npm:package:development=true; uv and Poetry dependency groups:
# cdx:pyproject:group=<group>; Cargo dev-dependencies: cdx:cargo:scope=dev;
# sbt, Crystal and Gleam: their development markers), and the filters above do
# not read those for pnpm workspaces, uv.lock or Poetry. cdxgen marks no Bundler
# group, so for a Gemfile at the scan root the gems declared only in its
# development and test groups are read here (GEMDEV_JS) and count as marked.
# A marker that repeats counts only when every value is a development one. A
# Python package named in the production dependencies of a pyproject.toml is
# not marked, and when those files cannot be read, or a requirements file,
# setup.py, setup.cfg or Pipfile sits outside the non-shipped folders, no
# Python marker is used.
# A marked component, and what only marked components reach, is dropped only
# when nothing else reaches it: the walk starts from the root and from every
# component outside that set, and skips only the edges from the root into a
# marked component (npm markers: from a workspace member too, since cdxgen
# 13.5.0 computes them over the whole workspace, so a package any member's
# production dependencies reach is not marked). An edge from a member into a
# component with any other marker is followed, so what a Cargo or uv workspace
# member lists, its dev-dependencies and dependency groups included, stays.
# The dropped components are recorded in
# bomlens:excluded-components. Guard: the root must be in the dependency graph,
# otherwise nothing is dropped. BOMLENS_INCLUDE_DEV_DEPENDENCIES=1 turns the
# whole filter off (and the npm production filter and the Composer require-dev
# filter above); BOMLENS_NODE_FULL_GRAPH=1 keeps the npm-marked components and
# leaves the other markers in force.
if opted_out "${BOMLENS_INCLUDE_DEV_DEPENDENCIES:-}"; then
    log "dev-marker: development dependencies kept (BOMLENS_INCLUDE_DEV_DEPENDENCIES)"
elif [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _dvnpm=1
    opted_out "${BOMLENS_NODE_FULL_GRAPH:-}" && _dvnpm=""
    _dvgems=$(mktemp)
    if [ -f Gemfile ]; then
        _gdjs=$(mktemp).js
        cat > "$_gdjs" <<'GEMDEV_JS'
// Reads the gems a Gemfile declares only in its development and test groups.
// A conservative line reader, not Ruby: anything it does not recognise (a
// condition, gemspec, eval_gemfile, a declaration over several lines, a group
// option it cannot read) means nothing is reported. With a Gemfile.lock, every
// name in its DEPENDENCIES must be one the reader saw. The Gemfile must be the
// one Bundler manifest in the tree: another Gemfile or Gemfile.lock below it,
// or a gemspec anywhere, may declare the same gems for production.
const fs = require('fs');
const path = require('path');
const [gemfile, lockfile] = process.argv.slice(2);
const DEV = new Set(['development', 'test']);
const give_up = why => {
  process.stderr.write('[build-prep] ruby: Gemfile groups not read (' + why + '); no gem dropped as development-only\n');
  process.exit(0);
};
const top = path.dirname(gemfile);
// 8 folders deep (a deeper folder means nothing is reported); installed gems,
// packages and virtual environments are not manifests of this project.
const OTHERS_SKIP = new Set(['vendor', 'node_modules', '.git', '.venv', 'venv']);
const others = (dir, depth) => {
  let ents;
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return null; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (OTHERS_SKIP.has(e.name)) continue;
      if (depth >= 8) give_up(path.relative(top, p) + ' is deeper than 8 folders and was not searched');
      const hit = others(p, depth + 1);
      if (hit) return hit;
    } else if (/\.gemspec$/.test(e.name) || (depth > 0 && (e.name === 'Gemfile' || e.name === 'Gemfile.lock'))) {
      return path.relative(top, p);
    }
  }
  return null;
};
const other = others(top, 0);
if (other) give_up(other + ' found');
let src;
try { src = fs.readFileSync(gemfile, 'utf8'); } catch (e) { process.exit(0); }
const one = /^\s*(?::([A-Za-z_]\w*)|"([^"\\#]*)"|'([^'\\]*)')\s*$/;
const list = s => {
  s = s.trim();
  if (s.startsWith('[')) { if (!s.endsWith(']')) return null; s = s.slice(1, -1); }
  const out = [];
  for (const part of s.split(',')) { const m = one.exec(part); if (!m) return null; out.push(m[1] || m[2] || m[3]); }
  return out.length ? out : null;
};
const stack = [];
const optNames = new Set();
const gems = new Map();
const lines = src.split(/\r?\n/);
for (let i = 0; i < lines.length; i++) {
  const line = lines[i].replace(/^\s*#.*$/, '').replace(/\s+#.*$/, '').trim();
  const at = 'line ' + (i + 1);
  if (!line) continue;
  let m;
  if (line === 'end') { if (!stack.length) give_up(at); stack.pop(); continue; }
  if ((m = /^group\s*\(?\s*(.+?)\s*\)?\s+do(\s*\|[^|]*\|)?$/.exec(line))) {
    // `group :x, optional: true do`: the option is read, any other is not.
    const optRe = /\s*,\s*(?:optional:\s*true|:optional\s*=>\s*true)\s*$/;
    const isOpt = optRe.test(m[1]);
    const g = list(m[1].replace(optRe, '')); if (!g) give_up(at);
    if (isOpt) for (const n of g) optNames.add(String(n));
    stack.push(g); continue;
  }
  if (/^(platforms?|source|git|github|path)\b[^{}]*\sdo(\s*\|[^|]*\|)?$/.test(line)) { stack.push([]); continue; }
  if (/^(source|ruby|git_source|plugin)\b/.test(line)) {
    if ((line.match(/\{/g) || []).length !== (line.match(/\}/g) || []).length || /\sdo\b/.test(line)) give_up(at);
    continue;
  }
  if ((m = /^gem\s*\(?\s*(["'])([A-Za-z0-9_.-]+)\1(.*)$/.exec(line))) {
    const rest = m[3];
    if (/[,\\]\s*$/.test(rest) || /\sdo\b|\{/.test(rest)) give_up(at);
    let own = [];
    if (/group/.test(rest)) {
      const o = /(?:\bgroups?:|:groups?\s*=>)\s*(\[[^\]]*\]|:\w+|"[^"]*"|'[^']*')/.exec(rest);
      if (!o) give_up(at);
      own = list(o[1]); if (!own) give_up(at);
    }
    const groups = new Set([].concat(...stack, own));
    if (!groups.size) groups.add('default');
    const name = m[2].toLowerCase();
    const seen = gems.get(name) || new Set();
    for (const g of groups) seen.add(String(g));
    gems.set(name, seen);
    continue;
  }
  give_up(at);
}
if (stack.length) give_up('unclosed block');
if (lockfile && fs.existsSync(lockfile)) {
  let inDeps = false;
  for (const l of fs.readFileSync(lockfile, 'utf8').split(/\r?\n/)) {
    if (/^\S/.test(l)) { inDeps = l.trim() === 'DEPENDENCIES'; continue; }
    if (!inDeps) continue;
    const d = /^ {2}([^\s!(]+)/.exec(l);
    if (d && !gems.has(d[1].toLowerCase())) give_up('Gemfile.lock lists ' + d[1]);
  }
}
const dev = [...gems].filter(([, g]) => [...g].every(x => DEV.has(x))).map(([n]) => n).sort();
const optional = [...gems].filter(([, g]) => [...g].every(x => optNames.has(x))).map(([n]) => 'optional:' + n).sort();
const out = dev.concat(optional);
if (out.length) process.stdout.write(out.join('\n') + '\n');
GEMDEV_JS
        node "$_gdjs" Gemfile Gemfile.lock > "$_dvgems" || : > "$_dvgems"
        rm -f "$_gdjs"
        [ -s "$_dvgems" ] && log "ruby: development/test-only gems in Gemfile (optional:NAME = optional group): $(tr '\n' ' ' < "$_dvgems")"
    fi
    _dvflt=$(mktemp).js
    cat > "$_dvflt" <<'DEVFILTER_JS'
const fs = require('fs');
const path = require('path');
const [bomPath, npmMarkers, gemListPath, nonShippedDirs] = process.argv.slice(2);
const nonShipped = new Set((nonShippedDirs || '').toLowerCase().split(/\s+/).filter(Boolean));
const say = s => process.stderr.write('[build-prep] dev-marker: ' + s + '\n');
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
// The gem list holds one name per line; "optional:<name>" is a gem declared
// only in groups Bundler leaves out unless asked (group ..., optional: true).
let devGems = new Set();
const optionalGems = new Set();
try {
  for (const l of fs.readFileSync(gemListPath, 'utf8').split('\n').filter(Boolean)) {
    if (l.startsWith('optional:')) optionalGems.add(l.slice(9)); else devGems.add(l);
  }
} catch (e) { /* no Gemfile */ }
// Optional-group gems stay in the SBOM, marked scope optional (CycloneDX), before
// the graph checks below so the mark does not depend on a dependency graph.
if (optionalGems.size > 0 && Array.isArray(bom.components)) {
  let marked = 0;
  for (const c of bom.components) {
    const m = /^pkg:gem\/([^@?#]+)/.exec(c.purl || '');
    if (m && optionalGems.has(decodeURIComponent(m[1]).toLowerCase()) && (!c.scope || c.scope === 'required')) { c.scope = 'optional'; marked++; }
  }
  if (marked > 0) {
    fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
    say('marked ' + marked + ' gem(s) from optional Gemfile groups as scope optional');
  }
}
if (!Array.isArray(bom.components) || !Array.isArray(bom.dependencies)) process.exit(0);
const mc = bom.metadata && bom.metadata.component;
const rootRef = mc && (mc['bom-ref'] || mc.purl);
const edges = new Map(bom.dependencies.map(d => [d.ref, Array.isArray(d.dependsOn) ? d.dependsOn : []]));
if (!rootRef || !edges.has(rootRef)) process.exit(0);
const purlName = (c, type) => {
  const m = new RegExp('^pkg:' + type + '/([^@?#]+)').exec(c.purl || '');
  try { return m ? decodeURIComponent(m[1]).toLowerCase() : ''; } catch (e) { return ''; }
};
const prop = (c, n) => (c.properties || []).filter(p => p.name === n).map(p => String(p.value));
// A marker can repeat with different values (a crate that is both a dependency
// and a dev-dependency); it counts only when every value is a development one.
const every = (c, n, isDev) => { const v = prop(c, n); return v.length > 0 && v.every(isDev); };

// cdx:pyproject:group says a package is listed in a dependency group, not that
// it is used only there. The production dependencies of every pyproject.toml
// under the root ([project] dependencies and optional-dependencies,
// [tool.poetry.dependencies]) are read with a small reader, not a TOML parser:
// when the root has no pyproject.toml or a file is one it cannot follow, no
// Python marker is used. The walk goes 8 folders deep (a deeper folder outside
// the non-shipped ones means no Python marker is used) and skips vendor,
// node_modules, .git and virtual environments.
const pep503 = s => s.toLowerCase().replace(/[-_.]+/g, '-');
// A requirements file, setup.py, setup.cfg or Pipfile outside the non-shipped
// folders may declare production dependencies this reader does not see, so
// one of them also means no Python marker is used.
const OTHER_PY = /^(requirements[^/]*\.txt|setup\.py|setup\.cfg|Pipfile)$/;
const readPyProd = () => {
  const SKIP = new Set(['node_modules', '.git', '.venv', 'venv', 'vendor', '.tox', '.nox', '__pypackages__', 'site-packages']);
  if (!fs.existsSync('pyproject.toml')) { say('python: no pyproject.toml at the scan root; no Python package dropped as development-only'); return null; }
  const files = [];
  let other = null;
  let deep = null;
  const walk = (dir, depth, shipped) => {
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of ents) {
      if (e.isDirectory()) {
        if (SKIP.has(e.name)) continue;
        const sub = shipped && !nonShipped.has(e.name.toLowerCase());
        if (depth < 8) walk(path.join(dir, e.name), depth + 1, sub);
        else if (sub && !deep) deep = path.join(dir, e.name);
      } else if (e.isFile() && e.name === 'pyproject.toml') files.push(path.join(dir, e.name));
      else if (e.isFile() && shipped && !other && OTHER_PY.test(e.name)) other = path.join(dir, e.name);
    }
  };
  walk('.', 0, true);
  if (deep) { say('python: ' + deep.replace(/^\.\//, '') + ' is deeper than 8 folders and was not searched; no Python package dropped as development-only'); return null; }
  if (other) { say('python: ' + other.replace(/^\.\//, '') + ' may declare production dependencies; no Python package dropped as development-only'); return null; }
  if (files.length > 1000) { say('python: too many pyproject.toml files; no Python package dropped as development-only'); return null; }
  const names = new Set();
  for (const f of files) {
    let text;
    try { text = fs.readFileSync(f, 'utf8'); } catch (e) { return null; }
    const got = pyprojectNames(text);
    if (!got) { say('python: ' + f.replace(/^\.\//, '') + ' not read; no Python package dropped as development-only'); return null; }
    for (const n of got) names.add(n);
  }
  return names;
};
// Key path: dotted segments, bare or quoted.
const keyPath = s => {
  const out = [];
  let rest = s.trim();
  while (rest.length) {
    const m = /^(?:"([^"\\]*)"|'([^']*)'|([A-Za-z0-9_-]+))\s*(?:\.\s*|$)/.exec(rest);
    if (!m) return null;
    out.push(m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3]);
    rest = rest.slice(m[0].length);
  }
  return out.length ? out : null;
};
// Reads one value from text[i...]: returns its source and where it ends, or
// null for a value the reader does not follow. Strings, arrays and inline
// tables may span lines; comments outside strings are dropped.
const readValue = (text, i) => {
  let out = '';
  let depth = 0;
  while (i < text.length) {
    const ch = text[i];
    if (text.startsWith('"""', i) || text.startsWith("'''", i)) {
      const q = text.substr(i, 3);
      const end = text.indexOf(q, i + 3);
      if (end < 0) return null;
      out += '""';
      i = end + 3;
      while (text[i] === q[0]) i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < text.length && text[j] !== ch && text[j] !== '\n') j += (ch === '"' && text[j] === '\\') ? 2 : 1;
      if (text[j] !== ch) return null;
      out += text.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    if (ch === '#') { while (i < text.length && text[i] !== '\n') i++; continue; }
    if (ch === '[' || ch === '{') depth++;
    if (ch === ']' || ch === '}') { depth--; if (depth < 0) return null; }
    if (ch === '\n' && depth === 0) break;
    out += ch;
    i++;
  }
  if (depth !== 0) return null;
  return { src: out.trim(), end: i };
};
const stringArray = src => {
  if (!/^\[[\s\S]*\]$/.test(src)) return null;
  let rest = src.slice(1, -1);
  const out = [];
  for (;;) {
    rest = rest.replace(/^\s+/, '');
    if (!rest.length) return out;
    const m = /^(?:"((?:[^"\\\n]|\\.)*)"|'([^'\n]*)')\s*(,|$)/.exec(rest);
    if (!m) return null;
    out.push(m[1] !== undefined ? m[1] : m[2]);
    rest = rest.slice(m[0].length);
  }
};
const pyprojectNames = text => {
  const names = new Set();
  let table = [];
  let i = 0;
  const addReq = s => {
    const m = /^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:[\[(;<>=!~@ ]|$)/.exec(s);
    if (!m) return false;
    names.add(pep503(m[1]));
    return true;
  };
  while (i < text.length) {
    const nl = text.indexOf('\n', i);
    const raw = text.slice(i, nl < 0 ? text.length : nl);
    const line = raw.trim();
    if (!line || line.startsWith('#')) { i = nl < 0 ? text.length : nl + 1; continue; }
    let m;
    if ((m = /^\[\[([^\]]*)\]\]\s*(?:#.*)?$/.exec(line))) {
      table = keyPath(m[1]); if (!table) return null; table = ['[]'].concat(table);
      i = nl < 0 ? text.length : nl + 1; continue;
    }
    if ((m = /^\[([^\]]*)\]\s*(?:#.*)?$/.exec(line))) {
      table = keyPath(m[1]); if (!table) return null;
      i = nl < 0 ? text.length : nl + 1; continue;
    }
    const eq = /^((?:"[^"\\]*"|'[^']*'|[A-Za-z0-9_.\s-])+?)\s*=\s*/.exec(raw.replace(/^\s+/, ''));
    if (!eq) return null;
    const key = keyPath(eq[1]);
    if (!key) return null;
    const v = readValue(text, i + (raw.length - raw.replace(/^\s+/, '').length) + eq[0].length);
    if (!v) return null;
    const full = table.concat(key).join('\u0000');
    const at = p => full === p.join('\u0000');
    const under = p => full.startsWith(p.join('\u0000') + '\u0000') && full.split('\u0000').length === p.length + 1;
    if (at(['project', 'dependencies']) || under(['project', 'optional-dependencies'])) {
      const arr = stringArray(v.src);
      if (!arr) return null;
      for (const s of arr) if (!addReq(s)) return null;
    } else if (at(['project', 'dynamic'])) {
      const arr = stringArray(v.src);
      if (!arr || arr.includes('dependencies') || arr.includes('optional-dependencies')) return null;
    } else if (full.startsWith(['tool', 'poetry', 'dependencies', ''].join('\u0000'))) {
      const k = full.split('\u0000')[3];
      if (k.toLowerCase() !== 'python') names.add(pep503(k));
    } else if (at(['project']) || at(['tool']) || at(['tool', 'poetry']) || at(['tool', 'poetry', 'dependencies'])
        || at(['project', 'optional-dependencies'])) {
      return null; // a whole table written inline
    }
    i = v.end < text.length ? v.end + 1 : text.length;
  }
  return names;
};
const pyMarked = bom.components.some(c => prop(c, 'cdx:pyproject:group').length);
const pyProd = pyMarked ? readPyProd() : null;

// cdxgen merges one package found in several npm projects of the tree into
// one component that lists each lock file (internal:SrcFile) but keeps the
// development marker of one of them only. So a package marked development
// that came from more than one file is checked in each of them: when any npm
// lock lists that name and version without "dev": true, or a file cannot be
// read as an npm lock, a project there may ship it and the marker is not used.
const lockCache = new Map();
const readLock = f => {
  if (!lockCache.has(f)) {
    let doc = null;
    if (/(^|\/)(package-lock|npm-shrinkwrap)\.json$/.test(f) && !f.split('/').includes('..') && !path.isAbsolute(f)) {
      try { doc = JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { doc = null; }
    }
    lockCache.set(f, doc);
  }
  return lockCache.get(f);
};
// Whether the lock lists name@version, and whether every entry is dev; null
// when the lock does not list it.
const lockDev = (doc, name, version) => {
  const found = [];
  if (doc.packages && typeof doc.packages === 'object') {
    for (const [k, v] of Object.entries(doc.packages)) {
      if (v && (k === 'node_modules/' + name || k.endsWith('/node_modules/' + name)) && v.version === version) found.push(v.dev === true);
    }
  } else if (doc.dependencies && typeof doc.dependencies === 'object') {
    const walk = (deps, depth) => {
      for (const [k, v] of Object.entries(deps)) {
        if (!v || typeof v !== 'object') continue;
        if (k === name && v.version === version) found.push(v.dev === true);
        if (depth < 50 && v.dependencies && typeof v.dependencies === 'object') walk(v.dependencies, depth + 1);
      }
    };
    walk(doc.dependencies, 0);
  }
  return found.length ? found.every(Boolean) : null;
};
const npmDevInEveryLock = c => {
  const files = [...new Set(prop(c, 'internal:SrcFile').concat(prop(c, 'SrcFile')))];
  if (files.length < 2) return true;
  const m = /^pkg:npm\/(.+)@([^@?#]+)/.exec(c.purl || '');
  if (!m) return true;
  let name, version;
  try { name = decodeURIComponent(m[1]); version = decodeURIComponent(m[2]); } catch (e) { return false; }
  for (const f of files) {
    const doc = readLock(f);
    if (!doc) return false;
    const dev = lockDev(doc, name, version);
    if (dev === false) return false;
  }
  return true;
};
const npmDev = c => npmMarkers === '1' && every(c, 'cdx:npm:package:development', v => v === 'true') && npmDevInEveryLock(c);
const otherDev = c =>
  (pyProd !== null && every(c, 'cdx:pyproject:group', g => g !== 'main') && !pyProd.has(pep503(purlName(c, 'pypi'))))
  || every(c, 'cdx:cargo:scope', v => v === 'dev')
  || every(c, 'cdx:sbt:package:development', v => v === 'true')
  || every(c, 'cdx:crystal:scope', v => v === 'development')
  || every(c, 'cdx:gleam:scope', v => v === 'development')
  || (devGems.size > 0 && devGems.has(purlName(c, 'gem')));
const refOf = c => c['bom-ref'] || c.purl;
const byRef = new Map(bom.components.map(c => [refOf(c), c]));
const npmMarked = new Set(bom.components.filter(npmDev).map(refOf));
const marked = new Set(bom.components.filter(c => npmDev(c) || otherDev(c)).map(refOf));
if (marked.size === 0) process.exit(0);
// The root, a workspace member cdxgen lists only in the graph, and a member it
// lists as an application component declare dependencies; anything else is a
// package depending on another.
const isProject = r => {
  if (r === rootRef) return true;
  const c = byRef.get(r);
  return !c || c.type === 'application'
    || (c.properties || []).some(p => p.name === 'internal:is_workspace' && p.value === 'true');
};
// The development side: the marked components and what they reach. An npm
// package is judged by its own marker only (cdxgen sets it from what the
// production dependencies reach), and so is a crate with a non-dev scope.
const devSide = new Set(marked);
const pending = [...marked];
while (pending.length) {
  for (const m of edges.get(pending.shift()) || []) {
    const c = byRef.get(m);
    if (devSide.has(m) || !c || isProject(m) || /^pkg:npm\//.test(c.purl || '')
      || prop(c, 'cdx:cargo:scope').some(v => v !== 'dev')) continue;
    devSide.add(m);
    pending.push(m);
  }
}
// What reaches it from outside that side keeps it.
const skip = (n, m) => marked.has(m) && (n === rootRef || (npmMarked.has(m) && isProject(n)));
const seeds = [rootRef];
for (const r of new Set([...edges.keys(), ...byRef.keys()])) if (r !== rootRef && !devSide.has(r)) seeds.push(r);
const reached = new Set(seeds);
const queue = [...seeds];
while (queue.length) {
  const n = queue.shift();
  for (const m of edges.get(n) || []) {
    if (reached.has(m) || skip(n, m)) continue;
    reached.add(m);
    queue.push(m);
  }
}
const drop = new Set([...devSide].filter(r => !reached.has(r) && byRef.has(r)));
if (drop.size === 0) process.exit(0);
const before = bom.components.length;
const droppedPurls = bom.components.filter(c => drop.has(refOf(c))).map(c => c.purl || refOf(c));
bom.components = bom.components.filter(c => !drop.has(refOf(c)));
bom.dependencies = bom.dependencies
  .filter(d => !drop.has(d.ref))
  .map(d => Array.isArray(d.dependsOn)
    ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => !drop.has(r)) })
    : d);
function mergeCapped(existing, additions, limit) {
  let shown = [];
  let priorTotal = 0;
  if (existing) {
    const m = /^(.*?)(?: \(\+(\d+) more\))?$/.exec(existing);
    shown = m[1] ? m[1].split(', ').filter(Boolean) : [];
    priorTotal = shown.length + (m[2] ? parseInt(m[2], 10) : 0);
  }
  const merged = shown.concat(additions);
  const total = priorTotal + additions.length;
  let val = merged.slice(0, limit).join(', ');
  const hidden = total - Math.min(limit, merged.length);
  if (hidden > 0) val += ' (+' + hidden + ' more)';
  return val;
}
bom.metadata = bom.metadata || {};
const existingProps = bom.metadata.properties || [];
const priorComponents = (existingProps.find(p => p.name === 'bomlens:excluded-components') || {}).value || null;
bom.metadata.properties = existingProps.filter(p => p.name !== 'bomlens:excluded-components')
  .concat([{ name: 'bomlens:excluded-components', value: mergeCapped(priorComponents, droppedPurls, 50) }]);
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
say('dropped ' + drop.size + ' development-only component(s), kept ' + bom.components.length + ' of ' + before);
DEVFILTER_JS
    _dvns=""
    [ -n "${EXCLUDE_NON_SHIPPED:-}" ] && _dvns="${NON_SHIPPED_DIRS:-}"
    node "$_dvflt" "$OUT" "${_dvnpm:-0}" "$_dvgems" "$_dvns" || log "dev-marker: filter skipped (non-fatal)"
    rm -f "$_dvflt" "$_dvgems"
fi

# Bundler as a resolver: cdxgen adds pkg:gem/bundler at the version a
# Gemfile.lock records under BUNDLED WITH (marked cdx:gem:bundledWith), and
# hangs it under the project. That is the Bundler release that wrote the lock
# (for a tree without a lock, the one in this image that resolved it), not a
# gem the application declares. It is dropped unless the project does declare
# it: a Gemfile `gem "bundler"`, a gemspec runtime dependency on it, a
# Gemfile.lock line naming it under DEPENDENCIES or under a gem's specs, or an
# edge from another gem in the dependency graph. The dropped component is
# recorded in bomlens:excluded-components. BOMLENS_INCLUDE_DEV_DEPENDENCIES=1
# keeps it, along with the development dependencies.
if opted_out "${BOMLENS_INCLUDE_DEV_DEPENDENCIES:-}"; then
    :
elif [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1 \
     && grep -q '"cdx:gem:bundledWith"' "$OUT" 2>/dev/null; then
    _bwlist=$(mktemp)
    find . -maxdepth 8 \( -name .git -o -name node_modules -o -name vendor \) -prune -o -type f \
        \( -name Gemfile -o -name 'Gemfile*.lock' -o -name gems.rb -o -name gems.locked -o -name '*.gemspec' \) \
        -print 2>/dev/null > "$_bwlist" || true
    _bwjs=$(mktemp).js
    cat > "$_bwjs" <<'BUNDLEDWITH_JS'
const fs = require('fs');
const [bomPath, listPath] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components)) process.exit(0);
const refOf = c => c['bom-ref'] || c.purl;
const isBundledWith = c => /^pkg:gem\/bundler@/.test(c.purl || '')
  && (c.properties || []).some(p => p.name === 'cdx:gem:bundledWith' && String(p.value) === 'true');
const targets = bom.components.filter(isBundledWith);
if (!targets.length) process.exit(0);
// Declared by the project in one of its Bundler manifests.
const files = (() => { try { return fs.readFileSync(listPath, 'utf8').split('\n').filter(Boolean); } catch (e) { return []; } })();
const declares = f => {
  let text;
  try { text = fs.readFileSync(f, 'utf8'); } catch (e) { return false; }
  const base = f.split('/').pop();
  if (/\.gemspec$/.test(base)) {
    return /add_(runtime_)?dependency\s*\(?\s*["']bundler["']/.test(text);
  }
  if (/(\.lock|\.locked)$/.test(base)) {
    // "bundler" under DEPENDENCIES, or as a gem's own requirement in the specs
    // of GEM, GIT or PATH (indented six). CHECKSUMS lists the resolving
    // Bundler too (Bundler 2.6 and later), and does not count.
    let section = '';
    for (const line of text.split(/\r?\n/)) {
      if (/^\S/.test(line)) { section = line.trim(); continue; }
      if (section === 'DEPENDENCIES' && /^  bundler(?=[\s(!]|$)/.test(line)) return true;
      if (/^(GEM|GIT|PATH)$/.test(section) && /^      bundler(?=[\s(]|$)/.test(line)) return true;
    }
    return false;
  }
  return /^\s*gem\s*\(?\s*["']bundler["']/m.test(text);
};
if (files.some(declares)) process.exit(0);
// Another gem requiring it keeps it; the project's own edge does not count.
const byRef = new Map(bom.components.map(c => [refOf(c), c]));
const isProject = r => {
  const c = byRef.get(r);
  return !c || c.type === 'application';
};
const drop = new Set();
for (const t of targets) {
  const ref = refOf(t);
  const needed = (bom.dependencies || []).some(d => !isProject(d.ref) && d.ref !== ref
    && Array.isArray(d.dependsOn) && d.dependsOn.includes(ref));
  if (!needed) drop.add(ref);
}
if (!drop.size) process.exit(0);
const droppedPurls = bom.components.filter(c => drop.has(refOf(c))).map(c => c.purl || refOf(c));
bom.components = bom.components.filter(c => !drop.has(refOf(c)));
if (Array.isArray(bom.dependencies)) {
  bom.dependencies = bom.dependencies
    .filter(d => !drop.has(d.ref))
    .map(d => Array.isArray(d.dependsOn)
      ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => !drop.has(r)) })
      : d);
}
function mergeCapped(existing, additions, limit) {
  let shown = [];
  let priorTotal = 0;
  if (existing) {
    const m = /^(.*?)(?: \(\+(\d+) more\))?$/.exec(existing);
    shown = m[1] ? m[1].split(', ').filter(Boolean) : [];
    priorTotal = shown.length + (m[2] ? parseInt(m[2], 10) : 0);
  }
  const merged = shown.concat(additions);
  const total = priorTotal + additions.length;
  let val = merged.slice(0, limit).join(', ');
  const hidden = total - Math.min(limit, merged.length);
  if (hidden > 0) val += ' (+' + hidden + ' more)';
  return val;
}
bom.metadata = bom.metadata || {};
const existingProps = bom.metadata.properties || [];
const priorComponents = (existingProps.find(p => p.name === 'bomlens:excluded-components') || {}).value || null;
bom.metadata.properties = existingProps.filter(p => p.name !== 'bomlens:excluded-components')
  .concat([{ name: 'bomlens:excluded-components', value: mergeCapped(priorComponents, droppedPurls, 50) }]);
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] ruby: dropped the Bundler that resolved the lock (' + droppedPurls.join(', ')
  + '); the project does not declare it\n');
BUNDLEDWITH_JS
    node "$_bwjs" "$OUT" "$_bwlist" || log "ruby: Bundler resolver filter skipped (non-fatal)"
    rm -f "$_bwjs" "$_bwlist"
fi

# Non-shipped path filter: the --exclude globs keep cdxgen from reading the
# NON_SHIPPED_PATHS folders, and this drops a component that still names only
# such a location, in internal:SrcFile or its identity evidence (cdxgen 13
# reports gradle/wrapper/gradle-wrapper.jar as a file component that way). A
# component with any other location stays.
if [ "${rc:-1}" -eq 0 ] && [ -n "$EXCLUDE_NON_SHIPPED" ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _nspflt=$(mktemp).js
    cat > "$_nspflt" <<'NSPATH_JS'
const fs = require('fs');
const [bomPath, paths] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components)) process.exit(0);
const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const list = paths.split(/\s+/).filter(Boolean);
if (!list.length) process.exit(0);
const re = new RegExp('(^|/)(' + list.map(esc).join('|') + ')/', 'i');
const locations = c => {
  const out = (c.properties || [])
    .filter(p => p.name === 'internal:SrcFile' || p.name === 'SrcFile')
    .map(p => String(p.value));
  const ev = c.evidence && c.evidence.identity;
  for (const id of Array.isArray(ev) ? ev : (ev ? [ev] : [])) {
    if (id.concludedValue) out.push(String(id.concludedValue));
    for (const m of id.methods || []) if (m.value) out.push(String(m.value));
  }
  return out;
};
const dropped = [];
bom.components = bom.components.filter(c => {
  const locs = locations(c);
  if (locs.length && locs.every(l => re.test(l))) { dropped.push(c['bom-ref'] || c.purl); return false; }
  return true;
});
if (!dropped.length) process.exit(0);
const drop = new Set(dropped);
if (Array.isArray(bom.dependencies)) {
  bom.dependencies = bom.dependencies
    .filter(d => !drop.has(d.ref))
    .map(d => Array.isArray(d.dependsOn)
      ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => !drop.has(r)) })
      : d);
}
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] non-shipped: dropped ' + dropped.length + ' component(s) found only under ' + list.join(', ') + '\n');
NSPATH_JS
    node "$_nspflt" "$OUT" "$NON_SHIPPED_PATHS" || log "non-shipped: path filter skipped (non-fatal)"
    rm -f "$_nspflt"
fi

# Maven non-deployed-module filter: the scope filter above keeps a component the
# moment ANY reactor module needs it at compile/runtime scope, but cdxgen tags
# scope once per component for the whole reactor -- it does not know that the
# one module reaching a dependency at that scope is itself never deployed (a
# test-support or demo module some projects keep in the same reactor, distinct
# from a source-tree TEST FOLDER, which the source-scan exclusion earlier in
# this file already leaves out of cdxgen's input entirely). Find those modules
# from the pom tree itself (maven-deploy-plugin's effective `skip`, walking
# parent/relativePath and resolving `${property}` references with no `mvn`
# invocation), then drop only what is reachable from one of
# them and NOT reachable from any module that does deploy. A component no
# reactor module's dependency graph reaches at all is left alone (cdxgen may
# simply not have recorded that edge, not that nothing needs it), and a kept
# module cdxgen gave no dependency-graph entry to at all makes the whole graph
# untrustworthy for this pass, so the filter stands down rather than guess.
# BOMLENS_MAVEN_FULL_GRAPH=1 (the same switch as the scope filter above) opts
# out, since both exist to answer the same "give me the full reactor graph"
# request.
#
# Runs under this same file's own `command -v node` (this file already runs
# node for the scope filter above and several other passes), inside the
# cdxgen sibling container -- the CLI's stage-1 container and the web UI's
# entrypoint.sh-launched sibling both run from a cdxgen image, and cdxgen
# itself is a Node.js CLI, so node is present at both the places this file
# runs from by construction, not by a separate check.
if [ "${rc:-1}" -eq 0 ] && [ -f pom.xml ] && ! opted_out "${BOMLENS_MAVEN_FULL_GRAPH:-}" \
   && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _mndf=$(mktemp).js
    cat > "$_mndf" <<'MNDF_JS'
const fs = require('fs');
const path = require('path');
const [bomPath] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components) || !Array.isArray(bom.dependencies)) process.exit(0);

// Minimal recursive-descent XML parser (no deps): elements, nested elements,
// direct text, comments, <?xml?>, self-closing tags, CDATA (skipped whole --
// nothing this script reads lives inside one; an antrun plugin's
// <replacevalue> can legitimately hold Java source with its own < and >, a
// real construct real pom.xml files use). Does not handle entities beyond the
// five XML builtins -- pom.xml needs no more for the fields this reads
// (parent/relativePath, modules, properties, plugin config).
//
// The tag matcher uses a sticky regex against a fixed lastIndex rather than
// `src.slice(i)`: slicing copies everything from i to the end of the file on
// EVERY tag, which is O(n) per tag and O(n^2) over a whole real pom.xml (a
// large multi-module reactor's shared parent pom, read once per descendant
// walking its chain, made this seconds-to-minutes rather than milliseconds).
// The close-tag check uses `startsWith` at a position for the same reason.
// A construct this parser does not recognize (as CDATA is handled, this is
// now only something stranger still, like a stray processing instruction)
// must never leave `i` unmoved -- that would spin forever rather than just
// skip one node, so progress is asserted explicitly, at both the recursive
// and the top level.
// Belt and suspenders beyond CDATA handling and the progress checks below: a
// pom.xml this parser has some OTHER, still-unknown way to mishandle must
// never be able to hang the whole scan or exhaust memory on it. A byte cap
// (real pom.xml files are a few KB to a couple hundred KB; the reactor's own
// files here top out under 60KB) and a wall-clock budget checked periodically
// during parsing (real parses finish in low single-digit milliseconds) turn
// "unknown parser bug on someone's pom.xml" into "this module's skip status
// could not be determined", which safely resolves to false -- not a hang.
const POM_MAX_BYTES = 2 * 1024 * 1024;
const POM_PARSE_BUDGET_MS = 2000;
const TAG_RE = /<([A-Za-z_][\w.:-]*)((?:\s+[^>]*?)?)(\/?)>/y;
function parseXml(src) {
  if (src.length > POM_MAX_BYTES) return null;
  src = src.replace(/<\?[\s\S]*?\?>/g, '').replace(/<!--[\s\S]*?-->/g, '');
  let i = 0;
  const n = src.length;
  const deadline = Date.now() + POM_PARSE_BUDGET_MS;
  let steps = 0;
  function overBudget() { return (++steps & 0xfff) === 0 && Date.now() > deadline; }
  function skipWs() { while (i < n && /\s/.test(src[i])) i++; }
  function parseNode() {
    skipWs();
    if (src[i] !== '<') return null;
    TAG_RE.lastIndex = i;
    const m = TAG_RE.exec(src);
    if (!m || m.index !== i) return null;
    i = TAG_RE.lastIndex;
    const tag = m[1];
    const node = { tag, children: [], text: '' };
    if (m[3] === '/') return node;
    const closeTag = '</' + tag + '>';
    while (i < n) {
      if (overBudget()) throw new Error('parse budget exceeded');
      skipWs();
      if (src.startsWith(closeTag, i)) { i += closeTag.length; return node; }
      if (src[i] === '<') {
        if (src.startsWith('</', i)) { const end = src.indexOf('>', i); i = end < 0 ? n : end + 1; return node; }
        if (src.startsWith('<![CDATA[', i)) {
          const end = src.indexOf(']]>', i);
          i = end < 0 ? n : end + 3;
          continue;
        }
        const beforeChild = i;
        const child = parseNode();
        if (child) node.children.push(child);
        if (i === beforeChild) { const end = src.indexOf('>', i); i = end < 0 ? n : end + 1; }
      } else {
        const next = src.indexOf('<', i);
        node.text += next < 0 ? src.slice(i) : src.slice(i, next);
        i = next < 0 ? n : next;
      }
    }
    return node;
  }
  try {
    const roots = [];
    while (i < n) {
      if (overBudget()) throw new Error('parse budget exceeded');
      skipWs();
      if (i >= n) break;
      const before = i;
      const node = parseNode();
      if (node) roots.push(node);
      if (i === before) break;
    }
    return roots.find(r => r.tag === 'project') || null;
  } catch (e) {
    return null;
  }
}
const decodeEntities = s => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
const directChild = (node, tag) => node ? (node.children.find(c => c.tag === tag) || null) : null;
const directChildren = (node, tag) => node ? node.children.filter(c => c.tag === tag) : [];
const directText = node => node ? decodeEntities(node.text).trim() : '';

// pom loading + parent-chain walk (nearest first). A missing or unresolvable
// parent (remote-only relativePath, a cycle) stops the chain there -- the
// caller then finds no more signal and resolves to "not skipped".
function loadChain(moduleDir, seen) {
  seen = seen || new Set();
  const pomPath = path.join(moduleDir, 'pom.xml');
  const real = path.resolve(pomPath);
  if (seen.has(real)) return [];
  seen.add(real);
  let text;
  try { text = fs.readFileSync(pomPath, 'utf8'); } catch (e) { return []; }
  const project = parseXml(text);
  if (!project) return [];
  const chain = [{ dir: moduleDir, project }];
  const parent = directChild(project, 'parent');
  if (parent) {
    const relPathNode = directChild(parent, 'relativePath');
    const relPath = relPathNode ? directText(relPathNode) : '../pom.xml';
    if (relPath !== '') chain.push(...loadChain(path.dirname(path.join(moduleDir, relPath)), seen));
  }
  return chain;
}
function findProperty(project, name) {
  const props = directChild(project, 'properties');
  const node = props ? directChild(props, name) : null;
  return node ? directText(node) : undefined;
}
// Never descends into <profiles> -- a profile's activation cannot be known
// offline, so config that lives only there is invisible here and falls
// through to "not skipped".
function findPluginSkip(project, underPluginManagement) {
  const build = directChild(project, 'build');
  if (!build) return undefined;
  const pluginsHolder = underPluginManagement ? directChild(build, 'pluginManagement') : build;
  const plugins = pluginsHolder ? directChild(pluginsHolder, 'plugins') : null;
  if (!plugins) return undefined;
  for (const plugin of directChildren(plugins, 'plugin')) {
    const artifactId = directChild(plugin, 'artifactId');
    if (!artifactId || directText(artifactId) !== 'maven-deploy-plugin') continue;
    const config = directChild(plugin, 'configuration');
    const skip = config ? directChild(config, 'skip') : null;
    if (skip) return directText(skip);
  }
  return undefined;
}
function resolveValue(raw, chain) {
  raw = (raw || '').trim();
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  const m = /^\$\{([^}]+)\}$/.exec(raw);
  if (!m) return false;
  for (const { project } of chain) {
    const v = findProperty(project, m[1]);
    if (v !== undefined) return v.trim() === 'true';
  }
  return false;
}
// Effective maven-deploy-plugin skip for one module: direct <plugins> config
// (nearest pom in the chain wins) first, then <pluginManagement> (still
// applies -- deploy is bound to the default lifecycle regardless of an
// explicit <plugins> entry), then the standard maven.deploy.skip property
// alone. Anything this cannot resolve comes back false: under-excluding is
// the safe direction, not over-excluding.
function resolveSkip(moduleDir) {
  const chain = loadChain(moduleDir);
  if (chain.length === 0) return false;
  for (const { project } of chain) { const v = findPluginSkip(project, false); if (v !== undefined) return resolveValue(v, chain); }
  for (const { project } of chain) { const v = findPluginSkip(project, true); if (v !== undefined) return resolveValue(v, chain); }
  for (const { project } of chain) { const v = findProperty(project, 'maven.deploy.skip'); if (v !== undefined) return v.trim() === 'true'; }
  return false;
}
function gaOfProject(project) {
  const artifactId = directChild(project, 'artifactId');
  let groupId = directChild(project, 'groupId');
  if (!groupId) { const parent = directChild(project, 'parent'); groupId = parent ? directChild(parent, 'groupId') : null; }
  return (groupId ? directText(groupId) : '?') + ':' + (artifactId ? directText(artifactId) : '?');
}
function enumerateModules(rootDir) {
  const out = [];
  function walk(dir) {
    let text;
    try { text = fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8'); } catch (e) { return; }
    const project = parseXml(text);
    if (!project) return;
    out.push({ dir, project });
    const modulesNode = directChild(project, 'modules');
    if (!modulesNode) return;
    for (const modNode of directChildren(modulesNode, 'module')) {
      const rel = directText(modNode);
      if (rel) walk(path.join(dir, rel));
    }
  }
  walk(rootDir);
  return out;
}

// 1. which reactor modules are never deployed
const modules = enumerateModules('.');
const excludedGAs = new Set();
for (const { dir, project } of modules) { if (resolveSkip(dir)) excludedGAs.add(gaOfProject(project)); }
if (excludedGAs.size === 0) process.exit(0);

// 2. map reactor modules onto the SBOM's own maven components
const gaOfPurl = purl => { const m = /^pkg:maven\/([^/]+)\/([^@?]+)/.exec(purl || ''); return m ? decodeURIComponent(m[1]) + ':' + decodeURIComponent(m[2]) : null; };
const refOf = c => c['bom-ref'] || c.purl;
const allModuleGAs = new Set(modules.map(m => gaOfProject(m.project)));
const moduleRefByGA = new Map();
for (const c of bom.components) { const g = gaOfPurl(c.purl); if (g && allModuleGAs.has(g)) moduleRefByGA.set(g, refOf(c)); }
const mc = bom.metadata && bom.metadata.component;
const mcRef = mc ? refOf(mc) : null;
if (mc) { const g = gaOfPurl(mc.purl); if (g && allModuleGAs.has(g)) moduleRefByGA.set(g, mcRef); }
if (moduleRefByGA.size === 0) process.exit(0);

const adj = new Map();
for (const d of bom.dependencies) adj.set(d.ref, d.dependsOn || []);

// metadata.component's own dependsOn should name the reactor's modules; if it
// does not (an aggregate root cdxgen did not wire that way), fall back to
// every module this pom tree's own <modules> lists found in the SBOM.
const moduleRefSet = new Set(moduleRefByGA.values());
const mcModuleDeps = (mcRef ? (adj.get(mcRef) || []) : []).filter(r => moduleRefSet.has(r));
const reactorRefs = mcModuleDeps.length > 0 ? new Set(mcModuleDeps) : moduleRefSet;

const keepRoots = [];
const excludeRoots = [];
for (const [g, ref] of moduleRefByGA) {
  if (!reactorRefs.has(ref)) continue;
  (excludedGAs.has(g) ? excludeRoots : keepRoots).push(ref);
}
if (keepRoots.length === 0 || excludeRoots.length === 0) process.exit(0);

const incomplete = keepRoots.filter(r => !adj.has(r));
if (incomplete.length > 0) {
  process.stderr.write('[build-prep] maven: dependency graph incomplete for a kept module; skipping the non-deployed-module filter\n');
  process.exit(0);
}

function bfs(starts) {
  const seen = new Set(starts);
  const queue = starts.slice();
  while (queue.length) {
    const cur = queue.shift();
    for (const next of (adj.get(cur) || [])) if (!seen.has(next)) { seen.add(next); queue.push(next); }
  }
  return seen;
}
const reachedFromKeep = bfs(keepRoots);
const reachedFromExclude = bfs(excludeRoots);
const dropRefs = new Set(excludeRoots);
for (const r of reachedFromExclude) if (!reachedFromKeep.has(r)) dropRefs.add(r);
if (mcRef) dropRefs.delete(mcRef);
if (dropRefs.size === 0) process.exit(0);

// 3. apply, mirroring the scope filter's own graph-pruning style
const droppedPurls = bom.components.filter(c => dropRefs.has(refOf(c))).map(c => c.purl || refOf(c));
const before = bom.components.length;
bom.components = bom.components.filter(c => !dropRefs.has(refOf(c)));
const keptRefs = new Set(bom.components.map(refOf));
if (mcRef) keptRefs.add(mcRef);
// The sub-projects of a mixed or multi-module tree are not in components.
(((bom.metadata && bom.metadata.component) || {}).components || []).filter(c => !dropRefs.has(c['bom-ref'] || c.purl)).forEach(c => keptRefs.add(c['bom-ref'] || c.purl));
bom.dependencies = bom.dependencies
  .filter(d => keptRefs.has(d.ref))
  .map(d => Array.isArray(d.dependsOn) ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => keptRefs.has(r)) }) : d);

// 4. record what was excluded, same shape as bomlens:excluded-paths/-manifests
const LIMIT = 50;
bom.metadata = bom.metadata || {};
const priorComponents = ((bom.metadata.properties || []).find(p => p.name === 'bomlens:excluded-components') || {}).value || '';
const props = (bom.metadata.properties || []).filter(p => p.name !== 'bomlens:excluded-modules' && p.name !== 'bomlens:excluded-components');
// Every skip=true module actually present in this scan's reactor, not just the
// ones used to seed the BFS above (a nested excluded module, e.g. one two
// levels under an already-excluded parent, is reached through its parent and
// never becomes its own root, but it is still a module this scan excluded).
const excludedList = [...excludedGAs].filter(g => moduleRefByGA.has(g)).sort();
let modVal = excludedList.slice(0, LIMIT).join(', ');
if (excludedList.length > LIMIT) modVal += ` (+${excludedList.length - LIMIT} more)`;
props.push({ name: 'bomlens:excluded-modules', value: modVal });
// Keep what an earlier filter (the development-marker filter) recorded.
const priorM = /^(.*?)(?: \(\+(\d+) more\))?$/.exec(priorComponents);
const priorShown = priorM[1] ? priorM[1].split(', ').filter(Boolean) : [];
const allComponents = priorShown.concat(droppedPurls);
const totalComponents = allComponents.length + (priorM[2] ? parseInt(priorM[2], 10) : 0);
if (allComponents.length) {
  let compVal = allComponents.slice(0, LIMIT).join(', ');
  const hiddenComponents = totalComponents - Math.min(LIMIT, allComponents.length);
  if (hiddenComponents > 0) compVal += ` (+${hiddenComponents} more)`;
  props.push({ name: 'bomlens:excluded-components', value: compVal });
}
bom.metadata.properties = props;

fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] maven: excluded ' + excludedList.length + ' non-deployed module(s), dropped ' + (before - bom.components.length) + ' of ' + before + ' components\n');
MNDF_JS
    node "$_mndf" "$OUT" || log "maven: non-deployed-module filter skipped (non-fatal)"
    rm -f "$_mndf"
fi

# Cargo workspace-member filter: the file-level exclusion above (the --exclude
# globs built from NON_SHIPPED_DIRS) narrows what cdxgen crawls, but cdxgen
# reads Cargo.lock directly for Rust, independent of that crawl -- a crate
# registered as a workspace member in Cargo.lock survives even when its own
# directory sits under an excluded tree (an examples-only crate, say). Drop
# such a member's own component, and a dependency only that member needs,
# unless a kept member reaches it too (any way at all -- Cargo.lock's own
# dependency list carries no normal/dev/build distinction, and there is no
# principled reason to treat them differently here anyway: reaching it at all
# is enough to keep it, same as everywhere else in this file).
# BOMLENS_INCLUDE_NON_SHIPPED=1 (the same switch the file-level exclusion
# above uses) opts out, since this extends that same exclusion to the lock
# file.
#
# Member/path discovery uses `cargo metadata --no-deps --offline`, confirmed
# to need no network at all (it reads only the Cargo.toml files already on
# disk, workspace inheritance and all). The dependency graph itself is NOT
# read from a full `cargo metadata` resolve -- that needs to download every
# crate's source even when Cargo.lock already pins exact versions, which is
# slow and fails outright offline. Instead this reads Cargo.lock's own flat,
# machine-generated package list directly: a single forward pass over its
# lines, no recursion, so the stuck-parser bug the pom parser above once had
# (a child parse that never advances the cursor) cannot recur here by
# construction. A byte-size cap and a wall-clock budget still bound it, and
# any dependency-list entry that cannot be traced to exactly one package
# block (Cargo.lock's three reference forms: bare name, "name version", or
# "name version (source)") stands the whole pass down rather than guess.
if [ "${rc:-1}" -eq 0 ] && [ -f Cargo.toml ] && [ -f Cargo.lock ] \
   && [ -n "$EXCLUDE_NON_SHIPPED" ] \
   && [ -f "$OUT" ] && command -v node >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
    _cwmeta=$(prep_step cargo-workspace-metadata "$PREP_TIMEOUT_DEFAULT" cargo metadata --no-deps --format-version 1 --offline)
    _cwmeta_rc=$?
    if [ "$_cwmeta_rc" -eq 0 ] && [ -n "$_cwmeta" ]; then
        _cwmetaf=$(mktemp)
        printf '%s' "$_cwmeta" > "$_cwmetaf"
        _cwmf=$(mktemp).js
        cat > "$_cwmf" <<'CWMF_JS'
const fs = require('fs');
const path = require('path');
const [bomPath, metaPath, lockPath, dirsStr] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components) || !Array.isArray(bom.dependencies)) process.exit(0);

let meta;
try { meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')); } catch (e) { process.exit(0); }
const members = Array.isArray(meta.workspace_members) ? meta.workspace_members : [];
if (members.length === 0) process.exit(0);
const pkgById = new Map();
for (const p of (meta.packages || [])) pkgById.set(p.id, p);

const NON_SHIPPED_DIRS = new Set((dirsStr || '').split(/\s+/).filter(Boolean));
// realpath both sides: cargo (and process.cwd()) resolve symlinks, so a raw
// string comparison can spuriously disagree on any host where the scan root
// is reached through one (macOS routes its own tmp dir through /private,
// for one).
let cwd;
try { cwd = fs.realpathSync(process.cwd()); } catch (e) { cwd = process.cwd(); }
function relDir(manifestPath) {
  let dir = path.dirname(manifestPath);
  try { dir = fs.realpathSync(dir); } catch (e) { /* use the raw path */ }
  return path.relative(cwd, dir);
}
function underExcludedTree(manifestPath) {
  const rel = relDir(manifestPath);
  if (!rel || rel.startsWith('..')) return false;
  return rel.split(path.sep).some(seg => NON_SHIPPED_DIRS.has(seg));
}

const memberInfo = [];
for (const id of members) {
  const p = pkgById.get(id);
  if (!p || !p.name || !p.manifest_path) process.exit(0);   // metadata shape unexpected: bail
  memberInfo.push({ name: p.name, manifestPath: p.manifest_path,
                    excluded: underExcludedTree(p.manifest_path) });
}
const excludedMembers = memberInfo.filter(m => m.excluded);
if (excludedMembers.length === 0) process.exit(0);
const keptMembers = memberInfo.filter(m => !m.excluded);
if (keptMembers.length === 0) process.exit(0);

// --- Cargo.lock: single forward pass over its lines, no recursion ---
const LOCK_MAX_BYTES = 8 * 1024 * 1024;
const PARSE_BUDGET_MS = 3000;
let lockText;
try { lockText = fs.readFileSync(lockPath, 'utf8'); } catch (e) { process.exit(0); }
if (lockText.length > LOCK_MAX_BYTES) process.exit(0);

const deadline = Date.now() + PARSE_BUDGET_MS;
let steps = 0;
function overBudget() { return (++steps & 0xfff) === 0 && Date.now() > deadline; }

function quoted(s) {
  const m = /^"((?:[^"\\]|\\.)*)"\s*,?\s*$/.exec(s.trim());
  return m ? m[1].replace(/\\(.)/g, '$1') : null;
}

const lines = lockText.split('\n');
let lockVersion = null;
const blocks = [];
let cur = null;
let inDeps = false;
let malformed = false;
for (let i = 0; i < lines.length && !malformed; i++) {
  if (overBudget()) { malformed = true; break; }
  const trimmed = lines[i].trim();
  if (lockVersion === null && !cur) {
    const m = /^version\s*=\s*(\d+)\s*$/.exec(trimmed);
    if (m) lockVersion = m[1];
  }
  if (trimmed === '[[package]]') {
    if (inDeps) { malformed = true; break; }   // unterminated dependencies array
    if (cur) blocks.push(cur);
    cur = { name: null, version: null, source: null, deps: [] };
    continue;
  }
  if (!cur) continue;
  if (inDeps) {
    if (trimmed === ']' || trimmed === '],') { inDeps = false; continue; }
    const item = quoted(trimmed);
    if (item === null) { malformed = true; break; }
    cur.deps.push(item);
    continue;
  }
  let m;
  if ((m = /^name\s*=\s*"((?:[^"\\]|\\.)*)"\s*$/.exec(trimmed))) { cur.name = m[1]; continue; }
  if ((m = /^version\s*=\s*"((?:[^"\\]|\\.)*)"\s*$/.exec(trimmed))) { cur.version = m[1]; continue; }
  if ((m = /^source\s*=\s*"((?:[^"\\]|\\.)*)"\s*$/.exec(trimmed))) { cur.source = m[1]; continue; }
  if (/^dependencies\s*=\s*\[\s*\]\s*$/.test(trimmed)) { continue; }
  if ((m = /^dependencies\s*=\s*\[(.*)\]\s*$/.exec(trimmed))) {
    const inner = m[1].trim();
    if (inner) {
      for (const part of inner.split(',')) {
        const item = quoted(part);
        if (item === null) { malformed = true; break; }
        cur.deps.push(item);
      }
    }
    continue;
  }
  if (/^dependencies\s*=\s*\[\s*$/.test(trimmed)) { inDeps = true; continue; }
  // any other line (checksum, replace, ...) is ignored
}
if (!malformed && cur && !inDeps) blocks.push(cur);
if (malformed || inDeps || lockVersion === null || (lockVersion !== '3' && lockVersion !== '4')) process.exit(0);
if (blocks.some(b => !b.name || !b.version)) process.exit(0);

// Canonical key per Cargo.lock's own reference precedence: bare name if that
// name is unique in this lock, else "name version", else "name version
// (source)". A dependency-list item, resolved the same way, must land on
// exactly one block or the whole pass stands down.
const nameCount = new Map();
const nvCount = new Map();
for (const b of blocks) {
  nameCount.set(b.name, (nameCount.get(b.name) || 0) + 1);
  const nv = b.name + '|' + b.version;
  nvCount.set(nv, (nvCount.get(nv) || 0) + 1);
}
function canonicalKey(b) {
  if (nameCount.get(b.name) === 1) return b.name;
  if (nvCount.get(b.name + '|' + b.version) === 1) return b.name + ' ' + b.version;
  return b.name + ' ' + b.version + ' (' + (b.source || '') + ')';
}
const keyOf = new Map();
const blockByKey = new Map();
for (const b of blocks) { const k = canonicalKey(b); keyOf.set(b, k); blockByKey.set(k, b); }
if (blockByKey.size !== blocks.length) process.exit(0);   // two blocks collided on their key

const byName = new Map();
const byNameVersion = new Map();
const byNameVersionSource = new Map();
for (const b of blocks) {
  (byName.get(b.name) || byName.set(b.name, []).get(b.name)).push(b);
  const nv = b.name + '|' + b.version;
  (byNameVersion.get(nv) || byNameVersion.set(nv, []).get(nv)).push(b);
  const nvs = nv + '|' + (b.source || '');
  (byNameVersionSource.get(nvs) || byNameVersionSource.set(nvs, []).get(nvs)).push(b);
}
function resolveDepItem(item) {
  let m = /^(\S+) (\S+) \((.+)\)$/.exec(item);
  if (m) {
    const c = byNameVersionSource.get(m[1] + '|' + m[2] + '|' + m[3]) || [];
    return c.length === 1 ? c[0] : null;
  }
  m = /^(\S+) (\S+)$/.exec(item);
  if (m) {
    const c = byNameVersion.get(m[1] + '|' + m[2]) || [];
    return c.length === 1 ? c[0] : null;
  }
  const c = byName.get(item) || [];
  return c.length === 1 ? c[0] : null;
}

const adj = new Map();
for (const b of blocks) {
  if (overBudget()) process.exit(0);
  const targets = [];
  for (const item of b.deps) {
    const target = resolveDepItem(item);
    if (!target) process.exit(0);   // an unresolved reference: stand the whole pass down
    targets.push(keyOf.get(target));
  }
  adj.set(keyOf.get(b), targets);
}

// Workspace members are local path packages; a real workspace cannot have two
// members share a name, so this must resolve to exactly one block.
function memberKey(m) {
  const c = byName.get(m.name) || [];
  return c.length === 1 ? keyOf.get(c[0]) : null;
}
const keptRoots = [];
for (const m of keptMembers) { const k = memberKey(m); if (!k) process.exit(0); keptRoots.push(k); }
const excludeRoots = [];
for (const m of excludedMembers) { const k = memberKey(m); if (!k) process.exit(0); excludeRoots.push(k); }

function bfs(starts) {
  const seen = new Set(starts);
  const queue = starts.slice();
  while (queue.length) {
    if (overBudget()) return null;
    const cur = queue.shift();
    for (const next of (adj.get(cur) || [])) if (!seen.has(next)) { seen.add(next); queue.push(next); }
  }
  return seen;
}
const reachedFromKeep = bfs(keptRoots);
const reachedFromExclude = bfs(excludeRoots);
if (!reachedFromKeep || !reachedFromExclude) process.exit(0);

const dropKeys = new Set(excludeRoots);
for (const k of reachedFromExclude) if (!reachedFromKeep.has(k)) dropKeys.add(k);
if (dropKeys.size === 0) process.exit(0);

// purl matching only carries name@version, not source, so collapse drop/keep
// sets to name@version pairs; a pair reachable from a kept root under ANY of
// its blocks counts as kept -- conservative when the same name@version
// exists under two different sources and only one of them is excluded.
const nvOf = k => { const b = blockByKey.get(k); return b.name + '@' + b.version; };
const keptNV = new Set([...reachedFromKeep].map(nvOf));
const dropNV = new Set();
for (const k of dropKeys) { const nv = nvOf(k); if (!keptNV.has(nv)) dropNV.add(nv); }
if (dropNV.size === 0) process.exit(0);

// --- apply to the SBOM ---
const refOf = c => c['bom-ref'] || c.purl;
const nvOfPurl = purl => {
  const m = /^pkg:cargo\/([^@]+)@([^?]+)/.exec(purl || '');
  return m ? decodeURIComponent(m[1]) + '@' + decodeURIComponent(m[2]) : null;
};
const droppedPurls = [];
const keep = c => {
  const nv = nvOfPurl(c.purl);
  if (!nv || !dropNV.has(nv)) return true;
  droppedPurls.push(c.purl);
  return false;
};
const before = bom.components.length;
bom.components = bom.components.filter(keep);
if (droppedPurls.length === 0) process.exit(0);

const mc = bom.metadata && bom.metadata.component;
const keptRefs = new Set(bom.components.map(refOf));
if (mc) keptRefs.add(mc['bom-ref'] || mc.purl);
// The sub-projects of a mixed or multi-module tree are not in components.
(((bom.metadata && bom.metadata.component) || {}).components || []).forEach(c => keptRefs.add(c['bom-ref'] || c.purl));
bom.dependencies = bom.dependencies
  .filter(d => keptRefs.has(d.ref))
  .map(d => Array.isArray(d.dependsOn) ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => keptRefs.has(r)) }) : d);

// Record, merging into whatever another exclusion pass in this same scan
// already wrote to the same shared bomlens:excluded-components property
// (a polyglot repo could also trip the Maven non-deployed-module filter
// above). The prior value is itself a capped display string, so the merge
// is best-effort: it recovers the prior shown items and total count from
// the "(+N more)" suffix and re-caps over the combined total.
function mergeCapped(existing, additions, limit) {
  let shown = [];
  let priorTotal = 0;
  if (existing) {
    const m = /^(.*?)(?: \(\+(\d+) more\))?$/.exec(existing);
    shown = m[1] ? m[1].split(', ').filter(Boolean) : [];
    priorTotal = shown.length + (m[2] ? parseInt(m[2], 10) : 0);
  }
  const merged = shown.concat(additions);
  const total = priorTotal + additions.length;
  let val = merged.slice(0, limit).join(', ');
  const hidden = total - Math.min(limit, merged.length);
  if (hidden > 0) val += ' (+' + hidden + ' more)';
  return val;
}
const LIMIT = 50;
bom.metadata = bom.metadata || {};
const existingProps = bom.metadata.properties || [];
const priorMembers = (existingProps.find(p => p.name === 'bomlens:excluded-members') || {}).value || null;
const priorComponents = (existingProps.find(p => p.name === 'bomlens:excluded-components') || {}).value || null;
const memberList = excludedMembers.map(m =>
  'cargo:' + relDir(m.manifestPath).split(path.sep).join('/') + ' (' + m.name + ')');
const props = existingProps.filter(p => p.name !== 'bomlens:excluded-members' && p.name !== 'bomlens:excluded-components');
props.push({ name: 'bomlens:excluded-members', value: mergeCapped(priorMembers, memberList, LIMIT) });
props.push({ name: 'bomlens:excluded-components', value: mergeCapped(priorComponents, droppedPurls, LIMIT) });
bom.metadata.properties = props;

fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] cargo: excluded ' + excludedMembers.length + ' workspace member(s), dropped ' + (before - bom.components.length) + ' of ' + before + ' components\n');
CWMF_JS
        node "$_cwmf" "$OUT" "$_cwmetaf" Cargo.lock "$NON_SHIPPED_DIRS" || log "cargo: workspace-member filter skipped (non-fatal)"
        rm -f "$_cwmf" "$_cwmetaf"
    else
        log "cargo: could not resolve workspace members offline; skipping workspace-member filter"
    fi
fi

# pnpm workspace-member filter: the same problem as the Cargo/npm filters
# above -- cdxgen reads pnpm-lock.yaml directly, so a member whose own
# directory sits under an excluded tree (a playground or __tests__ package,
# say) survives the file-level --exclude globs. Drop such a member's own
# component, and a dependency only that member reaches (any way at all),
# unless a kept member reaches it too. BOMLENS_INCLUDE_NON_SHIPPED=1 opts
# out, same switch as the file-level exclusion above.
#
# Member discovery and the dependency graph both come from `pnpm ls`, never
# from hand-parsing pnpm-lock.yaml's YAML. A single `pnpm ls -r --depth
# Infinity --json --lockfile-only` call needs no node_modules and no
# network, and returns every workspace project's own full recursive
# dependency tree in one process (confirmed against a real 283-project
# workspace: 1.1MB of JSON, ~3.5s -- far cheaper than one `pnpm ls --filter`
# call per member).
#
# A workspace-member dependency carries pnpm's `link:`/`file:` version
# prefix and always repeats the target's own absolute path in its `path`
# field, so a member-to-member edge resolves by matching that path against
# the top-level project list -- never by name, and never by trusting a link
# node's own inline expansion (pnpm fills that in for some occurrences of a
# link and leaves it empty for others; the top-level project entry is the
# one place every member's own direct dependencies are always complete).
#
# An external registry package's edges collapse onto its own name@version:
# pnpm expands a name@version's dependencies at most once per `pnpm ls`
# call and marks every later occurrence "deduped": true with no
# "dependencies" key, so the adjacency for that name@version has to be
# collected from whichever occurrence(s), anywhere in the whole document,
# actually carry it -- not from any one node's local subtree. A name@version
# that is deduped everywhere it appears does happen in real workspaces (an
# `overrides`-aliased package, and pnpm's own internal ESM/CJS-compat
# "-cjs" aliases both do this) -- `dedupedDependenciesCount` says it has
# children, but none of its occurrences ever show them. Such a package is
# never dropped (protected), the same conservative fallback the npm filter
# above gives an unresolved dependency name.
if [ "${rc:-1}" -eq 0 ] && [ -f pnpm-workspace.yaml ] && [ -f pnpm-lock.yaml ] \
   && [ -n "$EXCLUDE_NON_SHIPPED" ] \
   && [ -f "$OUT" ] && command -v node >/dev/null 2>&1 && command -v pnpm >/dev/null 2>&1; then
    _pwtree=$(prep_step pnpm-workspace-tree "$PREP_TIMEOUT_DEFAULT" pnpm ls -r --depth Infinity --json --lockfile-only)
    _pwtree_rc=$?
    if [ "$_pwtree_rc" -eq 0 ] && [ -n "$_pwtree" ]; then
        _pwtreef=$(mktemp)
        printf '%s' "$_pwtree" > "$_pwtreef"
        _pwmf=$(mktemp).js
        cat > "$_pwmf" <<'PWMF_JS'
const fs = require('fs');
const path = require('path');
const [bomPath, treePath, dirsStr] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components) || !Array.isArray(bom.dependencies)) process.exit(0);

const MAX_TREE_BYTES = 64 * 1024 * 1024;
let treeText;
try {
  const st = fs.statSync(treePath);
  if (st.size > MAX_TREE_BYTES) process.exit(0);
  treeText = fs.readFileSync(treePath, 'utf8');
} catch (e) { process.exit(0); }
let tree;
try { tree = JSON.parse(treeText); } catch (e) { process.exit(0); }
if (!Array.isArray(tree) || tree.length === 0) process.exit(0);
if (tree.some(p => !p || typeof p.path !== 'string')) process.exit(0);   // shape unexpected: bail

const NON_SHIPPED_DIRS = new Set((dirsStr || '').split(/\s+/).filter(Boolean));
let cwd;
try { cwd = fs.realpathSync(process.cwd()); } catch (e) { cwd = process.cwd(); }
function canon(p) { try { return fs.realpathSync(p); } catch (e) { return p; } }
function relOf(absPath) { return path.relative(cwd, canon(absPath)); }
function underExcludedTree(rel) {
  if (!rel || rel.startsWith('..')) return false;
  return rel.split(path.sep).some(seg => NON_SHIPPED_DIRS.has(seg));
}

// pathToMember keys on the realpath'd absolute path, the same identity a
// link/file dependency's own "path" field carries, so a member-to-member
// edge matches by exact key lookup, never by name.
const pathToMember = new Map();
for (const p of tree) {
  const key = canon(p.path);
  pathToMember.set(key, {
    name: typeof p.name === 'string' ? p.name : null,
    version: typeof p.version === 'string' ? p.version : null,
    relPath: relOf(p.path),
    excluded: underExcludedTree(relOf(p.path)),
  });
}
const excludedMembers = [...pathToMember.values()].filter(m => m.excluded);
if (excludedMembers.length === 0) process.exit(0);
const keptMembers = [...pathToMember.values()].filter(m => !m.excluded);
if (keptMembers.length === 0) process.exit(0);

const BUDGET_MS = 5000;
const deadline = Date.now() + BUDGET_MS;
let steps = 0;
let budgetExceeded = false;
function overBudget() {
  if (budgetExceeded) return true;
  if ((++steps & 0xfff) === 0 && Date.now() > deadline) budgetExceeded = true;
  return budgetExceeded;
}

function mergedDeps(node) {
  return Object.assign({}, node.dependencies, node.devDependencies, node.optionalDependencies);
}

// extAdj: "name@version" -> child tokens, built from whichever occurrence(s)
// in the WHOLE tree carry that name@version's real "dependencies" (the
// first one visited; later "deduped": true occurrences of the same
// name@version are skipped via the extAdj.has(nv) guard, since pnpm
// guarantees they resolve to the identical subtree). hiddenChildren
// collects a name@version pnpm says has children (dedupedDependenciesCount
// > 0) that this pass never once saw expanded -- protected below.
const extAdj = new Map();
const hiddenChildren = new Set();

function tokenFor(name, node) {
  if (overBudget() || !node || typeof node.version !== 'string') return null;
  if ((node.version.startsWith('link:') || node.version.startsWith('file:')) && typeof node.path === 'string') {
    const key = canon(node.path);
    return pathToMember.has(key) ? 'm:' + key : null;   // unresolvable link target: drop the edge
  }
  const from = typeof node.from === 'string' ? node.from : name;
  const nv = from + '@' + node.version;
  const hasDeps = Object.prototype.hasOwnProperty.call(node, 'dependencies')
    || Object.prototype.hasOwnProperty.call(node, 'devDependencies')
    || Object.prototype.hasOwnProperty.call(node, 'optionalDependencies');
  if (hasDeps) {
    if (!extAdj.has(nv)) extAdj.set(nv, collectTokens(mergedDeps(node)));
  } else if (typeof node.dedupedDependenciesCount === 'number' && node.dedupedDependenciesCount > 0) {
    hiddenChildren.add(nv);
  }
  return 'e:' + nv;
}
function collectTokens(depsObj) {
  const out = [];
  for (const name of Object.keys(depsObj)) {
    if (overBudget()) return out;
    const t = tokenFor(name, depsObj[name]);
    if (t) out.push(t);
  }
  return out;
}

// memberChildren: each member's own direct (dependencies + devDependencies
// + optionalDependencies) tokens, from its own top-level project entry --
// never from a link node's inline (sometimes-partial) copy of the same
// list. Walking every project here also fully populates extAdj above,
// regardless of which project happens to visit a given external package
// first.
const memberChildren = new Map();
for (const p of tree) {
  if (overBudget()) process.exit(0);
  memberChildren.set(canon(p.path), collectTokens(mergedDeps(p)));
}
if (budgetExceeded) process.exit(0);

const protectedNV = new Set([...hiddenChildren].filter(nv => !extAdj.has(nv)));

function childrenOf(token) {
  if (token.charCodeAt(0) === 109 /* 'm' */) return memberChildren.get(token.slice(2)) || [];
  return extAdj.get(token.slice(2)) || [];
}
function bfs(starts) {
  const seen = new Set(starts);
  const queue = starts.slice();
  while (queue.length) {
    if (overBudget()) return null;
    const cur = queue.shift();
    for (const next of childrenOf(cur)) if (!seen.has(next)) { seen.add(next); queue.push(next); }
  }
  return seen;
}
const keptRoots = [...pathToMember.entries()].filter(([, m]) => !m.excluded).map(([k]) => 'm:' + k);
const excludeRoots = [...pathToMember.entries()].filter(([, m]) => m.excluded).map(([k]) => 'm:' + k);
const reachedFromKeep = bfs(keptRoots);
const reachedFromExclude = bfs(excludeRoots);
if (!reachedFromKeep || !reachedFromExclude) process.exit(0);

// Drop set: reached from an excluded root, not reached from any kept root
// (any way at all), and -- for an external package -- not protected. A
// dropped member's own name@version joins the very same pool an external
// package purl is matched against below: its component carries an ordinary
// pkg:npm purl too, so one drop set and one filter pass cover both.
const dropNV = new Set();
for (const token of reachedFromExclude) {
  if (reachedFromKeep.has(token)) continue;
  if (token.charCodeAt(0) === 109 /* 'm' */) {
    const m = pathToMember.get(token.slice(2));
    if (m.name && m.version) dropNV.add(m.name + '@' + m.version);
  } else {
    const nv = token.slice(2);
    if (!protectedNV.has(nv)) dropNV.add(nv);
  }
}
if (dropNV.size === 0) process.exit(0);

const refOf = c => c['bom-ref'] || c.purl;
const nvOfPurl = purl => {
  const m = /^pkg:npm\/([^@]+)@([^?]+)/.exec(purl || '');
  return m ? decodeURIComponent(m[1]) + '@' + decodeURIComponent(m[2]) : null;
};
const droppedPurls = [];
const keep = c => {
  const nv = nvOfPurl(c.purl);
  if (!nv || !dropNV.has(nv)) return true;
  droppedPurls.push(c.purl);
  return false;
};
const before = bom.components.length;
bom.components = bom.components.filter(keep);
if (droppedPurls.length === 0) process.exit(0);

const mc = bom.metadata && bom.metadata.component;
const keptRefs = new Set(bom.components.map(refOf));
if (mc) keptRefs.add(mc['bom-ref'] || mc.purl);
// The sub-projects of a mixed or multi-module tree are not in components.
(((bom.metadata && bom.metadata.component) || {}).components || []).forEach(c => keptRefs.add(c['bom-ref'] || c.purl));
bom.dependencies = bom.dependencies
  .filter(d => keptRefs.has(d.ref))
  .map(d => Array.isArray(d.dependsOn) ? Object.assign({}, d, { dependsOn: d.dependsOn.filter(r => keptRefs.has(r)) }) : d);

function mergeCapped(existing, additions, limit) {
  let shown = [];
  let priorTotal = 0;
  if (existing) {
    const m = /^(.*?)(?: \(\+(\d+) more\))?$/.exec(existing);
    shown = m[1] ? m[1].split(', ').filter(Boolean) : [];
    priorTotal = shown.length + (m[2] ? parseInt(m[2], 10) : 0);
  }
  const merged = shown.concat(additions);
  const total = priorTotal + additions.length;
  let val = merged.slice(0, limit).join(', ');
  const hidden = total - Math.min(limit, merged.length);
  if (hidden > 0) val += ' (+' + hidden + ' more)';
  return val;
}
const LIMIT = 50;
bom.metadata = bom.metadata || {};
const existingProps = bom.metadata.properties || [];
const priorMembers = (existingProps.find(p => p.name === 'bomlens:excluded-members') || {}).value || null;
const priorComponents = (existingProps.find(p => p.name === 'bomlens:excluded-components') || {}).value || null;
const memberList = excludedMembers.map(m => 'pnpm:' + m.relPath + ' (' + (m.name || '(unnamed)') + ')');
const props = existingProps.filter(p => p.name !== 'bomlens:excluded-members' && p.name !== 'bomlens:excluded-components');
props.push({ name: 'bomlens:excluded-members', value: mergeCapped(priorMembers, memberList, LIMIT) });
props.push({ name: 'bomlens:excluded-components', value: mergeCapped(priorComponents, droppedPurls, LIMIT) });
bom.metadata.properties = props;

fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] pnpm: excluded ' + excludedMembers.length + ' workspace member(s), dropped ' + (before - bom.components.length) + ' of ' + before + ' components\n');
PWMF_JS
        node "$_pwmf" "$OUT" "$_pwtreef" "$NON_SHIPPED_DIRS" || log "pnpm: workspace-member filter skipped (non-fatal)"
        rm -f "$_pwmf" "$_pwtreef"
    else
        log "pnpm: could not resolve workspace tree; skipping workspace-member filter"
    fi
fi

# --- yarn direct dependencies ---
# For a yarn.lock project cdxgen puts every locked package on the project's own
# dependsOn, next to the parent to child links. Keep there only what its
# package.json declares. A package that no other link reaches stays.
if [ "$rc" -eq 0 ] && [ -s "$OUT" ] && command -v node >/dev/null 2>&1 \
   && [ -n "$(find . -name yarn.lock -not -path '*/node_modules/*' -print 2>/dev/null | head -n 1)" ]; then
    _yd=$(mktemp).js
    cat > "$_yd" <<'YARN_DIRECT_JS'
const fs = require('fs');
const path = require('path');
const bomPath = process.argv[2];
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
const meta = (bom.metadata && bom.metadata.component) || {};
const nameVersion = ref => {
  const m = /^pkg:npm\/([^?#]+)/.exec(String(ref));
  if (!m) return null;
  const id = decodeURIComponent(m[1]);
  const at = id.lastIndexOf('@');
  return at > 0 ? { name: id.slice(0, at), version: id.slice(at + 1) } : { name: id, version: '' };
};
// "name@range" of each lock entry to its version (yarn 1 and later).
const lockVersions = file => {
  const map = new Map();
  let keys = [];
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    if (line && !line.startsWith(' ') && !line.startsWith('#') && line.endsWith(':')) {
      keys = line.slice(0, -1).split(',').map(k => k.trim().replace(/^"|"$/g, '').replace(/"/g, ''));
    } else {
      const v = /^ {2}version:? +"?([^"\s]+)"?/.exec(line);
      if (v) { for (const k of keys) map.set(k.replace('@npm:', '@'), v[1]); keys = []; }
    }
  }
  return map;
};
// The package.json files a yarn.lock here or above covers.
const projects = [];
const walk = (dir, depth, lock) => {
  let entries = [];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
  let here = lock;
  if (entries.some(e => e.name === 'yarn.lock')) {
    try { here = lockVersions(path.join(dir, 'yarn.lock')); } catch (e) { here = null; }
  }
  if (here && entries.some(e => e.name === 'package.json')) {
    try { projects.push({ top: depth === 0, lock: here, pkg: JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')) }); } catch (e) { /* not a package */ }
  }
  for (const e of entries) {
    if (e.isDirectory() && depth < 8 && e.name !== 'node_modules' && !e.name.startsWith('.')) walk(path.join(dir, e.name), depth + 1, here);
  }
};
walk('.', 0, null);
const local = new Set(projects.map(p => p.pkg.name).filter(Boolean));
const nodes = new Map((bom.dependencies || []).map(d => [d.ref, d]));
const parents = [meta['bom-ref'], ...(meta.components || []).map(c => c && c['bom-ref'])].filter(r => r && nodes.has(r));
const removed = [];
for (const ref of parents) {
  const own = nameVersion(ref);
  if (!own) continue;
  let found = projects.filter(p => p.pkg.name === own.name);
  if (!found.length && ref === meta['bom-ref']) found = projects.filter(p => p.top);
  if (found.length !== 1) continue;
  const { pkg, lock } = found[0];
  const declared = new Map(); // name -> locked versions, empty when unknown
  for (const section of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    for (const [key, value] of Object.entries(pkg[section] || {})) {
      const alias = /^npm:((?:@[^@/]+\/)?[^@]+)(?:@(.*))?$/.exec(String(value));
      const version = lock.get(key + '@' + String(value).replace(/^npm:(?![^@]*@)/, ''))
        || (alias && lock.get(alias[1] + '@' + (alias[2] || '*')));
      for (const name of [key, alias && alias[1]].filter(Boolean)) {
        if (!declared.has(name)) declared.set(name, new Set());
        if (version) declared.get(name).add(version);
      }
    }
  }
  const node = nodes.get(ref);
  const kept = [];
  for (const target of node.dependsOn || []) {
    const t = nameVersion(target);
    const versions = t && declared.get(t.name);
    if (!t || local.has(t.name) || (versions && (!versions.size || versions.has(t.version)))) kept.push(target);
    else removed.push({ node, target });
  }
  node.dependsOn = kept;
}
if (!removed.length) process.exit(0);
// Put back a link whose target nothing else reaches, outermost first.
const reached = () => {
  const seen = new Set();
  const queue = [meta['bom-ref'], ...parents].filter(Boolean);
  while (queue.length) {
    const ref = queue.pop();
    if (seen.has(ref)) continue;
    seen.add(ref);
    for (const t of (nodes.get(ref) || {}).dependsOn || []) queue.push(t);
  }
  return seen;
};
let count = removed.length;
for (;;) {
  const seen = reached();
  const lost = removed.filter(r => !seen.has(r.target));
  if (!lost.length) break;
  const set = new Set(lost.map(r => r.target));
  const inner = new Set();
  for (const r of set) for (const t of (nodes.get(r) || {}).dependsOn || []) if (t !== r) inner.add(t);
  const back = lost.find(r => !inner.has(r.target)) || lost[0];
  back.node.dependsOn.push(back.target);
  count -= 1;
}
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stdout.write(String(count));
YARN_DIRECT_JS
    _yd_n=$(node "$_yd" "$OUT" 2>/dev/null)
    rm -f "$_yd"
    if [ -n "$_yd_n" ]; then
        log "yarn: kept as direct dependencies only what package.json declares ($_yd_n links removed from the project)"
    fi
fi
# --- end yarn direct dependencies ---

# Maven parent-POM license inheritance: a project commonly declares
# <licenses> once, on a parent pom, and leaves the child silent about it,
# relying on Maven's own effective-POM inheritance. cdxgen reads each
# component's own pom.xml, not the effective one, so a component this reads
# as having no license at all -- correct for that one file, wrong for what it
# actually ships under. Applies to any Maven component in the SBOM, not only
# the scanned project's own reactor modules: a dependency resolved from the
# local repository (spring-boot-starter-web's own transitive jul-to-slf4j,
# say) has this exact shape just as often, its <parent> naming a coordinate
# (spring-boot-starter-parent) with no reactor directory to walk to at all.
#
# Walks the parent chain like the non-deployed-module filter above, but a
# link can point two different places: a <relativePath> that resolves to an
# actual pom.xml on disk (a reactor module's parent, most often), or --
# whenever that does not resolve, including when relativePath is absent
# entirely -- the parent's own group/artifact/version looked up in this run's
# own local repository, populated as a side effect of cdxgen's own Maven
# resolve above, or in the user's Maven local repository when it is mounted. Maven itself needs every ancestor's pom to compute an
# effective POM, so the chain is there to read, offline, no `mvn` invocation
# needed either way.
#
# Runs independently of BOMLENS_MAVEN_FULL_GRAPH -- that switch is about
# whether non-deployed modules get dropped from the graph, an unrelated
# question from whether a license gets filled in. A depth cap backstops the
# visited set: a long but non-cyclic chain, which a visited set alone would
# never catch, still terminates. Only fills a component whose OWN pom.xml
# declares no <licenses> at all (checked on the parsed pom.xml itself, not
# merely the SBOM component -- one that does declare one but that cdxgen
# failed to carry through is a cdxgen gap, not a case this fills over with a
# possibly different parent value) and only when an ancestor's pom.xml does
# declare one.
if [ "${rc:-1}" -eq 0 ] && [ -f pom.xml ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    log "maven: inheriting missing licenses from a parent POM"
    _mlic=$(mktemp).js
    cat > "$_mlic" <<'MLIC_JS'
const fs = require('fs');
const path = require('path');
// The local repositories POMs are read from, in order: this run's own, then
// the user's (read-only) when it is mounted.
const [bomPath, ...m2Roots] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
if (!Array.isArray(bom.components)) process.exit(0);

const POM_MAX_BYTES = 2 * 1024 * 1024;
const POM_PARSE_BUDGET_MS = 2000;
const TAG_RE = /<([A-Za-z_][\w.:-]*)((?:\s+[^>]*?)?)(\/?)>/y;
function parseXml(src) {
  if (src.length > POM_MAX_BYTES) return null;
  src = src.replace(/<\?[\s\S]*?\?>/g, '').replace(/<!--[\s\S]*?-->/g, '');
  let i = 0;
  const n = src.length;
  const deadline = Date.now() + POM_PARSE_BUDGET_MS;
  let steps = 0;
  function overBudget() { return (++steps & 0xfff) === 0 && Date.now() > deadline; }
  function skipWs() { while (i < n && /\s/.test(src[i])) i++; }
  function parseNode() {
    skipWs();
    if (src[i] !== '<') return null;
    TAG_RE.lastIndex = i;
    const m = TAG_RE.exec(src);
    if (!m || m.index !== i) return null;
    i = TAG_RE.lastIndex;
    const tag = m[1];
    const node = { tag, children: [], text: '' };
    if (m[3] === '/') return node;
    const closeTag = '</' + tag + '>';
    while (i < n) {
      if (overBudget()) throw new Error('parse budget exceeded');
      skipWs();
      if (src.startsWith(closeTag, i)) { i += closeTag.length; return node; }
      if (src[i] === '<') {
        if (src.startsWith('</', i)) { const end = src.indexOf('>', i); i = end < 0 ? n : end + 1; return node; }
        if (src.startsWith('<![CDATA[', i)) {
          const end = src.indexOf(']]>', i);
          i = end < 0 ? n : end + 3;
          continue;
        }
        const beforeChild = i;
        const child = parseNode();
        if (child) node.children.push(child);
        if (i === beforeChild) { const end = src.indexOf('>', i); i = end < 0 ? n : end + 1; }
      } else {
        const next = src.indexOf('<', i);
        node.text += next < 0 ? src.slice(i) : src.slice(i, next);
        i = next < 0 ? n : next;
      }
    }
    return node;
  }
  try {
    const roots = [];
    while (i < n) {
      if (overBudget()) throw new Error('parse budget exceeded');
      skipWs();
      if (i >= n) break;
      const before = i;
      const node = parseNode();
      if (node) roots.push(node);
      if (i === before) break;
    }
    return roots.find(r => r.tag === 'project') || null;
  } catch (e) {
    return null;
  }
}
const decodeEntities = s => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
const directChild = (node, tag) => node ? (node.children.find(c => c.tag === tag) || null) : null;
const directChildren = (node, tag) => node ? node.children.filter(c => c.tag === tag) : [];
const directText = node => node ? decodeEntities(node.text).trim() : '';

const MAX_PARENT_DEPTH = 10;

// A location is either a reactor directory ({dir}) or a local-repository
// coordinate ({gav}) -- the two places a pom.xml can actually be read from
// offline. The local repository layout names a group/artifact/version's pom
// deterministically: group with dots turned to path segments, then
// artifact/version/artifact-version.pom, no classifier.
function m2PomPath(gav) {
  const rel = path.join(...gav.group.split('.'), gav.artifact, gav.version,
    gav.artifact + '-' + gav.version + '.pom');
  const found = m2Roots.map(root => path.join(root, rel)).find(p => fs.existsSync(p));
  return found || path.join(m2Roots[0], rel);
}
function locationKey(loc) {
  return loc.dir ? 'dir:' + path.resolve(loc.dir)
                 : 'gav:' + loc.gav.group + ':' + loc.gav.artifact + ':' + loc.gav.version;
}
function loadPom(loc) {
  const pomPath = loc.dir ? path.join(loc.dir, 'pom.xml') : m2PomPath(loc.gav);
  let text;
  try { text = fs.readFileSync(pomPath, 'utf8'); } catch (e) { return null; }
  const project = parseXml(text);
  return project ? { dir: loc.dir || null, project } : null;
}
// Where a <parent> points next: relativePath if it names an actual pom.xml
// on disk (only possible from a reactor directory), else the parent
// coordinate's own pom in the local repository.
function parentLocation(project, currentDir) {
  const parent = directChild(project, 'parent');
  if (!parent) return null;
  if (currentDir !== null) {
    const relPathNode = directChild(parent, 'relativePath');
    const relPath = relPathNode ? directText(relPathNode) : '../pom.xml';
    if (relPath !== '') {
      const candidateDir = path.dirname(path.join(currentDir, relPath));
      if (fs.existsSync(path.join(candidateDir, 'pom.xml'))) return { dir: candidateDir };
    }
  }
  const g = directText(directChild(parent, 'groupId'));
  const a = directText(directChild(parent, 'artifactId'));
  const v = directText(directChild(parent, 'version'));
  return (g && a && v) ? { gav: { group: g, artifact: a, version: v } } : null;
}
function loadChain(startLoc, seen, depth) {
  seen = seen || new Set();
  depth = depth || 0;
  if (depth >= MAX_PARENT_DEPTH) return [];
  const key = locationKey(startLoc);
  if (seen.has(key)) return [];
  seen.add(key);
  const loaded = loadPom(startLoc);
  if (!loaded) return [];
  const chain = [loaded];
  const next = parentLocation(loaded.project, loaded.dir);
  if (next) chain.push(...loadChain(next, seen, depth + 1));
  return chain;
}
function enumerateModules(rootDir) {
  const out = [];
  function walk(dir) {
    let text;
    try { text = fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8'); } catch (e) { return; }
    const project = parseXml(text);
    if (!project) return;
    out.push({ dir, project });
    const modulesNode = directChild(project, 'modules');
    if (!modulesNode) return;
    for (const modNode of directChildren(modulesNode, 'module')) {
      const rel = directText(modNode);
      if (rel) walk(path.join(dir, rel));
    }
  }
  walk(rootDir);
  return out;
}
function gaOfProject(project) {
  const artifactId = directChild(project, 'artifactId');
  let groupId = directChild(project, 'groupId');
  if (!groupId) { const parent = directChild(project, 'parent'); groupId = parent ? directChild(parent, 'groupId') : null; }
  return (groupId ? directText(groupId) : '?') + ':' + (artifactId ? directText(artifactId) : '?');
}
function licensesOf(project) {
  const lics = directChild(project, 'licenses');
  if (!lics) return [];
  const out = [];
  for (const lic of directChildren(lics, 'license')) {
    const name = directText(directChild(lic, 'name'));
    if (name) out.push(name);
  }
  return out;
}

// A reactor module's own directory, keyed by group:artifact so a component
// resolved from the local build (version always matches what was just
// built) starts its chain on the actual checkout rather than a redundant
// .m2 copy; anything else starts straight from its own .m2 coordinate.
const reactorDirByGA = new Map();
for (const { dir, project } of enumerateModules('.')) reactorDirByGA.set(gaOfProject(project), dir);

const MAVEN_PURL_RE = /^pkg:maven\/([^/]+)\/([^@]+)@([^?]+)/;
function gavOfPurl(purl) {
  const m = MAVEN_PURL_RE.exec(purl || '');
  return m ? { group: decodeURIComponent(m[1]), artifact: decodeURIComponent(m[2]), version: decodeURIComponent(m[3]) } : null;
}

let filled = 0;
for (const c of bom.components) {
  if (Array.isArray(c.licenses) && c.licenses.length > 0) continue;
  const gav = gavOfPurl(c.purl);
  if (!gav) continue;
  const reactorDir = reactorDirByGA.get(gav.group + ':' + gav.artifact);
  const chain = loadChain(reactorDir ? { dir: reactorDir } : { gav });
  if (chain.length === 0 || licensesOf(chain[0].project).length > 0) continue;
  let names = [];
  for (let i = 1; i < chain.length; i++) {
    names = licensesOf(chain[i].project);
    if (names.length) break;
  }
  if (!names.length) continue;
  c.licenses = names.map(name => ({ license: { name } }));
  c.properties = (c.properties || []).filter(p => p.name !== 'bomlens:licenseSource')
    .concat([{ name: 'bomlens:licenseSource', value: 'parent POM' }]);
  filled++;
}
if (filled) {
  fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
  process.stderr.write('[build-prep] maven: inherited a parent POM license for ' + filled + ' component(s)\n');
}
MLIC_JS
    node "$_mlic" "$OUT" "$MAVEN_REPO_LOCAL" ${MAVEN_USER_REPO:+"$MAVEN_USER_REPO"} || log "maven: parent-POM license inheritance skipped (non-fatal)"
    rm -f "$_mlic"
fi

# Python license evidence: settle each PyPI component's license on what the
# installed distribution actually ships, rather than on the summary PyPI serves.
#
# cdxgen reads three PyPI fields — the trove classifier, `license` and
# `license_expression` — and keeps whatever each one maps to. The classifier is
# a family, not a license ("License :: OSI Approved :: BSD License" covers the
# 2-, 3- and 4-clause variants alike), and `license` increasingly holds the whole
# license text, which cdxgen scans for the first name it recognises: numpy and
# pandas came out Apache-2.0 that way, off a bundled-dependency notice inside a
# BSD-3-Clause file.
#
# The wheel carries better evidence, and pip has already unpacked it here: the
# dist-info directory holds the PEP 639 expression when the project declares one,
# the license files themselves, the trove classifiers, and a `License:` field. We
# read those in that order and only overwrite a component's license when the
# evidence settles on exactly one answer.
#
# A license file that carries the notices of bundled dependencies matches several
# templates at once. Rather than give up on all of them, we read the license the
# file OPENS with (the project's own) and confirm it against the distribution's
# trove classifiers: pandas' file is BSD-3-Clause followed by Bottleneck's,
# dateutil's and an MIT notice, and its one classifier says BSD. A file whose
# leading license the classifiers do not back, a genuinely dual-licensed
# distribution (two families claimed, or two license files that disagree), and a
# declared name too vague to place, like a bare "BSD", all still leave the
# component alone for a human to read. Whatever we do set is stamped with
# bomlens:licenseSource so the basis is visible in the SBOM.
if [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && command -v python3 >/dev/null 2>&1 \
   && grep -q '"pkg:pypi/' "$OUT" 2>/dev/null; then
    log "python: settling licenses on installed distribution metadata"
    _pylic="$(mktemp).py"
    cat > "$_pylic" <<'PY_LIC'
import json, os, re, sys
from importlib.metadata import distributions

bom_path = sys.argv[1]
try:
    with open(bom_path, encoding="utf-8") as fh:
        bom = json.load(fh)
except Exception:
    sys.exit(0)
components = bom.get("components")
if not isinstance(components, list):
    sys.exit(0)


def canon(name):
    """PEP 503 normalisation, so Pillow/pillow and foo_bar/foo-bar match."""
    return re.sub(r"[-_.]+", "-", (name or "").strip()).lower()


def classify_text(text):
    """Identify a license by its distinctive clause wording.

    Same matching as identify_license_text in docker/lib/spdx-normalize.jq:
    clause phrases, never the copyright header, and deliberately silent when a
    text matches more than one template.

    The two are INTENTIONALLY no longer symmetric beyond this function. Here we
    can go further (classify_leading below reads which license a multi-license
    file LEADS with) because an installed distribution also carries trove
    classifiers to confirm the reading against. A raw SBOM has no such second
    source, so spdx-normalize.jq stops at the ambiguity.
    """
    x = re.sub(r"\s+", " ", text).lower()
    hits = []
    if "permission is hereby granted, free of charge" in x and "without restriction" in x:
        hits.append("MIT")
    if "permission to use, copy, modify, and/or distribute this software for any purpose" in x:
        hits.append("ISC")
    if "apache license" in x and "version 2.0" in x:
        hits.append("Apache-2.0")
    if ("redistributions of source code must retain" in x
            and "redistributions in binary form must reproduce" in x
            and "advertising materials" not in x):
        hits.append("BSD-3-Clause" if "neither the name" in x else "BSD-2-Clause")
    return hits[0] if len(hits) == 1 else None


# The opening clause of each license template, used to find where a license
# STARTS rather than merely whether it appears. Ordered as (family, anchor);
# the clause count of a BSD text is settled later, from that text alone.
ANCHORS = (
    ("mit", "permission is hereby granted, free of charge"),
    ("isc", "permission to use, copy, modify, and/or distribute this software for any purpose"),
    ("apache", "apache license"),
    ("bsd", "redistributions of source code must retain"),
)
# How far into a license file the primary license may start (normalised
# characters). A license file opens with at most a title and a copyright line
# before the terms: numpy's begins ~120 characters in, pandas' ~350. Appended
# third-party notices are by definition further down than this.
LEAD_LIMIT = 600
# Longest stretch treated as belonging to one license, when no other license
# starts sooner. The longest of these templates (Apache-2.0) is well under it.
SECTION_LIMIT = 3000


def settle_clauses(family, window):
    """Turn a matched family into an SPDX id, using one license's text only."""
    if family == "mit":
        return "MIT" if "without restriction" in window else None
    if family == "isc":
        return "ISC"
    if family == "apache":
        return "Apache-2.0" if "version 2.0" in window else None
    if family == "bsd":
        if ("redistributions in binary form must reproduce" not in window
                or "advertising materials" in window):
            return None
        return "BSD-3-Clause" if "neither the name" in window else "BSD-2-Clause"
    return None


def family_of(spdx_id):
    """The license family an SPDX id belongs to, for classifier confirmation."""
    if spdx_id.startswith("BSD-"):
        return "bsd"
    return {"MIT": "mit", "Apache-2.0": "apache", "ISC": "isc"}.get(spdx_id)


def classify_leading(text):
    """Identify the license a multi-license text LEADS with.

    A license file that also carries the notices of bundled dependencies matches
    several templates at once, and classify_text goes silent on it, which is
    why pandas kept the Apache-2.0 that cdxgen read off python-dateutil's notice
    inside pandas' own BSD-3-Clause file.

    The primary license is the one the file opens with, so we take the earliest
    template opening and require it to sit in the head of the file (LEAD_LIMIT).
    Everything after it is another project's notice, and every further check runs
    inside that first license's own window, up to wherever the next license
    starts. Reading the clause count outside the window is how a bundled BSD-3
    would turn a BSD-2 text into BSD-3-Clause.

    Returns None for a single-license text (classify_text's job) and for
    anything that does not settle. The caller must still confirm the answer
    against the distribution's trove classifiers.
    """
    x = re.sub(r"\s+", " ", text).lower()
    starts = []
    for family, anchor in ANCHORS:
        pos = x.find(anchor)
        if pos >= 0:
            starts.append((pos, family, anchor))
    if not starts:
        return None
    # A single template that appears once is an ordinary license file, and
    # classify_text already reads it. A template that appears twice is not: the
    # second copy is a bundled notice, and its clauses must be kept out.
    if len(starts) < 2 and x.find(starts[0][2], starts[0][0] + 1) < 0:
        return None
    starts.sort()
    pos, family, _anchor = starts[0]
    if pos > LEAD_LIMIT:
        # The file opens with something else (a preamble listing bundled
        # components, an aggregate notice); we cannot say what governs it.
        return None
    # The window ends where the next license begins, including a second
    # occurrence of the same template, which is how a bundled BSD notice after a
    # BSD license is kept out of the clause count.
    ends = []
    for _family, anchor in ANCHORS:
        nxt = x.find(anchor, pos + 1)
        if nxt > pos:
            ends.append(nxt)
    end = min(ends) if ends else len(x)
    return settle_clauses(family, x[pos:min(end, pos + SECTION_LIMIT)])


def classify_name(declared):
    """Map a short declared license NAME to an SPDX id.

    A subset of normalize() in spdx-normalize.jq, holding to the same rule: a
    name that does not say which variant it is ("BSD", "BSD License") maps to
    nothing, because guessing the clause count is the error this whole pass
    exists to undo. Compound expressions and any GPL family name are left to the
    upstream value and to human review.
    """
    n = re.sub(r"[ ,._/-]+", " ", (declared or "").strip().lower()).strip()
    if not n or len(n) > 100:
        # Longer than any license NAME: this is a license text in the field
        # (setuptools has long allowed it, and pandas ships 63 KB there).
        # classify_declared_text reads those.
        return None
    if " or " in n or " and " in n or "general public" in n:
        return None
    if re.search(r"apache.*2", n):
        return "Apache-2.0"
    if n == "mit" or "mit license" in n or "expat" in n:
        return "MIT"
    if re.search(r"bsd.*3|new bsd|revised bsd|modified bsd", n):
        return "BSD-3-Clause"
    if re.search(r"bsd.*2|simplified bsd|freebsd", n):
        return "BSD-2-Clause"
    if n in ("isc", "isc license"):
        return "ISC"
    return None


def classify_declared_text(ev):
    """Read an over-long `License:` field as license TEXT rather than a name.

    Core metadata puts a NAME in this field, but setuptools never enforced it
    and projects paste the whole license in (pandas' is 63 KB, bundled notices
    and all). classify_name rightly refuses to treat that as a name; here we
    classify it the same way a license file is classified, under the same
    confirmation rule. Reached only when no license file settled the question.
    """
    text = ev["declared"] or ""
    if len(text) <= 100:
        return None
    got = classify_leading(text) or classify_text(text)
    return got if got and confirms(ev, got) else None


def read_text(path, limit=400000):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except Exception:
        return ""


def license_files(dist):
    """Paths of the license files an installed distribution ships."""
    files, seen = [], set()

    def add(path):
        path = str(path)
        if path not in seen and os.path.isfile(path):
            seen.add(path)
            files.append(path)

    is_license = lambda fn: re.match(r"(LICEN[CS]E|COPYING)", fn, re.I)
    # The .dist-info / .egg-info directory itself, when the implementation
    # exposes it: the license files sit next to the metadata, either directly or
    # under licenses/ (PEP 639).
    base = str(getattr(dist, "_path", "") or "")
    if base and os.path.isdir(base):
        for rel in (dist.metadata.get_all("License-File") or []):
            for root in (os.path.join(base, "licenses"), base):
                cand = os.path.join(root, rel)
                if os.path.isfile(cand):
                    add(cand)
                    break
        for root, _dirs, names in os.walk(base):
            for fn in sorted(names):
                if is_license(fn):
                    add(os.path.join(root, fn))
    # An egg-info distribution records no license file of its own, and a wheel
    # whose metadata directory we could not locate still lists its files.
    if not files:
        for entry in (dist.files or []):
            if is_license(os.path.basename(str(entry))):
                try:
                    add(dist.locate_file(entry))
                except Exception:
                    continue
    return files


def classifier_families(meta):
    """License families named by a distribution's trove classifiers.

    PyPI files every variant of a family under one classifier ("License :: OSI
    Approved :: BSD License" covers the 2-, 3- and 4-clause texts alike), so this
    can never pick a license on its own: reading a clause count out of it is the
    very mistake this pass exists to undo. It is used only to confirm what a
    license text already said, and a distribution that names two families
    confirms nothing.
    """
    fams = set()
    try:
        classifiers = meta.get_all("Classifier") or []
    except Exception:
        return fams
    for entry in classifiers:
        c = str(entry).lower()
        if not c.startswith("license ::"):
            continue
        if c.endswith(":: bsd license"):
            fams.add("bsd")
        elif c.endswith(":: mit license"):
            fams.add("mit")
        elif c.endswith(":: apache software license"):
            fams.add("apache")
        elif c.endswith(":: isc license (iscl)"):
            fams.add("isc")
        elif c not in ("license :: osi approved", "license :: other/proprietary license"):
            # Some other named license (GPL, MPL, a project-specific one): not a
            # family we match, but it still means the distribution claims more
            # than one thing if a matched family is also present.
            fams.add(c)
    return fams


def evidence(dist):
    """Collect (version, expression, declared name, files, families) for a dist."""
    try:
        meta = dist.metadata
        # .get, not [...]: a missing header returns None today but is documented
        # to start raising, and most distributions declare none of these.
        name, version = meta.get("Name"), meta.get("Version")
    except Exception:
        return None
    if not name or not version:
        return None
    return {"name": name, "version": version,
            "expression": meta.get("License-Expression"),
            "declared": meta.get("License"),
            "families": classifier_families(meta),
            "files": license_files(dist)}


def confirms(ev, spdx_id):
    """True when the distribution's classifiers name that family and no other."""
    fam = family_of(spdx_id)
    return bool(fam) and ev["families"] == {fam}


def decide(ev):
    if ev["expression"]:
        return ev["expression"], "installed license expression"
    ids, from_lead = set(), False
    for path in ev["files"]:
        text = read_text(path)
        plain = classify_text(text)
        lead = classify_leading(text)
        # The leading license only overrides the whole-text reading when the two
        # disagree AND the classifiers back it. Otherwise the file is read exactly
        # as before, so an unconfirmed guess never makes things worse.
        if lead and lead != plain and confirms(ev, lead):
            ids.add(lead)
            from_lead = True
        elif plain:
            ids.add(plain)
    if len(ids) == 1:
        return ids.pop(), "installed license text (leading)" if from_lead \
            else "installed license text"
    if not ids and ev["declared"]:
        got = classify_name(ev["declared"])
        if got:
            return got, "installed license name"
        got = classify_declared_text(ev)
        if got:
            return got, "declared license text"
    return None, None


# distributions() walks sys.path, so it finds what pip installed here and what
# the image already had, in either metadata layout. Reading the site-packages
# directories by hand missed both: a package the image ships can sit outside
# them, and an older install records .egg-info rather than .dist-info. When the
# project's own installed environment was read (BOMLENS_PYTHON_VENV_SITE, its
# site-packages folders), its metadata comes first: those are the packages the
# SBOM lists.
venv_site = [p for p in os.environ.get("BOMLENS_PYTHON_VENV_SITE", "").split(":") if p]
index = {}
for dist in list(distributions(path=venv_site) if venv_site else []) + list(distributions()):
    ev = evidence(dist)
    if ev:
        index.setdefault((canon(ev["name"]), ev["version"]), ev)

if not index:
    # Nothing is installed here, so nothing can be checked. Say so: this is what
    # a failed `pip install` looks like from the SBOM's side, and in silence it
    # is indistinguishable from a run where every license was already right.
    sys.stderr.write("[build-prep] python: no installed distribution metadata found; "
                     "licenses left as the generator resolved them\n")
    sys.exit(0)

changed = missing = 0
for comp in components:
    if not str(comp.get("purl") or "").startswith("pkg:pypi/"):
        continue
    ev = index.get((canon(comp.get("name")), comp.get("version")))
    if not ev:
        missing += 1
        continue
    settled, basis = decide(ev)
    if not settled:
        continue
    if re.search(r"\s(OR|AND|WITH)\s", settled):
        entry = {"expression": settled}
    else:
        entry = {"license": {"id": settled}}
    if comp.get("licenses") == [entry]:
        continue                                # already exactly this
    comp["licenses"] = [entry]
    props = [p for p in comp.get("properties") or []
             if p.get("name") != "bomlens:licenseSource"]
    props.append({"name": "bomlens:licenseSource", "value": basis})
    comp["properties"] = props
    changed += 1

if changed:
    with open(bom_path, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2)
    sys.stderr.write("[build-prep] python: settled %d component license(s) on installed evidence\n" % changed)
if missing:
    # Usually a package the install could not reach (a failed pin, a private
    # index) or a version cdxgen resolved differently from the one installed.
    # Those components keep the generator's license, unchecked.
    sys.stderr.write("[build-prep] python: %d pypi component(s) had no installed evidence\n" % missing)
PY_LIC
    python3 "$_pylic" "$OUT" || log "python: license evidence pass skipped (non-fatal)"
    rm -f "$_pylic"
fi

# Python licenses cdxgen folded into one expression. cdxgen collects a PyPI
# package's trove classifiers and `License` field as a list, and when one entry
# reads like an expression (a classifier name with parentheses, "Academic Free
# License (AFL)", or with "or later") it keeps that entry alone as the
# component's expression and drops the rest: simplejson, classified MIT and
# AFL, came out as AFL only. A package the install above did not settle (no
# installed distribution, as with a uv.lock or poetry.lock read without
# installing) and whose only license is such a free-text expression is read
# again from the same registry metadata, and each license it names becomes a
# license entry of its own. A `License` field the classifiers already spell
# out ("LGPL" beside "GNU Lesser General Public License v2 or later") adds
# nothing and is left out; a PEP 639 License-Expression, when the registry has
# one, is used as it is. Only runs with the registry lookup on (FETCH_LICENSE),
# which is when cdxgen read these fields in the first place.
if [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && command -v python3 >/dev/null 2>&1 \
   && { [ "${FETCH_LICENSE:-}" = "true" ] || [ "${FETCH_LICENSE:-}" = "1" ]; } \
   && grep -q '"pkg:pypi/' "$OUT" 2>/dev/null; then
    _pyreg="$(mktemp).py"
    cat > "$_pyreg" <<'PY_REGLIC'
import json, os, re, sys, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

bom_path = sys.argv[1]
# A folder of "<name>_<version>.json" PyPI answers instead of the network (tests).
fixture_dir = sys.argv[2] if len(sys.argv) > 2 else ""
PYPI_URL = os.environ.get("PYPI_URL") or "https://pypi.org/pypi/"
if not PYPI_URL.endswith("/"):
    PYPI_URL += "/"
TIMEOUT, BUDGET, WORKERS = 10, 90, 6
SOURCE = "registry metadata (PyPI)"

try:
    with open(bom_path, encoding="utf-8") as fh:
        bom = json.load(fh)
except Exception:
    sys.exit(0)
components = bom.get("components")
if not isinstance(components, list):
    sys.exit(0)

OPERAND = re.compile(r"^[A-Za-z0-9.+-]+(:[A-Za-z0-9.+-]+)?$")


def is_spdx_expression(text):
    """True for a well-formed SPDX expression: operands and AND/OR/WITH alternate."""
    tokens = re.findall(r"\(|\)|[^\s()]+", text or "")
    if not tokens:
        return False
    depth, want_operand = 0, True
    for tok in tokens:
        if tok == "(":
            if not want_operand:
                return False
            depth += 1
        elif tok == ")":
            if want_operand or depth == 0:
                return False
            depth -= 1
        elif tok in ("AND", "OR", "WITH"):
            if want_operand:
                return False
            want_operand = True
        else:
            if not want_operand or not OPERAND.match(tok):
                return False
            want_operand = False
    return depth == 0 and not want_operand


FAMILIES = (("agpl", r"affero|agpl"), ("lgpl", r"lesser|library general|lgpl"),
            ("gpl", r"general public|gpl"), ("apache", r"apache"), ("mit", r"\bmit\b"),
            ("bsd", r"bsd"), ("mpl", r"mozilla|\bmpl"), ("afl", r"academic free|\bafl"))


def family(name):
    low = (name or "").lower()
    for fam, pattern in FAMILIES:
        if re.search(pattern, low):
            return fam
    return None


def compact(text):
    return re.sub(r"[^a-z0-9]+", "", (text or "").lower())


def has_prop(comp, name):
    return any(p.get("name") == name for p in comp.get("properties") or [])


def candidate(comp):
    purl = str(comp.get("purl") or "")
    if not purl.startswith("pkg:pypi/") or not comp.get("name") or not comp.get("version"):
        return False
    if has_prop(comp, "bomlens:licenseSource"):
        return False                     # already settled on installed evidence
    lic = comp.get("licenses")
    if not isinstance(lic, list) or len(lic) != 1 or not isinstance(lic[0], dict):
        return False
    expr = lic[0].get("expression")
    return isinstance(expr, str) and expr.strip() != "" and not is_spdx_expression(expr)


def fetch(comp):
    name, version = comp["name"], comp["version"]
    if time.time() - start > BUDGET:
        return None
    if fixture_dir:
        try:
            with open(os.path.join(fixture_dir, "%s_%s.json" % (name, version)), encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return None
    url = PYPI_URL + urllib.parse.quote(name, safe="") + "/" + urllib.parse.quote(version, safe="") + "/json"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "bomlens"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read(4_000_000).decode("utf-8", "replace"))
    except Exception:
        return None


def rebuild(doc):
    """License entries from PyPI metadata, or None when it names nothing usable."""
    info = (doc or {}).get("info") or {}
    expr = str(info.get("license_expression") or "").strip()
    if expr and is_spdx_expression(expr):
        if re.search(r"\s(AND|OR|WITH)\s", expr):
            return [{"expression": expr}]
        return [{"license": {"name": expr}}]
    names = []
    for c in info.get("classifiers") or []:
        c = str(c)
        if not c.startswith("License ::"):
            continue
        last = c.split("::")[-1].strip()
        if last and last != "OSI Approved" and last not in names:
            names.append(last)
    declared = str(info.get("license") or "").strip()
    if declared and "\n" not in declared and len(declared) <= 100 \
            and declared.upper() not in ("UNKNOWN", "NONE"):
        if is_spdx_expression(declared) and re.search(r"\s(AND|OR|WITH)\s", declared):
            # A compound expression cannot sit beside other license entries,
            # and it already says how they combine.
            return [{"expression": declared}]
        cd = compact(declared)
        if cd and not any(cd in compact(n) for n in names) and declared not in names:
            names.append(declared)
    # A name without a version beside a versioned one of the same family ("Apache
    # Software License" beside "Apache-2.0 with LLVM exception") says less, and
    # is left out.
    versioned = {family(n) for n in names if family(n) and re.search(r"\d", n)}
    names = [n for n in names if re.search(r"\d", n) or family(n) not in versioned]
    if not names:
        return None
    return [{"license": {"name": n}} for n in names]


todo = [c for c in components if candidate(c)]
if not todo:
    sys.exit(0)
# A lookup that starts after BUDGET seconds is not made, so the pass ends
# within about BUDGET + TIMEOUT seconds however many packages it has.
start = time.time()
with ThreadPoolExecutor(max_workers=WORKERS) as pool:
    answers = dict(enumerate(pool.map(fetch, todo)))
changed = 0
for i, comp in enumerate(todo):
    entries = rebuild(answers.get(i))
    if not entries or entries == comp.get("licenses"):
        continue
    comp["licenses"] = entries
    props = [p for p in comp.get("properties") or [] if p.get("name") != "bomlens:licenseSource"]
    props.append({"name": "bomlens:licenseSource", "value": SOURCE})
    comp["properties"] = props
    changed += 1
if changed:
    with open(bom_path, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2)
sys.stderr.write("[build-prep] python: re-read %d of %d license(s) cdxgen folded into one expression from the registry metadata\n"
                 % (changed, len(todo)))
PY_REGLIC
    python3 "$_pyreg" "$OUT" || log "python: registry license re-read skipped (non-fatal)"
    rm -f "$_pyreg"
fi

# AI usage: the models, AI services, MCP servers and agent instruction files the
# scanned code uses, from cdxgen's own `ai` and `mcp` analyses. The language pass
# above never reports them (they are not packages), so a project that calls a
# hosted model or ships an MCP configuration looked the same as one that does
# not.
#
# Two separate cdxgen runs, one per type, written inside this container (not to
# a mount): asking for both types in one run, or alongside a language type,
# labels a hosted model with the npm purl type (pkg:npm/openai/gpt-4o,
# measured on 13.5.0). The merge below then corrects what cdxgen gets wrong on
# its own (measured on 13.5.0):
#   - a hub model loaded locally (transformers from_pretrained) is attributed
#     to the hosted service's provider and hung under that service; the
#     provider is taken from the purl instead, and a model whose provider is
#     not the service's is attached to the project root;
#   - only AGENTS.md is recognised among the instruction files; the other
#     well-known names are looked up here;
#   - internal:SrcFile is an absolute path inside the container; it is made
#     relative to the scanned tree;
#   - an MCP server that is given the whole filesystem, a package run without
#     a pinned version, or a plain-http endpoint carries no warning; each one
#     gets a bomlens:ai:reviewReason.
# Every item added carries bomlens:ai:usage (model, ai-service, mcp-server,
# instruction-file, mcp-config) and bomlens:ai:scope (runtime for what the code
# calls, development for editor and agent configuration). The conformance
# checks, the NOTICE and the AI risk assessment leave these items out: they are
# not packages, and a hosted model has no card to measure. An MCP server's
# environment and headers, and prompt texts, are never copied; an endpoint
# keeps no user info, query or fragment. A run that fails or times out is
# recorded as the ai-usage pipeline step.
# BOMLENS_NO_AI_USAGE=1 (or true) turns the pass off; BOMLENS_AI_USAGE_TIMEOUT
# bounds each cdxgen run (seconds, default 300).
ai_usage_cdxgen() {  # ai_usage_cdxgen <type> <out>
    _au_type="$1"; _au_out="$2"
    set -- -t "$_au_type" --no-install-deps --spec-version "$SPEC" -o "$_au_out"
    if [ -n "$EXCLUDE_NON_SHIPPED" ]; then
        for _au_d in $NON_SHIPPED_DIRS; do set -- "$@" --exclude "**/$_au_d/**"; done
        for _au_d in $NON_SHIPPED_PATHS; do set -- "$@" --exclude "**/$_au_d/**"; done
    fi
    # Installed and built trees are not the project's own code: an id in a
    # vendored SDK or a virtualenv's transformers would read as the project's.
    for _au_d in node_modules .git vendor .venv venv site-packages .tox __pycache__ target build dist out bin obj .gradle .build Pods; do
        set -- "$@" --exclude "**/$_au_d/**"
    done
    set -- "$@" "$SRC"
    if command -v cdxgen >/dev/null 2>&1; then
        run_supervised_timeout "$AI_USAGE_TIMEOUT" cdxgen "$@"
    elif [ -f /opt/cdxgen/bin/cdxgen.js ]; then
        run_supervised_timeout "$AI_USAGE_TIMEOUT" node /opt/cdxgen/bin/cdxgen.js "$@"
    elif [ -f /opt/bin/cdxgen ]; then
        run_supervised_timeout "$AI_USAGE_TIMEOUT" /opt/bin/cdxgen "$@"
    else
        return 127
    fi
}
AI_USAGE_TIMEOUT="${BOMLENS_AI_USAGE_TIMEOUT:-300}"
case "$AI_USAGE_TIMEOUT" in ''|*[!0-9]*) AI_USAGE_TIMEOUT=300 ;; esac
if opted_out "${BOMLENS_NO_AI_USAGE:-}"; then
    log "ai-usage: pass off (BOMLENS_NO_AI_USAGE)"
elif [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _au_dir=$(mktemp -d)
    _au_failed=""
    # The two runs read the tree and write only their own files under
    # $_au_dir, so the mcp run goes in the background while the ai run goes
    # on here. Each keeps its own time limit, and both are reported below in
    # the same order as when they ran one after the other.
    # A background job of this script ignores SIGINT, so the subshell is
    # stopped with TERM, which the traps below send it.
    (
        trap - EXIT
        trap 'stop_supervised; exit 143' TERM
        _cg_pid=""; _cg_pgid=""
        ai_usage_cdxgen mcp "$_au_dir/mcp.json" >"$_au_dir/mcp.log" 2>&1
        echo "$?" > "$_au_dir/mcp.rc"
    ) &
    _au_bg=$!
    ai_usage_cdxgen ai "$_au_dir/ai.json" >"$_au_dir/ai.log" 2>&1
    echo "$?" > "$_au_dir/ai.rc"
    wait "$_au_bg"
    _au_bg=""
    for _au_t in ai mcp; do
        _au_rc=$(cat "$_au_dir/$_au_t.rc" 2>/dev/null)
        case "$_au_rc" in ''|*[!0-9]*) _au_rc=1 ;; esac
        if [ "$_au_rc" -ne 0 ]; then
            log "ai-usage: cdxgen -t $_au_t did not finish (rc=$_au_rc); its findings are left out. Last lines:"
            tail -n 5 "$_au_dir/$_au_t.log" 2>/dev/null | sed 's/^/[build-prep]   /'
            _au_failed=1
        fi
    done
    cat > "$_au_dir/merge.js" <<'AI_USAGE_JS'
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const [outPath, srcArg, aiPath, mcpPath] = process.argv.slice(2);
const srcRoot = path.resolve(srcArg);

function readJson(p) {
  try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch (e) { return null; }
}
const bom = readJson(outPath);
if (!bom || typeof bom !== "object") process.exit(0);
const parts = [readJson(aiPath), readJson(mcpPath)].filter((d) => d && typeof d === "object");

const propVals = (o, n) => (Array.isArray(o.properties) ? o.properties : [])
  .filter((p) => p && p.name === n).map((p) => String(p.value));
const prop = (o, n) => propVals(o, n)[0];
const hasPrefix = (o, pre) => (Array.isArray(o.properties) ? o.properties : [])
  .some((p) => p && typeof p.name === "string" && p.name.startsWith(pre));
function setProp(o, n, v) {
  o.properties = (Array.isArray(o.properties) ? o.properties : []).filter((p) => p && p.name !== n);
  o.properties.push({ name: n, value: String(v) });
}
function addProp(o, n, v) {
  o.properties = Array.isArray(o.properties) ? o.properties : [];
  if (!o.properties.some((p) => p && p.name === n && p.value === String(v))) o.properties.push({ name: n, value: String(v) });
}
// A path relative to the scanned tree, or null when it lies outside it.
function rel(p) {
  if (typeof p !== "string" || p === "") return null;
  const abs = path.resolve(srcRoot, p);
  if (abs === srcRoot) return ".";
  return abs.startsWith(srcRoot + path.sep) ? abs.slice(srcRoot.length + 1).split(path.sep).join("/") : null;
}
function relSrcFiles(o) {
  const occ = ((o.evidence && Array.isArray(o.evidence.occurrences)) ? o.evidence.occurrences : [])
    .map((x) => x && x.location);
  const files = [...new Set([...propVals(o, "internal:SrcFile"), ...occ].map(rel).filter(Boolean))].sort();
  o.properties = (o.properties || []).filter((p) => p && p.name !== "internal:SrcFile");
  for (const f of files) o.properties.push({ name: "internal:SrcFile", value: f });
  return files;
}
// A file or folder inside the scanned tree, following no link out of it.
let realRoot = srcRoot;
try { realRoot = fs.realpathSync(srcRoot); } catch (e) { /* keep srcRoot */ }
function insideTree(abs) {
  try {
    const real = fs.realpathSync(abs);
    return real === realRoot || real.startsWith(realRoot + path.sep);
  } catch (e) { return false; }
}
const MAX_CONFIG_BYTES = 1024 * 1024;
function readConfig(relPath) {
  const abs = path.join(srcRoot, relPath);
  try {
    if (!insideTree(abs) || !fs.statSync(abs).isFile() || fs.statSync(abs).size > MAX_CONFIG_BYTES) return null;
  } catch (e) { return null; }
  return readJson(abs);
}
// An endpoint without what may carry a credential: user info, query, fragment.
// Left as written when it has none of them.
function cleanUrl(v) {
  if (typeof v !== "string" || !/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return v;
  if (!/^[^:]+:\/\/[^/?#]*@|[?#]/.test(v)) return v;
  try {
    const u = new URL(v);
    u.username = ""; u.password = ""; u.search = ""; u.hash = "";
    return u.toString();
  } catch (e) {
    return v.replace(/\/\/[^/?#]*@/, "//").replace(/[?#].*$/, "");
  }
}
function cleanUrls(o) {
  if (Array.isArray(o.endpoints)) o.endpoints = o.endpoints.map(cleanUrl);
  for (const p of Array.isArray(o.properties) ? o.properties : []) {
    if (p && typeof p.value === "string" && p.value.includes("://")) {
      p.value = p.value.split(",").map((x) => cleanUrl(x.trim())).join(",");
    }
  }
}
// Editor and agent configuration, as opposed to what the shipped code calls.
const DEV_RE = /(^|\/)(\.(cursor|vscode|github|claude|windsurf|continue|zed|idea|gemini|roo|kiro|amazonq)\/|(AGENTS|CLAUDE|GEMINI)\.md$|\.(cursorrules|windsurfrules|clinerules|mcp\.json)$|mcp\.json$)/;
const isDev = (files) => files.length > 0 && files.every((f) => DEV_RE.test(f));
function purlProvider(purl) {
  const m = /^pkg:([a-z0-9.+-]+)\/(?:([^/@?#]+)\/)?[^/@?#]+/i.exec(purl || "");
  if (!m) return null;
  if (m[1].toLowerCase() === "huggingface") return "huggingface";
  return m[2] ? decodeURIComponent(m[2]).toLowerCase() : null;
}

const rootRef = bom.metadata && bom.metadata.component && bom.metadata.component["bom-ref"];
bom.components = Array.isArray(bom.components) ? bom.components : [];
bom.services = Array.isArray(bom.services) ? bom.services : [];
bom.dependencies = Array.isArray(bom.dependencies) ? bom.dependencies : [];
const usedRefs = new Set();
const walk = (list) => { for (const c of list || []) { if (c && c["bom-ref"]) usedRefs.add(c["bom-ref"]); if (c && c.components) walk(c.components); } };
walk(bom.components); walk(bom.services);
if (rootRef) usedRefs.add(rootRef);
const purlRef = new Map(bom.components.filter((c) => c && c.purl).map((c) => [c.purl, c["bom-ref"] || c.purl]));
function freshRef(ref) {
  // cdxgen names a file component by its absolute path inside this container.
  if (typeof ref === "string") ref = ref.split(srcRoot + "/").join("");
  let r = ref || "ai-usage:" + crypto.randomBytes(6).toString("hex");
  if (!usedRefs.has(r)) { usedRefs.add(r); return r; }
  let n = 2;
  while (usedRefs.has(r + "#" + n)) n++;
  usedRefs.add(r + "#" + n);
  return r + "#" + n;
}

// cdxgen's ai analysis matches text, and on a codebase that talks about models
// it reports words as models ("the", "sys.stderr.write", "ModelCard"), template
// placeholders as hub ids (<owner>/<repo>), a storage.googleapis.com URL as the
// Google Generative AI API and every shell script that mentions a prompt as a
// prompt file (measured on 13.5.0 over this repository: 30 models, 66 files, 5
// services, none of them used). What is kept has to look like what it claims:
//   - a model: a purl with no template characters, a name shaped like a model
//     id (letters, digits, '.', '_', '-', ':' and at least one digit or '-'),
//     with a known provider (not cdxgen's catch-all "ai"), seen in code that is
//     neither a test nor documentation (measured on three public agent and LLM
//     projects: most of what survived the other rules came from docs/*.md);
//   - an AI service: one that is left with at least one such model;
//   - an instruction file: one of the well-known names or folders below;
//   - an MCP configuration and server: as cdxgen reports them (read from the
//     configuration files themselves, not matched in text).
const TEST_RE = /(^|\/)(tests?|spec|__tests__|e2e|fixtures?|testdata)\/|[._-](test|spec)\.[a-z0-9]+$|(^|\/)test_[^/]+\.py$|_test\.(py|go)$/i;
const DOC_RE = /(^|\/)(docs?|documentation|site|website|notebooks?|cookbook)\/|\.(md|mdx|markdown|rst|txt|adoc|ipynb|html?)$/i;
const MODEL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;
function plausibleModel(c, files) {
  const purl = typeof c.purl === "string" ? c.purl : "";
  if (!purl || /%(7B|7D|3C|3E|5B|5D|28|29|2C|20)/i.test(purl)) return false;
  if (/^pkg:huggingface\/(datasets|docs|spaces)\//i.test(purl) || /^pkg:generic\/ai\//i.test(purl)) return false;
  const name = String(c.name || "");
  if (!MODEL_NAME_RE.test(name) || !/[0-9-]/.test(name)) return false;
  const code = files.map((f) => f.replace(/#.*$/, "")).filter((f) => !TEST_RE.test(f) && !DOC_RE.test(f));
  return files.length === 0 || code.length > 0;
}
const INSTRUCTION_PATH_RE = /^((.*\/)?(AGENTS|CLAUDE|GEMINI)\.md|\.(cursorrules|windsurfrules|clinerules)|\.github\/copilot-instructions\.md|\.github\/instructions\/[^/]+\.instructions\.md|\.github\/prompts\/[^/]+\.prompt\.md|\.cursor\/rules\/[^/]+\.mdc?|\.claude\/(agents|commands)\/[^/]+\.md)$/;
const dropped = { model: 0, file: 0, service: 0 };

const added = { components: [], services: [] };
const edges = [];            // [from, to] in final refs
const seenKey = new Set();
const keyOf = (usage, o, files) => usage + "|" + (o.purl || "") + "|" + (o.name || "") + "|" + files.join(",");

for (const part of parts) {
  const partRoot = part.metadata && part.metadata.component && part.metadata.component["bom-ref"];
  const map = new Map();
  if (partRoot && rootRef) map.set(partRoot, rootRef);
  for (const c of Array.isArray(part.components) ? part.components : []) {
    if (!c || typeof c !== "object") continue;
    const isModel = c.type === "machine-learning-model";
    const isMcp = hasPrefix(c, "cdx:mcp:");
    const isAiFile = c.type === "file" && (isMcp || hasPrefix(c, "cdx:ai:"));
    if (!isModel && !isAiFile) continue;
    const usage = isModel ? "model" : (isMcp ? "mcp-config" : "instruction-file");
    if (isModel && typeof c.purl === "string" && /^pkg:npm\//.test(c.purl) && prop(c, "cdx:ai:kind") === "model") {
      c.purl = c.purl.replace(/^pkg:npm\//, "pkg:generic/");
    }
    if (isModel && c.purl && purlRef.has(c.purl)) { map.set(c["bom-ref"], purlRef.get(c.purl)); continue; }
    const files = relSrcFiles(c);
    if (isModel && !plausibleModel(c, files)) { dropped.model++; continue; }
    if (usage === "instruction-file" && !files.some((f) => INSTRUCTION_PATH_RE.test(f))) { dropped.file++; continue; }
    const key = keyOf(usage, c, files);
    if (seenKey.has(key)) continue;
    seenKey.add(key);
    if (isModel) {
      const prov = purlProvider(c.purl);
      if (prov) setProp(c, "cdx:ai:provider", prov);
    }
    const ref = freshRef(c["bom-ref"] || c.purl);
    map.set(c["bom-ref"], ref);
    c["bom-ref"] = ref;
    if (c.purl) purlRef.set(c.purl, ref);
    cleanUrls(c);
    setProp(c, "bomlens:ai:usage", usage);
    setProp(c, "bomlens:ai:scope", (usage === "model" ? false : isDev(files)) ? "development" : "runtime");
    if (usage !== "model" && files[0]) setProp(c, "bomlens:ai:path", files[0]);
    added.components.push(c);
  }
  for (const s of Array.isArray(part.services) ? part.services : []) {
    if (!s || typeof s !== "object") continue;
    const usage = hasPrefix(s, "cdx:mcp:") ? "mcp-server" : "ai-service";
    const files = relSrcFiles(s);
    const key = keyOf(usage, s, files);
    if (seenKey.has(key)) continue;
    seenKey.add(key);
    const ref = freshRef(s["bom-ref"] || "urn:service:" + (s.name || "unnamed"));
    map.set(s["bom-ref"], ref);
    s["bom-ref"] = ref;
    cleanUrls(s);
    setProp(s, "bomlens:ai:usage", usage);
    setProp(s, "bomlens:ai:scope", isDev(files) ? "development" : "runtime");
    if (usage === "mcp-server") for (const r of mcpReview(s, files)) addProp(s, "bomlens:ai:reviewReason", r);
    added.services.push(s);
  }
  for (const d of Array.isArray(part.dependencies) ? part.dependencies : []) {
    if (!d || !map.has(d.ref)) continue;
    for (const t of Array.isArray(d.dependsOn) ? d.dependsOn : []) {
      if (map.has(t) && map.get(t) !== map.get(d.ref)) edges.push([map.get(d.ref), map.get(t)]);
    }
  }
}

// Instruction files cdxgen does not recognise. Shallow, bounded lookup.
const INSTRUCTION_NAMES = ["AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules",
  ".github/copilot-instructions.md"];
const INSTRUCTION_DIRS = [[".github/instructions", /\.instructions\.md$/], [".github/prompts", /\.prompt\.md$/],
  [".cursor/rules", /\.mdc?$/], [".claude/agents", /\.md$/], [".claude/commands", /\.md$/]];
const known = new Set(added.components.filter((c) => prop(c, "bomlens:ai:path")).map((c) => prop(c, "bomlens:ai:path")));
const candidates = [...INSTRUCTION_NAMES];
for (const [dir, re] of INSTRUCTION_DIRS) {
  try {
    if (!insideTree(path.join(srcRoot, dir))) continue;
    for (const f of fs.readdirSync(path.join(srcRoot, dir)).slice(0, 200)) if (re.test(f)) candidates.push(dir + "/" + f);
  } catch (e) { /* absent */ }
}
for (const relPath of candidates) {
  if (known.has(relPath)) continue;
  const abs = path.join(srcRoot, relPath);
  let st;
  try { st = fs.lstatSync(abs); } catch (e) { continue; }
  if (!st.isFile() || st.size > 4 * 1024 * 1024 || !insideTree(abs)) continue;
  let sha;
  try { sha = crypto.createHash("sha256").update(fs.readFileSync(abs)).digest("hex"); } catch (e) { continue; }
  const c = { type: "file", "bom-ref": freshRef("file:" + relPath), name: path.basename(relPath),
    hashes: [{ alg: "SHA-256", content: sha }], properties: [] };
  setProp(c, "bomlens:ai:usage", "instruction-file");
  setProp(c, "bomlens:ai:scope", "development");
  setProp(c, "bomlens:ai:path", relPath);
  setProp(c, "bomlens:ai:detectedBy", "bomlens");
  known.add(relPath);
  added.components.push(c);
}

// Review reasons for an MCP server, read from the configuration files it came
// from. Only the command, its arguments and the url are looked at.
function mcpReview(s, files) {
  const reasons = new Set();
  const key = prop(s, "cdx:mcp:configKey") || "";
  for (const f of files) {
    const cfg = readConfig(f);
    if (!cfg) continue;
    let entry = cfg;
    for (const k of key.split(".")) entry = entry && typeof entry === "object" ? entry[k] : undefined;
    if (!entry || typeof entry !== "object") {
      for (const sect of ["mcpServers", "servers", "context_servers"]) {
        if (cfg[sect] && cfg[sect][s.name]) { entry = cfg[sect][s.name]; break; }
      }
    }
    if (!entry || typeof entry !== "object") continue;
    const cmd = path.basename(String(entry.command || "")).toLowerCase();
    const args = (Array.isArray(entry.args) ? entry.args : []).map(String);
    // Pinned means an exact version: not "latest", a dist-tag or a range.
    const exact = (v) => /^v?\d+(\.\d+)*([-+][0-9A-Za-z.-]+)?$/.test(v || "");
    if (["npx", "pnpx", "bunx", "pnpm", "yarn"].includes(cmd)) {
      const pkg = args.find((a) => !a.startsWith("-") && !["dlx", "exec"].includes(a));
      const m = pkg && /^(@[^/]+\/)?[^@]+(?:@(.+))?$/.exec(pkg);
      if (pkg && !(m && exact(m[2]))) reasons.add("unpinned-package");
    } else if (["uvx", "pipx"].includes(cmd)) {
      const pkg = args.find((a) => !a.startsWith("-") && a !== "run");
      const m = pkg && /^[^=@<>~!]+(?:(?:==|@)(.+))?$/.exec(pkg);
      if (pkg && !(m && exact(m[1]))) reasons.add("unpinned-package");
    }
    const broad = /^(\/|~|~\/|\$HOME|\$\{HOME\}|%USERPROFILE%|[A-Za-z]:[\\/]?)$/;
    if (args.some((a) => broad.test(a.trim()))) reasons.add("broad-filesystem-access");
    const url = String(entry.url || entry.serverUrl || "");
    if (/^http:\/\//i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])([:/]|$)/i.test(url)) reasons.add("unencrypted-transport");
  }
  return [...reasons].sort();
}

// A hosted service keeps only the models of its own provider; any other model
// it was given is used directly by the project.
const byRef = new Map([...added.components, ...added.services].map((o) => [o["bom-ref"], o]));
const kept = [];
for (const [from, to] of edges) {
  const svc = byRef.get(from), model = byRef.get(to);
  if (svc && model && prop(svc, "bomlens:ai:usage") === "ai-service" && prop(model, "bomlens:ai:usage") === "model") {
    const sp = String((svc.provider && svc.provider.name) || svc.group || "").toLowerCase();
    if (sp && prop(model, "cdx:ai:provider") !== sp) continue;
  }
  kept.push([from, to]);
}
for (const svc of added.services.filter((s) => prop(s, "bomlens:ai:usage") === "ai-service")) {
  const models = kept.filter(([f]) => f === svc["bom-ref"]).map(([, t]) => byRef.get(t)).filter(Boolean);
  if (!models.length) {
    dropped.service++;
    added.services.splice(added.services.indexOf(svc), 1);
    for (let i = kept.length - 1; i >= 0; i--) if (kept[i][0] === svc["bom-ref"] || kept[i][1] === svc["bom-ref"]) kept.splice(i, 1);
    continue;
  }
  if (!propVals(svc, "cdx:ai:modelId").length) continue;
  svc.properties = svc.properties.filter((p) => !["cdx:ai:modelId", "cdx:ai:modelFamily", "cdx:ai:modelCount"].includes(p.name));
  for (const m of models) addProp(svc, "cdx:ai:modelId", m.name);
  for (const fam of [...new Set(models.flatMap((m) => propVals(m, "cdx:ai:modelFamily")))]) addProp(svc, "cdx:ai:modelFamily", fam);
  setProp(svc, "cdx:ai:modelCount", models.length);
}
// Everything nothing else points at hangs from the project root, but only when
// the root already lists its direct dependencies. A root with no entry, or an
// empty one, means "whatever nothing points at is direct" to the readers of
// this graph (cdxgen writes it that way); filling it with AI items alone would
// turn every package transitive.
const hadGraph = bom.dependencies.length > 0;
const rootEntry = bom.dependencies.find((d) => d && d.ref === rootRef);
const rootLists = Boolean(rootRef && rootEntry && Array.isArray(rootEntry.dependsOn) && rootEntry.dependsOn.length > 0);
if (!rootLists) for (let i = kept.length - 1; i >= 0; i--) if (kept[i][0] === rootRef) kept.splice(i, 1);
if (rootLists) {
  const targets = new Set(kept.map(([, t]) => t));
  for (const o of [...added.components, ...added.services]) {
    if (!targets.has(o["bom-ref"]) && o["bom-ref"] !== rootRef) kept.push([rootRef, o["bom-ref"]]);
  }
}

if (!added.components.length && !added.services.length) {
  process.stderr.write("[build-prep] ai-usage: nothing found (left out as not plausible: " + dropped.model + " model(s), "
    + dropped.file + " file(s), " + dropped.service + " service(s))\n");
  process.exit(0);
}
bom.components.push(...added.components);
bom.services.push(...added.services);
if (!bom.services.length) delete bom.services;
const depIdx = new Map(bom.dependencies.map((d) => [d.ref, d]));
for (const [from, to] of hadGraph ? kept : []) {
  let d = depIdx.get(from);
  if (!d) { d = { ref: from, dependsOn: [] }; bom.dependencies.push(d); depIdx.set(from, d); }
  d.dependsOn = Array.isArray(d.dependsOn) ? d.dependsOn : [];
  if (!d.dependsOn.includes(to)) d.dependsOn.push(to);
}
for (const o of hadGraph ? [...added.components, ...added.services] : []) {
  if (!depIdx.has(o["bom-ref"])) { bom.dependencies.push({ ref: o["bom-ref"], dependsOn: [] }); depIdx.set(o["bom-ref"], true); }
}
const tmpOut = outPath + ".ai-usage.tmp";
fs.writeFileSync(tmpOut, JSON.stringify(bom, null, 2));
fs.renameSync(tmpOut, outPath);
const count = (u) => [...added.components, ...added.services].filter((o) => prop(o, "bomlens:ai:usage") === u).length;
process.stderr.write("[build-prep] ai-usage: " + ["model", "ai-service", "mcp-server", "instruction-file", "mcp-config"]
  .map((u) => u + " " + count(u)).join(", ") + "; left out as not plausible: " + dropped.model + " model(s), "
  + dropped.file + " file(s), " + dropped.service + " service(s)\n");
AI_USAGE_JS
    node "$_au_dir/merge.js" "$OUT" "$SRC" "$_au_dir/ai.json" "$_au_dir/mcp.json" \
        || { log "ai-usage: merge failed (non-fatal); the SBOM is left as the language pass wrote it"; _au_failed=1; }
    # The failed preprocessing steps were written onto the SBOM above, before
    # this pass ran, so its own failure is added here the same way.
    if [ -n "$_au_failed" ]; then
        node -e '
const fs = require("fs");
const p = process.argv[1];
let bom;
try { bom = JSON.parse(fs.readFileSync(p, "utf8")); } catch (e) { process.exit(0); }
bom.metadata = bom.metadata || {};
const props = Array.isArray(bom.metadata.properties) ? bom.metadata.properties : [];
if (!props.some((x) => x && x.name === "bomlens:pipeline-step-failed" && x.value === "ai-usage")) {
  props.push({ name: "bomlens:pipeline-step-failed", value: "ai-usage" });
}
bom.metadata.properties = props;
fs.writeFileSync(p + ".ai-usage.tmp", JSON.stringify(bom, null, 2));
fs.renameSync(p + ".ai-usage.tmp", p);
' "$OUT" || log "ai-usage: recording the failure skipped (non-fatal)"
    fi
    rm -rf "$_au_dir"
fi

# Copyright statements from the license files each installed package ships.
# cdxgen leaves component.copyright empty, so the NOTICE has no attribution line
# to print. The installed packages exist only until guard_restore below, and only
# in this container, so the statements have to be read here.
#
# Only the package's own license files are read (LICENSE, LICENCE, COPYING,
# NOTICE, COPYRIGHT), and only a line that opens with "Copyright", "(c)" or the
# copyright sign and then gives a year, another (c), or "by". A component that
# already has a copyright is left alone, a statement that cannot be tied to a
# package is dropped, and every value set is stamped bomlens:copyrightSource.
# BOMLENS_NO_COPYRIGHT=1 (or true) turns the pass off.
#
# Go and Rust read the same way, through the shared node script below: Go from the
# folders `go list -m` reports (the module cache, a replacement's folder) and from
# vendor/, Rust from the folders `cargo metadata --offline` reports (the registry, git
# checkouts, path dependencies). The scanned project's own module or crates are
# skipped. Maven is not covered: it downloads jars, not source trees.
if opted_out "${BOMLENS_NO_COPYRIGHT:-}"; then
    log "copyright: pass off (BOMLENS_NO_COPYRIGHT)"
elif [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ]; then
    if command -v python3 >/dev/null 2>&1 && grep -q '"pkg:pypi/' "$OUT" 2>/dev/null; then
        log "copyright: reading license files of installed python packages"
        _pycpr=$(mktemp)
        cat > "$_pycpr" <<'PY_CPR'
import json, os, re, stat, sys
from importlib.metadata import distributions

bom_path = sys.argv[1]
try:
    with open(bom_path, encoding="utf-8") as fh:
        bom = json.load(fh)
except Exception:
    sys.exit(0)
components = bom.get("components")
if not isinstance(components, list):
    sys.exit(0)

FILE_RE = re.compile(r"^(licen[sc]e|copying|notice|copyright)([-_.].*)?$", re.I)
NEEDS_RE = re.compile(r"^[\s#*/;>|-]*(?:copyright\s*(?:\(c\)|\u00a9|&copy;|\d{4}|by\b)"
                      r"|(?:\(c\)|\u00a9|&copy;)\s*\d{4})", re.I)
# What is left of a statement once the marker, years and punctuation are removed must
# still name someone.
FILLER_RE = re.compile(r"copyright|\(c\)|\u00a9|&copy;|all rights reserved|\bby\b|[\d\s,.:;-]", re.I)
# A template the package never filled in: <year>, [fullname], {{author}}, "year name of
# author", "YEAR by AUTHOR EMAIL".
WORDS = r"(?:year|yyyy|names?|owners?|holders?|authors?|fullname|full|email|organi[sz]ation|company|copyright|of|and|your|the)"
PLACEHOLDER_RE = re.compile(r"[<\[{]{1,2}\s*" + WORDS + r"(?:[\s,]+" + WORDS + r")*\s*[>\]}]{1,2}"
                            r"|\byear\s+name\s+of\s+author\b", re.I)
UPPER_RE = re.compile(r"\b(?:YEAR|AUTHOR|OWNER|EMAIL)\b")
# Text that belongs to a license, not to the package that ships it.
BOILERPLATE_RE = re.compile(r"free software foundation|stichting mathematisch|"
                            r"corporation for national research|internet (?:systems|software) consortium", re.I)
PROSE_RE = re.compile(r"\b(?:notice|permission|shall|consisting|hereby|herein|conditions|provided|following)\b", re.I)
HEAD_BYTES, MAX_FILES, MAX_LINES, MAX_STATEMENTS, MAX_LEN = 65536, 6, 400, 5, 200


def canon(name):
    return re.sub(r"[-_.]+", "-", (name or "").strip()).lower()


def clean(line):
    text = re.sub(r"^[\s#*/;>|-]+|[\s#*/;|-]+$", "", line)
    return re.sub(r"\s+", " ", text).replace("&copy;", "(c)")


def read_head(path, root):
    """First HEAD_BYTES of a regular file that really lives under root."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return ""
        real = os.path.realpath(path)
        if not real.startswith(root + os.sep):
            return ""
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(HEAD_BYTES)
    except Exception:
        return ""


def statements_in(path, root):
    found = []
    lines = [ln.rstrip("\r") for ln in read_head(path, root).split("\n")[:MAX_LINES]]
    for n, line in enumerate(lines):
        if len(line) > MAX_LEN * 2 or not NEEDS_RE.match(line):
            continue
        text = clean(line)
        # A holder that runs onto the next line ("..., Stichting X," then "The Netherlands").
        if text.endswith(",") and n + 1 < len(lines):
            nxt = lines[n + 1]
            if nxt.strip() and not NEEDS_RE.match(nxt):
                text = clean(text + " " + nxt.strip())
        text = text.rstrip(",")
        if (not text or len(text) > MAX_LEN or PLACEHOLDER_RE.search(text) or UPPER_RE.search(text)
                or BOILERPLATE_RE.search(text) or PROSE_RE.search(text)
                or not re.search(r"[^\W\d_]", FILLER_RE.sub("", text))):
            continue
        found.append(text)
    return found


def key_of(text):
    text = re.sub(r"<[^>]*>", "", text.lower()).replace("\u00a9", "").replace("(c)", "")
    return re.sub(r"\s+", " ", text).strip().rstrip(".,;")


def collapse(found):
    """Drop repeats and any statement that only abbreviates a longer one."""
    kept = []
    for text in found:
        key = key_of(text)
        for i, (k, t) in enumerate(kept):
            if k.startswith(key) or key.startswith(k):
                if len(text) > len(t):
                    kept[i] = (key, text)
                break
        else:
            kept.append((key, text))
    return [t for _, t in kept][:MAX_STATEMENTS]


def dist_files(dist):
    """(path, root) pairs: the license files an installed distribution ships, and the
    directory each must stay under."""
    found, seen = [], set()

    def add(path, root):
        if path not in seen and os.path.isfile(path):
            seen.add(path)
            found.append((path, root))

    try:
        base = str(getattr(dist, "_path", "") or "")
        if base and os.path.isdir(base):
            root = os.path.realpath(base)
            for rel in (dist.metadata.get_all("License-File") or []):
                for sub in (os.path.join(base, "licenses"), base):
                    cand = os.path.join(sub, rel)
                    if os.path.isfile(cand):
                        add(cand, root)
                        break
            for cur, _dirs, names in os.walk(base):
                for fn in sorted(names):
                    if FILE_RE.match(fn):
                        add(os.path.join(cur, fn), root)
        # An egg-info install records no license file of its own; a wheel whose
        # metadata directory we could not locate still lists its files.
        if not found:
            root = os.path.realpath(str(dist.locate_file("")))
            for entry in (dist.files or []):
                if FILE_RE.match(os.path.basename(str(entry))):
                    add(str(dist.locate_file(entry)), root)
    except Exception:
        pass
    return found[:MAX_FILES]

# The project's installed environment first, when it was read (see the
# licence evidence pass above).
venv_site = [p for p in os.environ.get("BOMLENS_PYTHON_VENV_SITE", "").split(":") if p]
index = {}
for dist in list(distributions(path=venv_site) if venv_site else []) + list(distributions()):
    try:
        name, version = dist.metadata.get("Name"), dist.metadata.get("Version")
    except Exception:
        continue
    if name and version:
        index.setdefault((canon(name), version), dist)

if not index:
    sys.stderr.write("[build-prep] copyright: no installed python distribution metadata found; "
                     "python components left as they were\n")
    sys.exit(0)

changed = 0
for comp in components:
    if not str(comp.get("purl") or "").startswith("pkg:pypi/") or comp.get("copyright"):
        continue
    dist = index.get((canon(comp.get("name")), comp.get("version")))
    if not dist:
        continue
    found = []
    for path, root in dist_files(dist):
        found.extend(statements_in(path, root))
    found = collapse(found)
    if not found:
        continue
    comp["copyright"] = "; ".join(found)
    props = [p for p in comp.get("properties") or []
             if p.get("name") != "bomlens:copyrightSource"]
    props.append({"name": "bomlens:copyrightSource", "value": "installed license file"})
    comp["properties"] = props
    changed += 1

if changed:
    with open(bom_path, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2)
    sys.stderr.write("[build-prep] copyright: filled %d python component(s) from installed license files\n" % changed)
PY_CPR
        python3 "$_pycpr" "$OUT" || log "copyright: python pass skipped (non-fatal)"
        rm -f "$_pycpr"
    fi
    # Same depth as guard_paths: a node_modules nested deeper than four levels in a
    # monorepo is not searched, and its components keep no copyright.
    _nmdirs=""
    if command -v node >/dev/null 2>&1 && grep -q '"pkg:npm/' "$OUT" 2>/dev/null; then
        _nmdirs=$(find . -maxdepth 4 -name .git -prune -o -type d -name node_modules -print -prune 2>/dev/null)
    fi
    _cprgo=""
    _cprcargo=""
    if command -v node >/dev/null 2>&1; then
        [ -f go.mod ] && command -v go >/dev/null 2>&1 && grep -q '"pkg:golang/' "$OUT" 2>/dev/null && _cprgo=1
        [ -f Cargo.toml ] && command -v cargo >/dev/null 2>&1 && grep -q '"pkg:cargo/' "$OUT" 2>/dev/null && _cprcargo=1
    fi
    if [ -n "$_nmdirs" ] || [ -n "$_cprgo" ] || [ -n "$_cprcargo" ]; then
        _jscpr=$(mktemp)
        cat > "$_jscpr" <<'NODE_CPR'
const fs = require('fs');
const path = require('path');
const bomPath = process.argv[2];
const roots = (process.env.BOMLENS_NM_DIRS || '').split('\n').filter(Boolean);
// Go and Rust hand over a name@version -> directory index instead of a node_modules tree.
const indexFile = process.env.BOMLENS_CPR_INDEX || '';
const purlPrefix = process.env.BOMLENS_CPR_PURL_PREFIX || 'pkg:npm/';
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
// Only to say that an ecosystem's license files could not be listed at all.
if (process.env.BOMLENS_CPR_UNREAD) {
  bom.metadata = bom.metadata || {};
  const props = bom.metadata.properties = bom.metadata.properties || [];
  const held = props.find(p => p.name === 'bomlens:copyrightUnread');
  if (held) held.value = held.value.split(',').concat(process.env.BOMLENS_CPR_UNREAD).filter((v, i, a) => a.indexOf(v) === i).join(',');
  else props.push({ name: 'bomlens:copyrightUnread', value: process.env.BOMLENS_CPR_UNREAD });
  fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
  process.exit(0);
}
if (!Array.isArray(bom.components)) process.exit(0);

const FILE_RE = /^(licen[sc]e|copying|notice|copyright)([-_.].*)?$/i;
const NEEDS_RE = /^[\s#*/;>|-]*(?:copyright\s*(?:\(c\)|\u00a9|&copy;|\d{4}|by\b)|(?:\(c\)|\u00a9|&copy;)\s*\d{4})/i;
// What is left of a statement once the marker, years and punctuation are removed must
// still name someone.
const FILLER_RE = /copyright|\(c\)|\u00a9|&copy;|all rights reserved|\bby\b|[\d\s,.:;-]/gi;
// A template the package never filled in: <year>, [fullname], {{author}}, "year name of
// author", "YEAR by AUTHOR EMAIL".
const WORDS = '(?:year|yyyy|names?|owners?|holders?|authors?|fullname|full|email|organi[sz]ation|company|copyright|of|and|your|the)';
const PLACEHOLDER_RE = new RegExp('[<\\[{]{1,2}\\s*' + WORDS + '(?:[\\s,]+' + WORDS + ')*\\s*[>\\]}]{1,2}'
  + '|\\byear\\s+name\\s+of\\s+author\\b', 'i');
const UPPER_RE = /\b(?:YEAR|AUTHOR|OWNER|EMAIL)\b/;
// Text that belongs to a license, not to the package that ships it.
const BOILERPLATE_RE = /free software foundation|stichting mathematisch|corporation for national research|internet (?:systems|software) consortium/i;
const PROSE_RE = /\b(?:notice|permission|shall|consisting|hereby|herein|conditions|provided|following)\b/i;
const HEAD_BYTES = 65536, MAX_FILES = 6, MAX_LINES = 400, MAX_STATEMENTS = 5, MAX_LEN = 200;

function clean(line) {
  return line.replace(/^[\s#*/;>|-]+|[\s#*/;|-]+$/g, '').replace(/\s+/g, ' ').replace(/&copy;/g, '(c)');
}

// First HEAD_BYTES of a regular file that really lives under root.
function readHead(file, root) {
  let fd;
  try {
    if (!fs.lstatSync(file).isFile()) return '';
    if (!fs.realpathSync(file).startsWith(root + path.sep)) return '';
    fd = fs.openSync(file, 'r');
    const buf = Buffer.alloc(HEAD_BYTES);
    const n = fs.readSync(fd, buf, 0, HEAD_BYTES, 0);
    return buf.toString('utf8', 0, n);
  } catch (e) {
    return '';
  } finally {
    if (fd !== undefined) try { fs.closeSync(fd); } catch (e) { /* closed */ }
  }
}

function statementsIn(file, root) {
  const found = [];
  const lines = readHead(file, root).split(/\r?\n/).slice(0, MAX_LINES);
  lines.forEach((line, n) => {
    if (line.length > MAX_LEN * 2 || !NEEDS_RE.test(line)) return;
    let t = clean(line);
    // A holder that runs onto the next line ("..., Stichting X," then "The Netherlands").
    if (t.endsWith(',') && n + 1 < lines.length) {
      const nxt = lines[n + 1];
      if (nxt.trim() && !NEEDS_RE.test(nxt)) t = clean(t + ' ' + nxt.trim());
    }
    t = t.replace(/,+$/, '');
    if (!t || t.length > MAX_LEN || PLACEHOLDER_RE.test(t) || UPPER_RE.test(t)
        || BOILERPLATE_RE.test(t) || PROSE_RE.test(t)
        || !/[\p{L}]/u.test(t.replace(FILLER_RE, ''))) return;
    found.push(t);
  });
  return found;
}

function keyOf(t) {
  return t.toLowerCase().replace(/<[^>]*>/g, '').replace(/\u00a9|\(c\)/g, '')
    .replace(/\s+/g, ' ').trim().replace(/[.,;]+$/, '');
}

// Drop repeats and any statement that only abbreviates a longer one.
function collapse(found) {
  const kept = [];
  for (const t of found) {
    const key = keyOf(t);
    const i = kept.findIndex(k => k[0].startsWith(key) || key.startsWith(k[0]));
    if (i === -1) kept.push([key, t]);
    else if (t.length > kept[i][1].length) kept[i] = [key, t];
  }
  return kept.map(k => k[1]).slice(0, MAX_STATEMENTS);
}

// name@version -> the package directory that holds its license files
const index = new Map();
const seen = new Set();
function walk(nm) {
  let real;
  try { real = fs.realpathSync(nm); } catch (e) { return; }
  if (seen.has(real)) return;
  seen.add(real);
  let entries;
  try { entries = fs.readdirSync(nm, { withFileTypes: true }); } catch (e) { return; }
  for (const e of entries) {
    if (e.name === '.bin' || (e.name.startsWith('.') && e.name !== '.pnpm')) continue;
    const dir = path.join(nm, e.name);
    if (e.name === '.pnpm') {
      try { fs.readdirSync(dir).forEach(v => walk(path.join(dir, v, 'node_modules'))); } catch (x) { /* none */ }
      continue;
    }
    if (e.name.startsWith('@')) {
      try { fs.readdirSync(dir).forEach(s => pkg(path.join(dir, s))); } catch (x) { /* none */ }
    } else {
      pkg(dir);
    }
  }
}
function pkg(dir) {
  let meta;
  try { meta = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')); } catch (e) { return; }
  // A package.json states its own name; only trust it where the folder agrees.
  if (meta && meta.name && meta.version && path.basename(dir) === String(meta.name).split('/').pop()) {
    const key = meta.name + '@' + meta.version;
    if (!index.has(key)) index.set(key, dir);
  }
  walk(path.join(dir, 'node_modules'));
}
if (indexFile) {
  try {
    const given = JSON.parse(fs.readFileSync(indexFile, 'utf8'));
    for (const k of Object.keys(given)) index.set(k, given[k]);
  } catch (e) { process.exit(0); }
} else {
  roots.forEach(walk);
}

let changed = 0;
for (const c of bom.components) {
  if (!String(c.purl || '').startsWith(purlPrefix) || c.copyright || !c.name || !c.version) continue;
  const dir = index.get((c.group ? c.group + '/' : '') + c.name + '@' + c.version);
  if (!dir) continue;
  let root;
  let files = [];
  try {
    root = fs.realpathSync(dir);
    files = fs.readdirSync(dir).filter(f => FILE_RE.test(f)).sort().slice(0, MAX_FILES);
  } catch (e) { continue; }
  let found = [];
  for (const f of files) found = found.concat(statementsIn(path.join(dir, f), root));
  found = collapse(found);
  if (!found.length) continue;
  c.copyright = found.join('; ');
  c.properties = (c.properties || []).filter(p => p.name !== 'bomlens:copyrightSource')
    .concat([{ name: 'bomlens:copyrightSource', value: 'installed license file' }]);
  changed++;
}
if (changed) {
  fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
  process.stderr.write('[build-prep] copyright: filled ' + changed + ' ' + purlPrefix.replace(/^pkg:|\/$/g, '') + ' component(s) from installed license files\n');
}
NODE_CPR
        # Says on the SBOM that a whole ecosystem's license files could not be listed, so
        # "no copyright" and "not read" can be told apart.
        _cpr_unread() {
            log "copyright: $2"
            BOMLENS_CPR_UNREAD="$1" node "$_jscpr" "$OUT" || log "copyright: could not record the gap (non-fatal)"
        }
        if [ -n "$_nmdirs" ]; then
            log "copyright: reading license files under node_modules"
            BOMLENS_CPR_INDEX="" BOMLENS_CPR_PURL_PREFIX="pkg:npm/" BOMLENS_NM_DIRS="$_nmdirs" node "$_jscpr" "$OUT" \
                || log "copyright: npm pass skipped (non-fatal)"
        fi
        if [ -n "$_cprgo" ]; then
            log "copyright: reading license files in the Go module cache and vendor/"
            _cprix=$(mktemp)
            _cprjs=$(mktemp)
            cat > "$_cprjs" <<'GO_CPR_INDEX'
const fs = require('fs');
const path = require('path');
const out = {};
let text = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', d => { text += d; }).on('end', () => {
  // path@version <TAB> folder, one per line, from `go list -m`. A module that is not on
  // disk has no folder and is left out.
  for (const line of text.split('\n')) {
    const i = line.indexOf('\t');
    if (i > 0 && line.slice(i + 1)) out[line.slice(0, i)] = line.slice(i + 1);
  }
  // A vendored project keeps the modules under vendor/ and may have no module cache.
  try {
    const root = fs.realpathSync('vendor');
    for (const line of fs.readFileSync(path.join('vendor', 'modules.txt'), 'utf8').split('\n')) {
      const m = /^# (\S+) (\S+)(?: => .*)?$/.exec(line);
      if (!m || (m[1] + '@' + m[2]) in out) continue;
      let dir;
      try { dir = fs.realpathSync(path.join('vendor', m[1])); } catch (e) { continue; }
      if (dir.startsWith(root + path.sep)) out[m[1] + '@' + m[2]] = dir;
    }
  } catch (e) { /* no vendor directory */ }
  process.stdout.write(JSON.stringify(out));
});
GO_CPR_INDEX
            # -e keeps a module that fails to resolve in the listing instead of stopping the
            # whole command. A replaced module reads from its replacement's folder; when the
            # replacement has a version, that version is a second key, because cdxgen names a
            # component after the replacement when it falls back to reading go.mod.
            _cprgotmpl='{{if not .Main}}{{.Path}}@{{.Version}}{{"\t"}}{{if .Replace}}{{.Replace.Dir}}{{else}}{{.Dir}}{{end}}{{if .Replace}}{{if .Replace.Version}}{{"\n"}}{{.Replace.Path}}@{{.Replace.Version}}{{"\t"}}{{.Replace.Dir}}{{end}}{{end}}{{end}}'
            run_supervised_timeout "$PREP_TIMEOUT_DEFAULT" sh -c 'GOFLAGS="-mod=mod" go list -m -e -f "$1" all 2>/dev/null | node "$2" > "$3"' _ "$_cprgotmpl" "$_cprjs" "$_cprix"
            _cprrc=$?
            if [ "$_cprrc" -eq 0 ] && [ "$(wc -c < "$_cprix" | tr -d ' ')" -gt 2 ]; then
                BOMLENS_CPR_INDEX="$_cprix" BOMLENS_CPR_PURL_PREFIX="pkg:golang/" node "$_jscpr" "$OUT" \
                    || log "copyright: go pass skipped (non-fatal)"
            elif [ "$_cprrc" -eq 124 ]; then
                _cpr_unread golang "go module listing timed out after ${PREP_TIMEOUT_DEFAULT}s; go components left as they were"
            else
                _cpr_unread golang "no Go module folder found (modules not downloaded and no vendor/); go components left as they were"
            fi
            rm -f "$_cprix" "$_cprjs"
        fi
        if [ -n "$_cprcargo" ]; then
            log "copyright: reading license files in the cargo registry"
            _cprix=$(mktemp)
            _cprmeta=$(mktemp)
            _cprjs=$(mktemp)
            cat > "$_cprjs" <<'CARGO_CPR_INDEX'
const fs = require('fs');
const path = require('path');
const meta = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
// The scanned project's own crates are not third-party components.
const own = new Set(meta.workspace_members || []);
const out = {};
for (const k of meta.packages || []) {
  if (!k.name || !k.version || !k.manifest_path || own.has(k.id)) continue;
  out[k.name + '@' + k.version] = path.dirname(k.manifest_path);
}
process.stdout.write(JSON.stringify(out));
CARGO_CPR_INDEX
            # Offline on purpose: the crates are on disk only when the license pass above
            # (or an earlier build step) downloaded them. Reaching the network here would
            # make the result depend on the registry, which FETCH_LICENSE=false and
            # --byte-stable rule out.
            run_supervised_timeout "$PREP_TIMEOUT_DEFAULT" sh -c 'cargo metadata --format-version 1 --offline > "$1" 2>/dev/null' _ "$_cprmeta"
            _cprrc=$?
            if [ "$_cprrc" -eq 0 ] && [ -s "$_cprmeta" ] \
               && node "$_cprjs" "$_cprmeta" > "$_cprix" 2>/dev/null && [ -s "$_cprix" ]; then
                BOMLENS_CPR_INDEX="$_cprix" BOMLENS_CPR_PURL_PREFIX="pkg:cargo/" node "$_jscpr" "$OUT" \
                    || log "copyright: cargo pass skipped (non-fatal)"
            elif [ "$_cprrc" -eq 124 ]; then
                _cpr_unread cargo "cargo metadata timed out after ${PREP_TIMEOUT_DEFAULT}s; cargo components left as they were"
            else
                _cpr_unread cargo "crate sources are not on disk (cargo metadata --offline failed); cargo components left as they were"
            fi
            rm -f "$_cprix" "$_cprmeta" "$_cprjs"
        fi
        rm -f "$_jscpr"
    fi
fi

# A Python project that declares no name of its own (a requirements.txt, or a
# setup.cfg cdxgen does not read) is named by cdxgen after the folder it was
# given: pkg:pypi/<scan root>@latest. When the project sits in a subfolder
# (app-python/, beside app-node/ in a mixed tree), that is the name of the
# scanned folder, which is a container mount (/app) or a scratch copy
# (srccopy-<hex>), and not the project's. It is renamed after the project: the
# name its pyproject.toml, setup.cfg or setup.py declares, else its folder
# name, as cdxgen names an npm project without a name. Only the component
# cdxgen writes as the project is renamed: the document root, or a project
# nested in it (metadata.component.components), and an entry elsewhere with
# the same bom-ref; cdxgen writes no other mark on it. A package of the same
# purl under another bom-ref is left alone. With the project in a subfolder
# the root is renamed too, in a Python-only tree as in a mixed one
# (stamp-metadata.sh names the root afterwards). The Python manifests outside
# the folders cdxgen leaves out give the project folder (their common folder;
# a requirements/ folder counts as the folder above it). With the manifests
# at the top or in sibling folders the name is left as cdxgen wrote it, and a
# note is logged when the project is not the document root (a root at the top
# is the scanned folder itself, which stamp-metadata.sh names). A bom-ref
# that changes is rewritten wherever it is referenced.
if [ "${rc:-1}" -eq 0 ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _pyn_skip="node_modules __pycache__ site-packages"
    [ -z "$EXCLUDE_NON_SHIPPED" ] || _pyn_skip="$_pyn_skip $NON_SHIPPED_DIRS"
    _pynjs_base=$(mktemp)
    _pynjs="$_pynjs_base.js"
    cat > "$_pynjs" <<'PY_NAME_JS'
const fs = require("fs");
const path = require("path");
const [bomPath, srcArg, skipList] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, "utf8")); } catch (e) { process.exit(0); }
const src = path.resolve(srcArg);
const skip = new Set((skipList || "").split(/\s+/).filter(Boolean));
const norm = (s) => String(s).toLowerCase().replace(/[-_.]+/g, "-");
const rootName = path.basename(src);
// cdxgen's purl for it: pkg:pypi/<scan root>@latest, in whatever case.
const DEFAULT_PURL = /^pkg:pypi\/([^/@?#]+)@latest$/;
const isDefaultPurl = (p) => {
  const m = DEFAULT_PURL.exec(typeof p === "string" ? p : "");
  if (!m) return false;
  try { return norm(decodeURIComponent(m[1])) === norm(rootName); } catch (e) { return false; }
};
const isDefault = (c) => !!c && typeof c === "object" && !Array.isArray(c)
  && isDefaultPurl(c.purl)
  && norm(c.name || "") === norm(rootName)
  && (c.version === undefined || c.version === "latest");
// The project as cdxgen writes it: the root, or a project nested in the root.
const root = (bom.metadata && bom.metadata.component) || null;
const projects = new Set([root, ...((root && Array.isArray(root.components)) ? root.components : [])].filter(isDefault));
if (projects.size === 0) process.exit(0);
const projectRefs = new Set([...projects].map((c) => c["bom-ref"]).filter((r) => typeof r === "string"));
// The same component listed again elsewhere (same bom-ref) is the project too.
const isProject = (c) => projects.has(c) || (isDefault(c) && projectRefs.has(c["bom-ref"]));
const oldRef = [...projects][0].purl;
const atRoot = projects.has(root);
// The folders holding a Python manifest, as cdxgen searches for them.
const MANIFEST = /^(pyproject\.toml|setup\.py|setup\.cfg|Pipfile|Pipfile\.lock|poetry\.lock|pdm\.lock|uv\.lock|[^/]*requirements[^/]*\.txt)$/i;
const dirs = new Set();
(function scan(dir, depth) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
  if (entries.some((e) => e.isFile() && e.name === "pyvenv.cfg")) return;
  for (const e of entries) {
    if (e.isSymbolicLink()) continue;
    if (e.isDirectory()) {
      if (depth < 8 && !e.name.startsWith(".") && !skip.has(e.name)) scan(path.join(dir, e.name), depth + 1);
    } else if (e.isFile() && /\.txt$/i.test(e.name) && path.basename(dir).toLowerCase() === "requirements" && dir !== src) {
      // requirements/base.txt, and requirements/requirements.txt, belong to
      // the project above requirements/.
      dirs.add(path.dirname(dir));
    } else if (e.isFile() && MANIFEST.test(e.name)) {
      dirs.add(dir);
    }
  }
})(src, 0);
if (dirs.size === 0) process.exit(0);
let common = [...dirs][0];
for (const d of dirs) {
  while (common !== src && d !== common && !d.startsWith(common + path.sep)) common = path.dirname(common);
}
if (common === src || !common.startsWith(src + path.sep)) {
  // A project at the top is the document's root, which stamp-metadata.sh names.
  if (atRoot) process.exit(0);
  process.stderr.write("[build-prep] python: the project is named " + oldRef + " after the scanned folder (its manifests are at the top or in more than one folder); give it a name in pyproject.toml or setup.cfg\n");
  process.exit(0);
}
// A manifest that is a symbolic link is not read: it can lead out of the tree.
const read = (f) => {
  const p = path.join(common, f);
  try {
    const st = fs.lstatSync(p);
    if (!st.isFile() || st.size > 1048576) return "";
    return fs.readFileSync(p, "utf8");
  } catch (e) { return ""; }
};
// The [section] of a TOML or INI file, up to the next section header.
const section = (text, re) => {
  const lines = text.split(/\r?\n/);
  const out = [];
  let on = false;
  for (const l of lines) {
    if (/^\s*\[/.test(l)) { on = re.test(l.trim()); continue; }
    if (on) out.push(l);
  }
  return out.join("\n");
};
const VALID = /^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$/;
let declared = "";
const pyproject = read("pyproject.toml");
for (const re of [/^\[project\]$/, /^\[tool\.poetry\]$/]) {
  const m = /^\s*name\s*=\s*["']([^"']+)["']\s*(#.*)?$/m.exec(section(pyproject, re));
  if (m && VALID.test(m[1])) { declared = m[1]; break; }
}
if (!declared) {
  const m = /^\s*name\s*[=:]\s*([^\s#;]+)\s*$/m.exec(section(read("setup.cfg"), /^\[metadata\]$/));
  if (m && VALID.test(m[1])) declared = m[1];
}
if (!declared) {
  // The name= argument of a setup( call itself: comments and strings are
  // skipped, and a name= inside a nested call (Extension(name=...)) is not
  // the project's. A name that is not a string literal (name=NAME) is not
  // read. Every setup( call is looked at, the first with a literal name=
  // taken, so an earlier x.setup() does not end the search; a def setup( is
  // a definition, not a call.
  const setupName = (t) => {
    const isId = (c) => c !== undefined && /[A-Za-z0-9_]/.test(c);
    let i = 0, depth = 0, inSetup = false, lastWord = "";
    while (i < t.length) {
      const c = t[i];
      if (c === "#") { while (i < t.length && t[i] !== "\n") i++; continue; }
      if (c === '"' || c === "'") {
        const q = t.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
        let j = i + q.length;
        while (j < t.length && !t.startsWith(q, j)) {
          if (t[j] === "\\") j++;
          else if (q.length === 1 && t[j] === "\n") break;
          j++;
        }
        i = j + q.length;
        continue;
      }
      if (isId(c) && !isId(t[i - 1])) {
        let j = i;
        while (isId(t[j])) j++;
        const word = t.slice(i, j);
        let k = j;
        const prev = lastWord;
        lastWord = word;
        if (!inSetup && word === "setup" && prev !== "def") {
          while (k < t.length && /\s/.test(t[k])) k++;
          if (t[k] === "(") { inSetup = true; depth = 1; i = k + 1; continue; }
        } else if (inSetup && depth === 1 && word === "name" && t[i - 1] !== ".") {
          while (k < t.length && /\s/.test(t[k])) k++;
          if (t[k] === "=" && t[k + 1] !== "=") {
            k++;
            while (k < t.length && /\s/.test(t[k])) k++;
            const q = t[k];
            if ((q === '"' || q === "'") && !t.startsWith(q.repeat(3), k)) {
              const e = t.indexOf(q, k + 1);
              const nl = t.indexOf("\n", k + 1);
              if (e >= 0 && (nl < 0 || e < nl)) return t.slice(k + 1, e);
            }
            // Not a literal: this call names nothing, the next one may.
            i = k;
            continue;
          }
        }
        i = j;
        continue;
      }
      if (inSetup) {
        if (c === "(" || c === "[" || c === "{") depth++;
        else if (c === ")" || c === "]" || c === "}") { depth--; if (depth === 0) inSetup = false; }
      }
      i++;
    }
    return "";
  };
  const n = setupName(read("setup.py"));
  if (n && VALID.test(n)) declared = n;
}
const folder = path.basename(common);
const name = declared || (VALID.test(folder) ? folder : "");
if (!name) process.exit(0);
const newRef = "pkg:pypi/" + encodeURIComponent(norm(name)) + "@latest";
if ([...projects].some((c) => c.purl === newRef)) process.exit(0);
let clash = false;
(function walk(o) {
  if (Array.isArray(o)) { o.forEach(walk); return; }
  if (!o || typeof o !== "object") return;
  if (o["bom-ref"] === newRef || o.purl === newRef) clash = true;
  Object.values(o).forEach(walk);
})(bom);
if (clash) {
  process.stderr.write("[build-prep] python: " + oldRef + " not renamed, " + newRef + " is already in the SBOM\n");
  process.exit(0);
}
// A bom-ref cdxgen made from the purl follows it; another one is kept.
const refMap = new Map();
for (const c of projects) {
  if (typeof c["bom-ref"] === "string" && c["bom-ref"] === c.purl) refMap.set(c["bom-ref"], newRef);
}
const fix = (o, key) => {
  if (Array.isArray(o)) return o.map((x) => fix(x, key));
  if (typeof o === "string") return (key !== "purl" && refMap.has(o)) ? refMap.get(o) : o;
  if (!o || typeof o !== "object") return o;
  if (isProject(o)) {
    o.name = name;
    if (refMap.has(o["bom-ref"])) o["bom-ref"] = refMap.get(o["bom-ref"]);
    o.purl = newRef;
  }
  const own = isProject(o);
  for (const k of Object.keys(o)) {
    // A component that is not the project keeps its own purl and bom-ref.
    if ((k === "purl" || k === "bom-ref") && !own) continue;
    o[k] = fix(o[k], k);
  }
  return o;
};
bom = fix(bom, "");
fs.writeFileSync(bomPath + ".pyname.tmp", JSON.stringify(bom, null, 2));
fs.renameSync(bomPath + ".pyname.tmp", bomPath);
process.stderr.write("[build-prep] python: the project in " + path.relative(src, common) + "/ is named " + newRef + " (" + (declared ? "declared" : "its folder") + "), not after the scanned folder\n");
PY_NAME_JS
    node "$_pynjs" "$OUT" "$SRC" "$_pyn_skip" || log "python: project naming skipped (non-fatal)"
    rm -f "$_pynjs_base" "$_pynjs" "$OUT.pyname.tmp"
fi

# Record which build tool was read when pom.xml and build.gradle sat together
# (bomlens:build-tool-choice, with the reason in bomlens:build-tool-choice-why).
if [ "${rc:-1}" -eq 0 ] && [ -n "$BUILD_TOOL_CHOSEN" ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _btjs=$(mktemp).js
    cat > "$_btjs" <<'BT_JS'
const fs = require('fs');
const [bomPath, tool, why] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
bom.metadata = bom.metadata || {};
const props = (bom.metadata.properties || []).filter(
  p => p.name !== 'bomlens:build-tool-choice' && p.name !== 'bomlens:build-tool-choice-why');
props.push({ name: 'bomlens:build-tool-choice', value: tool });
props.push({ name: 'bomlens:build-tool-choice-why', value: why });
bom.metadata.properties = props;
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
BT_JS
    node "$_btjs" "$OUT" "$BUILD_TOOL_CHOSEN" "$BUILD_TOOL_WHY" || log "build tool: recording skipped (non-fatal)"
    rm -f "$_btjs"
fi

# Record that the user's Gradle cache was read, and whether Gradle ran online
# or --offline (bomlens:gradle-user-cache = online | offline).
if [ "${rc:-1}" -eq 0 ] && [ -n "$GRADLE_USER_CACHE_STATE" ] && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _gucjs=$(mktemp).js
    cat > "$_gucjs" <<'GUC_JS'
const fs = require('fs');
const [bomPath, state] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
bom.metadata = bom.metadata || {};
const props = (bom.metadata.properties || []).filter(p => p.name !== 'bomlens:gradle-user-cache');
props.push({ name: 'bomlens:gradle-user-cache', value: state });
bom.metadata.properties = props;
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
GUC_JS
    node "$_gucjs" "$OUT" "$GRADLE_USER_CACHE_STATE" || log "gradle user cache: recording skipped (non-fatal)"
    rm -f "$_gucjs"
fi

# Record what the non-shipped exclusion left out: the patterns in
# bomlens:excluded-paths and the manifest files, capped at 50, in
# bomlens:excluded-manifests. An installed Python environment left out of
# cdxgen's search is recorded as its pattern (.venv/**) only: the files in it
# are installed packages, not the project's manifests.
if [ "${rc:-1}" -eq 0 ] && { [ -n "$EXCLUDE_NON_SHIPPED" ] || [ -n "$PY_VENV_EXCLUDE" ]; } \
   && [ -f "$OUT" ] && command -v node >/dev/null 2>&1; then
    _globs=""
    _re=""
    _excl=$(mktemp)
    # find's own prune list for the environments, rooted at the top (the
    # names hold no space or glob character, see python_venv_exclude_find).
    _vprune=""
    for _d in $PY_VENV_EXCLUDE; do _vprune="$_vprune -o -path ./$_d"; done
    set -f
    if [ -n "$EXCLUDE_NON_SHIPPED" ]; then
        for _d in $NON_SHIPPED_DIRS; do _globs="$_globs, **/$_d/**"; _re="$_re|$_d"; done
        for _d in $NON_SHIPPED_PATHS; do _globs="$_globs, **/$_d/**"; done
        for _d in $NON_SHIPPED_FILE_GLOBS; do _globs="$_globs, **/$_d"; done
        _re="(^|/)(${_re#|})/"
        # shellcheck disable=SC2086
        find . \( -name node_modules -o -name .git $_vprune \) -prune -o -type f -print 2>/dev/null \
            | sed 's#^\./##' \
            | { grep -Ei "$NON_SHIPPED_PATH_FILE_RE|$_re" || true; } \
            | { grep -Ei "$NON_SHIPPED_PATH_FILE_RE|$NON_SHIPPED_MANIFEST_RE" || true; } \
            | LC_ALL=C sort > "$_excl"
        # Lock files under vendor/ (NON_SHIPPED_FILE_GLOBS) are left out too.
        # shellcheck disable=SC2086
        find . \( -name node_modules -o -name .git $_vprune \) -prune -o -type f -name package-lock.json -path '*/vendor/*' -print 2>/dev/null \
            | sed 's#^\./##' | LC_ALL=C sort >> "$_excl"
    fi
    set +f
    for _d in $PY_VENV_EXCLUDE; do _globs="$_globs, $_d/**"; done
    _globs="${_globs#, }"
    _js=$(mktemp).js
    cat > "$_js" <<'EXCL_JS'
const fs = require('fs');
const [bomPath, listPath, globs] = process.argv.slice(2);
let bom;
try { bom = JSON.parse(fs.readFileSync(bomPath, 'utf8')); } catch (e) { process.exit(0); }
const files = fs.readFileSync(listPath, 'utf8').split('\n').filter(Boolean);
const LIMIT = 50;
bom.metadata = bom.metadata || {};
const props = (bom.metadata.properties || []).filter(
  p => p.name !== 'bomlens:excluded-paths' && p.name !== 'bomlens:excluded-manifests');
props.push({ name: 'bomlens:excluded-paths', value: globs });
if (files.length) {
  let v = files.slice(0, LIMIT).join(', ');
  if (files.length > LIMIT) v += ` (+${files.length - LIMIT} more)`;
  props.push({ name: 'bomlens:excluded-manifests', value: v });
}
bom.metadata.properties = props;
fs.writeFileSync(bomPath, JSON.stringify(bom, null, 2));
process.stderr.write('[build-prep] non-shipped: left out ' + files.length + ' manifest file(s)\n');
EXCL_JS
    node "$_js" "$OUT" "$_excl" "$_globs" || log "non-shipped: recording skipped (non-fatal)"
    rm -f "$_js" "$_excl"
fi

# --reachability (Go): govulncheck reads the source with the Go toolchain this
# image carries, so it runs here, after the module graph is complete, and not
# in the post-processing image, which has no toolchain. The caller mounts the
# govulncheck binary of the post-processing image at BOMLENS_GOVULNCHECK and
# gives a nonce (BOMLENS_REACHABILITY_NONCE) that stage 2 checks, so files an
# earlier run left are never read as this run's. Nothing here changes the SBOM,
# and a failure (no network for the Go vulnerability database, a tree that
# does not build) is stage 2's to report.
#
# govulncheck reads one module per run and only the files the current GOOS
# and GOARCH build, so it runs for every go.mod that cdxgen reads into the SBOM
# (up to _rch_max_modules) and for GOOS linux, darwin and windows, GOARCH
# amd64. The modules are searched as cdxgen's own search does: not under
# vendor/, node_modules/ or a folder whose name starts with a dot (.git
# included; cdxgen 13.3.0 reads none of them, measured), nor under the
# non-shipped folders and paths it is told to leave out (NON_SHIPPED_DIRS,
# NON_SHIPPED_PATHS, unless BOMLENS_INCLUDE_NON_SHIPPED). Stage 2 keeps, per
# advisory, the deepest level any run found. A module listed in the go.work
# governing it runs in workspace mode, as `go build` there would; any other
# module runs alone (GOWORK=off). A module with a vendor/ folder is judged on
# the tree as it was before the go mod tidy above, after the guard puts it
# back: tidy can add requirements and raise the go line, and the vendored copy
# then no longer matches go.mod. With the guard off, a module outside a
# workspace is read from the module cache instead (-mod=mod, added to the
# caller's GOFLAGS; go refuses it in workspace mode). A run that fails for any
# reason but the GOOS (code that does not build there) stops the runs left,
# since stage 2 then fails the step anyway, and so does the time budget
# (PREP_TIMEOUT_DEFAULT for all the runs together). Each run's stream,
# standard error and exit status go beside the SBOM, the run list last
# (stage 2 reads nothing without it).
_rch_out=""; _rch_runs=""; _rch_deferred=""; _rch_n=0; _rch_stop=""; _rch_start=""
_rch_max_modules=20
if [ "${BOMLENS_REACHABILITY:-false}" = "true" ] && command -v go >/dev/null 2>&1; then
    _rch_out="${OUT%_bom.json}_govulncheck_stage1"
    rm -f "$_rch_out.json" "$_rch_out.err" "$_rch_out.rc"
    set -- -name vendor -o -name node_modules -o -name '.?*'
    if [ -n "$EXCLUDE_NON_SHIPPED" ]; then
        for _rch_x in $NON_SHIPPED_DIRS; do set -- "$@" -o -name "$_rch_x"; done
        for _rch_x in $NON_SHIPPED_PATHS; do set -- "$@" -o -path "*/$_rch_x"; done
    fi
    _rch_mods=$(find . -mindepth 1 -type d \( "$@" \) -prune -o -type f -name go.mod -print 2>/dev/null \
        | sed 's|/go\.mod$||' | LC_ALL=C sort)
    set --
    _rch_count=$(printf '%s\n' "$_rch_mods" | grep -c . || true)
    if [ "${_rch_count:-0}" -eq 0 ]; then
        _rch_out=""
    elif [ -z "${BOMLENS_GOVULNCHECK:-}" ] || [ ! -x "$BOMLENS_GOVULNCHECK" ]; then
        log "reachability: no govulncheck binary was handed to this image; call analysis skipped"
        _rch_out=""
    elif [ "$_rch_count" -gt "$_rch_max_modules" ]; then
        log "reachability: $_rch_count Go modules, over the $_rch_max_modules that are judged; call analysis skipped"
        printf 'nonce %s\ntoo_large %s %s\n' "${BOMLENS_REACHABILITY_NONCE:-}" "$_rch_count" "$_rch_max_modules" > "$_rch_out.rc"
        _rch_out=""
    else
        _rch_runs=$(mktemp)
        _rch_err1=$(mktemp)
        _rch_start=$(date +%s)
        : > "$_rch_out.json"; : > "$_rch_out.err"
    fi
fi

# rch_workspace_member <module dir>: true when the go.work that governs the
# module (go env GOWORK, from its folder) lists it in a use directive.
rch_workspace_member() {
    _rch_gw=$(cd "$1" && GOTOOLCHAIN="${HOST_GOTOOLCHAIN:-auto}" go env GOWORK 2>/dev/null) || return 1
    [ -n "$_rch_gw" ] && [ "$_rch_gw" != off ] && [ -f "$_rch_gw" ] || return 1
    _rch_mod=$(cd "$1" && pwd -P) || return 1
    _rch_gwdir=$(dirname "$_rch_gw")
    (cd "$_rch_gwdir" && GOTOOLCHAIN="${HOST_GOTOOLCHAIN:-auto}" go work edit -json "$_rch_gw" 2>/dev/null) \
        | sed -n 's/^[[:space:]]*"DiskPath": "\(.*\)",*$/\1/p' | {
        while IFS= read -r _rch_use; do
            case "$_rch_use" in /*) ;; *) _rch_use="$_rch_gwdir/$_rch_use" ;; esac
            [ "$(cd "$_rch_use" 2>/dev/null && pwd -P)" = "$_rch_mod" ] && exit 0
        done
        exit 1
    }
}

# rch_goos_only <stderr file>: true when a failed run failed only because the
# code does not build for that GOOS: no package matched (every file is
# constrained to other systems), build constraints exclude a package, or the
# package loading errors are all type errors in the code, with nothing about
# fetching, importing or the module itself. The same rule as stage 2's
# (assess-reachability.py); anything else stops the runs.
rch_goos_only() {
    grep -qE 'no packages matched the provided patterns|build constraints exclude all Go files' "$1" && return 0
    grep -q 'loading packages' "$1" || return 1
    grep -qiE 'fetching vulnerabilities|dial tcp|no such host|network is unreachable|i/o timeout|connection refused|proxy\.golang\.org|could not import|cannot find (module|package)|no required module|missing go\.sum|go\.mod|go: |unknown revision|invalid version' "$1" && return 1
    grep -qE '\.go:[0-9]+:[0-9]+: ' "$1"
}

# rch_run_module <module dir> <"vendor" when read off the module cache, or "">:
# govulncheck once per GOOS, until a run fails for another reason than the
# GOOS or the time budget is spent.
rch_run_module() {
    _rch_dir="$1"; _rch_flags=""; _rch_work=off; _rch_how=module; _rch_built=""
    if rch_workspace_member "$_rch_dir"; then _rch_work=workspace; _rch_how=workspace; fi
    if [ "$2" = vendor ] && [ "$_rch_work" = off ]; then _rch_flags="-mod=mod"; _rch_how="module,-mod=mod"; fi
    for _rch_goos in linux darwin windows; do
        [ -z "$_rch_stop" ] || return 0
        _rch_left=$((PREP_TIMEOUT_DEFAULT - ($(date +%s) - _rch_start)))
        _rch_n=$((_rch_n + 1))
        printf '{"bomlens_run": %s}\n' "$_rch_n" >> "$_rch_out.json"
        printf '== bomlens run %s ==\n' "$_rch_n" >> "$_rch_out.err"
        if [ "$_rch_left" -le 0 ]; then
            log "reachability: the time budget (${PREP_TIMEOUT_DEFAULT}s) is spent; the runs left are skipped"
            printf 'run %s 124 %s %s %s\n' "$_rch_n" "$_rch_goos" "$_rch_how" "$_rch_dir" >> "$_rch_runs"
            _rch_stop=1; return 0
        fi
        log "reachability: govulncheck (source, call graph) $_rch_dir GOOS=$_rch_goos"
        run_supervised_timeout "$_rch_left" sh -c '
            cd "$1" || exit 1
            if [ "$3" = workspace ]; then unset GOWORK; else export GOWORK=off; fi
            [ -z "$4" ] || export GOFLAGS="${GOFLAGS:+$GOFLAGS }$4"
            GOOS="$2" GOARCH=amd64 GOTOOLCHAIN="$6" "$0" -format json ./... >> "$5.json" 2> "$7"' \
            "$BOMLENS_GOVULNCHECK" "$_rch_dir" "$_rch_goos" "$_rch_work" \
            "$_rch_flags" "$_rch_out" "${HOST_GOTOOLCHAIN:-auto}" "$_rch_err1"
        _rch_rc=$?
        cat "$_rch_err1" >> "$_rch_out.err"
        printf 'run %s %s %s %s %s\n' "$_rch_n" "$_rch_rc" "$_rch_goos" "$_rch_how" "$_rch_dir" >> "$_rch_runs"
        if [ "$_rch_rc" -eq 0 ]; then
            _rch_built=1
        elif ! rch_goos_only "$_rch_err1"; then
            log "reachability: govulncheck failed for $_rch_dir (GOOS=$_rch_goos); the runs left are skipped"
            _rch_stop=1
        fi
    done
    # Built for none of the three: stage 2 does not judge the module, and keeps
    # every module its go.mod requires from a not_affected another module's
    # runs would give, so it needs that list (go mod edit -json, offline). A
    # go.mod that cannot be read is recorded as such (-), and stage 2 then
    # writes no not_affected at all.
    if [ -z "$_rch_built" ] && [ -z "$_rch_stop" ]; then
        _rch_n=$((_rch_n + 1))
        printf '{"bomlens_gomod": %s}\n' "$_rch_n" >> "$_rch_out.json"
        if (cd "$_rch_dir" && GOTOOLCHAIN="${HOST_GOTOOLCHAIN:-auto}" go mod edit -json) >> "$_rch_out.json" 2>/dev/null; then
            printf 'gomod %s 0 %s\n' "$_rch_n" "$_rch_dir" >> "$_rch_runs"
        else
            printf 'gomod %s 1 %s\n' "$_rch_n" "$_rch_dir" >> "$_rch_runs"
        fi
    fi
}

if [ -n "$_rch_runs" ]; then
    # Read the list from a here-document, not a pipe: the runs must count into
    # _rch_n in this shell.
    while IFS= read -r _rch_d; do
        [ -n "$_rch_d" ] || continue
        if [ -f "$_rch_d/vendor/modules.txt" ]; then
            _rch_deferred="$_rch_deferred$_rch_d
"
        else
            rch_run_module "$_rch_d" ""
        fi
    done <<EOF
$_rch_mods
EOF
fi

# Put the scanned tree back before the ownership fix below, so anything we
# restored is chown'd too (the trap only covers an abnormal exit).
_rch_restored=""; [ -z "$GUARD_DIR" ] || _rch_restored=1
gradle_daemon_stop
node_installed_lock_remove
guard_restore

# --reachability: the modules with a vendor/ folder, on the tree as it was
# (see above), then the run list that tells stage 2 the output is complete.
if [ -n "$_rch_runs" ]; then
    while IFS= read -r _rch_d; do
        [ -n "$_rch_d" ] || continue
        if [ -n "$_rch_restored" ]; then rch_run_module "$_rch_d" ""; else rch_run_module "$_rch_d" vendor; fi
    done <<EOF
$_rch_deferred
EOF
    { printf 'nonce %s\ngoarch amd64\n' "${BOMLENS_REACHABILITY_NONCE:-}"; cat "$_rch_runs"; } > "$_rch_out.rc"
    rm -f "$_rch_runs" "$_rch_err1"
fi


# Hand the build tree back to the host user (prep_handback, with the helpers
# above).
gradle_settings_remove
prep_handback
exit "${rc:-0}"
