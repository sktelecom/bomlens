#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#     http://www.apache.org/licenses/LICENSE-2.0
# See the License for the specific language governing permissions and
# limitations under the License.

set -e

# The arguments as given, so a static detection that fails can run again as a build.
ORIG_ARGS=("$@")

# The script's own warnings and errors go to stderr, so a caller that reads
# stdout (or a CI log split by stream) sees only results there. Output from
# the scanner container is passed through unchanged.
log_warn() {
    printf '[WARN] %s\n' "$*" >&2
}
log_error() {
    printf '[ERROR] %s\n' "$*" >&2
}

# ========================================================
# SBOM Scan Orchestrator (2-stage architecture)
#
#   Stage 1 (SBOM): source -> cdxgen language image (+ build-prep) OR
#                   Android -> self-built bomlens-android-sdk<API> OR
#                   mixed   -> cdxgen all-in-one
#   Stage 2 (post): post-process image -> normalize/notice/security/sign
#   image/binary/rootfs: post-process image (syft) does both stages in one.
# ========================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_PREP="$REPO_DIR/docker/lib/build-prep.sh"
# build-prep.sh is bind-mounted alone into the stage-1 cdxgen container
# (isolated from the rest of docker/lib/), so identify-conda.py has to be
# mounted alongside it for build-prep.sh to be able to invoke it before
# cdxgen runs (see docker/lib/identify-conda.py's own header for why this
# has to happen before cdxgen, not only in the stage-2 post-process step).
IDENTIFY_CONDA="$REPO_DIR/docker/lib/identify-conda.py"
# The same for read-python-venv.py, which reads a project's installed Python
# environment when its package index cannot be used (build-prep.sh).
READ_PYTHON_VENV="$REPO_DIR/docker/lib/read-python-venv.py"
# shellcheck source=docker/lib/cdx-version.sh
. "$REPO_DIR/docker/lib/cdx-version.sh"

# Windows / Git-for-Windows (MSYS) docker-mount compatibility.
# Under MSYS bash, arguments to a native docker.exe get path-mangled two ways
# that both break `docker run -v <src>:<dst>`:
#   - container targets (/app, /out, /tmp/build-prep.sh) are rewritten to
#     C:\Program Files\Git\... , so the mount lands in the wrong place;
#   - host sources from `pwd` come out as /c/... , which Docker Desktop/Rancher
#     cannot resolve, so it mounts an empty anonymous dir instead of the file.
# Fix both by disabling container-path conversion (applied per docker call so
# git and other native tools are untouched) and by rewriting host mount sources
# to Windows form (hostpath -> cygpath -m -> C:/...). Both are no-ops off MSYS,
# so macOS and Linux behavior is unchanged. Two prefix forms are kept because the
# env assignment must reach docker differently: DOCKER_MSYS is a literal
# assignment string for the `eval docker run` calls; DOCKER_ENV is an `env`
# argv array for the direct (exec/cleanup) calls, where a variable-expanded
# assignment would not be honored as one.
DOCKER_MSYS=""
DOCKER_ENV=()
case "$(uname -s 2>/dev/null)" in
    MINGW*|MSYS*|CYGWIN*)
        DOCKER_MSYS="MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' "
        DOCKER_ENV=(env MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*')
        hostpath() { cygpath -m -- "$1" 2>/dev/null || printf '%s' "$1"; }
        # A path printed for the user to open: C:\Users\... on Windows. -l
        # gives the long form of a short (8.3) name such as SKTELE~1 that
        # TEMP often holds; a cygpath without -l, or a path that does not
        # exist yet, falls back to the plain form.
        shownpath() { cygpath -w -l -- "$1" 2>/dev/null || cygpath -w -- "$1" 2>/dev/null || printf '%s' "$1"; }
        # A POSIX path this shell can mkdir/read directly; hostpath() (above)
        # still does the cygpath -m conversion when this needs to reach a
        # docker -v flag, same as every other mount in this script.
        GUARD_STATE_DIR="$(cygpath -u "${LOCALAPPDATA:-$HOME/AppData/Local}" 2>/dev/null)/bomlens/scan-guard"
        BOMLENS_CACHE_DIR="$(cygpath -u "${LOCALAPPDATA:-$HOME/AppData/Local}" 2>/dev/null)/bomlens/cache" ;;
    *)
        hostpath() { printf '%s' "$1"; }
        shownpath() { printf '%s' "$1"; }
        GUARD_STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/bomlens/scan-guard"
        BOMLENS_CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/bomlens" ;;
esac

# Trivy keeps its vulnerability database inside the scan container, which is
# thrown away after the scan, so without a cache folder every scan downloaded the
# database again (about 100 MB and 15 to 25 seconds). The default is now a folder
# under the BomLens cache; the database is about 1.5 GB there. SBOM_TRIVY_CACHE
# names another folder, and SBOM_TRIVY_CACHE= (set and empty) goes back to a
# download per scan.
SBOM_TRIVY_CACHE="${SBOM_TRIVY_CACHE-$BOMLENS_CACHE_DIR/trivy}"

# Package downloads a scan would otherwise repeat every time, because the
# container that does the work is thrown away afterwards: "<folder under the
# BomLens cache>:<where the build tools look for it inside the container>". The
# Maven and Gradle ones are mounted separately (their settings files go beside
# them); these are the Cargo registry, the Go module and build caches, and pip's
# and npm's download caches.
PKG_CACHE_PAIRS=("cargo/registry:/usr/local/cargo/registry" "go/mod:/tmp/sbomhome/go/pkg/mod"
                 "go/build:/tmp/sbomhome/go-build" "pip:/tmp/sbomhome/.cache/pip" "npm:/tmp/sbomhome/.npm")

POSTPROCESS_IMAGE="${SBOM_SCANNER_IMAGE:-ghcr.io/sktelecom/bomlens:latest}"           # legacy aliases: sbom-generator, sbom-scanner

# The opt-in images follow the scanner image. When SBOM_SCANNER_IMAGE names a
# BomLens image (bomlens, the legacy sbom-generator / sbom-scanner, or one of
# the opt-in images themselves) under a registry or mirror path, an opt-in
# image comes from the same path with the same tag: ghcr.io/sktelecom/bomlens:1.13.2 gives
# ghcr.io/sktelecom/bomlens-deep-license:1.13.2. A digest identifies only the
# scanner image itself, so the tag written with it is used, and :latest when
# there is none. Otherwise the earlier defaults stay: the published
# ghcr.io/sktelecom/bomlens-<suffix>:latest, and for deep-license the scanner
# image itself (a build of one's own, perhaps with SBOM_DEEP_LICENSE=true).
# That covers a name with no / (Docker resolves sbom-scanner:local or
# bomlens:dev on Docker Hub, so it is a local build, not a BomLens image),
# another name, and a version tag before 1.13.2 (those scanner images had
# scancode, and their siblings were not published under the same tag). Each
# image's own SBOM_*_IMAGE still wins. docker/web/server.py and
# electron/lib/container.mjs apply the same rule.
#
# _version_tag_before_1132 <tag>: true when the tag is a version (1.2.3,
# v1.2.3, 1.2.3-rc1) lower than 1.13.2, compared number by number; a
# pre-release sorts before its release. latest, main, sha-... are not versions.
_version_tag_before_1132() {
    local t="${1#v}" core pre="" maj min pat
    case "$t" in *-*) core="${t%%-*}"; pre="${t#*-}" ;; *) core="$t" ;; esac
    case "$core" in *[!0-9.]*|.*|*.|*..*|*.*.*.*) return 1 ;; *.*.*) ;; *) return 1 ;; esac
    maj="${core%%.*}"; min="${core#*.}"; pat="${min#*.}"; min="${min%%.*}"
    case "$t" in *-*) case "$pre" in ""|*[!0-9A-Za-z.-]*) return 1 ;; esac ;; esac
    maj=$((10#$maj)); min=$((10#$min)); pat=$((10#$pat))
    [ "$maj" -ne 1 ] && { [ "$maj" -lt 1 ]; return; }
    [ "$min" -ne 13 ] && { [ "$min" -lt 13 ]; return; }
    [ "$pat" -ne 2 ] && { [ "$pat" -lt 2 ]; return; }
    case "$t" in *-*) return 0 ;; esac
    return 1
}

# _scanner_image_parts: split SBOM_SCANNER_IMAGE into _SI_PREFIX (the path up
# to and including the last /), _SI_NAME, _SI_TAG (latest when absent),
# _SI_TAGGED / _SI_DIGEST (true or false), and _SI_FOLLOW (true when the
# opt-in images follow it) with _SI_WHY (path, name or version) when not.
_scanner_image_parts() {
    local ref="${SBOM_SCANNER_IMAGE:-}" last
    _SI_DIGEST=false
    case "$ref" in *@*) _SI_DIGEST=true; ref="${ref%%@*}" ;; esac
    _SI_PREFIX=""; last="$ref"
    case "$ref" in */*) _SI_PREFIX="${ref%/*}/"; last="${ref##*/}" ;; esac
    _SI_NAME="${last%%:*}"; _SI_TAG="latest"; _SI_TAGGED=false
    case "$last" in *:?*) _SI_TAG="${last#*:}"; _SI_TAGGED=true ;; esac
    _SI_FOLLOW=false; _SI_WHY=name
    case "$_SI_NAME" in
        bomlens|sbom-generator|sbom-scanner|bomlens-firmware|bomlens-aibom|bomlens-deep-cve|bomlens-deep-license|sbom-scanner-firmware|sbom-scanner-aibom)
            if [ -z "$_SI_PREFIX" ]; then
                _SI_WHY=path
            elif _version_tag_before_1132 "$_SI_TAG"; then
                _SI_WHY=version
            else
                _SI_FOLLOW=true; _SI_WHY=""
            fi ;;
    esac
}

# $1: opt-in image suffix (firmware, aibom, deep-cve, deep-license). Prints the
# default reference for it; the caller applies the image's own override.
optin_image_ref() {
    local suffix="$1"
    if [ -z "${SBOM_SCANNER_IMAGE:-}" ]; then
        printf '%s' "ghcr.io/sktelecom/bomlens-${suffix}:latest"
        return 0
    fi
    _scanner_image_parts
    if [ "$_SI_FOLLOW" = "true" ]; then
        printf '%s' "${_SI_PREFIX}bomlens-${suffix}:${_SI_TAG}"
    elif [ "$suffix" = "deep-license" ]; then
        printf '%s' "$SBOM_SCANNER_IMAGE"
    else
        printf '%s' "ghcr.io/sktelecom/bomlens-${suffix}:latest"
    fi
}

# $1: opt-in image suffix. Prints one line when that image could not follow
# SBOM_SCANNER_IMAGE by tag (a digest with no tag, a name with no registry
# path, a name that is not a BomLens image, or a version before 1.13.2);
# nothing otherwise, or when the image's own variable is set.
optin_image_note() {
    local suffix="$1" var
    case "$suffix" in
        firmware)     var=SBOM_FIRMWARE_IMAGE ;;
        aibom)        var=SBOM_AIBOM_IMAGE ;;
        deep-cve)     var=SBOM_DEEP_CVE_IMAGE ;;
        deep-license) var=SBOM_DEEP_LICENSE_IMAGE ;;
        *)            return 0 ;;
    esac
    [ -z "${!var:-}" ] && [ -n "${SBOM_SCANNER_IMAGE:-}" ] || return 0
    _scanner_image_parts
    case "$_SI_WHY" in
        name)    echo "[INFO] SBOM_SCANNER_IMAGE ($SBOM_SCANNER_IMAGE) is not a BomLens image name, so the $suffix image stays $(optin_image_ref "$suffix"); set $var to choose another." ;;
        path)    echo "[INFO] SBOM_SCANNER_IMAGE ($SBOM_SCANNER_IMAGE) has no registry path, so it is treated as a local build and the $suffix image stays $(optin_image_ref "$suffix"); set $var to choose another." ;;
        version) echo "[INFO] SBOM_SCANNER_IMAGE ($SBOM_SCANNER_IMAGE) is a version before 1.13.2, so the $suffix image stays $(optin_image_ref "$suffix"); set $var to choose another." ;;
        *)
            if [ "$_SI_DIGEST" = "true" ] && [ "$_SI_TAGGED" = "false" ]; then
                echo "[INFO] SBOM_SCANNER_IMAGE is pinned by digest with no tag, so the $suffix image is $(optin_image_ref "$suffix"); set $var to pin it too."
            fi ;;
    esac
}

FIRMWARE_IMAGE="${SBOM_FIRMWARE_IMAGE:-$(optin_image_ref firmware)}"           # opt-in (unblob/cve-bin-tool); legacy alias: sbom-scanner-firmware
AIBOM_IMAGE="${SBOM_AIBOM_IMAGE:-$(optin_image_ref aibom)}"                    # opt-in (OWASP AIBOM Generator; HuggingFace network)
DEEP_CVE_IMAGE="${SBOM_DEEP_CVE_IMAGE:-$(optin_image_ref deep-cve)}"           # opt-in (grype + bundled NVD DB for maven CPE matching)
DEEP_LICENSE_IMAGE="${SBOM_DEEP_LICENSE_IMAGE:-$(optin_image_ref deep-license)}"  # opt-in (scancode, for --deep-license)
# Language detection + cdxgen image selection are shared with the web UI source
# path (docker/entrypoint.sh) so both resolve transitive deps identically.
# shellcheck source=docker/lib/source-detect.sh
. "$REPO_DIR/docker/lib/source-detect.sh"
# --install-match-db and --remove-match-db (host side; the container steps are in match-db-steps.sh).
# shellcheck source=docker/lib/match-db.sh
. "$REPO_DIR/docker/lib/match-db.sh"
# The local match engine that --identify-vendored starts (host side).
# shellcheck source=docker/lib/match-engine.sh
. "$REPO_DIR/docker/lib/match-engine.sh"

SERVER_URL="${API_URL:-http://host.docker.internal:8081}"
DEFAULT_API_KEY="${API_KEY:-odt_YOUR_REAL_API_KEY_HERE}"

# Upload target: dependency-track (default, DT-compatible) or trusca (native
# CycloneDX ingest — Bearer auth, requires a pre-existing project id).
UPLOAD_TARGET="${UPLOAD_TARGET:-dependency-track}"
TRUSCA_PROJECT_ID="${TRUSCA_PROJECT_ID:-}"
TRUSCA_REF="${TRUSCA_REF:-}"; TRUSCA_RELEASE="${TRUSCA_RELEASE:-}"

GENERATE_ONLY="false"; TARGET=""; PROJECT_NAME=""; PROJECT_VERSION=""; PROJECT_PURL=""; PROJECT_FIRST_PARTY=""; PROJECT_FIRST_PARTY_SHA512=""; FIRST_PARTY_HASH_FILE=""; NESTED_ROOTFS_HINT=""
# Every line the scan container prints reaches the terminal with --verbose or
# VERBOSE=true; without it, a terminal gets the stages, warnings, errors and the
# summary (see container_output_quiet). The scan log keeps every line either way.
VERBOSE="${VERBOSE:-false}"
GENERATE_NOTICE="false"; GENERATE_SECURITY="false"; GENERATE_SPDX="false"; GENERATE_SPDX3_SBOM="false"; DEEP_LICENSE="false"
# Go reachability (--reachability): opt-in, it reads the Go vulnerability database online.
# REACHABILITY_NONCE: set when stage 1 is handed govulncheck (see there).
REACHABILITY="false"; REACHABILITY_NONCE=""
# Tracks an EXPLICIT --security/--all, as opposed to the risk-report default
# turning security on: only an explicit request is worth answering when a mode
# cannot produce the report.
SECURITY_REQUESTED="false"
# How a source scan finds its dependencies: build (resolve them in a cdxgen
# language image), static (read the lock file, no build) or auto (static when a
# lock file of a verified kind covers the whole tree, a build otherwise).
DETECTION="${DETECTION:-auto}"
SIGN_SBOM="false"; BYTE_STABLE="false"; UI_MODE="false"; UI_PORT="${UI_PORT:-8080}"
# The web UI is a local tool: it reaches the engine socket to run scans, so it
# is published to the loopback interface only. Set UI_BIND_ADDRESS=0.0.0.0 to
# reach it from another machine, and put it behind something that authenticates.
UI_BIND_ADDRESS="${UI_BIND_ADDRESS:-127.0.0.1}"
# Report language for the conformance + AI-profile reports: en (default) or ko.
# Only these two are honored; anything else is normalized to en further down.
REPORT_LANG="${REPORT_LANG:-en}"
# Conformance profile: default, skt-submission for the stricter thresholds
# the SKT supplier submission review applies (100% PURL coverage, pkg:generic
# required), or bsi-tr-03183-2 for the fields of BSI TR-03183-2. Passed
# through as-is; validate-sbom.sh normalizes unknown values.
CONFORMANCE_PROFILE="${CONFORMANCE_PROFILE:-default}"
# Repository resolution for a submitted SBOM (--resolve-purl). Off unless asked:
# it is the only part of the conformance check that uses the network.
PURL_RESOLVE="${PURL_RESOLVE:-false}"
# Hub lookup for the Hugging Face models a source scan's code references
# (--resolve-models), and the model SBOM files to link them to (--model-sbom,
# repeatable; each one implies the lookup). Off unless asked: it uses the network.
MODEL_RESOLVE="${MODEL_RESOLVE:-false}"
MODEL_SBOM_FILES=()
# CPE index match for a submitted SBOM (--analyze-cpe-index). Off unless asked;
# it covers only the components BomLens's upstream table identified.
ANALYZE_CPE_INDEX="${ANALYZE_CPE_INDEX:-false}"
# Registry licences (--license-registry). Off unless asked: it uses the network.
_LICENSE_REGISTRY_USER="${LICENSE_REGISTRY-}"
LICENSE_REGISTRY="${LICENSE_REGISTRY:-false}"
# CI gate: exit non-zero when this scan's own conformance report says "fail".
# Host-only logic (see the check near the end of this script); nothing is
# passed to the container for it.
FAIL_ON_CONFORMANCE="false"; FAIL_ON=()
fail_on_bad_coverage() {
    log_error "--fail-on: '$1' needs a whole percentage from 0 to 100 without leading zeros, for example license-coverage=80 (there is no default)."
    exit 1
}
FORCE_FIRMWARE="false"; FORCE_SOURCE="false"; RELEASE_FOLDER_DIR=""; ANALYZE_SBOM=""; MODEL=""; MODEL_FILE=""; VEX_FILE=""
AI_DECLARE_FILE=""; GENERATE_SPDX3="true"
COMPONENT_VERSIONS_FILE=""
BINARY_KB_PATH=""; BINARY_KB_DECISIONS=""
# --components <file>, repeatable: CycloneDX files listing components a source
# scan cannot find. With none, the container reads sbom-declared.cdx.json at
# the scan target root when it exists.
COMPONENTS_FILES=()
# --no-components: leave sbom-declared.cdx.json at the scan target root unread.
NO_COMPONENTS="false"
# Set when --target turned out to be a Yocto build directory: the folder the
# user pointed at, while ANALYZE_SBOM holds the image SBOM found inside it.
YOCTO_BUILD_DIR=""
IDENTIFY_VENDORED="false"
DEEP_CVE="false"
VERIFY_WEIGHTS="false"
SCANOSS_API_URL="${SCANOSS_API_URL:-}"; SCANOSS_API_KEY="${SCANOSS_API_KEY:-}"
# HuggingFace read credential for --model (private/gated repos). Absorb the older
# huggingface_hub name here so the container boundary carries one name only.
# Passed to docker as a bare `-e HF_TOKEN` (name, no value) so the secret never
# lands in argv where `ps` could read it.
HF_TOKEN="${HF_TOKEN:-${HUGGING_FACE_HUB_TOKEN:-}}"
# Exported: `docker run -e HF_TOKEN` reads the value from this process's
# environment, which a plain assignment from the older name does not reach.
[ -n "$HF_TOKEN" ] && export HF_TOKEN

# Whether a --model value names a HuggingFace dataset: hf:<id>, datasets/<id>
# or its huggingface.co/datasets/<id> address (prefix in any case, anything
# after the name ignored). Sets HF_DATASET_ID and returns 0 for a dataset, 2
# for a dataset prefix with an id the hub could not hold, 1 otherwise. The
# same rule as hf_dataset_ref in docker/web/server.py; the id is checked as a
# whole string, so a newline cannot slip a second line past it.
hf_dataset_ref() {
    HF_DATASET_ID=""
    local rest first after matched=1
    shopt -s nocasematch
    if [[ "$1" =~ ^(hf:|(https?://)?(www\.)?huggingface\.co/datasets/|datasets/)(.*)$ ]]; then
        matched=0; rest="${BASH_REMATCH[4]}"
    fi
    shopt -u nocasematch
    [ "$matched" -eq 0 ] || return 1
    first="${rest%%/*}"
    if [ "$first" != "$rest" ]; then after="${rest#*/}"; HF_DATASET_ID="$first/${after%%/*}"; else HF_DATASET_ID="$first"; fi
    if [[ "$HF_DATASET_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)?$ ]] && [[ "$HF_DATASET_ID" != *..* ]]; then
        return 0
    fi
    return 2
}
GIT_URL=""; GIT_REF=""; SCAN_EXCLUDE=""; SCAN_EXCLUDE_PATHS=""; NO_REPORT="false"; GENERATE_REPORT="false"
INGEST_SOURCE="false"; INGEST_ROOTFS="false"; INGEST_ARCHIVE=""; SCAN_INPUT_DIR=""; CLEANUP_DIRS=()

# --exclude <path>: a path inside the scanned folder to leave out of a source
# scan. Kept as a newline-separated list in SCAN_EXCLUDE. Only a plain relative
# path is accepted (no "..", no absolute path, no glob), so it can never name
# anything outside the scanned tree.
add_scan_exclude() {
    local p="$1"
    [ -n "$p" ] || { log_error "--exclude requires a path, e.g. --exclude vendor/legacy"; exit 1; }
    while :; do
        case "$p" in ./*) p="${p#./}" ;; */) p="${p%/}" ;; *) break ;; esac
    done
    case "$p" in
        ""|"."|/*|*\\*|*[[:cntrl:]]*|*"*"*|*"?"*|*"["*)
            log_error "--exclude takes a relative path inside the scanned folder (no glob, no absolute path): $1"; exit 1 ;;
    esac
    case "/$p/" in
        */../*) log_error "--exclude must stay inside the scanned folder (no \"..\"): $1"; exit 1 ;;
    esac
    SCAN_EXCLUDE="${SCAN_EXCLUDE:+$SCAN_EXCLUDE
}$p"
}

# Copies $1 to $2 without the paths in SCAN_EXCLUDE ($3 is the path of $1
# relative to the scanned root). A directory is descended into only when an
# excluded path lies below it; everything else is copied whole. Entries in
# SCAN_EXCLUDE_SKIP (the output folder and the copy itself) are never copied.
copy_without_excluded() {
    local src="$1" dst="$2" rel="$3" entry name path
    mkdir -p "$dst"
    for entry in "$src"/* "$src"/.[!.]* "$src"/..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        case " $SCAN_EXCLUDE_SKIP " in *" $entry "*) continue ;; esac
        name="${entry##*/}"
        path="${rel:+$rel/}$name"
        if printf '%s\n' "$SCAN_EXCLUDE" | grep -Fxq -- "$path"; then
            continue
        fi
        if [ -d "$entry" ] && [ ! -L "$entry" ] \
           && printf '%s\n' "$SCAN_EXCLUDE" | awk -v p="$path/" 'index($0, p) == 1 { f = 1 } END { exit !f }'; then
            copy_without_excluded "$entry" "$dst/$name" "$path"
        else
            cp -pPR "$entry" "$dst/" || return 1
        fi
    done
}
MERGE_FILES=()
MERGE_ROOT=""
# --merge-type <type>: the CycloneDX type of the merged product root.
MERGE_TYPE=""
DIFF_OLD=""; DIFF_NEW=""
OUTPUT_BASE=""; TIMESTAMP="false"
UI_MOUNTS=()

# ========================================================
# Parse arguments
# ========================================================
# Install and remove exclude each other and every scan option: checked first,
# so a bad mix fails before anything is done.
for _arg in "$@"; do
    case "$_arg" in
        --install-match-db|--remove-match-db|--no-match-index|--match-db-from)
            match_db_prescan "$@" || exit $?
            break ;;
    esac
done
while [[ "$#" -gt 0 ]]; do
    case $1 in
        --project) PROJECT_NAME="$2"; shift ;;
        --version) PROJECT_VERSION="$2"; shift ;;
        --license) PROJECT_LICENSE="$2"; shift ;;
        --sbom-author) SBOM_AUTHOR="$2"; shift ;;
        --supplier) PRODUCT_SUPPLIER="$2"; shift ;;
        --purl) PROJECT_PURL="$2"; shift ;;
        --first-party) PROJECT_FIRST_PARTY="true" ;;
        --first-party-hash) PROJECT_FIRST_PARTY="true"; FIRST_PARTY_HASH_FILE="$2"; shift ;;
        --target) TARGET="$2"; shift ;;
        --analyze|--sbom) ANALYZE_SBOM="$2"; shift ;;
        --model) MODEL="$2"; shift ;;
        --model-file) MODEL_FILE="$2"; shift ;;
        # The statements attach to vulnerability rows, which come from the security
        # report, so asking for a VEX asks for that report too (as --deep-cve does).
        --vex) VEX_FILE="$2"; GENERATE_SECURITY="true"; shift ;;
        --ai-declare) AI_DECLARE_FILE="$2"; shift ;;
        --component-versions) COMPONENT_VERSIONS_FILE="$2"; shift ;;
        --binary-kb) BINARY_KB_PATH="$2"; shift ;;
        --kb-decisions) BINARY_KB_DECISIONS="$2"; shift ;;
        --components)
            [ "$#" -ge 2 ] || { log_error "--components requires a file, e.g. --components sbom-declared.cdx.json"; exit 1; }
            COMPONENTS_FILES+=("$2"); shift ;;
        --no-components) NO_COMPONENTS="true" ;;
        --no-spdx3) GENERATE_SPDX3="false" ;;
        --usage) USAGE_CONTEXT="$2"; shift ;;
        --merge)
            # Variadic: absorb every following token until the next option (a
            # token starting with '-'). These are already-generated SBOMs to
            # combine, not scan targets, so they get their own flag.
            shift
            while [ "$#" -gt 0 ] && [ "${1#-}" = "$1" ]; do
                MERGE_FILES+=("$1"); shift
            done
            continue ;;   # we already consumed our args; skip the trailing shift
        --merge-root) MERGE_ROOT="$2"; shift ;;
        --merge-type) MERGE_TYPE="$2"; shift ;;
        --diff)
            # Fixed 2-arg flag (not variadic like --merge): a drift comparison
            # always has exactly one older and one newer SBOM. Checked here,
            # before the shift, so a missing second file is a clear error
            # instead of `shift 2` failing on too few remaining arguments.
            DIFF_OLD="${2:-}"; DIFF_NEW="${3:-}"
            [ -n "$DIFF_OLD" ] && [ -n "$DIFF_NEW" ] || {
                log_error "--diff requires two files: --diff <old.json> <new.json>"; exit 1; }
            shift 2 ;;
        --git) GIT_URL="$2"; shift ;;
        --branch|--ref) GIT_REF="$2"; shift ;;
        --exclude) add_scan_exclude "${2:-}"; shift ;;
        --no-report) NO_REPORT="true" ;;
        --generate-only) GENERATE_ONLY="true" ;;
        --upload-target) UPLOAD_TARGET="$2"; shift ;;
        --trusca) UPLOAD_TARGET="trusca"; TRUSCA_PROJECT_ID="$2"; shift ;;
        --notice) GENERATE_NOTICE="true" ;;
        --security) GENERATE_SECURITY="true"; SECURITY_REQUESTED="true" ;;
        --spdx) GENERATE_SPDX="true" ;;
        --spdx3) GENERATE_SPDX3_SBOM="true" ;;
        --spec-version) CYCLONEDX_SPEC_VERSION="${2:-}"; shift ;;
        --all) GENERATE_NOTICE="true"; GENERATE_SECURITY="true"; GENERATE_SPDX="true"
               SECURITY_REQUESTED="true" ;;
        --deep-license) DEEP_LICENSE="true" ;;
        --deep-cve) DEEP_CVE="true"; GENERATE_SECURITY="true"; SECURITY_REQUESTED="true" ;;
        # The judgements mark rows of the security report, so it asks for that report too.
        --reachability) REACHABILITY="true"; GENERATE_SECURITY="true"; SECURITY_REQUESTED="true" ;;
        --identify-vendored) IDENTIFY_VENDORED="true" ;;
        --install-match-db) MATCH_DB_ACTION="install" ;;
        --remove-match-db) MATCH_DB_ACTION="remove" ;;
        --match-db-from) MATCH_DB_FROM+=("$2"); shift ;;
        --no-match-index) match_db_no_index ;;
        --verify-weights) VERIFY_WEIGHTS="true" ;;
        --sign) SIGN_SBOM="true" ;;
        --byte-stable) BYTE_STABLE="true" ;;
        --detection) DETECTION="${2:-}"; shift ;;
        --build-tool)
            case "${2:-}" in
                auto|maven|gradle) export BOMLENS_BUILD_TOOL="$2" ;;
                *) echo "[ERROR] --build-tool takes auto, maven or gradle (got '${2:-}')."; exit 1 ;;
            esac
            shift ;;
        --maven-args) export BOMLENS_MAVEN_ARGS="${2:-}"; shift ;;
        --fail-on-conformance) FAIL_ON_CONFORMANCE="true" ;;
        # Repeatable. The list of conditions is closed (checked below), so a typo
        # fails here instead of quietly gating on nothing.
        --fail-on)
            case "${2:-}" in
                vulnerability=critical|vulnerability=high|vulnerability=medium|vulnerability=low)
                    GENERATE_SECURITY="true" ;;
                malicious-package|license-conflict|empty-result|incomplete-result|incomplete-result=unreliable) ;;
                license-coverage=*)
                    # A whole percentage, 0 to 100, with no default: the threshold is the policy.
                    case "${2#license-coverage=}" in
                        ''|*[!0-9]*|????*|0?*) fail_on_bad_coverage "$2" ;;
                        *) [ "${2#license-coverage=}" -le 100 ] || fail_on_bad_coverage "$2" ;;
                    esac ;;
                *)
                    log_error "--fail-on: unknown condition '${2:-}'."
                    log_error "Use one of: vulnerability=critical|high|medium|low, malicious-package, license-conflict, empty-result, incomplete-result[=unreliable], license-coverage=<0-100>."; exit 1 ;;
            esac
            FAIL_ON+=("$2"); shift ;;
        --lang) REPORT_LANG="$2"; shift ;;
        --conformance-profile) CONFORMANCE_PROFILE="$2"; shift ;;
        --resolve-purl) PURL_RESOLVE="true" ;;
        --resolve-models) MODEL_RESOLVE="true" ;;
        --model-sbom)
            [ "$#" -ge 2 ] || { log_error "--model-sbom requires a file, e.g. --model-sbom my-model_1.0_bom.json"; exit 1; }
            MODEL_SBOM_FILES+=("$2"); MODEL_RESOLVE="true"; shift ;;
        --analyze-cpe-index) ANALYZE_CPE_INDEX="true" ;;
        --license-registry) LICENSE_REGISTRY="true" ;;
        --firmware) FORCE_FIRMWARE="true" ;;
        --as-source) FORCE_SOURCE="true" ;;
        --output-dir|-o) OUTPUT_BASE="$2"; shift ;;
        --timestamp) TIMESTAMP="true" ;;
        --verbose) VERBOSE="true" ;;
        --ui) UI_MODE="true" ;;
        --mount) UI_MOUNTS+=("$2"); shift ;;
        --help)
            # The delimiter is quoted so the block is literal text. It is not:
            # the help describes a `docker save` tar, and an unquoted heredoc
            # read those backticks as a command substitution — `--help` ran
            # `docker save` with no argument, printed its usage error to stderr,
            # and left a hole in its own text ("a  tar is scanned as..."). The
            # block interpolates nothing, so quoting costs nothing.
            # The one line that needs the script's own name is printed
            # outside the block, so the block itself can stay literal.
            echo "Usage: $0 --project <name> --version <ver> [OPTIONS]"
            cat << 'EOF'

Options:
  --project <name>       Project name (required)
  --version <ver>        Version (required)
  --license <spdx-id>    Outbound license the project is distributed under
                         (e.g. Apache-2.0, a LicenseRef- name, or an
                         expression). Recorded on the SBOM's root component as
                         "concluded", replacing a root license the generator
                         read, and used to flag dependencies whose terms clash
                         with it. Without it, a license read from the project
                         manifest only fills an empty root license, as
                         "declared", and a source scan that finds none gives
                         no conflict verdict. A supplier SBOM's own root
                         license under --analyze is never replaced. Free text
                         (write LicenseRef-<name>) and an expression that is
                         not made of SPDX ids and LicenseRef- names are
                         refused before the scan starts.
  --vex <file>           A CycloneDX VEX document (JSON) a supplier sent for this
                         product. The statements that apply to a component of the
                         scanned SBOM are kept in <Project>_<Version>_vex_imported.json,
                         apart from the SBOM and the security report, which stay
                         unchanged. Turns the security report on, since the
                         statements are shown on its findings. A document for a
                         different product or version, or one that is not
                         CycloneDX VEX, is reported and skipped.
  --ai-declare <file>    For an AI model or dataset scan: the publisher's
                         declaration (JSON) of what a scan cannot read, such as
                         release dates, who made the model and the data, and
                         which datasets trained or tested it. Written into the
                         SPDX 3.0.1 AI document; the CycloneDX SBOM takes only
                         the declared service, the model's training compute,
                         adversarial testing and input/output kinds, marked as
                         the publisher's declaration. Every AI scan writes an
                         empty one to start from,
                         <Project>_<Version>_ai-declaration.template.json.
                         A file that names a field, value or dataset the scan
                         does not have is refused and the document stays a
                         draft. The accepted file is kept with the results and
                         applied again on the next scan of the same version.
                         Given alone (no --model, --model-file or --target), it
                         describes a model that has no hub repository or file
                         yet: its base models (model.baseModels) and datasets
                         (datasets[].ref) are read from the hub by id, and the
                         rest comes from the declaration (base image).
  --component-versions <file>
                         For a firmware, root filesystem or binary scan: a CSV
                         file, name,version[,reason], giving the version of
                         components the scan found but could not read a
                         version for. A version the scan read from the delivered
                         files is kept (a warning names both), and a name the
                         scan did not find is added as a supplier-declared
                         component. With no version to give, leave it empty and
                         write a reason: own-code, not-open-source or
                         version-unknown (recorded as bomlens:versionReason).
                         Every such scan writes the components still missing a
                         version to
                         <Project>_<Version>_component-versions.template.csv,
                         in this format, to fill in and pass back.
  --binary-kb <path>     For a firmware, root filesystem or binary scan: a binary
                         knowledge base (a kb.sqlite3 file, or the folder that
                         holds it) built from the release sources of the
                         components to look for. It finds what left no version
                         string and no package record, such as a library linked
                         into a program. A version is written only when one
                         release fits; otherwise the candidates are listed in
                         bomlens:versionCandidates. The base is read-only and
                         never replaces a version another pass already read.
  --kb-decisions <file>  With --binary-kb: a JSON list recording what a person
                         decided about a result, each entry
                         {"component", "decision": "exclude"|"confirm"|"version",
                         "version", "reason", "reviewer", "evidence_sha256"}.
                         An entry without a reason is ignored.
  --components <file>    For a source scan: a CycloneDX file (JSON) listing the
                         components the scan cannot find, such as your own
                         build outputs and third-party parts added by hand.
                         Repeat the option for several files. Without it,
                         sbom-declared.cdx.json at the scan target root is read
                         when it exists. Each component needs the property
                         bomlens:origin (first-party or third-party), and a
                         third-party one needs a version; a first-party one
                         without a version takes --version. A build output
                         named in bomlens:artifact (a path relative to the scan
                         target root) gets its SHA-512 and SHA-256 hashes, file
                         name and executable/archive/structured properties
                         filled in. Only CycloneDX 1.6 component fields are
                         read (no nested components), and a license id must be
                         on the SPDX license list (otherwise use a license name
                         or LicenseRef-). The scan fails, naming the file and
                         component, when a named file is missing or outside the
                         scan target, or the same name and version is declared
                         twice; the SBOM written so far is then kept as
                         <Project>_<Version>_bom.refused.json.
                         For a Yocto build directory given as --target: a
                         component names its recipe in bomlens:yocto-recipe
                         instead of bomlens:artifact, and the declaration goes
                         on every installed package of that recipe, with the
                         files and hashes the build recorded (multilib and
                         nativesdk variants, such as lib32-<recipe>, are
                         declared separately). A recipe that installed no
                         package fails the scan. Not with --analyze: a
                         received SBOM is not changed.
                         For a root filesystem, firmware image or container
                         image: bomlens:artifact names a file in the delivered
                         filesystem (for example usr/sbin/telcod), read from
                         the root of the filesystem the scan found; a declared
                         program also depends on the packages whose libraries
                         it loads. No default file is read there. Programs no
                         package owns are listed in
                         <Project>_<Version>_components.template.cdx.json to
                         mark and pass back.
  --no-components        For a source scan: do not read sbom-declared.cdx.json
                         at the scan target root (for a scan made before the
                         build outputs it names exist). Cannot be combined
                         with --components.
  --no-spdx3             For an AI model or dataset scan: do not write the
                         SPDX 3.0.1 AI document (<Project>_<Version>_bom.spdx3.json)
                         and its check
  --sbom-author <name>   Entity that generated this SBOM — the organisation or
                         person running the scan, not the tool and not whoever
                         wrote the software. Use the full name, no acronyms.
                         Nothing here can discover it, so BomLens is recorded as
                         the author, marked as the tool, when it is not given.
                         "Name <email>" records the email as well. A default can
                         be saved as sbom_author=<name> in
                         ~/.config/bomlens/config (or $BOMLENS_CONFIG).
  --supplier <supplier>  Supplier of the product this SBOM describes, as
                         "Name <https://...>" or "Name <email>" (recorded in
                         metadata.component.supplier).
                         The bsi-tr-03183-2 profile needs it with a URL or email.
  --purl <purl>          Package URL of the product this SBOM describes, recorded in
                         metadata.component.purl (a scan otherwise writes none).
                         Its version, when it has one, must equal --version. A merge
                         of scans keeps it, so the merged SBOM names each input.
  --first-party          Mark the product as your own software (recorded as
                         bomlens:origin=first-party on metadata.component). With
                         --supplier and --first-party-hash, a merged SBOM needs
                         no purl for it under the skt-submission profile.
  --first-party-hash <file>
                         SHA-512 of the delivered file that is the product (a
                         regular file, not a link), computed here and recorded on
                         metadata.component. Implies --first-party. An application
                         or firmware needs it for the exemption above.
  --target <target>      Not set: source (current dir) | image name | file |
                         directory | .zip/.tar.gz archive (auto-extracted).
                         An archive is routed by what it holds, not by its
                         extension: a root filesystem is scanned as ROOTFS so
                         its package database is read, a `docker save` tar is
                         scanned as the image it is, and anything else is
                         scanned as source.
                         A Yocto build directory is recognized as such: its
                         image SBOM under tmp/deploy/images/ is analyzed
                         instead of the build tree being walked.
                         A folder with no manifest of its own that directly
                         holds one root filesystem or firmware image (a
                         release folder) is scanned as that; see --as-source.
  --git <url>            Clone a git/GitHub URL (shallow) and scan as source.
                         Private repos: set GIT_TOKEN env. Mutually exclusive
                         with --target/--analyze/--firmware.
  --branch <ref>         Branch, tag, or commit for --git (alias: --ref;
                         default: repo default)
  --exclude <path>       Leave a path out of a source scan (repeatable). Relative
                         to the scanned folder, e.g. --exclude vendor/legacy.
                         The scan runs on a copy of the tree without it.
  --firmware             Force firmware mode for --target (opt-in image). Works
                         on an archive too: the firmware unpacker reads it
                         directly, nested formats and all, instead of the
                         archive being extracted and scanned as source.
  --as-source            Scan a directory --target as a source tree, as it is.
                         Without it, a folder that is not a source tree (no
                         manifest or build file at its top level) and directly
                         holds one root filesystem or one firmware image is
                         scanned as that instead; holding several stops the
                         scan with a list to choose from. Also skips the Yocto
                         build directory and root filesystem recognition.
  --analyze <sbom>       Validate + analyze a supplier SBOM (alias: --sbom).
                         CycloneDX or SPDX; mutually exclusive with --target.
  --model <ref>          Generate an AI SBOM (CycloneDX 1.7 ML-BOM) for a
                         HuggingFace model given as owner/name, via the OWASP
                         AIBOM Generator (opt-in image; fetches model-card
                         metadata over the network).
                         A Figshare item is taken here too — its page URL, its
                         DOI, or the item number — and is described as a dataset
                         from the public item endpoint: no account, no opt-in
                         image. An institutional DOI that does not carry
                         "figshare" cannot be told apart from any other DOI, so
                         give the item URL for those.
                         A HuggingFace dataset is taken as datasets/<owner>/<name>,
                         its https://huggingface.co/datasets/... address, or
                         hf:<owner>/<name>, and is described in the base image
                         with the sources its card names. A bare owner/name is
                         always a model.
                         Mutually exclusive with --target/--analyze/--git/--merge.
  --model-file <path>    Read one AI model FILE (GGUF, safetensors, PyTorch,
                         pickle, npz, npy, ONNX) and describe it from its own
                         header. Offline, no HuggingFace account, and it works
                         on a model that was never published. What can be filled
                         depends on the format: GGUF carries a name, a license
                         and an architecture, while safetensors usually carries
                         only tensor shapes. A .gguf/.safetensors/.pt/... path
                         given to --target is read this way too.
  --usage <scenario>     Tailor the AI model risk assessment (--model) to how
                         the model will be used: internal | product |
                         redistribute | outputs-only. Only the license
                         conditions that bind that scenario decide the verdict;
                         unset judges against every condition.
  --merge <a.json> <b.json> [...]
                         Merge 2+ CycloneDX SBOMs into one, dedupe by purl, and
                         stamp the root component with --project/--version. For
                         layered server delivery (OS rootfs + app + static-link).
                         Mutually exclusive with --target/--analyze/--git.
  --merge-type <type>    With --merge: the CycloneDX type of the product root
                         (default application), for example device or firmware
                         for an appliance. Each layer's root stays in the
                         merged SBOM and the product depends on it.
  --merge-root <file>    With --merge: keep THIS input's specVersion and root
                         component (e.g. an ML-BOM's 1.7 + modelCard) instead of
                         writing a fresh 1.6 root. Must be one of the --merge
                         files; the root is renamed to --project/--version.
  --diff <old.json> <new.json>
                         Compare two already-generated AI-model SBOMs (--model
                         or --model-file output) and report drift: a risk
                         verdict that got worse, a changed declared license, or
                         a SHA-256 weight-file hash that no longer matches under
                         the same model name/purl/HuggingFace id — the last one
                         means the artifact behind a stable name silently
                         changed. No --project/--version or scan target needed;
                         writes <new>_model-diff.json in the current folder
                         (or under --output-dir).
  --generate-only        Save locally without uploading
  --trusca <project_id>  Upload the SBOM to TRUSCA's native ingest endpoint
                         (shorthand for --upload-target trusca with the id).
                         Needs API_URL (TRUSCA base) and API_KEY (Bearer token).
  --upload-target <t>    Upload destination: dependency-track (default) | trusca
  --notice               Open-source NOTICE (txt+html)
  --security             Trivy security report (json+md+html)
  --spdx                 Also export the SBOM as SPDX 2.3 JSON (converted from
                         the CycloneDX output; CycloneDX stays the primary format)
  --spdx3                Also export the SBOM as SPDX 3.0.1 JSON-LD
                         (<Project>_<Version>_bom.spdx-3.0.json). An AI model or
                         dataset scan writes its SPDX 3.0.1 AI document instead
  --spec-version <1.6|1.7>
                         CycloneDX version of the SBOM (default 1.6). AI model
                         and dataset SBOMs are always 1.7
  --all                  --notice --security --spdx
  --no-report            Skip the open-source risk report (risk-report). By default
                         the open-source risk report (+notice+security) is generated in
                         every mode; --no-report opts out.
  --deep-license         scancode deep license (opt-in image)
  --deep-cve             Also match maven components against NVD by CPE via grype
                         (opt-in image; recovers NVD-only CVEs Trivy misses for
                         older Apache libraries). Implies --security. Set
                         SECURITY_NVD_VERIFY=true (needs NVD_API_KEY, network) to
                         drop loose-version false positives; otherwise nvd:cpe
                         findings are flagged version-unverified.
  --reachability         Go source or a Go executable: judge with govulncheck
                         whether the code each Go advisory names is reached (the
                         source's call graph, or the executable's symbols).
                         Unreached advisories are written as not_affected
                         (code_not_present or code_not_reachable) in
                         <Project>_<Version>_reachability.cdx.json
                         (CycloneDX VEX) and listed apart in the security report,
                         out of its totals. Implies --security. Reads the Go
                         vulnerability database (vuln.go.dev) online; offline,
                         the step is skipped.
  --identify-vendored    Identify open source copied (vendored) into C/C++ source
                         that has no package manager. Matches file fingerprints
                         against the engine set by SCANOSS_API_URL, or the
                         SCANOSS commercial service when only SCANOSS_API_KEY
                         is set; with neither, against the local match
                         database (--install-match-db) in an engine this
                         command starts and removes. Without an installed
                         database the public OSSKB service is contacted,
                         which is suspended. A scanoss.json in the target is
                         not read; sends hashes, not source. See
                         https://sktelecom.github.io/bomlens/guides/identify-vendored/
  --install-match-db     Install the local match database for --identify-vendored
                         into Docker volumes, with the line index of the same
                         version. Downloads the latest release (file edition)
                         and checks its signature and hashes; a bundle that fails
                         a check is not installed. Needs about 32 GB free in
                         Docker's storage (file edition: 0.8 GB archive and
                         19.8 GB unpacked; line index: 1.2 GB archive and 8.6 GB
                         unpacked; 1 GiB margin). An update keeps the installed
                         version until the new one works, so it needs the same
                         room on top of it; --remove-match-db first needs no
                         more than a first install. Runs on its own, without scan options. Needs a
                         rootful Docker engine (not rootless Docker or Podman).
                         Until a release is published, install from a bundle
                         folder with --match-db-from.
  --match-db-from <folder>
                         With --install-match-db: install from a bundle folder on
                         this machine instead of downloading. The folder holds
                         SHA256SUMS, SHA256SUMS.sigstore.json, manifest.json and
                         the data files, or it has file, full or index subfolders
                         of that kind. Repeat the option for several folders. A
                         folder without the index bundle installs the database
                         only, and says so.
  --no-match-index       With --install-match-db: leave out the line index (about
                         9 GB), which lets a match name the release it comes from.
                         An index that is already installed stays.
  --remove-match-db      Remove every installed match database edition, the line
                         index and leftovers of an interrupted install.
  --verify-weights       With --model: download the repo's pickle-format weight
                         files (.bin/.pt/.pth/.ckpt — the ones that execute code
                         on load) and run the same local picklescan verification
                         --model-file runs on a supplied file, instead of only
                         trusting HuggingFace's own scan (bomlens:hf:scan:*).
                         safetensors/GGUF/ONNX weights are never downloaded: they
                         cannot execute code on load. A real network/disk cost
                         (bounded by AIBOM_VERIFY_MAX_FILES / AIBOM_VERIFY_MAX_BYTES,
                         default 5 files / 2 GiB each), so this is opt-in, unlike
                         the metadata-only file-security lookup.
  --byte-stable          Deterministic SBOM output
  --detection <how>      How a source scan finds dependencies: build, static or
                         auto (default). static reads the lock file and does not
                         build (no cdxgen image, a few seconds shorter; a
                         project without a complete lock file comes out short).
                         auto chooses static only when a package-lock.json,
                         npm-shrinkwrap.json, pnpm-lock.yaml, bun.lock or
                         gradle.lockfile covers the whole tree, and builds
                         otherwise. DETECTION=<how> in the environment does the same
  --build-tool <tool>    Which build tool a Java folder with both pom.xml and
                         build.gradle is read with: auto (default, Gradle), maven
                         or gradle. The choice is recorded on the SBOM as
                         bomlens:build-tool-choice. BOMLENS_BUILD_TOOL=<tool> in
                         the environment does the same
  --maven-args <args>    Extra Maven arguments for a Maven source scan, for example
                         "-Pprod -Dfoo=bar" (profiles, -pl/-am, -D properties,
                         -o, -U). Goals, settings and repository options are
                         refused. BOMLENS_MAVEN_ARGS=<args> in the environment
                         does the same
  --fail-on-conformance  Exit 2 if this scan's own conformance check report says
                         "fail" (exit 3 if no conformance check report was produced
                         for this scan). Not offered with --ui. See "Exit
                         codes" in the CLI reference.
  --fail-on <condition>  Exit 4 when this scan meets the condition (exit 5 when it
                         cannot be judged from what the scan produced). Repeat
                         the option for several conditions. Conditions:
                           vulnerability=<critical|high|medium|low>
                                        a finding at that severity or worse
                                        (turns the security report on)
                           malicious-package
                                        a component flagged as a known
                                        malicious package
                           license-conflict
                                        a component incompatible with the
                                        license given by --license
                           empty-result
                                        the scan found no component
                           incomplete-result[=unreliable]
                                        the result is partial or
                                        unreliable (=unreliable: only
                                        unreliable), as the completeness
                                        line of the summary states
                           license-coverage=<0-100>
                                        fewer than that percent of components
                                        declare a license (no default value)
                         Not offered with --ui or --diff. See "Exit codes" in
                         the CLI reference.
  --lang <en|ko>         Language for the human-facing reports: the risk report,
                         the conformance and AI-profile reports (.md/.html) and
                         the security report's HTML. Default en. The SBOM stays
                         English, except the reasons of an AI model or dataset
                         risk assessment, which follow this language. The JSON
                         reports, the security report's Markdown and the NOTICE
                         stay English. REPORT_LANG=<en|ko> in the environment
                         does the same.
  --conformance-profile <default|skt-submission|bsi-tr-03183-2>
                         Conformance check strictness. Default: default (90%
                         PURL coverage, pkg:generic only warns). skt-submission
                         requires 100% PURL coverage and fails on pkg:generic,
                         matching the SKT supplier submission review.
                         bsi-tr-03183-2 requires CycloneDX 1.6 or later, an SBOM
                         creator with an email or URL, a dependency graph that
                         reaches every component, and the BSI TR-03183-2 fields
                         of each component listed in the declaration file;
                         scanned components are reported, not required.
  --license-registry     Ask the package registry (deps.dev) for the licence of a
                         component that has none, and check a single
                         strong-copyleft or non-commercial licence against it,
                         replacing it when the registry says otherwise (the old
                         value is kept in bomlens:license:superseded). Off by
                         default; uses the network.
  --resolve-models       For a source scan: ask the Hugging Face hub about each
                         model the code references (the ones listed under "AI
                         used by the code") and add its licence, weight file
                         formats and digests, gated state and base models to
                         that entry. A model the hub answers an error for (a
                         private repository, or one that does not exist; set
                         HF_TOKEN to read a private one) is marked unreadable,
                         never guessed. Off by default; it uses the
                         network. The summary is not the model's own SBOM: make
                         that with --model <owner/name>.
  --model-sbom <file>    With --resolve-models: a CycloneDX file that a
                         --model scan wrote. The model it describes is linked to
                         the file with a CycloneDX BOM-Link, so a reader of the
                         source SBOM can find the full one. Repeat the option for
                         several files; each implies --resolve-models. A file
                         with no serial number or matching no referenced model is
                         reported and left out.
  --resolve-purl         --analyze only: ask each package repository whether the
                         identifiers in the submitted SBOM name packages that
                         exist, and add the answer to the conformance check report as
                         an advisory row. Off by default; it is the only part of
                         the check that uses the network. An identifier that
                         resolves to nothing is reported, never failed: a
                         package published only to an internal repository
                         answers the same way. PURL_RESOLVE_IGNORE skips
                         namespaces you know are internal.
  --analyze-cpe-index    --analyze only: also match the components of a BomLens-
                         generated SBOM that carry bomlens:purlSource=upstream-
                         map against the bundled CPE index, as a generating scan
                         does. Other components are not matched. Off by default.
  --sign                 cosign sign (requires COSIGN_KEY)
  --output-dir <dir>     Base directory for outputs (alias: -o; default: current
                         dir). Each scan lands in a <project>_<version>/ subfolder
                         under it, keeping the bundle together and out of the
                         source tree.
  --timestamp            Append _YYYYMMDD-HHMMSS to the run subfolder so repeat
                         scans of the same project/version are kept side by side
                         instead of overwritten. Folder name only; SBOM bytes are
                         unchanged (orthogonal to --byte-stable).
  --verbose              Print every processing line of the scan container (as
                         VERBOSE=true). Without it, a terminal shows the stages,
                         warnings, errors and the summary; the full log is kept
                         as <project>_<version>_scan.log in the output folder
  --ui                   Launch local web UI
  --mount <dir>          With --ui: expose an extra host directory to the web
                         UI as a read-only rootfs scan target (repeatable).
                         Lets the UI scan OS trees outside the launch folder,
                         e.g. --mount / to scan the running host OS.
  --help                 Show this help

Environment:
  FETCH_LICENSE          Resolve dependency licenses in source scans
                         (default: true; set false to skip and run faster).
                         Turned off for the scan, with a log line, when the
                         package registry does not answer within a few
                         seconds; lock file licenses are still read
  SECURITY_ENRICH        Enrich the security report with EPSS + CISA KEV
                         signals (default: true; set false for air-gapped)
  SBOM_TRIVY_CACHE       Host folder kept as Trivy's cache (database downloaded
                         once; default: the BomLens cache folder, 'trivy' under it,
                         about 1.5 GB; set it empty to download on every scan);
                         HTTP(S)_PROXY, NO_PROXY, TRIVY_*, EPSS_API and
                         KEV_URL are passed on to the containers by name
  SBOM_EXTRA_CA_CERTS    A CA bundle (PEM) to trust in the scan containers, for
                         a proxy that inspects TLS (re-signs HTTPS with its own
                         CA); mounted read-only and added to the system bundle,
                         Node.js and the Java trust store
  BOMLENS_GO_VULNDB      With --security, also match Go modules against the Go
                         vulnerability database snapshot in the image (default:
                         true; set false to skip). A snapshot older than
                         BOMLENS_GO_VULNDB_MAX_AGE_DAYS (default 7) days is
                         replaced for the scan by a download (3.6 MB) from
                         BOMLENS_GO_VULNDB_URL (default vuln.go.dev), unless
                         TRIVY_OFFLINE_SCAN or TRIVY_SKIP_DB_UPDATE is true
  SBOM_GO_VULNDB         A vulndb.zip from https://vuln.go.dev/vulndb.zip (or
                         that archive unpacked into a folder) on this host, read
                         in place of the image's snapshot and never replaced;
                         one older than the limit is flagged as out of date
  ENRICH_EOL             Flag components past their end-of-life from a bundled
                         endoflife.date snapshot (default: true; runs OFFLINE,
                         so it is air-gap safe; set false to skip)
  ENRICH_MALICIOUS       Flag components that are known-malicious packages from
                         a bundled OSV snapshot (default: true; runs OFFLINE,
                         so it is air-gap safe; set false to skip)
  STALENESS_ENRICH       Add deps.dev version currency (newest version, releases
                         behind, last-release date) per component (default: false;
                         opt-in, makes one network call per package — not for
                         air-gapped runs; set true to enable)
  ENRICH_HF_SECURITY     Read HuggingFace's own file-security scan results
                         (ClamAV + picklescan) for --model scans and record
                         them in the ML-BOM (default: true; metadata only, no
                         file download; set false to skip the lookup)
  AIBOM_DATASET_DEPTH    For --model: how many levels of a dataset's own
                         sources (source_datasets on its card) to read and judge
                         with it (default: 3; 0 reads only the datasets the
                         model card names, as before)
  AIBOM_DATASET_MAX_LOOKUPS
                         For --model: the most datasets one scan reads,
                         sources included (default: 40); the rest are recorded
                         by name as not read
  GIT_TOKEN              Token for cloning private --git repos
  HF_TOKEN               HuggingFace read token for --model; required for a
                         private or gated repo (e.g. reviewing a model before
                         you publish it). HUGGING_FACE_HUB_TOKEN also accepted
  COSIGN_KEY             Signing key for --sign
  CYCLONEDX_SPEC_VERSION Same as --spec-version: 1.6 (default) or 1.7
  SBOM_OUTPUT_FLAT       Set to 1 to write artifacts flat in the output base
                         (no per-run subfolder), matching the pre-isolation layout
  VERBOSE                Set to true for the same output as --verbose
  SBOM_PULL              missing (default): pull an absent image; check a
                         present one for a newer copy in the background,
                         bounded (only a moving tag such as :latest gets one).
                         always: block and re-pull every run. never: touch no
                         network; fail if the image is absent
  BOMLENS_SKIP_DISK_CHECK
                         Set to 1 to skip the free-disk check before an image
                         download (default: stop when the Docker engine has
                         less free than the image's size plus 2 GB)
  BOMLENS_MAVEN_USER_REPOSITORY
                         Set to false to leave your Maven local repository out
                         of source scans (default: <localRepository> in
                         ~/.m2/settings.xml, else ~/.m2/repository, read-only)
  BOMLENS_GRADLE_USER_CACHE
                         Set to false to leave your Gradle cache out of source
                         scans (default: ~/.gradle/caches, or the caches folder
                         of GRADLE_USER_HOME, and the wrapper distributions are
                         mounted read-only and read as Gradle's read-only
                         dependency cache)
  BOMLENS_JAVA_FINGERPRINT_DB
                         Path to a database of Java class fingerprints. Source,
                         root filesystem, binary and firmware scans then list
                         the libraries found in jar, war and ear files by their
                         classes, as candidates not used for vulnerability
                         matching (default: unset, not used)
  BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES
                         Set to 1 (or true, yes) to read the container stores
                         under a root filesystem, or under each root
                         filesystem in a firmware image (Docker, containerd,
                         Podman, kubelet pod volumes, LXC, LXD and others; the
                         image reference lists them) as part of it (default:
                         left out, with a warning; scan each image and combine
                         with --merge)
  SBOM_SCANNER_IMAGE     Override the scanner image
  CDXGEN_IMAGE_PREFIX    Where the cdxgen images come from (language and
                         all-in-one), everything before the image name (default
                         ghcr.io/cdxgen/); set it to a registry mirror's path
  CDXGEN_JAVA_IMAGE      The cdxgen image for a Java source scan, a full image
                         reference (a ghcr.io/cdxgen/ one follows
                         CDXGEN_IMAGE_PREFIX). Unset, the Gradle toolchain and
                         wrapper version pick the Java 8, 11, 17, 21, 24 or 25
                         image; with neither, cdxgen-temurin-java21
  SBOM_FIRMWARE_IMAGE    Override the firmware image
  SBOM_AIBOM_IMAGE       Override the AI SBOM (OWASP AIBOM Generator) image
  SBOM_DEEP_CVE_IMAGE    Override the deep-cve (grype) image
  SBOM_DEEP_LICENSE_IMAGE
                         Override the deep-license (scancode) image
                         Unset, these four follow SBOM_SCANNER_IMAGE: the same
                         registry path and tag (.../bomlens:1.13.2 gives
                         .../bomlens-firmware:1.13.2), when it is a BomLens
                         image with a registry path and a tag of 1.13.2 or
                         later or not a version
  SECURITY_NVD_VERIFY    With --deep-cve: true drops loose-version false positives
                         via live NVD lookups (needs NVD_API_KEY, network/minutes)
  NVD_API_KEY            NVD API key for SECURITY_NVD_VERIFY (passed by name only)
  SYFT_REGISTRY_AUTH_USERNAME
                         Image scan: private-registry credentials for an image
                         the Docker daemon does not have, with
                         SYFT_REGISTRY_AUTH_PASSWORD (or _TOKEN, _AUTHORITY);
                         passed by name only
  SCANOSS_API_URL        Vendored-OSS endpoint for --identify-vendored
                         (without it, SCANOSS_API_KEY and an installed match
                         database, the suspended public OSSKB API is
                         contacted; set a self-hosted SCANOSS engine)
  SCANOSS_API_KEY        Credential for SCANOSS_API_URL (if the endpoint needs one);
                         alone, it selects the SCANOSS commercial service
  BOMLENS_MATCH_ENGINE   With --identify-vendored: off never starts the local
                         match engine (leave unset for automatic). Any other
                         value is an error.
  BOMLENS_MATCH_ENGINE_IMAGE
                         With --install-match-db or the local engine: the
                         match engine image (default:
                         ghcr.io/sktelecom/bomlens-match-engine, the tag of this
                         version). SBOM_SCANNER_IMAGE sets the image that checks
                         the bundle; SBOM_PULL applies to both.
  API_URL                Upload server base URL (DT server, or TRUSCA base)
  API_KEY                Upload credential (DT: X-Api-Key; TRUSCA: Bearer token)
  UPLOAD_TARGET          dependency-track (default) | trusca
  TRUSCA_PROJECT_ID      Target TRUSCA project id (UUID, required for trusca)
  TRUSCA_REF             Ingest ref label (default: main)
  TRUSCA_RELEASE         Ingest release label (default: --version value)
  UI_PORT                With --ui: the port on this computer (default: 8080).
                         If it is busy, pick another: UI_PORT=8081 ./scripts/bomlens.sh --ui
  BOMLENS_UI_NO_BROWSER  With --ui (and bomlens-ui.bat): set to 1 (or true, yes)
                         to start the web UI without opening a browser
  EXTERNAL_LOOKUP        With --ui: enable the web UI's CVE/package lookup
                         against OSV.dev (default: true; set false for
                         air-gapped runs)
  BOMLENS_FETCH_ORIGINALS
                         With --ui: let the source match review download the
                         matched open source file (default: true; set false
                         for offline or restricted sites)

Architecture: source SBOM generation uses cdxgen's per-language images
(on-demand); this tool orchestrates + post-processes.
EOF
            exit 0 ;;
        *) log_error "Unknown option: $1 (see ./scripts/bomlens.sh --help for the options)"; exit 1 ;;
    esac
    shift
done

# The match database commands need no project, version or scan check.
if [ -n "$MATCH_DB_ACTION" ]; then
    match_db_main || exit $?
    exit 0
fi

# A saved default for the SBOM author, so it need not be typed on every scan.
# Read as data (one `sbom_author=<name>` line), never sourced. --sbom-author and
# the SBOM_AUTHOR variable win over it.
if [ -z "${SBOM_AUTHOR:-}" ]; then
    _bl_cfg="${BOMLENS_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/bomlens/config}"
    if [ -f "$_bl_cfg" ]; then
        _bl_val="$(sed -n 's/^[[:space:]]*sbom_author[[:space:]]*=[[:space:]]*//p' "$_bl_cfg" | head -n 1 | sed 's/[[:space:]]*$//')"
        case "$_bl_val" in
            \"*\") _bl_val="${_bl_val#\"}"; _bl_val="${_bl_val%\"}" ;;
            \'*\') _bl_val="${_bl_val#\'}"; _bl_val="${_bl_val%\'}" ;;
        esac
        if [ -n "$_bl_val" ]; then
            SBOM_AUTHOR="$_bl_val"
            echo "[INFO] SBOM author taken from $_bl_cfg (--sbom-author overrides it)"
        fi
    fi
    unset _bl_cfg _bl_val
fi

# ========================================================
# Docker checks
# ========================================================
# windows_path_too_long <path> <what>: under Git Bash, a path of 260 characters
# or more (the Windows MAX_PATH limit) cannot be used as a working folder or a
# mount source by docker.exe. Prints the cause and a way out, and returns 0 for
# such a path; returns 1 elsewhere and for a path that fits.
windows_path_too_long() {
    local p="$1" what="$2" win
    [ -n "$DOCKER_MSYS" ] || return 1
    win="$(hostpath "$p")"
    [ "${#win}" -ge 260 ] || return 1
    log_error "$what is ${#win} characters long: $win"
    echo "        Windows allows 259 characters in a path, so Docker cannot use it. This is not a Docker engine problem." >&2
    echo "        Move the project closer to the drive root (for example C:\\src\\app), or run from a shorter folder, and run again." >&2
    return 0
}

docker_check() {
    command -v docker &>/dev/null || { log_error "Docker is not installed, or not on PATH. BomLens needs a Docker engine (Docker Desktop, Rancher Desktop, Colima, or docker-ce)."; echo "  Install steps: https://sktelecom.github.io/bomlens/start/first-scan/#requirements"; exit 1; }
    # One `docker info` both checks the engine and says whether it is rootless
    # (handback_ids). Podman's own CLI has no SecurityOptions field, so a failed
    # template is followed by a plain check before the engine counts as down.
    local _sec _sec_rc=0
    _sec="$(docker info --format '{{json .SecurityOptions}}' 2>/dev/null)" || _sec_rc=$?
    if [ "$_sec_rc" -ne 0 ] && ! docker info >/dev/null 2>&1; then
        # Windows (Git Bash): a working folder of 260 characters or more makes
        # docker.exe fail before it reaches the engine, with the same outcome as
        # an engine that is not running. Tell the two apart.
        windows_path_too_long "$(pwd)" "the working folder" && exit 1
        log_error "Cannot reach the Docker engine. Start Docker Desktop or Rancher Desktop (or run 'colima start'), wait until it is ready, then retry. To check: docker info"; exit 1
    fi
    handback_ids "$_sec_rc" "$_sec"
}

# HANDBACK_UID/HANDBACK_GID: the owner the (root) containers give their files
# back to, sent as HOST_UID/HOST_GID. Under a rootless engine (Docker or Podman)
# the container's root is this user already, and a chown to our own uid from in
# there would give the files to a subordinate uid, so 0:0 is sent instead.
# Set once from docker_check's SecurityOptions answer (args: its exit code and
# output); when the engine cannot say, the calling user's ids are kept.
# HANDBACK_UID/HANDBACK_GID already set: an internal override, used by the
# rootless check workflow to send the ids a CLI without this check would. They
# reach `eval docker run` strings, so only digits are taken; anything else is
# replaced.
handback_ids() {
    if [[ "${HANDBACK_UID:-}" =~ ^[0-9]+$ ]] && [[ "${HANDBACK_GID:-}" =~ ^[0-9]+$ ]]; then
        return 0
    fi
    HANDBACK_UID="$(id -u)"; HANDBACK_GID="$(id -g)"
    [ "$HANDBACK_UID" != 0 ] || return 0
    if [ "${1:-1}" -eq 0 ]; then
        case "${2:-}" in *name=rootless*) HANDBACK_UID=0; HANDBACK_GID=0 ;; esac
    elif [ "$(docker info --format '{{.Host.Security.Rootless}}' 2>/dev/null || true)" = true ]; then
        HANDBACK_UID=0; HANDBACK_GID=0
    fi
    return 0
}

# A failure before post-processing could start (the image is missing or cannot
# be pulled) leaves what stage 1 wrote under a name no one reads as a finished
# SBOM, the same name a failed post-processing run uses.
park_unprocessed_sbom() {
    [ -n "${OUTPUT_HOST_DIR:-}" ] && [ -n "${OUTPUT_FILE:-}" ] || return 0
    [ -f "$OUTPUT_HOST_DIR/$OUTPUT_FILE" ] || return 0
    if mv -f "$OUTPUT_HOST_DIR/$OUTPUT_FILE" "$OUTPUT_HOST_DIR/${OUTPUT_FILE%_bom.json}_bom.unprocessed.json" 2>/dev/null; then
        log_warn "Post-processing did not run; the SBOM stage 1 wrote is kept as ${OUTPUT_FILE%_bom.json}_bom.unprocessed.json (no notice, security or conformance step ran on it)."
    fi
}

# `docker run` only auto-pulls an image that is entirely ABSENT locally; once a
# floating tag like `:latest` has been pulled once, it is reused forever even
# after the registry publishes a newer image. That is what broke a real demo:
# a stale cached bomlens:latest predated docker/lib/scan-figshare.py, and the
# scan failed with "python3: can't open file scan-figshare.py" until someone
# thought to `docker pull` by hand. ensure_image_fresh closes that gap for an
# image that IS already present, honoring SBOM_PULL (missing/always/never;
# see --help), without turning every run into a blocking network call — see
# _refresh_image_quietly for how the wait is bounded. Ported from
# electron/lib/container.mjs's refreshImageInBackground() (Node); this is the
# bash equivalent for the CLI path.
#
# $1: image ref (e.g. $POSTPROCESS_IMAGE, $RUN_IMAGE)
ensure_image_fresh() {
    local img="$1"
    case "$SBOM_PULL" in
        never)
            if ! docker image inspect "$img" >/dev/null 2>&1; then
                log_error "Image not found and SBOM_PULL=never (no network is touched): $img"
                echo "        Pull it once first, or unset SBOM_PULL to let this run pull it:" >&2
                echo "          docker pull $img" >&2
                park_unprocessed_sbom
                exit 1
            fi
            return 0
            ;;
        always)
            echo "[INFO] Pulling $img (SBOM_PULL=always)..."
            if ! docker pull "$img"; then
                log_error "Failed to pull $img. Check the image name, the network and the registry sign-in, then run again."
                park_unprocessed_sbom
                exit 1
            fi
            return 0
            ;;
    esac
    # missing (default): an absent image is left to `docker run`'s own implicit
    # pull, unchanged. Only a PRESENT image is worth refreshing.
    docker image inspect "$img" >/dev/null 2>&1 || return 0
    _refresh_image_quietly "$img"
}

# Stall-bounded, silent `docker pull` for an image already present locally. A
# real transfer keeps writing new lines to the log, which resets the idle
# clock; an offline host or a blocked registry produces no output at all and
# is killed once idle for _SBOM_PULL_STALL_SECS seconds. _SBOM_PULL_MAX_SECS
# is a last-resort cap against a connection that trickles just enough to never
# look stalled. Both are internal test knobs (not documented CLI/env surface).
# Failure here — offline, killed, whatever — is silently ignored: this check
# is a bonus freshness probe, not the scan's critical path, and the local
# image is used either way.
#
# $1: image ref
_refresh_image_quietly() {
    local img="$1" stall max log pid elapsed idle last size
    stall="${_SBOM_PULL_STALL_SECS:-12}"
    max="${_SBOM_PULL_MAX_SECS:-2700}"
    log="$(mktemp)" || return 0
    docker pull "$img" >"$log" 2>&1 &
    pid=$!
    elapsed=0; idle=0; last=0
    while kill -0 "$pid" 2>/dev/null; do
        sleep 1
        elapsed=$((elapsed + 1))
        size=$(wc -c <"$log" 2>/dev/null | tr -d ' ')
        [ -n "$size" ] || size=0
        if [ "$size" != "$last" ]; then
            idle=0; last=$size
        else
            idle=$((idle + 1))
        fi
        if [ "$idle" -ge "$stall" ] || [ "$elapsed" -ge "$max" ]; then
            kill "$pid" 2>/dev/null || true
            break
        fi
    done
    wait "$pid" 2>/dev/null || true
    rm -f "$log"
    return 0
}

# _image_has_grype <image>: whether grype is in that image. Read from its
# com.sktelecom.sbom.deep-cve-tools label (images from 1.13.3 on), otherwise
# by looking for grype in a throwaway container, one short container start.
# An image that is not here counts as without grype under SBOM_PULL=never.
_image_has_grype() {
    local label=""
    if ! label="$("${DOCKER_ENV[@]}" docker image inspect -f '{{index .Config.Labels "com.sktelecom.sbom.deep-cve-tools"}}' "$1" 2>/dev/null)"; then
        [ "$SBOM_PULL" = never ] && return 1
        label=""
    fi
    case "$label" in true) return 0 ;; false) return 1 ;; esac
    "${DOCKER_ENV[@]}" docker run --rm --entrypoint sh "$1" -c 'command -v grype' >/dev/null 2>&1
}

# _optin_image_ready <image>: true when an opt-in image (deep-cve,
# deep-license) is here or could be pulled now; the caller goes on without it
# otherwise. SBOM_PULL=never only looks; SBOM_PULL=always pulls it here, once
# (ensure_image_fresh then leaves it, see _optin_was_pulled), and uses the
# local copy when that pull fails. A first pull runs as an ordinary
# `docker pull`, with docker's own progress on the terminal and no time limit,
# since a large layer can download for minutes without a new line.
_OPTIN_PULLED=" "
_optin_image_ready() {
    if [ "$SBOM_PULL" != "always" ] && docker image inspect "$1" >/dev/null 2>&1; then
        return 0
    fi
    [ "$SBOM_PULL" = "never" ] && return 1
    echo "[INFO] Pulling $1..."
    if ! _pull_optin "$1"; then
        [ "$SBOM_PULL" = "always" ] && docker image inspect "$1" >/dev/null 2>&1 || return 1
        log_warn "Could not pull $1 (SBOM_PULL=always); using the copy already here."
    fi
    _OPTIN_PULLED="$_OPTIN_PULLED$1 "
}
_optin_was_pulled() {
    case "$_OPTIN_PULLED" in *" $1 "*) return 0 ;; esac
    return 1
}

# _pull_optin <image>: `docker pull`, its output shown as docker writes it.
# _SBOM_OPTIN_PULL_MAX_SECS, an internal test knob with no default, stops it
# after that many seconds in all.
_pull_optin() {
    local img="$1" max="${_SBOM_OPTIN_PULL_MAX_SECS:-}" pid elapsed=0 rc=0
    case "$max" in ''|*[!0-9]*) docker pull "$img"; return $? ;; esac
    docker pull "$img" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$elapsed" -ge "$max" ]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            log_warn "docker pull $img did not finish within ${max}s (_SBOM_OPTIN_PULL_MAX_SECS); stopped."
            return 1
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    wait "$pid" || rc=$?
    return "$rc"
}

# missing (default): docker run's implicit pull covers an absent image
# unchanged; when the image is already present, ensure_image_fresh quietly
# refreshes it (bounded, best-effort). always: unconditional blocking pull,
# fails loudly if it can't complete. never: never touches the network at all,
# fails loudly if the image is absent (same contract as scripts/bomlens-ui.bat).
# Declared here, before the first ensure_image_fresh caller below, so an
# unset SBOM_PULL is never read as empty by that call.
SBOM_PULL="${SBOM_PULL:-missing}"

# preflight_image_pull <image>: a first use downloads the image, which takes
# minutes and used to show nothing, because `docker run` pulls it with its
# output going to the stage log. Pull it here instead, with docker's own
# progress on the terminal. An image that is here, SBOM_PULL=never, or a pull
# that fails changes nothing: the scan's own `docker run` decides from there.
preflight_image_pull() {
    local img="$1"
    docker image inspect "$img" >/dev/null 2>&1 && return 0
    [ "$SBOM_PULL" = "never" ] && return 0
    echo "[INFO] First use of $img: downloading it now (a few minutes; progress below)."
    echo "[INFO] 처음 쓰는 이미지($img)를 내려받습니다. 몇 분 걸릴 수 있으며 진행 상황이 아래에 표시됩니다."
    _pull_optin "$img" || true
}

# preflight_disk_check <image>...: before the first download, say how much disk
# the images not here yet take and stop when the engine has less free than that
# plus 2 GB (disk_check_verdict, source-detect.sh). Free space that cannot be
# measured only warns. BOMLENS_SKIP_DISK_CHECK=1 skips the stop and the warning.
preflight_disk_check() {
    local img rc=0 need_gb free_gb line
    [ "$SBOM_PULL" = "never" ] && return 0
    for img in "$@"; do
        docker image inspect "$img" >/dev/null 2>&1 && continue
        image_size_note "$img"
    done
    disk_check_verdict "$@" || rc=$?
    need_gb="$(_mb_as_gb "${DISK_NEED_MB:-0}")"
    case "$rc" in
        1)
            free_gb="$(_mb_as_gb "$DISK_FREE_MB")"
            log_error "Not enough free disk space in the Docker engine: $free_gb GB free, but this scan downloads about $need_gb GB and needs 2 GB more to work in. Nothing was downloaded."
            log_error "Docker 엔진의 디스크 여유가 부족합니다: 여유 ${free_gb}GB, 이 스캔은 약 ${need_gb}GB를 내려받고 작업 공간 2GB가 더 필요합니다. 아무것도 내려받지 않았습니다."
            disk_cleanup_hint | while IFS= read -r line; do printf '%s\n' "$line" >&2; done
            log_error "To scan anyway, set BOMLENS_SKIP_DISK_CHECK=1. / 그래도 스캔하려면 BOMLENS_SKIP_DISK_CHECK=1 을 지정하세요."
            exit 1 ;;
        2)
            log_warn "Could not read the free disk space of the Docker engine; this scan downloads about $need_gb GB. Make sure there is room, or the download fails part way."
            log_warn "Docker 엔진의 디스크 여유를 읽지 못했습니다. 이 스캔은 약 ${need_gb}GB를 내려받으니 공간을 확인하세요. 모자라면 내려받는 도중 실패합니다." ;;
    esac
    return 0
}

# preflight_scan_paths <image> <input dir> <output dir>: stop before the scan
# when the container cannot see what it must read or write. A folder the
# container engine does not share with its VM (Colima shares only the home
# folder; Docker Desktop only the folders under File sharing) is mounted as an
# empty directory, and the scan used to run for minutes and fail at the very
# end with "SBOM not found". One short container checks both folders: the input
# lists something, and a marker file written to the output folder is there. A
# container that cannot be started, or an image that is not here, is not this
# check's to report; the scan's own docker run says so.
preflight_scan_paths() {
    local img="$1" in_dir="$2" out_dir="$3" marker seen entry="" _e
    docker image inspect "$img" >/dev/null 2>&1 || return 0
    marker=".bomlens-preflight-$$"
    : > "$out_dir/$marker" 2>/dev/null || return 0
    # One entry of the input folder to look for inside the container. A link
    # counts as present even when it dangles or points outside the mount (a
    # dotfile such as .clang-format -> ../tools/...), so the probe tests -L too.
    # Not the
    # folder this run writes into when that sits inside the input: the engine
    # creates the mount point of a folder it cannot see, and an unshared input
    # would then hold that one entry and look non-empty.
    while IFS= read -r _e; do
        [ -n "$_e" ] || continue
        case "$out_dir/" in "$in_dir/$_e/"*) continue ;; esac
        entry="$_e"; break
    done <<EOF_PREFLIGHT
$(ls -A "$in_dir" 2>/dev/null)
EOF_PREFLIGHT
    # -u 0:0, as stage 1 runs: the cdxgen all-in-one image's own user cannot
    # read a folder of mode 0700 that the scan itself reads as root.
    seen="$("${DOCKER_ENV[@]}" docker run --rm -u 0:0 --entrypoint sh \
        -v "$(hostpath "$in_dir")":/probe-in:ro \
        -v "$(hostpath "$out_dir")":/probe-out:ro \
        -e "BOMLENS_PROBE_ENTRY=$entry" \
        "$img" -c "[ -n \"\$BOMLENS_PROBE_ENTRY\" ] && { [ -e \"/probe-in/\$BOMLENS_PROBE_ENTRY\" ] || [ -L \"/probe-in/\$BOMLENS_PROBE_ENTRY\" ]; } && echo IN_OK; [ -e \"/probe-out/$marker\" ] && echo OUT_OK; echo DONE" 2>/dev/null)" || seen=""
    rm -f "$out_dir/$marker"
    # No DONE: the probe did not run (not a sharing problem).
    case "$seen" in *DONE*) ;; *) return 0 ;; esac
    if [ -n "$entry" ]; then
        case "$seen" in *IN_OK*) ;; *) scan_target_not_visible "$in_dir" "the folder to scan" "스캔할 폴더"; echo ""; exit 1 ;; esac
    fi
    case "$seen" in *OUT_OK*) ;; *) scan_target_not_visible "$out_dir" "the output folder" "결과를 저장할 폴더"; echo ""; exit 1 ;; esac
}
scan_target_not_visible() {  # <host dir> <english role> <korean role>
    log_error "SCAN_TARGET_NOT_VISIBLE: $2 is not visible inside the Docker container: $1"
    echo "        The Docker engine shares only some folders with its VM (Colima: your home folder;" >&2
    echo "        Docker Desktop: Settings > Resources > File sharing), so the container sees an empty folder." >&2
    echo "        Move the project and the output folder under your home folder, or share this location, then run again." >&2
    log_error "SCAN_TARGET_NOT_VISIBLE: $3가 Docker 컨테이너 안에서 보이지 않습니다: $1"
    echo "        Docker는 일부 폴더만 가상 머신과 공유합니다(Colima는 홈 폴더, Docker Desktop은 Settings > Resources > File sharing)." >&2
    echo "        프로젝트와 결과 폴더를 홈 폴더 아래로 옮기거나 이 위치를 공유한 뒤 다시 실행하세요." >&2
}

# SBOM_EXTRA_CA_CERTS: the CA bundle of a proxy that inspects TLS. Checked
# here, before any container starts, and bind-mounted read-only into each
# scan container at EXTRA_CA_TARGET (extra_ca_run). BOMLENS_EXTRA_CA_CERTS is that
# path inside the container: a value in this shell is not passed on.
unset BOMLENS_EXTRA_CA_CERTS
# extra_ca_mount prints the [ERROR] with its fix (>&2) before it fails.
EXTRA_CA_HOST="$(extra_ca_mount)" || exit 1
# The --mount value: --mount, not -v, because when the Docker engine's VM does
# not share the file's folder (Colima, Rancher Desktop) docker run stops with
# "bind source path does not exist" instead of mounting an empty folder.
extra_ca_mount_arg() {
    printf 'type=bind,source=%s,target=%s,readonly' "$(hostpath "$EXTRA_CA_HOST")" "$EXTRA_CA_TARGET"
}
# The mount and BOMLENS_EXTRA_CA_CERTS, quoted for the eval'd docker commands
# of stage 1 and stage 2. A stage 1 that already printed the TLS hint tells
# stage 2 (_BOMLENS_TLS_HINT_SHOWN), so a run prints it once.
extra_ca_run() {
    [ -z "$TLS_TRUST_HINT_SHOWN" ] || printf ' -e _BOMLENS_TLS_HINT_SHOWN=1'
    [ -n "$EXTRA_CA_HOST" ] || return 0
    printf ' --mount %q -e BOMLENS_EXTRA_CA_CERTS=%s' "$(extra_ca_mount_arg)" "$EXTRA_CA_TARGET"
}

# The user's own Gradle folders, read-only, for source scans: the dependency
# cache (the folder that holds modules-2, $GRADLE_USER_HOME/caches or else
# ~/.gradle/caches) at /bomlens-user-cache/gradle, and the wrapper's
# distributions beside it (wrapper/dists) at /bomlens-user-cache/gradle-wrapper.
# Only folders that exist, and none with BOMLENS_GRADLE_USER_CACHE=false.
# Printed as "<host folder>|<container folder>" lines; build-prep.sh reads them
# for a Gradle build only. Nothing in them is read here.
gradle_user_cache_dirs() {
    case "${BOMLENS_GRADLE_USER_CACHE:-}" in false|0) return 0 ;; esac
    local home="${GRADLE_USER_HOME:-$HOME/.gradle}"
    [ -d "$home" ] || return 0
    home="$(cd "$home" && pwd)" || return 0
    if [ -d "$home/caches/modules-2" ]; then printf '%s|%s\n' "$home/caches" /bomlens-user-cache/gradle; fi
    if [ -d "$home/wrapper/dists" ]; then printf '%s|%s\n' "$home/wrapper/dists" /bomlens-user-cache/gradle-wrapper; fi
    return 0
}

# The value is checked before anything that needs Docker.
if [ -n "${BOMLENS_MAVEN_ARGS:-}" ]; then
    _mva_why="$(maven_args_problem "$BOMLENS_MAVEN_ARGS")"
    if [ -n "$_mva_why" ]; then
        log_error "--maven-args (BOMLENS_MAVEN_ARGS) was not accepted: $_mva_why."
        log_error "  Give profiles and properties only, for example --maven-args \"-Pprod -Dfoo=bar\"."
        exit 1
    fi
fi

# ========================================================
# Web UI mode
# ========================================================
if [ "$UI_MODE" = "true" ]; then
    [ -z "$VEX_FILE" ] || { log_error "--vex is not offered with --ui (import a VEX from the Vulnerabilities screen instead)."; exit 1; }
    [ -z "$AI_DECLARE_FILE" ] || { log_error "--ai-declare is not offered with --ui (fill the declaration on the Models & datasets screen instead)."; exit 1; }
    [ -z "$BINARY_KB_PATH" ] || { log_error "--binary-kb is not offered with --ui (it applies to one firmware, root filesystem or binary scan)."; exit 1; }
    [ -z "$COMPONENT_VERSIONS_FILE" ] || { log_error "--component-versions is not offered with --ui (it applies to one firmware, root filesystem or binary scan)."; exit 1; }
    [ "${#COMPONENTS_FILES[@]}" -eq 0 ] || { log_error "--components is not offered with --ui (put sbom-declared.cdx.json at the root of the folder to scan instead)."; exit 1; }
    [ "${#MODEL_SBOM_FILES[@]}" -eq 0 ] || { log_error "--model-sbom is not offered with --ui (it links one source scan to model SBOM files on this machine)."; exit 1; }
    [ "$NO_COMPONENTS" = "false" ] || { log_error "--no-components is not offered with --ui (it applies to one source scan)."; exit 1; }
    [ "${#FAIL_ON[@]}" -eq 0 ] || { log_error "--fail-on is not offered with --ui (it exits on one scan's result; the UI runs many)."; exit 1; }
    [ -z "$PROJECT_PURL$PROJECT_FIRST_PARTY" ] || { log_error "--purl, --first-party and --first-party-hash are not offered with --ui (they name the product of one scan; the UI runs many)."; exit 1; }
    [ "$FAIL_ON_CONFORMANCE" = "true" ] && { log_error "--fail-on-conformance is not offered with --ui (it exits on one scan's result; the UI runs many)."; exit 1; }
    docker_check
    # The web UI owns per-run subfolders itself (server.py creates them under the
    # results folder). The current folder is what the UI scans (/src); results go
    # to --output-dir, by default ~/sbom-output, so a scan of the current folder
    # never picks up its own results.
    # UI_BASE is resolved with pwd -P, the same as the CLI's own guard-state key
    # (below): a "current-dir" scan of a symlinked path must hash to the same key
    # a CLI scan of that path would, so a scan interrupted from one side is still
    # found and cleaned up by a rescan from the other.
    UI_BASE="$(pwd -P)"
    # Started from a clone of BomLens itself, or from the folder the release
    # archive was extracted to (scripts/, docker/lib/ and the example, no
    # docker/web/), the folder the UI scans is BomLens's own files. Said once;
    # the UI starts all the same.
    UI_SELF_EN="" UI_SELF_KO=""
    if [ -f "$UI_BASE/scripts/bomlens.sh" ] && [ -f "$UI_BASE/docker/web/server.py" ]; then
        UI_SELF_EN="the BomLens repository" UI_SELF_KO="BomLens 저장소"
    elif [ -f "$UI_BASE/scripts/bomlens.sh" ] && [ -f "$UI_BASE/docker/lib/source-detect.sh" ] && [ -f "$UI_BASE/examples/nodejs/package.json" ]; then
        UI_SELF_EN="the extracted BomLens release archive" UI_SELF_KO="BomLens 릴리스 압축본을 푼 폴더"
    fi
    if [ -n "$UI_SELF_EN" ]; then
        echo "[INFO] The current folder is $UI_SELF_EN. To scan your project, run this command from the project folder, or add --mount <folder>."
        echo "[INFO] 현재 폴더는 ${UI_SELF_KO}입니다. 프로젝트를 스캔하려면 프로젝트 폴더에서 이 명령을 실행하거나 --mount <폴더>를 추가하세요."
    fi
    UI_OUT_DEFAULT="${HOME:-$UI_BASE}/sbom-output"
    UI_OUT_FRESH="false"
    [ -d "${OUTPUT_BASE:-$UI_OUT_DEFAULT}" ] || UI_OUT_FRESH="true"
    # mkdir -p first: an --output-dir that does not exist yet previously relied on
    # docker's own bind-mount auto-create, which cd here would otherwise break.
    mkdir -p "${OUTPUT_BASE:-$UI_OUT_DEFAULT}" || { log_error "cannot create output dir: ${OUTPUT_BASE:-$UI_OUT_DEFAULT}"; exit 1; }
    UI_OUT="$(cd "${OUTPUT_BASE:-$UI_OUT_DEFAULT}" && pwd -P)"
    # Earlier versions kept the results in the current folder. Say once, the first
    # time the results folder is created, that they now go elsewhere.
    if [ "$UI_OUT_FRESH" = "true" ] && [ "$UI_OUT" != "$UI_BASE" ]; then
        for _old in "$UI_BASE"/*/*_bom.json; do
            if [ -f "$_old" ]; then
                echo "[INFO] Results are now saved in $UI_OUT (change it with --output-dir). Results from earlier runs stay in $UI_BASE."
            fi
            break
        done
    fi
    # Extra --mount dirs become read-only rootfs scan targets under
    # /scan-targets/<name>. SBOM_UI_SCAN_ROOTS carries "<container>|<host>"
    # lines so server.py can allow-list them and the UI can label them by
    # their host path ('|' cannot appear in the container path we build, and
    # is illegal in Windows host paths). Read-only keeps a mounted live OS
    # (e.g. --mount /) safe, and outputs still land only in /host-output.
    MOUNT_FLAGS=(); SCAN_ROOTS=""; SEEN_NAMES=" "
    for m in "${UI_MOUNTS[@]}"; do
        [ -d "$m" ] || { log_error "--mount path is not a directory: $m"; exit 1; }
        abs="$(cd "$m" && pwd -P)"
        name="$(printf '%s' "$(basename "$abs")" | tr -c 'A-Za-z0-9._-' '-')"
        case "$name" in ''|-|.|..) name="root" ;; esac
        n=2; uniq="$name"
        while case "$SEEN_NAMES" in *" $uniq "*) true ;; *) false ;; esac; do
            uniq="$name-$n"; n=$((n+1))
        done
        SEEN_NAMES="$SEEN_NAMES$uniq "
        MOUNT_FLAGS+=(-v "$(hostpath "$abs"):/scan-targets/$uniq:ro")
        SCAN_ROOTS="$SCAN_ROOTS/scan-targets/$uniq|$(hostpath "$abs")"$'\n'
    done
    # The user's Maven and Gradle settings, read-only and only the files that
    # exist, at the same /bomlens-settings paths the CLI scan uses. The cdxgen
    # sibling container inherits them through --volumes-from. Contents are never read here.
    for _mf in settings.xml settings-security.xml; do
        [ -f "$HOME/.m2/$_mf" ] && MOUNT_FLAGS+=(-v "$(hostpath "$HOME/.m2/$_mf"):/bomlens-settings/m2/$_mf:ro")
    done
    # The user's Maven local repository, read-only, as for the CLI scan.
    _mur="$(maven_user_repository)"
    [ -z "$_mur" ] || MOUNT_FLAGS+=(-v "$(hostpath "$_mur"):$MAVEN_USER_REPOSITORY_TARGET:ro")
    for _gf in gradle.properties init.gradle init.gradle.kts; do
        [ -f "$HOME/.gradle/$_gf" ] && MOUNT_FLAGS+=(-v "$(hostpath "$HOME/.gradle/$_gf"):/bomlens-settings/gradle/$_gf:ro")
    done
    [ -d "$HOME/.gradle/init.d" ] && MOUNT_FLAGS+=(-v "$(hostpath "$HOME/.gradle/init.d"):/bomlens-settings/gradle/init.d:ro")
    # The user's Gradle cache and wrapper distributions, read-only, for the
    # cdxgen sibling container the same way.
    while IFS='|' read -r _gu_host _gu_target; do
        if [ -n "$_gu_host" ]; then MOUNT_FLAGS+=(-v "$(hostpath "$_gu_host"):$_gu_target:ro"); fi
    done < <(gradle_user_cache_dirs)
    # The address is printed only when the port is free: a busy port used to show
    # the address first and then Docker's raw "port is already allocated".
    case "$UI_PORT" in
        ''|*[!0-9]*) log_error "UI_PORT must be a port number (1 to 65535), got '$UI_PORT'."; exit 1 ;;
    esac
    if [ "$UI_PORT" -lt 1 ] || [ "$UI_PORT" -gt 65535 ]; then
        log_error "UI_PORT must be a port number (1 to 65535), got '$UI_PORT'."; exit 1
    fi
    if (exec 3<>"/dev/tcp/127.0.0.1/$UI_PORT") 2>/dev/null; then
        log_error "Port $UI_PORT is already in use on this computer, so the web UI cannot start there."
        echo "        Use another port, for example: UI_PORT=$((UI_PORT + 1)) ./scripts/bomlens.sh --ui" >&2
        exit 1
    fi
    echo "=========================================="
    echo "  BomLens Web UI — http://localhost:${UI_PORT}  (Ctrl+C to stop)"
    echo "=========================================="
    # Open the browser once the server answers (the first start can take about a
    # minute while the image is extracted). Without curl or wget, fall back to a
    # fixed short wait. After 120 s with no answer the browser is left alone.
    # When the server answered, "ready" is written to UI_READY_FILE: a container
    # that ends with a stop signal after that was stopped, not a failed start.
    # BOMLENS_UI_NO_BROWSER=1 leaves the browser closed (the check still runs).
    # UI_CID_FILE is docker run's --cidfile, for stopping the container when
    # this launcher is stopped.
    UI_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bomlens-ui.XXXXXX" 2>/dev/null)" || UI_TMP_DIR=""
    UI_READY_FILE="" UI_CID_FILE=""
    [ -z "$UI_TMP_DIR" ] || { UI_READY_FILE="$UI_TMP_DIR/ready"; UI_CID_FILE="$UI_TMP_DIR/cid"; }
    UI_POLL_PID=""
    trap 'if [ -n "$UI_POLL_PID" ]; then kill "$UI_POLL_PID" 2>/dev/null || true; fi; if [ -n "$UI_TMP_DIR" ]; then rm -rf -- "$UI_TMP_DIR"; fi' EXIT
    (
        UI_URL="http://localhost:${UI_PORT}"
        ui_open() {
            case "$(printf %s "${BOMLENS_UI_NO_BROWSER:-}" | tr "[:upper:]" "[:lower:]")" in 1|true|yes) return 0 ;; esac
            (command -v open >/dev/null 2>&1 && open "$UI_URL") \
                || (command -v xdg-open >/dev/null 2>&1 && xdg-open "$UI_URL")
        }
        ui_ready() {
            if command -v curl >/dev/null 2>&1; then curl -fs -o /dev/null --max-time 2 "$UI_URL"
            else wget -q -O /dev/null -T 2 "$UI_URL"; fi
        }
        if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
            sleep 2; ui_open; exit 0
        fi
        n=0
        until ui_ready; do
            n=$((n+1))
            if [ "$n" -ge 120 ]; then
                echo "  The web UI is still starting. Open $UI_URL in your browser when it is ready."
                exit 0
            fi
            sleep 1
        done
        [ -z "$UI_READY_FILE" ] || echo ready > "$UI_READY_FILE"
        ui_open
    ) 2>/dev/null &
    UI_POLL_PID=$!
    # -it only when attached to a terminal: docker refuses -t without one
    # (CI, pipes), and Ctrl+C passthrough is moot there anyway.
    TTY_FLAGS=()
    if [ -t 0 ] && [ -t 1 ]; then TTY_FLAGS=(-it); fi
    # Let the UI container inherit a HuggingFace credential so AI-model scans can
    # reach private/gated repos. The UI never asks for it: the server has no place
    # to keep a secret, so it comes from the environment that launched the tool.
    HF_FLAGS=()
    if [ -n "$HF_TOKEN" ]; then HF_FLAGS=(-e HF_TOKEN); fi
    # The web UI starts each source scan's cdxgen container with --volumes-from this
    # one, so the package caches the CLI mounts into stage 1 are mounted here, at the
    # same places, for the UI's scans to find. The UI itself never reads them.
    UI_CACHE_FLAGS=()
    mkdir -p "$BOMLENS_CACHE_DIR/m2/repository" 2>/dev/null \
        && UI_CACHE_FLAGS+=(-v "$(hostpath "$BOMLENS_CACHE_DIR/m2"):/tmp/sbomhome/.m2")
    mkdir -p "$BOMLENS_CACHE_DIR/gradle" 2>/dev/null \
        && UI_CACHE_FLAGS+=(-v "$(hostpath "$BOMLENS_CACHE_DIR/gradle"):/root/.gradle")
    for _cm in "${PKG_CACHE_PAIRS[@]}"; do
        mkdir -p "$BOMLENS_CACHE_DIR/${_cm%%:*}" 2>/dev/null \
            && UI_CACHE_FLAGS+=(-v "$(hostpath "$BOMLENS_CACHE_DIR/${_cm%%:*}"):${_cm#*:}")
    done
    # Go toolchain and module proxy settings for Go dependency resolution. A
    # name-only -e is skipped by docker when the variable is unset.
    GO_ENV_FLAGS=(-e GOTOOLCHAIN -e GOPROXY -e GOSUMDB)
    # Source-scan options for build-prep.sh; the UI container's entrypoint passes
    # them on to the cdxgen container.
    read -ra PREP_ENV_FLAGS <<< "$(build_prep_env_args) $(stage2_network_env_args)"
    # The Trivy cache folder (SBOM_TRIVY_CACHE) for the UI's security scans too.
    TRIVY_CACHE_FLAGS=()
    while IFS= read -r _l; do TRIVY_CACHE_FLAGS+=("$_l"); done < <(trivy_cache_args)
    [ "${#TRIVY_CACHE_FLAGS[@]}" -eq 4 ] && TRIVY_CACHE_FLAGS[1]="$(hostpath "${TRIVY_CACHE_FLAGS[1]%:/trivy-cache}"):/trivy-cache"
    # Name-only, same reason: a host override of the scan-cancel grace period
    # must reach server.py inside the UI container (it reads the env var
    # itself; a host-side default here would never be seen there).
    CANCEL_ENV_FLAGS=(-e BOMLENS_CANCEL_GRACE -e BOMLENS_GUARD_RESTORE_WAIT)
    # Name-only: server.py reads it before it fetches a matched original file.
    ORIGIN_ENV_FLAGS=(-e BOMLENS_FETCH_ORIGINALS)
    # The match service's address and key, by name only so the key stays off the
    # command line; docker skips one that is unset.
    ORIGIN_ENV_FLAGS+=(-e SCANOSS_API_URL -e SCANOSS_API_KEY)
    # The local match engine for scans with vendored identification: off, or the engine image.
    ORIGIN_ENV_FLAGS+=(-e BOMLENS_MATCH_ENGINE -e BOMLENS_MATCH_ENGINE_IMAGE)
    # The web UI's source scans pull the cdxgen images from the same mirror,
    # and follow SBOM_PULL when a Java rerun needs another image.
    CDXGEN_ENV_FLAGS=(-e CDXGEN_IMAGE_PREFIX -e CDXGEN_JAVA_IMAGE -e SBOM_PULL -e BOMLENS_OS_LICENSES -e BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES)
    # /bomlens-state: the same host-persistent guard-state directory
    # the CLI path uses, so a directory scan launched through --ui can also
    # recover a source tree a prior, too-hard-killed scan left dirty. entrypoint.sh
    # inside this container reads SOURCE_ROOT_HOST (set below) and carries this
    # mount to the cdxgen sibling itself via --volumes-from.
    UI_GUARD_FLAGS=()
    # Resolved like UI_BASE (pwd -P), so the web UI can tell when the state
    # folder lies inside the scan base and cover it for the build container.
    if mkdir -p "$GUARD_STATE_DIR" 2>/dev/null; then
        _gsd_real="$(cd "$GUARD_STATE_DIR" 2>/dev/null && pwd -P)" && [ -n "$_gsd_real" ] && GUARD_STATE_DIR="$_gsd_real"
        UI_GUARD_FLAGS=(-v "$(hostpath "$GUARD_STATE_DIR")":/bomlens-state)
        # Made here, by this user, so a command-line run can add its records
        # to the folder the web UI keeps them in (record_run_mode).
        mkdir -p "$GUARD_STATE_DIR/run-records" 2>/dev/null || true
    fi
    # The images the web UI launches as sibling containers, resolved here the
    # same way as for a CLI scan, so they follow SBOM_SCANNER_IMAGE there too.
    UI_IMAGE_FLAGS=(-e SBOM_SCANNER_IMAGE="$POSTPROCESS_IMAGE" -e SBOM_FIRMWARE_IMAGE="$FIRMWARE_IMAGE"
                    -e SBOM_AIBOM_IMAGE="$AIBOM_IMAGE" -e SBOM_DEEP_CVE_IMAGE="$DEEP_CVE_IMAGE")
    # The Android SDK image recipe in this checkout, by its host path: the UI
    # shows the same local build command a CLI scan prints (it only displays it).
    UI_ANDROID_FLAGS=()
    [ ! -f "$REPO_DIR/docker/android/Dockerfile" ] || UI_ANDROID_FLAGS=(-e "BOMLENS_ANDROID_HOST_BUILD_DIR=$REPO_DIR/docker/android")
    # SBOM_EXTRA_CA_CERTS: the UI container trusts it, and the containers it
    # starts see the same file through --volumes-from.
    UI_CA_FLAGS=()
    [ -z "$EXTRA_CA_HOST" ] || UI_CA_FLAGS=(--mount "$(extra_ca_mount_arg)" -e "BOMLENS_EXTRA_CA_CERTS=$EXTRA_CA_TARGET")
    # SCANOSS_VERSION_INDEX: the line index the releases of matched files are looked up in.
    UI_INDEX_FLAGS=()
    if [ -n "${SCANOSS_VERSION_INDEX:-}" ]; then
        [ -f "$SCANOSS_VERSION_INDEX" ] || { log_error "SCANOSS_VERSION_INDEX: file not found: $SCANOSS_VERSION_INDEX"; exit 1; }
        _idx="$(cd "$(dirname "$SCANOSS_VERSION_INDEX")" && pwd)/$(basename "$SCANOSS_VERSION_INDEX")"
        UI_INDEX_FLAGS=(-v "$(hostpath "$_idx"):/vendored-in/versions.sqlite3:ro" -e SCANOSS_VERSION_INDEX=/vendored-in/versions.sqlite3)
    fi
    ensure_image_fresh "$POSTPROCESS_IMAGE"
    # docker run runs in the background with this terminal as its input (-it
    # keeps working), and this shell waits for it. A shell waiting on a
    # foreground command runs no trap until the command ends, so a TERM or HUP
    # sent to this launcher would end it and leave the UI running. Here the
    # trap stops the container (docker stop by --cidfile, as a user's docker
    # stop does) and the wait below sees docker run end. Ctrl+C reaches docker
    # run from the terminal, which passes it on to the container (with -it, as
    # a key press); the INT trap only keeps this shell waiting.
    UI_CID_FLAGS=()
    [ -z "$UI_CID_FILE" ] || UI_CID_FLAGS=(--cidfile "$(hostpath "$UI_CID_FILE")")
    UI_DOCKER_PID="" UI_SIGNALED=""
    ui_stop_on_signal() {
        UI_SIGNALED="$1"
        [ -z "$UI_DOCKER_PID" ] || kill -TERM "$UI_DOCKER_PID" 2>/dev/null || true
        if [ -n "$UI_CID_FILE" ] && [ -s "$UI_CID_FILE" ]; then
            "${DOCKER_ENV[@]}" docker stop "$(cat "$UI_CID_FILE")" >/dev/null 2>&1 || true
        fi
    }
    trap ':' INT
    trap 'ui_stop_on_signal TERM' TERM
    trap 'ui_stop_on_signal HUP' HUP
    # A background command starts with INT and QUIT ignored. The subshell
    # resets them (bash 3.2 keeps the ignore, but the docker CLI clears it
    # itself), so docker run gets Ctrl+C as in the foreground.
    ( trap - INT QUIT; exec "${DOCKER_ENV[@]}" docker run --rm "${TTY_FLAGS[@]}" "${UI_CID_FLAGS[@]}" -p "${UI_BIND_ADDRESS}:${UI_PORT}:8080" \
        -v "$(hostpath "$UI_BASE")":/src -v "$(hostpath "$UI_OUT")":/host-output \
        "${MOUNT_FLAGS[@]}" "${HF_FLAGS[@]}" "${GO_ENV_FLAGS[@]}" "${PREP_ENV_FLAGS[@]}" "${CANCEL_ENV_FLAGS[@]}" "${ORIGIN_ENV_FLAGS[@]}" "${TRIVY_CACHE_FLAGS[@]}" "${UI_CACHE_FLAGS[@]}" "${CDXGEN_ENV_FLAGS[@]}" \
        "${UI_GUARD_FLAGS[@]}" "${UI_IMAGE_FLAGS[@]}" "${UI_CA_FLAGS[@]}" "${UI_ANDROID_FLAGS[@]}" "${UI_INDEX_FLAGS[@]}" \
        -v /var/run/docker.sock:/var/run/docker.sock \
        -e MODE=UI -e UI_PORT=8080 -e BOMLENS_HOST_UI_PORT="$UI_PORT" -e SBOM_UI_HOST_DIR="$(hostpath "$UI_BASE")" -e SBOM_UI_OUTPUT_HOST_DIR="$(hostpath "$UI_OUT")" \
        -e SBOM_UI_SCAN_ROOTS="$SCAN_ROOTS" -e EXTERNAL_LOOKUP="$EXTERNAL_LOOKUP" \
        "$POSTPROCESS_IMAGE" ) <&0 &
    UI_DOCKER_PID=$!
    # wait returns early when a trapped signal arrives, with docker run still
    # running: wait again until it has ended, and keep its exit code.
    while :; do
        UI_RC=0
        wait "$UI_DOCKER_PID" 2>/dev/null || UI_RC=$?
        kill -0 "$UI_DOCKER_PID" 2>/dev/null || break
    done
    # A trap can collect the exit status while wait is interrupted; bash
    # keeps it for this pid, so one more wait reads the real code.
    UI_RC=0
    wait "$UI_DOCKER_PID" 2>/dev/null || UI_RC=$?
    trap - INT TERM HUP
    if [ -n "$UI_SIGNALED" ]; then
        # After a hangup the terminal, or the reader of a pipe, may be gone:
        # the write must not end the launcher with a different code.
        trap '' PIPE
        echo "BomLens has stopped." 2>/dev/null || true
        if [ "$UI_SIGNALED" = "HUP" ]; then exit 129; fi
        exit 143
    fi
    UI_WAS_READY="false"
    if [ -n "$UI_READY_FILE" ] && [ -s "$UI_READY_FILE" ]; then UI_WAS_READY="true"; fi
    # 130 is Ctrl+C, 143 is SIGTERM and 137 is the SIGKILL docker stop sends
    # when the server does not end on SIGTERM. After the UI answered, each of
    # these is a normal stop. Ctrl+C before that ends the start. Bash and
    # bomlens-ui.bat decide the same way.
    case "$UI_RC" in
        0) echo "BomLens has stopped."; exit 0 ;;
        130|137|143)
            if [ "$UI_WAS_READY" = "true" ]; then echo "BomLens has stopped."; exit 0; fi ;;
    esac
    if [ "$UI_RC" -eq 130 ]; then
        echo "BomLens UI start was interrupted." >&2
        exit 130
    fi
    log_error "The UI container did not start correctly (exit code: $UI_RC)."
    exit "$UI_RC"
fi
[ "${#UI_MOUNTS[@]}" -eq 0 ] || { log_error "--mount requires --ui."; exit 1; }

# ========================================================
# Model drift/diff mode — reads two already-generated SBOMs and writes a
# comparison report. No --project/--version and no scan target: there is
# nothing to generate here, so this runs and exits before the requirement
# check below (the same shape UI mode takes above).
# ========================================================
if [ -n "$DIFF_OLD" ]; then
    [ "${#FAIL_ON[@]}" -eq 0 ] || { log_error "--fail-on cannot be combined with --diff (a diff judges no scan)."; exit 1; }
    [ -z "$PROJECT_PURL$PROJECT_FIRST_PARTY" ] || { log_error "--purl, --first-party and --first-party-hash cannot be combined with --diff (a diff writes no product root)."; exit 1; }
    [ -z "$VEX_FILE" ] || { log_error "--vex cannot be combined with --diff (a diff writes no SBOM to attach statements to)."; exit 1; }
    [ -z "$AI_DECLARE_FILE" ] || { log_error "--ai-declare cannot be combined with --diff (a diff writes no AI document to declare into)."; exit 1; }
    [ -z "$BINARY_KB_PATH" ] || { log_error "--binary-kb cannot be combined with --diff (a diff writes no SBOM to read a base into)."; exit 1; }
    [ -z "$COMPONENT_VERSIONS_FILE" ] || { log_error "--component-versions cannot be combined with --diff (a diff writes no SBOM to add versions to)."; exit 1; }
    [ "${#COMPONENTS_FILES[@]}" -eq 0 ] || { log_error "--components cannot be combined with --diff (a diff writes no SBOM to add components to)."; exit 1; }
    [ "${#MODEL_SBOM_FILES[@]}" -eq 0 ] || { log_error "--model-sbom cannot be combined with --diff (a diff writes no SBOM to link models in)."; exit 1; }
    [ "$NO_COMPONENTS" = "false" ] || { log_error "--no-components cannot be combined with --diff (a diff reads no source tree)."; exit 1; }
    docker_check
    [ -f "$DIFF_OLD" ] || { log_error "--diff: old SBOM not found: $DIFF_OLD"; exit 1; }
    [ -f "$DIFF_NEW" ] || { log_error "--diff: new SBOM not found: $DIFF_NEW"; exit 1; }
    DIFF_OLD_DIR="$(cd "$(dirname "$DIFF_OLD")" && pwd)"; DIFF_OLD_FN="$(basename "$DIFF_OLD")"
    DIFF_NEW_DIR="$(cd "$(dirname "$DIFF_NEW")" && pwd)"; DIFF_NEW_FN="$(basename "$DIFF_NEW")"
    DIFF_OUT_DIR="${OUTPUT_BASE:-$(pwd)}"
    mkdir -p "$DIFF_OUT_DIR"
    # The report is named after the NEWER file, not --project/--version (there
    # is none here): "<name>_bom.json" -> "<name>_model-diff.json", so a scan
    # bundle's own naming carries over without inventing a second identity for
    # the same artifact.
    DIFF_REPORT_NAME="${DIFF_NEW_FN%.json}"
    DIFF_REPORT_NAME="${DIFF_REPORT_NAME%_bom}_model-diff.json"
    ensure_image_fresh "$POSTPROCESS_IMAGE"
    "${DOCKER_ENV[@]}" docker run --rm \
        -v "$(hostpath "$DIFF_OLD_DIR/$DIFF_OLD_FN")":/diff/old.json:ro \
        -v "$(hostpath "$DIFF_NEW_DIR/$DIFF_NEW_FN")":/diff/new.json:ro \
        -v "$(hostpath "$DIFF_OUT_DIR")":/host-output \
        -e MODE=DIFF -e DIFF_OLD=/diff/old.json -e DIFF_NEW=/diff/new.json \
        -e DIFF_OUT_NAME="$DIFF_REPORT_NAME" \
        "$POSTPROCESS_IMAGE"
    RC=$?
    # diff-ai-model.py already reported its own reason on a real failure (bad
    # file, unreadable JSON, nothing to compare); only an exit-0-but-no-file
    # result means the /host-output mount itself did not reach the host.
    if [ "$RC" -eq 0 ] && [ ! -f "$DIFF_OUT_DIR/$DIFF_REPORT_NAME" ]; then
        log_error "diff report not found on host: $DIFF_OUT_DIR/$DIFF_REPORT_NAME"
        echo "  The container ran but no artifact reached this folder." >&2
        echo "  Likely cause: this folder is outside Docker Desktop file sharing" >&2
        echo "  (or Colima's home-only mount — /tmp is not shared to the VM)." >&2
        echo "  Run from a shared path (e.g. under your home directory) and retry." >&2
        exit 1
    fi
    [ "$RC" -eq 0 ] && echo "[INFO] Model diff report: $DIFF_OUT_DIR/$DIFF_REPORT_NAME"
    exit "$RC"
fi

# ========================================================
# Validate
# ========================================================
[ -n "$PROJECT_NAME" ] && [ -n "$PROJECT_VERSION" ] || { log_error "--project and --version are required ($0 --help)."; exit 1; }
# --purl, --first-party and --first-party-hash describe the product a scan writes
# the root of; a received SBOM (--analyze) and a merge keep the roots they are given.
if [ -n "$PROJECT_PURL" ] || [ -n "$PROJECT_FIRST_PARTY" ]; then
    if [ -n "$ANALYZE_SBOM" ] || [ "${#MERGE_FILES[@]}" -gt 0 ]; then
        log_error "--purl, --first-party and --first-party-hash apply to a scan, not to --analyze or --merge: set them when you scan each input."; exit 1
    fi
fi
if [ -n "$PROJECT_PURL" ]; then
    case "$PROJECT_PURL" in
        *[[:cntrl:]]*) log_error "--purl holds a control character (a line break, for one); it is not a valid package URL."; exit 1 ;;
    esac
    # The same syntax the conformance check applies (docker/lib/validate-sbom.sh PURL_SYNTAX_REGEX).
    if ! printf '%s' "$PROJECT_PURL" | grep -Eq '^pkg:[a-z][a-z0-9.+-]*(/[A-Za-z0-9._%~@+-]+)+(@[A-Za-z0-9._%~+:-]+)?(\?[A-Za-z0-9._%~+=&:,/-]+)?(#[A-Za-z0-9._%~+/-]+)?$'; then
        log_error "--purl '$PROJECT_PURL' is not a valid package URL (for example pkg:generic/my-product@1.2.0 or pkg:npm/%40acme/app@1.2.0)."; exit 1
    fi
    _purl_tail="${PROJECT_PURL%%#*}"; _purl_tail="${_purl_tail%%\?*}"; _purl_tail="${_purl_tail##*/}"
    case "$_purl_tail" in
        *@*)
            _purl_ver="${_purl_tail##*@}"
            _purl_ver_dec="$(printf '%b' "${_purl_ver//%/\\x}")"
            if [ "$_purl_ver_dec" != "$PROJECT_VERSION" ]; then
                log_error "--purl has version '$_purl_ver_dec' but --version is '$PROJECT_VERSION'. Make them the same, or leave the version out of the purl."; exit 1
            fi ;;
    esac
    unset _purl_tail _purl_ver _purl_ver_dec
fi
if [ -n "$FIRST_PARTY_HASH_FILE" ]; then
    # A Windows path typed with backslashes (C:\build\app.exe) is read as the path it names.
    if command -v cygpath >/dev/null 2>&1; then
        FIRST_PARTY_HASH_FILE="$(cygpath -u -- "$FIRST_PARTY_HASH_FILE" 2>/dev/null || printf '%s' "$FIRST_PARTY_HASH_FILE")"
    fi
    if [ -L "$FIRST_PARTY_HASH_FILE" ] || [ ! -f "$FIRST_PARTY_HASH_FILE" ]; then
        log_error "--first-party-hash needs a regular file (not a link or a folder): $FIRST_PARTY_HASH_FILE"; exit 1
    fi
    # The file is read on stdin, so a name with a backslash (a Windows path) does not
    # put a "\" in front of the hash the tool prints.
    if command -v sha512sum >/dev/null 2>&1; then
        PROJECT_FIRST_PARTY_SHA512="$(sha512sum < "$FIRST_PARTY_HASH_FILE" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        PROJECT_FIRST_PARTY_SHA512="$(shasum -a 512 < "$FIRST_PARTY_HASH_FILE" | awk '{print $1}')"
    else
        log_error "--first-party-hash needs sha512sum or shasum on this computer."; exit 1
    fi
    case "$PROJECT_FIRST_PARTY_SHA512" in
        [0-9a-f]*) [ "${#PROJECT_FIRST_PARTY_SHA512}" = 128 ] || { log_error "could not compute a SHA-512 of $FIRST_PARTY_HASH_FILE"; exit 1; } ;;
        *) log_error "could not compute a SHA-512 of $FIRST_PARTY_HASH_FILE"; exit 1 ;;
    esac
fi
if [ "$PROJECT_FIRST_PARTY" = "true" ]; then
    [ -n "${PRODUCT_SUPPLIER:-}" ] || log_warn "--first-party without --supplier: the skt-submission profile excuses a first-party product without a purl only when its supplier is named."
    [ -n "$PROJECT_FIRST_PARTY_SHA512" ] || log_warn "--first-party without --first-party-hash: an application or firmware root needs a SHA-512 for that exemption."
fi
case "${CYCLONEDX_SPEC_VERSION:-1.6}" in
    1.6|1.7) CDX_SPEC_VERSION="${CYCLONEDX_SPEC_VERSION:-1.6}" ;;
    *) log_error "--spec-version '${CYCLONEDX_SPEC_VERSION}' is not supported. Use 1.6 (the default) or 1.7."; exit 1 ;;
esac
if [ "$UPLOAD_TARGET" = "trusca" ] && [ "$GENERATE_ONLY" != "true" ] && [ -z "$TRUSCA_PROJECT_ID" ]; then
    log_error "TRUSCA upload requires a project id: --trusca <id> or TRUSCA_PROJECT_ID env."; exit 1
fi
docker_check
if [ -n "$DOCKER_MSYS" ] && [ -n "$TARGET" ] && [ -e "$TARGET" ]; then
    case "$TARGET" in
        /*|[A-Za-z]:*) _target_abs="$TARGET" ;;
        *)             _target_abs="$(pwd)/$TARGET" ;;
    esac
    if windows_path_too_long "$_target_abs" "The --target path"; then exit 1; fi
fi

# A scan container whose own run never got the chance to remove it (the
# process killed under memory pressure, a terminal force-closed, the host
# powered off mid-scan) is left behind for good otherwise -- nothing else
# ever cleans it up. Rather than the scan's own trap, which cannot run once
# the process itself is gone, every run instead sweeps up what an EARLIER
# one left behind: only exited containers carrying a label every scan
# container has, and only those that finished an hour or more ago. A scan that
# is running keeps its own stage 1 container in the exited state between
# cdxgen finishing and its own removal (minutes while a retry image is pulled),
# so a container that finished seconds or minutes ago may belong to a scan that
# is still running and is left alone. Best-effort: a scan must still run
# with no Docker cleanup permissions or a daemon that rejects the filter.
_stale_cli_containers=""
while read -r _sw_id _sw_status; do
    [ -n "$_sw_id" ] || continue
    case "$_sw_status" in
        *[Ss]econd*|*[Mm]inute*) continue ;;   # finished moments ago
    esac
    _stale_cli_containers="$_stale_cli_containers $_sw_id"
done <<EOF_SWEEP
$("${DOCKER_ENV[@]}" docker ps -a --filter "label=bomlens.scan=cli" --filter "status=exited" --format '{{.ID}} {{.Status}}' 2>/dev/null || true)
EOF_SWEEP
if [ -n "$_stale_cli_containers" ]; then
    # shellcheck disable=SC2086
    "${DOCKER_ENV[@]}" docker rm $_stale_cli_containers >/dev/null 2>&1 || true
fi

# The scanner container names every output file with its own cleaning rule
# (docker/entrypoint.sh: only [A-Za-z0-9.-] kept, runs of _ folded, edges trimmed).
# Use the same rule here, or a name such as "@acme/lib" is looked for under a name
# the container never wrote ("SBOM not found on host", and no result file found).
container_safe() { printf '%s' "$1" | sed 's/[^a-zA-Z0-9.-]/_/g' | sed 's/__*/_/g' | sed 's/^_//; s/_$//'; }

SAFE_PROJECT=$(container_safe "$PROJECT_NAME")
SAFE_VERSION=$(container_safe "$PROJECT_VERSION")
# Same cut as the container (entrypoint.sh): "project_version" stays within 170
# bytes so every file name of the run fits the 255-byte limit.
if [ $(( ${#SAFE_PROJECT} + 1 + ${#SAFE_VERSION} )) -gt 170 ]; then
    SAFE_VERSION=$(printf '%s' "${SAFE_VERSION:0:64}" | sed 's/_*$//')
    SAFE_PROJECT=$(printf '%s' "${SAFE_PROJECT:0:$((169 - ${#SAFE_VERSION}))}" | sed 's/_*$//')
fi
OUTPUT_FILE="${SAFE_PROJECT}_${SAFE_VERSION}_bom.json"
SOURCE_DIR="$(pwd)"          # input anchor: the dir the user ran the tool in
SCAN_INPUT_DIR="$SOURCE_DIR" # what cdxgen scans (overridden by git clone / zip extract)

# Output base + per-run subfolder. Input (SOURCE_DIR/SCAN_INPUT_DIR) and output
# (OUTPUT_HOST_DIR) are kept separate so a source scan never litters the tree it
# scans. Each run lands in <base>/<project>_<version>[_<ts>]/ so the 8~13-file
# bundle stays together. SBOM_OUTPUT_FLAT=1 restores the legacy flat layout.
OUTPUT_BASE="${OUTPUT_BASE:-$(pwd)}"
RUN_NAME="${SAFE_PROJECT}_${SAFE_VERSION}"
[ "$TIMESTAMP" = "true" ] && RUN_NAME="${RUN_NAME}_$(date +%Y%m%d-%H%M%S)"
if [ "$TIMESTAMP" = "true" ] && [ "${SBOM_OUTPUT_FLAT:-}" = "1" ]; then
    log_warn "--timestamp only names the run subfolder, and SBOM_OUTPUT_FLAT=1 writes no subfolder, so it has no effect: a repeat scan overwrites the earlier files. Unset SBOM_OUTPUT_FLAT to keep each run."
fi
if [ "$SBOM_OUTPUT_FLAT" = "1" ]; then
    OUTPUT_HOST_DIR="$OUTPUT_BASE"
else
    OUTPUT_HOST_DIR="$OUTPUT_BASE/$RUN_NAME"
fi
# A folder the user made beforehand, with nothing in it, is theirs and stays after
# a failed run. One that already held a .scanmeta.json is an earlier failed run's
# leftover and may go.
OUTPUT_DIR_OURS=1
if [ -d "$OUTPUT_HOST_DIR" ] && [ ! -e "$OUTPUT_HOST_DIR/.scanmeta.json" ]; then OUTPUT_DIR_OURS=0; fi
OUTPUT_BASE_CREATED=0
if [ ! -d "$OUTPUT_BASE" ]; then OUTPUT_BASE_CREATED=1; fi
mkdir -p "$OUTPUT_HOST_DIR" || { log_error "cannot create output dir: $OUTPUT_HOST_DIR"; exit 1; }
OUTPUT_HOST_DIR="$(cd "$OUTPUT_HOST_DIR" && pwd)"  # absolute, for docker -v

# One scan at a time per result: a second scan with the same --project and
# --version into the same folder would remove and overwrite the first one's
# files while it runs, and both would fail. mkdir is atomic, so of two scans
# started together only one gets the lock. A lock whose scan is gone (killed
# outright, so no trap ran) is taken over.
SCAN_LOCK_DIR="$OUTPUT_HOST_DIR/.bomlens-scan-${RUN_NAME}.lock"
SCAN_LOCK_HELD=0
release_scan_lock() {
    if [ "${SCAN_LOCK_HELD:-0}" = "1" ]; then
        rm -rf -- "$SCAN_LOCK_DIR" 2>/dev/null || true
        SCAN_LOCK_HELD=0
    fi
}
take_scan_lock() {
    local other=""
    if mkdir "$SCAN_LOCK_DIR" 2>/dev/null; then
        echo "$$" > "$SCAN_LOCK_DIR/pid" 2>/dev/null || true
        SCAN_LOCK_HELD=1
        return 0
    fi
    other="$(cat "$SCAN_LOCK_DIR/pid" 2>/dev/null || true)"
    case "$other" in ''|*[!0-9]*) other="" ;; esac
    # The same process id: this scan before an exec of itself (the rerun with
    # --detection build), which ran no trap to free it.
    if [ -n "$other" ] && { [ "$other" = "$$" ] || ! kill -0 "$other" 2>/dev/null; }; then
        rm -rf -- "$SCAN_LOCK_DIR" 2>/dev/null || true
        if mkdir "$SCAN_LOCK_DIR" 2>/dev/null; then
            echo "$$" > "$SCAN_LOCK_DIR/pid" 2>/dev/null || true
            SCAN_LOCK_HELD=1
            return 0
        fi
    fi
    return 1
}
if ! take_scan_lock; then
    log_error "Another scan of ${PROJECT_NAME} ${PROJECT_VERSION} is already running into this folder: $(shownpath "$OUTPUT_HOST_DIR")"
    echo "        Wait for it to finish, or give this scan another --version, another folder with -o <folder>, or --timestamp to keep both." >&2
    echo "        If no scan is running, remove the leftover lock and run again: $(shownpath "$SCAN_LOCK_DIR")" >&2
    echo "        같은 이름(${PROJECT_NAME} ${PROJECT_VERSION})의 스캔이 이 폴더에서 이미 진행 중입니다. 끝난 뒤 다시 실행하거나, --version, -o <폴더>, --timestamp 중 하나로 결과 위치를 나눠 주세요." >&2
    exit 1
fi
# The physical path of a file, following symlinks. bitbake publishes each image
# artifact twice (a timestamped file and an IMAGE_LINK_NAME symlink pointing at
# it), and reporting those as two different SBOMs would invent a choice the user
# does not have. Falls back to the path as given wherever it cannot resolve
# (readlink is absent, a link is broken, a cycle), which is never worse than the
# duplicate listing it replaces. Also tells where an input file really is
# (protect_input below).
resolve_file_path() {
    local f="$1" d b t n=0
    d=$(cd "$(dirname "$f")" 2>/dev/null && pwd -P) || { printf '%s' "$f"; return 0; }
    b=$(basename "$f")
    while [ -L "$d/$b" ] && [ "$n" -lt 16 ]; do
        t=$(readlink "$d/$b" 2>/dev/null) || break
        [ -n "$t" ] || break
        case "$t" in
            /*) d=$(cd "$(dirname "$t")" 2>/dev/null && pwd -P) || break ;;
            *)  d=$(cd "$d/$(dirname "$t")" 2>/dev/null && pwd -P) || break ;;
        esac
        b=$(basename "$t")
        n=$((n + 1))
    done
    printf '%s/%s' "$d" "$b"
}

# An input file this run reads (--analyze, --merge, --vex, --components,
# --ai-declare, --model-sbom) can be the result of an earlier run at the same
# --project/--version, in the folder this run writes to: re-checking a
# generated SBOM, say. This script removes some of those names before the scan
# (below), and the scan container removes every name a run produces as a stale
# result when it starts (docker/entrypoint.sh), so such an input would be gone
# before it is read. Each one is copied to a folder of this run's own first
# and read from there. When the run ends, an input that is missing is put
# back; when the run did not finish its results, an input it had already
# written over is put back too, and what it wrote is moved aside. The folder
# records where each copy came from, so a run that was killed outright leaves
# the next run of the same --project/--version what it needs to put them back
# (recover_leftover_inputs).
PROTECTED_INPUT_DIR=""
PROTECTED_INPUT_PATH=""
PROTECTED_COUNT=0
# Set once this run's SBOM is on disk (after the check that it reached the
# host); until then the run counts as not finished for restore_protected_inputs.
RUN_RESULT_WRITTEN=0
RESTORE_PATH=(); RESTORE_FROM=(); RESTORE_KIND=(); RESTORE_LINK=()
OUTPUT_HOST_DIR_REAL="$(cd "$OUTPUT_HOST_DIR" && pwd -P)"
PROTECTED_DIR_PATTERN=".bomlens-input.${RUN_NAME}."
lowercase() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
# Whether a physical path is a name this run may remove: in the result folder
# and starting with this run's prefix. Compared without case, as on the
# case-insensitive file systems of Windows and macOS, where removing one
# spelling removes the other.
in_removal_scope() {
    local d n
    d="$(lowercase "$(dirname "$1")")"; n="$(lowercase "$(basename "$1")")"
    [ "$d" = "$(lowercase "$OUTPUT_HOST_DIR_REAL")" ] || return 1
    case "$n" in "$(lowercase "${SAFE_PROJECT}_${SAFE_VERSION}_")"*) return 0 ;; esac
    return 1
}
# Where a file this run wrote over an input goes when the run did not finish:
# x_bom.json becomes x_bom.json.incomplete, a name no scan reads, so one
# pattern (*.incomplete) finds every such file, whatever its extension.
incomplete_name() { printf '%s.incomplete' "$1"; }
# <path> <new path>: the result manifest of this run (bomlens-result.json)
# lists a file it wrote at <path>; after the file is moved, name the new place.
# Only a manifest written during this run, that is, after the copies were made
# (their folder's run record), is changed; one an earlier run left is not.
# Rewritten in place, so it keeps its owner and mode. Needs jq on the host;
# without it the entry keeps the old name.
manifest_rename_output() {
    local m="$OUTPUT_HOST_DIR/bomlens-result.json" tmp
    [ -f "$m" ] && command -v jq >/dev/null 2>&1 || return 0
    [ -n "${PROTECTED_INPUT_DIR:-}" ] && [ "$m" -nt "$PROTECTED_INPUT_DIR/run" ] || return 0
    tmp="$(mktemp 2>/dev/null)" || return 0
    if jq --arg from "$(basename "$1")" --arg to "$(basename "$2")" \
          'if (.outputs | type) == "array" then .outputs |= map(if .path == $from then .path = $to else . end) else . end' \
          "$m" > "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
        cat "$tmp" > "$m" 2>/dev/null || true
    fi
    rm -f -- "$tmp"
}
# <slot> <path> <copy> <file|link> [link text]: one place to put back, kept in
# this run's lists and written into the slot for a later run.
add_restore() {
    local i=${#RESTORE_PATH[@]} r
    RESTORE_PATH[i]="$2"; RESTORE_FROM[i]="$3"; RESTORE_KIND[i]="$4"; RESTORE_LINK[i]="${5:-}"
    r="$1/r$i"
    printf '%s' "$2" > "$r.path" && printf '%s' "$4" > "$r.kind" && printf '%s' "${5:-}" > "$r.link"
}
# <file>: sets PROTECTED_INPUT_PATH to the path to read it from, the copy when
# it is at risk and the path as given otherwise.
protect_input() {
    local f="$1" given real copy slot
    PROTECTED_INPUT_PATH="$f"
    [ -n "$f" ] && [ -f "$f" ] || return 0
    given="$(cd "$(dirname "$f")" 2>/dev/null && pwd -P)/$(basename "$f")"
    real="$(resolve_file_path "$f")"
    in_removal_scope "$given" || in_removal_scope "$real" || return 0
    if [ -z "$PROTECTED_INPUT_DIR" ]; then
        PROTECTED_INPUT_DIR="$(mktemp -d "$OUTPUT_HOST_DIR/${PROTECTED_DIR_PATTERN}XXXXXX" 2>/dev/null)" || PROTECTED_INPUT_DIR=""
        if [ -z "$PROTECTED_INPUT_DIR" ] || ! printf '%s' "$RUN_NAME" > "$PROTECTED_INPUT_DIR/run" 2>/dev/null; then
            log_error "Cannot make a folder in $(shownpath "$OUTPUT_HOST_DIR") for a copy of $(shownpath "$given")."
            echo "        This run replaces the results of an earlier run at the same --project and --version, and this input is one of them. Make room in that folder, or give this run another folder with -o <folder>." >&2
            exit 1
        fi
    fi
    slot="$PROTECTED_INPUT_DIR/$PROTECTED_COUNT"
    PROTECTED_COUNT=$((PROTECTED_COUNT + 1))
    copy="$slot/data/$(basename "$f")"
    if ! mkdir -p "$slot/data" 2>/dev/null || ! cp -p "$f" "$copy" 2>/dev/null \
       || { in_removal_scope "$given" && [ -L "$given" ] && ! add_restore "$slot" "$given" "$copy" link "$(readlink "$given")"; } \
       || { in_removal_scope "$given" && [ ! -L "$given" ] && ! add_restore "$slot" "$given" "$copy" file; } \
       || { [ "$real" != "$given" ] && in_removal_scope "$real" && ! add_restore "$slot" "$real" "$copy" file; }; then
        log_error "Cannot copy $(shownpath "$given") before this run replaces the results of an earlier run at the same --project and --version."
        echo "        Nothing was removed. Make room in $(shownpath "$OUTPUT_HOST_DIR"), or give this run another folder with -o <folder>." >&2
        exit 1
    fi
    echo "[INFO] $(basename "$given") is in this run's result folder under a name this run replaces; reading a copy of it."
    PROTECTED_INPUT_PATH="$copy"
}
# Puts the inputs protect_input copied back where they were, then removes the
# copies; a copy whose original could not be put back stays. Runs on every
# exit (and before this script runs itself again), at most once; nothing in it
# may fail the exit under set -e.
restore_protected_inputs() {
    local i=0 n p from aside keep=0 finished=0
    [ -n "${PROTECTED_INPUT_DIR:-}" ] || return 0
    [ "${RUN_RESULT_WRITTEN:-0}" = 1 ] && finished=1
    n=${#RESTORE_PATH[@]}
    while [ "$i" -lt "$n" ]; do
        p="${RESTORE_PATH[i]}"; from="${RESTORE_FROM[i]}"
        aside=""
        if [ "${RESTORE_KIND[i]}" = link ]; then
            if [ -L "$p" ] && [ "$(readlink "$p" 2>/dev/null)" = "${RESTORE_LINK[i]}" ]; then
                i=$((i + 1)); continue
            fi
            if [ -e "$p" ] || [ -L "$p" ]; then
                if [ "$finished" = 1 ]; then i=$((i + 1)); continue; fi
                aside="$(incomplete_name "$p")"
                if mv -f -- "$p" "$aside" 2>/dev/null; then manifest_rename_output "$p" "$aside"; else aside="-"; fi
            fi
            if [ "$aside" != "-" ] && ln -s "${RESTORE_LINK[i]}" "$p" 2>/dev/null; then :; else
                log_warn "Could not put back the link $(shownpath "$p") (to ${RESTORE_LINK[i]})."
                i=$((i + 1)); continue
            fi
        elif [ ! -e "$p" ]; then
            if ! cp -p "$from" "$p" 2>/dev/null; then
                log_warn "Could not put back $(shownpath "$p"); the earlier file stays at $(shownpath "$from")."
                keep=1; i=$((i + 1)); continue
            fi
        elif [ "$finished" = 0 ] && ! cmp -s "$from" "$p" 2>/dev/null; then
            aside="$(incomplete_name "$p")"
            if ! mv -f -- "$p" "$aside" 2>/dev/null || ! cp -p "$from" "$p" 2>/dev/null; then
                log_warn "Could not put back $(shownpath "$p"); the earlier file stays at $(shownpath "$from")."
                keep=1; i=$((i + 1)); continue
            fi
            manifest_rename_output "$p" "$aside"
        else
            i=$((i + 1)); continue
        fi
        if [ -n "$aside" ]; then
            log_warn "This run did not finish: $(shownpath "$p") is the earlier file again, and what this run wrote there is kept as $(shownpath "$aside")."
        elif [ "$finished" = 1 ]; then
            echo "[INFO] Put back $(shownpath "$p"): the earlier file this run read, which it does not write again. It is not a result of this run."
        else
            echo "[INFO] Put back $(shownpath "$p"), which this run read and did not finish replacing."
        fi
        i=$((i + 1))
    done
    [ "$keep" = 1 ] || rm -rf -- "$PROTECTED_INPUT_DIR" 2>/dev/null || true
    PROTECTED_INPUT_DIR=""
}
# Copies a run of this --project/--version left in this folder when it was
# killed before restore_protected_inputs ran (kill -9, a power cut). This run
# holds the scan lock for that name, so no scan that owns one is running. A
# copy whose original place is empty goes back; one whose original has
# changed since stays, with a warning, as there is no telling which is wanted.
recover_leftover_inputs() {
    local dir slot r p kind link copy left tail
    for dir in "$OUTPUT_HOST_DIR/$PROTECTED_DIR_PATTERN"*; do
        [ -d "$dir" ] || continue
        # Only this name's own folders: the mktemp suffix holds no dot, so
        # p_1.0 does not take p_1.0.1's, and the folder says whose it is.
        tail="${dir##*/}"; tail="${tail#"$PROTECTED_DIR_PATTERN"}"
        case "$tail" in ''|*[!A-Za-z0-9]*) continue ;; esac
        [ "$(cat "$dir/run" 2>/dev/null)" = "$RUN_NAME" ] || continue
        for slot in "$dir"/*; do
            [ -d "$slot" ] || continue
            copy=""
            for copy in "$slot"/data/*; do break; done
            left=0
            for r in "$slot"/r*.path; do
                [ -f "$r" ] || continue
                p="$(cat "$r" 2>/dev/null)"; kind="$(cat "${r%.path}.kind" 2>/dev/null)"; link="$(cat "${r%.path}.link" 2>/dev/null)"
                [ -n "$p" ] || continue
                # A record that does not name one of this run's own result
                # names is not followed.
                if ! in_removal_scope "$(cd "$(dirname "$p")" 2>/dev/null && pwd -P)/$(basename "$p")"; then
                    left=1
                    log_warn "$(shownpath "$slot") names $(shownpath "$p"), which is not a result of ${PROJECT_NAME} ${PROJECT_VERSION} in this folder; it is left as it is."
                    continue
                fi
                if [ "$kind" = link ]; then
                    if [ -L "$p" ] && [ "$(readlink "$p" 2>/dev/null)" = "$link" ]; then continue; fi
                    if [ ! -e "$p" ] && [ ! -L "$p" ] && ln -s "$link" "$p" 2>/dev/null; then
                        echo "[INFO] Put back the link $(shownpath "$p"), left by a scan of ${PROJECT_NAME} ${PROJECT_VERSION} that was stopped before it could."
                        continue
                    fi
                elif [ -f "$copy" ]; then
                    if [ -e "$p" ] && cmp -s "$copy" "$p" 2>/dev/null; then continue; fi
                    if [ ! -e "$p" ] && cp -p "$copy" "$p" 2>/dev/null; then
                        echo "[INFO] Put back $(shownpath "$p"), left by a scan of ${PROJECT_NAME} ${PROJECT_VERSION} that was stopped before it could."
                        continue
                    fi
                fi
                left=1
                log_warn "A scan of ${PROJECT_NAME} ${PROJECT_VERSION} was stopped before it could put back $(shownpath "$p"), which has changed since. The earlier file is kept in $(shownpath "$slot"); remove $(shownpath "$dir") when you no longer need it."
            done
            [ "$left" = 1 ] || rm -rf -- "$slot" 2>/dev/null || true
        done
        # Gone once nothing but its own record is left in it.
        left=0
        for slot in "$dir"/* "$dir"/.[!.]*; do
            [ -e "$slot" ] || [ -L "$slot" ] || continue
            [ "${slot##*/}" = run ] || left=1
        done
        [ "$left" = 1 ] || rm -rf -- "$dir" 2>/dev/null || true
    done
}
# Until the full cleanup below is in place, an exit still frees the lock.
trap 'restore_protected_inputs; release_scan_lock' EXIT
recover_leftover_inputs

# Copy any input at risk (see protect_input) before the first removal below.
# --merge-root names one of the --merge inputs and is matched to it by path,
# so it follows that input to its copy. The names the user gave are kept for
# the checks and messages below, and label the declared components.
COMPONENTS_FILES_GIVEN=("${COMPONENTS_FILES[@]}")
MERGE_FILES_GIVEN=("${MERGE_FILES[@]}")
MR_REAL=""; [ -z "$MERGE_ROOT" ] || MR_REAL="$(resolve_file_path "$MERGE_ROOT")"
protect_input "$ANALYZE_SBOM"; ANALYZE_SBOM="$PROTECTED_INPUT_PATH"
protect_input "$VEX_FILE"; VEX_FILE="$PROTECTED_INPUT_PATH"
protect_input "$AI_DECLARE_FILE"; AI_DECLARE_FILE="$PROTECTED_INPUT_PATH"
for _pi in "${!MERGE_FILES[@]}"; do
    _pi_real="$(resolve_file_path "${MERGE_FILES[_pi]}")"
    protect_input "${MERGE_FILES[_pi]}"
    if [ -n "$MR_REAL" ] && [ "$_pi_real" = "$MR_REAL" ] && [ "$PROTECTED_INPUT_PATH" != "${MERGE_FILES[_pi]}" ]; then
        MERGE_ROOT="$PROTECTED_INPUT_PATH"
    fi
    MERGE_FILES[_pi]="$PROTECTED_INPUT_PATH"
done
for _pi in "${!COMPONENTS_FILES[@]}"; do protect_input "${COMPONENTS_FILES[_pi]}"; COMPONENTS_FILES[_pi]="$PROTECTED_INPUT_PATH"; done
for _pi in "${!MODEL_SBOM_FILES[@]}"; do protect_input "${MODEL_SBOM_FILES[_pi]}"; MODEL_SBOM_FILES[_pi]="$PROTECTED_INPUT_PATH"; done
unset _pi _pi_real MR_REAL

UPLOAD_VAR="true"; [ "$GENERATE_ONLY" = "true" ] && UPLOAD_VAR="false"
# No API key and no upload server named (API_URL, --trusca): there is nothing to
# upload to, and the upload would fail on the missing key after the scan. Skip it.
if [ "$UPLOAD_VAR" = "true" ] && [ -z "${API_KEY:-}" ] && [ -z "${API_URL:-}" ] \
   && [ "$UPLOAD_TARGET" != "trusca" ]; then
    UPLOAD_VAR="false"
    echo "[INFO] No upload server is set (API_URL, API_KEY), so the SBOM is not uploaded. Use --generate-only to hide this line."
fi

# Removes a file an earlier run left in the result folder. When another program
# holds it open (a viewer, an editor, a virus scanner; on Windows also a scan
# that is still running), rm refuses with one terse line: name the file, the
# likely reason and what to do instead.
remove_earlier_result() {
    local f="$1" err
    err="$(rm -f -- "$f" 2>&1)" && return 0
    log_error "Cannot remove the result of an earlier run: $f"
    [ -z "$err" ] || echo "        ($err)" >&2
    echo "        Another program probably has it open (a viewer, an editor, a virus scanner, or an earlier scan that is still running)." >&2
    echo "        Close it and run again, or give this run another folder with -o <folder>." >&2
    exit 1
}

# --fail-on-conformance judges this run's own result file, so a stale one from
# an earlier run at the same --project/--version (this folder is reused, not
# recreated) must not be mistaken for this run's verdict. All three result files
# are removed before every scan, with or without the option, so a CI job that
# reads one never reads an earlier run's; the final check below then trusts
# "exists" to mean "this run produced it".
CONFORMANCE_RESULT_FILE="${OUTPUT_HOST_DIR}/${SAFE_PROJECT}_${SAFE_VERSION}_conformance.result"
remove_earlier_result "$CONFORMANCE_RESULT_FILE"
# Same for --fail-on: only this run's own judgement may decide the exit code.
GATE_RESULT_FILE="${OUTPUT_HOST_DIR}/${SAFE_PROJECT}_${SAFE_VERSION}_gate.result"
remove_earlier_result "$GATE_RESULT_FILE"
# The closing summary's facts (docker/lib/validate-sbom.sh) belong to this run only.
SUMMARY_RESULT_FILE="${OUTPUT_HOST_DIR}/${SAFE_PROJECT}_${SAFE_VERSION}_summary.result"
remove_earlier_result "$SUMMARY_RESULT_FILE"
# A cdxgen log an earlier source scan kept (see stage 1 below) is not this
# run's, whatever mode this run is.
remove_earlier_result "${OUTPUT_HOST_DIR}/${SAFE_PROJECT}_${SAFE_VERSION}_cdxgen.log"
# Every line the scan container printed (run_container_logged), this run's only.
SCAN_LOG_FILE="${OUTPUT_HOST_DIR}/${SAFE_PROJECT}_${SAFE_VERSION}_scan.log"
remove_earlier_result "$SCAN_LOG_FILE"

# A SOURCE scan writes $OUTPUT_FILE in two containers: stage 1 (cdxgen) here on
# the host first, stage 2 (POSTPROCESS, entrypoint.sh) after. entrypoint.sh's
# own stale-artifact cleanup runs at stage 2's startup and cannot otherwise
# tell this run's own file, which stage 1 just wrote, from a leftover of an
# earlier run at the same --project/--version (this folder is reused, not
# recreated) -- both are just "$OUTPUT_FILE already on disk". Removing any
# leftover here, before stage 1 runs, means stage 2 always finds either
# nothing (stage 1 hasn't run yet) or stage 1's own fresh file; entrypoint.sh
# is told that file's name (BOMLENS_RUN_INPUT, below) so it skips it rather
# than mistaking it for a stale one.
remove_earlier_result "${OUTPUT_HOST_DIR}/${OUTPUT_FILE}"
# The conda sidecar stage 1 may write beside it is kept by stage 2's cleanup
# for the same reason, so an old one is cleared here too.
remove_earlier_result "${OUTPUT_HOST_DIR}/${OUTPUT_FILE%_bom.json}_conda.cdx.json"
# An earlier run's refused SBOM (declared components that were refused) is not
# this run's: the check after stage 2 reads its presence as this run's refusal.
remove_earlier_result "${OUTPUT_HOST_DIR}/${OUTPUT_FILE%_bom.json}_bom.refused.json"
# Likewise the unprocessed copy a failed post-processing left (see stage 2 below).
remove_earlier_result "${OUTPUT_HOST_DIR}/${OUTPUT_FILE%_bom.json}_bom.unprocessed.json"
# And what an earlier run that did not finish had written over one of its
# inputs (restore_protected_inputs). An input of this run with such a name was
# copied above and is put back when this run ends.
for _inc in "${OUTPUT_HOST_DIR}/${SAFE_PROJECT}_${SAFE_VERSION}_"*.incomplete; do
    if [ -f "$_inc" ] || [ -L "$_inc" ]; then remove_earlier_result "$_inc"; fi
done
unset _inc

# docker run answers 125 (the engine refused the run), 126 (the command in the
# image could not be run) and 127 (not found) for failures that are Docker's own,
# not the scan's. They leave this script as 1, the code for a failed scan, so a
# caller sees one failure code. <rc> <what ran>; returns the code to exit with.
docker_run_failure_code() {
    local _reason
    case "$1" in
        125|126|127)
            # The reason is computed here, not inside the message string:
            # macOS's default bash 3.2 cannot parse a case in a quoted substitution.
            case "$1" in
                125) _reason='the engine refused to start the container' ;;
                126) _reason='the command in the image could not be run' ;;
                *)   _reason='the command was not found in the image' ;;
            esac
            log_error "Docker could not run $2 (docker exit code $1: ${_reason}). Run docker info, and check the image and the folders it mounts."
            return 1 ;;
    esac
    return "$1"
}

# wait_with_progress <pid> <what> [log]: waits for a background job like `wait`, and
# prints one line every BOMLENS_PROGRESS_SECS (default 60) while the job runs, so
# a long build whose output goes to a log does not leave the terminal silent.
# One line each time, with no cursor control, so a redirected log reads the same.
wait_with_progress() {
    local pid="$1" what="$2" log="${3:-}" every="${BOMLENS_PROGRESS_SECS:-60}" started tick=0 now
    case "$every" in ''|*[!0-9]*|0) every=60 ;; esac
    started=$SECONDS
    while kill -0 "$pid" 2>/dev/null; do
        sleep 1
        tick=$((tick + 1))
        if [ "$tick" -ge "$every" ]; then
            tick=0
            now=$(( (SECONDS - started) / 60 ))
            echo "[INFO] Still running: $what, $now min elapsed."
            # A step whose live log already shows an untrusted certificate says so now.
            [ -z "$log" ] || tls_trust_wait_hint "$what" "$log"
        fi
    done
    wait "$pid" || true
}

# The scan container's output, in one place for every mode: each line goes to
# the scan log (<prefix>_scan.log in the output folder), and to the terminal
# unless it is a processing detail and the run is quiet. Quiet means stdout is
# a terminal and neither --verbose nor VERBOSE=true was given; a pipe, a file
# or CI gets every line as before (Git Bash under mintty reports no terminal,
# so it does too). _BOMLENS_FORCE_TTY=1 stands in for a terminal in the tests.
container_output_quiet() {
    case "$VERBOSE" in true|1|yes) return 1 ;; esac
    [ -t 1 ] || [ "${_BOMLENS_FORCE_TTY:-}" = 1 ]
}

# container_line_names_problem <line>: 0 for a line naming a warning, an error
# or a failure, always shown. A zero count ("0 failed", "fails=0") is not one.
container_line_names_problem() {
    local _l="$1"
    case "$_l" in *WARN*|*ERROR*) return 0 ;; esac
    _l="${_l// 0 failed/}"; _l="${_l//failed=0/}"
    case "$_l" in
        *[Ff]ailed*|*[Ff]ailure*|*[Ff]ailing*|*[Ff]ail|*[Ff]ail[!a-zA-Z=]*) return 0 ;;
    esac
    return 1
}
# container_line_is_detail <out|err> <line>: 0 for a line a quiet run hides.
# What is hidden is named; anything else is shown, so a message of a new or
# unknown shape is never lost.
container_line_is_detail() {
    local _tag
    if container_line_names_problem "$2"; then return 1; fi
    if [ "$1" = err ]; then
        # The licence lookup's count line; its failures name themselves above.
        case "$2" in "[license-registry] "*) return 0 ;; esac
        return 1
    fi
    case "$2" in
        # The container's own banner repeats the heading printed here.
        ==========*|" BomLens ("*|" Mode: "*|" Project: "*) return 0 ;;
        "[INFO] source-file-tree: "*|"[INFO] source-snapshot: "*|"[INFO] SBOM ready: "*) return 0 ;;
        "[INFO] Looking up licences in the package registries"*|"[INFO] Generate-only mode. Done.") return 0 ;;
        "[INFO] cleaned "*" stale artifact(s) from a previous scan"*) return 0 ;;
        # A source scan's post-processing run numbers its own steps; the stages
        # printed here are the ones the reader follows (HIDE_CONTAINER_STAGES).
        "["[0-9]"/"[0-9]"] "*) [ "${HIDE_CONTAINER_STAGES:-0}" = 1 ] && return 0 ;;
        "["[a-z]*"] "*)
            # A step's own lowercase tag ([cpe], [notice], [validate], ...).
            _tag="${2#\[}"; _tag="${_tag%%\]*}"
            case "$_tag" in *[!a-z0-9_.-]*) return 1 ;; esac
            return 0 ;;
    esac
    return 1
}

# filter_container_output <log> <quiet 0|1> <out|err>: copy stdin to the log,
# and to stdout except the details a quiet run hides. An indented line after a
# hidden one is its continuation and is hidden with it.
filter_container_output() {
    local _line _prev_hidden=0
    while IFS= read -r _line || [ -n "$_line" ]; do
        printf '%s\n' "$_line" >> "$1" 2>/dev/null || true
        if [ "$2" = 1 ]; then
            case "$_line" in
                " "*|"	"*)
                    if [ "$_prev_hidden" = 1 ] && ! container_line_names_problem "$_line"; then continue; fi ;;
                *)
                    if container_line_is_detail "$3" "$_line"; then _prev_hidden=1; continue; fi ;;
            esac
        fi
        _prev_hidden=0
        printf '%s\n' "$_line"
    done
    return 0
}

# run_container_logged <log> [NAME=value...] docker run ...: run the command,
# with the container's stdout and stderr each kept on its own stream through
# filter_container_output. Called through eval, as the docker run lines were,
# so the words arrive split; env takes the DOCKER_MSYS assignments in front.
# Returns the run's exit code.
run_container_logged() {
    local _log="$1" _quiet=0
    shift
    if container_output_quiet; then _quiet=1; fi
    { set -o pipefail; env "$@" 2>&1 1>&3 3>&- | filter_container_output "$_log" "$_quiet" err 1>&2 3>&-; } 3>&1 \
        | filter_container_output "$_log" "$_quiet" out
    return "${PIPESTATUS[0]}"
}

# keep_scan_log <temp log> <exit code>: mask the run's log into
# <prefix>_scan.log in the output folder, as the kept cdxgen log is masked; a
# log that cannot be masked is not kept. After a failed quiet run its last
# lines are printed too, since the folder may not stay.
keep_scan_log() {
    local _rc="${2:-0}"
    [ -n "$1" ] && [ -f "$1" ] || return 0
    if [ "$_rc" -ne 0 ] && container_output_quiet && [ -s "$1" ]; then
        echo "[INFO] The scan container stopped (rc=$_rc). Its last lines:" >&2
        tail -n 20 "$1" | sed 's/^/        /' >&2
    fi
    if [ -d "$OUTPUT_HOST_DIR" ] && mask_log_secrets "$1" "$SCAN_LOG_FILE"; then
        rm -f "$1"
    else
        rm -f "$1" "$SCAN_LOG_FILE"
    fi
}

# start_progress_ticker <what> / stop_progress_ticker: the same one-line-a-minute
# message as wait_with_progress, for a container that runs in the foreground (so
# Ctrl+C still reaches it) and prints nothing while it downloads or reads an
# image. The ticker is a background loop; cleanup stops it too.
PROGRESS_TICKER_PID=""
start_progress_ticker() {
    local what="$1" every="${BOMLENS_PROGRESS_SECS:-60}"
    case "$every" in ''|*[!0-9]*|0) every=60 ;; esac
    (
        tick=0; started=$SECONDS
        while :; do
            sleep 1
            tick=$((tick + 1))
            if [ "$tick" -ge "$every" ]; then
                tick=0
                echo "[INFO] Still running: $what, $(( (SECONDS - started) / 60 )) min elapsed."
            fi
        done
    ) &
    PROGRESS_TICKER_PID=$!
}
stop_progress_ticker() {
    [ -z "$PROGRESS_TICKER_PID" ] && return 0
    kill "$PROGRESS_TICKER_PID" 2>/dev/null || true
    wait "$PROGRESS_TICKER_PID" 2>/dev/null || true
    PROGRESS_TICKER_PID=""
}

# The Docker engine stopped under a running scan (Docker Desktop quit or was
# restarted, the VM ran out of memory): the client reports it in the container's
# log, and cdxgen's own failure messages are not the cause. <rc> <log>
engine_stopped_during_scan() {
    grep -qE 'error waiting for container|Cannot connect to the Docker daemon|error during connect' "$2" 2>/dev/null && return 0
    case "$1" in 137|143) docker info >/dev/null 2>&1 || return 0 ;; esac
    return 1
}

# Temp dirs (git clone / archive extract) are cleaned on any exit. A container
# build step (e.g. npm install during a source scan) can leave root-owned files
# in the mounted temp dir on Linux, where the host user cannot rm them; fall back
# to clearing those via a throwaway container so nothing lingers.
cleanup() {
    local d _rc=$?
    stop_progress_ticker 2>/dev/null || true
    # RUNNING_CONTAINER_NAME is set only while a scan container runs (stage 1
    # and its licence scan, stage 2, or the one container of another mode;
    # this paragraph tells stage 1's case), so a Ctrl+C or `kill` reaching this
    # script here still stops that container instead of leaving it to run
    # unsupervised (measured -- neither one nor two Ctrl+Cs
    # stopped it on their own, and a foreground `docker run` gives this
    # trap no chance to run until the container exits by itself).
    if [ -n "$RUNNING_CONTAINER_NAME" ] && command -v docker >/dev/null 2>&1; then
        "${DOCKER_ENV[@]}" docker stop -t "${BOMLENS_CANCEL_GRACE:-30}" "$RUNNING_CONTAINER_NAME" >/dev/null 2>&1 || true
        # No --rm on this container (an OOM check needs to inspect it after it
        # exits, before it is gone): remove it here so a cancelled run does
        # not leave it behind. A no-op if stage 1 already removed it itself.
        "${DOCKER_ENV[@]}" docker rm -f "$RUNNING_CONTAINER_NAME" >/dev/null 2>&1 || true
        RUNNING_CONTAINER_NAME=""
    fi
    # The local match engine and its network, after the scan container is gone.
    me_cleanup || true
    # Once no container can write to the result folder any more.
    restore_protected_inputs
    for d in "${CLEANUP_DIRS[@]}"; do
        [ -n "$d" ] || continue
        rm -rf -- "$d" 2>/dev/null || true
        if [ -e "$d" ] && command -v docker >/dev/null 2>&1; then
            "${DOCKER_ENV[@]}" docker run --rm -v "$(hostpath "$(dirname "$d")")":/cleanup alpine:latest \
                rm -rf -- "/cleanup/$(basename "$d")" >/dev/null 2>&1 || true
        fi
    done
    release_scan_lock
    release_source_lock
    # A run that ended in failure leaves no result folder holding nothing but
    # its own .scanmeta.json: an empty folder reads as a scan that produced
    # something. Only a per-run folder (not the flat layout, not the folder the
    # user ran in) this run made or an earlier failed run left (see
    # OUTPUT_DIR_OURS), and only when .scanmeta.json is all there is; any artifact, log or file keeps the folder.
    if [ "$_rc" -ne 0 ] && [ "${SBOM_OUTPUT_FLAT:-}" != "1" ] && [ -n "${OUTPUT_HOST_DIR:-}" ] \
       && [ "$OUTPUT_HOST_DIR" != "${SOURCE_DIR:-}" ] && [ -d "$OUTPUT_HOST_DIR" ] \
       && [ "${OUTPUT_DIR_OURS:-0}" = "1" ] \
       && [ -z "$(find "$OUTPUT_HOST_DIR" -mindepth 1 -not -name .scanmeta.json -not -name bomlens-result.json -not -name "${SCAN_LOG_FILE##*/}" 2>/dev/null | head -n 1)" ]; then
        rm -f "$OUTPUT_HOST_DIR/.scanmeta.json" "$OUTPUT_HOST_DIR/bomlens-result.json" "${SCAN_LOG_FILE:-}" 2>/dev/null || true
        rmdir "$OUTPUT_HOST_DIR" 2>/dev/null || true
    fi
    # An -o folder this run created and nothing was written to goes too.
    if [ "$_rc" -ne 0 ] && [ "${OUTPUT_BASE_CREATED:-0}" = "1" ] && [ -n "${OUTPUT_BASE:-}" ] && [ -d "$OUTPUT_BASE" ]; then
        rmdir "$OUTPUT_BASE" 2>/dev/null || true
    fi
    # The folder of the govulncheck copy --reachability hands stage 1
    # (removed right after it, too).
    [ -z "${REACH_TOOLS_DIR:-}" ] || rm -rf -- "$REACH_TOOLS_DIR" 2>/dev/null || true
    # The first stage 1 result, kept aside while a Java rerun runs.
    [ -z "${STAGE1_FIRST_SBOM:-}" ] || rm -f -- "$STAGE1_FIRST_SBOM" 2>/dev/null || true
    # The scan log of a container stopped by Ctrl+C before it was kept.
    [ -z "${SCAN_LOG_TMP:-}" ] || rm -f -- "$SCAN_LOG_TMP" 2>/dev/null || true
}
# Ctrl+C or kill ends the run here, after cleanup, rather than going on to the
# next step. The container is stopped before its mounted temp dirs are
# removed, and nothing in cleanup may fail the trap under set -e. exit runs
# the EXIT trap, and cleanup a second time does nothing more (the temp dirs
# are gone and the container name is cleared).
trap cleanup EXIT
trap 'cleanup; echo "[INFO] Scan cancelled (Ctrl+C); the scan container was stopped." >&2; exit 130' INT
trap 'cleanup; echo "[INFO] Scan stopped (TERM); the scan container was stopped." >&2; exit 143' TERM
RUNNING_CONTAINER_NAME=""
REACH_TOOLS_DIR=""
STAGE1_FIRST_SBOM=""

# Host-persistent guard state: when a scan is interrupted hard
# enough that build-prep.sh's own trap never runs (SIGKILL, OOM, a host
# crash), resolver output for ecosystems that cannot be redirected outside
# the tree (npm's node_modules is the clearest case) can survive in the
# source tree. This records, OUTSIDE that tree, exactly what such a run would
# need to clean up if it never got the chance — read by build-prep.sh's
# restore-only mode (BOMLENS_GUARD_ID, BOMLENS_GUARD_RESTORE_ONLY) below.
# Named _ID, not _KEY: cdxgen's own security audit flagged "KEY" as
# credential-like in a supplier's scan log, which would be a confusing thing
# to see about an internal bookkeeping value.
#
# Scope: only a stable, repeatedly-scanned host path (--target / current
# folder). A --git clone or zip extract goes into a fresh temp dir every run
# (CLEANUP_DIRS is non-empty for those), so there is no "next scan of the
# same tree" to hand a stale record to — setup_guard_state is a no-op there.
#
# The state directory is keyed by a hash of the resolved path, but a hash
# collision (or, with the weaker cksum, a real one) must never make this
# clean up the wrong folder's files: the recorded path is checked for an
# exact match before anything is touched.
#
# A record is <key>/owner, path and image, written here only, and <key>/snap,
# the snapshot build-prep.sh writes. A container is given only its own
# <key>/snap (at /bomlens-state/<key>), never the state folder itself, so a
# scan's build cannot write a record for another folder or change who owns
# its own. The state folder is bomlens/scan-guard, which earlier releases
# did not use, so it holds no record a container wrote outside a snap/.
guard_hash() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum 2>/dev/null | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 2>/dev/null | awk '{print $1}'
    else
        return 1
    fi
}
GUARD_ID=""
setup_guard_state() {
    [ "${#CLEANUP_DIRS[@]}" -eq 0 ] || return 0
    mkdir -p "$GUARD_STATE_DIR" 2>/dev/null || return 0
    _gsd_real=$(cd "$GUARD_STATE_DIR" 2>/dev/null && pwd -P) || return 0
    [ -z "$_gsd_real" ] || GUARD_STATE_DIR="$_gsd_real"
    local target_real target_host key new_key owner_file owner ps_out ps_rc recorded_path recorded_image cleanup_image cleanup_name
    target_real=$(cd "$SCAN_INPUT_DIR" 2>/dev/null && pwd -P) || return 0
    # The record's key is the folder lock's (source_lock_key of the host
    # path), so the web UI finds the same record; an older record keyed by
    # the path as written is still read (guard_record_restore_keys).
    target_host=$(hostpath "$target_real")
    new_key=$(source_lock_key "$target_host") || return 0
    [ -n "$new_key" ] || return 0
    # Each record to finish, under either key, newest snapshot first
    # (guard_record_restore_keys), so neither snapshot is left.
    local restore_keys
    restore_keys=$(guard_record_restore_keys "$target_host" "$target_real") || return 0
    for key in $restore_keys; do
        owner_file="$GUARD_STATE_DIR/$key/owner"
        if [ -L "$GUARD_STATE_DIR/$key" ] || [ -L "$owner_file" ] || [ -L "$GUARD_STATE_DIR/$key/path" ] \
           || [ -L "$GUARD_STATE_DIR/$key/image" ] || [ -L "$GUARD_STATE_DIR/$key/snap" ]; then
            log_warn "found a leftover-cleanup record for this folder that this tool did not write; leaving it in place."
            return 0
        fi
        if [ -f "$owner_file" ]; then
            owner=$(cat "$owner_file" 2>/dev/null)
            recorded_path=$(cat "$GUARD_STATE_DIR/$key/path" 2>/dev/null)
            # The web UI writes the host path, in its own form.
            if [ "$recorded_path" != "$target_real" ] && [ -n "$recorded_path" ] \
               && [ "$(source_lock_key "$recorded_path")" = "$new_key" ]; then
                recorded_path="$target_real"
            fi
            if [ -z "$owner" ] || [ "$recorded_path" != "$target_real" ] || ! command -v docker >/dev/null 2>&1; then
                log_warn "found a leftover-cleanup record for this folder that does not match it (or cannot be confirmed); leaving it in place."
                return 0
            fi
            ps_out=$("${DOCKER_ENV[@]}" docker ps --filter "name=^${owner}\$" --format '{{.Names}}' 2>/dev/null)
            ps_rc=$?
            if [ "$ps_rc" -ne 0 ]; then
                log_warn "could not confirm whether a previous scan of this folder ($owner) is still running; leaving its leftovers in place this time."
                return 0
            fi
            if [ -n "$ps_out" ]; then
                # This scan holds the folder's lock (take_source_lock), so no other
                # command-line scan of it is running: this is a container an
                # earlier scan left running when it was stopped outright, or a web
                # UI scan of the same folder. It still changes the folder, so wait
                # for it; when it ends it puts the folder back itself.
                echo "[INFO] Another scan container is still working in this folder ($owner): one an earlier scan left running when it was stopped, or a web UI scan of the same folder. This scan waits for it to end. To end a leftover one now: docker stop $owner"
                while [ -n "$ps_out" ]; do
                    sleep 2
                    ps_out=$("${DOCKER_ENV[@]}" docker ps --filter "name=^${owner}\$" --format '{{.Names}}' 2>/dev/null) || {
                        log_warn "could not confirm whether the earlier scan container ($owner) is still running; leaving its leftovers in place this time. Run the scan again once it has ended (docker ps)."
                        return 0
                    }
                done
                # It finished on its own and removed its record: nothing to clean up.
                [ -f "$owner_file" ] || owner=""
            fi
            if [ -n "$owner" ]; then
                # Confirmed gone and the path matches: finish what it started
                # (guard_restore, reused via build-prep.sh's restore-only mode)
                # before this run's own guard takes over the same slot. Reuses that
                # run's own cdxgen image (recorded below), or the already-local
                # postprocess image, rather than pulling anything new just for
                # cleanup: an offline host must not fail a scan over this.
                recorded_image=$(cat "$GUARD_STATE_DIR/$key/image" 2>/dev/null)
                cleanup_image=""
                if [ -n "$recorded_image" ] && "${DOCKER_ENV[@]}" docker image inspect "$recorded_image" >/dev/null 2>&1; then
                    cleanup_image="$recorded_image"
                elif "${DOCKER_ENV[@]}" docker image inspect "$POSTPROCESS_IMAGE" >/dev/null 2>&1; then
                    cleanup_image="$POSTPROCESS_IMAGE"
                fi
                if [ -z "$cleanup_image" ]; then
                    log_warn "no locally available image to clean up a previous interrupted scan's leftovers with; leaving them in place."
                    return 0
                fi
                echo "[INFO] cleaning up build artifacts a previous, interrupted scan of this folder left behind..."
                mkdir -p "$GUARD_STATE_DIR/$key/snap" 2>/dev/null || return 0
                # The record names the cleanup container while it runs, so a scan
                # started meanwhile waits for it.
                cleanup_name="bomlens-guard-$$-${RANDOM}${RANDOM}"
                if ! printf '%s\n' "$cleanup_name" > "$owner_file" 2>/dev/null; then
                    log_warn "could not write the leftover-cleanup record under $GUARD_STATE_DIR; leaving a previous interrupted scan's leftovers in place."
                    return 0
                fi
                # One an earlier cleanup created and never started stays
                # Created: removed first, by its label (which no cancel
                # sweep matches, so a running restore is never cut short).
                guard_remove_created "$key"
                "${DOCKER_ENV[@]}" docker run --rm -u 0:0 --name "$cleanup_name" --label "bomlens.guard=$key" \
                    -v "$(hostpath "$SCAN_INPUT_DIR")":/app \
                    -v "$(hostpath "$GUARD_STATE_DIR/$key/snap")":"/bomlens-state/$key" \
                    -v "$(hostpath "$BUILD_PREP")":/tmp/build-prep.sh:ro \
                    -e BOMLENS_GUARD_RESTORE_ONLY=1 -e "BOMLENS_GUARD_ID=$key" \
                    --entrypoint sh "$cleanup_image" /tmp/build-prep.sh /app >/dev/null 2>&1 || true
                # A finished cleanup removes the snapshot. One still there did
                # not finish: the record stays for the next scan, and this run
                # writes none (it would take the snapshot's place).
                if [ -f "$GUARD_STATE_DIR/$key/snap/files.before" ]; then
                    log_warn "the cleanup of what a previous, interrupted scan of this folder left did not finish; leaving the rest in place for the next scan."
                    return 0
                fi
                # An older record is not needed once put back.
                if [ "$key" != "$new_key" ] && [ ! -f "$GUARD_STATE_DIR/$key/snap/files.before" ]; then
                    rm -rf -- "${GUARD_STATE_DIR:?}/$key" 2>/dev/null || true
                fi
            fi
        fi
    done
    key="$new_key"
    mkdir -p "$GUARD_STATE_DIR/$key/snap" 2>/dev/null || return 0
    printf '%s\n' "$RUNNING_CONTAINER_NAME" > "$GUARD_STATE_DIR/$key/owner" 2>/dev/null || return 0
    printf '%s\n' "$target_host" > "$GUARD_STATE_DIR/$key/path" 2>/dev/null || return 0
    printf '%s\n' "$CDX_IMG" > "$GUARD_STATE_DIR/$key/image" 2>/dev/null || return 0
    GUARD_ID="$key"
}

# guard_record_restore_keys HOST_PATH [AS_WRITTEN]: the keys of a folder's
# leftover-cleanup records to finish, one per line: source_lock_key of its
# host path (the key written now) and, when that record is there, the SHA-256
# of the path as written (AS_WRITTEN, else HOST_PATH), the key an older
# version used. The one with the newer snapshot comes first: it saved the
# files as the earlier scan left them. The same function is in
# docker/entrypoint.sh; keep the two in step.
guard_record_restore_keys() {
    local new old
    new=$(source_lock_key "$1") || return 1
    [ -n "$new" ] || return 1
    old=$(printf '%s' "${2:-$1}" | guard_hash) || old=""
    if [ -n "$old" ] && [ "$old" != "$new" ] \
       && { [ -e "$GUARD_STATE_DIR/$old" ] || [ -L "$GUARD_STATE_DIR/$old" ]; }; then
        if [ "$GUARD_STATE_DIR/$old/snap/files.before" -nt "$GUARD_STATE_DIR/$new/snap/files.before" ]; then
            printf '%s\n%s\n' "$old" "$new"
        else
            printf '%s\n%s\n' "$new" "$old"
        fi
        return 0
    fi
    printf '%s\n' "$new"
}

# guard_remove_created KEY: remove the cleanup containers of the record KEY
# that were created and never started.
guard_remove_created() {
    local ids
    ids=$("${DOCKER_ENV[@]}" docker ps -aq --filter "label=bomlens.guard=$1" --filter status=created 2>/dev/null) || return 0
    # shellcheck disable=SC2086  # one id per word
    [ -z "$ids" ] || "${DOCKER_ENV[@]}" docker rm -f $ids >/dev/null 2>&1 || true
}

# drop_unused_guard_state OWNER: after the stage 1 container has exited, remove
# this run's record when its snapshot folder holds no snapshot: build-prep.sh
# never took one (the container did not start, or stopped before
# build-prep.sh ran), or it finished and emptied the folder. One stopped
# after the snapshot keeps it for the next scan to finish.
drop_unused_guard_state() {
    [ -n "$GUARD_ID" ] || return 0
    local d="$GUARD_STATE_DIR/$GUARD_ID"
    if [ -d "$d" ] && [ ! -f "$d/snap/files.before" ] \
       && [ "$(cat "$d/owner" 2>/dev/null)" = "$1" ]; then
        rm -rf -- "$d" 2>/dev/null || true
    fi
    GUARD_ID=""
}

# One scan at a time per source folder. Stage 1 resolves dependencies in the
# folder itself (a Cargo.lock or go.sum is written there and removed again by
# the source-tree guard), and later steps read the folder to grade the result.
# A second scan of the same folder, with another --version or other options,
# waits here until the first has finished, so neither one records or reads the
# other's working files. The lock sits beside the guard-state record, keyed the
# same way, and holds the scan's process id and where it runs ("cli" here). A
# lock whose scan is gone (killed outright, so no trap ran) is taken over, as
# take_scan_lock does for the result folder. Scope: the same as
# setup_guard_state, a folder the user named, not a --git clone or archive
# extract (a new temp folder each run).
SOURCE_LOCK_DIR=""
SOURCE_LOCK_HELD=0
release_source_lock() {
    if [ "${SOURCE_LOCK_HELD:-0}" = "1" ]; then
        rm -rf -- "$SOURCE_LOCK_DIR" 2>/dev/null || true
        SOURCE_LOCK_HELD=0
    fi
}
# source_lock_holder_gone PID ORIGIN: true when the scan that holds the lock is
# known to have ended. A lock this process wrote before an exec of itself
# (same PID) counts as gone, so the rerun takes it back.
source_lock_holder_gone() {
    local pid="$1" origin="$2" ps_out rc
    case "$origin" in
        container\ *)
            # Written by a scan inside a container (the web UI): gone when
            # that container no longer runs, or when the scan process in it
            # has ended. Unconfirmed counts as running.
            command -v docker >/dev/null 2>&1 || return 1
            ps_out=$("${DOCKER_ENV[@]}" docker ps -q --no-trunc --filter "id=${origin#container }" 2>/dev/null) || return 1
            [ -n "$ps_out" ] || return 0
            # The container runs; the scan in it may have been stopped
            # outright while the container stayed up (the web UI's own one).
            rc=0
            "${DOCKER_ENV[@]}" docker exec "${origin#container }" sh -c 'kill -0 "$1" 2>/dev/null || [ -d "/proc/$1" ]' _ "$pid" >/dev/null 2>&1 || rc=$?
            [ "$rc" = 1 ] ;;
        *)
            [ "$pid" = "$$" ] && return 0
            ! kill -0 "$pid" 2>/dev/null ;;
    esac
}
# source_lock_key PATH: the key of a folder's lock, from its host path
# (hostpath: C:/Users/... under Git Bash). The path is put in one form first, so
# the command line and the web UI (docker/entrypoint.sh, which hashes the host
# path the web server hands it) find the same lock for the same folder:
# backslashes become slashes, a Windows drive path is lower-cased (names are not
# case-sensitive there), and a trailing slash is dropped. The same function is
# in docker/entrypoint.sh; keep the two in step.
source_lock_key() {
    local p
    p=$(printf '%s' "$1" | tr '\\' '/')
    case "$p" in
        [A-Za-z]:|[A-Za-z]:/*) p=$(printf '%s' "$p" | tr '[:upper:]' '[:lower:]') ;;
    esac
    while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do
        case "$p" in [a-z]:/) break ;; esac
        p="${p%/}"
    done
    case "$p" in [a-z]:) p="$p/" ;; esac
    printf '%s' "$p" | guard_hash
}
take_source_lock() {
    [ "${#CLEANUP_DIRS[@]}" -eq 0 ] || return 0
    mkdir -p "$GUARD_STATE_DIR" 2>/dev/null || return 0
    _gsd_real=$(cd "$GUARD_STATE_DIR" 2>/dev/null && pwd -P) || return 0
    [ -z "$_gsd_real" ] || GUARD_STATE_DIR="$_gsd_real"
    local target_real key pid origin who said=0 empty_polls=0
    target_real=$(cd "$SCAN_INPUT_DIR" 2>/dev/null && pwd -P) || return 0
    key=$(source_lock_key "$(hostpath "$target_real")") || return 0
    [ -n "$key" ] || return 0
    SOURCE_LOCK_DIR="$GUARD_STATE_DIR/$key.lock"
    while :; do
        if mkdir "$SOURCE_LOCK_DIR" 2>/dev/null; then
            echo "$$" > "$SOURCE_LOCK_DIR/pid" 2>/dev/null || true
            echo "cli" > "$SOURCE_LOCK_DIR/origin" 2>/dev/null || true
            SOURCE_LOCK_HELD=1
            [ "$said" = 0 ] || echo "[INFO] The earlier scan of this folder has finished; this scan starts now."
            return 0
        fi
        pid="$(cat "$SOURCE_LOCK_DIR/pid" 2>/dev/null || true)"
        origin="$(cat "$SOURCE_LOCK_DIR/origin" 2>/dev/null || true)"
        case "$pid" in *[!0-9]*) pid="" ;; esac
        if [ -z "$pid" ]; then
            # Another scan made the lock a moment ago and has not written its
            # id yet; one left without an id for longer is taken over.
            empty_polls=$((empty_polls + 1))
            if [ "$empty_polls" -ge 10 ]; then
                rm -rf -- "$SOURCE_LOCK_DIR" 2>/dev/null || true
                empty_polls=0
                continue
            fi
        elif source_lock_holder_gone "$pid" "$origin"; then
            rm -rf -- "$SOURCE_LOCK_DIR" 2>/dev/null || true
            continue
        elif [ "$said" = 0 ]; then
            case "$origin" in
                container\ *) who="a web UI scan" ;;
                *) who="process $pid" ;;
            esac
            echo "[INFO] Another scan of this folder is running ($who); this scan waits for it to finish, so that neither one sees the other's build files. Press Ctrl+C to stop waiting."
            said=1
        fi
        sleep 1
    done
}

# A reproducible (--byte-stable) build must not resolve dependency licenses over
# the network: registry availability (e.g. pkg.go.dev) varies between runs, so a
# license fetched in one scan but not the next would make two otherwise-identical
# scans differ. Pin the lookup off for byte-stable scans.
FETCH_LICENSE="${FETCH_LICENSE:-true}"
case "$DETECTION" in
    build|static|auto) ;;
    *) log_error "--detection takes build, static or auto (got '$DETECTION')."; exit 1 ;;
esac
[ "$BYTE_STABLE" = "true" ] && FETCH_LICENSE="false"
# EPSS + CISA KEV enrichment defaults on, but the host setting must reach the
# post-process container so SECURITY_ENRICH=false works for air-gapped runs.
SECURITY_ENRICH="${SECURITY_ENRICH:-true}"
# Web UI's CVE/package lookup (GET /advisory, /package-advisories) talks to
# OSV.dev on demand; same default-on, host-setting-must-reach-the-container
# story as SECURITY_ENRICH, but read directly by server.py rather than by
# entrypoint.sh (see docker/web/server.py's external_lookup_capable()).
EXTERNAL_LOOKUP="${EXTERNAL_LOOKUP:-true}"

# Normalize the report language: only en (default) or ko reach the container. An
# unknown value is a user typo, so warn and fall back to English rather than
# silently producing an English report the user did not expect.
case "$REPORT_LANG" in
    en|ko) ;;
    *) log_warn "--lang '$REPORT_LANG' not supported (use en or ko); defaulting to en."; REPORT_LANG="en" ;;
esac

# Normalize the conformance profile the same way: default, skt-submission or
# bsi-tr-03183-2 reach the container, anything else is a typo.
case "$CONFORMANCE_PROFILE" in
    default|skt-submission|bsi-tr-03183-2) ;;
    *) log_warn "--conformance-profile '$CONFORMANCE_PROFILE' not supported (use default, skt-submission or bsi-tr-03183-2); defaulting to default."; CONFORMANCE_PROFILE="default" ;;
esac

# Source match review settings of --identify-vendored: the files named on the host are mounted.
vendored_env() {
    local d f
    [ "$IDENTIFY_VENDORED" = "true" ] || return 0
    printf ' -e SCANOSS_SNIPPETS=%q' "${SCANOSS_SNIPPETS:-}"
    [ -z "${SCANOSS_MIN_FILES:-}" ] || printf ' -e SCANOSS_MIN_FILES=%q' "$SCANOSS_MIN_FILES"
    if [ -n "${SCANOSS_VERSION_INDEX:-}" ]; then
        d="$(cd "$(dirname "$SCANOSS_VERSION_INDEX")" && pwd)"; f="$(basename "$SCANOSS_VERSION_INDEX")"
        printf ' -v %q:/vendored-in/versions.sqlite3:ro -e SCANOSS_VERSION_INDEX=/vendored-in/versions.sqlite3' "$(hostpath "$d/$f")"
    fi
    if [ -n "${SCANOSS_DECISIONS:-}" ]; then
        d="$(cd "$(dirname "$SCANOSS_DECISIONS")" && pwd)"; f="$(basename "$SCANOSS_DECISIONS")"
        printf ' -v %q:/vendored-in/decisions.json:ro -e SCANOSS_DECISIONS=/vendored-in/decisions.json' "$(hostpath "$d/$f")"
    fi
    if [ -n "${SCANOSS_RAW_OUT:-}" ]; then
        d="$(cd "$(dirname "$SCANOSS_RAW_OUT")" && pwd)"; f="$(basename "$SCANOSS_RAW_OUT")"
        printf ' -v %q:/vendored-out -e SCANOSS_RAW_OUT=/vendored-out/%q' "$(hostpath "$d")" "$f"
    fi
}

# BOMLENS_JAVA_FINGERPRINT_DB: the database of Java class fingerprints
# (docker/lib/javafp.py), mounted read-only at a fixed container path.
java_fingerprint_env() {
    local d
    [ -n "${BOMLENS_JAVA_FINGERPRINT_DB:-}" ] || return 0
    d="$(cd "$(dirname "$BOMLENS_JAVA_FINGERPRINT_DB")" && pwd)"
    printf ' -v %q:/java-fingerprint-in/fingerprints.db:ro -e BOMLENS_JAVA_FINGERPRINT_DB=/java-fingerprint-in/fingerprints.db' \
        "$(hostpath "$d/$(basename "$BOMLENS_JAVA_FINGERPRINT_DB")")"
}

# Common -e flags for the post-process image.
# HOST_UID/HOST_GID let the (root) container chown artifacts back to the calling
# user, so Linux hosts/CI runners can read them (macOS Docker maps UIDs already).
pp_env() {
    local _pp_words
    _pp_words="$(_pp_env_words)"
    # The local match engine needs no key: its name is not passed at all.
    [ -z "${ME_FLAGS:-}" ] || _pp_words="${_pp_words// -e SCANOSS_API_KEY / }"
    printf '%s' "$_pp_words"
}
_pp_env_words() {
    # SCANOSS_API_KEY and API_KEY are forwarded by NAME ONLY (no =value), so the
    # secret never lands on the `docker run` argv where a local `ps` could read
    # it. Their values ride the exported shell env (see the export before each
    # `docker run`), matching the web-server path. Non-secret fields keep =value.
    printf ' -e GENERATE_NOTICE=%s -e GENERATE_SECURITY=%s -e GENERATE_SPDX=%s -e GENERATE_SPDX3_SBOM=%s -e SECURITY_ENRICH=%s -e GENERATE_REPORT=%s -e DEEP_LICENSE=%s -e IDENTIFY_VENDORED=%s -e SCANOSS_API_URL=%q -e SCANOSS_API_KEY -e SIGN_SBOM=%s -e BYTE_STABLE=%s -e REPORT_LANG=%s -e UPLOAD_ENABLED=%s -e PROJECT_NAME=%q -e PROJECT_VERSION=%q -e HOST_OUTPUT_DIR=/host-output -e HOST_UID=%s -e HOST_GID=%s -e API_KEY -e API_URL=%q -e UPLOAD_TARGET=%q -e TRUSCA_PROJECT_ID=%q -e TRUSCA_REF=%q -e TRUSCA_RELEASE=%q -e ENRICH_CDXGEN=%s -e ENRICH_EOL=%s -e ENRICH_MALICIOUS=%s -e STALENESS_ENRICH=%s -e DEEP_CVE=%s -e SECURITY_NVD_VERIFY=%s -e ENRICH_HF_SECURITY=%s -e VERIFY_MODEL_WEIGHTS=%s -e AIBOM_VERIFY_MAX_FILES=%q -e AIBOM_VERIFY_MAX_BYTES=%q -e AIBOM_DATASET_DEPTH=%q -e AIBOM_DATASET_MAX_LOOKUPS=%q -e GENERATE_SPDX3=%s -e AI_USAGE_CONTEXT=%q -e PROJECT_LICENSE=%q -e SBOM_AUTHOR=%q -e PRODUCT_SUPPLIER=%q -e SRC_TREE_EXCLUDE=%q -e SOURCE_TREE_MAX=%q -e SOURCE_SNAPSHOT_MAX_TOTAL=%q -e SOURCE_SNAPSHOT_MAX_FILE=%q -e SOURCE_SNAPSHOT_MAX_FILES=%q -e FW_VERSTR_MAX_FILES=%q -e FW_VERSTR_MAX_BYTES=%q -e FW_ELF_MAX_FILES=%q -e FW_KERNEL_MAX_FILES=%q -e FW_KERNEL_MAX_BYTES=%q -e FW_KERNEL_MAX_VERSIONS=%q -e FW_EXTRA_ROOTS=%q -e FW_MAX_EXTRA_ROOTS=%q -e FW_CONTAINER_MEMBERSHIP=%q -e FW_BINKB_MAX_FILES=%q -e FW_BINKB_MAX_BYTES=%q -e FW_BINKB_TRUST_NEWEST=%q -e FW_LOW_CONFIDENCE_CVE=%q -e PURL_MIN_PCT=%q -e LICENSE_MIN_PCT=%q -e HASH_MIN_PCT=%q -e FIELD_MIN_PCT=%q -e CONFORMANCE_PROFILE=%s -e PURL_RESOLVE=%s -e PURL_RESOLVE_IGNORE -e PURL_RESOLVE_BUDGET -e LICENSE_REGISTRY=%s -e REACHABILITY=%s -e REACHABILITY_NONCE=%s -e LICENSE_REGISTRY_VERIFY -e LICENSE_REGISTRY_BUDGET -e LICENSE_REGISTRY_API -e LICENSE_REGISTRY_EXCLUDE -e DEEP_LICENSE_MAX_FILES -e DEEP_LICENSE_TIMEOUT -e BOMLENS_DEEP_LICENSE_ALL' \
        "$GENERATE_NOTICE" "$GENERATE_SECURITY" "$GENERATE_SPDX" "$GENERATE_SPDX3_SBOM" "$SECURITY_ENRICH" "$GENERATE_REPORT" "$DEEP_LICENSE" "$IDENTIFY_VENDORED" "$SCANOSS_API_URL" "$SIGN_SBOM" "$BYTE_STABLE" "$REPORT_LANG" "$UPLOAD_VAR" "$PROJECT_NAME" "$PROJECT_VERSION" "${HANDBACK_UID:-$(id -u)}" "${HANDBACK_GID:-$(id -g)}" "$SERVER_URL" "$UPLOAD_TARGET" "$TRUSCA_PROJECT_ID" "$TRUSCA_REF" "$TRUSCA_RELEASE" "${ENRICH_CDXGEN:-true}" "${ENRICH_EOL:-true}" "${ENRICH_MALICIOUS:-true}" "${STALENESS_ENRICH:-false}" "$DEEP_CVE" "${SECURITY_NVD_VERIFY:-false}" "${ENRICH_HF_SECURITY:-true}" "$VERIFY_WEIGHTS" "${AIBOM_VERIFY_MAX_FILES:-}" "${AIBOM_VERIFY_MAX_BYTES:-}" "${AIBOM_DATASET_DEPTH:-}" "${AIBOM_DATASET_MAX_LOOKUPS:-}" "$GENERATE_SPDX3" "${USAGE_CONTEXT:-${AI_USAGE_CONTEXT:-}}" "${PROJECT_LICENSE:-}" "${SBOM_AUTHOR:-}" "${PRODUCT_SUPPLIER:-}" "${SRC_TREE_EXCLUDE:-}" \
        "${SOURCE_TREE_MAX:-}" "${SOURCE_SNAPSHOT_MAX_TOTAL:-}" "${SOURCE_SNAPSHOT_MAX_FILE:-}" "${SOURCE_SNAPSHOT_MAX_FILES:-}" \
        "${FW_VERSTR_MAX_FILES:-}" "${FW_VERSTR_MAX_BYTES:-}" "${FW_ELF_MAX_FILES:-}" \
        "${FW_KERNEL_MAX_FILES:-}" "${FW_KERNEL_MAX_BYTES:-}" "${FW_KERNEL_MAX_VERSIONS:-}" \
        "${FW_EXTRA_ROOTS:-}" "${FW_MAX_EXTRA_ROOTS:-}" "${FW_CONTAINER_MEMBERSHIP:-}" \
        "${FW_BINKB_MAX_FILES:-}" "${FW_BINKB_MAX_BYTES:-}" "${FW_BINKB_TRUST_NEWEST:-}" "${FW_LOW_CONFIDENCE_CVE:-}" \
        "${PURL_MIN_PCT:-}" "${LICENSE_MIN_PCT:-}" "${HASH_MIN_PCT:-}" "${FIELD_MIN_PCT:-}" "$CONFORMANCE_PROFILE" "${PURL_RESOLVE:-false}" "${LICENSE_REGISTRY:-false}" "$REACHABILITY" "$REACHABILITY_NONCE"
    printf ' -e PROJECT_PURL=%q -e PROJECT_FIRST_PARTY=%q -e PROJECT_FIRST_PARTY_SHA512=%q' \
        "${PROJECT_PURL:-}" "${PROJECT_FIRST_PARTY:-}" "${PROJECT_FIRST_PARTY_SHA512:-}"
    printf ' -e CYCLONEDX_SPEC_VERSION=%s' "$CDX_SPEC_VERSION"
    vendored_env
    java_fingerprint_env
    # CocoaPods pods get their licence from the trunk podspecs in post-processing
    # (identify-cocoapods.sh), under the same switch as the language scan's lookup.
    printf ' -e FETCH_LICENSE=%s -e COCOAPODS_CDN_URL -e COCOAPODS_LICENSE_BUDGET' "${FETCH_LICENSE:-true}"
    printf ' -e ANALYZE_CPE_INDEX=%s' "${ANALYZE_CPE_INDEX:-false}"
    printf ' -e MODEL_RESOLVE=%s -e MODEL_RESOLVE_MAX -e MODEL_RESOLVE_BUDGET' "${MODEL_RESOLVE:-false}"
    # The hub lookup reads private and gated models with the token, and a mirror
    # when HF_ENDPOINT is set. Names only, so the token never lands on argv.
    if [ "${MODEL_RESOLVE:-false}" = "true" ]; then
        [ -z "$HF_TOKEN" ] || printf ' -e HF_TOKEN'
        [ -z "${HF_ENDPOINT:-}" ] || printf ' -e HF_ENDPOINT'
    fi
    # Switches read by the scan itself: keep the kernel modules a package owns,
    # and leave the purls of identified components alone. By name, so one that
    # is not set stays unset in the container.
    printf ' -e FW_DROP_OWNED -e ENRICH_UPSTREAM_PURL'
    # Proxy, Trivy database and EPSS/KEV settings, by name.
    printf ' %s' "$(stage2_network_env_args)"
    # Debian package licenses from Trivy (image/rootfs scans), on unless set false.
    printf ' -e BOMLENS_OS_LICENSES'
    # A root filesystem scan reads the container stores in it only when this is 1.
    printf ' -e BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES'
    # SBOM_TRIVY_CACHE: a host folder kept as Trivy's cache, so its database
    # is downloaded once rather than on every scan (or put there for an
    # offline host, with TRIVY_SKIP_DB_UPDATE=true).
    local _tc=() _l
    while IFS= read -r _l; do _tc+=("$_l"); done < <(trivy_cache_args)
    [ "${#_tc[@]}" -eq 4 ] && printf ' -v %q -e TRIVY_CACHE_DIR=/trivy-cache' "$(hostpath "${_tc[1]%:/trivy-cache}"):/trivy-cache"
    # SBOM_GO_VULNDB: a Go vulnerability database export on this host, read
    # in place of the snapshot in the image (mounted read-only).
    local _gv=()
    while IFS= read -r _l; do _gv+=("$_l"); done < <(go_vulndb_mount)
    if [ "${#_gv[@]}" -eq 2 ]; then
        printf ' -v %q -e BOMLENS_GO_VULNDB_PATH=%s' "$(hostpath "${_gv[0]}"):${_gv[1]}:ro" "${_gv[1]}"
    fi
    extra_ca_run
}

# The docker CLI forwards a name-only `-e VAR` from its own environment, so the
# secret values must be exported for pp_env/cosign_run to carry them. API_KEY is
# the resolved DEFAULT_API_KEY; the others come straight from the host env.
# True when the CycloneDX file lists at least one component. Uses jq when the
# host has it; otherwise looks for a package URL, which every component the
# fallback scan writes carries.
sbom_has_components() {
    [ -s "$1" ] || return 1
    if command -v jq >/dev/null 2>&1; then
        [ "$(jq '[.components[]?] | length' "$1" 2>/dev/null || echo 0)" -gt 0 ]
    else
        grep -q '"purl"' "$1" 2>/dev/null
    fi
}

export_scan_secrets() { export API_KEY="$DEFAULT_API_KEY" SCANOSS_API_KEY COSIGN_PASSWORD; }

# cosign key mount + env, only when --sign is set with a real key. The private
# key dir is mounted READ-ONLY and the password comes from the host env — never
# hardcoded (credentials must not be baked in). Without this the container's COSIGN_KEY is
# unset and entrypoint.sh skips signing, so `--sign` produced no .sig.
cosign_run() {
    [ "$SIGN_SBOM" = "true" ] && [ -n "${COSIGN_KEY:-}" ] && [ -f "$COSIGN_KEY" ] || return 0
    local d f
    d="$(hostpath "$(cd "$(dirname "$COSIGN_KEY")" && pwd)")"; f="$(basename "$COSIGN_KEY")"
    # COSIGN_KEY is a container path (safe as a value); COSIGN_PASSWORD is the
    # secret and is forwarded by name only (value via the exported env).
    printf ' -v %q:/cosign:ro -e COSIGN_KEY=%q -e COSIGN_PASSWORD' "$d" "/cosign/$f"
}

# --vex: the received document alone is mounted read-only (not the folder it
# sits in, which may hold unrelated files) and named by its container path;
# import-vex.py reads it after the SBOM exists.
# It always appears at the fixed container path /vex-in/vex.json: this string is
# expanded unquoted inside an eval'd command line, and an env value built from
# the user's file name that ends in a space leaves a trailing backslash from %q
# which joins the next token into the same word. The name stays only in the -v
# source, where it is followed by the constant mount path.
vex_run() {
    [ -n "$VEX_FILE" ] || return 0
    local d f
    d="$(cd "$(dirname "$VEX_FILE")" && pwd)"; f="$(basename "$VEX_FILE")"
    printf ' -v %q:/vex-in/vex.json:ro -e VEX_FILE=/vex-in/vex.json' "$(hostpath "$d/$f")"
}

# --ai-declare: mounted the same way as --vex, one file, read-only, at a fixed
# container path (see the comment above for why the user's name is kept out of
# the env value).
declare_run() {
    [ -n "$AI_DECLARE_FILE" ] || return 0
    local d f
    d="$(cd "$(dirname "$AI_DECLARE_FILE")" && pwd)"; f="$(basename "$AI_DECLARE_FILE")"
    printf ' -v %q:/declare-in/declaration.json:ro -e AI_DECLARATION_FILE=/declare-in/declaration.json' "$(hostpath "$d/$f")"
}

# --component-versions: mounted the same way as --vex, one file, read-only, at
# a fixed container path. component-versions.py validates its content.
component_versions_run() {
    [ -n "$COMPONENT_VERSIONS_FILE" ] || return 0
    local d f
    d="$(cd "$(dirname "$COMPONENT_VERSIONS_FILE")" && pwd)"; f="$(basename "$COMPONENT_VERSIONS_FILE")"
    printf ' -v %q:/component-versions-in/versions.csv:ro -e COMPONENT_VERSIONS_FILE=/component-versions-in/versions.csv' "$(hostpath "$d/$f")"
}

# --binary-kb and --kb-decisions: the base (a file or the folder holding it) and
# the review file are mounted read-only at fixed container paths; the container
# opens the base read-only and checks every review entry.
binary_kb_run() {
    local d f
    if [ -n "$BINARY_KB_PATH" ]; then
        if [ -d "$BINARY_KB_PATH" ]; then
            printf ' -v %q:/binary-kb-in:ro -e FW_BINARY_KB=/binary-kb-in' "$(hostpath "$(cd "$BINARY_KB_PATH" && pwd)")"
        else
            d="$(cd "$(dirname "$BINARY_KB_PATH")" && pwd)"; f="$(basename "$BINARY_KB_PATH")"
            printf ' -v %q:/binary-kb-in:ro -e FW_BINARY_KB=/binary-kb-in/%q' "$(hostpath "$d")" "$f"
        fi
    fi
    if [ -n "$BINARY_KB_DECISIONS" ]; then
        d="$(cd "$(dirname "$BINARY_KB_DECISIONS")" && pwd)"; f="$(basename "$BINARY_KB_DECISIONS")"
        printf ' -v %q:/kb-decisions-in/decisions.json:ro -e FW_BINARY_KB_DECISIONS=/kb-decisions-in/decisions.json' "$(hostpath "$d/$f")"
    fi
}

# --components: each file is mounted on its own, read-only, at a fixed container
# path (/components-in/<n>.cdx.json), for the reason given at vex_run. The
# names the user gave travel by name only (-e DECLARED_COMPONENTS_LABELS, the
# value read from this process's environment, set where the files are
# checked), so a name with a space never reaches the eval'd command line.
components_run() {
    if [ "$NO_COMPONENTS" = "true" ]; then
        printf ' -e DECLARED_COMPONENTS_SKIP=1'
        return 0
    fi
    [ "${#COMPONENTS_FILES[@]}" -gt 0 ] || return 0
    local d f i=0 list=""
    for f in "${COMPONENTS_FILES[@]}"; do
        d="$(cd "$(dirname "$f")" && pwd)"
        printf ' -v %q:/components-in/%d.cdx.json:ro' "$(hostpath "$d/$(basename "$f")")" "$i"
        list="${list:+$list }/components-in/$i.cdx.json"
        i=$((i + 1))
    done
    printf ' -e DECLARED_COMPONENTS_FILES=%q -e DECLARED_COMPONENTS_LABELS' "$list"
}

# --model-sbom: each file is mounted read-only under an index name (a name with
# a space or a quote never reaches the eval'd command line), and the container
# is told the paths and, by name, the labels (set where the files are checked).
model_sbom_run() {
    [ "${#MODEL_SBOM_FILES[@]}" -gt 0 ] || return 0
    local d f i=0 list=""
    for f in "${MODEL_SBOM_FILES[@]}"; do
        d="$(cd "$(dirname "$f")" && pwd)"
        printf ' -v %q:/model-sbom-in/%d.cdx.json:ro' "$(hostpath "$d/$(basename "$f")")" "$i"
        list="${list:+$list }/model-sbom-in/$i.cdx.json"
        i=$((i + 1))
    done
    printf ' -e MODEL_SBOM_FILES=%q -e MODEL_SBOM_LABELS' "$list"
}

# --exclude: the excluded paths, for the declared-components step's messages.
# By name only, as DECLARED_COMPONENTS_LABELS above (the value is the exported
# newline-separated list, set where the copy without them is made).
exclude_run() {
    [ -n "${SCAN_EXCLUDE_PATHS:-}" ] || return 0
    printf ' -e SCAN_EXCLUDE_PATHS'
}

# --fail-on: the conditions travel to the container as one comma-separated value.
# Each is from a closed list (checked when the option is read), so none holds a
# space or a shell-special character.
gate_run() {
    [ "${#FAIL_ON[@]}" -gt 0 ] || return 0
    local joined; joined="$(IFS=,; printf '%s' "${FAIL_ON[*]}")"
    printf ' -e FAIL_ON=%q' "$joined"
}

# ========================================================
# Detect target type
# ========================================================
# Recognize a firmware blob by extension, or (if `file` is on the host) by magic.
# ---------------------------------------------------------------------------
# AI model weight files
#
# A model file is not an archive of packages: syft reads it as one opaque file
# and finds nothing to list, so BINARY mode returns an empty SBOM. MODELFILE
# mode reads the file's own header instead.
#
# Extensions only, and .bin is deliberately absent: it names both a PyTorch
# checkpoint and a firmware image, and --target already routes it to firmware.
# Pass such a file with --model-file to have it read as a model.
is_model_file() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        *.gguf|*.safetensors|*.onnx|*.npz|*.npy|*.pt|*.pth|*.ckpt|*.pkl|*.pickle) return 0 ;;
    esac
    return 1
}

# .bix is a vendor firmware image container (in the one examined, a 64-byte
# header, then a gzip kernel with its initramfs). `file` calls it "data", so only the extension
# says what it is; unblob unpacks it through the gzip inside.
#
# A compressed image is firmware too (OpenWrt publishes its root filesystems as
# *.img.gz): by name when what is left after the compression suffix is a
# firmware name, and by content when the compressed stream starts with a
# filesystem image. A .tar.gz is neither, so it is not taken.
is_firmware() {
    local f="$1" lower magic
    lower=$(printf '%s' "$f" | tr '[:upper:]' '[:lower:]')
    case "$lower" in
        *.bin|*.img|*.squashfs|*.sqsh|*.ubi|*.ubifs|*.trx|*.chk|*.fw|*.rom|*.dlf|*.bix) return 0 ;;
        *.bin.gz|*.img.gz|*.squashfs.gz|*.sqsh.gz|*.ubi.gz|*.ubifs.gz|*.ext4.gz|*.jffs2.gz) return 0 ;;
        *.bin.xz|*.img.xz|*.squashfs.xz|*.sqsh.xz|*.ubi.xz|*.ubifs.xz|*.ext4.xz|*.jffs2.xz) return 0 ;;
        *.img.bz2|*.img.zst|*.img.lzma) return 0 ;;
    esac
    if command -v file >/dev/null 2>&1; then
        magic=$(file -b "$f" 2>/dev/null)
        case "$magic" in
            *Squashfs*|*"UBI image"*|*"u-boot legacy uImage"*|*JFFS2*|*cramfs*|*"filesystem data"*) return 0 ;;
        esac
        compressed_filesystem "$f" && return 0
    fi
    return 1
}

# compressed_filesystem <file>: the file is one compressed stream (gzip, xz,
# bzip2, lzma or zstd) whose content starts with a filesystem image. `file -z`
# reads only the start of the stream, so this stays cheap on a large image.
compressed_filesystem() {
    local f="$1" magic
    command -v file >/dev/null 2>&1 || return 1
    magic=$(file -b "$f" 2>/dev/null)
    case "$magic" in
        "gzip compressed"*|"XZ compressed"*|"bzip2 compressed"*|"LZMA compressed"*|"Zstandard compressed"*) : ;;
        *) return 1 ;;
    esac
    magic=$(file -b -z "$f" 2>/dev/null)
    case "$magic" in
        Squashfs*|"UBI image"*|*JFFS2*|*cramfs*|*"filesystem data"*) return 0 ;;
    esac
    return 1
}

# ---------------------------------------------------------------------------
# Formats that only give up their contents once unpacked
#
# A file target that is not firmware goes to BINARY mode, which reads the file
# itself with the signature checkers and never unpacks it. For an installer or an
# app package that is almost nothing: the components are inside, not in the outer
# file. Measured on a desktop media player's own downloads — the Windows
# installer yields 1 component read as a file and 39 once unpacked, the macOS disk
# image 0 and 25 — and on an Android app, 0 and 54.
#
# Unpacking is the firmware path (unblob and the identifiers behind it), so these
# formats are routed there when that image is available. The list is closed and
# each entry was measured, because the reverse case exists: an RPM yields 1
# component in BINARY mode and 0 through the firmware path, since syft reads the
# package header directly and unpacking throws that header away. A blanket rule
# would have made that worse.
#
# Recognition is by content, not by extension. `file` reports a Windows installer
# as a PE executable and a macOS disk image by its compression, and an extension
# is what an arbitrary uploader controls.
needs_unpacking() {
    local f="$1" lower magic
    lower=$(printf '%s' "$f" | tr '[:upper:]' '[:lower:]')
    case "$lower" in
        *.exe|*.msi|*.dmg|*.apk|*.ipa) : ;;
        *) return 1 ;;
    esac
    command -v file >/dev/null 2>&1 || return 1
    magic=$(file -b "$f" 2>/dev/null)
    case "$magic" in
        # Windows installers: PE executables, and the MSI/Inno container formats.
        *"PE32"*|*"MS Windows"*|*"Composite Document File"*) return 0 ;;
        # macOS disk images: the payload is compressed, and `file` names the
        # compression rather than the container.
        *"bzip2 compressed"*|*"zlib compressed"*|*"Apple Disk Image"*) return 0 ;;
        # Mobile app packages are zip containers. `file` calls an app package a
        # zip, a Java archive, or — on a build whose magic database recognizes
        # classes.dex (confirmed on file 5.46) — "Android package (APK)"
        # directly. The extension is what says this zip is an app; the magic
        # only confirms it is a zip and not something renamed to look like one.
        # Measured on one Android app: 0 components read as a single file, 54
        # once unpacked.
        *"Zip archive"*|*"Java archive"*|*"Android package"*)
            case "$lower" in *.apk|*.ipa) return 0 ;; esac ;;
    esac
    return 1
}

# ---------------------------------------------------------------------------
# Yocto build directory
#
# A Yocto build publishes its SPDX SBOM next to the image it produced, under
# tmp/deploy/images/<machine>/. Pointing --target at the build directory used to
# fall through to a plain ROOTFS directory scan, which reads the entire build
# tree — sysroots, native build tools, per-recipe work directories — none of
# which ships in the image. Recognize the build directory instead and hand its
# image SBOM to the ANALYZE path, which reads the installed set and the
# vulnerability judgements the build recorded (docker/lib/parse-yocto-spdx.py).
# ---------------------------------------------------------------------------
is_yocto_build_dir() {
    local d="$1" p q
    [ -d "$d" ] || return 1
    # Markers only bitbake leaves, in the build directory it was run from. These
    # stand on their own, so a build that was never configured to emit an SBOM is
    # still recognized and can be told which setting to add. TMPDIR carries the C
    # library suffix outside poky (oe-core builds write tmp-glibc), hence tmp*.
    [ -f "$d/conf/bblayers.conf" ] && return 0
    for q in "$d"/tmp*/deploy/images; do
        [ -d "$q" ] && return 0
    done
    # Shapes that are not Yocto-specific on their own: a deploy tree, or the
    # per-machine image folder inside one. Plenty of projects have a directory
    # called deploy/images or a file called *.manifest, and taking one of those
    # over would refuse a directory scan the user meant to run — so these count
    # only when a document bitbake actually wrote is sitting there.
    for q in "$d"/deploy/images/*/*.spdx.json "$d"/images/*/*.spdx.json; do
        is_yocto_spdx_doc "$q" && return 0
    done
    for q in "$d"/deploy/images/*/*.spdx.tar.zst "$d"/images/*/*.spdx.tar.zst "$d"/*.spdx.tar.zst; do
        [ -f "$q" ] && return 0
    done
    for p in "$d"/*.manifest; do
        [ -f "$p" ] || continue
        for q in "$d"/*.spdx.json; do
            is_yocto_spdx_doc "$q" && return 0
        done
        break
    done
    return 1
}

# True for an SPDX document bitbake produced. Both SPDX 2.x and 3.x name it as
# the creating tool, so one grep covers the releases we accept; the container
# does the authoritative check (parse-yocto-spdx.py), this only decides whether a
# directory is Yocto's. openembedded appears instead of bitbake in some 2.x
# output, so both are matched.
is_yocto_spdx_doc() {
    [ -f "$1" ] || return 1
    LC_ALL=C grep -qiE 'bitbake|openembedded' "$1" 2>/dev/null
}

# Every SPDX document a Yocto build could have left in $1, most specific
# location first. `<image>.rootfs.spdx.json` is what an image build writes;
# the looser `*.spdx.json` tier is only consulted when that finds nothing, so
# an image document is never listed twice by the two tiers. Duplicates within a
# tier are removed by the caller (bitbake publishes both a timestamped file and
# an IMAGE_LINK_NAME symlink to it).
yocto_spdx_candidates() {
    local d="$1" tier p hit=1
    # The archive tiers are last because they are the SPDX 2.x form: a build that
    # wrote a 3.0 document leaves a .spdx.json and no archive, and a 2.2 build
    # leaves the archive and nothing else — its image document is inside it, not
    # beside it (verified against the published Yocto 5.0.14 artifacts).
    for tier in .rootfs.spdx.json .spdx.json .rootfs.spdx.tar.zst .spdx.tar.zst; do
        for p in \
            "$d"/tmp*/deploy/images/*/*"$tier" \
            "$d"/deploy/images/*/*"$tier" \
            "$d"/images/*/*"$tier" \
            "$d"/*"$tier"; do
            [ -f "$p" ] || continue
            printf '%s\n' "$p"
            hit=0
        done
        [ "$hit" = 0 ] && return 0
    done
    return 1
}

# True for the archive an SPDX 2.x build deploys. Its contents are compressed, so
# nothing in it can be grepped for — the name is the signal, and it is one only
# bitbake writes.
is_spdx2_archive() {
    case "$1" in
        *.spdx.tar.zst) return 0 ;;
    esac
    return 1
}

# True for an SPDX 2.x document. For a Yocto build that form is only an index:
# the packages live in per-recipe documents inside <image>.spdx.tar.zst, so it
# converts to an almost empty SBOM (parse-yocto-spdx.py explains the same thing
# container-side). Read from the content rather than the sibling files, which
# differ between releases.
is_spdx2_doc() {
    LC_ALL=C grep -qE '"spdxVersion"[[:space:]]*:[[:space:]]*"SPDX-2' "$1" 2>/dev/null
}

# The image package manifest a build wrote, when it produced no SPDX document.
# `<image>.manifest` lists every installed package; image_license.manifest sits
# beside it and describes the image recipe rather than its contents, so it is not
# one of these. Only the presence matters here — parse-yocto-manifests.py reads
# the contents container-side.
yocto_manifest_in() {
    local d="$1" p
    for p in \
        "$d"/tmp*/deploy/images/*/*.manifest \
        "$d"/deploy/images/*/*.manifest \
        "$d"/images/*/*.manifest \
        "$d"/*.manifest; do
        [ -f "$p" ] || continue
        case "$(basename "$p")" in
            image_license.manifest) continue ;;
        esac
        printf '%s' "$p"
        return 0
    done
    return 1
}

# Pick the one SPDX document to analyze out of the candidate paths on stdin.
# SPDX 3.x wins over 2.x (only 3.x carries the installed set and the build's CVE
# judgements), then the most recently written. Prints the chosen path and
# nothing else, so the caller owns what the user sees.
yocto_pick_spdx() {
    local p chosen="" fallback=""
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        if is_spdx2_doc "$p"; then
            { [ -z "$fallback" ] || [ "$p" -nt "$fallback" ]; } && fallback="$p"
        else
            { [ -z "$chosen" ] || [ "$p" -nt "$chosen" ]; } && chosen="$p"
        fi
    done
    [ -n "$chosen" ] || chosen="$fallback"
    printf '%s' "$chosen"
}

# A git/GitHub URL we are willing to clone. Strict allowlist (anti-injection):
# only http(s)/git/ssh/file schemes, no whitespace, no '..', no leading '-' .
is_git_url() {
    case "$1" in
        -*) return 1 ;;
        *..*) return 1 ;;
        *" "*|*$'\t'*) return 1 ;;
    esac
    [[ "$1" =~ ^(https?://|git@|ssh://git@|file://)[A-Za-z0-9._~:@/+-]+$ ]]
}

# A CycloneDX SBOM we accept as a --merge input. Anti-injection: reject '-'
# prefixes and '..' traversal. When the host has jq, also verify it is CycloneDX;
# without jq, existence is enough (the container re-validates during the merge).
is_sbom_file() {
    case "$1" in
        -*|*..*) return 1 ;;
    esac
    [ -f "$1" ] || return 1
    if command -v jq >/dev/null 2>&1; then
        jq -e '.bomFormat == "CycloneDX"' "$1" >/dev/null 2>&1
    else
        return 0
    fi
}

# An archive we auto-extract. What it holds decides the mode, not the extension:
# see looks_like_rootfs / is_container_archive below.
is_archive() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        *.zip|*.tar.gz|*.tgz|*.tar.bz2|*.tar.xz|*.tar) return 0 ;;
        *) return 1 ;;
    esac
}

# An archive can hold a root filesystem rather than source: suppliers ship /etc,
# /bin and /usr as a plain zip or tarball. Scanning that tree as source finds
# nothing, because there is no manifest or lockfile to read — the packages are
# recorded in the filesystem's own package database, which the ROOTFS path reads.
#
# Recognized by an `etc` directory next to at least two other system directories.
# Two, not one, because a source repository with `etc/` and `lib/` is common and
# must keep going to the source path; `etc` plus two of bin/sbin/usr/lib/var is
# not something a source tree has.
_is_rootfs_dir() {
    local d="$1" sub hits=0
    [ -d "$d/etc" ] || return 1
    for sub in bin sbin usr lib var; do
        [ -d "$d/$sub" ] && hits=$((hits + 1))
    done
    [ "$hits" -ge 2 ]
}

# Print the directory holding the root filesystem, or nothing. Searches the tree
# root and two levels down: a delivery is as often wrapped in a release folder
# (`nat-rootfs-20260719/rootfs/`) as it is packed at the top level.
find_rootfs_dir() {
    local root="$1" d
    for d in "$root" "$root"/*/ "$root"/*/*/; do
        [ -d "$d" ] || continue
        d="${d%/}"
        if _is_rootfs_dir "$d"; then printf '%s' "$d"; return 0; fi
    done
    return 1
}

# A plain directory --target that is not itself a root filesystem may still
# have one a level or two below it (a delivery folder wrapping the actual
# rootfs) -- the common shape find_rootfs_dir already searches for archives.
# This does NOT change routing: auto-switching a directory --target to ROOTFS
# on this alone would repeat, in the other direction, the bug #47 fixed (every
# directory --target used to hard-route to ROOTFS regardless of contents,
# silently dropping cdxgen's resolved deps/licenses/hashes) -- a source repo
# that happens to hold a rootfs-shaped fixture folder would now be silently
# rerouted away from a scan that would otherwise have found real components.
# Returns nothing (and fails) when $1 is itself a rootfs -- that path already
# routes to ROOTFS on its own, so a caller only ever needs this for the
# directory that is NOT one, to decide whether a diagnostic is worth naming.
#
# docker/web/server.py has its own nested_rootfs_hint for the web UI's deep
# source scan (scan-target-src) -- kept in sync deliberately, same shape
# check, same fixtures in tests/test-input-routing.sh and tests/test-web-ui.sh.
nested_rootfs_hint() {
    local d="$1" found
    _is_rootfs_dir "$d" && return 1
    found=$(find_rootfs_dir "$d") || return 1
    printf '%s' "${found#"$d"/}"
}

# ---------------------------------------------------------------------------
# Release folders
#
# A folder handed over with a product release often holds the built artifacts
# side by side, not source: an extracted root filesystem, a firmware image, a
# kernel, an install tree. Scanned as source it yields an almost empty SBOM,
# because there is no manifest to read. When such a folder directly holds
# exactly one root filesystem or firmware image, that is what gets scanned.
#
# The rule is kept narrow on purpose (see nested_rootfs_hint for why routing a
# source tree away from cdxgen is the worse mistake):
#   - only a folder with no manifest, lockfile or build file of its own at the
#     top level, and no .git, is considered at all, so a source repository
#     that keeps a rootfs-shaped test fixture or a .bin blob stays source;
#   - a folder with signs of an application or a model at its top level
#     (executables, shared libraries, .asar, node_modules, model weights or
#     tokenizer files) or with more than 20 top-level files is not considered
#     either, so an unpacked desktop app, a model snapshot or a build output
#     staging folder stays source;
#   - only its direct children are candidates, and symlinks are skipped, so a
#     link to / or to a folder elsewhere is never followed into a scan;
#   - a candidate is a root filesystem folder, or a file with a firmware or
#     filesystem signature or an extension used for little but firmware;
#     .bin and .img by name alone do not count;
#   - several candidates stop the scan instead of picking one.
# --as-source turns all of it off.

# Does this folder carry anything a source scan reads, at its top level only?
# Broader than detect_lang on purpose: a C/C++ tree with only a Makefile or
# CMakeLists.txt has no package manifest, yet is still source.
has_source_manifest() {
    local d="$1" f
    [ -e "$d/.git" ] && return 0
    for f in package.json package-lock.json yarn.lock pnpm-lock.yaml bun.lock \
             pom.xml build.gradle build.gradle.kts settings.gradle settings.gradle.kts \
             go.mod go.sum Cargo.toml Cargo.lock Gemfile Gemfile.lock \
             requirements.txt pyproject.toml setup.py setup.cfg Pipfile poetry.lock uv.lock \
             composer.json composer.lock Package.swift Podfile Cartfile \
             conanfile.txt conanfile.py vcpkg.json packages.config \
             CMakeLists.txt Makefile GNUmakefile makefile Makefile.am configure configure.ac \
             meson.build MODULE.bazel WORKSPACE BUILD.bazel build.sbt mix.exs pubspec.yaml \
             deno.json package.mo; do
        [ -f "$d/$f" ] && return 0
    done
    for f in "$d"/*.csproj "$d"/*.fsproj "$d"/*.vbproj "$d"/*.sln "$d"/*.slnx \
             "$d"/*.xcodeproj "$d"/*.xcworkspace "$d"/*.gemspec "$d"/*.cabal; do
        [ -e "$f" ] && return 0
    done
    return 1
}

# Print one "<kind><TAB><path>" line per direct child of $1 that would be
# scanned on its own: kind is "rootfs" (a root filesystem directory) or
# "firmware" (a file release_folder_firmware_file accepts). Hidden entries and
# symlinks are skipped. Prints nothing for a folder that looks like an
# application, a model or anything else with many files (release_folder_vetoed),
# so such a folder stays a source scan.
release_folder_candidates() {
    local d="${1%/}" e
    release_folder_vetoed "$d" && return 0
    for e in "$d"/*; do
        [ -L "$e" ] && continue
        if [ -d "$e" ]; then
            _is_rootfs_dir "$e" && printf 'rootfs\t%s\n' "$e"
        elif [ -f "$e" ]; then
            release_folder_firmware_file "$e" && printf 'firmware\t%s\n' "$e"
        fi
    done
    return 0
}

# Is this file, found in a release folder, a firmware or filesystem image? Stricter
# than is_firmware, which takes .bin and .img by name when the user points at the
# file: in a folder, a .bin is as often a V8 snapshot or model weights. Here an
# extension counts only when it is used for little else, and .bin/.img (or any
# other name) only with a firmware or filesystem signature from `file`. A kernel
# uImage is not counted: it sits beside the image it boots, and is not the thing
# to scan on its own.
release_folder_firmware_file() {
    local f="$1" lower magic
    lower=$(printf '%s' "$f" | tr '[:upper:]' '[:lower:]')
    case "$lower" in
        *.bix|*.trx|*.chk|*.dlf|*.ubi|*.ubifs|*.squashfs|*.sqsh|*.rom|*.fw|*.jffs2|*.cramfs) return 0 ;;
    esac
    command -v file >/dev/null 2>&1 || return 1
    magic=$(file -b "$f" 2>/dev/null)
    case "$magic" in
        *Squashfs*|*"UBI image"*|*UBIfs*|*JFFS2*|*cramfs*|*"filesystem data"*) return 0 ;;
    esac
    # A compressed filesystem image (an OpenWrt *.img.gz), by its content only.
    compressed_filesystem "$f" && return 0
    return 1
}

# Does this top-level entry belong to an application or a model rather than to
# a firmware release? Name checks only. Used to keep such folders out of the
# release-folder switch, and such files out of the large-file hint.
release_folder_app_entry() {
    local e="$1" name lower
    name="${e##*/}"
    lower=$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')
    if [ -d "$e" ]; then
        case "$lower" in
            node_modules|*.app|contents|site-packages) return 0 ;;
            resources) [ -e "$e/app.asar" ] || [ -d "$e/app" ] ;;
            *) return 1 ;;
        esac
        return
    fi
    case "$lower" in
        *.exe|*.dll|*.so|*.so.*|*.dylib|*.asar|*.jar|*.war|*.apk|*.ipa|*.msi|*.node) return 0 ;;
        *.gguf|*.safetensors|*.onnx|*.tflite|*.mlmodel|*.h5|*.keras|*.pt|*.pth|*.ckpt|*.pkl|*.pickle|*.npz|*.npy) return 0 ;;
        config.json|tokenizer.json|tokenizer_config.json|tokenizer.model|special_tokens_map.json \
            |generation_config.json|preprocessor_config.json|vocab.json|vocab.txt|merges.txt|*.index.json) return 0 ;;
    esac
    return 1
}

# Is this folder something other than a release folder? True when any top-level
# entry is an application or model file (release_folder_app_entry), or when it
# has more than 20 top-level files: a release folder holds a handful of
# artifacts, an unpacked application or a build output holds many.
release_folder_vetoed() {
    local d="${1%/}" e files=0
    for e in "$d"/*; do
        [ -e "$e" ] || [ -L "$e" ] || continue
        release_folder_app_entry "$e" && return 0
        [ -f "$e" ] && files=$((files + 1))
    done
    [ "$files" -gt 20 ]
}

# Decide what a directory --target that is not a source tree is scanned as.
# One candidate: point TARGET at it and say so. Several: list them and stop.
# None: leave TARGET alone (it is scanned as source, as before).
resolve_release_folder() {
    local dir="${TARGET%/}" cands n kind path label as
    has_source_manifest "$dir" && return 0
    cands="$(release_folder_candidates "$dir")"
    [ -n "$cands" ] || return 0
    n="$(printf '%s\n' "$cands" | grep -c .)"
    # The chosen path is interpolated into the eval'ed docker run below. The
    # folder part is what the user typed, as with any --target; the entry name
    # comes from the folder's contents, so refuse the few characters that
    # would be more than a name there.
    while IFS="$(printf '\t')" read -r kind path; do
        case "${path##*/}" in
            *'$'*|*'`'*|*'"'*|*'\'*)
                log_error "$dir holds an entry whose name contains a character that"
                echo "        cannot be passed through safely: $path" >&2
                echo "        Rename it, or add --as-source to scan $dir itself as source." >&2
                exit 1 ;;
        esac
    done <<< "$cands"
    if [ "$n" -gt 1 ]; then
        log_error "$dir is not a source tree, and it holds more than one thing to scan:"
        while IFS="$(printf '\t')" read -r kind path; do
            if [ "$kind" = "rootfs" ]; then
                echo "          root filesystem  --target \"$path\""
            else
                echo "          firmware image   --target \"$path\" --firmware"
            fi
        done <<< "$cands"
        echo "        Run again with one of the --target options above, or add --as-source"
        echo "        to scan $dir itself as source."
        exit 1
    fi
    IFS="$(printf '\t')" read -r kind path <<< "$cands"
    if [ "$kind" = "rootfs" ]; then label="root filesystem"; as="ROOTFS"; else label="firmware image"; as="FIRMWARE"; fi
    echo "[INFO] $dir is not a source tree (no manifest or build file at its top level),"
    echo "[INFO]   and it holds one $label: $path"
    echo "[INFO]   Scanning $path as $as instead. Other files in $dir are not scanned."
    echo "[INFO]   To scan $dir itself as source, add --as-source."
    TARGET="$path"
    RELEASE_FOLDER_DIR="$dir"
}

# Regular files directly in a release folder that are larger than 1 MiB. Called
# when the scan switched to a root filesystem with no package database: a
# firmware image the extension and magic checks did not recognize is then the
# better thing to scan, so the warning names these as commands to try. Files
# release_folder_app_entry marks as application or model files are left out.
# At most five, then a count of the rest.
release_folder_large_files() {
    local d="$1" e size shown=0 more=0
    for e in "$d"/*; do
        [ -L "$e" ] && continue
        [ -f "$e" ] || continue
        release_folder_app_entry "$e" && continue
        size="$(wc -c < "$e" 2>/dev/null | tr -d ' ')"
        [ "${size:-0}" -gt 1048576 ] || continue
        if [ "$shown" -lt 5 ]; then
            echo "         --target \"$e\" --firmware"
            shown=$((shown + 1))
        else
            more=$((more + 1))
        fi
    done
    [ "$more" -eq 0 ] || echo "         (and $more more)"
    return 0
}

# Does the root filesystem record its own packages? syft reads apk/dpkg/rpm and
# reports the installed set exactly; without one of these there is nothing for it
# to read, and only binary signature identification (the firmware image) will
# find anything. Used to tell the user which of the two they are getting.
has_package_db() {
    local d="$1"
    [ -f "$d/lib/apk/db/installed" ] && return 0
    [ -f "$d/var/lib/dpkg/status" ] && return 0
    [ -d "$d/var/lib/rpm" ] && return 0
    [ -d "$d/usr/lib/sysimage/rpm" ] && return 0
    return 1
}

# A root filesystem with no package database: syft has nothing to read there, so
# the firmware image identifies the binaries by signature instead, the same as
# for the firmware file the tree came from. Sets MODE to FIRMWARE when that image
# is here; otherwise keeps ROOTFS and says how to get it. The firmware path takes
# the folder as an unpacked tree (scan-firmware.sh copies it, nothing is written
# back).
route_rootfs_without_db() {
    if docker image inspect "$FIRMWARE_IMAGE" >/dev/null 2>&1; then
        echo "[INFO] This root filesystem has no package database (apk/dpkg/rpm);"
        echo "       identifying its binaries by signature with the firmware image."
        MODE="FIRMWARE"
    else
        log_warn "This root filesystem has no package database (apk/dpkg/rpm),"
        echo "       so there is no installed-package list to read. To identify the" >&2
        echo "       binaries by signature, get the firmware image and run the same" >&2
        echo "       command again:" >&2
        echo "         docker pull $FIRMWARE_IMAGE" >&2
        MODE="ROOTFS"
    fi
}

# `docker save` writes a tar that syft reads as an image, package database and
# all. Extracting it as a source archive throws that away and leaves compressed
# layer blobs no language detector can read. Recognized by the image manifest
# sitting next to either OCI blobs or a legacy per-layer tar.
is_container_archive() {
    local names
    names=$(tar -tf "$1" 2>/dev/null | head -400) || return 1
    printf '%s\n' "$names" | grep -qE '^(\./)?manifest\.json$' || return 1
    printf '%s\n' "$names" | grep -qE '(^|/)(oci-layout$|blobs/|layer\.tar$)'
}

# Pick the scan root inside an extracted/cloned temp dir: if it contains exactly
# one subdirectory (and no top-level files), descend into it (GitHub tarballs/zips
# wrap everything in a single `repo-main/` folder).
flatten_single_dir() {
    local d="$1" entries
    # shellcheck disable=SC2012
    entries=$(ls -A "$d" 2>/dev/null)
    if [ "$(printf '%s\n' "$entries" | grep -c .)" = "1" ] && [ -d "$d/$entries" ]; then
        printf '%s' "$d/$entries"
    else
        printf '%s' "$d"
    fi
}

ingest_git() {
    local url="$1" tmp args
    is_git_url "$url" || { log_error "unsafe or unsupported git URL: $url"; exit 1; }
    command -v git >/dev/null 2>&1 || { log_error "git not installed (required for --git)."; exit 1; }
    # Clone under the pwd (already shared with Docker Desktop) rather than $TMPDIR,
    # which on macOS is /var/folders and is NOT mounted into the cdxgen container.
    tmp=$(mktemp -d "$SOURCE_DIR/.sbom-git.XXXXXX") || { log_error "mktemp failed"; exit 1; }
    CLEANUP_DIRS+=("$tmp")
    # Inject a token for private https repos into a LOCAL var only (never logged).
    local clone_url="$url"
    if [ -n "${GIT_TOKEN:-}" ]; then
        case "$url" in
            https://*) clone_url="https://x-access-token:${GIT_TOKEN}@${url#https://}" ;;
        esac
    fi
    echo "[INFO] Cloning $url (shallow)..."
    args=(clone --depth 1 --single-branch)
    [ -n "$GIT_REF" ] && args+=(--branch "$GIT_REF")
    # `--` stops option parsing so a hostile URL can't smuggle git options.
    if ! GIT_TERMINAL_PROMPT=0 git "${args[@]}" -- "$clone_url" "$tmp/repo" 2>/tmp/sbom-git-err; then
        if [ -n "$GIT_REF" ]; then
            # `clone --branch` only resolves a branch or tag on the remote, so a
            # commit SHA (documented as accepted alongside them, cli.md:27) fails
            # here every time. Nothing in the error output reliably distinguishes
            # that case from a genuinely bad ref or URL, so retry as a full clone
            # and a local checkout, which resolves a SHA the shallow form cannot.
            echo "[INFO] Shallow clone with --branch \"$GIT_REF\" failed; retrying as a full clone (needed to resolve a commit)..."
            rm -rf "$tmp/repo"
            if ! GIT_TERMINAL_PROMPT=0 git clone -- "$clone_url" "$tmp/repo" 2>>/tmp/sbom-git-err \
                || ! git -C "$tmp/repo" checkout --quiet "$GIT_REF" 2>>/tmp/sbom-git-err; then
                log_error "git clone failed for $url"; sed 's/x-access-token:[^@]*@/x-access-token:***@/g' /tmp/sbom-git-err 2>/dev/null; rm -f /tmp/sbom-git-err; exit 1
            fi
        else
            log_error "git clone failed for $url"; sed 's/x-access-token:[^@]*@/x-access-token:***@/g' /tmp/sbom-git-err 2>/dev/null; rm -f /tmp/sbom-git-err; exit 1
        fi
    fi
    rm -f /tmp/sbom-git-err
    SCAN_INPUT_DIR=$(flatten_single_dir "$tmp/repo")
    INGEST_SOURCE="true"
}

ingest_archive() {
    local arc="$1" tmp lower
    [ -f "$arc" ] || { log_error "archive not found: $arc"; exit 1; }
    # Extract under the pwd (shared with Docker Desktop), not $TMPDIR (/var/folders
    # on macOS is not mounted into the cdxgen container).
    tmp=$(mktemp -d "$SOURCE_DIR/.sbom-arc.XXXXXX") || { log_error "mktemp failed"; exit 1; }
    CLEANUP_DIRS+=("$tmp")
    lower=$(printf '%s' "$arc" | tr '[:upper:]' '[:lower:]')
    echo "[INFO] Extracting archive $arc..."
    case "$lower" in
        *.zip)
            # zip-slip guard: reject absolute or parent-traversal entries before extracting.
            # `-Z1` (zipinfo, names only) not `-l` (a fixed-width listing table):
            # a filename containing a space breaks `-l`'s "name is column 4"
            # assumption apart, since awk splits on whitespace too — a crafted
            # entry like "evil name/../../../etc/passwd" then extracts $4 as
            # just "evil", silently dropping the traversal from what gets
            # checked. Confirmed empirically: that exact entry passed this
            # guard right through under `-l`+awk.
            if command -v unzip >/dev/null 2>&1; then
                if unzip -Z1 "$arc" 2>/dev/null | grep -qE '(^/|(^|/)\.\.(/|$))'; then
                    log_error "unsafe path in archive (zip-slip)"; exit 1
                fi
                if ! unzip -q -d "$tmp" -- "$arc"; then
                    log_error "unzip failed for $arc"
                    echo "[HINT] A zip made on Windows with PowerShell Compress-Archive stores" >&2
                    echo "       backslash path separators that unzip rejects. Re-create it with" >&2
                    echo "       Windows Explorer (Send to > Compressed folder) and scan again." >&2
                    exit 1
                fi
            else
                # bsdtar (Git Bash on Windows) extracts .zip and rejects traversal.
                tar -tf "$arc" 2>/dev/null | grep -qE '(^/|(^|/)\.\.(/|$))' && { log_error "unsafe path in archive"; exit 1; }
                tar -C "$tmp" -xf "$arc" || { log_error "tar (zip) extract failed"; exit 1; }
            fi
            ;;
        *)
            tar -tf "$arc" 2>/dev/null | grep -qE '(^/|(^|/)\.\.(/|$))' && { log_error "unsafe path in archive"; exit 1; }
            tar -C "$tmp" --no-same-owner -xf "$arc" || { log_error "tar extract failed"; exit 1; }
            ;;
    esac
    SCAN_INPUT_DIR=$(flatten_single_dir "$tmp")
    local rootfs_dir
    if rootfs_dir=$(find_rootfs_dir "$SCAN_INPUT_DIR"); then
        SCAN_INPUT_DIR="$rootfs_dir"
        INGEST_ROOTFS="true"
        INGEST_ARCHIVE="$arc"
    fi
    INGEST_SOURCE="true"
}

# --------------------------------------------------------
# Ingestion: git URL (--git or a URL-shaped --target) / source archive.
# Produces a local SCAN_INPUT_DIR and forces SOURCE mode below.
# --------------------------------------------------------
# Allow a git URL passed positionally via --target.
if [ -z "$GIT_URL" ] && [ -n "$TARGET" ] && is_git_url "$TARGET"; then
    GIT_URL="$TARGET"; TARGET=""
fi
# Host-only check, made before anything is cloned or downloaded.
if [ -n "$AI_DECLARE_FILE" ] && [ ! -f "$AI_DECLARE_FILE" ]; then
    log_error "--ai-declare file not found: $AI_DECLARE_FILE"
    log_error "Pass the path of a declaration (JSON). Every AI scan writes an empty one to start from: <Project>_<Version>_ai-declaration.template.json."; exit 1
fi
if [ -n "$VEX_FILE" ] && [ ! -f "$VEX_FILE" ]; then
    log_error "--vex file not found: $VEX_FILE"
    log_error "Pass the path of a CycloneDX VEX document (JSON), e.g. --vex supplier-vex.json."; exit 1
fi
if [ -n "$COMPONENT_VERSIONS_FILE" ]; then
    if [ ! -f "$COMPONENT_VERSIONS_FILE" ]; then
        log_error "--component-versions file not found: $COMPONENT_VERSIONS_FILE"
        log_error "Pass a CSV file with the columns name,version[,reason]. A firmware, root filesystem or binary scan writes one to start from: <Project>_<Version>_component-versions.template.csv."; exit 1
    fi
    # The container checks every row; refusing an oversized file here saves
    # starting the scan for it.
    if [ "$(wc -c < "$COMPONENT_VERSIONS_FILE" | tr -d ' ')" -gt 262144 ]; then
        log_error "--component-versions: the file is larger than 256 KiB. It lists one component per line (name,version[,reason])."; exit 1
    fi
fi

if [ -n "$BINARY_KB_PATH" ]; then
    if [ ! -f "$BINARY_KB_PATH" ] && [ ! -f "$BINARY_KB_PATH/kb.sqlite3" ]; then
        log_error "--binary-kb: no knowledge base at $BINARY_KB_PATH (pass the kb.sqlite3 file, or the folder that holds it)."; exit 1
    fi
fi
if [ -n "${BOMLENS_JAVA_FINGERPRINT_DB:-}" ] && [ ! -f "$BOMLENS_JAVA_FINGERPRINT_DB" ]; then
    log_error "BOMLENS_JAVA_FINGERPRINT_DB: file not found: $BOMLENS_JAVA_FINGERPRINT_DB"; exit 1
fi
if [ "$IDENTIFY_VENDORED" = "true" ]; then
    for f in "${SCANOSS_VERSION_INDEX:-}" "${SCANOSS_DECISIONS:-}"; do
        [ -z "$f" ] || [ -f "$f" ] || { log_error "SCANOSS_VERSION_INDEX / SCANOSS_DECISIONS: file not found: $f"; exit 1; }
    done
    [ -z "${SCANOSS_RAW_OUT:-}" ] || [ -d "$(dirname "$SCANOSS_RAW_OUT")" ] || { log_error "SCANOSS_RAW_OUT: folder not found: $(dirname "$SCANOSS_RAW_OUT")"; exit 1; }
    me_validate_setting || exit 1
fi
if [ -n "$BINARY_KB_DECISIONS" ]; then
    if [ -z "$BINARY_KB_PATH" ]; then
        log_error "--kb-decisions needs --binary-kb: the review file records decisions about its results."; exit 1
    fi
    if [ ! -f "$BINARY_KB_DECISIONS" ]; then
        log_error "--kb-decisions file not found: $BINARY_KB_DECISIONS"; exit 1
    fi
    if [ "$(wc -c < "$BINARY_KB_DECISIONS" | tr -d ' ')" -gt 1048576 ]; then
        log_error "--kb-decisions: the file is larger than 1 MiB."; exit 1
    fi
fi
if [ "$NO_COMPONENTS" = "true" ] && [ "${#COMPONENTS_FILES[@]}" -gt 0 ]; then
    log_error "--no-components cannot be combined with --components: the first reads no declaration file, the second names one."; exit 1
fi
if [ "${#COMPONENTS_FILES[@]}" -gt 0 ]; then
    DECLARED_COMPONENTS_LABELS=""
    for _ci in "${!COMPONENTS_FILES[@]}"; do
        _cf="${COMPONENTS_FILES_GIVEN[_ci]}"
        if [ -z "$_cf" ]; then
            log_error "--components requires a file, e.g. --components sbom-declared.cdx.json"; exit 1
        fi
        if [ ! -f "$_cf" ]; then
            log_error "--components file not found: $_cf"
            log_error "Pass the path of a CycloneDX file (JSON) that lists the components the scan cannot find, e.g. --components sbom-declared.cdx.json."; exit 1
        fi
        # The container checks every component; refusing an oversized file
        # here saves starting the scan for it.
        if [ "$(wc -c < "${COMPONENTS_FILES[_ci]}" | tr -d ' ')" -gt 4194304 ]; then
            log_error "--components: $_cf is larger than 4 MiB."; exit 1
        fi
        # One name per line, in the order of the files (see components_run).
        DECLARED_COMPONENTS_LABELS="${DECLARED_COMPONENTS_LABELS:+$DECLARED_COMPONENTS_LABELS
}$(printf '%s' "$_cf" | tr '\n\r' '  ')"
    done
    export DECLARED_COMPONENTS_LABELS
    unset _cf _ci
fi

if [ -n "$GIT_URL" ]; then
    [ -z "$TARGET" ]      || { log_error "--git is mutually exclusive with --target."; exit 1; }
    [ -z "$ANALYZE_SBOM" ] || { log_error "--git is mutually exclusive with --analyze."; exit 1; }
    [ -z "$MODEL" ]       || { log_error "--git is mutually exclusive with --model."; exit 1; }
    [ "$FORCE_FIRMWARE" = "true" ] && { log_error "--git cannot be combined with --firmware."; exit 1; }
    ingest_git "$GIT_URL"
elif [ -n "$TARGET" ] && [ -f "$TARGET" ] && is_archive "$TARGET"; then
    # An archive is not automatically source. Three cases, decided by content:
    #   --firmware  the user wants the deep unpacker, which reads the archive
    #               itself (nested formats and all) — leave the file target alone.
    #   container   syft reads a `docker save` tar directly; extracting it first
    #               would leave only unreadable layer blobs.
    #   otherwise   extract, then let ingest_archive decide source vs rootfs.
    if [ "$FORCE_FIRMWARE" = "true" ]; then
        echo "[INFO] --firmware: unpacking $TARGET with the firmware unpacker."
    elif is_container_archive "$TARGET"; then
        echo "[INFO] Container image archive detected; scanning the image, not its layers."
    else
        ingest_archive "$TARGET"
    fi
fi

MODE="SOURCE"
if [ "${#MERGE_FILES[@]}" -gt 0 ]; then
    # Merge several already-generated SBOMs. Exclusive with every scan input.
    [ -z "$TARGET" ]      || { log_error "--merge is mutually exclusive with --target."; exit 1; }
    [ -z "$ANALYZE_SBOM" ] || { log_error "--merge is mutually exclusive with --analyze."; exit 1; }
    [ -z "$GIT_URL" ]     || { log_error "--merge is mutually exclusive with --git."; exit 1; }
    [ -z "$MODEL" ]       || { log_error "--merge is mutually exclusive with --model."; exit 1; }
    [ "$FORCE_FIRMWARE" != "true" ] || { log_error "--merge cannot be combined with --firmware."; exit 1; }
    [ "${#MERGE_FILES[@]}" -ge 2 ] || { log_error "--merge needs at least 2 SBOM files."; exit 1; }
    case "$MERGE_TYPE" in
        ""|application|framework|library|container|platform|operating-system|device|device-driver|firmware|file) ;;
        *) log_error "--merge-type '$MERGE_TYPE' is not a CycloneDX component type (application, device, firmware, operating-system, container, platform, framework, library, device-driver, file)."; exit 1 ;;
    esac
    if [ -n "$MERGE_ROOT" ]; then
        MR_OK=false
        MR_RESOLVED="$(cd "$(dirname "$MERGE_ROOT")" 2>/dev/null && pwd)/$(basename "$MERGE_ROOT")"
        for mf in "${MERGE_FILES[@]}"; do
            [ "$(cd "$(dirname "$mf")" && pwd)/$(basename "$mf")" = "$MR_RESOLVED" ] && MR_OK=true
        done
        [ "$MR_OK" = "true" ] || { log_error "--merge-root must be one of the --merge input files."; exit 1; }
    fi
    # The name as given is held to the same rule as the file read (a copy when
    # protect_input made one).
    for _mi in "${!MERGE_FILES[@]}"; do
        case "${MERGE_FILES_GIVEN[_mi]}" in -*|*..*) log_error "not a CycloneDX SBOM (or unsafe path): ${MERGE_FILES_GIVEN[_mi]}"; exit 1 ;; esac
        is_sbom_file "${MERGE_FILES[_mi]}" || { log_error "not a CycloneDX SBOM (or unsafe path): ${MERGE_FILES_GIVEN[_mi]}"; exit 1; }
    done
    unset _mi
    MODE="MERGE"
elif [ -n "$MERGE_ROOT" ]; then
    log_error "--merge-root only applies with --merge."; exit 1
elif [ -n "$MERGE_TYPE" ]; then
    log_error "--merge-type only applies with --merge."; exit 1
elif [ "$INGEST_SOURCE" = "true" ]; then
    if [ "$INGEST_ROOTFS" = "true" ]; then
        # The archive held a root filesystem, not source. Point the ROOTFS path
        # at the extracted tree so syft reads its package database; scanning it
        # as source would report nothing, since there is no manifest in it.
        echo "[INFO] Archive contains a root filesystem; scanning as ROOTFS."
        TARGET="$SCAN_INPUT_DIR"
        MODE="ROOTFS"
        has_package_db "$SCAN_INPUT_DIR" || route_rootfs_without_db
    else
        # A git clone / extracted source archive is scanned as SOURCE (the temp
        # dir would otherwise be detected as ROOTFS below).
        MODE="SOURCE"
    fi
elif [ -n "$ANALYZE_SBOM" ]; then
    # Supplier SBOM analysis takes precedence; it does not use --target.
    [ -z "$TARGET" ] || { log_error "--analyze/--sbom is mutually exclusive with --target."; exit 1; }
    [ -z "$MODEL" ]  || { log_error "--analyze/--sbom is mutually exclusive with --model."; exit 1; }
    [ "$FORCE_FIRMWARE" = "true" ] && { log_error "--firmware cannot be combined with --analyze."; exit 1; }
    [ -f "$ANALYZE_SBOM" ] || { log_error "--analyze SBOM file not found: $ANALYZE_SBOM"; exit 1; }
    MODE="ANALYZE"
    # The risk report needs both license and vulnerability data, so enable them.
    GENERATE_NOTICE="true"; GENERATE_SECURITY="true"
elif [ -n "$AI_DECLARE_FILE" ] && [ -z "$MODEL" ] && [ -z "$MODEL_FILE" ] && [ -z "$TARGET" ]; then
    # The declaration alone: a model described by its publisher before it has a
    # hub repository or a file to read. Its base models and datasets are read
    # from the hub by id; everything else comes from the declaration.
    MODE="AIDECLARE"
    case "${USAGE_CONTEXT:-}" in
        ""|internal|product|redistribute|outputs-only) : ;;
        *) log_error "--usage must be one of: internal, product, redistribute, outputs-only."; exit 1 ;;
    esac
elif [ -n "$MODEL" ]; then
    # AI model SBOM via the OWASP AIBOM Generator (opt-in bomlens-aibom image).
    [ -z "$TARGET" ]      || { log_error "--model is mutually exclusive with --target."; exit 1; }
    [ -z "$ANALYZE_SBOM" ] || { log_error "--model is mutually exclusive with --analyze."; exit 1; }
    [ -z "$GIT_URL" ]     || { log_error "--model is mutually exclusive with --git."; exit 1; }
    [ "$FORCE_FIRMWARE" != "true" ] || { log_error "--model cannot be combined with --firmware."; exit 1; }
    # Research data is published where the paper put it, which for a great deal
    # of science is Figshare rather than a model hub. Both are "the thing I was
    # handed a link to", so one option takes both and the reference decides which
    # path runs. An institutional DOI carrying no "figshare" (10.25916/sut.…)
    # cannot be told apart from any other DOI: give the item url for those.
    # A HuggingFace dataset needs its "datasets/" prefix (or its address): a bare
    # owner/name is a model id, and the hub uses the same form for both.
    # The dataset forms are decided first, so a dataset whose name contains
    # "figshare" is still read from the hub.
    hf_rc=0; hf_dataset_ref "$MODEL" || hf_rc=$?
    case "$hf_rc:$MODEL" in
        0:*) MODEL="hf:$HF_DATASET_ID"; MODE="DATASET" ;;
        2:*) log_error "--model: not a HuggingFace dataset reference. Use datasets/<owner>/<name> or https://huggingface.co/datasets/<owner>/<name>."
             exit 1 ;;
        *figshare*) MODE="DATASET" ;;
        *)          MODE="AIBOM" ;;
    esac
    case "${USAGE_CONTEXT:-}" in
        ""|internal|product|redistribute|outputs-only) : ;;
        *) log_error "--usage must be one of: internal, product, redistribute, outputs-only."; exit 1 ;;
    esac
    # Default the project name to the model's last segment (owner/name -> name).
    # A Figshare reference has no such name, so the item number stands in until
    # the fetch replaces the root component with the item's real title.
    if [ "$MODE" = "DATASET" ] && [ -n "${HF_DATASET_ID:-}" ]; then
        [ -n "$PROJECT_NAME" ] || PROJECT_NAME="${HF_DATASET_ID##*/}"
    elif [ "$MODE" = "DATASET" ]; then
        [ -n "$PROJECT_NAME" ] || PROJECT_NAME="figshare-$(printf '%s' "$MODEL" | tr -cd '0-9' | tail -c 12)"
    else
        [ -n "$PROJECT_NAME" ] || PROJECT_NAME="${MODEL##*/}"
    fi
elif [ -n "$MODEL_FILE" ]; then
    # AI model SBOM read from the file itself. Base image, no network: the whole
    # step is one stdlib Python script inside the container.
    [ -z "$TARGET" ]       || { log_error "--model-file is mutually exclusive with --target."; exit 1; }
    [ -z "$ANALYZE_SBOM" ] || { log_error "--model-file is mutually exclusive with --analyze."; exit 1; }
    [ -z "$GIT_URL" ]      || { log_error "--model-file is mutually exclusive with --git."; exit 1; }
    [ "$FORCE_FIRMWARE" != "true" ] || { log_error "--model-file cannot be combined with --firmware."; exit 1; }
    [ -f "$MODEL_FILE" ]   || { log_error "--model-file not found: $MODEL_FILE"; exit 1; }
    MODE="MODELFILE"
    case "${USAGE_CONTEXT:-}" in
        ""|internal|product|redistribute|outputs-only) : ;;
        *) log_error "--usage must be one of: internal, product, redistribute, outputs-only."; exit 1 ;;
    esac
elif [ -n "$TARGET" ]; then
    [ "$FORCE_SOURCE" != "true" ] || [ "$FORCE_FIRMWARE" != "true" ] \
        || { log_error "--as-source cannot be combined with --firmware."; exit 1; }
    # A release folder (built artifacts, no source) that holds one root
    # filesystem or firmware image is scanned as that; see resolve_release_folder.
    # A folder that is a rootfs or a Yocto build directory itself is left to
    # the branches below, which already know what to do with it.
    if [ -d "$TARGET" ] && [ "$FORCE_SOURCE" != "true" ] && [ "$FORCE_FIRMWARE" != "true" ] \
       && ! _is_rootfs_dir "$TARGET" && ! is_yocto_build_dir "$TARGET"; then
        resolve_release_folder
    fi
    if [ -f "$TARGET" ]; then
        if [ "$FORCE_FIRMWARE" != "true" ] && is_archive "$TARGET" && is_container_archive "$TARGET"; then
            # A `docker save` tar is an image: read it as one (syft docker-archive).
            MODE="IMAGE"
            TARGET="docker-archive:$TARGET"
        elif [ "$FORCE_FIRMWARE" = "true" ] || is_firmware "$TARGET"; then
            MODE="FIRMWARE"
        elif is_model_file "$TARGET"; then
            # Reading a weight file with the binary scanner finds nothing, so
            # route it to the model reader instead of returning an empty SBOM.
            echo "[INFO] $(basename "$TARGET") is an AI model file; reading its header."
            MODE="MODELFILE"
            MODEL_FILE="$TARGET"
        elif needs_unpacking "$TARGET"; then
            # The unpacking path needs the opt-in firmware image. When it is here,
            # use it; when it is not, read the file as before and say what was and
            # was not looked at, so a near-empty result is not read as the answer.
            case "$(printf '%s' "$TARGET" | tr '[:upper:]' '[:lower:]')" in
                *.apk|*.ipa) packed_kind="an app package" ;;
                *)           packed_kind="a packaged installer" ;;
            esac
            if docker image inspect "$FIRMWARE_IMAGE" >/dev/null 2>&1; then
                echo "[INFO] $(basename "$TARGET") is $packed_kind; unpacking it to read what is inside."
                MODE="FIRMWARE"
            else
                MODE="BINARY"
                log_warn "$(basename "$TARGET") is $packed_kind. It was read as a single file"
                echo "       without unpacking, so only components with a version string in the outer" >&2
                echo "       file can be found. Unpacking needs the firmware image:" >&2
                echo "         docker pull $FIRMWARE_IMAGE" >&2
                echo "       Then run the same command again." >&2
            fi
        else
            MODE="BINARY"
        fi
    elif [ -d "$TARGET" ] && [ "$FORCE_FIRMWARE" != "true" ] && [ "$FORCE_SOURCE" != "true" ] && is_yocto_build_dir "$TARGET"; then
        # A Yocto build already knows what it put in the image; read that rather
        # than walking the build tree. Joins the ANALYZE path below with the
        # SBOM the build wrote — no separate mode, so validation, conformance
        # and the reports all behave exactly as they do for an uploaded SBOM.
        # --firmware is excluded above; that combination is refused below,
        # since a build directory is not an unpacked image.
        echo "[INFO] Yocto build directory: $TARGET"
        # Collect first, then choose, so the list the user sees and the choice
        # come from one set. A timestamped document and the IMAGE_LINK_NAME
        # symlink pointing at it are the same SBOM, so keep one entry per file.
        YOCTO_CANDS=""; YOCTO_SEEN=""
        while IFS= read -r yc; do
            [ -n "$yc" ] || continue
            yc_real="$(resolve_file_path "$yc")"
            case "$YOCTO_SEEN" in
                *"|$yc_real|"*) continue ;;
            esac
            YOCTO_SEEN="$YOCTO_SEEN|$yc_real|"
            YOCTO_CANDS="$YOCTO_CANDS$yc
"
        done < <(yocto_spdx_candidates "$TARGET" || true)
        YOCTO_SPDX="$(printf '%s' "$YOCTO_CANDS" | yocto_pick_spdx)"
        if [ -z "$YOCTO_SPDX" ]; then
            # No SPDX, but a build still records what it shipped: the image package
            # manifest, license.manifest and cve-check's report. Read those instead
            # of refusing — scanning the build tree as a directory would report
            # sysroots and native build tools that never ship in the image.
            if [ -n "$(yocto_manifest_in "$TARGET")" ]; then
                echo "[INFO] No SPDX in this build; reading the manifests it wrote instead."
                echo "[INFO]   Components and licenses come from the image and license manifests,"
                echo "[INFO]   and vulnerabilities from cve-check when the build ran it. For"
                echo '[INFO]   CPE-accurate matching, rebuild with INHERIT += "create-spdx-3.0".'
                YOCTO_BUILD_DIR="$(cd "$TARGET" && pwd)"
                MODE="ANALYZE"
                GENERATE_NOTICE="true"; GENERATE_SECURITY="true"
            else
                log_error "This is a Yocto build directory, but it holds neither an SPDX SBOM"
                echo "        nor an image package manifest to read." >&2
                echo "        Add these two lines to conf/local.conf and build the image again:" >&2
                echo '            INHERIT += "create-spdx-3.0"' >&2
                echo '            INHERIT += "vex"' >&2
                echo "        The SBOM then lands in tmp/deploy/images/<machine>/<image>.rootfs.spdx.json," >&2
                echo "        and this folder can be scanned as-is." >&2
                echo "        If this build writes its images elsewhere (a relocated DEPLOY_DIR), pass" >&2
                echo "        the document directly: --analyze <image>.rootfs.spdx.json." >&2
                echo "        Scanning a build directory as a plain directory tree is not done as a" >&2
                echo "        fallback: it reports sysroots and native build tools that never ship in" >&2
                echo "        the image. To scan a tree anyway, point --target at that tree itself" >&2
                echo "        (an extracted rootfs, for example) rather than at the build directory." >&2
                exit 1
            fi
        else
        # The machine and image folder names come from the filesystem, not from
        # anything the user typed, and the path is interpolated into an `eval`ed
        # docker run below. Refuse the few characters that would be more than a
        # path there rather than quietly running them.
        case "$YOCTO_SPDX" in
            *'$'*|*'`'*|*'"'*|*'\'*)
                log_error "The SBOM path found in this build directory contains a character"
                echo "        that cannot be passed through safely: $YOCTO_SPDX" >&2
                echo "        Rename the folder, or pass the file with --analyze <file>." >&2
                exit 1 ;;
        esac
        if [ "$(printf '%s' "$YOCTO_CANDS" | grep -c .)" -gt 1 ]; then
            echo "[INFO] Several image SBOMs in this build directory:"
            while IFS= read -r yc; do
                [ -n "$yc" ] || continue
                if [ "$yc" = "$YOCTO_SPDX" ]; then
                    echo "[INFO]   $yc  <- analyzing this one"
                else
                    echo "[INFO]   $yc"
                fi
            done <<< "$YOCTO_CANDS"
            echo "[INFO]   Chosen by SPDX version first (3.x carries the installed set and the"
            echo "[INFO]   build's CVE verdicts), then by which was written last."
            echo "[INFO]   To analyze a different one, pass it with --analyze <file>."
        fi
        if is_spdx2_archive "$YOCTO_SPDX"; then
            echo "[INFO] SPDX 2.x build: the packages come from inside this archive."
            echo "[INFO]   Vulnerabilities are matched from the CPEs, since only SPDX 3.0 records"
            echo '[INFO]   which CVEs a recipe patched — INHERIT += "create-spdx-3.0" adds that'
            echo "[INFO]   on 5.0 Scarthgap and later."
        elif is_spdx2_doc "$YOCTO_SPDX"; then
            # An SPDX 2.x image document is only an index; the packages are in the
            # archive beside it, which the parser reads when it is there.
            if [ -f "${YOCTO_SPDX%.spdx.json}.spdx.tar.zst" ]; then
                echo "[INFO] SPDX 2.x build: the packages come from"
                echo "[INFO]   $(basename "${YOCTO_SPDX%.spdx.json}.spdx.tar.zst") beside the image document."
                echo "[INFO]   Vulnerabilities are matched from the CPEs, since only SPDX 3.0 records"
                echo '[INFO]   which CVEs a recipe patched — INHERIT += "create-spdx-3.0" adds that.'
            else
                log_warn "$(basename "$YOCTO_SPDX") is an SPDX 2.x document, and the archive that"
                log_warn "  holds its packages ($(basename "${YOCTO_SPDX%.spdx.json}.spdx.tar.zst"))"
                log_warn "  is not beside it, so expect an almost empty result. Keep the two"
                log_warn '  together, or rebuild with INHERIT += "create-spdx-3.0".'
            fi
        fi
        echo "[INFO] Image SBOM: $YOCTO_SPDX"
        # Resolved, so the result page names a folder the user can find again
        # rather than a relative path that only meant something in that shell.
        YOCTO_BUILD_DIR="$(cd "$TARGET" && pwd)"
        ANALYZE_SBOM="$YOCTO_SPDX"
        MODE="ANALYZE"
        # Same as an uploaded SBOM: the risk report needs license + vulnerability data.
        GENERATE_NOTICE="true"; GENERATE_SECURITY="true"
        fi
    elif [ -d "$TARGET" ] && [ "$FORCE_FIRMWARE" = "true" ]; then
        # A folder with --firmware is a tree already unpacked (a root
        # filesystem from the build, say): the firmware image identifies its
        # binaries as it would after unpacking the image file. A Yocto build
        # directory is not one: the build records what went into the image.
        if is_yocto_build_dir "$TARGET"; then
            log_error "'$TARGET' is a Yocto build directory, not an unpacked image. Drop --firmware: the scan reads what the build recorded."; exit 1
        fi
        MODE="FIRMWARE"
    elif [ -d "$TARGET" ]; then
        if [ "$FORCE_SOURCE" != "true" ] && _is_rootfs_dir "$TARGET"; then
            # Looks like a real root filesystem (etc/ plus two of bin/sbin/usr/lib/var):
            # syft reads its package database directly, same as an archive that
            # unpacked to one (see INGEST_ROOTFS above).
            MODE="ROOTFS"
            if ! has_package_db "$TARGET"; then
                route_rootfs_without_db
                if [ "$MODE" = "ROOTFS" ] && [ -n "$RELEASE_FOLDER_DIR" ]; then
                    large="$(release_folder_large_files "$RELEASE_FOLDER_DIR")"
                    if [ -n "$large" ]; then
                        echo "       Files beside it in $RELEASE_FOLDER_DIR that may be a firmware image:"
                        printf '%s\n' "$large"
                    fi
                fi
            fi
        else
            # An ordinary source tree pointed at directly, e.g. `--target
            # examples/nodejs`. MODE is already "SOURCE" by default (set above,
            # before this elif chain), but SCAN_INPUT_DIR still defaults to the
            # current directory ($(pwd), set earlier near SOURCE_DIR) — without
            # this, cdxgen would silently scan the current directory instead of
            # the folder the user named. Resolve to an absolute path so it
            # survives any later `cd`.
            MODE="SOURCE"
            SCAN_INPUT_DIR="$(cd "$TARGET" && pwd)"
            # This folder is not itself a rootfs, but one may sit a level
            # or two below it (nested_rootfs_hint), which is why the resulting
            # SBOM can come back with 0 components. entrypoint.sh names it in
            # that warning, but only once the scan is confirmed empty, never
            # just because the folder exists.
            NESTED_ROOTFS_HINT="$(nested_rootfs_hint "$SCAN_INPUT_DIR" || true)"
        fi
    else
        # An image name: syft, Trivy and docker would read one starting with - as an option.
        case "$TARGET" in
            -*) log_error "--target '$TARGET' starts with '-': no file or folder has that name, and an image name cannot start with '-'. Give the image reference itself, for example --target alpine:3.20."; exit 1 ;;
        esac
        # A name shaped like a path (./x, ../x, /x, ~/x, C:\x) cannot be an
        # image reference, so a missing one is a typo: stop, instead of
        # scanning an image of that name and exiting 0.
        case "$TARGET" in
            .*|/*|\~*|[A-Za-z]:[\\/]*)
                log_error "--target '$TARGET' is not a file or folder under $(pwd), and a name that starts like a path cannot be a Docker image. Check the spelling and the folder you ran this from, or give an image reference such as alpine:3.20."; exit 1 ;;
        esac
        case "$TARGET" in
            *.zip|*.tar|*.tar.gz|*.tgz|*.bin)
                log_warn "--target '$TARGET' is not a file or folder under $(pwd), so it is treated as a Docker image name. If you meant a path, check the spelling and the folder you ran this from." ;;
        esac
        MODE="IMAGE"
    fi
elif [ "$FORCE_FIRMWARE" = "true" ]; then
    log_error "--firmware requires '--target <firmware file or unpacked folder>'."; exit 1
fi

if [ -n "${USAGE_CONTEXT:-}" ] && [ "$MODE" != "AIBOM" ] && [ "$MODE" != "MODELFILE" ] && [ "$MODE" != "DATASET" ] && [ "$MODE" != "AIDECLARE" ]; then
    log_error "--usage applies to AI model and dataset scans only (use it with --model or --model-file)."; exit 1
fi
if [ -n "$BINARY_KB_PATH" ] && [ "$MODE" != "FIRMWARE" ] && [ "$MODE" != "ROOTFS" ] && [ "$MODE" != "BINARY" ]; then
    log_error "--binary-kb applies to firmware, root filesystem and binary scans only (this target is scanned as $MODE)."; exit 1
fi
if [ -n "$COMPONENT_VERSIONS_FILE" ] && [ "$MODE" != "FIRMWARE" ] && [ "$MODE" != "ROOTFS" ] && [ "$MODE" != "BINARY" ]; then
    log_error "--component-versions applies to firmware, root filesystem and binary scans only (this target is scanned as $MODE)."; exit 1
fi
# A Yocto build directory given as --target takes --components too, for
# components declared by recipe (bomlens:yocto-recipe): its SBOM is the one
# this scan generates. A document passed with --analyze is a received SBOM,
# which is not changed.
# --license: in the modes that record it on the SBOM's root (a source scan, a
# root filesystem, a Yocto build directory), checked here with the helper the
# container uses (docker/lib/license-entry.sh), so a value CycloneDX has no
# field for is refused before any container starts. The container checks it
# again before it generates anything, for every caller; so where this machine
# lacks jq, the helper or its id list (an older or partial CLI bundle), the
# check is left to it.
case "$MODE" in
    SOURCE|ROOTFS) _lic_mode=true ;;
    ANALYZE) _lic_mode=false; [ -z "$YOCTO_BUILD_DIR" ] || _lic_mode=true ;;
    *) _lic_mode=false ;;
esac
if [ "$_lic_mode" = true ] && [ -n "${PROJECT_LICENSE:-}" ] && command -v jq >/dev/null 2>&1 \
   && [ -f "$REPO_DIR/docker/lib/license-entry.sh" ] && [ -f "$REPO_DIR/docker/lib/cdx-spdx-ids.json" ] \
   && ! bash "$REPO_DIR/docker/lib/license-entry.sh" "$PROJECT_LICENSE" >/dev/null; then
    log_error "--license was refused (the reason is above); nothing was scanned."; exit 1
fi
unset _lic_mode

if [ "$NO_COMPONENTS" = "true" ] && [ "$MODE" != "SOURCE" ]; then
    log_error "--no-components applies to source scans only (this target is scanned as $MODE)."; exit 1
fi
if [ "${#COMPONENTS_FILES[@]}" -gt 0 ] && [ "$MODE" = "ANALYZE" ] && [ -z "$YOCTO_BUILD_DIR" ]; then
    log_error "--components cannot be used with --analyze: the SBOM passed there is received, and is not changed. For a Yocto build, point --target at the build directory instead."; exit 1
fi
if [ "${#COMPONENTS_FILES[@]}" -gt 0 ] && [ "$MODE" != "SOURCE" ] && [ "$MODE" != "ANALYZE" ] \
   && [ "$MODE" != "ROOTFS" ] && [ "$MODE" != "FIRMWARE" ] && [ "$MODE" != "IMAGE" ]; then
    log_error "--components applies to source scans, Yocto build directories, root filesystems, firmware images and container images (this target is scanned as $MODE)."; exit 1
fi

if { [ -n "$AI_DECLARE_FILE" ] || [ "$GENERATE_SPDX3" = "false" ]; } \
   && [ "$MODE" != "AIBOM" ] && [ "$MODE" != "MODELFILE" ] && [ "$MODE" != "DATASET" ] && [ "$MODE" != "AIDECLARE" ]; then
    _flag="--ai-declare"; [ -n "$AI_DECLARE_FILE" ] || _flag="--no-spdx3"
    log_error "$_flag applies to AI model and dataset scans only (use it with --model or --model-file)."; exit 1
fi

if [ "$MODE" = "AIDECLARE" ] && [ "$GENERATE_SPDX3" = "false" ]; then
    log_error "--no-spdx3 cannot be used when --ai-declare is the input: most declared values are written only to the SPDX 3.0.1 document."; exit 1
fi

if [ "$VERIFY_WEIGHTS" = "true" ] && [ "$MODE" != "AIBOM" ]; then
    log_error "--verify-weights applies to AI model scans only (use it with --model)."; exit 1
fi

# --resolve-purl is a submitted-SBOM question. The identifiers in an SBOM this
# tool generates come from the package manager, so a repository lookup has
# nothing to catch there; saying so beats letting the flag look like it took
# effect. A warning rather than an error, so a shared command line that carries
# the flag still runs.
# --reachability reads Go source (SOURCE) or one Go executable (BINARY).
if [ "$REACHABILITY" = "true" ] && [ "$MODE" != "SOURCE" ] && [ "$MODE" != "BINARY" ]; then
    log_warn "--reachability applies to a Go source tree or a Go executable; ignoring it for this $MODE scan."
    REACHABILITY="false"
fi

if [ "$PURL_RESOLVE" = "true" ] && [ "$MODE" != "ANALYZE" ]; then
    log_warn "--resolve-purl applies to --analyze only; ignoring it for this scan."
    PURL_RESOLVE="false"
fi

# --resolve-models and --model-sbom read the models a SOURCE scan found the code
# using. Another mode has none of them; a warning rather than an error, so a
# shared command line that carries the flag still runs.
if [ "$MODEL_RESOLVE" = "true" ] && [ "$MODE" != "SOURCE" ]; then
    log_warn "--resolve-models and --model-sbom apply to a source scan; ignoring them for this $MODE scan."
    MODEL_RESOLVE="false"
    MODEL_SBOM_FILES=()
fi
if [ "${#MODEL_SBOM_FILES[@]}" -gt 0 ]; then
    MODEL_SBOM_LABELS=""
    for _mf in "${MODEL_SBOM_FILES[@]}"; do
        if [ -z "$_mf" ] || [ ! -f "$_mf" ]; then
            log_error "--model-sbom file not found: $_mf"
            log_error "Pass the CycloneDX file (JSON) a --model scan wrote, e.g. my-model_1.0/my-model_1.0_bom.json."; exit 1
        fi
        if [ "$(wc -c < "$_mf" | tr -d ' ')" -gt 16777216 ]; then
            log_error "--model-sbom: $_mf is larger than 16 MiB."; exit 1
        fi
        # One name per line, in the order of the files (see model_sbom_run).
        MODEL_SBOM_LABELS="${MODEL_SBOM_LABELS:+$MODEL_SBOM_LABELS
}$(basename "$_mf" | tr '\n\r' '  ')"
    done
    export MODEL_SBOM_LABELS
    unset _mf
fi

if [ "$ANALYZE_CPE_INDEX" = "true" ] && [ "$MODE" != "ANALYZE" ]; then
    log_warn "--analyze-cpe-index applies to --analyze only; ignoring it for this scan."
    ANALYZE_CPE_INDEX="false"
fi

if [ "$FORCE_FIRMWARE" = "true" ] && [ "$MODE" != "FIRMWARE" ]; then
    log_error "--firmware expects a firmware file or an unpacked folder, but '$TARGET' is neither."; exit 1
fi

if [ "$FORCE_SOURCE" = "true" ] && { [ -z "$TARGET" ] || [ ! -d "$TARGET" ] || [ "$MODE" != "SOURCE" ]; }; then
    log_error "--as-source applies to a directory --target only."
    echo "        Pass the folder to scan as source: --target <folder> --as-source" >&2; exit 1
fi

# Unified 오픈소스위험분석보고서 (risk-report) is on by default in every mode.
# It aggregates license (NOTICE) + vulnerability (security), so both are forced
# on unless the user opts out with --no-report. ANALYZE already enabled them.
if [ "$NO_REPORT" != "true" ]; then
    GENERATE_REPORT="true"; GENERATE_NOTICE="true"; GENERATE_SECURITY="true"
fi

# An AI model has no package dependencies, so Trivy has nothing to match and the
# report comes back empty. The web UI already forces the toggle off for an
# AI-model scan (useScanForm.ts) and both guides state the CLI skips it too —
# only the CLI still ran it, shipping an empty _security.{json,md,html}. This
# has to sit after the risk-report defaults above, which turn security on for
# every mode; the risk report still renders from the notice, as it does in the
# UI. Announce the skip only when the user actually asked (--security / --all),
# so an ordinary --model run stays quiet instead of explaining a default.
if [ "$MODE" = "AIBOM" ] || [ "$MODE" = "MODELFILE" ] || [ "$MODE" = "DATASET" ] || [ "$MODE" = "AIDECLARE" ]; then
    for fo in "${FAIL_ON[@]:-}"; do
        case "$fo" in
            vulnerability=*)
                log_error "--fail-on $fo is not available for AI model and dataset inputs: they have no package dependencies to scan, so no security report is produced."
                log_error "Use --fail-on malicious-package or --fail-on license-conflict for these."; exit 1 ;;
            empty-result)
                log_error "--fail-on empty-result is not available for AI model and dataset inputs: they are not judged by how many dependencies they list."
                log_error "Use --fail-on malicious-package, --fail-on license-conflict or --fail-on license-coverage=<pct> for these."; exit 1 ;;
        esac
    done
fi
if { [ "$MODE" = "AIBOM" ] || [ "$MODE" = "MODELFILE" ] || [ "$MODE" = "DATASET" ] || [ "$MODE" = "AIDECLARE" ]; } && [ "$GENERATE_SECURITY" = "true" ]; then
    [ "$SECURITY_REQUESTED" = "true" ] && \
        echo "[INFO] Skipping the security report: this input has no package dependencies to scan."
    GENERATE_SECURITY="false"
fi

# ---------------------------------------------------------------------------
# Provenance sidecar (.scanmeta.json)
#
# The web UI writes this file when it launches a scan (write_scanmeta in
# docker/web/server.py) so the result page can say what was scanned. A CLI scan
# produced no such record, so re-opening one in the UI showed counts with no
# indication of where they came from. Write the same file, with the same field
# names, so one reader serves both.
#
# Only the fields the result page reads are filled: the feature toggles belong
# to the UI's "re-scan with the same settings", which cannot replay a CLI run.
# ---------------------------------------------------------------------------
json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

case "$MODE" in
    AIBOM)    META_SOURCE="ai-model";        META_TARGET="$MODEL";  META_LABEL="" ;;
    MODELFILE) META_SOURCE="model-upload";   META_TARGET="";        META_LABEL="$(basename "$MODEL_FILE")" ;;
    AIDECLARE) META_SOURCE="ai-declare";     META_TARGET="";        META_LABEL="$(basename "$AI_DECLARE_FILE")" ;;
    ANALYZE)
        # Two inputs reach ANALYZE: an SBOM the user handed us, and a Yocto build
        # directory whose SBOM we found. Record which, so the result page says
        # "Yocto build" over the folder rather than naming a file nobody picked.
        if [ -n "$YOCTO_BUILD_DIR" ]; then
            META_SOURCE="yocto-build-dir"; META_TARGET=""; META_LABEL="$YOCTO_BUILD_DIR"
        else
            META_SOURCE="sbom-upload";     META_TARGET=""; META_LABEL="$(basename "$ANALYZE_SBOM")"
        fi
        ;;
    IMAGE)    META_SOURCE="docker-image";    META_TARGET="$TARGET"; META_LABEL="" ;;
    FIRMWARE) META_SOURCE="firmware-upload"; META_TARGET=""; META_LABEL="$(basename "$TARGET")"
              # An unpacked folder is labelled as the root filesystem it is.
              if [ -d "$TARGET" ]; then
                  META_SOURCE="rootfs-dir"
                  if [ -n "$INGEST_ARCHIVE" ]; then META_SOURCE="rootfs-archive"; META_LABEL="$(basename "$INGEST_ARCHIVE")"; else META_LABEL="$TARGET"; fi
              fi ;;
    BINARY)   META_SOURCE="package-upload";  META_TARGET=""; META_LABEL="$(basename "$TARGET")" ;;
    ROOTFS)   META_SOURCE="rootfs-dir";      META_TARGET=""
              # An archive that turned out to hold a root filesystem is labelled
              # by the file the user handed us, not by the throwaway unpack dir.
              if [ -n "$INGEST_ARCHIVE" ]; then
                  META_SOURCE="rootfs-archive"; META_LABEL="$(basename "$INGEST_ARCHIVE")"
              else
                  META_LABEL="$TARGET"
              fi ;;
    MERGE)    META_SOURCE="";                META_TARGET=""; META_LABEL="" ;;
    *)
        # SOURCE covers four different inputs: a clone, an extracted archive,
        # a folder named directly with --target, and the current folder.
        # GIT_URL is what distinguishes the first.
        if [ -n "$GIT_URL" ]; then
            META_SOURCE="git-url";    META_TARGET="$GIT_URL"; META_LABEL=""
        elif [ -n "$TARGET" ] && [ -d "$TARGET" ]; then
            # A directory named directly (not an archive) that did not look like a
            # root filesystem — same shape as the web UI's folder-picker "deep
            # source scan" input, so it reuses that source value rather than the
            # file-oriented "zip-upload".
            META_SOURCE="scan-target-src"; META_TARGET=""; META_LABEL="$TARGET"
        elif [ -n "$TARGET" ]; then
            META_SOURCE="zip-upload"; META_TARGET=""; META_LABEL="$(basename "$TARGET")"
        else
            META_SOURCE="current-dir"; META_TARGET=""; META_LABEL="$(pwd)"
        fi
        ;;
esac

# The product-root options are written by the stamp of a scan's SBOM; the AI model, dataset
# and declaration modes and a Yocto build directory (read as a received SPDX document) never run it.
if [ -n "$PROJECT_PURL$PROJECT_FIRST_PARTY" ]; then
    case "$MODE" in
        AIBOM|MODELFILE|DATASET|AIDECLARE)
            log_error "--purl, --first-party and --first-party-hash do not apply to the $MODE mode (AI model, dataset or declaration): its root is written from the model."; exit 1 ;;
    esac
    if [ "$MODE" = "ANALYZE" ] && [ -n "${YOCTO_BUILD_DIR:-}" ]; then
        log_error "--purl, --first-party and --first-party-hash do not apply to a Yocto build directory: its SBOM is read from the build's own records."; exit 1
    fi
fi
if [ -n "$META_SOURCE" ]; then
    printf '{"source":"%s","target":"%s","sourceLabel":"%s","project":"%s","version":"%s"}\n' \
        "$(json_escape "$META_SOURCE")" "$(json_escape "$META_TARGET")" \
        "$(json_escape "$META_LABEL")" "$(json_escape "$PROJECT_NAME")" \
        "$(json_escape "$PROJECT_VERSION")" \
        > "$OUTPUT_HOST_DIR/.scanmeta.json" 2>/dev/null || true
fi

echo "=========================================="
echo "  SBOM Analysis — Mode: $MODE — $PROJECT_NAME ($PROJECT_VERSION)"
[ -n "$TARGET" ] && echo "  Target: $TARGET"
[ -n "$GIT_URL" ] && echo "  Git:    $GIT_URL${GIT_REF:+ (ref: $GIT_REF)}"
echo "=========================================="

# A "current folder" scan (no --output-dir) lands OUTPUT_HOST_DIR inside
# SCAN_INPUT_DIR itself (the base for outputs defaults to the directory being
# scanned, see "Where outputs go" in cli.md), so this run's own output
# subfolder is a real child of the tree /src mounts in SOURCE mode. Detected
# here as a plain host-side path check (both are already resolved absolute
# paths), and passed to the container so source-file-tree.sh can leave that
# one subfolder out, instead of listing the scan's own output as part of what
# it scanned. RUN_NAME (not OUT_PREFIX) is the actual folder name on disk: it
# alone carries the --timestamp suffix.
SRC_TREE_EXCLUDE=""
case "$OUTPUT_HOST_DIR" in
    "$SCAN_INPUT_DIR"/*) SRC_TREE_EXCLUDE="$RUN_NAME" ;;
    # A flat output into the scanned folder itself: the folder of the input
    # copies (protect_input) is not source either. The container's own check
    # would name this run's prefix when nothing is set here, so that stays.
    "$SCAN_INPUT_DIR")
        [ -z "$PROTECTED_INPUT_DIR" ] || SRC_TREE_EXCLUDE="${SAFE_PROJECT}_${SAFE_VERSION} ${PROTECTED_INPUT_DIR##*/}" ;;
esac

# A second scan of this same folder waits here for the first (take_source_lock),
# before anything below reads the folder: the --exclude copy, language and
# lock-file detection, the build and the grading all see it as it is.
[ "$MODE" != "SOURCE" ] || take_source_lock

# --exclude: scan a copy of the tree that lacks the named paths, so every step
# below (language detection, build, cdxgen, license and vendored-code scans, the
# file tree) sees the same smaller tree and none needs its own exclusion list.
# The copy sits in the output folder, which Docker already shares.
if [ -n "$SCAN_EXCLUDE" ]; then
    if [ "$MODE" != "SOURCE" ]; then
        log_error "--exclude applies to a source scan (a folder, --git or an archive), not to $MODE mode."
        exit 1
    fi
    while IFS= read -r _ex; do
        if [ ! -e "$SCAN_INPUT_DIR/$_ex" ] && [ ! -L "$SCAN_INPUT_DIR/$_ex" ]; then
            log_warn "--exclude path not found in the scanned folder, ignored: $_ex"
        fi
    done <<EOF_EXCLUDE
$SCAN_EXCLUDE
EOF_EXCLUDE
    _view="$OUTPUT_HOST_DIR/.scan-view"
    rm -rf -- "$_view"
    CLEANUP_DIRS+=("$_view")
    # A flat layout writes straight into the scanned folder; only the copy is skipped then.
    SCAN_EXCLUDE_SKIP="$_view"
    [ "$OUTPUT_HOST_DIR" = "$SCAN_INPUT_DIR" ] || SCAN_EXCLUDE_SKIP="$OUTPUT_HOST_DIR $_view"
    echo "[INFO] Excluding $(printf '%s\n' "$SCAN_EXCLUDE" | grep -c .) path(s) from the scan; scanning a copy of the tree."
    copy_without_excluded "$SCAN_INPUT_DIR" "$_view" "" \
        || { log_error "could not copy the source tree for --exclude"; exit 1; }
    SCAN_INPUT_DIR="$_view"
    # For the declared-components step, which says when a bomlens:artifact is
    # missing because it is under one of these paths (see exclude_run).
    SCAN_EXCLUDE_PATHS="$SCAN_EXCLUDE"
    export SCAN_EXCLUDE_PATHS
fi

# ========================================================
# Stage 1: produce SBOM
# ========================================================
if [ "$MODE" = "SOURCE" ]; then
    # SCAN_INPUT_DIR = the tree we scan (current dir, or a cloned/extracted temp
    # dir). Artifacts go to OUTPUT_HOST_DIR (the per-run subfolder), which is kept
    # separate from the scanned tree, even for --git/zip ingestion.
    [ -n "$(ls -A "$SCAN_INPUT_DIR" 2>/dev/null)" ] || { log_error "source directory is empty: $SCAN_INPUT_DIR"; exit 1; }
    LANG_DET=$(detect_lang "$SCAN_INPUT_DIR")
    # Build or static? Static needs the registry lookup to fill the licenses a lock
    # file does not carry, so "auto" leaves it to a build when that lookup is off
    # (--byte-stable, FETCH_LICENSE=false) or the user turned it off.
    DETECTION_USED="build"; DETECTION_WHY=""
    if [ "$DETECTION" = static ]; then
        DETECTION_USED="static"; DETECTION_WHY="requested"
        if ! static_detection_check "$SCAN_INPUT_DIR" "$LANG_DET"; then
            log_warn "--detection static: $STATIC_DETECTION_WHY; the SBOM may be incomplete."
        fi
    elif [ "$DETECTION" = auto ] && [ "$BYTE_STABLE" != "true" ] && [ "$FETCH_LICENSE" = "true" ] \
         && [ "$_LICENSE_REGISTRY_USER" != "false" ] && static_detection_check "$SCAN_INPUT_DIR" "$LANG_DET"; then
        DETECTION_USED="static"; DETECTION_WHY="$STATIC_DETECTION_WHY"
    fi
    if [ "$DETECTION_USED" = static ] && [ "$FETCH_LICENSE" = "true" ] && [ "$_LICENSE_REGISTRY_USER" != "false" ] && [ "$BYTE_STABLE" != "true" ]; then
        LICENSE_REGISTRY="true"
    fi
    warn_low_engine_memory_for "$LANG_DET" "$SCAN_INPUT_DIR"
    if [ "$LANG_DET" = "android" ]; then
        API=$(android_api "$SCAN_INPUT_DIR")
        CDX_IMG="${ANDROID_IMAGE_PREFIX}${API}:latest"
        echo "[INFO] Android source detected (compileSdk=$API) -> $CDX_IMG"
        # The image carries an Android SDK platform, which is not open source:
        # Google's SDK terms bar redistributing it, so we do not publish this
        # image and it is built where it is used. Stop here, before any build,
        # with the code ANDROID_SDK_IMAGE_MISSING, rather than let `docker run`
        # fail on a missing image or fall back to a scan that finds nothing.
        if ! docker image inspect "$CDX_IMG" >/dev/null 2>&1 \
           && ! docker pull -q "$CDX_IMG" >/dev/null 2>&1; then
            android_sdk_image_missing "$CDX_IMG" "$API" "$REPO_DIR/docker/android"
            echo ""
            exit 1
        fi
        android_wrapper_jdk_check "$SCAN_INPUT_DIR"
    else
        CDX_IMG=$(img_for_lang "$LANG_DET" "$SCAN_INPUT_DIR")
        echo "[INFO] Language: $LANG_DET -> $CDX_IMG"
        if [ "$LANG_DET" = "java" ]; then java_image_note "$SCAN_INPUT_DIR"; fi
        if [ "$LANG_DET" = "mixed" ]; then java_mixed_note "$SCAN_INPUT_DIR"; fi
        if [ "$LANG_DET" = "swift" ]; then
            echo "[INFO] iOS/Swift: SPM (Package.resolved) and CocoaPods (Podfile.lock) are read from the committed lockfiles; commit them for a complete result."
            log_warn "  Dependencies that come from the Apple platform (UIKit, Foundation) or from Xcode project settings are not resolved here: this scan runs in a Linux container. They are missing from the result, not zero."
        fi
        if [ "$LANG_DET" = "cpp" ]; then
            log_warn "C/C++: dependencies are read from conanfile.txt (with the packages its recipes require, when Conan Center is reachable), conan.lock and the package names in CMake files."
            log_warn "  Commit a conan.lock for a reproducible result. vcpkg.json and conanfile.py are not read; list their dependencies in sbom-declared.cdx.json at the project root."
            log_warn "  Raw CMake/Make sources yield a sparse SBOM; add --deep-license for 1st-party license headers."
            [ "$IDENTIFY_VENDORED" = "true" ] || log_warn "  For open source copied (vendored) into the sources, add --identify-vendored (opt-in image)."
        fi
        if [ "$LANG_DET" = "unknown" ]; then
            # Manifests one or two folders down (app-node/, app-python/) are read
            # by the all-in-one image; the warning is for a tree with none of its
            # own (see manifest_below_root). The --identify-vendored note stays
            # for C/C++ sources either way. Keep in step with entrypoint.sh.
            _nested_manifest="$(manifest_below_root "$SCAN_INPUT_DIR")"
            if [ -n "$_nested_manifest" ]; then
                echo "[INFO] Package manifests are in subfolders (first found: $_nested_manifest); the scan reads every subfolder."
            else
                log_warn "No package manifest detected; using cdxgen all-in-one (results may be sparse)."
            fi
            if [ "$IDENTIFY_VENDORED" != "true" ] && { [ -z "$_nested_manifest" ] || has_c_sources "$SCAN_INPUT_DIR" --skip-installed; }; then
                log_warn "  If this is C/C++ embedded source, --identify-vendored finds open source copied in (opt-in image)."
            fi
        fi
    fi
    # Before any build: show the first download, and stop at once when the
    # container cannot see the folders this run reads and writes.
    _pf_img="$CDX_IMG"; [ "$DETECTION_USED" = static ] && _pf_img="$POSTPROCESS_IMAGE"
    # SBOM_PULL=never: both images this scan runs must already be here. Stop now,
    # before stage 1 runs for minutes and leaves its result in the folder.
    if [ "$SBOM_PULL" = "never" ]; then
        ensure_image_fresh "$_pf_img"
        if [ "$DEEP_CVE" != "true" ] && [ "$DEEP_LICENSE" != "true" ]; then
            ensure_image_fresh "$POSTPROCESS_IMAGE"
        fi
    fi
    if [ "$_pf_img" = "$POSTPROCESS_IMAGE" ]; then
        preflight_disk_check "$_pf_img"
    else
        preflight_disk_check "$_pf_img" "$POSTPROCESS_IMAGE"
    fi
    preflight_image_pull "$_pf_img"
    preflight_scan_paths "$_pf_img" "$SCAN_INPUT_DIR" "$OUTPUT_HOST_DIR"
    HOST_GOTOOLCHAIN="${GOTOOLCHAIN:-}"
    STAGE1_FALLBACK_ENV=""; STAGE1_FAILED=""; STAGE1_LOG=""
    if [ "$DETECTION_USED" = static ]; then
        echo "[INFO] Detection: static ($DETECTION_WHY); the dependency build is skipped."
        STAGE1_FALLBACK_ENV=" -e BOMLENS_DETECTION=static -e BOMLENS_DETECTION_WHY=$DETECTION_WHY"
    else
    echo "[1/2] Generating SBOM (cdxgen)..."
    # Stage 1 runs as root, so the Maven and Gradle caches it writes are
    # BomLens's own folders, not ~/.m2 or ~/.gradle: root-owned files there
    # would break the user's own builds on Linux (stage 1 hands what it wrote
    # back to HOST_UID). The Maven cache is .m2-shaped (repository/ inside),
    # mounted where MAVEN_OPTS below points Maven and where cdxgen looks for
    # jars ($HOME/.m2/repository). The user's settings files go in read-only
    # under /bomlens-settings, outside the cache folders, so no mount point is
    # created in them; build-prep.sh points Maven and Gradle at them.
    CACHE_MOUNTS=""
    if mkdir -p "$BOMLENS_CACHE_DIR/m2/repository" 2>/dev/null; then
        CACHE_MOUNTS="$CACHE_MOUNTS -v \"$(hostpath "$BOMLENS_CACHE_DIR/m2")\":/tmp/sbomhome/.m2"
    fi
    for _mf in settings.xml settings-security.xml; do
        [ -f "$HOME/.m2/$_mf" ] && CACHE_MOUNTS="$CACHE_MOUNTS -v \"$(hostpath "$HOME/.m2/$_mf")\":/bomlens-settings/m2/$_mf:ro"
    done
    # The user's own Maven local repository, read-only: a project built on
    # this machine resolves from it when the repositories cannot be reached.
    # BOMLENS_MAVEN_USER_REPOSITORY=false leaves it out (source-detect.sh).
    _mur="$(maven_user_repository)"
    if [ -n "$_mur" ]; then
        CACHE_MOUNTS="$CACHE_MOUNTS -v \"$(hostpath "$_mur")\":$MAVEN_USER_REPOSITORY_TARGET:ro"
    fi
    if mkdir -p "$BOMLENS_CACHE_DIR/gradle" 2>/dev/null; then
        CACHE_MOUNTS="$CACHE_MOUNTS -v \"$(hostpath "$BOMLENS_CACHE_DIR/gradle")\":/root/.gradle"
        for _gf in gradle.properties init.gradle init.gradle.kts; do
            [ -f "$HOME/.gradle/$_gf" ] && CACHE_MOUNTS="$CACHE_MOUNTS -v \"$(hostpath "$HOME/.gradle/$_gf")\":/bomlens-settings/gradle/$_gf:ro"
        done
        [ -d "$HOME/.gradle/init.d" ] && CACHE_MOUNTS="$CACHE_MOUNTS -v \"$(hostpath "$HOME/.gradle/init.d")\":/bomlens-settings/gradle/init.d:ro"
    fi
    # The user's own Gradle cache and wrapper distributions, read-only
    # (gradle_user_cache_dirs): a Gradle project built on this machine resolves
    # from what that build downloaded.
    while IFS='|' read -r _gu_host _gu_target; do
        if [ -n "$_gu_host" ]; then CACHE_MOUNTS="$CACHE_MOUNTS -v \"$(hostpath "$_gu_host")\":$_gu_target:ro"; fi
    done <<GRADLE_USER_CACHE_EOF
$(gradle_user_cache_dirs)
GRADLE_USER_CACHE_EOF
    # Package downloads that every scan repeated because the container is thrown away
    # afterwards: the Cargo registry, the Go module and build caches, pip's and npm's
    # download caches. Each is a folder of its own under the BomLens cache, so a
    # scan reads only what an earlier scan downloaded from the same registries.
    for _cm in "${PKG_CACHE_PAIRS[@]}"; do
        _cm_host="${_cm%%:*}"
        if mkdir -p "$BOMLENS_CACHE_DIR/$_cm_host" 2>/dev/null; then
            CACHE_MOUNTS="$CACHE_MOUNTS -v \"$(hostpath "$BOMLENS_CACHE_DIR/$_cm_host")\":${_cm#*:}"
        fi
    done
    # HOME=/tmp/sbomhome: writable for both root and non-root (cyclonedx) images,
    # so maven/cargo/etc. caches resolve regardless of the base image's user.
    # -u 0:0: the all-in-one fallback image runs as a non-root user and could not
    # write the host-owned /app on Linux (EACCES). Per-language images are already
    # root (no-op); the resulting bom is chown'd back to the host user in stage 2.
    # GOTOOLCHAIN goes through eval below, so only a Go toolchain name is passed on.
    HOST_GOTOOLCHAIN="${GOTOOLCHAIN:-}"
    case "$HOST_GOTOOLCHAIN" in
        *[!A-Za-z0-9.+_-]*)
            log_warn "Ignoring GOTOOLCHAIN: not a Go toolchain name (e.g. auto, local, go1.26.0)."
            HOST_GOTOOLCHAIN="" ;;
    esac
    # Names only (see build_prep_env_args), so this is safe inside the eval.
    PREP_ENV_ARGS=$(build_prep_env_args)
    # --reachability on Go: govulncheck needs the Go toolchain of the stage 1
    # image, and stage 1 images do not carry govulncheck, so the binary is
    # copied out of the post-processing image into a new folder of its own
    # and mounted read-only at /bomlens-tools, apart from the run folder. The
    # folder sits under the state folder, which the Docker engine can read on
    # every host ($TMPDIR is /var/folders on macOS, which Colima does not
    # share), and is removed when stage 1 is done. Stage 1 writes the nonce it
    # is given beside its output and stage 2 reads only output that carries
    # it, so an earlier run's leftovers are never this run's; they are
    # removed first as well.
    REACH_TOOLS_DIR=""; REACH_ARGS=""
    rm -f "$OUTPUT_HOST_DIR/${SAFE_PROJECT}_${SAFE_VERSION}_govulncheck_stage1".json \
          "$OUTPUT_HOST_DIR/${SAFE_PROJECT}_${SAFE_VERSION}_govulncheck_stage1".err \
          "$OUTPUT_HOST_DIR/${SAFE_PROJECT}_${SAFE_VERSION}_govulncheck_stage1".rc
    if [ "$REACHABILITY" = "true" ] && [ "$LANG_DET" = "go" ]; then
        if ! docker image inspect "$POSTPROCESS_IMAGE" >/dev/null 2>&1 && [ "$SBOM_PULL" != "never" ]; then
            docker pull -q "$POSTPROCESS_IMAGE" >/dev/null 2>&1 || true
        fi
        _rch_base="$(dirname "$GUARD_STATE_DIR")/tools"
        # A copy left by a scan that was killed outright (no trap ran).
        find "$_rch_base" -maxdepth 1 -name 'govulncheck.*' -mmin +1440 -exec rm -rf {} + 2>/dev/null || true
        mkdir -p "$_rch_base" 2>/dev/null && REACH_TOOLS_DIR="$(mktemp -d "$_rch_base/govulncheck.XXXXXX" 2>/dev/null)" || REACH_TOOLS_DIR=""
        # Readable by the stage 1 container's user whatever the engine's file
        # sharing maps it to; it holds nothing but the public binary.
        [ -z "$REACH_TOOLS_DIR" ] || chmod 755 "$REACH_TOOLS_DIR" 2>/dev/null || true
        _rch_cid=""
        [ -z "$REACH_TOOLS_DIR" ] || _rch_cid="$("${DOCKER_ENV[@]}" docker create --entrypoint true "$POSTPROCESS_IMAGE" 2>/dev/null)" || _rch_cid=""
        if [ -n "$_rch_cid" ] \
           && "${DOCKER_ENV[@]}" docker cp "$_rch_cid:/usr/local/bin/govulncheck" "$(hostpath "$REACH_TOOLS_DIR")/govulncheck" >/dev/null 2>&1; then
            REACHABILITY_NONCE="$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
            [ -n "$REACHABILITY_NONCE" ] || REACHABILITY_NONCE="$$${RANDOM}${RANDOM}$(date +%s)"
            REACH_ARGS="-v \"$(hostpath "$REACH_TOOLS_DIR")\":/bomlens-tools:ro -e BOMLENS_REACHABILITY=true -e BOMLENS_GOVULNCHECK=/bomlens-tools/govulncheck -e BOMLENS_REACHABILITY_NONCE=$REACHABILITY_NONCE"
        else
            log_warn "--reachability: could not take govulncheck from $POSTPROCESS_IMAGE (an older image without it?); the Go call analysis is skipped. Refresh it (docker pull) and run again."
            [ -z "$REACH_TOOLS_DIR" ] || rm -rf -- "$REACH_TOOLS_DIR"
            REACH_TOOLS_DIR=""
        fi
        [ -z "$_rch_cid" ] || "${DOCKER_ENV[@]}" docker rm -f "$_rch_cid" >/dev/null 2>&1 || true
    fi
    # Run in the background and wait explicitly, instead of foreground, so a
    # Ctrl+C or `kill` is handled the moment it arrives: a shell only acts on a
    # trap once it regains control, and while blocked on a foreground command
    # that does not happen until the command finishes on its own (measured).
    # `wait` returns as soon as the signal arrives, letting
    # cleanup() (which reads RUNNING_CONTAINER_NAME) stop the container right
    # away instead of leaving it to run unsupervised.
    #
    # build-prep.sh runs as "sh /tmp/build-prep.sh ARGS", not the previous
    # "sh -c 'sh /tmp/build-prep.sh ARGS'": the extra -c layer made
    # build-prep.sh a CHILD of the container's PID 1 instead of PID 1 itself.
    # A container's PID 1 only gets a signal's default action when it has
    # installed its own handler for that signal (standard Linux PID 1
    # behavior) — the wrapper sh had none, so `docker stop`'s SIGTERM was
    # silently dropped and build-prep.sh's own trap never ran, regardless of
    # grace (measured: a 30s grace still ended in a forced SIGKILL every
    # time). Invoking the script file directly makes it PID 1, so its trap is
    # what the SIGTERM actually reaches.
    #
    # A Java build whose Gradle asked for a toolchain JDK this image lacks
    # (java_retry_image) runs once more, in the image with that JDK; the loop
    # below ends after the second pass. Each pass takes the guard slot anew:
    # the first pass's build-prep.sh restored the tree and cleared it, or
    # drop_unused_guard_state did. The loop body is not indented.
    STAGE1_TRY=1; STAGE1_FIRST_SBOM=""; STAGE1_FIRST_RC=""; STAGE1_FIRST_LOG=""; STAGE1_FIRST_IMG=""
    while :; do
    # --- stage 1 pass $STAGE1_TRY (of at most 2) begins
    # $$ alone can collide: two scans (CLI + web UI, or parallel CI jobs) on
    # the same host can land on the same PID space at different times, or a
    # container from an earlier crashed run can still be named this if it was
    # never cleaned up.
    RUNNING_CONTAINER_NAME="bomlens-scan-$$-$RANDOM"
    setup_guard_state
    GUARD_STATE_ARGS=""
    if [ -n "$GUARD_ID" ]; then
        # This scan's own snapshot folder only, never the state folder.
        GUARD_STATE_ARGS="-v \"$(hostpath "$GUARD_STATE_DIR/$GUARD_ID/snap")\":\"/bomlens-state/$GUARD_ID\" -e BOMLENS_GUARD_ID=\"$GUARD_ID\""
    fi
    # Captured to a log file, not streamed to the terminal: cdxgen's own
    # output is its business, not BomLens's, and a crash prints a raw Node
    # stack trace there -- the terminal gets this progress line and, on
    # failure, a short cause; the file is what a fallback below classifies
    # (oom/disk-space/network, the same grep the web UI already does) and
    # what the failure message below points a reader at for the rest.
    # No --rm: an OOM check needs to inspect the container after it exits,
    # before it is gone, and the exit code itself comes from `docker wait`,
    # not the backgrounded command's own status.
    STAGE1_LOG=$(mktemp)
    echo "      (live log: $(shownpath "$STAGE1_LOG"); it is deleted when this stage succeeds, and kept when it fails)"
    STAGE1_CONTAINER="$RUNNING_CONTAINER_NAME"
    # Mounted only when the file is there: a bundle without it would make
    # Docker create an empty folder at that path on this machine.
    VENV_READER_MOUNT=""
    if [ -f "$READ_PYTHON_VENV" ]; then
        VENV_READER_MOUNT="-v \"$(hostpath "$READ_PYTHON_VENV")\":/tmp/read-python-venv.py:ro"
    fi
    eval "$DOCKER_MSYS"docker run -u 0:0 \
        --name "\"$RUNNING_CONTAINER_NAME\"" \
        --label bomlens.scan=cli \
        -v "\"$(hostpath "$SCAN_INPUT_DIR")\"":/app \
        -v "\"$(hostpath "$OUTPUT_HOST_DIR")\"":/out \
        -v "\"$(hostpath "$BUILD_PREP")\"":/tmp/build-prep.sh:ro \
        -v "\"$(hostpath "$IDENTIFY_CONDA")\"":/tmp/identify-conda.py:ro \
        $VENV_READER_MOUNT \
        $CACHE_MOUNTS \
        $GUARD_STATE_ARGS \
        -e HOME=/tmp/sbomhome \
        -e "\"MAVEN_OPTS=-Duser.home=/tmp/sbomhome -Dmaven.repo.local=/tmp/sbomhome/.m2/repository\"" \
        -e GOPATH=/tmp/sbomhome/go -e GOMODCACHE=/tmp/sbomhome/go/pkg/mod -e GOCACHE=/tmp/sbomhome/go-build \
        -e FETCH_LICENSE="$FETCH_LICENSE" \
        -e PROJECT_NAME="\"$PROJECT_NAME\"" \
        -e PROJECT_VERSION="\"$PROJECT_VERSION\"" \
        -e HOST_UID="${HANDBACK_UID:-$(id -u)}" -e HOST_GID="${HANDBACK_GID:-$(id -g)}" \
        -e HOST_GOTOOLCHAIN="\"$HOST_GOTOOLCHAIN\"" -e GOPROXY -e GOSUMDB \
        $PREP_ENV_ARGS \
        $REACH_ARGS \
        "$(extra_ca_run)" \
        --entrypoint sh "\"$CDX_IMG\"" \
        /tmp/build-prep.sh /app "\"/out/$OUTPUT_FILE\"" "$CDX_SPEC_VERSION" > "$STAGE1_LOG" 2>&1 &
    STAGE1_PID=$!
    # || true: this script runs under `set -e`, and without the pipe through
    # `tee` this build used to have, $STAGE1_PID is the docker run itself, so
    # `wait` now returns ITS exit code -- a crash would trip `set -e` right
    # here, aborting the script before any of the failure handling below
    # runs. The real exit code comes from `docker wait` next regardless.
    wait_with_progress "$STAGE1_PID" "stage 1, dependency resolution in $CDX_IMG (live log: $(shownpath "$STAGE1_LOG"))" "$STAGE1_LOG"
    drop_unused_guard_state "$STAGE1_CONTAINER"
    RUNNING_CONTAINER_NAME=""
    [ -z "$REACH_TOOLS_DIR" ] || rm -rf -- "$REACH_TOOLS_DIR"
    REACH_TOOLS_DIR=""
    STAGE1_RC=$("${DOCKER_ENV[@]}" docker wait "$STAGE1_CONTAINER" 2>/dev/null || echo 1)
    # The log stays in the temp folder when the scan fails, and its path is
    # printed: mask it in place first.
    if mask_log_secrets "$STAGE1_LOG" "$STAGE1_LOG.masked"; then mv -f "$STAGE1_LOG.masked" "$STAGE1_LOG"; chmod 600 "$STAGE1_LOG" 2>/dev/null || true; fi
    [ "$STAGE1_TRY" -eq 1 ] && [ "$LANG_DET" = java ] || break
    java_retry_image "$SCAN_INPUT_DIR" "$STAGE1_LOG" "$CDX_IMG"
    [ -n "$JAVA_RETRY_IMAGE" ] || break
    echo "[INFO] Gradle asked for Java $JAVA_RETRY_JDK; rerunning in $JAVA_RETRY_IMAGE"
    # A pull shows its progress and follows SBOM_PULL like an opt-in image.
    # The exited first container stays for the failure handling below until
    # the rerun starts; a Ctrl+C during the pull removes it (cleanup).
    RUNNING_CONTAINER_NAME="$STAGE1_CONTAINER"
    if ! _optin_image_ready "$JAVA_RETRY_IMAGE"; then
        RUNNING_CONTAINER_NAME=""
        _s1_why="could not be pulled"
        [ "$SBOM_PULL" != never ] || _s1_why="SBOM_PULL=never"
        log_warn "$JAVA_RETRY_IMAGE is not here ($_s1_why); keeping the result from $CDX_IMG."
        break
    fi
    RUNNING_CONTAINER_NAME=""
    "${DOCKER_ENV[@]}" docker rm -f "$STAGE1_CONTAINER" >/dev/null 2>&1 || true
    # The first result stays aside until the second run has one of its own.
    if [ -s "$OUTPUT_HOST_DIR/$OUTPUT_FILE" ] && STAGE1_FIRST_SBOM=$(mktemp) \
       && mv -f "$OUTPUT_HOST_DIR/$OUTPUT_FILE" "$STAGE1_FIRST_SBOM"; then
        STAGE1_FIRST_RC="$STAGE1_RC"; STAGE1_FIRST_LOG="$STAGE1_LOG"; STAGE1_FIRST_IMG="$CDX_IMG"
    else
        [ -z "$STAGE1_FIRST_SBOM" ] || rm -f "$STAGE1_FIRST_SBOM"
        STAGE1_FIRST_SBOM=""
        rm -f "$OUTPUT_HOST_DIR/$OUTPUT_FILE" "$STAGE1_LOG"
    fi
    CDX_IMG="$JAVA_RETRY_IMAGE"; STAGE1_TRY=2
    # --- stage 1 pass ends; the second pass follows
    done
    # --- stage 1 passes done
    if [ -n "$STAGE1_FIRST_SBOM" ]; then
        if [ "$STAGE1_RC" -ne 0 ] || [ ! -s "$OUTPUT_HOST_DIR/$OUTPUT_FILE" ]; then
            log_warn "The rerun in $CDX_IMG left no SBOM (rc=$STAGE1_RC, log: $(shownpath "$STAGE1_LOG")); keeping the result from $STAGE1_FIRST_IMG."
            "${DOCKER_ENV[@]}" docker rm -f "$STAGE1_CONTAINER" >/dev/null 2>&1 || true
            mv -f "$STAGE1_FIRST_SBOM" "$OUTPUT_HOST_DIR/$OUTPUT_FILE"
            STAGE1_RC="$STAGE1_FIRST_RC"; STAGE1_LOG="$STAGE1_FIRST_LOG"; CDX_IMG="$STAGE1_FIRST_IMG"
        else
            rm -f "$STAGE1_FIRST_SBOM" "$STAGE1_FIRST_LOG"
        fi
        STAGE1_FIRST_SBOM=""
    fi
    if engine_stopped_during_scan "$STAGE1_RC" "$STAGE1_LOG"; then
        _eng_line="$(grep -E 'error waiting for container|Cannot connect to the Docker daemon|error during connect' "$STAGE1_LOG" 2>/dev/null | head -n 1)"
        log_error "The Docker engine stopped while the scan was running (rc=$STAGE1_RC${_eng_line:+: $_eng_line}). The scan did not finish and no result was written."
        echo "        Start the engine again (Docker Desktop, Rancher Desktop, or colima start), and give it more memory if it stopped for lack of it." >&2
        echo "        Then run the same command again." >&2
        "${DOCKER_ENV[@]}" docker rm -f "$STAGE1_CONTAINER" >/dev/null 2>&1 \
            || echo "        Once the engine is back, remove the stopped container: docker rm -f $STAGE1_CONTAINER" >&2
        exit 1
    fi
    # A package registry or download refused for an untrusted certificate (a
    # proxy that inspects TLS) gets one line naming SBOM_EXTRA_CA_CERTS.
    tls_trust_hint "cdxgen" "$STAGE1_LOG" 2>&1
    # When stage 1 left no SBOM, stage 2 takes its place with the manifest-only
    # syft scan: the same fallback a caller running the execution plan gets
    # (entrypoint.sh, POSTPROCESS), so the CLI and that path cannot drift
    # apart. The reason is classified here, with the same rules
    # (stage1_fail_reason), so the guidance below can name it, and handed on.
    # The exit code goes to stage 2 either way, as the plan's callers pass it,
    # so both decide "no SBOM" the same way (an empty file counts as none).
    STAGE1_FALLBACK_ENV=" -e BOMLENS_STAGE1_EXIT=$STAGE1_RC -e _BOMLENS_CLI_FALLBACK=1"
    STAGE1_FAILED=""
    if [ "$STAGE1_RC" -ne 0 ] || [ ! -s "$OUTPUT_HOST_DIR/$OUTPUT_FILE" ]; then
        STAGE1_FAILED=1
        STAGE1_OOM="$("${DOCKER_ENV[@]}" docker inspect -f '{{.State.OOMKilled}}' "$STAGE1_CONTAINER" 2>/dev/null || true)"
        STAGE1_FAIL_REASON="$(stage1_fail_reason "$STAGE1_OOM" "$STAGE1_LOG" "$STAGE1_RC")"
        case "$STAGE1_FAIL_REASON" in
            oom)
                log_warn "cdxgen was killed for running out of memory (rc=$STAGE1_RC). Give the Docker engine more memory and re-scan for full transitive dependencies. Full cdxgen log: $(shownpath "$STAGE1_LOG")" ;;
            disk-space)
                log_warn "cdxgen failed: Docker is out of disk space (rc=$STAGE1_RC). Free space (e.g. 'docker system prune'). Full cdxgen log: $(shownpath "$STAGE1_LOG")" ;;
            tls-trust)
                log_warn "cdxgen could not download dependencies: a package registry's TLS certificate was not trusted (rc=$STAGE1_RC). Full cdxgen log: $(shownpath "$STAGE1_LOG")" ;;
            registry-auth)
                log_warn "cdxgen could not download dependencies: the package registry refused the login (HTTP 401/403, rc=$STAGE1_RC). Full cdxgen log: $(shownpath "$STAGE1_LOG")" ;;
            npmrc-refused)
                log_warn "$(npmrc_refused_text "$STAGE1_LOG" "$STAGE1_RC") Full cdxgen log: $(shownpath "$STAGE1_LOG")" ;;
            network)
                log_warn "cdxgen couldn't reach the network while resolving dependencies (rc=$STAGE1_RC). Check proxy/firewall access to the package registries. Full cdxgen log: $(shownpath "$STAGE1_LOG")" ;;
            cdxgen-unavailable)
                log_warn "cdxgen could not be started in its image (rc=$STAGE1_RC, command not found); see $STAGE1_LOG. Falling back to a manifest-only scan (direct dependencies only)." ;;
            *)
                if [ "$STAGE1_RC" -eq 0 ]; then
                    log_warn "cdxgen finished (exit 0) but wrote no SBOM; see $STAGE1_LOG for the full log. Falling back to a manifest-only scan (direct dependencies only)."
                else
                    log_warn "cdxgen failed processing the dependency data (rc=$STAGE1_RC); see $STAGE1_LOG for the full log. Falling back to a manifest-only scan (direct dependencies only)."
                fi ;;
        esac
        registry_failure_advice "$STAGE1_FAIL_REASON" "$(scan_input_kind "$OUTPUT_HOST_DIR/.scanmeta.json")" 2>&1
        "${DOCKER_ENV[@]}" docker rm -f "$STAGE1_CONTAINER" >/dev/null 2>&1 || true
        rm -f "$OUTPUT_HOST_DIR/$OUTPUT_FILE"
        STAGE1_FALLBACK_ENV="$STAGE1_FALLBACK_ENV -e BOMLENS_STAGE1_REASON=$STAGE1_FAIL_REASON"
    else
        "${DOCKER_ENV[@]}" docker rm -f "$STAGE1_CONTAINER" >/dev/null 2>&1 || true
        # An SBOM written although the registry refused some downloads
        # (401/403): one [WARN] with the advice for this input, once per run,
        # and stage 2 records it on the SBOM (bomlens:registry-refused).
        if registry_auth_refused "$STAGE1_LOG"; then
            registry_auth_hint "cdxgen" "$STAGE1_LOG" "$(scan_input_kind "$OUTPUT_HOST_DIR/.scanmeta.json")" 2>&1
            STAGE1_FALLBACK_ENV="$STAGE1_FALLBACK_ENV -e _BOMLENS_REGISTRY_REFUSED=registry-auth"
        fi
        # A preprocessing step that failed (build-prep.sh records it on the
        # SBOM as bomlens:pipeline-step-failed, a Gradle build with no
        # resolved package included) leaves an SBOM that is short of what the
        # project declares; the log is what says why, so it is kept beside the
        # outputs instead of being removed.
        # The kept copy has credentials in URLs and token-like values masked
        # (mask_log_secrets); when masking fails the log is removed instead.
        # A gradle-packages failure is announced by stage 2 itself, so it is
        # not repeated here; the log path is still printed. license-fetch
        # (the registry licence lookup was skipped) and android-r8-build (the
        # optional R8 check of BOMLENS_ANDROID_R8 did not run) leave no
        # dependency out, so each gets one [INFO] line instead of the warning.
        if grep -q '"bomlens:pipeline-step-failed"' "$OUTPUT_HOST_DIR/$OUTPUT_FILE" 2>/dev/null; then
            _s1_kept="$OUTPUT_HOST_DIR/${SAFE_PROJECT}_${SAFE_VERSION}_cdxgen.log"
            _s1_steps=""
            if command -v jq >/dev/null 2>&1; then
                # A truncated SBOM makes jq fail; the run goes on to stage 2,
                # which reports an unreadable SBOM the usual way.
                _s1_steps="$(jq -r '[.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed") | .value | strings] | unique | join(", ")' "$OUTPUT_HOST_DIR/$OUTPUT_FILE" 2>/dev/null)" || _s1_steps=""
            fi
            _s1_other="$(printf '%s\n' "$_s1_steps" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep -vxE 'gradle-packages|license-fetch|android-r8-build' | grep . | tr '\n' ',' | sed 's/,$//; s/,/, /g')" || _s1_other=""
            if mask_log_secrets "$STAGE1_LOG" "$_s1_kept"; then
                rm -f "$STAGE1_LOG"
                STAGE1_LOG="$_s1_kept"
                _s1_where="cdxgen log (a diagnostic file with credentials in URLs masked, not meant for distribution): $(shownpath "$STAGE1_LOG")"
            else
                rm -f "$STAGE1_LOG" "$_s1_kept"
                STAGE1_LOG=""
                _s1_where="the cdxgen log could not be masked, so it was not kept."
            fi
            case ", $_s1_steps, " in
                *", license-fetch, "*)
                    echo "[INFO] The registry license lookup was skipped; licenses come from lock files and package metadata." ;;
            esac
            case ", $_s1_steps, " in
                *", android-r8-build, "*)
                    echo "[INFO] The R8 build of the Android release variant did not finish, so the SBOM lists the release runtime classpath without the R8 check (BOMLENS_ANDROID_R8). The cause is in the cdxgen log." ;;
            esac
            if [ -n "$_s1_other" ] || [ -z "$_s1_steps" ]; then
                log_warn "cdxgen finished, but a preprocessing step failed${_s1_other:+ ($_s1_other)}; the SBOM may lack dependencies. ${_s1_where}"
                # Composer leaves out a version a security advisory covers when
                # there is no composer.lock; the cause is only in the cdxgen
                # log, and the more vulnerable the project, the emptier the SBOM.
                if [ -n "$STAGE1_LOG" ] && grep -q 'affected by security advisories' "$STAGE1_LOG" 2>/dev/null; then
                    log_warn "Composer did not install some versions because security advisories cover them, so they and what depends on them are missing from the SBOM:"
                    grep -o 'found [^ ]*\[[^]]*\] but these were not loaded, because they are affected by security advisories' "$STAGE1_LOG" 2>/dev/null \
                        | sed 's/^found \([^ ]*\) but.*/\1/' | sort -u | head -n 5 | sed 's/^/        /' >&2
                    echo "        Scan with the project's composer.lock, or set \"config\": {\"audit\": {\"block-insecure\": false}} in composer.json for the scan, so the SBOM lists the versions the project uses." >&2
                    echo "        Composer가 보안 권고가 걸린 버전을 설치하지 않아 SBOM에서 빠졌습니다. composer.lock을 함께 두고 스캔하세요." >&2
                fi
            else
                echo "[INFO] ${_s1_where}"
            fi
            # A Node.js project with no lock file whose npm registry did not
            # answer (npm-registry:tls-trust or npm-registry:network) gets the
            # advice a failed stage 1 gets for the same cause.
            case ", $_s1_steps, " in
                *", npm-registry:tls-trust, "*)
                    registry_failure_advice tls-trust "$(scan_input_kind "$OUTPUT_HOST_DIR/.scanmeta.json")" 2>&1 ;;
                *", npm-registry:network, "*)
                    registry_failure_advice network "$(scan_input_kind "$OUTPUT_HOST_DIR/.scanmeta.json")" 2>&1 ;;
            esac
        else
            rm -f "$STAGE1_LOG"
        fi
        # A Node.js project with no lock file whose npm registry did not
        # answer, and whose offline install found every dependency in npm's
        # cache (build-prep.sh records npm-offline-cache).
        if command -v jq >/dev/null 2>&1 \
           && jq -e 'any(.metadata.properties[]?; .name == "bomlens:prep-step-applied" and .value == "npm-offline-cache")' "$OUTPUT_HOST_DIR/$OUTPUT_FILE" >/dev/null 2>&1; then
            echo "[INFO] The npm registry did not answer, so the dependencies were resolved from BomLens's npm cache; the versions are the newest cached ones package.json allows and may not be the newest releases."
        fi
    fi
    fi

    echo "[2/2] Post-processing..."
    # Mount the scanned tree as /src (so deep-license/vendored see the real source)
    # and the run folder as /host-output. -w /host-output makes the bom written by
    # stage 1 the cwd, so POSTPROCESS finds it and writes the bundle in place — the
    # scanned tree (/src) is never written to.
    # pp_env/cosign_run intentionally expand to several -e KEY=VAL tokens, so the
    # word splitting SC2046 flags here is required, not a bug.
    # --deep-license: the post-process step runs scancode over /src, and scancode
    # is only in the deep-license image (the base image stays small).
    # --deep-cve: the security step runs grype, which is only in the deep-cve
    # image. Neither image has the other's tool, so with both options the
    # licence scan runs first, alone, in the deep-license image (its result,
    # _scancode.json, is read by nothing else in the pipeline), and the
    # post-process step runs on the deep-cve image and records it from the exit
    # code it is handed (BOMLENS_DEEP_LICENSE_RC). One manifest, one pipeline
    # run; the extra cost is one container start.
    # When an image is not here and cannot be pulled (not published yet, an
    # offline host, SBOM_PULL=never), the scan still runs without it and the
    # manifest records the step as skipped (fallback). So it does when the
    # scanner image is a local build, a version before 1.13.2 or another name, and no
    # SBOM_DEEP_CVE_IMAGE is set: no deep-cve image of that build is known, and
    # :latest would mix two releases in one run.
    PP_IMAGE="$POSTPROCESS_IMAGE"
    PP_ENV=""
    PP_HAS_GRYPE=""
    DL_PRE_IMAGE=""
    if [ "$DEEP_CVE" = "true" ]; then
        _scanner_image_parts
        if [ "$DEEP_CVE_IMAGE" = "$POSTPROCESS_IMAGE" ]; then
            PP_HAS_GRYPE=1
        elif [ -z "${SBOM_DEEP_CVE_IMAGE:-}" ] && [ -n "${SBOM_SCANNER_IMAGE:-}" ] \
             && { [ "$_SI_WHY" = path ] || [ "$_SI_WHY" = version ] || [ "$_SI_WHY" = name ]; }; then
            # The stage stays on that image. Whether it has grype (a build of
            # one's own with SBOM_DEEP_CVE=true) is looked up now, before
            # --deep-license below may move the stage to another image.
            if _image_has_grype "$POSTPROCESS_IMAGE"; then
                PP_HAS_GRYPE=1
            else
                case "$_SI_WHY" in
                    path)    _dc_why="is a local build" ;;
                    version) _dc_why="is a version before 1.13.2" ;;
                    *)       _dc_why="is not a BomLens image name" ;;
                esac
                log_warn "--deep-cve: SBOM_SCANNER_IMAGE ($SBOM_SCANNER_IMAGE) $_dc_why and has no grype, and no deep-cve image of the same build is known, so the grype CPE match does not run. Set SBOM_DEEP_CVE_IMAGE to choose one."
                DEEP_CVE_FALLBACK_FROM="SBOM_SCANNER_IMAGE ($SBOM_SCANNER_IMAGE) $_dc_why and SBOM_DEEP_CVE_IMAGE is not set, so no deep-cve image of the same build was used"
            fi
        else
            optin_image_note deep-cve
            if _optin_image_ready "$DEEP_CVE_IMAGE"; then
                PP_IMAGE="$DEEP_CVE_IMAGE"; PP_HAS_GRYPE=1
            else
                log_warn "--deep-cve: the grype image $DEEP_CVE_IMAGE is not available; continuing without the grype CPE match."
                DEEP_CVE_FALLBACK_FROM="the grype image was not available: $DEEP_CVE_IMAGE"
            fi
        fi
        # By name only, whichever image the stage runs on: SECURITY_NVD_VERIFY
        # reads it there.
        [ -n "${NVD_API_KEY:-}" ] && PP_ENV=" -e NVD_API_KEY"
    fi
    if [ "$DEEP_LICENSE" = "true" ]; then
        optin_image_note deep-license
        if [ "$DEEP_LICENSE_IMAGE" = "$PP_IMAGE" ]; then
            :
        elif ! _optin_image_ready "$DEEP_LICENSE_IMAGE"; then
            log_warn "--deep-license: the scancode image $DEEP_LICENSE_IMAGE is not available; continuing on $PP_IMAGE without the licence scan."
            DEEP_LICENSE_FALLBACK_FROM="$DEEP_LICENSE_IMAGE"
        elif [ -n "$PP_HAS_GRYPE" ]; then
            DL_PRE_IMAGE="$DEEP_LICENSE_IMAGE"
        else
            PP_IMAGE="$DEEP_LICENSE_IMAGE"
        fi
    fi
    _optin_was_pulled "$PP_IMAGE" || ensure_image_fresh "$PP_IMAGE"
    if [ -n "$DL_PRE_IMAGE" ]; then
        _optin_was_pulled "$DL_PRE_IMAGE" || ensure_image_fresh "$DL_PRE_IMAGE"
        echo "[INFO] --deep-license with --deep-cve: running the licence scan in $DL_PRE_IMAGE, then post-processing in $PP_IMAGE."
        _dl_out="${OUTPUT_FILE%_bom.json}_scancode.json"
        # A licence scan an earlier, interrupted run left writing to the same
        # file is stopped first (its container carries this label), so it
        # cannot replace the file after it is removed below. Each run's
        # container has its own name, which cleanup() stops on Ctrl+C.
        _dl_key="$(printf '%s' "$OUTPUT_HOST_DIR/$_dl_out" | cksum | cut -d' ' -f1)"
        _dl_old="$("${DOCKER_ENV[@]}" docker ps -q --filter "label=bomlens.scan=cli" --filter "label=bomlens.deep-license-out=$_dl_key" 2>/dev/null || true)"
        if [ -n "$_dl_old" ]; then
            echo "$_dl_old" | xargs "${DOCKER_ENV[@]}" docker stop -t 5 >/dev/null 2>&1 || true
        fi
        rm -f "$OUTPUT_HOST_DIR/$_dl_out"
        # Folders left out of the licence scan: the run's output folder, as
        # the post-process step leaves it out, and its own name when it sits
        # inside the scanned tree under another name (--timestamp). The folder
        # of the input copies, in a flat output into the scanned folder, comes
        # with SRC_TREE_EXCLUDE.
        _dl_exclude="${SRC_TREE_EXCLUDE:-} ${OUTPUT_FILE%_bom.json}"
        case "$OUTPUT_HOST_DIR" in
            "$SCAN_INPUT_DIR"/*) [ "${OUTPUT_HOST_DIR##*/}" = "${OUTPUT_FILE%_bom.json}" ] || _dl_exclude="$_dl_exclude ${OUTPUT_HOST_DIR##*/}" ;;
        esac
        _dl_started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        _dl_rc=0
        RUNNING_CONTAINER_NAME="bomlens-deep-license-$$-$RANDOM"
        # Read-only source: the licence scan only reads it. --init: a signal
        # reaches deep-license.sh, which stops scancode and exits. In the
        # background with an explicit wait, as stage 1, so a Ctrl+C reaches
        # cleanup() at once. HOST_UID/HOST_GID: the result belongs to the
        # calling user, as the post-process step's files do.
        eval "$DOCKER_MSYS"docker run --rm --init \
            --name "\"$RUNNING_CONTAINER_NAME\"" \
            --label bomlens.scan=cli --label "bomlens.deep-license-out=$_dl_key" \
            -v "\"$(hostpath "$SCAN_INPUT_DIR")\"":/src:ro -v "\"$(hostpath "$OUTPUT_HOST_DIR")\"":/host-output \
            -w /host-output \
            -e DEEP_LICENSE_EXCLUDE="\"$_dl_exclude\"" -e DEEP_LICENSE_MAX_FILES -e DEEP_LICENSE_TIMEOUT -e BOMLENS_DEEP_LICENSE_ALL \
            -e HOST_UID="${HANDBACK_UID:-$(id -u)}" -e HOST_GID="${HANDBACK_GID:-$(id -g)}" \
            --entrypoint bash "\"$DL_PRE_IMAGE\"" /usr/local/lib/sbom/deep-license.sh /src "\"/host-output/$_dl_out\"" &
        _dl_pid=$!
        wait "$_dl_pid" || _dl_rc=$?
        RUNNING_CONTAINER_NAME=""
        PP_ENV="$PP_ENV -e BOMLENS_DEEP_LICENSE_RC=$_dl_rc -e BOMLENS_DEEP_LICENSE_STARTED=$_dl_started -e BOMLENS_DEEP_LICENSE_ENDED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    fi
    # The fallback runs inside this image, which takes the hand-off only from
    # the engine contract on (an image older than this CLI ignores it and
    # stops with "SBOM not found"). Checked only when it is needed.
    if [ -n "$STAGE1_FAILED" ] \
       && [ -z "$("${DOCKER_ENV[@]}" docker image inspect -f '{{index .Config.Labels "com.sktelecom.sbom.engine-contract"}}' "$PP_IMAGE" 2>/dev/null | grep -v '<no value>')" ]; then
        log_error "cdxgen produced no SBOM, and the post-processing image $PP_IMAGE is older than this CLI: it cannot run the manifest-only fallback."
        echo "        Use the image of the same BomLens version as this CLI (docker pull $PP_IMAGE, or set SBOM_SCANNER_IMAGE to it). Full cdxgen log: $(shownpath "$STAGE1_LOG")" >&2
        exit 1
    fi
    # What stage 1 ran with, for the input fingerprint stage 2 records in the
    # result manifest (docker/lib/input-fingerprint.sh): the digest the stage 1
    # image was pulled at (its RepoDigest under the name it ran by; none for a
    # locally built image), the sha256 of the two files this CLI mounted into
    # it and of this script, which sets stage 1's arguments, and the settings
    # build-prep.sh read, the build-prep options by name as for stage 1.
    _fp_sha256() {
        if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | cut -d' ' -f1
        else shasum -a 256 < "$1" | cut -d' ' -f1; fi
    }
    STAGE1_DIGEST=""
    while IFS= read -r _rd; do
        case "$_rd" in "${CDX_IMG%:*}@sha256:"*) STAGE1_DIGEST="${_rd#*@}" ;; esac
    done <<EOF
$("${DOCKER_ENV[@]}" docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$CDX_IMG" 2>/dev/null)
EOF
    case "$STAGE1_DIGEST" in sha256:*[!0-9a-f]*|sha256:) STAGE1_DIGEST="" ;; esac
    STAGE1_FINGERPRINT_ENV=" -e BOMLENS_STAGE1_DIGEST=$STAGE1_DIGEST -e BOMLENS_STAGE1_PREP_SHA256=$(_fp_sha256 "$BUILD_PREP" 2>/dev/null)"
    STAGE1_FINGERPRINT_ENV="$STAGE1_FINGERPRINT_ENV -e BOMLENS_STAGE1_CONDA_SHA256=$(_fp_sha256 "$IDENTIFY_CONDA" 2>/dev/null) -e BOMLENS_STAGE1_CLI_SHA256=$(_fp_sha256 "${BASH_SOURCE[0]}" 2>/dev/null)"
    STAGE1_FINGERPRINT_ENV="$STAGE1_FINGERPRINT_ENV -e BOMLENS_STAGE1_VENV_SHA256=$(_fp_sha256 "$READ_PYTHON_VENV" 2>/dev/null)"
    STAGE1_FINGERPRINT_ENV="$STAGE1_FINGERPRINT_ENV -e BOMLENS_STAGE1_SPEC_VERSION=$CDX_SPEC_VERSION -e FETCH_LICENSE=\"$FETCH_LICENSE\" -e HOST_GOTOOLCHAIN=\"$HOST_GOTOOLCHAIN\""
    for _n in $BUILD_PREP_ENV_NAMES; do
        [ "$_n" = BOMLENS_INCLUDE_NON_SHIPPED ] || STAGE1_FINGERPRINT_ENV="$STAGE1_FINGERPRINT_ENV -e $_n"
    done
    # This run's output folder, when it is inside the scanned tree (the
    # default), is left out of the tree the fingerprint hashes: it holds this
    # run's own results. Stage 1 ran with an earlier run's files there, so
    # the value is then not reusable. A flat output (SBOM_OUTPUT_FLAT=1) into
    # the scanned folder itself is passed as ".".
    case "$OUTPUT_HOST_DIR" in
        "$SCAN_INPUT_DIR") STAGE1_FINGERPRINT_ENV="$STAGE1_FINGERPRINT_ENV -e BOMLENS_FINGERPRINT_EXCLUDE=." ;;
        "$SCAN_INPUT_DIR"/*) STAGE1_FINGERPRINT_ENV="$STAGE1_FINGERPRINT_ENV -e BOMLENS_FINGERPRINT_EXCLUDE=\"${OUTPUT_HOST_DIR#"$SCAN_INPUT_DIR"/}\"" ;;
    esac
    # --identify-vendored: the local match engine, when that is the chosen address.
    me_prepare "$PP_IMAGE" || true
    export_scan_secrets
    SCAN_LOG_TMP="$(mktemp)"
    _pp_rc=0
    # Quiet, the step lines are hidden: a line a minute says it is still going.
    if container_output_quiet; then start_progress_ticker "post-processing"; fi
    HIDE_CONTAINER_STAGES=1
    # Named, so a Ctrl+C or a signal that ends this script stops it in
    # cleanup() before an input it read is put back (restore_protected_inputs).
    RUNNING_CONTAINER_NAME="${ME_SCAN_NAME:-bomlens-scan-$$-$RANDOM}"
    # shellcheck disable=SC2046
    eval run_container_logged "\"$SCAN_LOG_TMP\"" "$DOCKER_MSYS"docker run --rm \
        --name "\"$RUNNING_CONTAINER_NAME\"" --label bomlens.scan=cli \
        -v "\"$(hostpath "$SCAN_INPUT_DIR")\"":/src -v "\"$(hostpath "$OUTPUT_HOST_DIR")\"":/host-output \
        -w /host-output \
        --add-host=host.docker.internal:host-gateway \
        -e MODE=POSTPROCESS -e BOMLENS_RUN_INPUT="$OUTPUT_FILE" -e NESTED_ROOTFS_HINT="\"$NESTED_ROOTFS_HINT\"" -e BOMLENS_DEEP_LICENSE_FALLBACK="\"${DEEP_LICENSE_FALLBACK_FROM:-}\"" -e BOMLENS_DEEP_CVE_FALLBACK="\"${DEEP_CVE_FALLBACK_FROM:-}\"" -e BOMLENS_INCLUDE_NON_SHIPPED${STAGE1_FALLBACK_ENV}${STAGE1_FINGERPRINT_ENV}${PP_ENV} $(pp_env)$(cosign_run)$(vex_run)$(declare_run)$(components_run)$(exclude_run)$(model_sbom_run)$(gate_run)${ME_FLAGS} \
        "\"$PP_IMAGE\"" || _pp_rc=$?
    RUNNING_CONTAINER_NAME=""
    HIDE_CONTAINER_STAGES=0
    stop_progress_ticker
    keep_scan_log "$SCAN_LOG_TMP" "$_pp_rc"
    if [ "$_pp_rc" -ne 0 ]; then
        # Refused declared components rename the SBOM to _bom.refused.json and
        # say why; that is not a generation failure to retry or explain.
        if [ -f "$OUTPUT_HOST_DIR/${OUTPUT_FILE%_bom.json}_bom.refused.json" ]; then
            exit "$_pp_rc"
        fi
        if [ "$DETECTION_USED" = static ] && [ ! -s "$OUTPUT_HOST_DIR/$OUTPUT_FILE" ]; then
            if [ "$DETECTION" = auto ]; then
                log_warn "Static detection could not read the lock file; scanning again with a build."
                # The rerun reads the inputs from where the user named them.
                restore_protected_inputs
                me_reset
                exec "$0" "${ORIG_ARGS[@]}" --detection build
            fi
            log_error "Static detection failed. Scan again with --detection build."
        fi
        if [ -n "$STAGE1_FAILED" ] && [ ! -s "$OUTPUT_HOST_DIR/$OUTPUT_FILE" ]; then
            log_error "SBOM generation failed (stage 1), and the manifest-only fallback also failed or was discarded (see the guidance above, if any). Full cdxgen log: $(shownpath "$STAGE1_LOG")"
        fi
        # What stage 1 wrote has not been post-processed. Keep it under a name no
        # one reads as a finished SBOM.
        if [ -f "$OUTPUT_HOST_DIR/$OUTPUT_FILE" ]; then
            if mv -f "$OUTPUT_HOST_DIR/$OUTPUT_FILE" "$OUTPUT_HOST_DIR/${OUTPUT_FILE%_bom.json}_bom.unprocessed.json" 2>/dev/null; then
                log_warn "Post-processing did not finish; the SBOM stage 1 wrote is kept as ${OUTPUT_FILE%_bom.json}_bom.unprocessed.json (no notice, security or conformance step ran on it)."
            fi
        fi
        docker_run_failure_code "$_pp_rc" "the post-processing container" || exit $?
    fi
    if [ -n "$STAGE1_FAILED" ]; then
        # The fallback reads manifests only. When it found no component, "direct
        # dependencies only" would say the opposite of what the SBOM holds.
        if sbom_has_components "$OUTPUT_HOST_DIR/$OUTPUT_FILE"; then
            log_warn "Manifest-only fallback used (direct dependencies only, no transitive resolution). Full cdxgen log: $(shownpath "$STAGE1_LOG")"
        else
            log_warn "Manifest-only fallback used and it found no components: this SBOM does not list the project's dependencies. A dependency file with fixed versions (a lock file or pinned requirements) is what the fallback can read. Fix the cause in the cdxgen log and re-scan: $(shownpath "$STAGE1_LOG")"
        fi
    fi
else
    # image / binary / rootfs / firmware / aibom / analyze / merge: scanner image
    # runs the generation step + common pipeline in one shot. Firmware and aibom
    # need their heavier opt-in images; others use the base image.
    VOL=""; ENVV=""; RUN_IMAGE="$POSTPROCESS_IMAGE"
    case "$MODE" in
        IMAGE)  VOL="-v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"
                # The engine socket only for a target that may exist in the
                # engine alone (a plain name, docker:). A saved image and a
                # registry: reference are read by syft and Trivy themselves.
                case "$TARGET" in
                    docker-archive:*|oci-archive:*|oci-dir:*|registry:*) ;;
                    *) VOL="$VOL -v /var/run/docker.sock:/var/run/docker.sock" ;;
                esac
                ENVV="-e TARGET_IMAGE=\"$TARGET\""
                # Registry access for an image the daemon does not have. Names
                # only: docker reads the values from this environment, so a
                # password does not show in `ps`.
                # An archive (docker-archive:/oci-archive:/oci-dir:<host path>)
                # is mounted read-only and named by its path in the container.
                case "$TARGET" in
                    docker-archive:*|oci-archive:*|oci-dir:*)
                        _ar_path="${TARGET#*:}"
                        if [ -e "$_ar_path" ]; then
                            _ar_dir="$(cd "$(dirname "$_ar_path")" && pwd)"
                            VOL="$VOL -v \"$(hostpath "$_ar_dir")\":/target:ro"
                            ENVV="-e TARGET_IMAGE=\"${TARGET%%:*}:/target/$(basename "$_ar_path")\""
                        fi ;;
                esac
                for _rv in SYFT_REGISTRY_AUTH_AUTHORITY SYFT_REGISTRY_AUTH_USERNAME SYFT_REGISTRY_AUTH_PASSWORD \
                           SYFT_REGISTRY_AUTH_TOKEN SYFT_REGISTRY_INSECURE_SKIP_TLS_VERIFY SYFT_REGISTRY_INSECURE_USE_HTTP SYFT_PLATFORM; do
                    [ -n "${!_rv:-}" ] && ENVV="$ENVV -e $_rv"
                done ;;
        # BINARY and ROOTFS: read-only, as for FIRMWARE. The scan only reads the
        # target; an archive's file view is unpacked into a temp folder.
        BINARY) FD="$(cd "$(dirname "$TARGET")" && pwd)"; FN="$(basename "$TARGET")"; VOL="-v \"$(hostpath "$FD")\":/target:ro -v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"; ENVV="-e TARGET_FILE=\"/target/$FN\"" ;;
        ROOTFS) TD="$(cd "$TARGET" && pwd)"; VOL="-v \"$(hostpath "$TD")\":/target:ro -v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"; ENVV="-e TARGET_DIR=/target" ;;
        FIRMWARE)
            if [ -d "$TARGET" ]; then
                # An unpacked folder is mounted on its own and read-only, under
                # its own name so the SBOM names it; nothing beside it is exposed.
                TD="$(cd "$TARGET" && pwd)"; FN="$(basename "$TD")"; [ "$FN" != "/" ] || FN="rootfs"
                VOL="-v \"$(hostpath "$TD")\":\"/target/$FN\":ro -v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"
            else
                # Read-only as well: every unpacker writes under its own temp
                # folder, and the image file is only read.
                FD="$(cd "$(dirname "$TARGET")" && pwd)"; FN="$(basename "$TARGET")"
                VOL="-v \"$(hostpath "$FD")\":/target:ro -v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"
            fi
            ENVV="-e TARGET_FILE=\"/target/$FN\""; RUN_IMAGE="$FIRMWARE_IMAGE"; optin_image_note firmware ;;
        MODELFILE)
            # Read-only: the model file is only ever read, and a weight file the
            # user handed us must come back untouched.
            FD="$(cd "$(dirname "$MODEL_FILE")" && pwd)"; FN="$(basename "$MODEL_FILE")"
            VOL="-v \"$(hostpath "$FD")\":/target:ro -v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"
            ENVV="-e TARGET_FILE=\"/target/$FN\"" ;;
        AIBOM)  VOL="-v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"; ENVV="-e MODEL_ID=\"$MODEL\""
                # Name only, no value: this line is built for `eval`, so an inline
                # value would expose the token in `ps`. docker reads it from our
                # own environment instead. AIBOM only — no other mode needs it.
                [ -n "$HF_TOKEN" ] && ENVV="$ENVV -e HF_TOKEN"
                RUN_IMAGE="$AIBOM_IMAGE"; optin_image_note aibom ;;
        # Base image: reading a Figshare item or a HuggingFace dataset is one
        # stdlib Python script against a public API, so this needs neither the
        # generator image nor an account. A HuggingFace token, when set, is
        # passed by name only (as for AIBOM) so a gated dataset can be read.
        # The declaration itself is mounted by declare_run, as for any AI scan.
        AIDECLARE) VOL="-v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"; ENVV=""
                   [ -n "$HF_TOKEN" ] && ENVV="-e HF_TOKEN" ;;
        DATASET) VOL="-v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"; ENVV="-e DATASET_REF=\"$MODEL\""
                 case "$MODEL" in hf:*) [ -n "$HF_TOKEN" ] && ENVV="$ENVV -e HF_TOKEN" ;; esac ;;
        ANALYZE)
            if [ -z "$ANALYZE_SBOM" ]; then
                # A Yocto build directory with no SPDX document: the build tree is
                # what has to be readable, since the manifests and the cve-check
                # report are spread across it. Read-only — nothing is written back.
                VOL="-v \"$(hostpath "$YOCTO_BUILD_DIR")\":/input:ro -v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"
                ENVV="-e YOCTO_BUILD_DIR=/input"
            else
                FD="$(cd "$(dirname "$ANALYZE_SBOM")" && pwd)"; FN="$(basename "$ANALYZE_SBOM")"
                VOL="-v \"$(hostpath "$FD")\":/input:ro -v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"
                ENVV="-e ANALYZE_SBOM=\"/input/$FN\""
                # Found in a Yocto build: the SBOM this scan writes is the one
                # checked for conformance, not the build's document.
                [ -z "$YOCTO_BUILD_DIR" ] || ENVV="$ENVV -e YOCTO_FROM_BUILD=true"
            fi ;;
        MERGE)
            # Mount each input's directory read-only under its own index so files
            # that share a basename (three layers all named *_bom.json) don't
            # collide. MERGE_FILES carries the container-side paths.
            VOL="-v \"$(hostpath "$OUTPUT_HOST_DIR")\":/host-output"; MF_CONTAINER=""; i=0
            ROOT_ENV=""
            MR_RESOLVED=""
            [ -n "$MERGE_ROOT" ] && MR_RESOLVED="$(cd "$(dirname "$MERGE_ROOT")" && pwd)/$(basename "$MERGE_ROOT")"
            for mf in "${MERGE_FILES[@]}"; do
                FD="$(cd "$(dirname "$mf")" && pwd)"; FN="$(basename "$mf")"
                VOL="$VOL -v \"$(hostpath "$FD")\":/merge-in-$i:ro"
                MF_CONTAINER="$MF_CONTAINER /merge-in-$i/$FN"
                # --merge-root: point merge-sbom.sh at this input's container path.
                [ -n "$MR_RESOLVED" ] && [ "$FD/$FN" = "$MR_RESOLVED" ] && ROOT_ENV=" -e MERGE_ROOT_FROM=\"/merge-in-$i/$FN\""
                i=$((i + 1))
            done
            [ -n "$MERGE_TYPE" ] && ROOT_ENV="$ROOT_ENV -e MERGE_ROOT_TYPE=$MERGE_TYPE"
            ENVV="-e MERGE_FILES=\"${MF_CONTAINER# }\"$ROOT_ENV" ;;
    esac
    # --deep-cve: swap the base image for the grype-bundled one so the security
    # step can run grype's CPE matcher. Not for a firmware or AI model scan
    # (FIRMWARE/AIBOM carry their own tools and image, and none of them has
    # package purls for grype): those run without it and are not handed
    # DEEP_CVE=true, as the web UI does, so the result manifest records the
    # step as disabled rather than the run as degraded. When SECURITY_NVD_VERIFY
    # is on, pass NVD_API_KEY by name only (value read from our env, so it never
    # appears in `ps`), like the AIBOM HF_TOKEN.
    if [ "$DEEP_CVE" = "true" ]; then
        case "$MODE" in
            FIRMWARE|AIBOM|MODELFILE|DATASET|AIDECLARE)
                log_warn "--deep-cve does not apply to a $MODE scan; running without grype." >&2
                DEEP_CVE="false" ;;
            *)
                RUN_IMAGE="$DEEP_CVE_IMAGE"; optin_image_note deep-cve
                [ -n "${NVD_API_KEY:-}" ] && ENVV="$ENVV -e NVD_API_KEY" ;;
        esac
    fi
    ensure_image_fresh "$RUN_IMAGE"
    # VOL/ENVV/pp_env/cosign_run intentionally expand to multiple tokens (-v, -e
    # pairs), so the word splitting SC2046 flags here is required, not a bug.
    # BOMLENS_ARTIFACT_CLEANUP=1 tells entrypoint.sh it is safe to sweep
    # known-suffix leftovers of an earlier scan of the same project/version:
    # this single-container run generates its whole output in one shot, so
    # there is no stage-1 handoff the sweep could mistake for stale output.
    export_scan_secrets
    _run_rc=0
    # An image read is quiet while the engine downloads a large image: say it is
    # still going. Other modes are short, but a minute of silence reads the same.
    if [ "$MODE" = "IMAGE" ]; then
        start_progress_ticker "image scan (the engine downloads a large image first)"
    else
        start_progress_ticker "$MODE scan"
    fi
    SCAN_LOG_TMP="$(mktemp)"
    # Named for the same reason as stage 2 of a source scan (see there).
    RUNNING_CONTAINER_NAME="bomlens-scan-$$-$RANDOM"
    # shellcheck disable=SC2046
    eval run_container_logged "\"$SCAN_LOG_TMP\"" "$DOCKER_MSYS"docker run --rm $VOL \
        --name "\"$RUNNING_CONTAINER_NAME\"" --label bomlens.scan=cli \
        --add-host=host.docker.internal:host-gateway \
        -e MODE="$MODE" -e BOMLENS_ARTIFACT_CLEANUP=1 $ENVV $(pp_env)$(cosign_run)$(vex_run)$(declare_run)$(component_versions_run)$(binary_kb_run)$(components_run)$(gate_run) \
        "\"$RUN_IMAGE\"" || _run_rc=$?
    RUNNING_CONTAINER_NAME=""
    stop_progress_ticker
    keep_scan_log "$SCAN_LOG_TMP" "$_run_rc"
    if [ "$_run_rc" -ne 0 ]; then
        docker_run_failure_code "$_run_rc" "the scan container" || exit $?
    fi
fi

# Verify artifacts actually reached the host. When the run folder is outside
# Docker Desktop file sharing (or Colima's home-only virtiofs mount), the
# container runs and reports success but the /host-output mount is silently
# empty, so nothing lands here. Every post-processing mode writes OUTPUT_FILE
# (_bom.json) to /host-output, so its absence means the mount never reached the
# host — catch that in ALL modes, not just --generate-only, instead of printing
# "Analysis Complete!" over a folder with no SBOM.
if [ ! -f "$OUTPUT_HOST_DIR/$OUTPUT_FILE" ]; then
    log_error "SBOM not found on host: $OUTPUT_HOST_DIR/$OUTPUT_FILE"
    echo "  The container ran but no artifact reached this folder." >&2
    echo "  Likely cause: this folder is outside Docker Desktop file sharing" >&2
    echo "  (or Colima's home-only mount — /tmp is not shared to the VM)." >&2
    echo "  Run from a shared path (e.g. under your home directory) and retry." >&2
    exit 1
fi
# This run's results are on disk: an input it wrote over stays replaced.
RUN_RESULT_WRITTEN=1

# The mode this run scanned in, kept in the guard-state folder under the
# SHA-256 of the SBOM it wrote (run-records/<digest>.json). The web UI, which
# mounts the same folder, reads the marks of an SBOM by the mode recorded
# there (record_file_mode in docker/web/server.py), so a result this command
# wrote into the web UI's output folder opens as it would from a web UI scan.
# Best effort: without the folder or a SHA-256 tool the result opens there as
# a received SBOM.
record_run_mode() {
    local digest rec
    mkdir -p "$GUARD_STATE_DIR/run-records" 2>/dev/null || return 0
    digest="$(guard_hash < "$OUTPUT_HOST_DIR/$OUTPUT_FILE")" || return 0
    case "$digest" in ''|*[!0-9a-f]*) return 0 ;; esac
    [ "${#digest}" -eq 64 ] || return 0
    case "$MODE" in ''|*[!A-Z]*) return 0 ;; esac
    rec="$GUARD_STATE_DIR/run-records/$digest.json"
    if printf '{"mode":"%s"}\n' "$MODE" > "$rec.$$.tmp" 2>/dev/null; then
        mv -f "$rec.$$.tmp" "$rec" 2>/dev/null || rm -f "$rec.$$.tmp" 2>/dev/null || true
    fi
    return 0
}
record_run_mode

# Where the summary's warnings send the reader for details: the lines above,
# or, when a quiet run hid them, the scan log that has them.
LOG_REF="the log above"
if container_output_quiet && [ -f "${SCAN_LOG_FILE:-}" ]; then LOG_REF="${SCAN_LOG_FILE##*/}"; fi

# The summary must describe what is ON DISK, not what was requested: an older
# scanner image, or a step that degraded, leaves a requested artifact
# unproduced, and a summary driven by the request flags would announce a file
# the user does not have. Print a line only when its first file exists, and
# name anything requested but missing so the gap is visible rather than silent.
summary_line() {  # <label> <file> [more files…] — prints iff the first exists
    local label="$1"; shift
    [ -f "$OUTPUT_HOST_DIR/$1" ] || return 1
    local names=""
    for f in "$@"; do names="${names:+$names, }$f"; done
    printf '  %-12s %s\n' "$label" "$names"
}
missing=""
note_missing() { missing="${missing:+$missing }$1"; }

# The heading depends on whether anything requested is missing, which is only
# known after the lines below are decided, so they are buffered first. A group
# (not a subshell) keeps note_missing's variable.
SUMMARY_BUF="$(mktemp)"; SUMMARY_ERR="$(mktemp)"
{
if [ "$UPLOAD_VAR" = "false" ]; then
    P="${SAFE_PROJECT}_${SAFE_VERSION}"
    echo "  Output dir: $(shownpath "$OUTPUT_HOST_DIR")"
    echo "  SBOM: ${OUTPUT_FILE}"
    if [ "$GENERATE_NOTICE" = "true" ]; then
        summary_line "Notice:" "${P}_NOTICE.txt" "${P}_NOTICE.html" || note_missing "notice"
    fi
    if [ "$GENERATE_SECURITY" = "true" ]; then
        summary_line "Security:" "${P}_security.json" "${P}_security.md" "${P}_security.html" \
            || note_missing "security report"
    fi
    if [ -n "$VEX_FILE" ]; then
        summary_line "Supplier VEX:" "${P}_vex_imported.json" || note_missing "supplier VEX import"
    fi
    # A source tree that is not Go has nothing to judge (the log says so);
    # only a Go source or an executable is expected to produce the VEX.
    if [ "$REACHABILITY" = "true" ] && { [ "$MODE" = "BINARY" ] || [ "${LANG_DET:-}" = "go" ]; }; then
        summary_line "Reachability:" "${P}_reachability.cdx.json" || note_missing "reachability VEX"
    fi
    if [ "$GENERATE_SPDX" = "true" ]; then
        summary_line "SPDX:" "${P}_bom.spdx.json" || note_missing "SPDX export"
    fi
    if [ "$GENERATE_SPDX3_SBOM" = "true" ] \
       && [ "$MODE" != "AIBOM" ] && [ "$MODE" != "MODELFILE" ] && [ "$MODE" != "DATASET" ] && [ "$MODE" != "AIDECLARE" ]; then
        summary_line "SPDX 3.0.1:" "${P}_bom.spdx-3.0.json" || note_missing "SPDX 3.0.1 export"
    fi
    if { [ "$MODE" = "AIBOM" ] || [ "$MODE" = "MODELFILE" ] || [ "$MODE" = "DATASET" ] || [ "$MODE" = "AIDECLARE" ]; } \
       && [ "$GENERATE_SPDX3" = "true" ]; then
        summary_line "SPDX 3.0.1 AI:" "${P}_bom.spdx3.json" "${P}_spdx3-check.md" \
            || note_missing "SPDX 3.0.1 AI document"
        summary_line "AI declaration template:" "${P}_ai-declaration.template.json" || true
        # An accepted --ai-declare file is kept next to the results; when it is
        # missing the declaration was refused, and the document is a draft.
        if [ -n "$AI_DECLARE_FILE" ]; then
            summary_line "AI declaration:" "${P}_ai-declaration.json" \
                || note_missing "AI declaration (refused, see the reasons above; the SPDX 3.0.1 document is a draft)"
        fi
    fi
    # Conformance comes from both modes that can validate a BOM: ANALYZE (format
    # checks on a supplier SBOM, or on the SBOM read from a Yocto build) and
    # AIBOM (the G7 minimum-element checklist). It used to be announced for
    # ANALYZE only, so an AI-model scan produced the G7 report and never
    # mentioned it.
    if [ "$MODE" = "ANALYZE" ] || [ "$MODE" = "AIBOM" ] || [ "$MODE" = "DATASET" ] || [ "$MODE" = "AIDECLARE" ]; then
        summary_line "Conformance:" "${P}_conformance.json" "${P}_conformance.md" "${P}_conformance.html" \
            || note_missing "conformance check report"
    fi
    if [ "$GENERATE_REPORT" = "true" ]; then
        summary_line "Risk report:" "${P}_risk-report.md" "${P}_risk-report.html" \
            || note_missing "open-source risk report"
    fi
    summary_line "Log:" "${P}_scan.log" || true
    if [ -n "$missing" ]; then
        echo ""
        log_warn "requested but not produced: ${missing}"
        echo "  The scan finished, but these artifacts are not in the output folder." >&2
        echo "  If the scanner image predates the feature, refresh it:" >&2
        echo "    docker pull ${RUN_IMAGE}" >&2
        echo "  Otherwise the step degraded; check ${LOG_REF} for its warning." >&2
    fi
fi
} > "$SUMMARY_BUF" 2> "$SUMMARY_ERR"
echo "=========================================="
if [ -n "$missing" ]; then
    echo "  Analysis finished with errors"
else
    echo "  Analysis Complete!"
fi
cat "$SUMMARY_BUF"
cat "$SUMMARY_ERR" >&2
rm -f "$SUMMARY_BUF" "$SUMMARY_ERR"
# What the result holds, in every mode: the numbers come from the scan's own
# measurement, not from a count made here (validate-sbom.sh writes it; the
# entrypoint rewrites completeness, failed steps and counts from the delivered
# SBOM). The file stays in the output folder. Absent (an older image, an AI SBOM)
# it prints nothing.
if [ -f "$SUMMARY_RESULT_FILE" ]; then
    sum_complete=""; sum_complete_reasons=""; sum_complete_fix=""
    sum_components=""; sum_licensed=""; sum_license_total=""; sum_empty=""; sum_license_pct=""; sum_purl_pct=""; sum_reduced=""; sum_failed=""; sum_empty_manifests=""; sum_basis=""
    while IFS=$'\t' read -r sum_key sum_val; do
        case "$sum_key" in
            components)     sum_components="$sum_val" ;;
            licensed)       sum_licensed="$sum_val" ;;
            licenseTotal)   sum_license_total="$sum_val" ;;
            empty)          sum_empty="$sum_val" ;;
            licensePercent) sum_license_pct="$sum_val" ;;
            purlPercent)    sum_purl_pct="$sum_val" ;;
            basis)          sum_basis="$sum_val" ;;
            reduced)        sum_reduced="$sum_val" ;;
            emptyManifests) sum_empty_manifests="$sum_val" ;;
            # license-fetch (the registry licence lookup was skipped) leaves no
            # dependency out and is reported once as [INFO] after stage 1, so
            # it is not listed among the failed steps. The SBOM keeps it.
            failedSteps)    sum_failed="$(printf '%s' "$sum_val" | sed -E 's/(^|, )license-fetch(, |$)/\1/; s/, $//')" ;;
            completeness)   sum_complete="$sum_val" ;;
            completenessReasons) sum_complete_reasons="$sum_val" ;;
            completenessFix) sum_complete_fix="${sum_complete_fix}${sum_val}"$'\n' ;;
        esac
    done < "$SUMMARY_RESULT_FILE"
    case "$sum_components" in
        ''|*[!0-9]*) ;;
        *)
            if [ "$sum_components" -eq 0 ] && [ "$sum_empty" = false ] && [ "$MODE" = "MERGE" ]; then
                # Only the roots a merge keeps for its inputs are listed: they
                # stand for the inputs and are not counted as components.
                printf '  %-12s %s\n' "Components:" "0 identified beside the roots of the merged SBOMs"
                log_warn "The merged SBOMs list no software besides their own roots. Read ${LOG_REF}."
            elif [ "$sum_components" -eq 0 ]; then
                printf '  %-12s %s\n' "Components:" "0 identified"
                case ",${sum_complete_reasons}," in
                    *,only-excluded-dependencies,*)
                        log_warn "No software was listed: every dependency the project declares is for development only or is not deployed, and a source scan leaves those out (see Completeness below)." ;;
                    *)
                        log_warn "No software was identified. Check that the scanned folder holds a manifest or lock file for a supported ecosystem, and read ${LOG_REF}." ;;
                esac
            else
                sum_detail=""
                case "$sum_purl_pct" in ''|-|*[!0-9]*) ;; *) sum_detail="purl on ${sum_purl_pct}%" ;; esac
                case "$sum_license_pct" in
                    ''|-|*[!0-9]*) ;;
                    *)
                        # In a merge the licence share also covers the root kept for
                        # each input, which the component count leaves out, and in
                        # a received image or firmware SBOM its scanned artifact.
                        sum_lic_of="${sum_licensed:-0} of ${sum_license_total:-$sum_components}"
                        case "$sum_license_total" in
                            ''|*[!0-9]*) ;;
                            *) if [ "$MODE" = "MERGE" ] && [ "$sum_license_total" -gt "$sum_components" ]; then
                                   sum_roots=$((sum_license_total - sum_components))
                                   if [ "$sum_roots" -eq 1 ]; then sum_lic_of="$sum_lic_of, counting the merged SBOM root"
                                   else sum_lic_of="$sum_lic_of, counting the $sum_roots merged SBOM roots"; fi
                               elif [ "$sum_license_total" -eq $((sum_components + 1)) ]; then
                                   # A received image or firmware SBOM: its scanned artifact.
                                   sum_lic_of="$sum_lic_of, counting the scanned artifact"
                               fi ;;
                        esac
                        sum_detail="${sum_detail:+$sum_detail, }license declared on ${sum_license_pct}% (${sum_lic_of})" ;;
                esac
                printf '  %-12s %s\n' "Components:" "${sum_components} identified${sum_detail:+ ($sum_detail)}"
                if [ -n "$sum_basis" ]; then printf '  %-12s %s\n' "" "counted: ${sum_basis}"; fi
                [ "${sum_licensed:-0}" != "0" ] || log_warn "No component declares a license, so license checks have nothing to work with. Read ${LOG_REF}."
            fi
            # Under --analyze these describe the submitted document's history, not
            # this run, so they are not reported.
            if [ "$MODE" != "ANALYZE" ]; then
                if [ -n "$sum_reduced" ]; then
                    case "$sum_reduced" in
                        disk-space)  sum_why="the scan ran out of disk space" ;;
                        oom)         sum_why="the build ran out of memory" ;;
                        network)     sum_why="a dependency download failed" ;;
                        tls-trust)   sum_why="a package registry's certificate was not trusted" ;;
                        registry-auth) sum_why="the package registry refused the login" ;;
                        npmrc-refused) sum_why="cdxgen refused a setting in the project's .npmrc" ;;
                        cdxgen-crash) sum_why="the dependency analyzer failed" ;;
                        *)           sum_why="the dependency analyzer could not run" ;;
                    esac
                    log_warn "Reduced analysis: ${sum_why}, so only direct dependencies were identified."
                fi
                if [ -n "$sum_empty_manifests" ] && [ "${sum_components:-}" = "0" ]; then
                    case ",${sum_complete_reasons}," in
                        *,lockfile-corrupt,*) log_warn "No components were found, though these declare dependencies: ${sum_empty_manifests}. A lock file is damaged: re-create it with the package manager and scan again." ;;
                        *,resolution-failed,*) log_warn "No components were found, though these declare dependencies: ${sum_empty_manifests}. Resolution failed at: ${sum_failed:-a dependency step} (see ${LOG_REF})." ;;
                        *) log_warn "No components were found, though these declare dependencies: ${sum_empty_manifests}. Commit a lock file, or check ${LOG_REF} for why resolution failed." ;;
                    esac
                fi
                [ -z "$sum_failed" ] || log_warn "Steps that failed: ${sum_failed} (details in ${LOG_REF})"
            fi
            ;;
    esac
    # The verdict the reports state (assess-completeness.sh). Printed only when the
    # result is not complete; --fail-on incomplete-result turns it into an exit code.
    case "$sum_complete" in
        partial|unreliable)
            printf '  %-12s %s\n' "Completeness:" "${sum_complete} (${sum_complete_reasons})"
            while IFS=$'\t' read -r sum_code sum_fix; do
                [ -n "$sum_code" ] || continue
                log_warn "${sum_code}: ${sum_fix}"
            done <<< "$sum_complete_fix"
            # Only for a run that does not gate on its result already.
            if [ "${#FAIL_ON[@]}" -eq 0 ] && [ "$FAIL_ON_CONFORMANCE" != "true" ]; then
                echo "  To fail a CI run on this, add --fail-on incomplete-result (or incomplete-result=unreliable)."
            fi
            ;;
    esac
fi
# Components a firmware, root filesystem or binary scan found without a version.
# Counted from the template the scan wrote: the rows after the header whose
# version is still empty. The template can also be the file this run read
# (filled in by the supplier and left as written), so a filled row is not one.
VERSIONS_TEMPLATE="${SAFE_PROJECT}_${SAFE_VERSION}_component-versions.template.csv"
if [ -f "$OUTPUT_HOST_DIR/$VERSIONS_TEMPLATE" ]; then
    n_versionless=$(tr -d '\r' < "$OUTPUT_HOST_DIR/$VERSIONS_TEMPLATE" | grep -v '^[[:space:]]*#' \
        | grep -v '^name,version$' | grep -c '^[^,].*,[[:space:]]*$' || true)
    if [ "${n_versionless:-0}" -gt 0 ]; then
        log_warn "${n_versionless} component(s) have no version, so nothing can be matched against them."
        echo "  Write each version in ${VERSIONS_TEMPLATE} and run again with --component-versions \"$OUTPUT_HOST_DIR/$VERSIONS_TEMPLATE\"" >&2
    fi
fi
echo "=========================================="

# --fail-on: docker/lib/evaluate-gate.sh wrote one line per condition into
# <prefix>_gate.result (status, condition, detail; tab-separated), so the host
# needs no jq. Every condition is printed, then the exit code is decided: 4 when
# any condition is met, else 5 when any could not be judged from what this scan
# produced (a scan that could not look is not a scan that found nothing). It is
# applied after the conformance gate below, so 2 and 3 take precedence when
# --fail-on-conformance is also given, and the report files are on disk by now.
GATE_EXIT=0
if [ "${#FAIL_ON[@]}" -gt 0 ]; then
    if [ ! -f "$GATE_RESULT_FILE" ]; then
        log_error "--fail-on: this scan produced no result to judge. If the scanner image predates the option, refresh it: docker pull ${RUN_IMAGE:-$POSTPROCESS_IMAGE}"
        GATE_EXIT=5
    else
        gate_lines=0
        while IFS=$'\t' read -r gate_status gate_cond gate_detail; do
            gate_lines=$((gate_lines + 1))
            case "$gate_status" in
                met)      log_error "--fail-on ${gate_cond}: ${gate_detail}"; GATE_EXIT=4 ;;
                ok)       echo "[GATE] ${gate_cond}: ${gate_detail}" ;;
                *)        log_error "--fail-on ${gate_cond} cannot be judged: ${gate_detail:-the result line is not understood}"
                          # An older image does not know a newer condition; say how to get one that does.
                          [ "$gate_detail" != "not a known condition" ] || log_error "--fail-on ${gate_cond}: the scanner image predates this condition, refresh it: docker pull ${RUN_IMAGE:-$POSTPROCESS_IMAGE}"
                          [ "$GATE_EXIT" -eq 4 ] || GATE_EXIT=5 ;;
            esac
        done < "$GATE_RESULT_FILE"
        # One line per condition asked for. Fewer means the judgement was cut off,
        # and an incomplete result is not a pass.
        if [ "$gate_lines" -ne "${#FAIL_ON[@]}" ]; then
            log_error "--fail-on: the result holds ${gate_lines} of ${#FAIL_ON[@]} conditions, so the judgement is incomplete."
            [ "$GATE_EXIT" -eq 4 ] || GATE_EXIT=5
        fi
        [ "$GATE_EXIT" -ne 0 ] || echo "[GATE] every --fail-on condition was judged and none is met."
    fi
fi

# --fail-on-conformance: judged last, after every artifact above is already on
# disk, so a failing report can still be opened and acted on. Reads the bare
# pass/fail sidecar validate-sbom.sh writes next to the JSON report (no jq
# dependency on the host). Distinct from a scan failure (exit 1 elsewhere in
# this script): 2 means the scan succeeded and its own conformance check
# failed, 3 means this run produced no conformance report to judge at all.
if [ "$FAIL_ON_CONFORMANCE" = "true" ]; then
    if [ ! -f "$CONFORMANCE_RESULT_FILE" ]; then
        log_error "--fail-on-conformance: this scan produced no conformance check report to judge."
        exit 3
    fi
    if [ "$(cat "$CONFORMANCE_RESULT_FILE")" = "fail" ]; then
        log_error "Conformance check failed. See ${SAFE_PROJECT}_${SAFE_VERSION}_conformance.md / .html for details."
        exit 2
    fi
fi
[ "$GATE_EXIT" -eq 0 ] || exit "$GATE_EXIT"
