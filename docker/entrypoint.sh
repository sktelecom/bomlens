#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -e
# Settings meant for tests never reach a scan.
for _test_var in $(compgen -e); do
    case "$_test_var" in BOMLENS_TEST_*) unset "$_test_var" ;; esac
done
unset _test_var

# ========================================================
# Post-processing entrypoint (2-stage architecture)
#
# Source-code SBOM generation (CLI) is done by bomlens.sh via cdxgen language
# images. THIS image (post-processor) handles:
#   - UI          : local web UI
#   - SOURCE      : syft dir scan of a source tree (web UI source/zip/git path)
#   - IMAGE/BINARY/ROOTFS : syft scan -> SBOM
#   - FIRMWARE    : unpack firmware -> syft + cve-bin-tool -> SBOM (opt-in image)
#   - MODELFILE   : read one AI model file's own header -> ML-BOM (offline)
#   - AIDECLARE   : an AI model described from the publisher's declaration alone
#   - ANALYZE     : validate + convert a supplier SBOM -> conformance + risk report
#   - MERGE       : combine several CycloneDX SBOMs (layered server delivery)
#   - DIFF        : compare two already-generated AI-model SBOMs (drift report)
#   - REVIEW      : one action of a source match review on a finished scan's files
#   - POSTPROCESS : consume an already-generated SBOM
# then runs the common pipeline: normalize -> notice -> security -> sign.
# ========================================================

SCAN_MODE="${MODE:-POSTPROCESS}"
# How the conformance check ran (the document it read, whether that document is
# a received one, the MODE it was given), so refresh_conformance can run it
# again the same way once later steps have changed what it reports.
CONFORMANCE_INPUT=""
CONFORMANCE_SUPPLIED=false
CONFORMANCE_RUN_MODE=""
# BOMLENS_LIBDIR lets tests/test-engine-contract.sh run this script from a
# checkout against the repository's docker/lib, without building the image.
LIBDIR="${BOMLENS_LIBDIR:-/usr/local/lib/sbom}"
# Any user (a Kubernetes job's runAsUser) with a read-only root: such a user
# has no home of its own, so HOME is / or a folder it cannot write, while the
# tools keep their caches under it (scancode; Trivy's database when no
# trivy-db mount holds one). A home it cannot write becomes a fresh folder in
# the temporary directory, unless something is mounted under it (a cache the
# caller provides, such as ~/.cache/trivy): then HOME stays, and only
# scancode's cache folder, which must be creatable, moves.
if ! { [ -n "${HOME:-}" ] && [ -d "$HOME" ] && [ -w "$HOME" ]; }; then
    if _bomlens_tmp="$(mktemp -d "${TMPDIR:-/tmp}/bomlens-home.XXXXXX" 2>/dev/null)"; then
        if [ -n "${HOME:-}" ] && [ "$HOME" != "/" ] && grep -q " ${HOME%/}/" /proc/mounts 2>/dev/null; then
            export SCANCODE_CACHE="${SCANCODE_CACHE:-$_bomlens_tmp}"
        else
            export HOME="$_bomlens_tmp"
        fi
    else
        echo "[WARN] no writable home folder and no writable ${TMPDIR:-/tmp}: tools that keep a cache (scancode, Trivy) may fail. Mount a writable ${TMPDIR:-/tmp}." >&2
    fi
fi

# The cache folder a host shares between scans (SBOM_TRIVY_CACHE) is meant to
# hold the vulnerability database. Trivy's per-scan layer cache goes to memory
# there: a second scan opening the same cache file at the same time failed with
# "cache may be in use by another process" and left its report incomplete. The
# database is opened read-only, so scans run side by side.
if [ "${TRIVY_CACHE_DIR:-}" = "/trivy-cache" ] && [ -z "${TRIVY_CACHE_BACKEND:-}" ]; then
    export TRIVY_CACHE_BACKEND=memory
fi

# BOMLENS_GUARD_PREPARE_ONLY=1 (the web server, before a SOURCE scan): only
# finish what an earlier, interrupted scan of the folder left, then stop
# (prepare_guard_only). Nothing here touches the results folder or the run's
# records, and no tool needs the extra CA, so the settings that lead there are
# dropped first.
if [ "${BOMLENS_GUARD_PREPARE_ONLY:-}" = 1 ]; then
    unset HOST_OUTPUT_DIR BOMLENS_RUN_INPUT BOMLENS_ARTIFACT_CLEANUP BOMLENS_EVENTS \
        COMPONENT_VERSIONS_FILE BOMLENS_EXTRA_CA_CERTS
fi

# An extra CA bundle (BOMLENS_EXTRA_CA_CERTS, for a proxy that inspects TLS):
# trusted by every tool started from here on, the web server included.
# shellcheck source=docker/lib/extra-ca.sh
. "$LIBDIR/extra-ca.sh"
extra_ca_trust

# --- UI mode: hand off to the web server, no project metadata needed ---
if [ "$SCAN_MODE" = "UI" ]; then
    if [ -n "${BOMLENS_HOST_UI_PORT:-}" ] && [ "$BOMLENS_HOST_UI_PORT" != "${UI_PORT:-8080}" ]; then
        echo "[INFO] Starting BomLens Web UI on port ${BOMLENS_HOST_UI_PORT} of this computer (port ${UI_PORT:-8080} inside the container)..."
    else
        echo "[INFO] Starting BomLens Web UI on port ${UI_PORT:-8080}..."
    fi
    exec python3 /usr/local/lib/sbom-web/server.py
fi

# Result manifest (bomlens-result.json) for a program that runs this image as
# its scan engine: each step is recorded as it runs, and the manifest is written
# on exit, also when the run stops early (a missing PROJECT_NAME included).
# The trap keeps the exit code: er_finish runs with errexit off, and the code
# is passed to exit again. INT and TERM exit with their own codes so the EXIT
# trap sees 130/143 and records the run as cancelled; generate_sbom_cdxgen
# replaces these two while its sibling container runs, then restores them.
# shellcheck source=docker/lib/engine-result.sh
. "$LIBDIR/engine-result.sh"
# shellcheck source=docker/lib/match-decisions.sh
. "$LIBDIR/match-decisions.sh"
[ "${BOMLENS_GUARD_PREPARE_ONLY:-}" = 1 ] || er_init
# Run-scoped files of a Yocto build scan (set further down), removed on every
# way out, a refused declaration included.
YOCTO_FILES_LIST=""
YOCTO_READER_REFS=""
# The source folder's lock (take_source_lock, SOURCE flow), freed on every way
# out. Only a lock that still names this process is removed.
SOURCE_LOCK_DIR=""
SOURCE_LOCK_HELD=0
# The copy of the scan's SBOM the vendored step keeps while it may be changed (removed by the exit trap).
PREFILL_SBOM=""
# The software component count the report heads share (report_bom_facts in
# report-common.sh), kept for this run only and removed by the exit trap below.
BOMLENS_NCOMP_CACHE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bomlens-ncomp.XXXXXX" 2>/dev/null)" || BOMLENS_NCOMP_CACHE_DIR=""
export BOMLENS_NCOMP_CACHE_DIR
entry_exit_trap() {
    local rc=$?
    set +e
    [ -z "${BOMLENS_NCOMP_CACHE_DIR:-}" ] || rm -rf -- "$BOMLENS_NCOMP_CACHE_DIR"
    [ -z "${PREFILL_SBOM:-}" ] || rm -f "$PREFILL_SBOM"
    [ -z "$YOCTO_FILES_LIST" ] || rm -f "$YOCTO_FILES_LIST"
    [ -z "$YOCTO_READER_REFS" ] || rm -f "$YOCTO_READER_REFS"
    if [ "$SOURCE_LOCK_HELD" = 1 ] && [ "$(cat "$SOURCE_LOCK_DIR/pid" 2>/dev/null)" = "$$" ]; then
        rm -rf -- "$SOURCE_LOCK_DIR" 2>/dev/null
    fi
    SOURCE_LOCK_HELD=0
    # er_exit_trap reads the exit code from $?.
    ( exit "$rc" )
    er_exit_trap
}
trap entry_exit_trap EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- DIFF mode: compare two already-generated SBOMs, no project metadata or
# common pipeline needed — it reads two files and writes one report. Kept out
# of the shared PROJECT_NAME/VERSION pipeline below entirely: unlike MERGE (a
# generator that produces a new SBOM under --project/--version), this produces
# no SBOM at all, so there is nothing for normalize/notice/security/sign to do.
if [ "$SCAN_MODE" = "DIFF" ]; then
    if [ -z "$DIFF_OLD" ] || [ -z "$DIFF_NEW" ]; then
        echo "[ERROR] DIFF_OLD and DIFF_NEW are required for DIFF mode." >&2
        exit 1
    fi
    OUT="/host-output/${DIFF_OUT_NAME:-model-diff.json}"
    python3 "$LIBDIR/diff-ai-model.py" "$DIFF_OLD" "$DIFF_NEW" "$OUT"
    exit $?
fi

# --- REVIEW mode: one action of a source match review (apply the decisions
# to the SBOM, the state of every item, the check of a decisions file, or the
# carry of an earlier scan's decisions) on the files of a finished scan, given
# under fixed names in a read-only folder. No project metadata, and before the
# stale-artifact cleanup below, which must not touch the scan's files. See
# match-review.sh.
if [ "$SCAN_MODE" = "REVIEW" ]; then
    # shellcheck source=docker/lib/match-review.sh
    . "$LIBDIR/match-review.sh"
    ARTIFACTS=()
    _review_rc=0
    match_review_run || _review_rc=$?
    exit "$_review_rc"
fi

if [ -z "$PROJECT_NAME" ] || [ -z "$PROJECT_VERSION" ]; then
    echo "[ERROR] PROJECT_NAME and PROJECT_VERSION are required." >&2
    exit 1
fi

SAFE_PROJECT=$(echo "${PROJECT_NAME}" | sed 's/[^a-zA-Z0-9.-]/_/g' | sed 's/__*/_/g' | sed 's/^_//; s/_$//')
SAFE_VERSION=$(echo "${PROJECT_VERSION}" | sed 's/[^a-zA-Z0-9.-]/_/g' | sed 's/__*/_/g' | sed 's/^_//; s/_$//')
# Keep "project_version" within 170 bytes so every file name of the run fits the
# 255-byte limit (the sanitized names are ASCII). Mirrors server.py safe_id_parts.
if [ $(( ${#SAFE_PROJECT} + 1 + ${#SAFE_VERSION} )) -gt 170 ]; then
    SAFE_VERSION=$(printf '%s' "${SAFE_VERSION:0:64}" | sed 's/_*$//')
    SAFE_PROJECT=$(printf '%s' "${SAFE_PROJECT:0:$((169 - ${#SAFE_VERSION}))}" | sed 's/_*$//')
fi
OUTPUT_FILE="${SAFE_PROJECT}_${SAFE_VERSION}_bom.json"
OUT_PREFIX="${SAFE_PROJECT}_${SAFE_VERSION}"

# --- PLAN mode: the execution plan of a source scan (bomlens-plan.json) for a
# program that runs the two stages itself; nothing is scanned here. See
# make-plan.sh.
if [ "$SCAN_MODE" = "PLAN" ]; then
    er_phase plan
    _plan_rc=0
    bash "$LIBDIR/make-plan.sh" "${SOURCE_ROOT:-/src}" "${HOST_OUTPUT_DIR:-.}" "$OUTPUT_FILE" || _plan_rc=$?
    ARTIFACTS=("bomlens-plan.json")
    case "$_plan_rc" in
        0) er_record plan ok "" "" "$ER_PHASE_STARTED"; er_phase_end; exit 0 ;;
        3) _plan_reason="$(jq -r '.reason // empty' "${HOST_OUTPUT_DIR:-.}/bomlens-plan.json" 2>/dev/null)"
           er_record plan skipped "$([ "$_plan_reason" = "android-sdk-image" ] && echo not_installed || echo unavailable)" \
               "$(jq -r '.detail // empty' "${HOST_OUTPUT_DIR:-.}/bomlens-plan.json" 2>/dev/null)" "$ER_PHASE_STARTED"
           # Not a failure: the plan says why there is nothing to run, and
           # the skipped step leaves the run succeeded_degraded.
           er_phase_end; exit 0 ;;
        *) exit "$_plan_rc" ;;
    esac
fi

# --component-versions: read the supplier's file before anything in the output
# folder is removed. The template a scan writes is the file a supplier fills in
# and passes back, so the input can be that very file. It is then neither
# removed by the sweep below nor rewritten by this run: it holds the versions
# the next scan needs as well.
CV_INPUT_IS_TEMPLATE=false
if [ -n "${COMPONENT_VERSIONS_FILE:-}" ] && [ -f "$COMPONENT_VERSIONS_FILE" ]; then
    _cv_copy="$(mktemp)"
    if cp "$COMPONENT_VERSIONS_FILE" "$_cv_copy" 2>/dev/null; then
        if [ -n "$HOST_OUTPUT_DIR" ] && command -v cmp >/dev/null 2>&1 \
           && cmp -s "$_cv_copy" "$HOST_OUTPUT_DIR/${OUT_PREFIX}_component-versions.template.csv"; then
            CV_INPUT_IS_TEMPLATE=true
        fi
        COMPONENT_VERSIONS_FILE="$_cv_copy"
    else
        rm -f "$_cv_copy"
    fi
    unset _cv_copy
fi
# --components and --ai-declare: the same for the components template a
# delivered-filesystem scan writes and the declaration template an AI scan
# writes. Either can be passed back filled in where it was written, and is then
# neither removed by the sweep below nor written over. A new declaration
# template can name a dataset or base model the filled one lacks (the model
# changed since); those are named in a warning below rather than in another
# file, since the person adds them to the file they keep. The components
# template lists the programs no package or declaration accounts for, and
# _components.remaining.cdx.json is where that list goes while a filled-in
# template is kept: when either name is passed back, neither is swept, and the
# new list goes to the other name only when that file is absent or still
# unfilled (see below).
CT_INPUT_IS_TEMPLATE=false; CT_INPUT_IS_REMAINING=false; AD_INPUT_IS_TEMPLATE=false
if [ -n "$HOST_OUTPUT_DIR" ] && command -v cmp >/dev/null 2>&1; then
    for _ct_in in ${DECLARED_COMPONENTS_FILES:-}; do
        [ -f "$_ct_in" ] || continue
        cmp -s "$_ct_in" "$HOST_OUTPUT_DIR/${OUT_PREFIX}_components.template.cdx.json" && CT_INPUT_IS_TEMPLATE=true
        cmp -s "$_ct_in" "$HOST_OUTPUT_DIR/${OUT_PREFIX}_components.remaining.cdx.json" && CT_INPUT_IS_REMAINING=true
    done
    if [ -n "${AI_DECLARATION_FILE:-}" ] && [ -f "$AI_DECLARATION_FILE" ] \
       && cmp -s "$AI_DECLARATION_FILE" "$HOST_OUTPUT_DIR/${OUT_PREFIX}_ai-declaration.template.json"; then
        AD_INPUT_IS_TEMPLATE=true
    fi
    unset _ct_in
fi

# Stale-artifact cleanup. A re-scan of the same project/version reuses this
# folder (mkdir -p, never recreated: bomlens.sh and server.py's
# claim_run_id both do this) and sync_artifacts below only ever copies, never
# deletes, so a suffix this run's own mode/options do not produce would
# otherwise survive from an earlier run here and be mistaken for this run's
# own output: a CLI re-scan's folder listing, and the web UI's results list
# and download-all (both just read whatever is on disk right now) would all
# still show it. Every image (base, firmware, aibom, deep-cve) runs this same
# entrypoint, and the web UI's sibling-container paths and --analyze both
# reach here too, so this one place covers all of them.
#
# Only a file matching THIS run's prefix and a suffix this pipeline is known
# to produce is removed; anything else the user placed in the folder (a
# README, an unrelated file) is left alone. --timestamp / ?timestamp=true
# give each run its own folder, so there is nothing to clean there. Run
# before anything below writes a new artifact, so if this run itself fails
# partway through, what is left in the folder is only what THIS run produced
# so far, never a stale mix with the previous run's leftovers.
#
# The suffix list mirrors scripts/check-artifact-registry-sync.sh's REGISTRY
# exactly (that script cross-checks this array against it); update both when
# a producer script starts writing a new one.
KNOWN_ARTIFACT_SUFFIXES=(
    _bom.json _bom.json.sig _bom.spdx.json _bom.spdx.json.sig
    _bom.spdx-3.0.json _bom.spdx-3.0.json.sig
    _NOTICE.txt _NOTICE.html _NOTICE.pdf
    _security.json _security.md _security.html
    _conformance.json _conformance.md _conformance.html _conformance.result _summary.result
    _risk-report.md _risk-report.html
    _scancode.json _files.json _source.json _input.json
    _yocto_vex.json _security_epss.json _vendored.cdx.json _gate.result
    _ai-profile.json _ai-profile.md _vex.cdx.json
    _bom.spdx3.json _bom.spdx3.json.sig _spdx3-check.json _spdx3-check.md _ai-declaration.template.json
    _modelica.cdx.json _cocoapods.cdx.json _conda.cdx.json _version-catalog.cdx.json
    _security_cvebintool.json _security_grype.json _security_yocto.json
    _security_govulndb.json _security_trivy.json _component-versions.template.csv _components.template.cdx.json
    _components.remaining.cdx.json
    _reachability.cdx.json _bom.refused.json _completeness.json
    _vendored_raw.json _vendored_review.html _vendored_review.ko.html _bom.reviewed.json
    _vendored_review.json _vendored_texts.json _match_applied.json _match_originals.json
    _match_counts.json _match_state.json _match_validation.json _match_carry.json
)
# Only a caller that knows about this cleanup runs it at all. An old
# CLI or server.py (built before this existed) sends neither signal
# below, so its calls fall through to the pre-cleanup behavior (nothing
# removed) instead of this new sweep mistaking ITS stage 1's just-written
# $OUTPUT_FILE for a previous run's leftover -- that mistake is exactly what
# broke a 2-stage CLI SOURCE scan started by an old CLI against a new
# image: BOMLENS_RUN_INPUT (below) only protects one filename, it does not
# gate whether the sweep runs at all, so a caller that never sends it still
# had everything else it just produced swept away.
#
# BOMLENS_RUN_INPUT itself is the signal for the 2-stage CLI SOURCE path (a
# current bomlens.sh always sets it there, see below); every other path
# (single-container CLI modes, the web UI in-process and sibling-container
# paths) has no stage-1 filename to name, so a current caller sends
# BOMLENS_ARTIFACT_CLEANUP=1 instead.
if [ -n "${BOMLENS_RUN_INPUT:-}" ] || [ "${BOMLENS_ARTIFACT_CLEANUP:-}" = "1" ]; then
    # A CLI SOURCE scan writes $OUTPUT_FILE in two containers: stage 1 (cdxgen,
    # on the host) first, this one (POSTPROCESS) second. bomlens.sh removes any
    # leftover from an earlier run at this filename before stage 1 starts, so by
    # the time this runs, that same filename is either absent or is stage 1's own
    # fresh output for THIS run -- never a stale one. Deleting it here anyway
    # would be exactly the bug that pre-deletion exists to prevent, so
    # bomlens.sh names it (BOMLENS_RUN_INPUT) and it is skipped below. Only a
    # plain filename (no path separator, no leading dot) is honored; anything
    # else is ignored rather than trusted, since a malformed value here should
    # degrade to "skip nothing", not to a path escape.
    _run_input=""
    # A licence scan the caller ran first and that finished (0, or 6 with
    # errors on some files) wrote this run's _scancode.json; any other code
    # leaves the file to be removed with the rest.
    _dl_handed_rc=""
    case "${BOMLENS_DEEP_LICENSE_RC:-}" in 0|6) _dl_handed_rc=1 ;; esac
    if [ -n "${BOMLENS_RUN_INPUT:-}" ] && printf '%s' "$BOMLENS_RUN_INPUT" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._-]*$'; then
        _run_input="$BOMLENS_RUN_INPUT"
    fi
    if [ -n "$HOST_OUTPUT_DIR" ] && [ -d "$HOST_OUTPUT_DIR" ]; then
        _cleaned=()
        for _suf in "${KNOWN_ARTIFACT_SUFFIXES[@]}"; do
            _f="$HOST_OUTPUT_DIR/${OUT_PREFIX}${_suf}"
            [ -n "$_run_input" ] && [ "$(basename "$_f")" = "$_run_input" ] && continue
            # Stage 1 also leaves the conda sidecar (build-prep.sh parses
            # environment.yml there and drops cdxgen's python cataloger when it
            # does); it is this run's input too, and bomlens.sh clears an old
            # one before stage 1 for the same reason as the SBOM itself.
            [ -n "$_run_input" ] && [ "$_suf" = "_conda.cdx.json" ] && continue
            # The licence scan ran before this container, in the deep-license
            # image (see the deep-license step below), and finished: its
            # result is this run's, written by the caller after its own
            # cleanup.
            [ -n "$_dl_handed_rc" ] && [ "$_suf" = "_scancode.json" ] && continue
            [ "${CV_INPUT_IS_TEMPLATE:-false}" = true ] && [ "$_suf" = "_component-versions.template.csv" ] && continue
            case "$_suf" in _components.template.cdx.json|_components.remaining.cdx.json)
                { [ "${CT_INPUT_IS_TEMPLATE:-false}" = true ] || [ "${CT_INPUT_IS_REMAINING:-false}" = true ]; } && continue ;;
            esac
            [ "${AD_INPUT_IS_TEMPLATE:-false}" = true ] && [ "$_suf" = "_ai-declaration.template.json" ] && continue
            if [ -f "$_f" ]; then
                rm -f "$_f"
                _cleaned+=("$(basename "$_f")")
            fi
        done
        # the review screen's fetched originals, one file per content hash
        rm -f "$HOST_OUTPUT_DIR/${OUT_PREFIX}"_????????????????????????????????_match_originals.json
        if [ "${#_cleaned[@]}" -gt 0 ]; then
            echo "[INFO] cleaned ${#_cleaned[@]} stale artifact(s) from a previous scan of the same project/version: ${_cleaned[*]}"
        fi
        unset _cleaned _suf _f
    fi
    unset _run_input _dl_handed_rc
fi

# Report language for the human-facing conformance + AI-profile reports. Only
# en (default) or ko; the report generators read REPORT_LANG directly, so export
# a normalized value here for both of them. Anything else falls back to English
# and never aborts the run.
case "${REPORT_LANG:-en}" in ko) REPORT_LANG="ko" ;; *) REPORT_LANG="en" ;; esac
export REPORT_LANG

er_phase generate

# Shared language detection + cdxgen image selection (also used by the CLI).
# shellcheck source=docker/lib/source-detect.sh
. "$LIBDIR/source-detect.sh"
# The scan side of the web UI's build broker (BOMLENS_BUILD_BROKER, off unless
# the web UI sets it to a folder it watches).
# shellcheck source=docker/lib/build-broker.sh
. "$LIBDIR/build-broker.sh"
# shellcheck disable=SC2034  # read by build-broker.sh
BROKER_SEQ_FILE=""
# shellcheck disable=SC2034  # read by build-broker.sh
if [ -n "${BOMLENS_BUILD_BROKER:-}" ]; then
    if [ -d "$BOMLENS_BUILD_BROKER" ] && BROKER_SEQ_FILE=$(mktemp 2>/dev/null); then
        :
    else
        echo "[WARN] BOMLENS_BUILD_BROKER is not a folder ($BOMLENS_BUILD_BROKER); the build broker is off." >&2
        unset BOMLENS_BUILD_BROKER
        BROKER_SEQ_FILE=""
    fi
fi

# self_container_id: THIS container's own id, for --volumes-from. Docker bind-mounts
# /etc/hostname, /etc/hosts and /etc/resolv.conf from /var/lib/docker/containers/<id>/,
# so the full id appears in /proc/self/mountinfo regardless of cgroup version; fall back
# to $HOSTNAME (the short id, unless a launcher set --hostname — ours do not).
self_container_id() {
    local id
    id=$(sed -n 's|.*/containers/\([0-9a-f]\{64\}\)/.*|\1|p' /proc/self/mountinfo 2>/dev/null | head -1)
    [ -n "$id" ] || id="${HOSTNAME:-}"
    echo "$id"
}

# How long a cancel gives the cdxgen sibling (below) to stop gracefully before
# the docker engine's own SIGKILL fallback takes over. server.py sets the same
# value as the env var when it launches this script, so both sides of a cancel
# (this trap, and server.py's own escalation from proc.terminate() to a hard
# kill) share one number.
BOMLENS_CANCEL_GRACE="${BOMLENS_CANCEL_GRACE:-30}"

# The files of the vendored identification stay where they were written and are not in ARTIFACTS, so they
# are handed to the host user here.
handback_vendored_files() {
    local f
    owner_handback_wanted || return 0
    for f in "${OUT_PREFIX}"_vendored*; do
        [ ! -f "$f" ] || [ -L "$f" ] || chown "${HOST_UID}:${HOST_GID}" "$f" 2>/dev/null || true
    done
}

# The vendored identification runs in the background and is waited for, so a cancel (TERM or INT) is acted
# on at once: identify-vendored.sh is told, and ends the lookup container it may have started. A foreground
# child would delay the trap until it finished on its own.
run_vendored_step() {
    local pid rc=0
    VENDORED_DECISIONS_APPLIED_FILE="$MD_MARK" bash "$LIBDIR/identify-vendored.sh" "$@" &
    pid=$!
    trap 'kill -TERM "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; exit 143' TERM
    trap 'kill -TERM "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; exit 130' INT
    wait "$pid" || rc=$?
    trap 'exit 143' TERM
    trap 'exit 130' INT
    return "$rc"
}

# SIBLING_CID: the cdxgen sibling container id while generate_sbom_cdxgen is
# waiting on it, empty otherwise. Read by stop_sibling (below), called from
# the INT/TERM trap generate_sbom_cdxgen sets while it runs.
SIBLING_CID=""
# SIBLING_CIDF / SIBLING_NAME: the cidfile and the --name of that sibling.
# A cancel can arrive before the id was read (the image is still being pulled
# and no container exists yet, or it exists but the 5-second wait for its
# cidfile has passed), so stop_sibling falls back to the cidfile, then to the
# name, and removes the container once it has stopped. The name carries a
# random part, so it never matches another run's container. SIBLING_PIDF holds
# the pid of the `docker run` client: it is ended first, so an image pull still
# in progress stops and no container is created after the cancel.
SIBLING_CIDF=""
SIBLING_NAME=""
SIBLING_PIDF=""
stop_sibling() {
    local target="$SIBLING_CID" _p _try
    if [ -n "$SIBLING_PIDF" ] && [ -s "$SIBLING_PIDF" ]; then
        _p=$(cat "$SIBLING_PIDF" 2>/dev/null)
        [ -z "$_p" ] || kill "$_p" 2>/dev/null || true
    fi
    for _try in 1 2; do
        [ -n "$target" ] || { [ -n "$SIBLING_CIDF" ] && [ -s "$SIBLING_CIDF" ] && target=$(cat "$SIBLING_CIDF" 2>/dev/null); }
        # A container the daemon created just as the client was ended has no
        # cidfile entry; look it up by its name.
        [ -n "$target" ] || [ -z "$SIBLING_NAME" ] \
            || target=$(docker ps -aq --filter "name=^/${SIBLING_NAME}\$" 2>/dev/null | head -n 1)
        [ -z "$target" ] || break
        [ -n "$SIBLING_PIDF" ] || break
        sleep 1
    done
    [ -n "$target" ] || return 0
    docker stop -t "$BOMLENS_CANCEL_GRACE" "$target" >/dev/null 2>&1 || true
    docker rm -f "$target" >/dev/null 2>&1 || true
}

# REACH_TOOLS_DIR: the folder holding the govulncheck copy handed to the
# sibling (--reachability), while it runs. REACHABILITY_NONCE: the nonce that
# sibling was given, read by the reachability step (reachability.sh).
REACH_TOOLS_DIR=""
REACHABILITY_NONCE="${REACHABILITY_NONCE:-}"
remove_reach_tools() {
    [ -n "$REACH_TOOLS_DIR" ] || return 0
    rm -rf -- "$REACH_TOOLS_DIR" 2>/dev/null
    REACH_TOOLS_DIR=""
}
# SIB_RUN_DIR: the sibling's run folder (make_run_dir), while it exists.
SIB_RUN_DIR=""
remove_sib_run_dir() {
    [ -n "$SIB_RUN_DIR" ] || return 0
    rm -rf -- "$SIB_RUN_DIR" 2>/dev/null
    SIB_RUN_DIR=""
}

# Host-persistent guard state: mirrors scripts/bomlens.sh's
# setup_guard_state for the web UI's SOURCE scans. Whoever launched this
# container (bomlens.sh --ui, the desktop app) mounts a host directory at
# GUARD_STATE_DIR. A record is <key>/owner, path and image, written here
# only, and <key>/snap, the snapshot build-prep.sh writes. The sibling gets
# this container's mounts through --volumes-from, but /bomlens-state is
# mounted over there (sibling_state_mounts): the sibling sees only its own run
# folder and its own <key>/snap, never the state folder itself.
#
# Scope: only a stable, repeatedly-scanned host path. SOURCE_ROOT_HOST is
# empty for a ZIP upload or git clone (a fresh temp dir every scan, so there
# is no "next scan of the same tree" to hand a stale record to) — the same
# scope bomlens.sh's CLI path uses.
guard_hash() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum 2>/dev/null | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 2>/dev/null | awk '{print $1}'
    else
        return 1
    fi
}
#   $1 = this container's id (for --volumes-from, sees the same mounts the
#        real sibling would)
#   $2 = build-prep.sh's own content (already read once by the caller)
#   $3 = scanned tree, this container's path
#   $4 = the name the caller is about to give the real sibling container
#   $5 = the cdxgen image the caller is about to run (recorded for cleanup)
GUARD_STATE_DIR="/bomlens-state"
GUARD_ID=""

# write_prep_file: place build-prep.sh's content ($1) in a file the cdxgen
# sibling can run by path, and print that path. build-prep.sh has grown past
# the kernel's single-argument limit (MAX_ARG_STRLEN, 128KiB on Linux --
# Docker Desktop's Linux VM, Colima and GitHub Actions runners all enforce
# it), so injecting it as `sh -c "$prep"` now fails with "argument list too
# long" once the script crosses that line. GUARD_STATE_DIR is a host-
# persistent directory both launch paths (bomlens.sh --ui, the desktop app)
# always mount into this container and carry to the sibling via
# --volumes-from, so a file written here is visible to the sibling at the
# same path -- the same trick --volumes-from already does for the scanned
# tree. Prints nothing when that mount is missing; the callers then skip the
# cleanup or stop the scan with an error (both launch paths always mount it).
# The file starts with mount_check_prelude.
#   $1 = the content, $2 = the run folder (make_run_dir) to write it in.
write_prep_file() {
    [ -n "${2:-}" ] && [ -d "$2" ] || return 1
    local f="$2/prep.sh"
    { mount_check_prelude; printf '%s' "$1"; } > "$f" 2>/dev/null || return 1
    echo "$f"
}

# guard_state_source SELF: the host folder (as the docker engine names it) of
# this container's /bomlens-state mount, or nothing. A name with a comma or a
# double quote is not used: it cannot be given to --mount as it is.
guard_state_source() {
    local s
    s=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/bomlens-state"}}{{.Source}}{{end}}{{end}}' "$1" 2>/dev/null) || return 1
    case "$s" in ''|*,*|*'"'*) return 1 ;; esac
    printf '%s' "$s"
}

# make_run_dir NAME: a new folder for one sibling container under
# $GUARD_STATE_DIR/run, for the files it is handed (build-prep.sh, the
# readers, govulncheck). A folder is named after its container; one a killed
# run left there for over a day goes when no container of that name runs.
make_run_dir() {
    [ -d "$GUARD_STATE_DIR" ] || return 1
    mkdir -p "$GUARD_STATE_DIR/run" 2>/dev/null || return 1
    local old n
    while IFS= read -r old; do
        n=${old##*/}
        case "$n" in bomlens-sib-*|bomlens-guard-*) ;; *) continue ;; esac
        [ -z "$(docker ps -q --filter "name=^${n}\$" 2>/dev/null)" ] || continue
        docker ps -q >/dev/null 2>&1 || continue
        rm -rf -- "$old" 2>/dev/null
    done <<EOF_RUN
$(find "$GUARD_STATE_DIR/run" -mindepth 1 -maxdepth 1 -type d -mmin +1440 2>/dev/null)
EOF_RUN
    rm -rf -- "${GUARD_STATE_DIR:?}/run/$1" 2>/dev/null
    mkdir -m 755 "$GUARD_STATE_DIR/run/$1" 2>/dev/null || return 1
    echo "$GUARD_STATE_DIR/run/$1"
}

# sibling_state_mounts SOURCE NAME [KEY]: the --mount flags that put the run
# folder NAME over /bomlens-state in a sibling, and the record KEY's snap/ at
# /bomlens-state/KEY. A mount named here replaces the one --volumes-from
# brings for the same path. Files in the run folder are at /bomlens-state/<file>
# in the sibling (sibling_path).
sibling_state_mounts() {
    printf '%s\n' --mount "type=bind,source=$1/run/$2,target=/bomlens-state"
    [ -z "${3:-}" ] || printf '%s\n' --mount "type=bind,source=$1/$3/snap,target=/bomlens-state/$3"
}
# sibling_cover_mounts SELF [STATE_SOURCE]: --mount flags for a sibling
# started with --volumes-from SELF. The Docker socket this container has is
# covered with /dev/null: nothing the sibling runs (build-prep.sh, cdxgen and
# the build tools it calls to resolve dependencies) talks to the engine. When
# the state folder (STATE_SOURCE on the host, $GUARD_STATE_DIR here) can also
# be reached inside another folder this container mounts (the scan base /src
# may be a home folder), that place is covered with an empty tmpfs, so the
# state folder is reached only through sibling_state_mounts.
#
# The place is found from the end of STATE_SOURCE (its last name, its last two
# names, ...) under each mount, and is covered only when it is the state folder
# itself (test -ef: same device and inode). That holds whatever the host's
# letter case rules and however the two host paths were spelled (a link, a
# junction, a path left unresolved), and it never covers a folder that only
# looks like the state folder. The real path (pwd -P) is covered, so the
# target has no link in it. Only a place strictly inside the mount it was
# found under is covered: never a whole mount, nor a place outside it that a
# link in the mount leads to.
sibling_cover_mounts() {
    local m_src m_dst m_real left suffix cand c_real covered=" "
    printf '%s\n' --mount "type=bind,source=/dev/null,target=/var/run/docker.sock"
    [ -n "${2:-}" ] && [ -d "$GUARD_STATE_DIR" ] || return 0
    while IFS="$(printf '\t')" read -r m_src m_dst; do
        [ -n "$m_src" ] && [ -n "$m_dst" ] || continue
        case "$m_dst" in "$GUARD_STATE_DIR"|"$GUARD_STATE_DIR"/*|/var/run/docker.sock) continue ;; esac
        case "$m_dst" in *,*) continue ;; esac
        m_dst="${m_dst%/}"
        [ -d "$m_dst" ] || continue
        m_real=$(cd "$m_dst" 2>/dev/null && pwd -P) || continue
        left=$(printf '%s' "${2%/}" | tr '\\' '/')
        suffix=""
        while [ -n "$left" ]; do
            suffix="${left##*/}${suffix:+/$suffix}"
            case "$left" in */*) left="${left%/*}" ;; *) left="" ;; esac
            [ -n "${suffix%%/*}" ] || continue
            cand="$m_dst/$suffix"
            [ -d "$cand" ] && [ "$cand" -ef "$GUARD_STATE_DIR" ] || continue
            c_real=$(cd "$cand" 2>/dev/null && pwd -P) || break
            [ "$c_real" -ef "$GUARD_STATE_DIR" ] || break
            case "$c_real" in *,*) break ;; esac
            # Strictly inside this mount: never the mount itself (covering the
            # scan base would hide it), nor a place a link in it leads to.
            case "$c_real" in "$m_real"/*) ;; *) break ;; esac
            case "$covered" in *" $c_real "*) ;; *)
                printf '%s\n' --mount "type=tmpfs,target=$c_real"; covered="$covered$c_real " ;;
            esac
            break
        done
    done <<EOF_MOUNTS
$(docker inspect -f '{{range .Mounts}}{{.Source}}{{"\t"}}{{.Destination}}{{"\n"}}{{end}}' "$1" 2>/dev/null)
EOF_MOUNTS
}
# sibling_path RUNDIR PATH: where PATH, a file in RUNDIR, is in the sibling.
sibling_path() {
    printf '/bomlens-state%s' "${2#"$1"}"
}

# The folders of the user's that the launchers mount into this container: the
# folder the web UI was started from (/src), the results folder (/host-output,
# often the same host folder) and the added scan targets under /scan-targets.
# A sibling started with --volumes-from would get each of them whole.
SIBLING_SCAN_BASES="/src /host-output${SBOM_OUTPUT_DIR:+ $SBOM_OUTPUT_DIR}"
SIBLING_SCAN_PARENTS="/scan-targets"

# mount_check_prelude: the shell code run first in a sibling given folders of
# the user's (build-prep.sh starts with it, write_prep_file): each path named
# in BOMLENS_MOUNT_CHECK_<n> ("device:inode:mode:path", n from 1 to
# BOMLENS_MOUNT_CHECKS, from sibling_scan_mounts) must be the folder that
# device and inode name, as this container saw it, or the sibling stops; with
# mode "warn" (a shared file system) a mismatch only warns. An image with no
# stat command skips the checks with a warning. The same text as server.py's
# _MOUNT_CHECK_SH.
mount_check_prelude() {
    cat <<'EOF_MOUNT_CHECK'
case "${BOMLENS_MOUNT_CHECKS:-0}" in ''|*[!0-9]*) BOMLENS_MOUNT_CHECKS=0 ;; esac; if [ "${BOMLENS_MOUNT_CHECKS:-0}" -gt 0 ] && ! command -v stat >/dev/null 2>&1; then echo "[WARN] this image has no stat command, so the folders given to this container are not checked." >&2; BOMLENS_MOUNT_CHECKS=0; fi; _bmc_i=1; while [ "$_bmc_i" -le "${BOMLENS_MOUNT_CHECKS:-0}" ]; do eval "_bmc_c=\${BOMLENS_MOUNT_CHECK_$_bmc_i-}"; _bmc_w=${_bmc_c%%:*}; _bmc_c=${_bmc_c#*:}; _bmc_w=$_bmc_w:${_bmc_c%%:*}; _bmc_c=${_bmc_c#*:}; _bmc_m=${_bmc_c%%:*}; _bmc_p=${_bmc_c#*:}; _bmc_g=$(stat -L -c %d:%i -- "$_bmc_p" 2>/dev/null) || _bmc_g=; if [ -z "$_bmc_p" ] || [ "$_bmc_g" != "$_bmc_w" ]; then if [ "$_bmc_m" = warn ] && [ -n "$_bmc_p" ]; then echo "[WARN] $_bmc_p could not be confirmed as the folder the scan was set up with (its file system may not keep file numbers), so the scan goes on." >&2; else echo "[ERROR] $_bmc_p in this container is not the folder the scan was set up with, so the container stops. Start the scan again. If the folder was moved or replaced on the host, restart the web UI first." >&2; exit 1; fi; fi; unset "BOMLENS_MOUNT_CHECK_$_bmc_i"; _bmc_i=$((_bmc_i + 1)); done; unset BOMLENS_MOUNT_CHECKS _bmc_i _bmc_c _bmc_w _bmc_m _bmc_p _bmc_g
EOF_MOUNT_CHECK
}

# mount_check_mode PATH MOUNTINFO: "warn" when PATH is on a file system that
# may not keep inode numbers the same for a folder seen through two mounts
# (FUSE, 9p, virtiofs, Docker Desktop's file sharing, network file systems;
# the longest mount point in MOUNTINFO holding it), else "strict". The same
# list as server.py's _SHARED_FS.
mount_check_mode() {
    local fs
    fs=$(awk -v p="$1" '{
            mp = $5; gsub(/\\040/, " ", mp); t = ""
            for (i = 7; i <= NF; i++) if ($i == "-") { t = $(i + 1); break }
            if ((mp == "/" || p == mp || index(p, mp "/") == 1) && length(mp) >= bl) { bl = length(mp); best = t }
        } END { print best }' "$2" 2>/dev/null)
    case "$fs" in
        fuse|fuse.*|fuseblk|vfat|msdos|exfat|9p|virtiofs|fakeowner|grpcfuse|osxfs|drvfs|vboxsf|prl_fs|nfs|nfs4|cifs|smb3|smbfs|sshfs|ceph|glusterfs|afs|lustre|gpfs)
            echo warn ;;
        *) echo strict ;;
    esac
}

# sibling_scan_mounts SELF PATH...: --mount flags, one per line, for a sibling
# started with --volumes-from SELF that leave it only PATH... (the scanned
# folder and the scan's own result folder) of the folders listed above. Each
# such mount of this container (a bind mount or a volume), and each mount
# inside one, is covered with an empty tmpfs, and each PATH inside it is bound
# back at the same container path from the host folder the engine names for
# that mount (docker inspect, as guard_state_source), read-only when the
# mount is, with its bind propagation and recursion (bind-recursive). A mount
# that is itself one of the PATHs (the
# whole start folder scanned), or lies inside one, is left as it is. This
# container may itself have been given only such paths (a sibling the web UI
# started for a deep CVE scan): they are mounts inside the folders above, and
# each is then left as it is.
#
# A PATH is taken as written (absolute, with no . or .. part) and must have no
# link in it below the mount that holds it: its real place (pwd -P) is that
# mount's real path joined with the rest of PATH. A PATH that holds a link
# there, that leads into one of these mounts from outside them, or that lies
# in part of a volume (which cannot be bound back alone) fails. The function
# also fails when the mounts cannot be read, or a path holds a double quote or
# a line break. The caller then does not start the sibling, rather than start
# it with the whole folder. Each path is one quoted field of the --mount list,
# so a comma in it is kept.
#
# For each bind-mounted folder of these the sibling gets (a PATH bound back or
# a mount left as it is), the device and inode this container sees there go
# into -e BOMLENS_MOUNT_CHECK_<n> flags for mount_check_prelude, with the
# mode mount_check_mode gives for it. When a mount
# was made with an SELinux private label (Z), the sibling runs at this
# container's SELinux level (--security-opt), so it can read what this
# container can.
sibling_scan_mounts() {
    local self="$1"; shift
    local nl=$'\n' tab=$'\t' inspect line tabs m_type m_src m_dst m_mode m_prop m_rw m_real m_id
    local p p_real p_id i j best d r rel ro prop out="" n=0 checks="" nchecks=0 private="" level recs rec
    local mi=/proc/self/mountinfo
    local -a b_type=() b_src=() b_dst=() b_real=() b_id=() b_rw=() b_prop=() b_rec=() b_whole=() b_binds=()
    inspect=$(docker inspect -f '{{range .Mounts}}{{.Type}}{{"\t"}}{{.Source}}{{"\t"}}{{.Destination}}{{"\t"}}{{.Mode}}{{"\t"}}{{.Propagation}}{{"\t"}}{{.RW}}{{"\n"}}{{end}}' "$self" 2>/dev/null) || return 1
    # How each bind mount treats the mounts below its folder, as --mount's
    # bind-recursive names it: disabled (left out), or for a read-only bind
    # writable (left writable) or readonly (made read-only by force).
    recs=$(docker inspect -f '{{json .HostConfig.Mounts}}' "$self" 2>/dev/null \
        | jq -r '.[]? | select(.Type == "bind") | (.BindOptions // {}) as $b
                 | (if $b.NonRecursive == true then "disabled" elif $b.ReadOnlyForceRecursive == true then "readonly"
                    elif $b.ReadOnlyNonRecursive == true then "writable" else empty end) as $r
                 | "\($r)\t\(.Target)"' 2>/dev/null)
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        # Six fields. A line with another number of tabs, or with a value
        # that is not true or false at the end, comes from a tab or a line
        # break in a path: nothing of the list is trusted then.
        tabs="${line//[!$tab]/}"
        [ "${#tabs}" -eq 5 ] || return 1
        m_type="${line%%"$tab"*}"; line="${line#*"$tab"}"
        m_src="${line%%"$tab"*}"; line="${line#*"$tab"}"
        m_dst="${line%%"$tab"*}"; line="${line#*"$tab"}"
        m_mode="${line%%"$tab"*}"; line="${line#*"$tab"}"
        m_prop="${line%%"$tab"*}"; m_rw="${line#*"$tab"}"
        case "$m_rw" in true|false) ;; *) return 1 ;; esac
        case ",$m_mode," in *,Z,*) private=1 ;; esac
        [ -n "$m_dst" ] || continue
        [ "$m_dst" = / ] || m_dst="${m_dst%/}"
        case " $SIBLING_SCAN_BASES " in
            *" $m_dst "*) ;;
            *) case "$m_dst" in
                   "$SIBLING_SCAN_PARENTS"/*) ;;
                   *) for d in $SIBLING_SCAN_BASES; do
                          case "$m_dst" in "$d"/*) break ;; esac
                          d=""
                      done
                      [ -n "$d" ] || continue ;;
               esac ;;
        esac
        [ -d "$m_dst" ] || continue
        case "$m_dst" in *'"'*) return 1 ;; esac
        m_id=$(cd "$m_dst" 2>/dev/null && pwd -P && stat -L -c %d:%i .) || return 1
        m_real="${m_id%"$nl"*}"
        case "$m_prop" in shared|slave|private|rshared|rslave) ;; *) m_prop="" ;; esac
        rec=""
        while IFS="$tab" read -r r d; do
            [ -n "$d" ] && [ "${d%/}" = "$m_dst" ] && rec="$r"
        done <<EOF_SCAN_RECS
$recs
EOF_SCAN_RECS
        b_type[n]="$m_type"; b_src[n]="$m_src"; b_dst[n]="$m_dst"; b_real[n]="$m_real"; b_id[n]="${m_id##*"$nl"}"
        b_rw[n]="$m_rw"; b_prop[n]="$m_prop"; b_rec[n]="$rec"; b_whole[n]=""; b_binds[n]=""
        n=$((n + 1))
    done <<EOF_SCAN_MOUNTS
$inspect
EOF_SCAN_MOUNTS
    for p in "$@"; do
        [ -n "$p" ] || continue
        case "$p" in /*) ;; *) return 1 ;; esac
        case "$p" in *"$nl"*|*'"'*) return 1 ;; esac
        [ "$p" = / ] || p="${p%/}"
        case "$p/" in */./*|*/../*|*//*) return 1 ;; esac
        # The mount that holds PATH as written (the longest match).
        best=-1
        for ((i = 0; i < n; i++)); do
            d="${b_dst[i]}"
            case "$p" in "$d"|"$d"/*) ;; *) continue ;; esac
            if [ "$best" -lt 0 ] || [ "${#d}" -gt "${#b_dst[best]}" ]; then best=$i; fi
        done
        # Its real place and the folder there, read in one go from inside it.
        p_id=$(cd "$p" 2>/dev/null && pwd -P && stat -L -c %d:%i .) || return 1
        p_real="${p_id%"$nl"*}"; p_id="${p_id##*"$nl"}"
        if [ "$best" -lt 0 ]; then
            # Outside these mounts as written: it must not lead into one.
            for ((i = 0; i < n; i++)); do
                r="${b_real[i]}"
                case "$p_real" in "$r"|"$r"/*) return 1 ;; esac
            done
            continue
        fi
        d="${b_dst[best]}"; r="${b_real[best]}"
        # A mount inside PATH is part of it, as this container sees it.
        for ((j = 0; j < n; j++)); do
            case "${b_dst[j]}" in "$p"/*) b_whole[j]=1 ;; esac
        done
        if [ "$p" = "$d" ]; then
            [ "$p_real" = "$r" ] || return 1
            b_whole[best]=1
            continue
        fi
        rel="${p#"$d"/}"
        [ "$p_real" = "${r%/}/$rel" ] || return 1
        [ "${b_type[best]}" = bind ] || return 1
        case "${b_src[best]}" in ''|*'"'*) return 1 ;; esac
        ro=""; [ "${b_rw[best]}" = true ] || ro=",readonly"
        prop="${b_prop[best]:+,bind-propagation=${b_prop[best]}}"
        case "${b_rec[best]}:$ro" in
            disabled:*) prop="$prop,bind-recursive=disabled" ;;
            readonly:,readonly) prop=",bind-propagation=rprivate,bind-recursive=readonly" ;;
            writable:,readonly) prop="$prop,bind-recursive=writable" ;;
        esac
        line="type=bind,\"source=${b_src[best]%/}/$rel\",\"target=$p\"$ro$prop"
        case "$nl${b_binds[best]}" in *"$nl$line$nl"*) ;; *)
            b_binds[best]="${b_binds[best]}$line$nl"
            nchecks=$((nchecks + 1)); checks="$checks-e${nl}BOMLENS_MOUNT_CHECK_$nchecks=$p_id:$(mount_check_mode "$p" "$mi"):$p$nl" ;;
        esac
    done
    for ((i = 0; i < n; i++)); do
        if [ -n "${b_whole[i]}" ]; then
            if [ "${b_type[i]}" = bind ]; then
                nchecks=$((nchecks + 1)); checks="$checks-e${nl}BOMLENS_MOUNT_CHECK_$nchecks=${b_id[i]}:$(mount_check_mode "${b_dst[i]}" "$mi"):${b_dst[i]}$nl"
            fi
            continue
        fi
        out="$out--mount${nl}type=tmpfs,\"target=${b_dst[i]}\"$nl"
        while IFS= read -r line; do
            [ -z "$line" ] || out="$out--mount$nl$line$nl"
        done <<EOF_SCAN_BINDS
${b_binds[i]}
EOF_SCAN_BINDS
    done
    [ "$nchecks" -eq 0 ] || out="$out-e${nl}BOMLENS_MOUNT_CHECKS=$nchecks$nl$checks"
    # A mount made with a private SELinux label (Z) carries this container's
    # MCS categories, so a sibling at a level of its own could not read it
    # (and --volumes-from would relabel it away from this container): the
    # sibling runs at this container's level.
    if [ -n "$private" ]; then
        level=$(docker inspect -f '{{.ProcessLabel}}' "$self" 2>/dev/null)
        level="${level#*:*:*:}"
        if [[ "$level" =~ ^s[0-9]+(-s[0-9]+)?(:c[0-9]+([.,]c[0-9]+)*)?$ ]]; then
            out="$out--security-opt${nl}label=level:$level$nl"
        fi
    fi
    printf '%s' "$out"
}
# setup_guard_state SELF PREP SRC NEXT_OWNER NEXT_IMAGE STATE_SOURCE: finish
# what an earlier, interrupted scan of this folder left (restore_guard_leftovers)
# and write this run's record. The web server does the first part itself
# before the scan starts, with this script in BOMLENS_GUARD_PREPARE_ONLY mode
# (prepare_guard_only), and says how it ended in BOMLENS_GUARD_PREPARED: done
# (nothing left, or put back) writes the record without looking again; left
# (the leftovers stay, for the reason already printed) writes none.
setup_guard_state() {
    local next_owner="$4" next_image="$5" state_src="${6:-}"
    [ -n "${SOURCE_ROOT_HOST:-}" ] || return 0
    [ -d "$GUARD_STATE_DIR" ] || return 0
    [ -n "$state_src" ] || return 0
    local key read_key
    key=$(source_lock_key "$SOURCE_ROOT_HOST") || return 0
    [ -n "$key" ] || return 0
    case "${BOMLENS_GUARD_PREPARED:-}" in
        done) ;;
        left) return 0 ;;
        *)
            for read_key in $(guard_record_restore_keys "$SOURCE_ROOT_HOST"); do
                restore_guard_leftovers "$1" "$2" "$3" "$state_src" "$read_key" || return 0
                # An older record (its key from the path as written) is not
                # needed once put back: this run's record has the new key.
                if [ "$read_key" != "$key" ] && [ ! -f "$GUARD_STATE_DIR/$read_key/snap/files.before" ]; then
                    rm -rf -- "${GUARD_STATE_DIR:?}/$read_key"
                fi
            done ;;
    esac
    mkdir -p "$GUARD_STATE_DIR/$key/snap" 2>/dev/null || return 0
    printf '%s\n' "$next_owner" > "$GUARD_STATE_DIR/$key/owner" 2>/dev/null || return 0
    printf '%s\n' "$SOURCE_ROOT_HOST" > "$GUARD_STATE_DIR/$key/path" 2>/dev/null || return 0
    printf '%s\n' "$next_image" > "$GUARD_STATE_DIR/$key/image" 2>/dev/null || return 0
    GUARD_ID="$key"
}

# guard_record_restore_keys HOST: the keys of the folder's leftover-cleanup
# records to finish, one per line, in order. A record's key is source_lock_key
# of the folder's host path, so the command line and the web UI find one
# record for one folder. A record an older version wrote (or an older
# command line still writes) has the SHA-256 of the path as written. When
# both are there, the one with the newer snapshot (snap/files.before) comes
# first: it saved the files as the earlier, interrupted scan left them, so
# putting it back first and then the older one leaves the tree as it was
# before both. The same function is in scripts/bomlens.sh; keep the two in
# step.
guard_record_restore_keys() {
    local new old
    new=$(source_lock_key "$1") || return 1
    [ -n "$new" ] || return 1
    old=$(printf '%s' "$1" | guard_hash) || old=""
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
    ids=$(docker ps -aq --filter "label=bomlens.guard=$1" --filter status=created 2>/dev/null) || return 0
    # shellcheck disable=SC2086  # one id per word
    [ -z "$ids" ] || docker rm -f $ids >/dev/null 2>&1 || true
}

# restore_guard_leftovers SELF PREP SRC STATE_SOURCE KEY: when the record KEY
# names an earlier scan of this folder, wait for its container if it still
# runs, then put back what it left with a cleanup container. Returns 1 when
# the leftovers stay (the reason is printed): this run then writes no record.
restore_guard_leftovers() {
    local self="$1" prep="$2" src="$3" state_src="$4" key="$5"
    local owner_file owner ps_out ps_rc recorded_path recorded_image cleanup_image self_image
    owner_file="$GUARD_STATE_DIR/$key/owner"
    if [ -L "$GUARD_STATE_DIR/$key" ] || [ -L "$owner_file" ] || [ -L "$GUARD_STATE_DIR/$key/path" ] \
       || [ -L "$GUARD_STATE_DIR/$key/image" ] || [ -L "$GUARD_STATE_DIR/$key/snap" ]; then
        echo "[WARN] found a leftover-cleanup record for this folder that this tool did not write; leaving it in place." >&2
        return 1
    fi
    if [ -f "$owner_file" ]; then
        owner=$(cat "$owner_file" 2>/dev/null)
        recorded_path=$(cat "$GUARD_STATE_DIR/$key/path" 2>/dev/null)
        # The command line and the web UI may write one folder's path in
        # different forms (a trailing slash, backslashes, a drive letter's case).
        if [ "$recorded_path" != "$SOURCE_ROOT_HOST" ] && [ -n "$recorded_path" ] \
           && [ "$(source_lock_key "$recorded_path")" = "$(source_lock_key "$SOURCE_ROOT_HOST")" ]; then
            recorded_path="$SOURCE_ROOT_HOST"
        fi
        if [ -z "$owner" ] || [ "$recorded_path" != "$SOURCE_ROOT_HOST" ] || ! command -v docker >/dev/null 2>&1; then
            echo "[WARN] found a leftover-cleanup record for this folder that does not match it (or cannot be confirmed); leaving it in place." >&2
            return 1
        fi
        ps_out=$(docker ps --filter "name=^${owner}\$" --format '{{.Names}}' 2>/dev/null)
        ps_rc=$?
        if [ "$ps_rc" -ne 0 ]; then
            echo "[WARN] could not confirm whether a previous scan of this folder ($owner) is still running; leaving its leftovers in place this time." >&2
            return 1
        fi
        if [ -n "$ps_out" ]; then
            # This scan holds the folder's lock (take_source_lock), so no other
            # scan of it is running: this is a container an earlier scan left
            # running when it was stopped outright. It still changes the
            # folder, so wait for it; when it ends it puts the folder back
            # itself. The same as scripts/bomlens.sh.
            echo "[INFO] Another scan container is still working in this folder ($owner), one an earlier scan left running when it was stopped. This scan waits for it to end. To end it now: docker stop $owner"
            while [ -n "$ps_out" ]; do
                sleep 2
                ps_out=$(docker ps --filter "name=^${owner}\$" --format '{{.Names}}' 2>/dev/null) || {
                    echo "[WARN] could not confirm whether the earlier scan container ($owner) is still running; leaving its leftovers in place this time. Scan again once it has ended (docker ps)." >&2
                    return 1
                }
            done
            # It finished on its own and removed its record: nothing to clean up.
            [ -f "$owner_file" ] || owner=""
        fi
        if [ -n "$owner" ]; then
            recorded_image=$(cat "$GUARD_STATE_DIR/$key/image" 2>/dev/null)
            cleanup_image=""
            if [ -n "$recorded_image" ] && docker image inspect "$recorded_image" >/dev/null 2>&1; then
                cleanup_image="$recorded_image"
            else
                self_image=$(docker inspect -f '{{.Config.Image}}' "$self" 2>/dev/null)
                if [ -n "$self_image" ] && docker image inspect "$self_image" >/dev/null 2>&1; then
                    cleanup_image="$self_image"
                fi
            fi
            if [ -z "$cleanup_image" ]; then
                echo "[WARN] no locally available image to clean up a previous interrupted scan's leftovers with; leaving them in place." >&2
                return 1
            fi
            echo "[INFO] cleaning up build artifacts a previous, interrupted scan of this folder left behind..."
            local cleanup_name="bomlens-guard-$$-${RANDOM}${RANDOM}" cleanup_dir="" cleanup_prep_file=""
            local cleanup_mounts=() cleanup_scan=""
            if ! cleanup_scan=$(sibling_scan_mounts "$self" "$src"); then
                echo "[WARN] could not limit the cleanup container to the scanned folder; leaving a previous interrupted scan's leftovers in place." >&2
                return 1
            fi
            mkdir -p "$GUARD_STATE_DIR/$key/snap" 2>/dev/null \
                && cleanup_dir=$(make_run_dir "$cleanup_name") \
                && cleanup_prep_file=$(write_prep_file "$prep" "$cleanup_dir")
            if [ -n "$cleanup_prep_file" ]; then
                mapfile -t cleanup_mounts < <(sibling_cover_mounts "$self" "$state_src"; sibling_state_mounts "$state_src" "$cleanup_name" "$key"
                                              [ -z "$cleanup_scan" ] || printf '%s\n' "$cleanup_scan")
                # The record names the cleanup container while it runs: a
                # scan started meanwhile (this one stopped outright) waits
                # for it as for any container working in the folder.
                if ! printf '%s\n' "$cleanup_name" > "$owner_file" 2>/dev/null; then
                    rm -rf -- "$cleanup_dir"
                    echo "[WARN] could not write the leftover-cleanup record under $GUARD_STATE_DIR; leaving a previous interrupted scan's leftovers in place." >&2
                    return 1
                fi
                # One an earlier cleanup created and never started (the engine
                # stopped, a kill between create and start) stays Created:
                # it is removed first, by its label (which no cancel sweep
                # matches, so a restore that runs is never cut short).
                guard_remove_created "$key"
                docker run --rm -u 0:0 --name "$cleanup_name" --label "bomlens.guard=$key" \
                    --volumes-from "$self" \
                    "${cleanup_mounts[@]}" \
                    -e BOMLENS_GUARD_RESTORE_ONLY=1 -e "BOMLENS_GUARD_ID=$key" \
                    --entrypoint sh "$cleanup_image" \
                    "$(sibling_path "$cleanup_dir" "$cleanup_prep_file")" "$src" >/dev/null 2>&1 || true
                rm -rf -- "$cleanup_dir"
                # A finished cleanup removes the snapshot. One still there did
                # not finish: the record stays for the next scan, and this run
                # writes none (it would take the snapshot's place).
                if [ -f "$GUARD_STATE_DIR/$key/snap/files.before" ]; then
                    echo "[WARN] the cleanup of what a previous, interrupted scan of this folder left did not finish; leaving the rest in place for the next scan." >&2
                    return 1
                fi
            else
                [ -z "$cleanup_dir" ] || rm -rf -- "$cleanup_dir"
                echo "[WARN] could not write the cleanup script under $GUARD_STATE_DIR; leaving a previous interrupted scan's leftovers in place." >&2
            fi
        fi
    fi
    return 0
}

# prepare_guard_only SRC: the BOMLENS_GUARD_PREPARE_ONLY run. Finishes what an
# earlier scan of the folder left (restore_guard_leftovers) and prints
# "BOMLENS-GUARD-PREPARED done" (nothing left, or put back, and the record
# removed) or "... left" (the
# leftovers stay, for the reason printed before it). Prints no such line when
# it cannot look (no record to find, no docker command, no container id, no
# guard-state mount): the scan then looks itself, as it did before.
prepare_guard_only() {
    local src="$1" self state_src key keys prep
    [ -n "${SOURCE_ROOT_HOST:-}" ] && [ -d "$GUARD_STATE_DIR" ] && [ -d "$src" ] || return 0
    command -v docker >/dev/null 2>&1 || return 0
    self=$(self_container_id)
    [ -n "$self" ] || return 0
    state_src=$(guard_state_source "$self") || return 0
    [ -n "$state_src" ] || return 0
    keys=$(guard_record_restore_keys "$SOURCE_ROOT_HOST") || return 0
    [ -n "$keys" ] || return 0
    prep=$(cat "$LIBDIR/build-prep.sh") || return 0
    for key in $keys; do
        if ! restore_guard_leftovers "$self" "$prep" "$src" "$state_src" "$key"; then
            echo "BOMLENS-GUARD-PREPARED left"
            return 0
        fi
        # A record whose snapshot was put back is not needed any more: the
        # scan may not start a build container (a lock file read as it is)
        # and so write a record of its own over it. One whose snapshot is
        # still there (the cleanup did not finish) stays for the next scan.
        [ -f "$GUARD_STATE_DIR/$key/snap/files.before" ] || rm -rf -- "${GUARD_STATE_DIR:?}/$key"
    done
    echo "BOMLENS-GUARD-PREPARED done"
}

# drop_unused_guard_state OWNER: after the cdxgen sibling has exited, remove
# this run's record when its snap/ holds no snapshot: build-prep.sh never took
# one (the sibling did not start, or stopped before build-prep.sh ran), or it
# finished and emptied the folder. One stopped after the snapshot keeps it
# for the next scan to finish. The same as scripts/bomlens.sh.
drop_unused_guard_state() {
    [ -n "$GUARD_ID" ] || return 0
    local d="$GUARD_STATE_DIR/$GUARD_ID"
    if [ -d "$d" ] && [ ! -f "$d/snap/files.before" ] \
       && [ "$(cat "$d/owner" 2>/dev/null)" = "$1" ]; then
        rm -rf -- "$d"
    fi
    GUARD_ID=""
}

# One scan at a time per source folder, the lock scripts/bomlens.sh takes for
# its own source scans (take_source_lock there), in the same place and format:
# $GUARD_STATE_DIR/<key>.lock with the files pid and origin. A web UI scan
# writes "container <this container's id>" as its origin; a command-line scan
# writes "cli". A second scan of the same folder, from either one, waits until
# the first has finished, so neither one records or reads the other's working
# files (a Cargo.lock the first one generated is not taken as the user's own).
# Scope: a scan with SOURCE_ROOT_HOST, the same as setup_guard_state.
#
# source_lock_key PATH: the key of a folder's lock, from its host path. The
# path is put in one form first, so the command line and the web UI find the
# same lock for the same folder: backslashes become slashes, a Windows drive
# path (C:/Users/...) is lower-cased (names are not case-sensitive there), and
# a trailing slash is dropped. The same function is in scripts/bomlens.sh;
# keep the two in step.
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
# source_lock_holder_gone PID ORIGIN: true when the scan that holds the lock is
# known to have ended. Unconfirmed counts as running. A process of another user
# answers kill -0 with "not permitted", so /proc is asked as well.
source_lock_holder_gone() {
    local pid="$1" origin="$2" id ps_out rc
    case "$origin" in
        container\ *)
            id="${origin#container }"
            [ -n "$id" ] || return 1
            case "$SELF_CONTAINER_ID:$id" in
                "$id"*|*:"$SELF_CONTAINER_ID"*)
                    # Another scan in this same container (the web UI runs
                    # one entrypoint per scan).
                    [ "$pid" = "$$" ] && return 0
                    kill -0 "$pid" 2>/dev/null && return 1
                    [ ! -d "/proc/$pid" ]
                    return ;;
            esac
            command -v docker >/dev/null 2>&1 || return 1
            ps_out=$(docker ps -q --no-trunc --filter "id=$id" 2>/dev/null) || return 1
            [ -n "$ps_out" ] || return 0
            # The container runs; the scan in it may have been stopped
            # outright while the container stayed up (the web UI's own one).
            rc=0
            docker exec "$id" sh -c 'kill -0 "$1" 2>/dev/null || [ -d "/proc/$1" ]' _ "$pid" >/dev/null 2>&1 || rc=$?
            [ "$rc" = 1 ] ;;
        *)
            # A command-line scan on the computer: its process cannot be seen
            # from this container. The next command-line scan of the folder
            # takes over a lock its scan left behind.
            return 1 ;;
    esac
}
# take_source_lock: wait for and take the lock of the folder SOURCE_ROOT_HOST
# names. Returns without a lock when there is no guard-state mount or no
# SOURCE_ROOT_HOST (the scan then runs as before). The web server takes the
# lock of the user's folder itself, before it copies the folder, and names it
# in BOMLENS_SOURCE_LOCK_HELD: this scan then already holds its folder's lock
# and does not wait on it (the server frees it when the scan has ended).
SELF_CONTAINER_ID=""
take_source_lock() {
    [[ "${BOMLENS_SOURCE_LOCK_HELD:-}" =~ ^[0-9a-f]{64}$ ]] && return 0
    [ -n "${SOURCE_ROOT_HOST:-}" ] || return 0
    [ -d "$GUARD_STATE_DIR" ] || return 0
    local key pid origin who said=0 empty_polls=0
    SELF_CONTAINER_ID=$(self_container_id)
    case "$SELF_CONTAINER_ID" in
        ""|*[!0-9a-f]*|?|??|???|????|?????|??????|???????|????????|?????????|??????????|???????????)
            # Not a container id another scan could look up.
            echo "[WARN] could not read this container's id, so this scan does not wait for another scan of the same folder; start one scan of a folder at a time." >&2
            return 0 ;;
    esac
    key=$(source_lock_key "$SOURCE_ROOT_HOST") || return 0
    [ -n "$key" ] || return 0
    SOURCE_LOCK_DIR="$GUARD_STATE_DIR/$key.lock"
    while :; do
        if mkdir "$SOURCE_LOCK_DIR" 2>/dev/null; then
            echo "$$" > "$SOURCE_LOCK_DIR/pid" 2>/dev/null || true
            echo "container $SELF_CONTAINER_ID" > "$SOURCE_LOCK_DIR/origin" 2>/dev/null || true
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
                *) who="a command-line scan, process $pid on this computer" ;;
            esac
            echo "[INFO] Another scan of this folder is running ($who); this scan waits for it to finish, so that neither one sees the other's build files. Cancel this scan to stop waiting."
            case "$origin" in
                container\ *) ;;
                *) echo "[INFO]   If no command-line scan of this folder is running, one that was stopped outright left its lock: the next command-line scan of the folder clears it, or remove $key.lock from the BomLens guard state folder (bomlens/scan-guard)." ;;
            esac
            said=1
        fi
        sleep 1
    done
}

# Manifest-only syft read of a source tree (the fallback when cdxgen cannot run
# or fails). syft's stderr is kept: it used to be discarded, so a failure said
# only "syft source scan failed" with nothing to act on. On failure the last
# lines of syft's own message are printed; on success it stays quiet.
#   $1 = tree  $2 = output file  $3.. = syft --exclude flags
syft_source_scan() {
    local _ss_dir="$1" _ss_out="$2" _ss_err _ss_rc
    shift 2
    _ss_err=$(mktemp 2>/dev/null) || _ss_err=/dev/null
    syft "dir:$_ss_dir" "$@" -o "cyclonedx-json@$CDX_SPEC_VERSION" > "$_ss_out" 2>"$_ss_err"
    _ss_rc=$?
    if [ "$_ss_rc" -ne 0 ] && [ -s "$_ss_err" ]; then
        echo "[WARN] syft exited with code $_ss_rc; its last messages:" >&2
        tail -8 "$_ss_err" | sed 's/^/[syft]   /' >&2
    fi
    if [ "$_ss_err" != /dev/null ]; then rm -f "$_ss_err"; fi
    return "$_ss_rc"
}

# generate_sbom_cdxgen: run a cdxgen language image as a SIBLING container (via the
# mounted host Docker socket) so a web-UI source scan resolves transitive deps,
# matching the CLI. The sibling reaches the scanned tree by inheriting THIS container's
# mounts (--volumes-from), NOT by a host path. Passing a host path was the Windows UI
# defect: SOURCE_ROOT_HOST is a drive path (C:/…) there, and the in-container Linux
# docker CLI cannot consume a drive letter — the ':' splits the -v spec ("invalid mode")
# so cdxgen never ran and the scan silently fell back to syft. --volumes-from replays the
# daemon's already-resolved mount, so the source appears at the SAME container path on
# every host OS. build-prep.sh is injected inline (it lives only inside THIS image, not on
# the host). cdxgen writes the bom straight into the working dir when that dir is on a
# shared mount, so the scanned tree stays untouched (see bom_path below).
#   $1 = scanned tree, this container's path (also the sibling's, via --volumes-from)
#   $2 = output bom filename (relative)
#   $3 = the cdxgen image to use instead of the one img_for_lang picks (the
#        second run java_retry_image asks for; set only by this function)
#   $4 = non-empty when the caller keeps an earlier result if this run fails:
#        the failure is then left for the caller to report
generate_sbom_cdxgen() {
    local src="$1" out="$2" forced_img="${3:-}" quiet="${4:-}"
    local lang img api rc=0 self
    CDXGEN_FAIL_REASON=""
    CDXGEN_FAIL_CAUSE=""
    # With the build broker the web UI starts the build container (its
    # folders, environment and script), so this container's own id and
    # mounts are not needed.
    local broker=""; ! broker_on || broker=1
    self=""; [ -n "$broker" ] || self=$(self_container_id)
    if [ -z "$broker" ] && [ -z "$self" ]; then
        CDXGEN_FAIL_REASON="cdxgen-unavailable"
        echo "[WARN] cdxgen sibling: could not determine this container's id for --volumes-from." >&2
        return 1
    fi
    lang=$(detect_lang "$src")
    [ -n "$forced_img" ] || warn_low_engine_memory_for "$lang" "$src"
    if [ -n "$forced_img" ]; then
        img="$forced_img"
    elif [ "$lang" = "android" ]; then
        api=$(android_api "$src")
        img="${ANDROID_IMAGE_PREFIX}${api}:latest"
        echo "[INFO] Android source (compileSdk=$api) -> $img"
        # Not a published image — the Android SDK inside it is not open source
        # and its terms bar redistribution, so it is built where it is used.
        if ! engine_image_present "$img"; then
            android_sdk_image_missing "$img" "$api" ""
            CDXGEN_FAIL_REASON="android-sdk-image"
            return 1
        fi
        android_wrapper_jdk_check "$src"
    else
        img=$(img_for_lang "$lang" "$src")
        echo "[INFO] Language: $lang -> $img"
        if [ "$lang" = "java" ]; then java_image_note "$src"; fi
        if [ "$lang" = "mixed" ]; then java_mixed_note "$src"; fi
    fi
    local outdir bom_path
    outdir=$(pwd)
    local logf cidf rcf prep_file="" venv_reader="" conda_reader="" sibling_name="" cid="" oom_killed=""
    if [ -n "$broker" ]; then
        # The web UI runs stage 1 (build-broker.sh) in the working folder,
        # under the name it chooses; the answer replaces the cidfile and
        # docker inspect.
        bom_path="$outdir/$BROKER_BOM_NAME"
        logf=$(mktemp); rcf=$(mktemp); cidf=""
        local reach=false resf; resf=$(mktemp)
        REACH_TOOLS_DIR=""; REACHABILITY_NONCE=""
        [ "${REACHABILITY:-false}" != "true" ] || [ "$lang" != "go" ] || reach=true
        : > "$resf"
        ( broker_build "$img" "$CDX_SPEC_VERSION" "$reach" "$resf"; echo $? > "$rcf" ) 2>&1 | tee "$logf" | mask_log_stream -u &
        local pipe_pid=$!
        trap 'exit 130' INT
        trap 'exit 143' TERM
        wait "$pipe_pid" || true
        if [ "$(cat "$rcf" 2>/dev/null)" != 0 ]; then
            # The request was refused or went unanswered (the warning says
            # which): no build ran.
            rm -f "$rcf" "$resf" "$logf"
            CDXGEN_FAIL_REASON="cdxgen-unavailable"
            [ -n "$quiet" ] || echo "[WARN] cdxgen sibling: the web UI did not run the build, so the build step is skipped." >&2
            return 1
        fi
        rc=$(jq -r '.rc // empty' "$resf" 2>/dev/null)
        case "$rc" in ''|*[!0-9]*) rc=1 ;; esac
        [ "$(jq -r '.oomKilled' "$resf" 2>/dev/null)" != true ] || oom_killed=true
        if [ "$reach" = true ]; then
            REACHABILITY_NONCE=$(jq -r '.reachabilityNonce // empty' "$resf" 2>/dev/null)
            case "$REACHABILITY_NONCE" in *[!0-9a-f]*) REACHABILITY_NONCE="" ;; esac
        fi
        rm -f "$rcf" "$resf"
    else
    # The direct path (no broker), left at the function's indentation.
    local prep; prep=$(cat "$LIBDIR/build-prep.sh")
    # Where cdxgen writes the bom. Our working dir is the right place — a scan
    # must not drop files into the project it analyzes — but the sibling only
    # sees that dir if it sits on a mount we inherited via --volumes-from, so
    # confirm it against /proc/self/mountinfo (field 5 is the mount point; "/"
    # is this container's own layer and is NOT shared). If it is not shared we
    # fall back to writing inside the tree and move the file out below, which is
    # what this always did.
    if awk -v d="$outdir" '$5 != "/" && ($5 == d || index(d, $5 "/") == 1) { found = 1 } END { exit !found }' \
           /proc/self/mountinfo 2>/dev/null; then
        bom_path="$outdir/$out"
    else
        bom_path="$src/$out"
    fi
    # The build runs the scanned project's own tooling: of the user's folders
    # it gets only the scanned one and this scan's result folder
    # (sibling_scan_mounts), not the whole folder the UI was started from.
    local scan_mounts_out scan_mounts=()
    if ! scan_mounts_out=$(sibling_scan_mounts "$self" "$src" "$outdir"); then
        CDXGEN_FAIL_REASON="cdxgen-unavailable"
        echo "[WARN] cdxgen sibling: could not limit the build container to the scanned folder, so the build step is skipped. The scanned folder or its result folder is reached through a link, lies inside a Docker volume, or its path holds a double quote or a line break (or the container's mounts could not be read). Scan the folder itself, not a link to it." >&2
        return 1
    fi
    [ -z "$scan_mounts_out" ] || mapfile -t scan_mounts <<< "${scan_mounts_out%$'\n'}"
    # Capture the sibling output for diagnosis while still streaming it live, so
    # an out-of-disk extraction failure can be reported specifically (rather than
    # a bare rc=125) and recorded for the UI. --rm is dropped in favor of an
    # explicit --cidfile + docker rm below: an out-of-memory kill (rc=137) needs
    # `docker inspect`'s own OOMKilled flag to confirm, which --rm's automatic
    # cleanup would remove before we could read it — guessing from rc=137 alone
    # would misreport a plain `kill -9` or an OOM on a different process in the
    # same container as memory exhaustion.
    #
    # Run in the background and wait explicitly, instead of foreground, so a
    # cancel (server.py's proc.terminate()) is handled the moment it arrives:
    # a shell only acts on a trap once it regains control, and while blocked on
    # a foreground command that does not happen until the command finishes on
    # its own (measured). `wait` returns as soon as the signal
    # arrives, so the trap below can stop the sibling right away instead of
    # leaving it to run to completion unsupervised.
    logf=$(mktemp); cidf=$(mktemp); rcf=$(mktemp); rm -f "$cidf"
    local prep_env; read -ra prep_env <<< "$(build_prep_env_args)"
    sibling_name="bomlens-sib-$$-${RANDOM}${RANDOM}"
    local dpidf; dpidf=$(mktemp)
    SIBLING_CIDF="$cidf"; SIBLING_NAME="$sibling_name"; SIBLING_PIDF="$dpidf"
    # The web UI sets these so it can remove this container by label when the
    # scan is cancelled (server.py remove_labeled_containers).
    local label_args=()
    [ -n "${BOMLENS_OWNER:-}" ] && label_args+=(--label "bomlens.owner=$BOMLENS_OWNER")
    [ -n "${BOMLENS_RUN_ID:-}" ] && label_args+=(--label "bomlens.run=$BOMLENS_RUN_ID")
    [[ "${BOMLENS_SCAN_ID:-}" =~ ^[0-9a-f]{32}$ ]] && label_args+=(--label "bomlens.scan=$BOMLENS_SCAN_ID")
    # The sibling's /bomlens-state is a run folder of its own (make_run_dir)
    # and, with a record, that record's snap/ (sibling_state_mounts).
    local state_src="" run_dir="" state_mounts=()
    state_src=$(guard_state_source "$self") || state_src=""
    [ -z "$state_src" ] || run_dir=$(make_run_dir "$sibling_name") || run_dir=""
    SIB_RUN_DIR="$run_dir"
    setup_guard_state "$self" "$prep" "$src" "$sibling_name" "$img" "$state_src"
    local guard_env=()
    [ -n "$GUARD_ID" ] && guard_env=(-e "BOMLENS_GUARD_ID=$GUARD_ID")
    if [ -n "$run_dir" ]; then
        mapfile -t state_mounts < <(sibling_cover_mounts "$self" "$state_src"; sibling_state_mounts "$state_src" "$sibling_name" "$GUARD_ID")
    else
        mapfile -t state_mounts < <(sibling_cover_mounts "$self")
    fi
    state_mounts+=("${scan_mounts[@]}")
    # See write_prep_file above: build-prep.sh runs by path from the run
    # folder; without the guard-state mount the scan stops with an error.
    [ -z "$run_dir" ] || prep_file=$(write_prep_file "$prep" "$run_dir")
    # read-python-venv.py and identify-conda.py go beside it, for the same
    # reason: they live only in this image, and the sibling does not share
    # this container's /tmp. build-prep.sh reads a project's installed Python
    # environment with the first when the package index cannot be used, and
    # environment.yml with the second.
    local venv_env=() conda_env=()
    if [ -n "$prep_file" ] && [ -f "$LIBDIR/read-python-venv.py" ]; then
        venv_reader="${prep_file%.sh}-venv.py"
        if cp "$LIBDIR/read-python-venv.py" "$venv_reader" 2>/dev/null; then
            venv_env=(-e "BOMLENS_PYTHON_VENV_READER=$(sibling_path "$run_dir" "$venv_reader")")
        else
            venv_reader=""
        fi
    fi
    if [ -n "$prep_file" ] && [ -f "$LIBDIR/identify-conda.py" ]; then
        conda_reader="${prep_file%.sh}-conda.py"
        if cp "$LIBDIR/identify-conda.py" "$conda_reader" 2>/dev/null; then
            conda_env=(-e "BOMLENS_CONDA_READER=$(sibling_path "$run_dir" "$conda_reader")")
        else
            conda_reader=""
        fi
    fi
    # --reachability on Go: the sibling has the Go toolchain this image lacks,
    # so govulncheck runs there (build-prep.sh). The binary is copied into
    # the sibling's run folder (not the scan's result folder), which is
    # removed once the sibling has finished or the scan is cancelled. Stage 1 writes the nonce beside its output; the reachability
    # step below reads only output that carries it.
    local reach_env=()
    REACH_TOOLS_DIR=""; REACHABILITY_NONCE=""
    if [ "${REACHABILITY:-false}" = "true" ] && [ "$lang" = "go" ] && [ "$bom_path" = "$outdir/$out" ] \
       && command -v govulncheck >/dev/null 2>&1; then
        if [ -n "$run_dir" ] && mkdir "$run_dir/tools" 2>/dev/null; then
            REACH_TOOLS_DIR="$run_dir/tools"
        fi
        if [ -n "$REACH_TOOLS_DIR" ] && chmod 755 "$REACH_TOOLS_DIR" \
           && cp "$(command -v govulncheck)" "$REACH_TOOLS_DIR/govulncheck" 2>/dev/null \
           && chmod 755 "$REACH_TOOLS_DIR/govulncheck"; then
            REACHABILITY_NONCE=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
            [ -n "$REACHABILITY_NONCE" ] || REACHABILITY_NONCE="$$${RANDOM}${RANDOM}$(date +%s)"
            reach_env=(-e BOMLENS_REACHABILITY=true -e "BOMLENS_GOVULNCHECK=$(sibling_path "$run_dir" "$REACH_TOOLS_DIR")/govulncheck"
                       -e "BOMLENS_REACHABILITY_NONCE=$REACHABILITY_NONCE")
        else
            echo "[WARN] --reachability: no folder outside the run folder to hand govulncheck to the cdxgen container (the launcher mounts none at $GUARD_STATE_DIR); the Go call analysis is skipped." >&2
            remove_reach_tools
        fi
    fi
    # The client's pid goes to $dpidf (exec keeps it) for stop_sibling.
    ( if [ -n "$prep_file" ]; then
        bash -c 'echo $$ > "$1"; shift; exec docker "$@"' _ "$dpidf" run -u 0:0 \
            --name "$sibling_name" \
            --cidfile "$cidf" \
            "${label_args[@]}" \
            --volumes-from "$self" \
            "${state_mounts[@]}" \
            -e HOME=/tmp/sbomhome \
            -e "MAVEN_OPTS=-Duser.home=/tmp/sbomhome -Dmaven.repo.local=/tmp/sbomhome/.m2/repository" \
            -e GOPATH=/tmp/sbomhome/go -e GOMODCACHE=/tmp/sbomhome/go/pkg/mod -e GOCACHE=/tmp/sbomhome/go-build \
            -e FETCH_LICENSE="$FETCH_LICENSE" \
            -e PROJECT_NAME="$PROJECT_NAME" \
            -e PROJECT_VERSION="$PROJECT_VERSION" \
            -e HOST_GOTOOLCHAIN="${GOTOOLCHAIN:-}" -e GOPROXY -e GOSUMDB \
            "${prep_env[@]}" \
            "${guard_env[@]}" \
            "${reach_env[@]}" \
            "${venv_env[@]}" \
            "${conda_env[@]}" \
            --entrypoint sh "$img" \
            "$(sibling_path "$run_dir" "$prep_file")" "$src" "$bom_path" "$CDX_SPEC_VERSION"
      else
        # build-prep.sh is larger than the kernel's single-argument limit, so
        # it cannot be handed over as `sh -c`. Without the guard-state mount
        # there is no shared place to put it.
        echo "[ERROR] the guard-state folder ($GUARD_STATE_DIR) is not mounted from a host folder this container can name, so build-prep.sh cannot be handed to the cdxgen container. Start the web UI with bomlens.sh --ui or the desktop app, or mount a writable host folder at $GUARD_STATE_DIR (its path must not hold a comma or a double quote)." >&2
        false
      fi; echo $? > "$rcf" ) 2>&1 | tee "$logf" | mask_log_stream -u &
    local pipe_pid=$!
    # The cidfile appears as soon as the container is created, well before it
    # finishes, so a cancel arriving during the run still has a container id
    # to stop.
    # The traps are set before the wait so a cancel during it also stops the
    # sibling (by cidfile or name, see stop_sibling).
    trap 'stop_sibling; remove_reach_tools; remove_sib_run_dir; exit 130' INT
    trap 'stop_sibling; remove_reach_tools; remove_sib_run_dir; exit 143' TERM
    local _n=0
    while [ -z "$cid" ] && [ "$_n" -lt 50 ] && kill -0 "$pipe_pid" 2>/dev/null; do
        [ -s "$cidf" ] && cid=$(cat "$cidf")
        [ -n "$cid" ] || { sleep 0.1; _n=$((_n + 1)); }
    done
    SIBLING_CID="$cid"
    wait "$pipe_pid" || true
    drop_unused_guard_state "$sibling_name"
    trap 'exit 130' INT
    trap 'exit 143' TERM
    # A container that took longer than the loop above to be created (an
    # image pulled first) has its id in the cidfile by now.
    [ -n "$cid" ] || cid=$(cat "$cidf" 2>/dev/null)
    rc=$(cat "$rcf" 2>/dev/null || echo 1)
    rm -f "$rcf"
    remove_reach_tools
    remove_sib_run_dir
    SIBLING_CID=""; SIBLING_CIDF=""; SIBLING_NAME=""; SIBLING_PIDF=""; rm -f "$dpidf"
    fi
    # A registry refused for an untrusted certificate (a proxy that inspects
    # TLS) gets one line naming SBOM_EXTRA_CA_CERTS, failed or not.
    tls_trust_hint "cdxgen" "$logf"
    # A Java build whose Gradle asked for a toolchain JDK this image lacks
    # runs once more, in the image with that JDK (java_retry_image). The
    # first result is kept aside and used when the second run leaves none.
    # The first run's build-prep.sh restored the tree and cleared the guard
    # slot, so the second run's setup_guard_state starts a new one.
    if [ -z "$forced_img" ] && [ "$lang" = java ]; then
        java_retry_image "$src" "$logf" "$img"
    else
        JAVA_RETRY_IMAGE=""
    fi
    if [ -n "$JAVA_RETRY_IMAGE" ]; then
        echo "[INFO] Gradle asked for Java $JAVA_RETRY_JDK; rerunning in $JAVA_RETRY_IMAGE"
        # The exited first container is removed if a cancel comes during the pull.
        if [ -z "$broker" ]; then
            trap 'docker rm -f "$sibling_name" >/dev/null 2>&1; exit 130' INT
            trap 'docker rm -f "$sibling_name" >/dev/null 2>&1; exit 143' TERM
        fi
        if ! java_retry_image_ready "$JAVA_RETRY_IMAGE"; then
            echo "[WARN] $JAVA_RETRY_IMAGE is not here ($([ "${SBOM_PULL:-missing}" = never ] && echo "SBOM_PULL=never" || echo "could not be pulled")); keeping the result from $img." >&2
            JAVA_RETRY_IMAGE=""
        fi
        trap 'exit 130' INT
        trap 'exit 143' TERM
    fi
    if [ -n "$JAVA_RETRY_IMAGE" ]; then
        # By name as well: the id may never have been read.
        [ -z "$cid" ] || docker rm -f "$cid" >/dev/null 2>&1
        [ -z "$sibling_name" ] || docker rm -f "$sibling_name" >/dev/null 2>&1
        # The first run's log goes now; a refusal it shows stays on the first
        # SBOM, which is the result when the rerun leaves none.
        if [ "$rc" -eq 0 ] && [ -s "$bom_path" ] && registry_auth_refused "$logf"; then
            mark_sbom_registry_refused "$bom_path" registry-auth
        fi
        rm -f "$logf" "$cidf" "$prep_file" "$venv_reader" "$conda_reader"
        # The first run's record of the settings files, kept for the case
        # where its SBOM is the result; the rerun writes its own.
        caller_config_read "$(dirname "$bom_path")/$ER_CALLER_CONFIG_NAME" this-run
        local first="" first_img="$img" retry_img="$JAVA_RETRY_IMAGE" first_cc="$ER_CALLER_CONFIG"
        if [ "$rc" -eq 0 ] && [ -s "$bom_path" ]; then
            first=$(mktemp) || first=""
            if [ -n "$first" ] && ! mv -f "$bom_path" "$first"; then
                rm -f "$first"; first=""
            fi
        fi
        rm -f "$bom_path"
        if generate_sbom_cdxgen "$src" "$out" "$retry_img" "${first:+keep}"; then
            [ -z "$first" ] || rm -f "$first"
            return 0
        fi
        [ -n "$first" ] || return 1
        echo "[WARN] The rerun in $retry_img left no SBOM (${CDXGEN_FAIL_REASON:-no output}); keeping the result from $first_img." >&2
        CDXGEN_FAIL_REASON=""
        ER_CALLER_CONFIG="$first_cc"
        mv -f "$first" "$outdir/$out"
        return 0
    fi
    if [ "$rc" -ne 0 ]; then
        # The same rules as the CLI and POSTPROCESS (stage1_fail_reason), with
        # docker inspect's own OOMKilled flag as the memory signal.
        [ -z "$cid" ] || oom_killed="$(docker inspect -f '{{.State.OOMKilled}}' "$cid" 2>/dev/null || true)"
        CDXGEN_FAIL_REASON="$(stage1_fail_reason "$oom_killed" "$logf" "$rc")"
        # The log is removed below; the fallback's guidance names the key.
        [ "$CDXGEN_FAIL_REASON" != npmrc-refused ] || CDXGEN_FAIL_CAUSE="$(npmrc_refused_cause "$logf")"
        if [ -z "$quiet" ]; then
            case "$CDXGEN_FAIL_REASON" in
                oom)
                    echo "[WARN] cdxgen was killed for running out of memory (rc=$rc). Give the Docker engine more memory — Docker Desktop: Settings > Resources; Colima: 'colima start --memory N' — and re-scan for full transitive dependencies." >&2 ;;
                disk-space)
                    echo "[WARN] cdxgen failed: Docker is out of disk space (rc=$rc). Free space (e.g. 'docker system prune') and re-scan for full transitive dependencies." >&2 ;;
                tls-trust)
                    echo "[WARN] cdxgen could not download dependencies: a package registry's TLS certificate was not trusted (rc=$rc)." >&2 ;;
                registry-auth)
                    echo "[WARN] cdxgen could not download dependencies: the package registry refused the login (HTTP 401/403, rc=$rc)." >&2 ;;
                npmrc-refused)
                    echo "[WARN] $(npmrc_refused_text "$logf" "$rc")" >&2 ;;
                network)
                    # Build tools resolve the real dependency tree by reaching
                    # Maven Central / npmjs / PyPI etc. from inside the sibling
                    # container; a proxy, firewall or offline host breaks that
                    # even though the scan's own network access (cloning the
                    # repo) already worked.
                    echo "[WARN] cdxgen couldn't reach the network while resolving dependencies (rc=$rc). Check proxy/firewall access to the package registries from the Docker engine and re-scan for full transitive dependencies." >&2 ;;
                cdxgen-unavailable)
                    echo "[WARN] cdxgen could not be started in $img (rc=$rc, command not found)." >&2 ;;
                *)
                    # cdxgen ran and exited non-zero on its own, most often an
                    # internal exception or its own schema validator rejecting
                    # the document (raw Node stack trace or validation errors,
                    # both in $logf only).
                    echo "[WARN] cdxgen failed processing the dependency data (rc=$rc)." >&2 ;;
            esac
            registry_failure_advice "$CDXGEN_FAIL_REASON" "$(scan_input_kind)"
        fi
        [ -n "$cid" ] && docker rm -f "$cid" >/dev/null 2>&1
        rm -f "$logf" "$cidf" "$prep_file" "$venv_reader" "$conda_reader"
        caller_config_read "$(dirname "$bom_path")/$ER_CALLER_CONFIG_NAME" this-run
        return 1
    fi
    # An SBOM written although the registry refused some downloads: the
    # warning in the log, and bomlens:registry-refused on the SBOM.
    if [ -s "$bom_path" ] && registry_auth_refused "$logf"; then
        registry_auth_hint "cdxgen" "$logf" "$(scan_input_kind)"
        mark_sbom_registry_refused "$bom_path" registry-auth
    fi
    [ -n "$cid" ] && docker rm -f "$cid" >/dev/null 2>&1
    rm -f "$logf" "$cidf" "$prep_file" "$venv_reader" "$conda_reader"
    # What build-prep.sh did with the mounted settings files, written beside
    # the SBOM: into the manifest's caller_config, and out of the folder (the
    # scanned tree, when the SBOM was written there).
    caller_config_read "$(dirname "$bom_path")/$ER_CALLER_CONFIG_NAME" this-run
    if [ "$bom_path" != "$outdir/$out" ] && [ -f "$bom_path" ]; then
        mv "$bom_path" "$outdir/$out"
    fi
    if [ ! -f "$outdir/$out" ]; then
        CDXGEN_FAIL_REASON="cdxgen-unavailable"
        [ -n "$quiet" ] || echo "[WARN] cdxgen produced no SBOM at $bom_path." >&2
        return 1
    fi
    return 0
}

# Declare how complete this SBOM's dependency graph is, in CycloneDX's own
# compositions.aggregate field (one document-level entry whose dependencies
# lists every bom-ref with a dependencies entry; assemblies stay empty). `complete` is used only when there is POSITIVE evidence
# the graph is whole, never merely because nothing failed: an unresolved leaf
# (e.g. one Maven coordinate cdxgen could not fetch) leaves no trace in the
# SBOM or in any log, so "no failure seen" cannot mean "complete" (measured).
#
# SOURCE/POSTPROCESS: build-prep.sh already stamped bomlens:prep-step-applied
# (a label per ecosystem lock step it ran or found already committed, success
# or failure) and bomlens:pipeline-step-failed (labels that failed) onto this
# same file -- read those instead of re-deriving anything here, since the
# source tree itself is not mounted in POSTPROCESS. Maven has no such label at
# all (no pre-resolve step, and its own cdxgen success signals do not tell
# resolved apart from degraded, measured), so it can never satisfy the
# lock-evidence condition below and stays `unknown`.
#
# IMAGE/ROOTFS/FIRMWARE/BINARY: syft only reads a package database, so success
# alone is never positive evidence of a complete graph (it does not see
# inter-package or static-linked dependencies) -- these stay `unknown` unless a
# failure signal is present, then `incomplete`.
#
# AIBOM/MODELFILE/DATASET/AIDECLARE/MERGE: no signal this design defines a value for --
# fixed `unknown`. ANALYZE with no compositions of its own is the same
# (`unknown`); ANALYZE that already carries a supplier's own compositions is
# never reached here at all (the early return below).
mark_compositions_aggregate() {
    local file="$1" aggregate="" info degraded lock_ok components edges tmp
    [ -f "$file" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    # A supplier's own declaration (ANALYZE) is never overwritten.
    if jq -e '(.compositions // []) | length > 0' "$file" >/dev/null 2>&1; then
        return 0
    fi
    case "$SCAN_MODE" in
        SOURCE|POSTPROCESS)
            info=$(jq -r --arg labels "npm-production-set pip-install python-environment go-mod-tidy cargo-lockfile bundle-lock swift-package-resolve gradle-dependencies android-release-classpath composer-install composer-lock-committed dotnet-lock-committed" '
                ($labels | split(" ")) as $known
                | ((.metadata | objects | .properties) // []) as $props
                | ([$props[] | select(.name=="bomlens:prep-step-applied") | .value]) as $applied
                | ([$props[] | select(.name=="bomlens:pipeline-step-failed") | .value]) as $failed
                # A Poetry project converted only in part (ranges and table
                # entries left out) is missing dependencies by construction,
                # and so is one whose pins could not be resolved further, and a
                # Maven project whose dependency tree could not be built
                # (only the dependencies written in pom.xml are listed). An
                # installed Python environment read with something it could
                # not settle (bomlens:python-environment-unsure) is the same,
                # and so is a stage 1 whose registry refused some downloads
                # (bomlens:registry-refused), and a Node.js workspace whose
                # installed lock was not read (npm-installed-lock,
                # pnpm-installed-lock failed), and a Node.js project with no
                # lock file whose npm registry did not answer (npm-registry:*).
                | ((($props | map(select(.name=="bomlens:sbom-tool-degraded" or .name=="bomlens:python-environment-unsure" or .name=="bomlens:registry-refused")) | length) > 0)
                   or ($applied | index("poetry-requirements-partial") != null)
                   or ($failed | index("poetry-graph") != null)
                   or ($failed | index("gradle-packages") != null)
                   or ($failed | index("gradle-wrapper-jdk") != null)
                   or ($failed | any(startswith("npm-excluded:") or startswith("npm-registry:")))
                   or ($failed | index("maven-dependency-tree") != null)
                   or ($failed | index("npm-installed-lock") != null)
                   or ($failed | index("pnpm-installed-lock") != null)) as $degraded
                | (([$known[] | select(. as $l | ($applied|index($l)) and (($failed|index($l))|not))] | length) > 0) as $lock_ok
                | ((.components // []) | length) as $components
                | ([(.dependencies // [])[]?.dependsOn[]?] | length) as $edges
                | "\($degraded) \($lock_ok) \($components) \($edges)"
            ' "$file" 2>/dev/null)
            read -r degraded lock_ok components edges <<< "$info"
            if [ "$degraded" = "true" ]; then
                aggregate="incomplete"
            elif [ "$lock_ok" = "true" ] && [ "${components:-0}" -ge 2 ] && [ "${edges:-0}" -ge 1 ]; then
                aggregate="complete"
            else
                aggregate="unknown"
            fi
            ;;
        IMAGE|ROOTFS|FIRMWARE|BINARY)
            # Container stores left out of a root filesystem
            # (bomlens:excluded-container-stores) are software this SBOM does
            # not list.
            if jq -e '((.metadata | objects | .properties) // []) | any((.name=="bomlens:pipeline-step-failed" and (.value=="firmware-packages" or .value=="firmware-extra-roots")) or .name=="bomlens:excluded-container-stores")' "$file" >/dev/null 2>&1; then
                aggregate="incomplete"
            else
                aggregate="unknown"
            fi
            ;;
        AIBOM|MODELFILE|DATASET|AIDECLARE|MERGE|ANALYZE)
            aggregate="unknown"
            ;;
        *)
            return 0
            ;;
    esac
    [ -n "$aggregate" ] || return 0
    tmp="${file}.compositions.tmp"
    # compositions[].dependencies lists every bom-ref that has an entry in the
    # dependencies array, and the aggregate is stated for each of them: it says
    # how complete the dependsOn list of each listed component is, which is
    # the claim this function makes, rather than leaving the set it applies to
    # unnamed (a BSI TR-03183-2 check reads it per listed ref). The aggregate
    # value itself is decided above and not changed here. Sorted, so the output
    # stays byte-stable.
    if jq --arg agg "$aggregate" '
        ([ (.dependencies // [])[]? | objects | .ref | strings | select(length > 0) ] | unique) as $refs
        | .compositions = [{aggregate: $agg} + (if ($refs | length) > 0 then {dependencies: $refs} else {} end)]' \
        "$file" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$file"
    else
        rm -f "$tmp"
    fi
}

# Observability helpers for best-effort post-process steps (run_optional_step /
# mark_pipeline_warning): a failed enrichment/normalize/conformance step is now
# logged and recorded on the SBOM instead of being swallowed by `... || true`.
# shellcheck source=docker/lib/pipeline-step.sh
. "$LIBDIR/pipeline-step.sh"
# shellcheck source=docker/lib/cdx-version.sh
. "$LIBDIR/cdx-version.sh"

# Modes whose SBOM describes an AI asset rather than a software project: the
# model-card path (AIBOM, from a HuggingFace id), the model-file path
# (MODELFILE, from the file itself), the dataset path (DATASET, from a
# published research item) and the declaration path (AIDECLARE, from what the
# publisher states). They share the AI post-processing — risk assessment,
# G7 conformance, the AI profile — and skip the package-oriented enrichments,
# which have no purl, no CPE and no release cycle to match on.
case "$SCAN_MODE" in
    AIBOM|MODELFILE|DATASET|AIDECLARE) AI_MODEL_SCAN=true ;;
    *) AI_MODEL_SCAN=false ;;
esac

# The web server's BOMLENS_GUARD_PREPARE_ONLY run (prepare_guard_only) stops
# here, before the scan prints or writes anything.
if [ "${BOMLENS_GUARD_PREPARE_ONLY:-}" = 1 ]; then
    [ "$SCAN_MODE" != SOURCE ] || prepare_guard_only "${SOURCE_ROOT:-/src}"
    exit 0
fi

echo "=========================================="
echo " BomLens (post-process)"
echo " Mode: $SCAN_MODE"
echo " Project: $PROJECT_NAME ($PROJECT_VERSION)"
echo "=========================================="

# ========================================================
# Produce / locate the SBOM
# ========================================================
# Every syft invocation below pins its CycloneDX output to @$CDX_SPEC_VERSION.
# syft >= 1.28 defaults to emitting CycloneDX 1.7, but the rest of this
# pipeline standardizes on the version cdx-version.sh names (1.6, or 1.7 when
# CYCLONEDX_SPEC_VERSION asks for it): cdxgen is run with --spec-version
# "$CDX_SPEC_VERSION", convert-to-cdx.sh writes it, and the docs promise it.
# The selector keeps syft output aligned with cdxgen.
# Whether the SBOM was read from a Yocto build's own records (ANALYZE: the
# SPDX reader or the manifest reader). Those components have the same need as a
# firmware scan's: no package purl a vulnerability or license database
# resolves, so the upstream purl step below runs for them too.
# YOCTO_CPE_MATCH: the CPE index step as well, for an SPDX 2.2 archive only. Its
# CPEs (Yocto's CVE_PRODUCT) are all it gives for vulnerabilities. An SPDX 3.0
# document records which CVEs each recipe patched or is not affected by, and
# the manifest reader takes cve-check's own verdicts; matching their CPEs again
# would report as open what Yocto already judged.
YOCTO_SBOM=false
YOCTO_CPE_MATCH=false
# The document came out of a Yocto build directory the user pointed at, not from
# a supplier: the SBOM this scan writes is the one to submit, so it is the one
# checked for conformance (below), not the build's own document. YOCTO_FROM_BUILD
# is set by bomlens.sh and server.py when they found the document in the build.
YOCTO_FROM_BUILD="${YOCTO_FROM_BUILD:-false}"
[ -n "${YOCTO_BUILD_DIR:-}" ] && YOCTO_FROM_BUILD=true

# --license (PROJECT_LICENSE) is recorded on the root of the SBOM in the modes
# below (stamp-metadata.sh, stamp-yocto-root.sh). A value CycloneDX has no
# field for would stop the run at that step, after the whole scan; it is
# checked here instead, before anything is generated, with the same helper and
# the same message, whoever started the run (the CLI, the web UI or a CI job).
# A licence the entrypoint reads from the project manifest later is not
# PROJECT_LICENSE yet, and is only left out when it does not fit.
case "$SCAN_MODE" in
    SOURCE|POSTPROCESS|ROOTFS) _lic_mode=true ;;
    ANALYZE) _lic_mode="$YOCTO_FROM_BUILD" ;;
    *) _lic_mode=false ;;
esac
if [ "$_lic_mode" = true ] && [ -n "${PROJECT_LICENSE:-}" ] \
   && ! bash "$LIBDIR/license-entry.sh" "$PROJECT_LICENSE" >/dev/null; then
    echo "[ERROR] --license was refused (the reason is above); the run stops before an SBOM is written." >&2
    exit 1
fi
unset _lic_mode
# Set by the ROOTFS branch below (container-stores.sh), never by the caller.
unset BOMLENS_CONTAINER_STORES_EXCLUDED
case "$SCAN_MODE" in
    SOURCE)
        # Local web UI source scan (current dir / extracted ZIP / cloned git repo).
        # Preferred path: run a cdxgen language image as a sibling container so
        # transitive dependencies resolve, matching the CLI. This needs the host
        # Docker socket and a docker CLI in this image. SOURCE_ROOT_HOST (set by the
        # web server) is required only as the signal that the scanned tree is under a
        # mount this container owns — the sibling inherits that mount via --volumes-from
        # rather than re-mounting a host path, so its VALUE is no longer used. When the
        # socket/CLI/signal is missing we fall back to syft, which parses package
        # manifests (package.json/go.mod/pom.xml/Gemfile/…) without building — direct deps.
        SRC_ROOT="${SOURCE_ROOT:-/src}"
        if [ ! -d "$SRC_ROOT" ]; then echo "[ERROR] source dir not found: $SRC_ROOT" >&2; exit 1; fi
        if [ -z "$(ls -A "$SRC_ROOT" 2>/dev/null)" ]; then echo "[ERROR] source dir is empty: $SRC_ROOT" >&2; exit 1; fi
        # A second scan of the same folder (web UI or command line) waits here
        # for the first, before anything below reads or builds in the folder.
        take_source_lock
        # The syft fallback leaves out the same non-shipped trees and installed
        # Python environments as the cdxgen path (see NON_SHIPPED_DIRS and
        # python_venv_folders in source-detect.sh).
        read -ra SYFT_EXCLUDE <<< "$(non_shipped_syft_args "$SRC_ROOT")"
        # Static detection first, as the CLI does (bomlens.sh --detection): a lock
        # file that covers the whole tree is read as it is, with no language image
        # and no docker socket. This is also what lets the image run as a CI job
        # container, where there is no Docker to start a sibling in. DETECTION=build
        # keeps the old order; the registry license lookup that fills the licenses
        # a lock file lacks is switched on with it, so a reproducible (BYTE_STABLE)
        # or no-license-fetch run builds instead.
        # Reading a large tree to choose the scan path can take a while; say so
        # first, so the log is not silent until the next step.
        echo "[INFO] Detecting the project type in $SRC_ROOT"
        # The same iOS/Swift, C/C++ and no-manifest notes bomlens.sh prints for
        # its own source scans (a CLI run reaches this container in POSTPROCESS
        # mode, so they are not printed twice). Keep the two in step.
        _src_lang="$(detect_lang "$SRC_ROOT")"
        if [ "$_src_lang" = "swift" ]; then
            echo "[INFO] iOS/Swift: SPM (Package.resolved) and CocoaPods (Podfile.lock) are read from the committed lockfiles; commit them for a complete result."
            echo "[WARN]   Dependencies that come from the Apple platform (UIKit, Foundation) or from Xcode project settings are not resolved here: this scan runs in a Linux container. They are missing from the result, not zero." >&2
        fi
        if [ "$_src_lang" = "cpp" ]; then
            echo "[WARN] C/C++: dependencies are read from conanfile.txt (with the packages its recipes require, when Conan Center is reachable), conan.lock and the package names in CMake files." >&2
            echo "[WARN]   Commit a conan.lock for a reproducible result. vcpkg.json and conanfile.py are not read; list their dependencies in sbom-declared.cdx.json at the project root." >&2
            echo "[WARN]   Raw CMake/Make sources yield a sparse SBOM; add --deep-license for 1st-party license headers." >&2
            [ "${IDENTIFY_VENDORED:-false}" = "true" ] \
                || echo "[WARN]   For open source copied (vendored) into the sources, add --identify-vendored (opt-in image)." >&2
        fi
        if [ "$_src_lang" = "unknown" ]; then
            # Manifests one or two folders down are read by the scan below; the
            # warning is for a tree with none of its own, and the
            # --identify-vendored note stays for C/C++ sources either way (as in
            # bomlens.sh).
            _nested_manifest="$(manifest_below_root "$SRC_ROOT")"
            if [ -n "$_nested_manifest" ]; then
                echo "[INFO] Package manifests are in subfolders (first found: $_nested_manifest); the scan reads every subfolder."
            # The all-in-one image runs only where a sibling container can start;
            # elsewhere the syft line below says what reads the folder.
            elif broker_on || { [ -S /var/run/docker.sock ] && command -v docker >/dev/null 2>&1 && [ -n "$SOURCE_ROOT_HOST" ]; }; then
                echo "[WARN] No package manifest detected; using cdxgen all-in-one (results may be sparse)." >&2
            else
                echo "[WARN] No package manifest detected (results may be sparse)." >&2
            fi
            if [ "${IDENTIFY_VENDORED:-false}" != "true" ] && { [ -z "$_nested_manifest" ] || has_c_sources "$SRC_ROOT" --skip-installed; }; then
                echo "[WARN]   If this is C/C++ embedded source, --identify-vendored finds open source copied in (opt-in image)." >&2
            fi
            unset _nested_manifest
        fi
        _static_why=""
        case "${DETECTION:-auto}" in
            static) _static_why="requested" ;;
            auto)
                if [ "${BYTE_STABLE:-false}" != "true" ] && [ "${FETCH_LICENSE:-true}" != "false" ] \
                   && static_detection_check "$SRC_ROOT" "$(detect_lang "$SRC_ROOT")"; then
                    _static_why="$STATIC_DETECTION_WHY"
                fi ;;
        esac
        _static_ok=false
        if [ -n "$_static_why" ]; then
            echo "[1/2] static: source dir $SRC_ROOT ($_static_why, no build)"
            if generate_sbom_static "$SRC_ROOT" "$OUTPUT_FILE"; then
                _static_ok=true
                mark_sbom_detection "$OUTPUT_FILE" static "$_static_why"
                mark_sbom_excluded "$OUTPUT_FILE" "$SRC_ROOT"
                [ "${BYTE_STABLE:-false}" = "true" ] || [ "${FETCH_LICENSE:-true}" = "false" ] || LICENSE_REGISTRY=true
            else
                rm -f "$OUTPUT_FILE"
                echo "[WARN] static detection could not read the lock file; continuing without it." >&2
            fi
        fi
        if [ "$_static_ok" = "true" ]; then
            :
        elif broker_on || { [ -S /var/run/docker.sock ] && command -v docker >/dev/null 2>&1 && [ -n "$SOURCE_ROOT_HOST" ]; }; then
            # Best-effort low-disk warning for the language image about to be
            # downloaded: the same size table, free-space measurement and
            # threshold (image size + 2 GB) as the CLI's check, but only a
            # warning here, because the scan continues without the image
            # (syft fallback). The reliable signal stays the out-of-disk
            # detection inside generate_sbom_cdxgen. BOMLENS_SKIP_DISK_CHECK=1
            # turns it off.
            _disk_lang=$(detect_lang "$SRC_ROOT")
            if [ "$_disk_lang" = "android" ]; then
                _disk_img="${ANDROID_IMAGE_PREFIX}$(android_api "$SRC_ROOT"):latest"
            else
                _disk_img=$(img_for_lang "$_disk_lang" "$SRC_ROOT")
            fi
            if ! engine_image_present "$_disk_img"; then
                image_size_note "$_disk_img"
                _disk_rc=0
                disk_check_verdict "$_disk_img" || _disk_rc=$?
                case "$_disk_rc" in
                    1) echo "[WARN] Low disk space: ${DISK_FREE_MB} MB free in the Docker engine, but $_disk_img needs about ${DISK_NEED_MB} MB plus 2 GB to work in; the download may fail. Free space with 'docker image prune -a', or set BOMLENS_SKIP_DISK_CHECK=1 to silence this." >&2 ;;
                    2) echo "[WARN] Could not read the free disk space of the Docker engine; $_disk_img needs about ${DISK_NEED_MB} MB." >&2 ;;
                esac
            fi
            unset _disk_lang _disk_img _disk_rc
            echo "[1/2] cdxgen: source dir $SRC_ROOT (transitive resolution)"
            if ! generate_sbom_cdxgen "$SRC_ROOT" "$OUTPUT_FILE"; then
                # No Android SDK image: a manifest-only scan of a Gradle Android
                # project finds nothing, so stop with the guidance (already
                # printed, code ANDROID_SDK_IMAGE_MISSING) instead of falling back.
                [ "${CDXGEN_FAIL_REASON:-}" != "android-sdk-image" ] || exit 1
                echo "[WARN] cdxgen path failed; falling back to syft (direct deps only)." >&2
                syft_source_scan "$SRC_ROOT" "$OUTPUT_FILE" "${SYFT_EXCLUDE[@]}" \
                    || { echo "[ERROR] syft source scan failed." >&2; exit 1; }
                apply_node_fallback_quality_gate "$OUTPUT_FILE" "$SRC_ROOT" 2 "${CDXGEN_FAIL_REASON:-}" "${CDXGEN_FAIL_CAUSE:-}" || exit 1
                mark_sbom_degraded "$OUTPUT_FILE" "${CDXGEN_FAIL_REASON:-cdxgen-unavailable}"
                mark_sbom_excluded "$OUTPUT_FILE" "$SRC_ROOT"
            fi
        else
            echo "[1/2] syft: source dir $SRC_ROOT (manifest-only; docker.sock/CLI/host-path unavailable)"
            # The web server stops an Android Gradle project whose SDK image is
            # missing before it starts this run, but only where it can start a
            # sibling container (it checks docker_capable()); this branch is where
            # no sibling can run at all (no socket, no CLI, or no host path). There
            # the Android check cannot apply, so the result is a manifest-only read
            # that finds no Gradle dependencies. Say so; the degraded marker below
            # makes every report grade the result as incomplete, instead of
            # presenting it as a normal scan.
            if [ "$(detect_lang "$SRC_ROOT")" = "android" ]; then
                echo "[WARN] Android Gradle project: without a Docker socket and the Android SDK image, a manifest-only read finds none of its Gradle dependencies. The result is incomplete; run the scan where Docker is available." >&2
            fi
            syft_source_scan "$SRC_ROOT" "$OUTPUT_FILE" "${SYFT_EXCLUDE[@]}" \
                || { echo "[ERROR] syft source scan failed." >&2; exit 1; }
            apply_node_fallback_quality_gate "$OUTPUT_FILE" "$SRC_ROOT" 2 || exit 1
            mark_sbom_degraded "$OUTPUT_FILE" "cdxgen-unavailable"
            mark_sbom_excluded "$OUTPUT_FILE" "$SRC_ROOT"
        fi
        # Normalize the root component type for a source scan. cdxgen sets
        # application/library/framework, but a syft `dir:` (fallback / no-Docker)
        # sets "file", which mislabels the scan as a generic "SBOM" in the UI. A
        # source tree is an application-style root, so coerce non-source types
        # here while keeping cdxgen's own choice.
        if command -v jq >/dev/null 2>&1 && [ -f "$OUTPUT_FILE" ]; then
            case "$(jq -r '(.metadata | objects | .component | objects | .type) // ""' "$OUTPUT_FILE" 2>/dev/null)" in
                application|library|framework) ;;
                *)
                    if jq '.metadata.component.type = "application"' "$OUTPUT_FILE" \
                        > "$OUTPUT_FILE.rt" 2>/dev/null; then
                        mv "$OUTPUT_FILE.rt" "$OUTPUT_FILE"
                    else
                        rm -f "$OUTPUT_FILE.rt"
                    fi
                    ;;
            esac
        fi
        ;;

    IMAGE)
        if [ -z "$TARGET_IMAGE" ]; then echo "[ERROR] TARGET_IMAGE required for IMAGE mode." >&2; exit 1; fi
        # syft, Trivy and docker would read a name starting with - as an option.
        case "$TARGET_IMAGE" in
            -*) echo "[ERROR] TARGET_IMAGE '$TARGET_IMAGE' starts with '-': an image name cannot, and the scan tools would read it as an option. Give the image reference itself, for example alpine:3.20." >&2; exit 1 ;;
        esac
        # With the Docker socket mounted syft reads the image from the daemon;
        # without it, straight from the registry (no daemon needed, as in a
        # Kubernetes job), or from an archive named with its scheme
        # (docker-archive:, oci-archive:, oci-dir:). A private registry takes
        # SYFT_REGISTRY_AUTH_* or a docker config file (DOCKER_CONFIG).
        # Registry credentials from a Docker config file
        # (BOMLENS_REGISTRY_AUTH_FILE, the engine runner's registry-auth role),
        # checked by registry-auth.sh and recorded as the manifest's
        # caller_config. Only the reads of the image are given DOCKER_CONFIG,
        # its folder: syft below and Trivy in os-licenses.sh. The steps after
        # them are not, so their requests to other services never carry the
        # credentials.
        IMAGE_DOCKER_CONFIG=""; ER_IMAGE_READ_ERROR=""
        if [ -n "${BOMLENS_REGISTRY_AUTH_FILE:-}" ]; then
            _ra_entry="$(bash "$LIBDIR/registry-auth.sh" "$BOMLENS_REGISTRY_AUTH_FILE")" || _ra_entry=""
            jq -e '.role == "registry-auth" and (.status | type) == "string"' <<<"$_ra_entry" >/dev/null 2>&1 \
                || _ra_entry='{"role":"registry-auth","status":"unreadable","reason":"check-failed"}'
            _ra_req=false
            case "${BOMLENS_REQUIRE_CALLER_CONFIG:-}" in 1|true) _ra_req=true ;; esac
            ER_CALLER_CONFIG="$(jq -c --argjson req "$_ra_req" '{required: $req, entries: [.]}' <<<"$_ra_entry")"
            ER_CALLER_CONFIG_STATE=ok
            _ra_status="$(jq -r '.status' <<<"$_ra_entry")"
            _ra_why="registry-auth: $_ra_status$(jq -r 'if .reason then " (\(.reason))" else "" end' <<<"$_ra_entry")"
            if [ "$_ra_status" = applied ]; then
                IMAGE_DOCKER_CONFIG="$(dirname "$BOMLENS_REGISTRY_AUTH_FILE")"
                echo "[1/2] registry credentials for $(jq -r '.hosts | join(", ")' <<<"$_ra_entry")"
            elif [ "$_ra_req" = true ]; then
                echo "[ERROR] the registry credentials were not applied ($_ra_why), and BOMLENS_REQUIRE_CALLER_CONFIG is set, so the image is not read. The file must be a Docker config.json with an auths object, and no credsStore or credHelpers." >&2
                er_record caller-config failed not_applied "$_ra_why"
                exit 1
            else
                echo "[WARN] the registry credentials were not applied ($_ra_why): the image is read without them." >&2
            fi
            [ "$_ra_req" = true ] && er_record caller-config ok
        fi
        image_syft() {
            if [ -n "$IMAGE_DOCKER_CONFIG" ]; then DOCKER_CONFIG="$IMAGE_DOCKER_CONFIG" syft "$@"; else syft "$@"; fi
        }
        # An image given by name or with docker: that the web UI saved from
        # the Docker engine (docker save) for this container, which has no
        # engine: TARGET_IMAGE_ARCHIVE is that archive, and
        # TARGET_IMAGE_REPO_DIGESTS and TARGET_IMAGE_REPO_TAGS (space separated)
        # what the engine lists for the image. syft, Trivy and the file view
        # read the archive; the SBOM, the image's purl and the manifest name
        # the image as a read from the engine does.
        IMAGE_SAVED_ARCHIVE=""
        if [ -n "${TARGET_IMAGE_ARCHIVE:-}" ]; then
            case "$TARGET_IMAGE" in
                podman:*|containerd:*|docker-archive:*|oci-archive:*|oci-dir:*|singularity:*|dir:*|file:*|registry:*)
                    echo "[ERROR] TARGET_IMAGE_ARCHIVE is for an image given by name or with docker:, not $TARGET_IMAGE." >&2
                    exit 1 ;;
            esac
            case "$TARGET_IMAGE_ARCHIVE" in
                /*) ;;
                *) echo "[ERROR] TARGET_IMAGE_ARCHIVE must be an absolute path: $TARGET_IMAGE_ARCHIVE" >&2; exit 1 ;;
            esac
            if [ ! -f "$TARGET_IMAGE_ARCHIVE" ]; then
                echo "[ERROR] the image $TARGET_IMAGE saved from the Docker engine is not at $TARGET_IMAGE_ARCHIVE in this container. Start the scan again." >&2
                ER_IMAGE_READ_ERROR="archive-unreadable"
                exit 1
            fi
            IMAGE_SAVED_ARCHIVE="$TARGET_IMAGE_ARCHIVE"
        fi
        IMAGE_SYFT_SOURCE="$TARGET_IMAGE"
        [ -z "$IMAGE_SAVED_ARCHIVE" ] || IMAGE_SYFT_SOURCE="docker-archive:$IMAGE_SAVED_ARCHIVE"
        if [ -n "$IMAGE_SAVED_ARCHIVE" ]; then
            echo "[1/2] syft: Docker image $TARGET_IMAGE (saved from the Docker engine)"
        elif [ -S /var/run/docker.sock ]; then
            echo "[1/2] syft: Docker image $TARGET_IMAGE"
        else
            echo "[1/2] syft: image $TARGET_IMAGE (no Docker socket: read from the registry or the archive)"
        fi
        IMAGE_SYFT_LOG=$(mktemp)
        # syft's source record (its syft-json `source`, through a template so
        # the file catalogue is not written twice) gives the digest it read.
        # It is an extra: when it cannot be written, the scan goes on with the
        # digest unresolved.
        IMAGE_SOURCE_TMPL="$(mktemp 2>/dev/null)" || IMAGE_SOURCE_TMPL=""
        IMAGE_SOURCE_JSON="$(mktemp 2>/dev/null)" || IMAGE_SOURCE_JSON=""
        _img_extra=()
        if [ -n "$IMAGE_SOURCE_TMPL" ] && [ -n "$IMAGE_SOURCE_JSON" ] \
            && printf '%s' '{{ toJson .source }}' > "$IMAGE_SOURCE_TMPL" 2>/dev/null; then
            _img_extra=(-o "template=$IMAGE_SOURCE_JSON" -t "$IMAGE_SOURCE_TMPL")
        else
            echo "[WARN] no temporary file for syft's source record, so the image digest is not resolved: later reads use the reference as given." >&2
            rm -f ${IMAGE_SOURCE_TMPL:+"$IMAGE_SOURCE_TMPL"} ${IMAGE_SOURCE_JSON:+"$IMAGE_SOURCE_JSON"}
            IMAGE_SOURCE_TMPL=""; IMAGE_SOURCE_JSON=""
        fi
        # Each package's file list, to tell which files a package owns.
        PACKAGE_SYFT_JSON="$(mktemp 2>/dev/null)" && _img_extra+=(-o "syft-json=$PACKAGE_SYFT_JSON") || PACKAGE_SYFT_JSON=""
        _img_rc=0
        image_syft "$IMAGE_SYFT_SOURCE" -o "cyclonedx-json@$CDX_SPEC_VERSION" "${_img_extra[@]}" \
            > "$OUTPUT_FILE" 2>"$IMAGE_SYFT_LOG" || _img_rc=$?
        if [ "$_img_rc" -ne 0 ] && [ "${#_img_extra[@]}" -gt 0 ]; then
            # syft writes the SBOM before the template: a complete SBOM means
            # only the source record failed. Otherwise read once more without it.
            if jq -e '.bomFormat == "CycloneDX" and (.components | type) == "array"' "$OUTPUT_FILE" >/dev/null 2>&1; then
                _img_rc=0
            else
                _img_rc=0
                image_syft "$IMAGE_SYFT_SOURCE" -o "cyclonedx-json@$CDX_SPEC_VERSION" \
                    > "$OUTPUT_FILE" 2>"$IMAGE_SYFT_LOG" || _img_rc=$?
            fi
            if [ "$_img_rc" -eq 0 ]; then
                echo "[WARN] syft could not write its source record, so the image digest is not resolved: later reads use the reference as given." >&2
                rm -f "$IMAGE_SOURCE_JSON"; IMAGE_SOURCE_JSON=""
            fi
        fi
        if [ "$_img_rc" -ne 0 ]; then
            # Why, for the manifest too (input.image.read_error), so a caller
            # can tell a login to fix from an image name to fix.
            case "${IMAGE_SAVED_ARCHIVE:+saved}$TARGET_IMAGE" in
                saved*)
                    ER_IMAGE_READ_ERROR="archive-unreadable"
                    echo "[ERROR] syft could not read the copy of the image $TARGET_IMAGE saved from the Docker engine ($IMAGE_SAVED_ARCHIVE). Start the scan again, and check that the disk it was saved on has free space." >&2 ;;
                docker-archive:*|oci-archive:*|oci-dir:*)
                    ER_IMAGE_READ_ERROR="archive-unreadable"
                    echo "[ERROR] syft could not read the image archive $TARGET_IMAGE: check that the path is mounted into the container and holds an image in that format." >&2 ;;
                *)
                    # Not found and refused are different problems with different fixes.
                    if grep -qiE 'unauthorized|authentication required|pull access denied|denied:|requires authentication|\b40[13]\b' "$IMAGE_SYFT_LOG" 2>/dev/null; then
                        ER_IMAGE_READ_ERROR="registry-auth-denied"
                        if [ -n "$IMAGE_DOCKER_CONFIG" ]; then
                            echo "[ERROR] syft could not read the image $TARGET_IMAGE: the registry refused access with the registry credentials given (BOMLENS_REGISTRY_AUTH_FILE). Check that they are for this registry host and still valid, and that they may pull this repository." >&2
                        else
                            case "$TARGET_IMAGE" in
                                registry:*) echo "[ERROR] syft could not read the image $TARGET_IMAGE: the registry refused access. Sign in with SYFT_REGISTRY_AUTH_USERNAME and SYFT_REGISTRY_AUTH_PASSWORD, or a docker config file in DOCKER_CONFIG, and check the credentials are for this registry." >&2 ;;
                                *) echo "[ERROR] syft could not read the image $TARGET_IMAGE: the registry refused access. Sign in with SYFT_REGISTRY_AUTH_USERNAME and SYFT_REGISTRY_AUTH_PASSWORD, or a docker config file in DOCKER_CONFIG. With the CLI, running docker login and docker pull first also works." >&2 ;;
                            esac
                        fi
                    elif grep -qiE 'x509:|certificate signed by unknown authority|certificate is not (valid|trusted)|certificate has expired|failed to verify certificate' "$IMAGE_SYFT_LOG" 2>/dev/null; then
                        ER_IMAGE_READ_ERROR="registry-tls"
                        echo "[ERROR] syft could not read the image $TARGET_IMAGE: the registry's TLS certificate is not trusted. Behind a proxy that inspects TLS, or for a registry with its own CA, give the CA bundle in BOMLENS_EXTRA_CA_CERTS (the engine runner's extra_ca_file)." >&2
                    elif grep -qiE 'no such host|connection refused|i/o timeout|network is unreachable|TLS handshake timeout' "$IMAGE_SYFT_LOG" 2>/dev/null; then
                        ER_IMAGE_READ_ERROR="registry-unreachable"
                        echo "[ERROR] syft could not read the image $TARGET_IMAGE: the registry could not be reached. Check the registry host, and the proxy (HTTPS_PROXY, NO_PROXY) of a network that needs one." >&2
                    elif grep -qiE 'manifest unknown|not found|no such image|name unknown|MANIFEST_UNKNOWN|repository does not exist' "$IMAGE_SYFT_LOG" 2>/dev/null; then
                        ER_IMAGE_READ_ERROR="image-not-found"
                        echo "[ERROR] syft could not read the image $TARGET_IMAGE: no image has that name or tag. Check the spelling, the tag and the registry host." >&2
                    else
                        ER_IMAGE_READ_ERROR="read-failed"
                        case "$TARGET_IMAGE" in
                            registry:*) echo "[ERROR] syft could not read the image $TARGET_IMAGE: it does not exist, or the registry needs credentials (SYFT_REGISTRY_AUTH_USERNAME and SYFT_REGISTRY_AUTH_PASSWORD, or a docker config file in DOCKER_CONFIG). Check the name, the credentials and the network." >&2 ;;
                            *) echo "[ERROR] syft could not read the image $TARGET_IMAGE: it does not exist, or the registry needs credentials (SYFT_REGISTRY_AUTH_USERNAME and SYFT_REGISTRY_AUTH_PASSWORD, or a docker config file in DOCKER_CONFIG). With the CLI, pulling it first (docker pull) also works." >&2 ;;
                        esac
                    fi ;;
            esac
            [ -s "$IMAGE_SYFT_LOG" ] && tail -5 "$IMAGE_SYFT_LOG" >&2
            rm -f "$IMAGE_SYFT_LOG" ${IMAGE_SOURCE_TMPL:+"$IMAGE_SOURCE_TMPL"} ${IMAGE_SOURCE_JSON:+"$IMAGE_SOURCE_JSON"}
            exit 1
        fi
        rm -f "$IMAGE_SYFT_LOG"
        # Kernel modules a package owns are listed once, as that package
        # (package-owned.sh). No directory here: syft's records name each
        # file a package owns by its real path.
        # shellcheck source=docker/lib/package-owned.sh
        . "$LIBDIR/package-owned.sh"
        settle_scanned_modules "$OUTPUT_FILE" "" image "$PACKAGE_SYFT_JSON"
        DELIVERED_SYFT="$PACKAGE_SYFT_JSON"  # the declared components and the template need it too
        # An archive with no repository tag is named by syft after its path in
        # this container (/target/<file>); name it after the file instead.
        case "$TARGET_IMAGE" in
            docker-archive:/target/*|oci-archive:/target/*)
                _ar_base="${TARGET_IMAGE##*/}"; _ar_base="${_ar_base%.tar.gz}"; _ar_base="${_ar_base%.tgz}"; _ar_base="${_ar_base%.tar}"
                if jq --arg old "${TARGET_IMAGE#*:}" --arg new "$_ar_base" \
                    'if (.metadata.component.name // "") == $old then .metadata.component.name = $new else . end' \
                    "$OUTPUT_FILE" > "$OUTPUT_FILE.rename" 2>/dev/null; then
                    mv "$OUTPUT_FILE.rename" "$OUTPUT_FILE"
                else
                    rm -f "$OUTPUT_FILE.rename"
                fi ;;
        esac
        # An image saved from the engine is named by syft after the archive's
        # path and its manifest digest; name it as syft's read from the engine
        # does: the reference less any scheme, tag and digest, and the tag
        # unless it is "latest", else the digest the reference names, else
        # the manifest digest syft gave (the same one for both reads, which
        # take the image from docker save). syft's source record takes the
        # reference and what the engine lists for the image, which an archive
        # does not carry.
        if [ -n "$IMAGE_SAVED_ARCHIVE" ]; then
            _sv_ref="${TARGET_IMAGE#docker:}"
            _sv_name="${_sv_ref%%@*}"; _sv_tag=""; _sv_digest=""
            case "${_sv_name##*/}" in *:*) _sv_tag="${_sv_name##*:}"; _sv_name="${_sv_name%:*}" ;; esac
            [ "$_sv_tag" != latest ] || _sv_tag=""
            case "$_sv_ref" in *@*) _sv_digest="${_sv_ref#*@}" ;; esac
            if jq --arg old "$IMAGE_SAVED_ARCHIVE" --arg name "$_sv_name" --arg version "${_sv_tag:-$_sv_digest}" \
                'if (.metadata.component.name // "") == $old
                 then .metadata.component.name = $name
                      | if $version != "" then .metadata.component.version = $version else . end
                 else . end' "$OUTPUT_FILE" > "$OUTPUT_FILE.rename" 2>/dev/null; then
                mv "$OUTPUT_FILE.rename" "$OUTPUT_FILE"
            else
                rm -f "$OUTPUT_FILE.rename"
            fi
            if [ -n "$IMAGE_SOURCE_JSON" ] && [ -s "$IMAGE_SOURCE_JSON" ]; then
                if jq --arg ref "$_sv_ref" --arg digests "${TARGET_IMAGE_REPO_DIGESTS:-}" --arg tags "${TARGET_IMAGE_REPO_TAGS:-}" '
                    def words: [splits(" +") | select(. != "")];
                    .metadata = ((.metadata // {}) + {
                        userInput: $ref,
                        repoDigests: [$digests | words[] | select(test("^[A-Za-z0-9][A-Za-z0-9._/:-]*@sha256:[0-9a-f]{64}$"))],
                        tags: [$tags | words[] | select(test("^[A-Za-z0-9][A-Za-z0-9._/:-]*$"))]})' \
                    "$IMAGE_SOURCE_JSON" > "$IMAGE_SOURCE_JSON.engine" 2>/dev/null; then
                    mv "$IMAGE_SOURCE_JSON.engine" "$IMAGE_SOURCE_JSON"
                else
                    rm -f "$IMAGE_SOURCE_JSON.engine"
                fi
            fi
        fi
        # Pin the later reads of this image (Trivy's license scan, the file
        # view) to the digest syft read, so a tag that moves meanwhile cannot
        # give them another image. An archive is read as it is, and so is an
        # image saved from the engine, which is that image. With no digest
        # the reference is read as given, and the manifest records it as null.
        _img_socket=false; [ -S /var/run/docker.sock ] && _img_socket=true
        [ -z "$IMAGE_SAVED_ARCHIVE" ] || _img_socket=true
        ER_INPUT_IMAGE="$(bash "$LIBDIR/image-digest.sh" "$IMAGE_SOURCE_JSON" "$TARGET_IMAGE" "$_img_socket" 2>/dev/null)" || ER_INPUT_IMAGE=""
        rm -f ${IMAGE_SOURCE_TMPL:+"$IMAGE_SOURCE_TMPL"} ${IMAGE_SOURCE_JSON:+"$IMAGE_SOURCE_JSON"}
        IMAGE_READ_TARGET="$TARGET_IMAGE"
        _img_json="${ER_INPUT_IMAGE:-"{}"}"
        _img_pinned="$(jq -r '.pinned_reference // empty' <<<"$_img_json" 2>/dev/null)" || _img_pinned=""
        # What the later reads take, for the log: an image saved from the
        # engine is read from that copy whether or not a digest is known.
        _img_later_saved="${IMAGE_SAVED_ARCHIVE:+the image saved from the Docker engine}"
        case "$(jq -r '.source // empty' <<<"$_img_json" 2>/dev/null)" in
            registry|daemon|unknown)
                if [ -n "$_img_pinned" ]; then
                    IMAGE_READ_TARGET="$_img_pinned"
                    echo "[1/2] image digest: $(jq -r '.digest + (if .platform then " (" + .platform + ")" else "" end)' <<<"$ER_INPUT_IMAGE"); later reads use ${_img_later_saved:-$IMAGE_READ_TARGET}"
                elif [ -n "$IMAGE_SOURCE_JSON" ]; then
                    echo "[WARN] could not resolve the digest of $TARGET_IMAGE (no repository digest for this name, as for an image built locally, or a name that is not a plain image name): later reads use ${_img_later_saved:-the reference as given}." >&2
                fi ;;
        esac
        [ -z "$IMAGE_SAVED_ARCHIVE" ] || IMAGE_READ_TARGET="docker-archive:$IMAGE_SAVED_ARCHIVE"
        export ER_INPUT_IMAGE
        # The image's own purl (pkg:oci, with the digest above when there is
        # one): syft writes none, and the image stays in the SBOM as a component
        # once stamp-metadata.sh puts the product root above it.
        bash "$LIBDIR/image-purl.sh" "$OUTPUT_FILE" "$TARGET_IMAGE" "${ER_INPUT_IMAGE:-}" || true
        ;;

    BINARY)
        if [ -z "$TARGET_FILE" ] || [ ! -f "$TARGET_FILE" ]; then echo "[ERROR] TARGET_FILE not found: $TARGET_FILE" >&2; exit 1; fi
        echo "[1/2] syft: binary $TARGET_FILE"
        # syft's own messages (an update check that cannot reach the network,
        # for one) go to a log, not into the SBOM it writes on standard output.
        BINARY_SYFT_LOG=$(mktemp)
        if ! syft "file:$TARGET_FILE" -o "cyclonedx-json@$CDX_SPEC_VERSION" > "$OUTPUT_FILE" 2>"$BINARY_SYFT_LOG"; then
            echo "[WARN] syft binary scan failed; emitting minimal SBOM." >&2
            [ -s "$BINARY_SYFT_LOG" ] && tail -5 "$BINARY_SYFT_LOG" >&2
            FILE_INFO=$(file "$TARGET_FILE")
            cat > "$OUTPUT_FILE" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "$CDX_SPEC_VERSION",
  "version": 1,
  "metadata": { "component": { "type": "file", "name": "$(basename "$TARGET_FILE")", "version": "$PROJECT_VERSION", "description": "$FILE_INFO" } },
  "components": []
}
EOF
        fi
        rm -f "$BINARY_SYFT_LOG"
        ;;

    ROOTFS)
        if [ -z "$TARGET_DIR" ] || [ ! -d "$TARGET_DIR" ]; then echo "[ERROR] TARGET_DIR not found: $TARGET_DIR" >&2; exit 1; fi
        echo "[1/2] syft: RootFS $TARGET_DIR"
        # Skip pseudo filesystems: a live host / mounted via `--ui --mount /`
        # brings /proc, /sys, /dev and /run along (docker bind mounts recurse
        # into submounts), and walking them is slow and can error out. They
        # never hold packages, so excluding them is safe for extracted
        # rootfs trees too.
        # Capture stderr to a temp file instead of discarding it: on failure the
        # cause (permission denied, unreadable path, ...) is otherwise invisible.
        # It must stay off stdout, which carries the SBOM JSON on success.
        ROOTFS_SYFT_LOG=$(mktemp)
        DELIVERED_ROOT="$TARGET_DIR"
        # Each package's file list, to tell which files a package owns. An
        # extra: when it cannot be written, the scan is run once more without.
        _rootfs_extra=()
        PACKAGE_SYFT_JSON="$(mktemp 2>/dev/null)" && _rootfs_extra=(-o "syft-json=$PACKAGE_SYFT_JSON") || PACKAGE_SYFT_JSON=""
        # Container stores in the tree (container-stores.sh): their image layers
        # and guest systems are not the root's software. Left out unless
        # BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1; the later steps that walk
        # the tree read the same list.
        # shellcheck source=docker/lib/container-stores.sh
        . "$LIBDIR/container-stores.sh"
        BOMLENS_CONTAINER_STORES_EXCLUDED=""
        _rootfs_stores="$(container_stores_present "$TARGET_DIR")"
        if [ -n "$_rootfs_stores" ]; then
            container_stores_warn "$_rootfs_stores"
            container_stores_included || BOMLENS_CONTAINER_STORES_EXCLUDED="$_rootfs_stores"
        fi
        export BOMLENS_CONTAINER_STORES_EXCLUDED
        _rootfs_store_args=()
        while IFS= read -r _l; do if [ -n "$_l" ]; then _rootfs_store_args+=("$_l"); fi; done < <(container_store_syft_args)
        rootfs_syft() {
            syft "dir:$TARGET_DIR" -o "cyclonedx-json@$CDX_SPEC_VERSION" "$@" \
                --exclude './proc/**' --exclude './sys/**' \
                --exclude './dev/**' --exclude './run/**' \
                "${_rootfs_store_args[@]}" \
                > "$OUTPUT_FILE" 2>"$ROOTFS_SYFT_LOG"
        }
        if ! rootfs_syft "${_rootfs_extra[@]}" \
           && { [ "${#_rootfs_extra[@]}" -eq 0 ] || ! rootfs_syft; }; then
            echo "[ERROR] syft directory scan failed." >&2
            [ -s "$ROOTFS_SYFT_LOG" ] && cat "$ROOTFS_SYFT_LOG" >&2
            rm -f "$ROOTFS_SYFT_LOG"
            exit 1
        fi
        rm -f "$ROOTFS_SYFT_LOG"
        mark_container_stores_excluded "$OUTPUT_FILE"
        # Packages inside a snap (/snap/<name>/<revision>) belong to the snap's
        # own base system, not the host's distro (snap-distro.py).
        python3 "$LIBDIR/snap-distro.py" "$OUTPUT_FILE" "$TARGET_DIR" \
            || echo "[WARN] could not label the packages of snaps with their own distro." >&2
        # Kernel modules a package owns are listed once, as that package
        # (package-owned.sh).
        # shellcheck source=docker/lib/package-owned.sh
        . "$LIBDIR/package-owned.sh"
        settle_scanned_modules "$OUTPUT_FILE" "$TARGET_DIR" rootfs "$PACKAGE_SYFT_JSON"
        DELIVERED_SYFT="$PACKAGE_SYFT_JSON"  # the declared components and the template need it too
        ;;

    FIRMWARE)
        # TARGET_FILE may name a folder: a tree already unpacked, such as a root
        # filesystem with no package database (scan-firmware.sh copies it).
        if [ -z "$TARGET_FILE" ] || { [ ! -f "$TARGET_FILE" ] && [ ! -d "$TARGET_FILE" ]; }; then echo "[ERROR] TARGET_FILE not found: $TARGET_FILE" >&2; exit 1; fi
        echo "[1/2] firmware: unpack + identify $TARGET_FILE"
        # scan-firmware.sh is best-effort (always emits a valid SBOM); the empty-file
        # guard below still catches a hard failure.
        # OUT_PREFIX names the file tree and snapshot it writes. Firmware
        # binaries carry a CPE but no package purl, so Trivy alone matches
        # nothing; their CVEs come from match-cpe-index.sh, run below once every
        # CPE enrichment step has run.
        # The rootfs it picked is kept for the declared components and the
        # template of undeclared programs (DELIVERED_ROOT, removed at the end).
        DELIVERED_PARENT="$(mktemp -d 2>/dev/null)" || DELIVERED_PARENT=""
        if [ -n "$DELIVERED_PARENT" ]; then
            DELIVERED_ROOT="$DELIVERED_PARENT/rootfs"
            DELIVERED_SYFT="$DELIVERED_ROOT.syft.json"
        fi
        FW_KEEP_ROOTFS="${DELIVERED_ROOT:-}" bash "$LIBDIR/scan-firmware.sh" "$TARGET_FILE" "$OUTPUT_FILE" "$PROJECT_VERSION" "$OUT_PREFIX"
        [ -n "${DELIVERED_ROOT:-}" ] && [ -d "$DELIVERED_ROOT" ] || DELIVERED_ROOT=""
        ;;

    AIBOM)
        # AI model SBOM: the OWASP AIBOM Generator (opt-in bomlens-aibom image)
        # reads the HuggingFace model card and emits CycloneDX 1.7. The common
        # post-processing runs on it unchanged (normalize keeps the 1.7 specVersion
        # and the modelCard; notice/risk cover the model & dataset licenses). It
        # sets its own metadata.component, so no stamp pass is needed below.
        #
        # MODEL_ID is the only variable read here by name. HF_TOKEN, when the
        # caller passes one in, is consumed implicitly by huggingface_hub inside
        # the generator and the enrich step — it looks unused from this file, but
        # removing it from the environment would break private/gated models.
        if [ -z "$MODEL_ID" ]; then echo "[ERROR] MODEL_ID required for AIBOM mode." >&2; exit 1; fi
        echo "[1/2] aibom: generate AI SBOM for $MODEL_ID"
        bash "$LIBDIR/scan-aibom.sh" "$MODEL_ID" "$OUTPUT_FILE" "$PROJECT_VERSION"
        # Enrich the generated ML-BOM before normalize/validate: LFS SHA-256
        # hashes and openness signals from the HuggingFace API, plus model
        # pedigree/performance metrics harvested from cdxgen -t ai when present.
        # Best-effort — a missing network or tool just leaves those fields unfilled,
        # and the G7 conformance step then reports them honestly as not present.
        run_optional_step enrich-aibom bash "$LIBDIR/enrich-aibom.sh" "$OUTPUT_FILE" "$MODEL_ID"
        # --verify-weights (opt-in, off by default): download only the
        # pickle-format weight files (.bin/.pt/.pth/.ckpt) and run the same
        # local picklescan verification MODE=MODELFILE runs, instead of only
        # trusting the Hub's own scan. Real network + disk cost, unlike the
        # metadata-only enrich-aibom.sh step above, which is why it needs an
        # explicit opt-in. Best-effort: a network failure or missing
        # huggingface_hub degrades to "not verified" rather than failing the scan.
        if [ "${VERIFY_MODEL_WEIGHTS:-false}" = "true" ]; then
            run_optional_step verify-weights python3 "$LIBDIR/verify-model-weights.py" \
                "$OUTPUT_FILE" "$MODEL_ID"
        fi
        ;;

    DATASET)
        # A published research dataset, from a Figshare item reference. The fields
        # an SBOM wants are fields there rather than prose in a model card, and the
        # public item endpoint needs no account, so this is one stdlib script in the
        # base image: no generator, no opt-in image, and it works for whoever can
        # reach the API. It writes its own metadata.component, like AIBOM.
        # A HuggingFace dataset (hf:<owner>/<name>, as bomlens.sh and the web
        # UI normalize it) is read the way a model scan reads each dataset its
        # card names, sources included, by the same module.
        if [ -z "$DATASET_REF" ]; then echo "[ERROR] DATASET_REF required for DATASET mode." >&2; exit 1; fi
        case "$DATASET_REF" in
            hf:*)
                echo "[1/2] huggingface: describe dataset ${DATASET_REF#hf:}"
                python3 "$LIBDIR/scan-hf-dataset.py" "$DATASET_REF" "$OUTPUT_FILE" "$PROJECT_VERSION" ;;
            *)
                echo "[1/2] figshare: describe $DATASET_REF"
                python3 "$LIBDIR/scan-figshare.py" "$DATASET_REF" "$OUTPUT_FILE" "$PROJECT_VERSION" ;;
        esac
        ;;

    MODELFILE)
        # AI model SBOM built from a model FILE rather than a HuggingFace id: the
        # file's own header is the only source. No network, no generator image —
        # identify-model-file.py is stdlib-only and ships in the base image, so
        # this path works air-gapped and on a model that was never published.
        #
        # What it can fill depends on the format (GGUF carries a name, a license
        # and an architecture; safetensors usually carries only tensor shapes),
        # and a field the file does not declare is left empty rather than
        # guessed. A file it cannot identify is refused (exit 3) instead of
        # becoming a model component nobody could read.
        if [ -z "$TARGET_FILE" ] || [ ! -f "$TARGET_FILE" ]; then echo "[ERROR] TARGET_FILE not found: $TARGET_FILE" >&2; exit 1; fi
        echo "[1/2] modelfile: read $(basename "$TARGET_FILE")"
        if ! python3 "$LIBDIR/identify-model-file.py" \
                "$TARGET_FILE" "$OUTPUT_FILE" "$PROJECT_VERSION" "$PROJECT_NAME"; then
            echo "[ERROR] could not identify the model file: $(basename "$TARGET_FILE")" >&2
            exit 1
        fi
        # Does loading this file run code? pickle weights do, and no Hub scan
        # result exists for a file that was never published, so the answer has
        # to be produced here. Best-effort: a failure leaves the property unset
        # and the risk assessment then has no security axis at all, which reads
        # as "not scanned" rather than as safe.
        run_optional_step model-security python3 "$LIBDIR/scan-model-file-security.py" \
            "$OUTPUT_FILE" "$TARGET_FILE"
        ;;

    AIDECLARE)
        # A model with no hub repository and no file to read yet: the
        # publisher's declaration is the input. declare-ai-model.py writes the
        # model component and reads only what the declaration points at on the
        # hub (its base models' lineage, its datasets and their sources), so the
        # assessment and G7 run as for any AI scan. The declared values
        # themselves go into the SPDX 3.0.1 document below, not into this SBOM.
        if [ -z "${AI_DECLARATION_FILE:-}" ] || [ ! -f "$AI_DECLARATION_FILE" ]; then
            echo "[ERROR] AI_DECLARATION_FILE required for AIDECLARE mode." >&2; exit 1
        fi
        echo "[1/2] declaration: describe $PROJECT_NAME $PROJECT_VERSION"
        if ! python3 "$LIBDIR/declare-ai-model.py" "$AI_DECLARATION_FILE" "$OUTPUT_FILE" \
                "$PROJECT_NAME" "$PROJECT_VERSION"; then
            echo "[ERROR] The AI declaration could not be read (reason above). Fix the file and run again." >&2
            exit 1
        fi
        ;;

    MERGE)
        # Combine several already-generated CycloneDX SBOMs into one (e.g. a
        # server's OS rootfs layer + application layer + static-link layer).
        # MERGE_FILES is a space-separated list of container paths (read-only
        # mounts set up by bomlens.sh). merge-sbom.sh writes its own root
        # component from PROJECT_NAME/VERSION, so no stamp pass is needed below.
        if [ -z "$MERGE_FILES" ]; then echo "[ERROR] MERGE_FILES required for MERGE mode." >&2; exit 1; fi
        for _merge_in in $MERGE_FILES; do reject_too_deep "$_merge_in"; done
        echo "[1/2] Merging layered SBOMs -> $OUTPUT_FILE"
        # shellcheck disable=SC2086
        if ! MERGE_LAYER_ROOTS=true bash "$LIBDIR/merge-sbom.sh" "$OUTPUT_FILE" "$PROJECT_NAME" "$PROJECT_VERSION" $MERGE_FILES; then
            echo "[ERROR] SBOM merge failed." >&2; exit 1
        fi
        ;;

    POSTPROCESS)
        # SBOM was already generated by a cdxgen language image (bomlens.sh,
        # or a caller that ran stage 1 from the execution plan).
        echo "[1/2] Post-processing existing SBOM: $OUTPUT_FILE"
        # The input fingerprint of stage 1, for the result manifest's generate
        # step (input-fingerprint.sh): computed again from the source with
        # this image's code, and compared with the plan's when this run
        # follows one. Read before the fallback below; it never stops the run.
        # shellcheck source=docker/lib/input-fingerprint.sh
        . "$LIBDIR/input-fingerprint.sh"
        ER_INPUT_FINGERPRINT="$(input_fingerprint_for_run "${HOST_OUTPUT_DIR:-.}/bomlens-plan.json" "$OUTPUT_FILE" \
            "${SOURCE_ROOT:-/src}" "${HOST_OUTPUT_DIR:-.}" 2>/dev/null)" || ER_INPUT_FINGERPRINT=""
        # A stage 1 that exited 0 can still have come out short: a step that
        # failed inside build-prep.sh, or the generator's own fallback, is only
        # recorded in the SBOM. Read before stage 2 adds its own records. The
        # label of a post-process step is left out: a reused SBOM carries the
        # post-process record of the run that left it, not of stage 1.
        ER_STAGE1_DEGRADED=false
        if [ -s "$OUTPUT_FILE" ] && jq -e --arg pp "$ER_POSTPROCESS_STEPS" "$ER_JQ_POSTPROCESS"'
               any((.metadata | objects | .properties[]?); (.name == "bomlens:pipeline-step-failed" and ((.value | strings | er_postprocess) | not))
                   or .name == "bomlens:sbom-tool-degraded")' \
               "$OUTPUT_FILE" >/dev/null 2>&1; then
            ER_STAGE1_DEGRADED=true
        fi
        # What stage 1 did with each settings file the caller mounted
        # (bomlens-stage1-config.json, written by build-prep.sh or, for a
        # stage 1 that never started, by the engine runner). It goes into the
        # manifest as caller_config and is then removed; a record that does
        # not come from this run's stage 1 (no BOMLENS_STAGE1_EXIT, or a
        # reused stage 1) is removed unread. With required set and a file not
        # applied, the run stops here, before the fallback.
        caller_config_read
        if ! caller_config_check; then
            echo "[ERROR] a settings file the caller mounted was not applied in stage 1: $ER_CALLER_CONFIG_FAILED" >&2
            er_record caller-config failed not_applied "$ER_CALLER_CONFIG_FAILED"
            exit 1
        fi
        if [ -n "${ER_CALLER_CONFIG:-}" ] && [ "$(jq -r '.required' <<<"$ER_CALLER_CONFIG")" = true ]; then
            er_record caller-config ok
        fi
        # Static detection (bomlens.sh --detection static, or auto when a lock
        # file covers the tree): the CLI skipped stage 1 and this step reads the
        # lock file itself. A failure ends the run, and the CLI then builds.
        if [ "${BOMLENS_DETECTION:-}" = "static" ] && [ ! -s "$OUTPUT_FILE" ]; then
            echo "[1/2] static: source dir ${SOURCE_ROOT:-/src} (lock file, no build)"
            if ! generate_sbom_static "${SOURCE_ROOT:-/src}" "$OUTPUT_FILE"; then
                echo "[ERROR] static detection failed (the lock file could not be read into an SBOM)." >&2
                exit 3
            fi
            mark_sbom_detection "$OUTPUT_FILE" static "${BOMLENS_DETECTION_WHY:-}"
            mark_sbom_excluded "$OUTPUT_FILE" "${SOURCE_ROOT:-/src}"
        fi
        # A caller that ran stage 1 from the execution plan passes its exit
        # code. When stage 1 failed or left no SBOM, the manifest-only syft
        # scan takes its place, the same fallback the CLI runs, and the SBOM
        # carries the reason (bomlens:sbom-tool-degraded).
        if [ -n "${BOMLENS_STAGE1_EXIT:-}" ] && { [ "$BOMLENS_STAGE1_EXIT" != "0" ] || [ ! -s "$OUTPUT_FILE" ]; }; then
            _s1_log="${BOMLENS_STAGE1_LOG:-}"
            case "$_s1_log" in ''|*/*|.*) _s1_log="" ;; esac
            # A caller that already classified the failure (the CLI does, with
            # the same stage1_fail_reason) passes the reason itself. One that
            # never ran stage 1 (an unsupported plan) passes cdxgen-unavailable,
            # or exit code 127.
            case "${BOMLENS_STAGE1_REASON:-}" in
                oom|disk-space|tls-trust|registry-auth|npmrc-refused|network|cdxgen-crash|cdxgen-unavailable) _s1_reason="$BOMLENS_STAGE1_REASON" ;;
                *) _s1_reason="$(stage1_fail_reason "${BOMLENS_STAGE1_OOM:-}" "${_s1_log:+$HOST_OUTPUT_DIR/$_s1_log}" "$BOMLENS_STAGE1_EXIT")" ;;
            esac
            [ -n "${_BOMLENS_CLI_FALLBACK:-}" ] || [ -z "$_s1_log" ] || tls_trust_hint "cdxgen" "$HOST_OUTPUT_DIR/$_s1_log"
            # The CLI prints its own guidance for this, before and after.
            if [ -z "${_BOMLENS_CLI_FALLBACK:-}" ]; then
                echo "[WARN] stage 1 (cdxgen) did not produce an SBOM (exit ${BOMLENS_STAGE1_EXIT}, ${_s1_reason}); falling back to a manifest-only scan (direct dependencies only)." >&2
                [ "$_s1_reason" != npmrc-refused ] \
                    || echo "[WARN] $(npmrc_refused_text "${_s1_log:+$HOST_OUTPUT_DIR/$_s1_log}" "$BOMLENS_STAGE1_EXIT")" >&2
                registry_failure_advice "$_s1_reason" "$(scan_input_kind)"
            fi
            rm -f "$OUTPUT_FILE"
            read -ra _s1_exclude <<< "$(non_shipped_syft_args "${SOURCE_ROOT:-/src}")"
            if ! syft_source_scan "${SOURCE_ROOT:-/src}" "$OUTPUT_FILE" "${_s1_exclude[@]}" \
               || ! apply_node_fallback_quality_gate "$OUTPUT_FILE" "${SOURCE_ROOT:-/src}" 2 "$_s1_reason" \
                    "$([ "$_s1_reason" != npmrc-refused ] || [ -z "$_s1_log" ] || npmrc_refused_cause "$HOST_OUTPUT_DIR/$_s1_log")"; then
                rm -f "$OUTPUT_FILE"
                [ -n "${_BOMLENS_CLI_FALLBACK:-}" ] || \
                    echo "[ERROR] SBOM generation failed (stage 1), and the manifest-only fallback also failed or was discarded." >&2
                exit 1
            fi
            mark_sbom_degraded "$OUTPUT_FILE" "$_s1_reason"
            # The manifest-only scan lists exact pins only: a requirements.txt
            # of version ranges would leave almost no Python package. The
            # direct dependencies it declares are added without versions.
            _s1_pydecl="$(python3 "$LIBDIR/python-declared.py" "${SOURCE_ROOT:-/src}" "$OUTPUT_FILE" 2>/dev/null)" || _s1_pydecl=0
            [ "${_s1_pydecl:-0}" = 0 ] \
                || echo "[WARN] ${_s1_pydecl} declared Python dependenc(ies) listed without versions (bomlens:evidenceGrade=declared-only)." >&2
            mark_sbom_excluded "$OUTPUT_FILE" "${SOURCE_ROOT:-/src}"
        elif [ -s "$OUTPUT_FILE" ] && [ "${BOMLENS_STAGE1_EXIT:-}" = "0" ]; then
            # A stage 1 that wrote an SBOM although the registry refused some
            # downloads (401/403). The CLI read its log already and passes
            # _BOMLENS_REGISTRY_REFUSED; a caller running the plan passes the
            # log, read here.
            if [ -n "${_BOMLENS_CLI_FALLBACK:-}" ]; then
                [ "${_BOMLENS_REGISTRY_REFUSED:-}" != "registry-auth" ] \
                    || mark_sbom_registry_refused "$OUTPUT_FILE" registry-auth
            else
                _s1_log="${BOMLENS_STAGE1_LOG:-}"
                case "$_s1_log" in ''|*/*|.*) _s1_log="" ;; esac
                if [ -n "$_s1_log" ] && registry_auth_refused "$HOST_OUTPUT_DIR/$_s1_log"; then
                    registry_auth_hint "cdxgen" "$HOST_OUTPUT_DIR/$_s1_log" "$(scan_input_kind)"
                    mark_sbom_registry_refused "$OUTPUT_FILE" registry-auth
                fi
            fi
        fi
        if [ ! -s "$OUTPUT_FILE" ]; then
            echo "[ERROR] SBOM not found for post-processing: $OUTPUT_FILE" >&2
            echo "        (stage 1 — cdxgen language image — may have failed)"
            exit 1
        fi
        ;;

    ANALYZE)
        # A Yocto build directory that published no SPDX document at all. There is
        # no supplier document to validate or convert here — the build's own
        # records (the image package manifest, license.manifest, cve-check) are
        # read into the same CycloneDX the SPDX path produces, and the rest of the
        # pipeline continues unchanged. Set by bomlens.sh / server.py only after
        # they have established the folder is a build directory with no SBOM.
        # --components changes the SBOM, so it applies to the one this scan
        # generates from a Yocto build directory (YOCTO_FROM_BUILD) and never to
        # a received SBOM. With it, the Yocto readers also list each installed
        # package's recipe and files (YOCTO_FILES_OUT) for the
        # declared-components step below.
        if [ -n "${DECLARED_COMPONENTS_FILES:-}" ] && [ "$YOCTO_FROM_BUILD" != true ]; then
            echo "[ERROR] --components applies to a source scan and a Yocto build directory; $(basename "${ANALYZE_SBOM:-the input}") was passed with --analyze, and a received SBOM is not changed." >&2
            echo "[ERROR] Scan the Yocto build directory itself (--target <build dir>), or drop --components." >&2
            exit 1
        fi
        [ -z "${DECLARED_COMPONENTS_FILES:-}" ] || YOCTO_FILES_LIST="$(mktemp)"
        if [ -n "${YOCTO_BUILD_DIR:-}" ] && [ -z "$ANALYZE_SBOM" ]; then
            if [ ! -d "$YOCTO_BUILD_DIR" ]; then
                echo "[ERROR] YOCTO_BUILD_DIR not found: $YOCTO_BUILD_DIR" >&2; exit 1
            fi
            echo "[1/2] Reading the Yocto build's own records (no SPDX in this build)..."
            if ! YOCTO_FILES_OUT="$YOCTO_FILES_LIST" python3 "$LIBDIR/parse-yocto-manifests.py" \
                    "$YOCTO_BUILD_DIR" "$OUTPUT_FILE" "$OUT_PREFIX"; then
                echo "[ERROR] this build directory holds no image package manifest to read." >&2
                exit 1
            fi
            YOCTO_SBOM=true
        else
        # Supplier-submitted SBOM (CycloneDX or SPDX). Validate the ORIGINAL for
        # conformance, then convert to CycloneDX so the common pipeline is reused.
        if [ -z "$ANALYZE_SBOM" ] || [ ! -f "$ANALYZE_SBOM" ]; then
            echo "[ERROR] ANALYZE_SBOM not found: $ANALYZE_SBOM" >&2; exit 1
        fi
        case "$ANALYZE_SBOM" in
            *.spdx.tar.zst) : ;;
            *) reject_too_deep "$ANALYZE_SBOM" ;;
        esac
        # An SPDX 2.x archive is not a document: it is a bundle of them, and the
        # image document inside is an index listing one package. Measuring either
        # against the submission criteria would report an unparseable or almost
        # empty SBOM for something we read 36 packages out of, so the archive is
        # not judged; the SBOM read out of it is, below (YOCTO_FROM_BUILD).
        case "$ANALYZE_SBOM" in
            *.spdx.tar.zst) YOCTO_ARCHIVE=true ;;
            *)              YOCTO_ARCHIVE=false ;;
        esac
        if [ "$YOCTO_ARCHIVE" = "false" ]; then
        # Ask a package repository whether each identifier names something that
        # exists. Opt-in (PURL_RESOLVE=true) because it is the only step here
        # that needs the network, and it runs BEFORE the conformance check so
        # the report can carry its answer on an advisory row. The submitted
        # document is not touched; the answer lands in a sidecar.
        if [ "${PURL_RESOLVE:-false}" = "true" ]; then
            echo "[analyze] Looking up each PURL in its package repository..."
            run_optional_step resolve-purl python3 "$LIBDIR/resolve-purl.py" \
                "$ANALYZE_SBOM" "$OUT_PREFIX"
        fi
        if [ "$YOCTO_FROM_BUILD" != "true" ]; then
        echo "[1/2] Validating supplier SBOM (conformance, original input)..."
        # Conformance never aborts the pipeline (best-effort report).
        # BOMLENS_SBOM_SUPPLIED: the input is read before conversion, so it has
        # not been stamped bomlens:sbom-supplied yet (assess-completeness.sh).
        BOMLENS_SBOM_SUPPLIED=true run_optional_step conformance bash "$LIBDIR/validate-sbom.sh" "$ANALYZE_SBOM" "$OUT_PREFIX" "$PROJECT_NAME"
        CONFORMANCE_INPUT="$ANALYZE_SBOM"; CONFORMANCE_SUPPLIED=true
        fi
        # Describe the document the supplier actually sent, before conversion
        # rewrites it: the format and version it was written in, the tool that
        # produced it, when, and on whose authority. The result screens otherwise
        # only ever describe the CycloneDX conversion. Best-effort.
        run_optional_step describe-input python3 "$LIBDIR/describe-input-sbom.py" \
            "$ANALYZE_SBOM" "${OUT_PREFIX}_input.json" "$(basename "$ANALYZE_SBOM")"
        fi
        echo "[1/2] Converting supplier SBOM to CycloneDX..."
        # Yocto SPDX 3.0 takes a dedicated path. syft converts these documents but
        # drops every vulnerability and lists source FILES as components (measured:
        # 1000 components, 872 of them files, 0 vulnerabilities — against 35 installed
        # packages and 3188 vulnerabilities actually in the document). The parser
        # reads the installed set and the VEX judgements Yocto recorded at build time.
        # rc=3 means "not a Yocto document" and is the normal path for every other
        # supplier SBOM; any other non-zero rc is a real failure that still falls back
        # so a parser bug cannot block a scan.
        YOCTO_RC=3
        if command -v python3 >/dev/null 2>&1 && [ -f "$LIBDIR/parse-yocto-spdx.py" ]; then
            YOCTO_RC=0
            YOCTO_FILES_OUT="$YOCTO_FILES_LIST" python3 "$LIBDIR/parse-yocto-spdx.py" "$ANALYZE_SBOM" "$OUTPUT_FILE" "$OUT_PREFIX" \
                || YOCTO_RC=$?
        fi
        if [ "$YOCTO_RC" != 0 ] && [ "$YOCTO_ARCHIVE" = "true" ]; then
            # An archive is never CycloneDX or SPDX text, so the generic converter
            # has nothing to try; it would only report an unrecognized format and
            # bury the reason the archive could not be read (zstd missing, or a
            # bundle with no image document in it).
            echo "[ERROR] could not read the Yocto SPDX archive: $(basename "$ANALYZE_SBOM")" >&2
            echo "        See the [yocto-spdx] message above for what stopped it."
            exit 1
        fi
        if [ "$YOCTO_RC" = 0 ]; then
            YOCTO_SBOM=true
            [ "$YOCTO_ARCHIVE" = "true" ] && YOCTO_CPE_MATCH=true
        fi
        if [ "$YOCTO_RC" != 0 ]; then
            [ "$YOCTO_RC" = 3 ] || echo "[analyze] WARN: Yocto SPDX parser failed (rc=$YOCTO_RC); using the generic converter." >&2
            if ! bash "$LIBDIR/convert-to-cdx.sh" "$ANALYZE_SBOM" "$OUTPUT_FILE"; then
                echo "[ERROR] could not convert supplier SBOM to CycloneDX." >&2; exit 1
            fi
        fi
        fi
        # The components a Yocto reader wrote in this run, by bom-ref, for the
        # conformance check (validate-sbom.sh): a package of the build may lack
        # a SHA-512, a file name or file properties because the build did not
        # record them, which is reported as not in the source SBOM. Only for the
        # SBOM generated from a build directory, and only from this file, which
        # neither a declaration nor an input SBOM can write
        # (bomlens:identifiedBy alone could be typed into either).
        if [ "$YOCTO_SBOM" = true ] && [ "$YOCTO_FROM_BUILD" = true ]; then
            YOCTO_READER_REFS="$(mktemp)"
            if jq '[.components[]? | .["bom-ref"]? | strings] | map({(.): true}) | add // {}' "$OUTPUT_FILE" > "$YOCTO_READER_REFS" 2>/dev/null; then
                export YOCTO_READER_REFS
            else
                rm -f "$YOCTO_READER_REFS"; YOCTO_READER_REFS=""
            fi
        fi
        ;;

    *)
        echo "[ERROR] Unknown MODE: $SCAN_MODE (expected SOURCE/IMAGE/BINARY/ROOTFS/FIRMWARE/AIBOM/MODELFILE/DATASET/AIDECLARE/ANALYZE/MERGE/POSTPROCESS/UI/DIFF)" >&2
        exit 1
        ;;
esac

# The JSON copy of a CycloneDX XML input (sbom-detect.sh) is scratch, not a result.
rm -f "$(dirname "$OUTPUT_FILE")"/.sbom-xml.*.json* "$(dirname "$OUT_PREFIX")"/.sbom-xml.*.json* 2>/dev/null || true
if [ ! -s "$OUTPUT_FILE" ]; then echo "[ERROR] SBOM file is empty: $OUTPUT_FILE" >&2; exit 1; fi
echo "[INFO] SBOM ready: $OUTPUT_FILE"
_gen_count="$(jq '[.components[]?] | length' "$OUTPUT_FILE" 2>/dev/null || echo 0)"
_gen_degraded="$(jq -r '[(.metadata | objects | .properties[]?) | select(.name == "bomlens:sbom-tool-degraded") | .value] | first // empty' "$OUTPUT_FILE" 2>/dev/null)"
# A Poetry project with no poetry.lock is scanned from its exact pins only
# (build-prep.sh); when it also has ranged or table dependencies those are not
# in the SBOM, which is a partial result and is recorded as one.
_gen_poetry_partial=""; _gen_poetry_graph_failed=""
case "$SCAN_MODE" in SOURCE|POSTPROCESS)
_gen_poetry_partial="$(jq -r 'any((.metadata | objects | .properties[]?); .name == "bomlens:prep-step-applied" and .value == "poetry-requirements-partial")' "$OUTPUT_FILE" 2>/dev/null)"
# The pins' own dependencies are resolved by a second cdxgen run
# (poetry-graph); when it failed (no network, for one) they are missing too.
_gen_poetry_graph_failed="$(jq -r 'any((.metadata | objects | .properties[]?); .name == "bomlens:pipeline-step-failed" and .value == "poetry-graph")' "$OUTPUT_FILE" 2>/dev/null)"
;; esac
# A package cdxgen saw but could not name (build-prep.sh drops it): said in
# generate's detail and counted as unresolved, whatever the status.
_gen_unnamed="$(jq -r '[(.metadata | objects | .properties[]?) | select(.name == "bomlens:unnamed-packages-dropped") | .value] | first // empty' "$OUTPUT_FILE" 2>/dev/null)"
case "$_gen_unnamed" in ''|*[!0-9]*) _gen_unnamed="" ;; esac
_gen_counts="{\"components\":${_gen_count:-0}${_gen_unnamed:+,\"unresolved\":$_gen_unnamed}}"
_gen_unnamed_detail="${_gen_unnamed:+$_gen_unnamed package(s) cdxgen could not name were left out (pkg:pypi/unknown@latest)}"
if [ -n "$_gen_degraded" ]; then
    er_record generate degraded fallback "$_gen_degraded" "$ER_PHASE_STARTED" "" "$_gen_counts"
elif [ "$_gen_poetry_partial" = "true" ] || [ "$_gen_poetry_graph_failed" = "true" ]; then
    _gen_poetry_detail="Poetry project with no poetry.lock:"
    [ "$_gen_poetry_partial" = "true" ] && _gen_poetry_detail="$_gen_poetry_detail only exact pins resolved, ranged and table dependencies are missing;"
    [ "$_gen_poetry_graph_failed" = "true" ] && _gen_poetry_detail="$_gen_poetry_detail the dependencies of the pins could not be resolved (poetry-graph failed);"
    _gen_poetry_detail="${_gen_poetry_detail%;}"
    er_record generate degraded fallback "$_gen_poetry_detail${_gen_unnamed_detail:+; $_gen_unnamed_detail}" "$ER_PHASE_STARTED" "" "$_gen_counts"
else
    er_record generate ok "" "${_gen_unnamed_detail}" "$ER_PHASE_STARTED" "" "$_gen_counts"
fi
er_phase_end

# Debian packages of an image or a root filesystem take their licenses from
# Trivy, which reads the copyright files syft leaves as a hash
# (os-licenses.sh). Recorded as its own step, after generate. BOMLENS_OS_LICENSES=false turns it off (the second read
# of the image costs time); any hash is then still dropped. When Trivy cannot
# read the target, the hashes are dropped and the step is degraded.
case "$SCAN_MODE" in
    IMAGE|ROOTFS)
        _osl_target="${IMAGE_READ_TARGET:-${TARGET_IMAGE:-}}"; [ "$SCAN_MODE" = ROOTFS ] && _osl_target="$TARGET_DIR"
        _osl_started="$(er_now)"; _osl_rc=0
        if [ "${BOMLENS_OS_LICENSES:-true}" = "false" ]; then
            bash "$LIBDIR/os-licenses.sh" "$OUTPUT_FILE" "$SCAN_MODE" "$_osl_target" >/dev/null || true
            er_record os-licenses disabled
        else
            # Trivy's read of the image takes the registry credentials syft
            # was given (IMAGE_DOCKER_CONFIG), for this call only.
            _osl_out="$(BOMLENS_IMAGE_DOCKER_CONFIG="${IMAGE_DOCKER_CONFIG:-}" \
                bash "$LIBDIR/os-licenses.sh" "$OUTPUT_FILE" "$SCAN_MODE" "$_osl_target")" || _osl_rc=$?
            _osl_counts="$(printf '%s' "$_osl_out" | awk 'NF==2 {printf "{\"replaced\":%d,\"hashes_dropped\":%d}", $1, $2}')"
            case "$_osl_rc" in
                0)
                    [ -n "$_osl_counts" ] && echo "[os-licenses] $(printf '%s' "$_osl_out" | awk '{print $1" Debian package(s) from Trivy, "$2" with a file hash cleaned"}')"
                    er_record os-licenses ok "" "" "$_osl_started" "" "$_osl_counts" ;;
                1)
                    echo "[WARN] Debian package licenses: Trivy could not read the target; syft's licenses are kept, less any file hash." >&2
                    er_record os-licenses degraded unavailable "Trivy's license scan could not read the target" "$_osl_started" "" "$_osl_counts" ;;
                3)
                    echo "[WARN] Debian package licenses: Trivy is not installed; syft's licenses are kept, less any file hash." >&2
                    er_record os-licenses skipped not_installed "" "$_osl_started" "" "$_osl_counts" ;;
                4)
                    echo "[WARN] Debian package licenses: Trivy read the target but gave no Debian package a license; syft's are kept, less any file hash." >&2
                    er_record os-licenses degraded unavailable "Trivy gave no Debian package a license" "$_osl_started" "" "$_osl_counts" ;;
                *)
                    echo "[WARN] Debian package licenses: the step failed; the SBOM is left as syft wrote it." >&2
                    er_record os-licenses failed failed "" "$_osl_started" ;;
            esac
        fi ;;
esac

# Warn (don't fail) when the SBOM has no components. A genuine no-dependency
# project can legitimately be empty, but more often this means the scan saw
# nothing — a missing lockfile or an empty/unshared source mount.
# Run after the vendored-source step when that step runs, since it can add the components.
warn_empty_sbom() {
    if command -v jq >/dev/null 2>&1; then
        COMP_COUNT=$(jq '[.components[]?] | length' "$OUTPUT_FILE" 2>/dev/null || echo 0)
        if [ "${COMP_COUNT:-0}" -eq 0 ]; then
            echo "[WARN] SBOM has 0 components — the scan may have found nothing (missing lockfile or empty source)." >&2
            # The npm production set was resolved, so the project declares no
            # runtime dependencies; its development-only ones are left out.
            if jq -e '((.metadata | objects | .properties) // []) | any(.name == "bomlens:prep-step-applied" and .value == "npm-production-set") and (any(.name == "bomlens:pipeline-step-failed" and .value == "npm-production-set") | not)' "$OUTPUT_FILE" >/dev/null 2>&1; then
                echo "       The lock file was read: this project has no runtime dependencies, and its development-only dependencies are left out."
                echo "       Set BOMLENS_INCLUDE_DEV_DEPENDENCIES=1 to list them as well."
            fi
            # A directory --target that is not itself a root filesystem but
            # has one a level or two below it (a delivery folder wrapping the
            # actual rootfs) is a common way this ends up empty -- cdxgen has
            # nothing to read there. bomlens.sh already found this on the host
            # (nested_rootfs_hint) and names it here only now that the scan is
            # confirmed empty, not on sight of the folder alone: a source repo
            # that happens to hold a rootfs-shaped fixture, but still resolves
            # real components, must never see this note. Validated the same way
            # as BOMLENS_RUN_INPUT: an unexpected character degrades to no note,
            # never to an unsafe value echoed verbatim.
            if [ -n "${NESTED_ROOTFS_HINT:-}" ] \
               && printf '%s' "$NESTED_ROOTFS_HINT" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._/ -]*$' \
               && ! printf '%s' "$NESTED_ROOTFS_HINT" | grep -q '\.\.'; then
                echo "       $NESTED_ROOTFS_HINT (inside the scanned folder) looks like a root filesystem."
                echo "       If that folder is the actual delivery, re-run with --target pointed at it directly."
            fi
        fi
    fi
}
# Open source copied into a CMake project without a license file of its own:
# cdxgen nests it under the scanned project, or writes nothing when it found
# nothing else (vendored-subprojects.py). Before the empty check and the
# enrichment below, which treat it as any other copied library.
case "${SCAN_MODE:-}" in
    SOURCE|POSTPROCESS)
        if [ -f "${SOURCE_ROOT:-/src}/CMakeLists.txt" ]; then
            run_optional_step vendored-subprojects python3 "$LIBDIR/vendored-subprojects.py" "$OUTPUT_FILE" "${SOURCE_ROOT:-/src}"
        fi ;;
esac
_empty_check_after_vendored=false
case "${SCAN_MODE:-}" in
    SOURCE|POSTPROCESS)
        if [ "${IDENTIFY_VENDORED:-false}" = "true" ] && [ -d "${SOURCE_ROOT:-/src}" ]; then
            _empty_check_after_vendored=true
        fi ;;
esac
[ "$_empty_check_after_vendored" = "true" ] || warn_empty_sbom

# ========================================================
# Source-tree enrichment (vendored OSS, CocoaPods) below only applies to a real
# source scan: the CLI source scan (MODE=POSTPROCESS, tree at /src) or the web-UI
# source scan (MODE=SOURCE, SOURCE_ROOT). Every other mode (ANALYZE/MERGE/IMAGE/
# BINARY/ROOTFS/FIRMWARE/AIBOM) may still have an unrelated tree mounted at /src —
# the web UI mounts its host dir there for EVERY mode, so an ANALYZE of a supplier
# SBOM would otherwise scan the server's own working tree and merge stray
# components into the result. Gate both steps on the source-scan modes, mirroring
# the source-file-tree gate below (case "$SCAN_MODE").
case "$SCAN_MODE" in
    SOURCE|POSTPROCESS) SOURCE_SCAN=true ;;
    *) SOURCE_SCAN=false ;;
esac

# BomLens result folders in the scanned tree (result-folders.sh): an earlier
# scan's results in a subfolder of the scanned folder, or this run's own output
# folder inside it. Worked out once here and passed to every step that reads
# the tree file by file (BOMLENS_RESULT_FOLDERS), each of which leaves them out
# and names them in the log; the manifest gives them as the detail of those
# steps (RESULT_FOLDERS_DETAIL).
unset BOMLENS_RESULT_FOLDERS
RESULT_FOLDERS_DETAIL=""
if [ "$SOURCE_SCAN" = "true" ] && [ -d "${SOURCE_ROOT:-/src}" ]; then
    # shellcheck source=docker/lib/result-folders.sh
    . "$LIBDIR/result-folders.sh"
    BOMLENS_RESULT_FOLDERS="$(result_folders "${SOURCE_ROOT:-/src}")"
    export BOMLENS_RESULT_FOLDERS
    if [ -n "$BOMLENS_RESULT_FOLDERS" ]; then
        RESULT_FOLDERS_DETAIL="left out, BomLens result folders: $(printf '%s\n' "$BOMLENS_RESULT_FOLDERS" | sed 's#$#/#' | paste -sd, - | sed 's/,/, /g')"
    fi
fi
# result_folders_detail [detail]: a step's detail with RESULT_FOLDERS_DETAIL
# after it ("; " between the two when both are there).
result_folders_detail() {
    if [ -n "${1:-}" ] && [ -n "$RESULT_FOLDERS_DETAIL" ]; then
        printf '%s; %s' "$1" "$RESULT_FOLDERS_DETAIL"
    else
        printf '%s' "${1:-$RESULT_FOLDERS_DETAIL}"
    fi
}

# (Runs ahead of the vendored merge below: merge-sbom.sh drops the document's
# metadata properties, the degraded mark the version-catalog step needs.)
CATALOG_SRC="${SOURCE_ROOT:-/src}"
# An Android project whose Gradle wrapper cannot run on the SDK image's Java 21:
# the scan told so before it started (android_wrapper_jdk_check); record it on
# the SBOM too, as a failed resolution step, so the result is graded partial and
# the report names the cause.
if [ "$SOURCE_SCAN" = "true" ] && [ -d "$CATALOG_SRC" ] && [ -f "$OUTPUT_FILE" ] \
   && [ "$(detect_lang "$CATALOG_SRC")" = "android" ]; then
    android_wrapper_jdk_check "$CATALOG_SRC" quiet
    # Only when the Gradle build did not deliver: the scan fell back to a
    # manifest-only read, or a Gradle step failed. A wrapper that ran fine
    # (a custom image, a newer JDK) leaves the result as it is.
    if [ -n "$ANDROID_WRAPPER_JDK_BAD" ] \
       && jq -e '((.metadata | objects | .properties) // []) | any((.name == "bomlens:sbom-tool-degraded") or (.name == "bomlens:pipeline-step-failed" and (.value == "gradle-dependencies" or .value == "gradle-packages" or .value == "android-release-classpath")))' "$OUTPUT_FILE" >/dev/null 2>&1; then
        mark_pipeline_warning "$OUTPUT_FILE" "gradle-wrapper-jdk"
    fi
fi
# ========================================================
# Gradle version catalog (gradle/libs.versions.toml). When the Gradle build did
# not run (the syft fallback above: no Docker, or cdxgen failed), a project that
# declares its dependencies in a version catalog comes back with none, because
# syft reads no catalog. Read the catalog directly and add what it declares,
# tagged bomlens:source=version-catalog. This is a list of declarations, not of
# what the build uses, so the result keeps its bomlens:sbom-tool-degraded mark
# and stays graded partial. Components are added into the document itself (not
# through merge-sbom.sh, which rewrites the root and drops the document's
# metadata properties, the degraded mark among them), skipping a purl already
# there.
# ========================================================
if [ "$SOURCE_SCAN" = "true" ] && [ -d "$CATALOG_SRC" ] && [ -f "$OUTPUT_FILE" ] \
   && ls "$CATALOG_SRC"/gradle/*.versions.toml >/dev/null 2>&1 \
   && jq -e '((.metadata | objects | .properties) // []) | any(.name == "bomlens:sbom-tool-degraded")' "$OUTPUT_FILE" >/dev/null 2>&1 \
   && ! jq -e 'any(.components[]?; (.properties // []) | any(.name == "bomlens:source" and .value == "version-catalog"))' "$OUTPUT_FILE" >/dev/null 2>&1; then
    CATALOG_SBOM="${OUT_PREFIX}_version-catalog.cdx.json"
    if bash "$LIBDIR/gradle-version-catalog.sh" "$CATALOG_SRC" "$CATALOG_SBOM" "$PROJECT_VERSION"; then
        if jq --slurpfile cat "$CATALOG_SBOM" '
              (([.components[]?.purl] | map(select(. != null))) ) as $have
              | .components = ((.components // []) + [ $cat[0].components[]? | select(.purl as $p | $have | index($p) | not) ])' \
              "$OUTPUT_FILE" > "${OUTPUT_FILE}.catalog.tmp" 2>/dev/null; then
            mv "${OUTPUT_FILE}.catalog.tmp" "$OUTPUT_FILE"
            echo "[INFO] Version catalog: added $(jq '[.components[]? | select((.properties // []) | any(.name == "bomlens:source" and .value == "version-catalog"))] | length' "$OUTPUT_FILE") declared librar(ies) from gradle/*.versions.toml. They are declarations, not a resolved dependency graph; the result stays marked incomplete."
        else
            rm -f "${OUTPUT_FILE}.catalog.tmp"
            echo "[WARN] Could not add the version catalog libraries; keeping the SBOM as it was." >&2
        fi
    fi
    rm -f "$CATALOG_SBOM"
fi

# ========================================================
# Vendored open source (opt-in, SCANOSS) — only meaningful for a source tree.
# Runs for both the CLI source scan (MODE=POSTPROCESS, tree mounted at /src) and
# the web-UI source scan (SOURCE mode, SOURCE_ROOT). When enabled, identify the
# open source copied straight into the sources and merge it into the SBOM before
# stamping/normalizing, so the PURL->CPE fix and the security scan pick it up.
# When disabled, suggest-vendored.sh decides whether to nudge the user (C/C++,
# no package manager, near-empty scan) — off-by-default discovery.
# ========================================================
VENDORED_SRC="${SOURCE_ROOT:-/src}"
if [ "$SOURCE_SCAN" = "true" ] && [ "${IDENTIFY_VENDORED:-false}" = "true" ] && [ -d "$VENDORED_SRC" ]; then
    echo "[INFO] Identifying vendored open source (SCANOSS)..."
    VEND_SBOM="${OUT_PREFIX}_vendored.cdx.json"
    _vend_started="$(er_now)"
    _vend_status=failed
    # The web UI asks to keep the match result, for its review page and the decisions upload.
    if [ "${BOMLENS_KEEP_MATCHES:-}" = "true" ]; then
        export SCANOSS_RAW_OUT="${OUT_PREFIX}_vendored_raw.json"
        rm -f "$SCANOSS_RAW_OUT"
    fi
    # The decisions file given for this scan, for the vendored step (match-decisions.sh).
    match_decisions_begin
    if run_vendored_step "$VENDORED_SRC" "$VEND_SBOM" "$PROJECT_VERSION"; then
        _vend_status=ok
        VEND_N=$(jq '[.components[]?] | length' "$VEND_SBOM" 2>/dev/null || echo 0)
        # Reconcile against the package-manager scan before merging: drop vendored
        # matches whose name a cdxgen/syft component already carries, and fill in
        # the version of one the scan had listed by name only (see
        # reconcile-vendored.sh). Prevents duplicate pkg:github components / false
        # CVEs when this option is enabled on a normal managed project. The scan's
        # SBOM is copied first: the fill changes it, and a failed merge puts it back.
        PREFILL_SBOM=""
        if [ "${VEND_N:-0}" -gt 0 ]; then
            PREFILL_SBOM="${OUTPUT_FILE}.prefill"
            cp -p "$OUTPUT_FILE" "$PREFILL_SBOM" 2>/dev/null || cp "$OUTPUT_FILE" "$PREFILL_SBOM" 2>/dev/null \
                || { rm -f "$PREFILL_SBOM"; PREFILL_SBOM=""; }
            DROPPED_N=$(bash "$LIBDIR/reconcile-vendored.sh" "$OUTPUT_FILE" "$VEND_SBOM") || DROPPED_N=0
            [ "${DROPPED_N:-0}" -gt 0 ] && echo "[INFO] vendored: reconciled ${DROPPED_N} match(es) already covered by the package-manager scan."
            VEND_N=$(jq '[.components[]?] | length' "$VEND_SBOM" 2>/dev/null || echo 0)
        fi
        if [ "${VEND_N:-0}" -gt 0 ]; then
            echo "[INFO] vendored components identified: $VEND_N — merging into SBOM."
            if bash "$LIBDIR/merge-sbom.sh" "${OUTPUT_FILE}.merged" "$PROJECT_NAME" "$PROJECT_VERSION" "$OUTPUT_FILE" "$VEND_SBOM"; then
                mv "${OUTPUT_FILE}.merged" "$OUTPUT_FILE"
            else
                echo "[WARN] merge of vendored components failed; keeping the original SBOM." >&2
                _vend_status=failed
                rm -f "${OUTPUT_FILE}.merged"
                [ -z "$PREFILL_SBOM" ] || [ ! -s "$PREFILL_SBOM" ] || mv -f "$PREFILL_SBOM" "$OUTPUT_FILE"
            fi
        elif [ -n "$PREFILL_SBOM" ] && [ -s "$PREFILL_SBOM" ] && ! cmp -s "$PREFILL_SBOM" "$OUTPUT_FILE"; then
            echo "[INFO] vendored: every match was filled into, or covered by, a component the scan already listed; nothing is left to merge."
        else
            echo "[INFO] no new vendored open source to add (after reconciliation)."
        fi
        [ -z "$PREFILL_SBOM" ] || rm -f "$PREFILL_SBOM"
        PREFILL_SBOM=""
    fi
    _vend_reason=""
    if [ "$_vend_status" = failed ]; then _vend_reason=failed; fi
    match_decisions_end "$_vend_status" "$_vend_reason" "$VEND_SBOM"
    er_record vendored "$MD_STATUS" "$MD_REASON" "$(result_folders_detail "$MD_DETAIL")" "$_vend_started"
    # The review pages and data are written now, while the sources they quote are at hand.
    if [ "${BOMLENS_KEEP_MATCHES:-}" = "true" ] && [ -s "${OUT_PREFIX}_vendored_raw.json" ]; then
        bash "$LIBDIR/write-match-review.sh" "$OUT_PREFIX" "$VENDORED_SRC"
    fi
    handback_vendored_files
elif [ "$SOURCE_SCAN" = "true" ] && [ "${IDENTIFY_VENDORED:-false}" = "true" ]; then
    er_record vendored skipped no_input "no source tree at $VENDORED_SRC"
elif [ "$SOURCE_SCAN" = "true" ]; then
    er_record vendored disabled
    if [ -d "$VENDORED_SRC" ]; then
        run_optional_step suggest-vendored bash "$LIBDIR/suggest-vendored.sh" "$OUTPUT_FILE" "$VENDORED_SRC"
    fi
fi
[ "$_empty_check_after_vendored" != "true" ] || warn_empty_sbom

# ========================================================
# CocoaPods (iOS) — cdxgen's swift language image has no `pod` CLI, so a CocoaPods
# project comes back with zero components. syft parses Podfile.lock offline (no `pod`,
# no network); fill the gap here for the CLI source scan (/src) and the web-UI source
# scan (SOURCE_ROOT), and merge before normalize/security so CVE/notice generation picks
# the pods up. No-op when the main scan already carries pkg:cocoapods components (e.g. a
# future pod-capable image), so this never double-counts.
# ========================================================
COCOA_SRC="${SOURCE_ROOT:-/src}"
if [ "$SOURCE_SCAN" = "true" ] && [ -d "$COCOA_SRC" ] \
   && find "$COCOA_SRC" -type f -name Podfile.lock -not -path '*/Pods/*' 2>/dev/null | grep -q .; then
    HAS_COCOA=$(jq '[.components[]? | select((.purl // "") | startswith("pkg:cocoapods/"))] | length' "$OUTPUT_FILE" 2>/dev/null || echo 0)
    if [ "${HAS_COCOA:-0}" -eq 0 ]; then
        echo "[INFO] Identifying CocoaPods dependencies from Podfile.lock (syft)..."
        COCOA_SBOM="${OUT_PREFIX}_cocoapods.cdx.json"
        _cocoa_started="$(er_now)"
        _cocoa_status=failed
        # The licence lookup (the trunk podspecs) is a step of its own: a lookup
        # that got no answer leaves the pods with no licence, which the result
        # manifest and the SBOM (bomlens:pipeline-step-failed, read by the
        # closing summary and the web UI) record. It does not change the
        # completeness grade, the same as the other licence lookups.
        _cocoa_lic="$(mktemp)"
        _cocoa_merged=""
        if COCOAPODS_LICENSE_RESULT="$_cocoa_lic" bash "$LIBDIR/identify-cocoapods.sh" "$COCOA_SRC" "$COCOA_SBOM" "$PROJECT_VERSION"; then
            _cocoa_status=ok
            COCOA_N=$(jq '[.components[]?] | length' "$COCOA_SBOM" 2>/dev/null || echo 0)
            if [ "${COCOA_N:-0}" -gt 0 ]; then
                echo "[INFO] CocoaPods components identified: $COCOA_N — merging into SBOM."
                if bash "$LIBDIR/merge-sbom.sh" "${OUTPUT_FILE}.merged" "$PROJECT_NAME" "$PROJECT_VERSION" "$OUTPUT_FILE" "$COCOA_SBOM"; then
                    mv "${OUTPUT_FILE}.merged" "$OUTPUT_FILE"
                    _cocoa_merged=1
                else
                    echo "[WARN] merge of CocoaPods components failed; keeping the original SBOM." >&2
                    _cocoa_status=failed
                    rm -f "${OUTPUT_FILE}.merged"
                fi
            fi
        fi
        er_record cocoapods "$_cocoa_status" "$([ "$_cocoa_status" = failed ] && echo failed)" "" "$_cocoa_started"
        if [ -n "$_cocoa_merged" ] && [ -s "$_cocoa_lic" ]; then
            _cocoa_lic_status="$(jq -r '.status // empty' "$_cocoa_lic" 2>/dev/null)"
            case "$_cocoa_lic_status" in
                ok|degraded|failed|skipped|disabled)
                    er_record cocoapods-licenses "$_cocoa_lic_status" \
                        "$(jq -r '.reason // empty' "$_cocoa_lic" 2>/dev/null)" \
                        "$(jq -r '.detail // empty' "$_cocoa_lic" 2>/dev/null)" "$_cocoa_started" "" \
                        "$(jq -c '.counts // empty' "$_cocoa_lic" 2>/dev/null)"
                    case "$_cocoa_lic_status" in
                        degraded|failed)
                            mark_pipeline_warning "$OUTPUT_FILE" cocoapods-licenses ;;
                    esac ;;
            esac
        fi
        rm -f "$_cocoa_lic"
    fi
fi

# ========================================================
# conda environment.yml dependencies. identify-conda.py already ran in
# build-prep.sh (stage 1, before cdxgen), not here: whether cdxgen's python
# cataloger gets excluded has to be decided before cdxgen runs, and only when
# the parse actually produced something (see identify-conda.py's own header
# and build-prep.sh's own conda block for why). This step reads that already-
# written sidecar and merges it in -- the same /out directory both stages
# mount, so it is still here to read. Re-parsing environment.yml a second
# time would only ever reproduce the same result, since nothing about the
# source tree changes between the two stages. No-op when the main scan
# already carries a pkg:layer=conda component, so this never double-counts.
# ========================================================
CONDA_SBOM="${OUT_PREFIX}_conda.cdx.json"
if [ -f "$CONDA_SBOM" ]; then
    HAS_CONDA=$(jq '[.components[]? | select(.properties[]? | select(.name=="bomlens:layer" and .value=="conda"))] | length' "$OUTPUT_FILE" 2>/dev/null || echo 0)
    if [ "${HAS_CONDA:-0}" -eq 0 ]; then
        CONDA_N=$(jq '[.components[]?] | length' "$CONDA_SBOM" 2>/dev/null || echo 0)
        if [ "${CONDA_N:-0}" -gt 0 ]; then
            echo "[INFO] conda environment.yml dependencies identified: $CONDA_N, merging into SBOM."
            if bash "$LIBDIR/merge-sbom.sh" "${OUTPUT_FILE}.merged" "$PROJECT_NAME" "$PROJECT_VERSION" "$OUTPUT_FILE" "$CONDA_SBOM"; then
                mv "${OUTPUT_FILE}.merged" "$OUTPUT_FILE"
            else
                echo "[WARN] merge of conda components failed; keeping the original SBOM." >&2
                rm -f "${OUTPUT_FILE}.merged"
            fi
        fi
    fi
fi

# ========================================================
# Modelica (.mo) library dependencies — cdxgen has no Modelica cataloger, so a
# Modelica project (OpenModelica/Dymola sources) scans to zero components even
# though the file itself already states what it depends on: a package's
# annotation(uses(...)) block names each external library with its version.
# identify-modelica.py parses that structurally, the same way identify-
# cocoapods.sh parses Podfile.lock, for the CLI source scan (/src) and the
# web-UI source scan (SOURCE_ROOT). No-op when the main scan already carries
# a pkg:layer=modelica component, so this never double-counts.
# ========================================================
MODELICA_SRC="${SOURCE_ROOT:-/src}"
if [ "$SOURCE_SCAN" = "true" ] && [ -d "$MODELICA_SRC" ] \
   && find "$MODELICA_SRC" -type f -name '*.mo' 2>/dev/null | grep -q .; then
    HAS_MODELICA=$(jq '[.components[]? | select(.properties[]? | select(.name=="bomlens:layer" and .value=="modelica"))] | length' "$OUTPUT_FILE" 2>/dev/null || echo 0)
    if [ "${HAS_MODELICA:-0}" -eq 0 ]; then
        echo "[INFO] Identifying Modelica library dependencies (uses() annotation)..."
        MODELICA_SBOM="${OUT_PREFIX}_modelica.cdx.json"
        if command -v python3 >/dev/null 2>&1 \
           && python3 "$LIBDIR/identify-modelica.py" "$MODELICA_SRC" "$MODELICA_SBOM" "$PROJECT_VERSION"; then
            MODELICA_N=$(jq '[.components[]?] | length' "$MODELICA_SBOM" 2>/dev/null || echo 0)
            if [ "${MODELICA_N:-0}" -gt 0 ]; then
                echo "[INFO] Modelica library dependencies identified: $MODELICA_N — merging into SBOM."
                if bash "$LIBDIR/merge-sbom.sh" "${OUTPUT_FILE}.merged" "$PROJECT_NAME" "$PROJECT_VERSION" "$OUTPUT_FILE" "$MODELICA_SBOM"; then
                    mv "${OUTPUT_FILE}.merged" "$OUTPUT_FILE"
                else
                    echo "[WARN] merge of Modelica components failed; keeping the original SBOM." >&2
                    rm -f "${OUTPUT_FILE}.merged"
                fi
            fi
        fi
    fi
fi

# ========================================================
# Conan: the packages a recipe requires (libpng requires zlib) are not in
# conanfile.txt, which is all cdxgen reads. conan-graph.py resolves the graph
# with the conan client this image carries (recipes only, nothing is built)
# and corrects the Conan packages from it: added dependencies, recipe
# licenses, build and test requirements removed, the dependency tree. Offline
# or with the remote unreachable it logs why and changes nothing.
# ========================================================
CONAN_SRC="${SOURCE_ROOT:-/src}"
if [ "$SOURCE_SCAN" = "true" ] && [ -f "$CONAN_SRC/conanfile.txt" ] && [ -f "$OUTPUT_FILE" ] \
   && command -v python3 >/dev/null 2>&1; then
    python3 "$LIBDIR/conan-graph.py" "$CONAN_SRC" "$OUTPUT_FILE" \
        || echo "[WARN] the Conan graph step failed; keeping the packages conanfile.txt lists." >&2
fi

# ========================================================
# A source tree that declares dependencies (a manifest or lock file that lists
# some, outside the non-shipped folders) yet ends with no component did not get
# scanned the way it asked: a Poetry project with no lock file is the measured
# case. Decided here, after every step that can still add components
# (vendored, CocoaPods, conda, Modelica), on the final count. It reads the same
# as a project with nothing to declare unless it is said, so it is recorded on
# the SBOM (bomlens:sbom-empty-with-manifests) and in the result manifest.
# ========================================================
if [ "$SOURCE_SCAN" = "true" ] && [ -d "${SOURCE_ROOT:-/src}" ] \
   && [ "$(jq '[.components[]?] | length' "$OUTPUT_FILE" 2>/dev/null || echo 1)" = "0" ]; then
    _empty_manifests="$(source_manifests "${SOURCE_ROOT:-/src}" 5)"
    # A package.json that declares only devDependencies is not counted above:
    # a source scan leaves development dependencies out by default, so the
    # empty SBOM is that exclusion and is said as such (not as a folder with
    # nothing to scan). Asked to keep them (BOMLENS_INCLUDE_DEV_DEPENDENCIES
    # or BOMLENS_NODE_FULL_GRAPH), the file declares dependencies the scan
    # did not resolve.
    _empty_devonly=""
    if [ -z "$_empty_manifests" ]; then
        _empty_devonly="$(source_dev_only_manifests "${SOURCE_ROOT:-/src}" 5)"
        if [ -n "$_empty_devonly" ]; then
            case "${BOMLENS_INCLUDE_DEV_DEPENDENCIES:-}:${BOMLENS_NODE_FULL_GRAPH:-}" in
                1:*|true:*|*:1|*:true)
                    _empty_manifests="$(printf '%s\n' "$_empty_devonly" | tr ';' '\n' | sed -n 's/^ *\(.*\) devDependencies: .*/\1/p' | paste -sd, - | sed 's/,/, /g')"
                    _empty_devonly="" ;;
            esac
        fi
    fi
    if [ -n "$_empty_devonly" ]; then
        echo "[WARN] the source declares only development dependencies ($_empty_devonly), which a source scan leaves out by default, so the SBOM has no components. List them with BOMLENS_INCLUDE_DEV_DEPENDENCIES=1." >&2
        mark_document_status "$OUTPUT_FILE" "bomlens:sbom-empty-all-excluded" "$_empty_devonly"
        er_record generate degraded no_components "every declared dependency is a development dependency, left out by default; $_empty_devonly" "" "" "{\"components\":0}"
    elif [ -n "$_empty_manifests" ]; then
        # Components build-prep left out on purpose (development-only, or modules
        # that are not deployed): the dependencies were resolved, then dropped.
        _empty_excluded="$(jq -r '[(.metadata | objects | .properties[]?) | select(.name == "bomlens:excluded-components") | .value | strings | select(length > 0)] | first // ""' "$OUTPUT_FILE" 2>/dev/null)"
        if [ -n "$_empty_excluded" ]; then
            echo "[WARN] every dependency the source declares ($_empty_manifests) was left out as development-only or not deployed, so the SBOM has no components. List them with BOMLENS_INCLUDE_DEV_DEPENDENCIES=1 (left out: $_empty_excluded)." >&2
            mark_document_status "$OUTPUT_FILE" "bomlens:sbom-empty-all-excluded" "$_empty_manifests"
            er_record generate degraded no_components "all declared dependencies were left out as development-only or not deployed; manifests found: $_empty_manifests" "" "" "{\"components\":0}"
        else
            echo "[WARN] the source declares dependencies ($_empty_manifests) but the SBOM has no components; the scan did not resolve them." >&2
            mark_document_status "$OUTPUT_FILE" "bomlens:sbom-empty-with-manifests" "$_empty_manifests"
            # The resolver steps that failed, which are most often why (a Gradle
            # or pip step that could not run), from the SBOM build-prep stamped.
            _empty_failed="$(jq -r '[(.metadata | objects | .properties[]?) | select(.name == "bomlens:pipeline-step-failed") | .value] | unique | join(", ")' "$OUTPUT_FILE" 2>/dev/null)"
            er_record generate degraded no_components "manifests found: $_empty_manifests${_empty_failed:+; steps that failed: $_empty_failed}" "" "" "{\"components\":0}"
        fi
    fi
fi

# ========================================================
# A Gradle build whose declared dependencies cdxgen did not resolve, found
# by build-prep.sh (the gradle-packages step), while other files may still
# have added components. The generate step already reads degraded from the
# label; this says it where the run is watched. A supplier's SBOM (ANALYZE,
# MERGE) carries the record of its own run and is not read.
# ========================================================
if [ "$SCAN_MODE" != "ANALYZE" ] && [ "$SCAN_MODE" != "MERGE" ] \
   && jq -e 'any((.metadata | objects | .properties[]?); .name == "bomlens:pipeline-step-failed" and .value == "gradle-packages")' "$OUTPUT_FILE" >/dev/null 2>&1; then
    echo "[WARN] the Gradle build declares dependencies but cdxgen resolved no Gradle package, so the SBOM lacks them. Run './gradlew dependencies' for each subproject to see what Gradle reports." >&2
fi

# ========================================================
# Common pipeline: normalize / deep-license / notice / security / sign
# ========================================================
ARTIFACTS=("$OUTPUT_FILE")

# Copy every artifact accumulated in ARTIFACTS so far to HOST_OUTPUT_DIR.
# Called after each pipeline stage below (not just once at the very end): a
# scan can run for minutes (cdxgen, Trivy, an AI-model pull), and a kill,
# an OOM, or a real power loss during any of them used to discard even a
# fully-finished BOM, because nothing reached the host mount until the last
# line of this script ran. Idempotent — re-copying an unchanged file is a
# harmless no-op, and re-copying a file this stage just rewrote in place
# (stamp/normalize/enrich all edit "$OUTPUT_FILE") picks up the latest content.
sync_artifacts() {
    if [ -n "$HOST_OUTPUT_DIR" ] && [ -d "$HOST_OUTPUT_DIR" ]; then
        for art in "${ARTIFACTS[@]}"; do
            [ -f "$art" ] || continue
            dest="$HOST_OUTPUT_DIR/$(basename "$art")"
            if [ "$art" -ef "$dest" ]; then
                : # already the host path (e.g. POSTPROCESS writing in place)
            elif cp "$art" "$HOST_OUTPUT_DIR/" 2>/dev/null; then
                echo "[SUCCESS] copied: $dest"
            else
                echo "[WARN] copy failed for $art (available in container at: $art)" >&2
                continue
            fi
            if owner_handback_wanted; then
                chown "${HOST_UID}:${HOST_GID}" "$dest" 2>/dev/null || true
            fi
        done
    elif [ -z "${_WARNED_NO_HOST_OUTPUT:-}" ]; then
        echo "[WARN] HOST_OUTPUT_DIR not set/accessible. Artifacts at: $(pwd)" >&2
        _WARNED_NO_HOST_OUTPUT=1
    fi
}
sync_artifacts

# Stamp the BOM's root component with the caller's --project/--version. ROOTFS is
# stamped too: syft names a `dir:` scan's root component after the scan path
# (/target), which is meaningless and leaks the container mount path — the same
# leak stamp-metadata.sh fixes for cdxgen. IMAGE/BINARY/FIRMWARE are stamped with
# --keep-target: the scanned image, file or firmware the scanner wrote as the
# root stays in components[] (purl, digest and hashes included) and the stamped
# root depends on it. ANALYZE/MERGE keep their own root (a supplier's own
# identifier we must preserve, or, for MERGE, the project root merge-sbom.sh
# already wrote). See stamp-metadata.sh for the rationale.
case "$SCAN_MODE" in
    IMAGE|BINARY|FIRMWARE)
        # Fail closed like the source stamp below: an SBOM whose root does not
        # carry the product name is not delivered.
        er_phase stamp-metadata
        bash "$LIBDIR/stamp-metadata.sh" --keep-target "$OUTPUT_FILE" "$PROJECT_NAME" "$PROJECT_VERSION"
        er_record stamp-metadata ok "" "" "$ER_PHASE_STARTED"
        er_phase_end
        ;;
    SOURCE|POSTPROCESS|ROOTFS)
        # Outbound licence: what the project itself ships under, which decides
        # whether the licence-conflict check runs at all. cdxgen fills this from
        # package.json for npm and leaves it empty everywhere else, so a Maven
        # project with a perfectly good <licenses> block in its pom.xml used to be
        # told no outbound licence was declared — the user had to repeat it with
        # --license. Read the manifest here instead. An explicit --license still
        # wins, and a manifest we cannot read confidently yields nothing, which
        # leaves the check off rather than inventing a licence to compare against.
        # Set only below, when the licence is read from the manifest.
        unset PROJECT_LICENSE_FROM_MANIFEST
        if [ -z "${PROJECT_LICENSE:-}" ] && command -v python3 >/dev/null 2>&1; then
            _lic_src="${SOURCE_ROOT:-/src}"
            [ -d "$_lic_src" ] || _lic_src=""
            if [ -n "$_lic_src" ]; then
                _detected="$(python3 "$LIBDIR/detect-project-license.py" "$_lic_src" 2>/dev/null || true)"
                if [ -n "$_detected" ]; then
                    PROJECT_LICENSE="$_detected"
                    PROJECT_LICENSE_FROM_MANIFEST=1
                    export PROJECT_LICENSE PROJECT_LICENSE_FROM_MANIFEST
                    echo "[license] outbound license read from the project manifest: $PROJECT_LICENSE"
                fi
            fi
        fi
        # No `|| true`: a stamp failure means the SBOM still carries a leaked/placeholder
        # root name (e.g. src@latest), which collides in some SBOM import platforms. Fail closed under
        # set -e so a mis-named SBOM is never normalized, signed, or uploaded.
        er_phase stamp-metadata
        bash "$LIBDIR/stamp-metadata.sh" "$OUTPUT_FILE" "$PROJECT_NAME" "$PROJECT_VERSION"
        # A name scanners also give a project they cannot name, kept because
        # nothing is uploaded: the run is complete, so ok, with the warning.
        case "$PROJECT_NAME" in
            src|app) er_record stamp-metadata ok "" "the project name '$PROJECT_NAME' is also the name scanners give a project they cannot name; kept, since nothing is uploaded" "$ER_PHASE_STARTED" ;;
            *) er_record stamp-metadata ok "" "" "$ER_PHASE_STARTED" ;;
        esac
        er_phase_end
        ;;
    ANALYZE)
        # An SBOM read from a Yocto build directory the user pointed at is one
        # this scan generates, not one it received: YOCTO_FROM_BUILD is set by
        # bomlens.sh and server.py only when they found the document (or the
        # manifests) in a build directory, and YOCTO_SBOM only when a Yocto
        # reader wrote the SBOM. Its image root gets a bom-ref, the --version
        # when the build wrote none, the --license as concluded, and an edge to
        # every installed package (stamp-yocto-root.sh). A document passed
        # with --analyze on its own sets no YOCTO_FROM_BUILD and is left as
        # its author wrote it. Before the declared-components step, so a
        # declared component is linked from this same root.
        if [ "$YOCTO_SBOM" = true ] && [ "$YOCTO_FROM_BUILD" = true ]; then
            er_phase stamp-metadata
            bash "$LIBDIR/stamp-yocto-root.sh" "$OUTPUT_FILE"
            er_record stamp-metadata ok "" "" "$ER_PHASE_STARTED"
            er_phase_end
        fi
        ;;
esac

# The Go standard library component cdxgen adds to a Go source scan
# (drop-go-source-stdlib.jq): versioned from the cdxgen image's own Go
# toolchain, not the project's, and written with no purl. Removed with its
# dependency edges. A Go binary's standard library (syft, with a purl) stays.
case "$SCAN_MODE" in
    SOURCE|POSTPROCESS)
        if jq -e '[(.components[]?, (.metadata | objects | .component | objects | .components[]?)) | objects | recurse(.components[]? | objects) | .["bom-ref"]? | strings | select(startswith("pkg:golang/stdlib@"))] | length > 0' "$OUTPUT_FILE" >/dev/null 2>&1; then
            _gss_tmp="$OUTPUT_FILE.gostdlib.tmp"
            if jq -f "$LIBDIR/drop-go-source-stdlib.jq" "$OUTPUT_FILE" > "$_gss_tmp" 2>/dev/null; then
                mv "$_gss_tmp" "$OUTPUT_FILE"
            else
                rm -f "$_gss_tmp"
                echo "[WARN] the Go standard library component cdxgen added could not be removed; it stays in the SBOM with the scanner's Go version." >&2
                mark_pipeline_warning "$OUTPUT_FILE" go-source-stdlib
            fi
        fi
        ;;
esac

# The Go components in their delivered form (go-components.py): the standard
# library as pkg:github/golang/go@go<release> instead of pkg:golang/stdlib, and
# the main module of a Go binary moved from components[] to the root's
# bomlens:go-main-module (in a BINARY scan whatever its version, since the
# binary is the product; elsewhere only an untagged one). Every mode that generates the SBOM; a received
# one (ANALYZE) and a merge of SBOMs (MERGE) are left as they are. Before
# component-versions, so the main module is not asked a version for, and
# before normalize and the conformance check.
case "$SCAN_MODE" in
    SOURCE|POSTPROCESS|IMAGE|BINARY|ROOTFS|FIRMWARE)
        if jq -e '[.components[]? | objects | recurse(.components[]? | objects) | .purl? | strings | select(test("^pkg:golang/"; "i"))] | length > 0' "$OUTPUT_FILE" >/dev/null 2>&1; then
            _go_args=()
            [ "$SCAN_MODE" = BINARY ] && _go_args=(--binary)
            if ! python3 "$LIBDIR/go-components.py" "${_go_args[@]}" "$OUTPUT_FILE"; then
                echo "[WARN] the Go components could not be rewritten; the standard library keeps pkg:golang/stdlib and a Go binary's main module stays listed." >&2
                mark_pipeline_warning "$OUTPUT_FILE" go-components
            fi
        fi
        ;;
esac

# Components a declaration file lists: what a source scan cannot find, such as
# the supplier's own build outputs and third-party parts added by hand. The
# files come from --components (DECLARED_COMPONENTS_FILES, space-separated
# container paths, with the names the user gave them in
# DECLARED_COMPONENTS_LABELS); without it, sbom-declared.cdx.json at the scan
# target root is read when it exists. After stamp-metadata, so a first-party
# component with no version takes the product's, and before normalize, so what
# is added is normalized with the rest. A refused file (exit 3) stops the run
# here with the reasons, before the SBOM is normalized, signed or uploaded:
# an SBOM without the declared components is not the one that was asked for,
# so the SBOM written so far is renamed to _bom.refused.json, where a CI step
# that picks up _bom.json cannot take it for the result. --no-components
# (DECLARED_COMPONENTS_SKIP=1) leaves the default file unread.
# Recorded only when there is a file to read.
#
# DECLARED_COMPONENTS_APPLIED=1 tells the conformance check that the
# components marked bomlens:declared were written by this step in this run,
# which the first-party exemption from the PURL rows relies on
# (validate-sbom.sh). It is never taken from the caller's environment.
#
# A Yocto build directory (ANALYZE, with the SBOM read from the build's SPDX
# document or its manifests: YOCTO_SBOM and YOCTO_FROM_BUILD; a received SBOM
# with --components was refused above) runs the step too, on the --components files only:
# there is no source tree whose root could hold a default file, and the build
# directory is not where a supplier keeps its declarations. There a component
# names its recipe (bomlens:yocto-recipe) rather than a build output, and the
# declaration goes on the installed packages of that recipe
# (DECLARED_COMPONENTS_YOCTO=1), with the files parse-yocto-spdx.py listed
# (YOCTO_FILES_LIST). A build directory whose records no Yocto reader could
# read (the generic converter took it) is refused: there is nothing to declare on.
unset DECLARED_COMPONENTS_APPLIED
# A delivered root filesystem (ROOTFS, FIRMWARE, IMAGE) takes --components too:
# a build output there names a file in the delivered filesystem (for example
# usr/sbin/telcod), whose hashes and file properties are read from the file the
# device ships. The files are those --components gives; a delivered filesystem
# is not where a supplier keeps a sbom-declared.cdx.json. An image is unpacked
# here for it (DELIVERED_ROOT), and the same copy serves the file views below.
# An unpack that failed here is not tried again for the file views.
if [ "$SCAN_MODE" = IMAGE ] && [ -z "${DELIVERED_ROOT:-}" ]; then
    DELIVERED_ROOT="$(bash "$LIBDIR/unpack-scan-target.sh" IMAGE "${IMAGE_READ_TARGET:-$TARGET_IMAGE}")"
    [ -n "$DELIVERED_ROOT" ] && [ -d "$DELIVERED_ROOT" ] || DELIVERED_ROOT=""
    DELIVERED_UNPACK_TRIED=1
fi
_dc_mode="$SCAN_MODE"
if [ "$SCAN_MODE" = ANALYZE ] && [ -n "${DECLARED_COMPONENTS_FILES:-}" ]; then
    if [ "$YOCTO_SBOM" = true ] && [ "$YOCTO_FROM_BUILD" = true ]; then
        _dc_mode=YOCTO
    else
        echo "[ERROR] --components applies to a source scan and a Yocto build directory; $(basename "${ANALYZE_SBOM:-the input}") is not an SBOM a Yocto build wrote." >&2
        echo "[ERROR] Drop --components, or point --target at a Yocto build directory whose SPDX or manifests can be read." >&2
        exit 1
    fi
fi
case "$_dc_mode" in
    ROOTFS|FIRMWARE|IMAGE)
        if [ -n "${DECLARED_COMPONENTS_FILES:-}" ] && [ -z "${DELIVERED_ROOT:-}" ]; then
            case "$_dc_mode" in
                IMAGE)
                    echo "[ERROR] --components: the image could not be unpacked to read the declared files (reason above)." >&2
                    case "${IMAGE_SAVED_ARCHIVE:+saved}$TARGET_IMAGE" in
                        saved*|docker-archive:*|oci-archive:*|oci-dir:*)
                            echo "[ERROR] Unpack the image into a folder and scan that folder as a root filesystem, or save it again with docker save." >&2 ;;
                        registry:*)
                            echo "[ERROR] A registry: reference is read without Docker, so its files cannot be unpacked here. Save the image with docker save and scan the archive." >&2 ;;
                        *)  echo "[ERROR] An image given by name needs the Docker socket for this. Without one, save the image with docker save and scan the archive." >&2 ;;
                    esac ;;
                *) echo "[ERROR] --components: the root filesystem to read the declared files from is not available (see the firmware messages above)." >&2 ;;
            esac
            exit 1
        fi
        ;;
esac
case "$_dc_mode" in
    SOURCE|POSTPROCESS|YOCTO|ROOTFS|FIRMWARE|IMAGE)
        _dc_root="${SOURCE_ROOT:-/src}"
        _dc_yocto=0
        _dc_delivered=0
        case "$_dc_mode" in ROOTFS|FIRMWARE|IMAGE) _dc_delivered=1; _dc_root="${DELIVERED_ROOT:-/nonexistent}" ;; esac
        if [ "$_dc_mode" = YOCTO ]; then
            _dc_yocto=1
            # Not read for a default file or a build output here; the step only
            # needs a folder that exists.
            _dc_root="${YOCTO_BUILD_DIR:-$(dirname "$ANALYZE_SBOM")}"
        fi
        _dc_files=()
        _dc_default=0
        if [ -n "${DECLARED_COMPONENTS_FILES:-}" ]; then
            read -r -a _dc_files <<< "$DECLARED_COMPONENTS_FILES"
        elif [ "$_dc_delivered" = 1 ]; then
            :
        elif [ "${DECLARED_COMPONENTS_SKIP:-}" = "1" ]; then
            [ -f "$_dc_root/sbom-declared.cdx.json" ] \
                && echo "[INFO] --no-components: sbom-declared.cdx.json at the scan target root is not read."
        elif [ -f "$_dc_root/sbom-declared.cdx.json" ]; then
            _dc_files=("$_dc_root/sbom-declared.cdx.json")
            _dc_default=1
            DECLARED_COMPONENTS_LABELS="sbom-declared.cdx.json (at the scan target root)"
        fi
        if [ "${#_dc_files[@]}" -gt 0 ]; then
            er_phase declared-components
            _dc_rc=0
            _dc_err="$(mktemp)"
            DECLARED_COMPONENTS_LABELS="${DECLARED_COMPONENTS_LABELS:-}" DECLARED_COMPONENTS_DEFAULT="$_dc_default" \
                DECLARED_COMPONENTS_YOCTO="$_dc_yocto" DECLARED_COMPONENTS_YOCTO_FILES="$YOCTO_FILES_LIST" \
                python3 "$LIBDIR/apply-declared-components.py" "$OUTPUT_FILE" "$_dc_root" "${_dc_files[@]}" 2> "$_dc_err" || _dc_rc=$?
            cat "$_dc_err" >&2
            if [ "$_dc_rc" -eq 0 ]; then
                _dc_count="$(jq '[.components[]? | select(any(.properties[]?; .name == "bomlens:declared" and .value == "true"))] | length' "$OUTPUT_FILE" 2>/dev/null || echo 0)"
                er_record declared-components ok "" "" "$ER_PHASE_STARTED" "" "{\"components\":${_dc_count:-0}}"
                er_phase_end
                export DECLARED_COMPONENTS_APPLIED=1
                # A declared program in a delivered filesystem depends on the
                # packages whose libraries it loads (delivered-files.py link).
                if [ "$_dc_delivered" = 1 ]; then
                    run_optional_step declared-links python3 "$LIBDIR/delivered-files.py" link \
                        "$OUTPUT_FILE" "$_dc_root" "${DELIVERED_SYFT:-}"
                fi
            else
                _dc_first="$(sed -n 's/^\[declared-components\] ERROR: //p' "$_dc_err" | head -n 1)"
                er_record declared-components failed failed "${_dc_first:-the declaration could not be applied}" "$ER_PHASE_STARTED"
                er_phase_end
                rm -f "$_dc_err"
                _dc_refused="${OUT_PREFIX}_bom.refused.json"
                mv -f "$OUTPUT_FILE" "$_dc_refused" 2>/dev/null || true
                # The copy already synced to the host (an output folder that
                # is not this one) is renamed there too.
                if [ -n "${HOST_OUTPUT_DIR:-}" ] && [ -f "$HOST_OUTPUT_DIR/$OUTPUT_FILE" ]; then
                    mv -f "$HOST_OUTPUT_DIR/$OUTPUT_FILE" "$HOST_OUTPUT_DIR/$_dc_refused" 2>/dev/null || true
                fi
                ARTIFACTS=("$_dc_refused")
                sync_artifacts
                if [ "$_dc_rc" -eq 3 ]; then
                    echo "[ERROR] the declared components were refused (reasons above), so the SBOM is not complete. Fix the declaration file and scan again." >&2
                else
                    echo "[ERROR] the declared components could not be added to the SBOM (see above)." >&2
                fi
                echo "[ERROR] The SBOM without them is kept as $_dc_refused, not as $OUTPUT_FILE." >&2
                exit 1
            fi
            rm -f "$_dc_err"
        fi
        unset _dc_root _dc_files _dc_rc _dc_err _dc_count _dc_first _dc_default _dc_yocto _dc_delivered
        ;;
esac

# A root filesystem scan's product depends on what syft found. syft writes the
# packages' own dependencies but nothing from the scanned folder to them, so
# the product reached no component of its own SBOM. Link it to the operating
# system and to every package no other component depends on (file entries are
# not dependencies), and to one of each group that depends only on itself. An image or firmware scan has the scanned target in
# between and already reaches it.
if [ "$SCAN_MODE" = ROOTFS ] && [ -s "$OUTPUT_FILE" ]; then
    python3 "$LIBDIR/delivered-files.py" tops "$OUTPUT_FILE" \
        || echo "[WARN] could not link the product to the packages of the root filesystem." >&2
fi

# The programs and libraries in a delivered filesystem that no package owns,
# no declaration names and no other pass identified: the supplier's own
# software, as a rule, which the scan cannot attribute. They are written to
# a declaration file with bomlens:origin left empty, for the supplier to mark
# and pass back with --components (delivered-files.py template).
case "$SCAN_MODE" in
    ROOTFS|FIRMWARE|IMAGE)
        if [ -n "${DELIVERED_ROOT:-}" ] && [ -d "$DELIVERED_ROOT" ]; then
            # Never over a list someone filled in (see CT_INPUT_IS_TEMPLATE
            # above): with one of the two names passed back, the new list goes
            # to the other one when that is absent or still unfilled, that
            # is, no component in it has a bomlens:origin value, a supplier
            # name or a version.
            _ct_out="${OUT_PREFIX}_components.template.cdx.json"
            _ct_in_name=""
            if [ "$CT_INPUT_IS_TEMPLATE" = true ] && [ "$CT_INPUT_IS_REMAINING" = true ]; then
                _ct_out=""
            elif [ "$CT_INPUT_IS_TEMPLATE" = true ]; then
                _ct_out="${OUT_PREFIX}_components.remaining.cdx.json"; _ct_in_name="${OUT_PREFIX}_components.template.cdx.json"
            elif [ "$CT_INPUT_IS_REMAINING" = true ]; then
                _ct_in_name="${OUT_PREFIX}_components.remaining.cdx.json"
            fi
            # The file to keep is the one in the output folder: a scan that is
            # not post-processing runs in another folder (/src) and has its
            # files copied there afterwards (sync_artifacts).
            if [ -n "$_ct_in_name" ] && [ -e "${HOST_OUTPUT_DIR:-.}/$_ct_out" ] \
               && ! jq -e 'def set: . != null and (tostring) != "";
                       [.components[]? | select(any(.properties[]?; .name == "bomlens:origin" and (.value | set))
                                                or (.supplier.name | set) or (.version | set))] | length == 0' \
                       "${HOST_OUTPUT_DIR:-.}/$_ct_out" >/dev/null 2>&1; then
                echo "[WARN] $_ct_in_name was passed back with --components and $_ct_out is filled in too, so programs that belong to no package are not listed again. Pass both files with --components to apply both." >&2
                _ct_out=""
            elif [ -z "$_ct_out" ]; then
                echo "[WARN] both component lists of an earlier scan were passed back with --components, so programs that belong to no package are not listed again." >&2
            fi
            if [ -n "$_ct_out" ]; then
                # Written aside first (under its own name, which the step
                # prints), so a step that fails leaves the list there was. A
                # step that finished with nothing to list removes it, and an
                # unfilled list kept through the sweep is replaced the same way.
                _ct_tmp="$(mktemp -d)"
                run_optional_step delivered-files python3 "$LIBDIR/delivered-files.py" template \
                    "$OUTPUT_FILE" "$DELIVERED_ROOT" "$_ct_tmp/$_ct_out" "${DELIVERED_SYFT:-}"
                if [ -f "$_ct_tmp/$_ct_out" ]; then
                    mv -f "$_ct_tmp/$_ct_out" "$_ct_out" && ARTIFACTS+=("$_ct_out")
                elif [ "$OPTIONAL_STEP_STATUS" = ok ]; then
                    rm -f "$_ct_out"
                    [ -z "$_ct_in_name" ] || [ -z "$HOST_OUTPUT_DIR" ] || rm -f "$HOST_OUTPUT_DIR/$_ct_out"
                fi
                rm -rf "$_ct_tmp"
            fi
            unset _ct_out _ct_in_name _ct_tmp
        else
            echo "[WARN] the delivered files could not be read (reason above), so programs that belong to no package were not checked and no component template is written." >&2
        fi
        ;;
esac
unset _dc_mode
[ -z "$YOCTO_FILES_LIST" ] || rm -f "$YOCTO_FILES_LIST"

# A jar in the scanned tree is read as a component with no hash and a
# temporary file path; give it the file's own.
case "$SCAN_MODE" in
    SOURCE|POSTPROCESS)
        python3 "$LIBDIR/jar-file-hashes.py" "${SOURCE_ROOT:-/src}" "$OUTPUT_FILE" >/dev/null 2>&1 || true
        ;;
esac

# Java libraries found by class fingerprints (opt-in, needs a fingerprint
# database): candidates for the jars whose library nothing else named. A
# firmware scan runs this inside scan-firmware.sh, where the unpacked tree is.
if [ -n "${BOMLENS_JAVA_FINGERPRINT_DB:-}" ]; then
    _jf_root=""
    case "$SCAN_MODE" in
        SOURCE|POSTPROCESS) _jf_root="${SOURCE_ROOT:-/src}" ;;
        ROOTFS) _jf_root="${TARGET_DIR:-}" ;;
        BINARY) _jf_root="${TARGET_FILE:-}" ;;
    esac
    if [ -n "$_jf_root" ] && [ -e "$_jf_root" ]; then
        run_optional_step java-fingerprint python3 "$LIBDIR/javafp.py" apply "$OUTPUT_FILE" "$_jf_root"
    fi
    unset _jf_root
fi

# ========================================================
# Record who generated this SBOM, with what, and at which lifecycle phase — the
# document-level fields the 2026 SBOM minimum elements ask every SBOM to carry.
# See stamp-document-metadata.sh for what each one means and why ANALYZE is the
# one mode left out (it converts a supplier's document; we did not author it).
#
# Listed mode by mode rather than as "everything except ANALYZE": a mode added
# later that also takes a supplier's SBOM as input would otherwise be stamped by
# default and quietly claim authorship of it. The script warns about a mode it has
# no phase for, so a new scan mode shows up in the log instead of passing silently.
# ========================================================
#
# The scanned artifact is passed where the target IS a file, so its hash lands on
# the component the SBOM is about. BINARY, FIRMWARE and MODELFILE are the three
# such modes; the others scan a tree, an image or an existing document, none of
# which is one file.
case "$SCAN_MODE" in
    BINARY|FIRMWARE|MODELFILE)
        # A firmware folder is not one file, so it has no hash to stamp.
        if [ -f "$TARGET_FILE" ]; then
            run_optional_step docmeta bash "$LIBDIR/stamp-document-metadata.sh" "$OUTPUT_FILE" "$SCAN_MODE" "$TARGET_FILE"
        else
            run_optional_step docmeta bash "$LIBDIR/stamp-document-metadata.sh" "$OUTPUT_FILE" "$SCAN_MODE"
        fi
        ;;
    SOURCE|POSTPROCESS|ROOTFS|IMAGE|AIBOM|DATASET|AIDECLARE|MERGE)
        run_optional_step docmeta bash "$LIBDIR/stamp-document-metadata.sh" "$OUTPUT_FILE" "$SCAN_MODE"
        ;;
    ANALYZE)
        # Only the SBOM this scan generated from a Yocto build directory (see
        # stamp-yocto-root.sh above); a received SBOM keeps its own authorship.
        if [ "$YOCTO_SBOM" = true ] && [ "$YOCTO_FROM_BUILD" = true ]; then
            run_optional_step docmeta bash "$LIBDIR/stamp-document-metadata.sh" "$OUTPUT_FILE" YOCTO
        else
            # A received SBOM: say so on the converted document, so the
            # completeness verdict (an empty one is unreliable) reads the same
            # on a copy of it.
            mark_document_status "$OUTPUT_FILE" "bomlens:sbom-supplied" "true"
        fi
        ;;
esac

# Versions the scan could not read. A firmware, root filesystem or binary scan
# can prove a component is there without finding its version. The supplier's
# file (--component-versions, CSV name,version[,reason]) fills those in, keeps
# a version read from the delivered files when the file disagrees, adds the
# names the scan did not find as supplier-declared components, and records the
# reason a supplier gives for a component it has no version for. Every
# such scan also writes the components still missing a version as a template
# in the same format. Before normalize, so what is added is normalized too;
# the placeholder versions normalize removes (UNKNOWN) count as missing here.
# A refused file (exit 3) fails the step, and the run exits 1 at the end, after
# every file is written, with the reason: the versions the user supplied were
# not applied.
CV_REFUSED=""
case "$SCAN_MODE" in
    FIRMWARE|ROOTFS|BINARY)
        # Which kind of scan wrote this SBOM, stated rather than left to be
        # guessed from the tools listed: a reviewer's --analyze run reads it
        # (validate-sbom.sh, submission profile).
        if jq --arg m "$SCAN_MODE" '.metadata.properties = ([(.metadata.properties // [])[] | select(.name? != "bomlens:scanMode")]
                                    + [{name: "bomlens:scanMode", value: $m}])' "$OUTPUT_FILE" > "$OUTPUT_FILE.mode.tmp" 2>/dev/null; then
            mv "$OUTPUT_FILE.mode.tmp" "$OUTPUT_FILE"
        else
            rm -f "$OUTPUT_FILE.mode.tmp"
        fi
        _cv_args=("$OUTPUT_FILE" "$OUT_PREFIX")
        [ "$CV_INPUT_IS_TEMPLATE" = true ] && _cv_args=(--no-template "${_cv_args[@]}")
        if [ -n "${COMPONENT_VERSIONS_FILE:-}" ]; then
            if [ -f "$COMPONENT_VERSIONS_FILE" ]; then
                _cv_args+=("$COMPONENT_VERSIONS_FILE")
            else
                echo "[WARN] --component-versions skipped: the file is not visible inside the container ($COMPONENT_VERSIONS_FILE). If it is a symbolic link, pass the real file." >&2
            fi
        fi
        if [ -f "$LIBDIR/component-versions.py" ]; then
            _cv_started="$(er_now)"
            er_event step.start component-versions
            _cv_err="$(mktemp)"
            _cv_rc=0
            python3 "$LIBDIR/component-versions.py" "${_cv_args[@]}" 2> "$_cv_err" || _cv_rc=$?
            cat "$_cv_err" >&2
            if [ "$_cv_rc" -eq 0 ]; then
                er_record component-versions ok "" "" "$_cv_started"
            else
                if [ "$_cv_rc" -eq 3 ]; then
                    CV_REFUSED="$(sed -n 's/^\[component-versions\] ERROR: the --component-versions file was refused: //p' "$_cv_err" | head -n 1)"
                    [ -n "$CV_REFUSED" ] || CV_REFUSED="the file was refused"
                else
                    echo "[WARN] post-process step 'component-versions' failed; continuing with a valid SBOM, but this step's output may be missing or incomplete." >&2
                fi
                mark_pipeline_warning "$OUTPUT_FILE" component-versions
                er_record component-versions failed failed "${CV_REFUSED:+the --component-versions file was refused: $CV_REFUSED}" "$_cv_started"
            fi
            rm -f "$_cv_err"
        fi
        [ "$CV_INPUT_IS_TEMPLATE" != true ] && [ -f "${OUT_PREFIX}_component-versions.template.csv" ] \
            && ARTIFACTS+=("${OUT_PREFIX}_component-versions.template.csv")
        ;;
esac
# A Yocto build's SBOM says so too, for the same reviewer. It has every version
# from the build records, so no template is written for it.
CONFORMANCE_MODE="$SCAN_MODE"
if [ "$YOCTO_SBOM" = true ] && [ "$YOCTO_FROM_BUILD" = true ]; then
    CONFORMANCE_MODE=YOCTO
    if jq '.metadata.properties = ([(.metadata.properties // [])[] | select(.name? != "bomlens:scanMode")]
                                   + [{name: "bomlens:scanMode", value: "YOCTO"}])' "$OUTPUT_FILE" > "$OUTPUT_FILE.mode.tmp" 2>/dev/null; then
        mv "$OUTPUT_FILE.mode.tmp" "$OUTPUT_FILE"
    else
        rm -f "$OUTPUT_FILE.mode.tmp"
    fi
fi

if [ "${BYTE_STABLE:-false}" = "true" ]; then
    run_optional_step normalize bash "$LIBDIR/normalize-sbom.sh" "$OUTPUT_FILE" --stable
else
    run_optional_step normalize bash "$LIBDIR/normalize-sbom.sh" "$OUTPUT_FILE"
fi

# Registry licences (opt-in, network): fill a component that has no licence,
# and check a single strong-copyleft or non-commercial licence against the
# registry, replacing it when the registry says otherwise. After normalize, so
# a licence written as free text has its SPDX id by now and is checked too;
# when anything changed, normalize runs again to classify what was written. A
# supplier's own SBOM (ANALYZE) only has missing licences filled: its declared
# ones are never overwritten. The counts go to the result manifest; a lookup
# that failed or ran out of time leaves the step degraded, since those
# components were not checked.
if [ "${LICENSE_REGISTRY:-false}" = "true" ] && [ "$AI_MODEL_SCAN" != "true" ]; then
    echo "[INFO] Looking up licences in the package registries (deps.dev)..."
    _lr_started="$(er_now)"
    _lr_rc=0
    _lr_args=()
    [ "$SCAN_MODE" = "ANALYZE" ] && _lr_args=(--fill-only)
    _lr_counts="$(python3 "$LIBDIR/enrich-license-registry.py" "${_lr_args[@]}" "$OUTPUT_FILE")" || _lr_rc=$?
    if [ "$_lr_rc" -ne 0 ] || ! printf '%s' "$_lr_counts" | jq -e 'type == "object"' >/dev/null 2>&1; then
        mark_pipeline_warning "$OUTPUT_FILE" license-registry
        er_record license-registry failed failed "" "$_lr_started"
    else
        if printf '%s' "$_lr_counts" | jq -e '(.budget_reached // 0) > 0' >/dev/null; then
            er_record license-registry degraded budget_exhausted "" "$_lr_started" "" "$_lr_counts"
        elif printf '%s' "$_lr_counts" | jq -e '(.lookup_failed // 0) > 0' >/dev/null; then
            er_record license-registry degraded unavailable "" "$_lr_started" "" "$_lr_counts"
        else
            er_record license-registry ok "" "" "$_lr_started" "" "$_lr_counts"
        fi
        if printf '%s' "$_lr_counts" | jq -e '(.filled // 0) + (.superseded // 0) > 0' >/dev/null; then
            if [ "${BYTE_STABLE:-false}" = "true" ]; then
                run_optional_step normalize bash "$LIBDIR/normalize-sbom.sh" "$OUTPUT_FILE" --stable
            else
                run_optional_step normalize bash "$LIBDIR/normalize-sbom.sh" "$OUTPUT_FILE"
            fi
        fi
    fi
elif [ "$AI_MODEL_SCAN" != "true" ]; then
    er_record license-registry disabled
fi

# The component/dependency graph is final as of the normalize pass above; every
# step below this point only enriches metadata (CPE, EOL, risk, ...) and must
# not change compositions.aggregate's answer, so this runs once, here.
mark_compositions_aggregate "$OUTPUT_FILE"

# CPE enrichment: firmware/image/rootfs components often arrive with name+version
# but no purl/cpe. enrich-cpe.sh attaches (or version-normalizes) a cpe:2.3 for
# WHITELISTED component names only (closed list, no guessing) and fills confirmed
# SPDX licenses. The CPE keeps the SBOM identifier correct for consumers that read
# it; note that `trivy sbom` matches by PURL and OS-context, NOT by component.cpe
# (issue #458), so distro CVE matching comes from the OS component synthesized just
# below and, for firmware/rootfs/binary, from match-cpe-index.sh before the security
# scan. Skipped for AI SBOMs and
# disabled with ENRICH_CPE=false. Generic across modes; best-effort (|| true).
if [ "${ENRICH_CPE:-true}" != "false" ] && [ "$AI_MODEL_SCAN" != "true" ]; then
    run_optional_step enrich-cpe bash "$LIBDIR/enrich-cpe.sh" "$OUTPUT_FILE"
elif [ "$AI_MODEL_SCAN" != "true" ]; then
    er_record enrich-cpe disabled
fi

# Upstream repository purl: a component a firmware, root filesystem or binary
# scan identified has no purl, a pkg:generic one, or an opkg one, none of which
# a tool that looks components up by purl can resolve. upstream-purl.py sets
# the purl of the project's source repository at the release tag
# (pkg:github/<owner>/<repo>@<tag>, pkg:sourceforge, pkg:gnu) from a closed,
# checked table (upstream-purl-map.json); a name not in it is left alone. The
# version, CPE and evidence stay, so the CVE matching that ran on them keeps
# its result. After enrich-cpe, so a CPE it added can identify the project too.
# A Yocto build's records (YOCTO_SBOM) get the same step. Disable with
# ENRICH_UPSTREAM_PURL=false.
_upstream_mode="$SCAN_MODE"
[ "$YOCTO_SBOM" = true ] && _upstream_mode=YOCTO
case "$_upstream_mode" in
    FIRMWARE|ROOTFS|BINARY|YOCTO)
        if [ "${ENRICH_UPSTREAM_PURL:-true}" != "false" ]; then
            run_optional_step upstream-purl python3 "$LIBDIR/upstream-purl.py" "$OUTPUT_FILE"
        else
            er_record upstream-purl disabled
        fi
        ;;
    SOURCE|POSTPROCESS)
        # Open source copied into a C/C++ tree, which cdxgen reports by its
        # folder name (zlib-1.2.13) under pkg:generic: the project's name and
        # upstream purl from the same table, and one component per folder
        # (vendored-upstream.py). Only components cdxgen marked vendored.
        if [ "${ENRICH_UPSTREAM_PURL:-true}" != "false" ] \
           && jq -e 'any(.components[]? | objects; any(.properties[]?; .name == "cdx:vendored" and .value == "true"))' "$OUTPUT_FILE" >/dev/null 2>&1; then
            run_optional_step vendored-upstream python3 "$LIBDIR/vendored-upstream.py" "$OUTPUT_FILE"
        fi
        ;;
esac

# OS-context enrichment: a supplier SBOM can list every rpm/deb/apk package yet
# omit the operating-system component Trivy needs to pick a distro advisory DB.
# Without it an SBOM full of pkg:rpm/centos/... (or pkg:deb/..., pkg:apk/...)
# returns ZERO findings despite valid PURLs. enrich-os-context.py infers (distro,
# version) from the dominant distro PURL and appends one operating-system component
# (or normalizes an existing "8.10" -> "8" so RHEL-like matching works): rpm and
# debian by major, ubuntu by major.minor, alpine by its release id. Skipped for AI
# SBOMs and with ENRICH_OS_CONTEXT=false; a no-op when the SBOM has no recognizable
# distro packages (an unsupported distro like OpenWRT, or deb/apk PURLs with no
# distro= version). Runs before the security scan; best-effort, never aborts.
if [ "${ENRICH_OS_CONTEXT:-true}" != "false" ] && [ "$AI_MODEL_SCAN" != "true" ]; then
    run_optional_step enrich-os-context python3 "$LIBDIR/enrich-os-context.py" "$OUTPUT_FILE"
elif [ "$AI_MODEL_SCAN" != "true" ]; then
    er_record enrich-os-context disabled
fi

# Distro supplier enrichment: an rpm/deb/apk component carries `publisher` but
# never `supplier` (verified: deb/apk hold an individual maintainer there,
# different per package; rpm already holds the distro project, but that is a
# different CycloneDX field with a different meaning, so it does not excuse
# leaving `supplier` empty). enrich-distro-supplier.py reads the
# operating-system component enrich-os-context.py just synthesized (or left
# in place) and fills `supplier` with that distro's project name, for the
# distros this file has a confirmed name for. Runs right after OS-context
# enrichment, since it depends on that component. Skipped for AI SBOMs and
# with ENRICH_DISTRO_SUPPLIER=false; a no-op when there is no single
# unambiguous operating-system component, or its distro has no confirmed
# supplier name yet. Best-effort, never aborts.
if [ "${ENRICH_DISTRO_SUPPLIER:-true}" != "false" ] && [ "$AI_MODEL_SCAN" != "true" ]; then
    run_optional_step enrich-distro-supplier python3 "$LIBDIR/enrich-distro-supplier.py" "$OUTPUT_FILE"
elif [ "$AI_MODEL_SCAN" != "true" ]; then
    er_record enrich-distro-supplier disabled
fi

# Maven CPE enrichment: maven libraries carry a PURL but no CPE, so a CPE-aware
# engine cannot reach their NVD-only CVEs (older Apache libs like pdfbox 1.8.7 /
# tomcat 7.0.50, matched in NVD by cpe:2.3:a:apache:pdfbox, absent from the GitHub
# Security Advisory data Trivy/OSV use for maven). enrich-maven-cpe.py derives an
# NVD-matchable cpe:2.3 from the groupId — a curated map for well-known groups
# (spring, jackson, ...) plus a conservative org.apache.* rule; anything it cannot
# map safely gets no CPE (no guessing). Skipped for AI SBOMs and with
# ENRICH_MAVEN_CPE=false; a no-op when the SBOM has no maven components.
if [ "${ENRICH_MAVEN_CPE:-true}" != "false" ] && [ "$AI_MODEL_SCAN" != "true" ]; then
    run_optional_step enrich-maven-cpe python3 "$LIBDIR/enrich-maven-cpe.py" "$OUTPUT_FILE"
elif [ "$AI_MODEL_SCAN" != "true" ]; then
    er_record enrich-maven-cpe disabled
fi

# GitHub-coordinate CPE enrichment: a component identified only by its source
# repository (pkg:github/<owner>/<repo>@<version> — large C/C++ projects with no
# package-manager ecosystem, e.g. a browser engine or a header-only library) has
# no purl an ecosystem vulnerability source can match, and Trivy does not
# recognize pkg:github/ at all, so these silently score zero findings.
# enrich-github-cpe.py attaches an NVD-matchable cpe:2.3 for a short, hand-
# verified owner/repo -> vendor:product map only (e.g. chromium/chromium ->
# google:chrome); anything not in the map gets no CPE, since a repo's own name
# rarely matches NVD's vendor:product and guessing would inject wrong CVEs.
# Skipped for AI SBOMs and with ENRICH_GITHUB_CPE=false; a no-op when the SBOM
# has no pkg:github/ component in the map.
if [ "${ENRICH_GITHUB_CPE:-true}" != "false" ] && [ "$AI_MODEL_SCAN" != "true" ]; then
    run_optional_step enrich-github-cpe python3 "$LIBDIR/enrich-github-cpe.py" "$OUTPUT_FILE"
elif [ "$AI_MODEL_SCAN" != "true" ]; then
    er_record enrich-github-cpe disabled
fi

# Interpreter CPE enrichment: a language interpreter distributed AS a package
# under conda or NuGet (e.g. a conda environment pinning `python`, or a NuGet
# package bundling CPython) carries a pkg:conda/ or pkg:nuget/ purl that Trivy
# parses fine, but neither ecosystem's advisory feed carries CVEs for a package
# named "python" -- CPython's CVEs live in NVD, keyed by cpe:2.3:a:python:python.
# enrich-interpreter-cpe.py attaches that CPE for a short, hand-verified
# (purl type, name) -> vendor:product map only; anything not in the map gets no
# CPE (no guessing from the purl name). Skipped for AI SBOMs and with
# ENRICH_INTERPRETER_CPE=false; a no-op when the SBOM has no matching component.
if [ "${ENRICH_INTERPRETER_CPE:-true}" != "false" ] && [ "$AI_MODEL_SCAN" != "true" ]; then
    run_optional_step enrich-interpreter-cpe python3 "$LIBDIR/enrich-interpreter-cpe.py" "$OUTPUT_FILE"
elif [ "$AI_MODEL_SCAN" != "true" ]; then
    er_record enrich-interpreter-cpe disabled
fi

# EOL enrichment: flag components whose release cycle is past its published
# end-of-life, fully OFFLINE from a bundled endoflife.date snapshot (no network,
# works air-gapped). Answers "is this still maintained?" — a supply-chain risk
# separate from CVEs. Matches by PURL against a curated whitelist (eol-purl-map.json);
# unmapped components are left untouched (implicitly unknown), never guessed.
# Skipped for AI SBOMs (no runtime/framework components) and with ENRICH_EOL=false
# (e.g. an image built without the dataset). Best-effort; never aborts the scan.
if [ "${ENRICH_EOL:-true}" != "false" ] && [ "$AI_MODEL_SCAN" != "true" ]; then
    run_optional_step enrich-eol bash "$LIBDIR/enrich-eol.sh" "$OUTPUT_FILE"
elif [ "$AI_MODEL_SCAN" != "true" ]; then
    er_record enrich-eol disabled
fi

# Malicious-package check: flag components that are known-malicious packages
# (typosquats, hijacked accounts, install-time payloads), fully OFFLINE from a
# bundled OSV snapshot. A different question from "does this have a CVE?", and a
# different response — removal and credential rotation rather than an upgrade —
# so it is reported as its own signal. Matches by PURL only; a name match would
# be exactly wrong here, since these packages are named to resemble real ones.
# Runs for every mode: an AI SBOM's dependencies can be malicious too. Disable
# with ENRICH_MALICIOUS=false. Best-effort; never aborts the scan.
if [ "${ENRICH_MALICIOUS:-true}" != "false" ]; then
    run_optional_step enrich-malicious bash "$LIBDIR/enrich-malicious.sh" "$OUTPUT_FILE"
else
    er_record enrich-malicious disabled
fi

# Staleness enrichment (OPT-IN, default off): query deps.dev for absolute version
# currency (newest version, how many releases behind, last-release date). Unlike
# EOL this makes one network call per package, so it trades the scan's offline
# determinism for freshness and is only run when STALENESS_ENRICH=true. Best-effort
# and bounded (per-request timeout + wall-clock budget); never aborts the scan.
if [ "${STALENESS_ENRICH:-false}" = "true" ] && [ "$AI_MODEL_SCAN" != "true" ]; then
    run_optional_step enrich-staleness python3 "$LIBDIR/enrich-staleness.py" "$OUTPUT_FILE"
elif [ "$AI_MODEL_SCAN" != "true" ]; then
    er_record enrich-staleness disabled
fi

# AI model risk assessment: stamp every model/dataset component with a
# bomlens:assessment:* verdict (ok / conditional / caution / review) from the
# curated license-terms registry (ai-risk-knowledge.json). Offline, pure
# post-processing after normalize (SPDX ids in place); an unknown license falls
# to review, never to a guess, and the reports that print the verdict carry the
# registry's not-legal-advice disclaimer. Self-gates on the presence of a
# machine-learning-model component, so ANALYZE of a plain SBOM is a no-op.
# The Hugging Face models a source scan found the code using are read from the
# hub (opt-in, MODEL_RESOLVE=true): licence, weight files, gated state, base
# models. --model-sbom files are linked to the model they describe. It runs
# before the assessment so a model the hub answered for can be judged on what
# it said. The step marks each model with bomlens:ai:resolved.
RESOLVED_MODELS=false
if [ "${MODEL_RESOLVE:-false}" = "true" ] && { [ "$SCAN_MODE" = "SOURCE" ] || [ "$SCAN_MODE" = "POSTPROCESS" ]; }; then
    _rm_files=()
    [ -z "${MODEL_SBOM_FILES:-}" ] || read -r -a _rm_files <<< "$MODEL_SBOM_FILES"
    run_optional_step resolve-models python3 "$LIBDIR/resolve-models.py" "$OUTPUT_FILE" ${_rm_files[@]+"${_rm_files[@]}"}
    if jq -e 'any(.components[]? | objects; any(.properties[]?; .name == "bomlens:ai:resolved" and .value == "huggingface"))' "$OUTPUT_FILE" >/dev/null 2>&1; then
        RESOLVED_MODELS=true
    fi
fi
if [ "$AI_MODEL_SCAN" = "true" ] || [ "$SCAN_MODE" = "ANALYZE" ] || [ "$RESOLVED_MODELS" = "true" ]; then
    # Sources the publisher named by hub id are read from the hub first, so the
    # assessment judges them with the dataset (the SPDX 3.0.1 block below
    # records them as declared). The same declaration that block applies.
    DECL_FOR_SOURCES="${AI_DECLARATION_FILE:-}"
    if [ -z "$DECL_FOR_SOURCES" ] && [ -n "${HOST_OUTPUT_DIR:-}" ]; then
        DECL_FOR_SOURCES="$HOST_OUTPUT_DIR/${OUT_PREFIX}_ai-declaration.json"
    fi
    if [ "$AI_MODEL_SCAN" = "true" ] && [ -n "$DECL_FOR_SOURCES" ] && [ -f "$DECL_FOR_SOURCES" ]; then
        run_optional_step declared-sources python3 "$LIBDIR/apply-declared-sources.py" "$OUTPUT_FILE" "$DECL_FOR_SOURCES"
        # The service the model runs in (services[], with its dependencies and
        # standard claims) and the model's declared input and output kinds,
        # training compute and adversarial testing, each marked as the
        # publisher's declaration. Before the G7 checks, which read them.
        run_optional_step declared-service python3 "$LIBDIR/apply-declared-service.py" "$OUTPUT_FILE" "$DECL_FOR_SOURCES"
    fi
    run_optional_step assess-ai-risk bash "$LIBDIR/assess-ai-risk.sh" "$OUTPUT_FILE"
fi

# Whether the tree pinned the versions its SBOM reports, and whether a lock file
# the source needs is missing or unreadable. Source scans only: an image or a
# firmware carries what is installed, so there is nothing resolved at scan time
# to warn about. The CLI reaches this file as POSTPROCESS with SOURCE_SCAN set,
# the web UI as SOURCE; both are the same scan and both need the answer. This
# runs before the conformance check below so that check, the security, risk and
# notice reports, and the signing-time re-check all judge completeness from the
# same recorded facts. Best-effort: an unjudgeable tree records nothing.
_pin_src=""
case "$SCAN_MODE" in
    SOURCE) _pin_src="${SOURCE_ROOT:-/src}" ;;
    POSTPROCESS) [ "$SOURCE_SCAN" = "true" ] && _pin_src="${SOURCE_ROOT:-/src}" ;;
esac
if [ -n "$_pin_src" ] && [ -d "$_pin_src" ]; then
    bash "$LIBDIR/detect-version-pinning.sh" "$_pin_src" "$OUTPUT_FILE" || true
    bash "$LIBDIR/detect-lockfile-state.sh" "$_pin_src" "$OUTPUT_FILE" || true
fi

# Conformance check on the generated SBOM. For AI SBOM modes this is the G7
# minimum-element checklist (validate-sbom.sh detects the machine-learning-model
# component and appends those checks — model id/license/card/integrity, datasets,
# openness, all advisory). For the other generation modes it is the same SKT
# submission format check ANALYZE already runs on a supplied SBOM, so a scan's
# own output can be self-checked before submission instead of requiring a
# separate --analyze pass. Best-effort (exit 0); the resulting _conformance.*
# files are collected by the [ -f ] guard before the risk report below.
case "$SCAN_MODE" in
    SOURCE|POSTPROCESS|ROOTFS|IMAGE|BINARY|FIRMWARE|MERGE) CONFORMANCE_GEN_MODE=true ;;
    *) CONFORMANCE_GEN_MODE=false ;;
esac
# Whether the vulnerability check failed is a fact of this run, stamped after the
# security scan below: an SBOM a previous run or a supplier stamped does not say it.
clear_document_status "$OUTPUT_FILE" bomlens:vulnerability-check-failed
if [ "$AI_MODEL_SCAN" = "true" ]; then
    echo "[2/2] ai: G7 minimum-element conformance"
    run_optional_step conformance bash "$LIBDIR/validate-sbom.sh" "$OUTPUT_FILE" "$OUT_PREFIX" "$PROJECT_NAME"
    CONFORMANCE_INPUT="$OUTPUT_FILE"
elif [ "$CONFORMANCE_GEN_MODE" = "true" ]; then
    run_optional_step conformance bash "$LIBDIR/validate-sbom.sh" "$OUTPUT_FILE" "$OUT_PREFIX" "$PROJECT_NAME"
    CONFORMANCE_INPUT="$OUTPUT_FILE"
elif [ "$YOCTO_FROM_BUILD" = "true" ] && [ ! -f "${OUT_PREFIX}_conformance.json" ]; then
    # A Yocto build directory: the SBOM read from the build is what the supplier
    # submits. Judged as a firmware SBOM is (MODE=YOCTO): it records the packages
    # installed, not a dependency graph.
    MODE="$CONFORMANCE_MODE" run_optional_step conformance bash "$LIBDIR/validate-sbom.sh" "$OUTPUT_FILE" "$OUT_PREFIX" "$PROJECT_NAME"
    CONFORMANCE_INPUT="$OUTPUT_FILE"; CONFORMANCE_RUN_MODE="$CONFORMANCE_MODE"
fi
# What the conformance report and the closing summary were written from: the
# failed steps and the vulnerability-check stamp on the SBOM. Steps that run
# later (NOTICE, the security scan, the risk report) can change either, and
# refresh_conformance then writes both again.
conformance_facts() {
    jq -c '[((.metadata | objects | .properties) // [])[]? | select(type == "object"
             and (.name == "bomlens:pipeline-step-failed" or .name == "bomlens:vulnerability-check-failed"))
           | [.name, .value]]' "$OUTPUT_FILE" 2>/dev/null || true
}
CONFORMANCE_FACTS="$(conformance_facts)"
# refresh_conformance: run the conformance check again, the way it ran above,
# when the facts it reports have changed since, so its failed-step list and
# completeness row match the SBOM as it is now. Not a step of its own (a
# failure is said and leaves the earlier report), and it never writes the SBOM.
# For --analyze the check reads the received document, which does not carry
# this run's stamps, so the vulnerability-check fact is passed to it.
refresh_conformance() {
    local facts vc=""
    [ -n "$CONFORMANCE_INPUT" ] && [ -f "$CONFORMANCE_INPUT" ] && [ -f "${OUT_PREFIX}_conformance.json" ] || return 0
    facts="$(conformance_facts)"
    [ "$facts" != "$CONFORMANCE_FACTS" ] || return 0
    CONFORMANCE_FACTS="$facts"
    if [ "$CONFORMANCE_SUPPLIED" = true ]; then
        vc="$(jq -r '[((.metadata | objects | .properties) // [])[]? | select(.name? == "bomlens:vulnerability-check-failed") | .value | strings][0] // empty' "$OUTPUT_FILE" 2>/dev/null)" || vc=""
    fi
    (
        [ -z "$CONFORMANCE_RUN_MODE" ] || export MODE="$CONFORMANCE_RUN_MODE"
        [ "$CONFORMANCE_SUPPLIED" != true ] || export BOMLENS_SBOM_SUPPLIED=true
        [ -z "$vc" ] || export BOMLENS_VULNERABILITY_CHECK_FAILED="$vc"
        bash "$LIBDIR/validate-sbom.sh" "$CONFORMANCE_INPUT" "$OUT_PREFIX" "$PROJECT_NAME" >/dev/null
    ) || echo "[WARN] could not refresh the conformance check report with the steps that ran after it; it lists the failed steps as they were when it ran." >&2
    # The check rewrote the completeness file and the summary from the document
    # it read; the result's own verdict is the final SBOM's.
    assess_result_completeness
}
# --no-report skips the risk-report block below, which collects the summary
# facts, but the CLI's closing summary still needs them on the host.
if [ "${GENERATE_REPORT:-false}" != "true" ] && [ -f "${OUT_PREFIX}_summary.result" ]; then
    ARTIFACTS+=("${OUT_PREFIX}_summary.result")
fi

# Deep license detection (scancode, opt-in). Only meaningful for source trees.
DEEP_SRC="${SOURCE_ROOT:-/src}"
# BOMLENS_DEEP_LICENSE_RC: the caller already ran deep-license.sh in the
# deep-license image and wrote ${OUT_PREFIX}_scancode.json, because this stage
# runs on the deep-cve image (grype, no scancode); the value is its exit code,
# recorded here as if it had run in this container.
# BOMLENS_DEEP_LICENSE_STARTED and _ENDED, when given, are when it ran.
_dl_handed=""
[[ "${BOMLENS_DEEP_LICENSE_RC:-}" =~ ^[0-9]{1,3}$ ]] && _dl_handed=1
if [ "$SOURCE_SCAN" = "true" ] && [ "${DEEP_LICENSE:-false}" = "true" ] && { [ -d "$DEEP_SRC" ] || [ -n "$_dl_handed" ]; }; then
    _dl_started="$(er_now)"
    _dl_ended=""
    _dl_rc=0
    if [ -n "$_dl_handed" ]; then
        _dl_rc="$BOMLENS_DEEP_LICENSE_RC"
        _dl_ts='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
        [[ "${BOMLENS_DEEP_LICENSE_STARTED:-}" =~ $_dl_ts ]] && _dl_started="$BOMLENS_DEEP_LICENSE_STARTED"
        [[ "${BOMLENS_DEEP_LICENSE_ENDED:-}" =~ $_dl_ts ]] && _dl_ended="$BOMLENS_DEEP_LICENSE_ENDED"
        echo "[INFO] scancode deep license detection ran before this stage, in the deep-license image (exit code $_dl_rc)."
        case "$_dl_rc" in 0|6) [ -f "${OUT_PREFIX}_scancode.json" ] || _dl_rc=1 ;; esac
    else
        echo "[INFO] Running scancode deep license detection..."
        # This run's own output folder, when it sits inside the scanned tree (a
        # CLI scan of the current folder), is not the project's source.
        DEEP_LICENSE_EXCLUDE="${SRC_TREE_EXCLUDE:-} $OUT_PREFIX" \
            bash "$LIBDIR/deep-license.sh" "$DEEP_SRC" "${OUT_PREFIX}_scancode.json" || _dl_rc=$?
    fi
    case "$_dl_rc" in
        0)
            ARTIFACTS+=("${OUT_PREFIX}_scancode.json")
            er_record deep-license ok "" "$RESULT_FOLDERS_DETAIL" "$_dl_started" "$_dl_ended" ;;
        6)
            ARTIFACTS+=("${OUT_PREFIX}_scancode.json")
            er_record deep-license degraded failed "$(result_folders_detail "scancode reported errors on some files")" "$_dl_started" "$_dl_ended" ;;
        3)
            # Say why scancode is missing: the CLI ran this step here because
            # the scancode image could not be pulled, the image the caller
            # handed the scan to had none, or this is the deep-cve image (grype,
            # no scancode), which a caller that does not run the licence scan
            # first leaves without it.
            if [ -n "${BOMLENS_DEEP_LICENSE_FALLBACK:-}" ]; then
                echo "[WARN] --deep-license: the scancode image ${BOMLENS_DEEP_LICENSE_FALLBACK} was not available, so the licence scan did not run." >&2
                er_record deep-license skipped fallback "the scancode image was not available: ${BOMLENS_DEEP_LICENSE_FALLBACK}" "$_dl_started" "$_dl_ended"
            elif [ -n "$_dl_handed" ]; then
                echo "[WARN] --deep-license: scancode was not in the image the licence scan ran on, so it did not run." >&2
                er_record deep-license skipped not_installed "scancode was not in the image the licence scan ran on" "$_dl_started" "$_dl_ended"
            elif command -v grype >/dev/null 2>&1; then
                echo "[WARN] --deep-license: this stage runs on the deep-cve image, which has grype but not scancode, so the licence scan did not run. Run it in the bomlens-deep-license image before this stage and pass its exit code as BOMLENS_DEEP_LICENSE_RC (the CLI does this with --deep-cve)." >&2
                er_record deep-license skipped not_installed "scancode is not in this image: the deep-cve image has grype only" "$_dl_started" "$_dl_ended"
            else
                echo "[WARN] --deep-license requested but scancode not in image (use the bomlens-deep-license image, or rebuild with --build-arg SBOM_DEEP_LICENSE=true)." >&2
                er_record deep-license skipped not_installed "scancode is not in this image" "$_dl_started" "$_dl_ended"
            fi ;;
        4)
            er_record deep-license skipped too_large "more than ${DEEP_LICENSE_MAX_FILES:-20000} source files" "$_dl_started" "$_dl_ended" ;;
        5)
            er_record deep-license failed timeout "stopped after ${DEEP_LICENSE_TIMEOUT:-600}s" "$_dl_started" "$_dl_ended" ;;
        *)
            echo "[WARN] scancode run failed." >&2
            er_record deep-license failed failed "" "$_dl_started" "$_dl_ended" ;;
    esac
elif [ "$SOURCE_SCAN" = "true" ] && [ "${DEEP_LICENSE:-false}" = "true" ]; then
    er_record deep-license skipped no_input "no source tree at $DEEP_SRC"
elif [ "$SOURCE_SCAN" = "true" ]; then
    er_record deep-license disabled
elif [ "${DEEP_LICENSE:-false}" = "true" ]; then
    er_record deep-license skipped no_input "not a source scan"
fi

# Where this mode's scanned files sit on disk. SOURCE (web UI) and POSTPROCESS
# (the CLI source scan, which mounts the scanned tree at /src) both look at a
# source tree; ROOTFS looks at the extracted image directory. FIRMWARE handles
# itself inside scan-firmware.sh, because its extracted rootfs is a temp dir
# removed before we get here. AIBOM/ANALYZE/MERGE have no files at all.
SRC_TREE_DIR=""
UNPACKED_DIR=""
case "$SCAN_MODE" in
    SOURCE) SRC_TREE_DIR="${SOURCE_ROOT:-/src}" ;;
    POSTPROCESS) [ "$SOURCE_SCAN" = "true" ] && SRC_TREE_DIR="${SOURCE_ROOT:-/src}" ;;
    ROOTFS) SRC_TREE_DIR="$TARGET_DIR" ;;
    IMAGE|BINARY)
        # A container image is layers, and a build artifact is one packed file:
        # neither has a directory to walk, so the scan alone can say what is
        # INSIDE them but never show it. Unpack a readable copy to a temp dir,
        # build the tree and snapshot from it, and delete it below — the same
        # shape scan-firmware.sh already uses for its extraction. Best-effort:
        # an ELF binary or a missing docker socket prints nothing and the file
        # views are simply absent.
        UNPACK_TARGET="${IMAGE_READ_TARGET:-$TARGET_IMAGE}"
        [ "$SCAN_MODE" = "BINARY" ] && UNPACK_TARGET="$TARGET_FILE"
        # stdout is the directory (empty when it could not unpack); stderr is the
        # reason, and belongs in the scan log where the user reads it. An image
        # already unpacked for the declared components is not unpacked twice.
        if [ "$SCAN_MODE" = IMAGE ] && [ "${DELIVERED_UNPACK_TRIED:-}" = 1 ]; then
            UNPACKED_DIR="${DELIVERED_ROOT:-}"
        else
            UNPACKED_DIR="$(bash "$LIBDIR/unpack-scan-target.sh" "$SCAN_MODE" "$UNPACK_TARGET")"
        fi
        SRC_TREE_DIR="$UNPACKED_DIR"
        ;;
esac
[ -n "$SRC_TREE_DIR" ] && [ -d "$SRC_TREE_DIR" ] || SRC_TREE_DIR=""

# Source file tree (${OUT_PREFIX}_files.json): a ScanCode-shaped inventory so the
# web UI's source-tree view works WITHOUT the opt-in ScanCode deep-license scan —
# structure only, no licenses. When ScanCode already produced a _scancode.json,
# that one wins (it carries licenses), so we skip this fallback. Best-effort:
# never aborts.
#
# A "current folder" scan writes this run's own output subfolder
# (${OUT_PREFIX}/) inside the very directory being scanned, so it is a real
# child of SRC_TREE_DIR by the time this runs: earlier steps already wrote
# into it. Two different launch shapes hit this, detected two different ways:
#   - CLI, no --output-dir: OUTPUT_HOST_DIR ends up NESTED under SCAN_INPUT_DIR
#     (a subfolder, not the same directory), so bomlens.sh knows both as
#     plain host strings and sets SRC_TREE_EXCLUDE itself when that is the case.
#   - Web UI, Current folder target: /src and /host-output are two bind mounts
#     of the IDENTICAL host directory (server.py launches with
#     `-v $(pwd):/src -v $(pwd):/host-output`), which two different container
#     paths can't reveal. So when the host did not already set
#     SRC_TREE_EXCLUDE, fall back to comparing device+inode, which is exactly
#     the same location in that shape (and reliably different in the CLI's
#     nested one, where this fallback correctly finds nothing to do).
if [ -z "${SRC_TREE_EXCLUDE:-}" ] && [ -n "$SRC_TREE_DIR" ] && [ -d /host-output ]; then
    src_dev_ino="$(stat -c '%d:%i' "$SRC_TREE_DIR" 2>/dev/null)"
    out_dev_ino="$(stat -c '%d:%i' /host-output 2>/dev/null)"
    if [ -n "$src_dev_ino" ] && [ "$src_dev_ino" = "$out_dev_ino" ]; then
        SRC_TREE_EXCLUDE="$OUT_PREFIX"
    fi
fi
# In a source scan, the BomLens result folders in the tree (an earlier scan's,
# or this run's own) are left out by their path as well (result-folders.sh).
_sft_skip_results=0
[ "$SOURCE_SCAN" != "true" ] || _sft_skip_results=1
if [ ! -f "${OUT_PREFIX}_scancode.json" ] && [ -n "$SRC_TREE_DIR" ]; then
    OPTIONAL_STEP_DETAIL="$RESULT_FOLDERS_DETAIL"
    run_optional_step source-file-tree env SOURCE_TREE_SKIP_RESULTS="$_sft_skip_results" \
        bash "$LIBDIR/source-file-tree.sh" "$SRC_TREE_DIR" "${OUT_PREFIX}_files.json" "${SRC_TREE_EXCLUDE:-}"
fi

# Collect the file tree if any source-having mode produced one (the modes above,
# or FIRMWARE from scan-firmware.sh).
[ -f "${OUT_PREFIX}_files.json" ] && ARTIFACTS+=("${OUT_PREFIX}_files.json")

# Source snapshot (${OUT_PREFIX}_source.json): the CONTENT behind that tree, so
# the UI can show what was scanned and not only what was found. Takes the file
# list just written (either artifact — both carry the same ScanCode `files[]`
# shape) so the exclusions live in one place. The scanned tree is gone once the
# container exits, which is why the content is captured now. FIRMWARE again does
# its own inside scan-firmware.sh. Best-effort: never aborts.
if [ -n "$SRC_TREE_DIR" ]; then
    SRC_LIST=""
    [ -f "${OUT_PREFIX}_files.json" ] && SRC_LIST="${OUT_PREFIX}_files.json"
    [ -f "${OUT_PREFIX}_scancode.json" ] && SRC_LIST="${OUT_PREFIX}_scancode.json"
    if [ -n "$SRC_LIST" ]; then
        OPTIONAL_STEP_DETAIL="$RESULT_FOLDERS_DETAIL"
        run_optional_step source-snapshot python3 "$LIBDIR/source-snapshot.py" \
            "$SRC_TREE_DIR" "$SRC_LIST" "${OUT_PREFIX}_source.json"
    fi
fi
[ -f "${OUT_PREFIX}_source.json" ] && ARTIFACTS+=("${OUT_PREFIX}_source.json")
# The unpacked copy of an image / build artifact has served its purpose once the
# tree and the snapshot are written. It can be gigabytes, so it goes now rather
# than at container exit.
# The firmware rootfs kept for the declared components, and syft's package
# records written for them (a ROOTFS target is the user's own folder and stays).
if [ "$SCAN_MODE" = FIRMWARE ] && [ -n "${DELIVERED_PARENT:-}" ] && [ -d "$DELIVERED_PARENT" ]; then
    rm -rf "$DELIVERED_PARENT"
fi
[ "$SCAN_MODE" != FIRMWARE ] && [ -n "${DELIVERED_SYFT:-}" ] && rm -f "$DELIVERED_SYFT"
if [ -n "$UNPACKED_DIR" ] && [ -d "$UNPACKED_DIR" ]; then
    rm -rf "$UNPACKED_DIR"
fi
# Supplier-SBOM header summary (ANALYZE, written before the conversion above).
[ -f "${OUT_PREFIX}_input.json" ] && ARTIFACTS+=("${OUT_PREFIX}_input.json")
# Yocto VEX judgement counts (parse-yocto-spdx.py). Shipped as an artifact because
# the numbers it carries — how many CVEs the build already patched — are not
# recoverable from the CycloneDX or the security report, which list only what is
# still unresolved.
[ -f "${OUT_PREFIX}_yocto_vex.json" ] && ARTIFACTS+=("${OUT_PREFIX}_yocto_vex.json")

# The SBOM as it is now must be a document jq can read and write: valid JSON
# nested no deeper than jq parses (256 units, see check-sbom-depth.py). A
# document within that limit cannot hold text jq 1.8 wrote for nesting it
# could not print, so no text is searched for. A step that damaged the SBOM
# fails the run here, loudly, and the SBOM is renamed to _bom.refused.json
# (the host copy too) so no result reads as a finished one. Called before the
# first sync of the finished SBOM and again before signing.
final_sbom_check() {
    [ -f "$OUTPUT_FILE" ] || return 0
    local why=""
    if ! jq empty "$OUTPUT_FILE" >/dev/null 2>&1; then
        why="is not valid JSON, or is nested deeper than jq can read"
    elif command -v python3 >/dev/null 2>&1 \
        && ! python3 -I "$LIBDIR/check-sbom-depth.py" "$OUTPUT_FILE" "$OUTPUT_FILE" 256 >/dev/null 2>&1; then
        why="is nested deeper than jq can write"
    fi
    [ -n "$why" ] || return 0
    local refused="${OUT_PREFIX}_bom.refused.json"
    mv -f "$OUTPUT_FILE" "$refused" 2>/dev/null || true
    if [ -n "${HOST_OUTPUT_DIR:-}" ] && [ -f "$HOST_OUTPUT_DIR/$OUTPUT_FILE" ]; then
        mv -f "$HOST_OUTPUT_DIR/$OUTPUT_FILE" "$HOST_OUTPUT_DIR/$refused" 2>/dev/null || true
    fi
    ARTIFACTS=("$refused")
    sync_artifacts
    echo "[ERROR] the SBOM written by this run $why: kept as $refused." >&2
    echo "        Flatten the nested components, or regenerate the SBOM, and run again." >&2
    exit 1
}
# The BOM is fully enriched at this point (stamp/normalize/CPE/EOL/malicious/
# vendored all done) and NOTICE/security below can each run for a while —
# sync now so an interruption in either still leaves a complete, usable BOM.
final_sbom_check
sync_artifacts

# Whether this result can be read as complete: one verdict (complete, partial or
# unreliable, with the reasons) that the notice, the security and risk reports
# and the conformance check all state, and that the web layer can read without
# recomputing it. Not a pipeline step: it never marks the SBOM, and a failure
# only leaves the file out.
# Called again whenever the conformance check is refreshed below, since that
# check rewrites both files from the document it judges.
assess_result_completeness() {
    [ -s "$OUTPUT_FILE" ] || return 0
    bash "$LIBDIR/assess-completeness.sh" "$OUTPUT_FILE" "$OUT_PREFIX" >/dev/null || true
    # The CLI's closing summary states this same verdict. validate-sbom.sh wrote
    # its own earlier from a CycloneDX document only, so redo the completeness keys
    # from the final file (a received SPDX SBOM is judged here, after conversion).
    if [ -f "${OUT_PREFIX}_summary.result" ] && [ -f "${OUT_PREFIX}_completeness.json" ]; then
        _sum_tmp="$(mktemp 2>/dev/null)" || _sum_tmp=""
        if [ -n "$_sum_tmp" ] && grep -v '^completeness' "${OUT_PREFIX}_summary.result" > "$_sum_tmp" 2>/dev/null; then
            case "$(jq -r '.grade // empty' "${OUT_PREFIX}_completeness.json" 2>/dev/null)" in
                partial|unreliable)
                    jq -r '"completeness\t\(.grade)",
                        "completenessReasons\t\(.reasons | map(.code) | join(","))",
                        (.reasons[]? | "completenessFix\t\(.code)\t\(.fix.en | gsub("\\p{Cc}"; " "))")' \
                        "${OUT_PREFIX}_completeness.json" >> "$_sum_tmp" 2>/dev/null || true ;;
            esac
            cat "$_sum_tmp" > "${OUT_PREFIX}_summary.result"
        fi
        rm -f "$_sum_tmp"
    fi
}
if [ -s "$OUTPUT_FILE" ]; then
    assess_result_completeness
    [ -f "${OUT_PREFIX}_completeness.json" ] && ARTIFACTS+=("${OUT_PREFIX}_completeness.json")
fi

if [ "${GENERATE_SECURITY:-false}" != "true" ]; then
    er_record scan-security disabled
fi
# A Trivy database mounted at /trivy-db (the plan's trivy-db mount, read-only):
# Trivy reads it as it is, with no update, no download and no write, so the
# scan runs with no network and a read-only root. A mount with no database in
# it fails the step with that reason rather than a download error, and a
# database older than BOMLENS_TRIVY_DB_MAX_AGE_DAYS (7) days degrades it.
TRIVY_DB_MOUNT="/trivy-db"
_trivy_db_ready=true; _trivy_db_age=""
if [ "${GENERATE_SECURITY:-false}" = "true" ] && [ -d "$TRIVY_DB_MOUNT" ]; then
    if [ -f "$TRIVY_DB_MOUNT/db/trivy.db" ]; then
        export TRIVY_CACHE_DIR="$TRIVY_DB_MOUNT" TRIVY_SKIP_DB_UPDATE=true TRIVY_SKIP_JAVA_DB_UPDATE=true TRIVY_OFFLINE_SCAN=true
        _trivy_db_age="$(jq -r '(.UpdatedAt // empty) | sub("\\.[0-9]+"; "") | ((now - fromdateiso8601) / 86400 | floor)' "$TRIVY_DB_MOUNT/db/metadata.json" 2>/dev/null || true)"
        echo "[security] Trivy database: $TRIVY_DB_MOUNT (read as it is, no update${_trivy_db_age:+; $_trivy_db_age day(s) old})"
    else
        _trivy_db_ready=false
        echo "[WARN] security scan skipped: $TRIVY_DB_MOUNT is mounted but holds no Trivy database (db/trivy.db)." >&2
        mark_pipeline_warning "$OUTPUT_FILE" scan-security
        er_record scan-security failed failed "no Trivy database in the trivy-db mount ($TRIVY_DB_MOUNT/db/trivy.db)"
    fi
fi
# CPE index match (FIRMWARE, ROOTFS, BINARY, and a Yocto SPDX 2.2 archive):
# components with no package purl
# but a CPE (a binary syft's classifier named, a library a signature checker
# found, a CPE enrich-cpe.sh added from cpe-name-map.json) are matched against
# the bundled NVD index, since Trivy never reads component.cpe. Runs here, after
# every CPE enrichment step, and writes the sidecar scan-security.sh merges.
# scan-security.sh is told whether it ran, so it can name the components no
# check reached.
BOMLENS_CPE_INDEX_MATCHED=false
BOMLENS_CPE_INDEX_SCOPE=""
_cpe_mode="$SCAN_MODE"
[ "$YOCTO_CPE_MATCH" = true ] && _cpe_mode=YOCTO
# A received SBOM (--analyze) is matched only when asked (ANALYZE_CPE_INDEX=true),
# and then only the components BomLens's own upstream table identified
# (bomlens:purlSource=upstream-map). A name and version a supplier typed is not
# matched against the index.
if [ "$_cpe_mode" = ANALYZE ] && [ "${ANALYZE_CPE_INDEX:-false}" = "true" ]; then
    _cpe_mode=ANALYZE_UPSTREAM
    BOMLENS_CPE_INDEX_SCOPE=upstream-map
fi
case "$_cpe_mode" in FIRMWARE|ROOTFS|BINARY|YOCTO|ANALYZE_UPSTREAM)
    if [ "${GENERATE_SECURITY:-false}" != "true" ]; then
        er_record match-cpe disabled
    else
        _mc_started="$(er_now)"; er_event step.start match-cpe
        _mc_rc=0
        _mc_counts="$(CPE_INDEX_SCOPE="$BOMLENS_CPE_INDEX_SCOPE" bash "$LIBDIR/match-cpe-index.sh" "$OUTPUT_FILE" "$OUT_PREFIX")" || _mc_rc=$?
        case "$_mc_rc" in
            0) BOMLENS_CPE_INDEX_MATCHED=true
               er_record match-cpe ok "" "" "$_mc_started" "" "$_mc_counts" ;;
            3) er_record match-cpe skipped not_installed "no CPE index in this image" "$_mc_started" ;;
            4) er_record match-cpe disabled "" "CVE_BIN_TOOL_MODE=components-only" "$_mc_started" ;;
            *) echo "[WARN] post-process step 'match-cpe' failed; CVEs of components with no package purl are not reported." >&2
               mark_pipeline_warning "$OUTPUT_FILE" match-cpe
               er_record match-cpe failed failed "" "$_mc_started" ;;
        esac
    fi ;;
esac
export BOMLENS_CPE_INDEX_MATCHED BOMLENS_CPE_INDEX_SCOPE
# A received SBOM (--analyze) is matched against the CPE index only for the
# upstream-table components, and only when asked; the security report says what
# was left out next to the components that only that step could have reached.
BOMLENS_CPE_INDEX_SKIPPED=""
if [ "$SCAN_MODE" = "ANALYZE" ] && [ "$YOCTO_CPE_MATCH" != true ]; then
    if [ "$BOMLENS_CPE_INDEX_MATCHED" = true ] && [ "$BOMLENS_CPE_INDEX_SCOPE" = upstream-map ]; then
        BOMLENS_CPE_INDEX_SKIPPED="analyze-upstream-map-only"
    else
        BOMLENS_CPE_INDEX_SKIPPED="analyze-mode"
    fi
fi
export BOMLENS_CPE_INDEX_SKIPPED
# Go reachability (--reachability, opt-in): govulncheck judges whether the code
# each Go advisory lives in is reached, from the source's call graph (run in
# stage 1, which has the Go toolchain) or from a Go executable's symbols. The
# judgements go into a CycloneDX VEX (_reachability.cdx.json); scan-security.sh
# then marks the matching findings and counts the unreachable ones apart. Off,
# this does nothing but record the step as disabled. The Go vulnerability
# database is read over the network; without it the step is skipped.
REACHABILITY_DOC=""
_rch_mode=""
case "$SCAN_MODE" in
    SOURCE|POSTPROCESS) _rch_mode=source ;;
    BINARY) _rch_mode=binary ;;
esac
if [ -n "$_rch_mode" ]; then
    if [ "${REACHABILITY:-false}" != "true" ]; then
        rm -f "${OUT_PREFIX}_govulncheck_stage1.json" "${OUT_PREFIX}_govulncheck_stage1.err" "${OUT_PREFIX}_govulncheck_stage1.rc"
        er_record reachability disabled
    else
        _rch_started="$(er_now)"; er_event step.start reachability
        _rch_rc=0
        _rch_out="$(REACHABILITY_NONCE="$REACHABILITY_NONCE" bash "$LIBDIR/reachability.sh" "$OUTPUT_FILE" "$OUT_PREFIX" "$_rch_mode" "${TARGET_FILE:-}")" || _rch_rc=$?
        _rch_detail="$(jq -r '.detail // empty' <<<"$_rch_out" 2>/dev/null)" || _rch_detail=""
        case "$_rch_rc" in
            0) REACHABILITY_DOC="${OUT_PREFIX}_reachability.cdx.json"
               ARTIFACTS+=("$REACHABILITY_DOC")
               echo "[reachability] $(jq -r '"\(.exploitable) reached, \(.not_affected) not reached"' <<<"$_rch_out" 2>/dev/null) (govulncheck, $_rch_mode): $REACHABILITY_DOC"
               er_record reachability ok "" "" "$_rch_started" "" \
                   "$(jq -c '{exploitable, not_affected, components}' <<<"$_rch_out" 2>/dev/null)" ;;
            4) REACHABILITY_DOC="${OUT_PREFIX}_reachability.cdx.json"
               ARTIFACTS+=("$REACHABILITY_DOC")
               echo "[WARN] --reachability: ${_rch_detail}; its components get no judgement from it." >&2
               er_record reachability degraded unavailable "$_rch_detail" "$_rch_started" "" \
                   "$(jq -c '{exploitable, not_affected, components}' <<<"$_rch_out" 2>/dev/null)" ;;
            3) echo "[WARN] --reachability skipped: ${_rch_detail}. Allow access to vuln.go.dev and run again." >&2
               er_record reachability skipped unavailable "$_rch_detail" "$_rch_started" ;;
            10) echo "[WARN] --reachability skipped: govulncheck is not in this image. Refresh it (docker pull) and run again." >&2
                er_record reachability skipped not_installed "$_rch_detail" "$_rch_started" ;;
            11) echo "[reachability] nothing to judge: ${_rch_detail}."
                er_record reachability skipped no_input "$_rch_detail" "$_rch_started" ;;
            12) echo "[WARN] --reachability skipped: ${_rch_detail}." >&2
                er_record reachability skipped too_large "$_rch_detail" "$_rch_started" ;;
            *) echo "[WARN] post-process step 'reachability' failed: ${_rch_detail:-see the log above}." >&2
               mark_pipeline_warning "$OUTPUT_FILE" reachability
               er_record reachability failed failed "$_rch_detail" "$_rch_started" ;;
        esac
        sync_artifacts
    fi
fi
export REACHABILITY_DOC
# scan-nvd-cpe.py (run by scan-security.sh for --deep-cve) writes how grype
# went to this file: {"status": "ok"|"degraded"|"failed", "detail": ...}.
BOMLENS_DEEP_CVE_STATUS_FILE="$(mktemp 2>/dev/null)" || BOMLENS_DEEP_CVE_STATUS_FILE=""
export BOMLENS_DEEP_CVE_STATUS_FILE
# scan-go-vulndb.py (run by scan-security.sh) writes how the Go vulnerability
# database match went to this file: {"status": ..., "detail": ...}. Empty
# afterwards means scan-security.sh never reached the match.
BOMLENS_GO_VULNDB_STATUS_FILE="$(mktemp 2>/dev/null)" || BOMLENS_GO_VULNDB_STATUS_FILE=""
export BOMLENS_GO_VULNDB_STATUS_FILE
_ss_status=""
if [ "${GENERATE_SECURITY:-false}" = "true" ] && [ "$_trivy_db_ready" = true ]; then
    # A report an earlier run left in this folder is not this run's.
    rm -f "${OUT_PREFIX}_security.json"
    run_optional_step scan-security bash "$LIBDIR/scan-security.sh" "$OUTPUT_FILE" "$OUT_PREFIX" "$PROJECT_NAME"
    _ss_status="$OPTIONAL_STEP_STATUS"
    # Trivy's database download refused for an untrusted certificate (a
    # proxy that inspects TLS): one line naming SBOM_EXTRA_CA_CERTS.
    _ss_scan_error="$(jq -r '.ScanError.Message // empty' "${OUT_PREFIX}_security.json" 2>/dev/null || true)"
    [ -z "$_ss_scan_error" ] || tls_trust_hint "security scan (Trivy)" - <<< "$_ss_scan_error"
    # scan-security.sh returns 0 when Trivy itself failed (the report says so),
    # but the step did not give its result: list it with the failed steps. The
    # result manifest reads the same ScanError (engine-result.sh).
    if [ -n "$_ss_scan_error" ] && [ "$_ss_status" = ok ]; then
        mark_pipeline_warning "$OUTPUT_FILE" scan-security
    fi
    _trivy_db_max="${BOMLENS_TRIVY_DB_MAX_AGE_DAYS:-7}"
    case "$_trivy_db_max" in ''|*[!0-9]*) _trivy_db_max=7 ;; esac
    if [[ "$_trivy_db_age" =~ ^[0-9]+$ ]] && [ "$_trivy_db_age" -gt "$_trivy_db_max" ] \
       && jq -e 'has("Results") and (.ScanError | not)' "${OUT_PREFIX}_security.json" >/dev/null 2>&1; then
        echo "[WARN] the Trivy database in $TRIVY_DB_MOUNT is $_trivy_db_age days old; vulnerabilities published since are not reported." >&2
        er_record scan-security degraded unavailable "the Trivy database is $_trivy_db_age days old (over $_trivy_db_max)"
    fi
    [ -f "${OUT_PREFIX}_security.json" ] && ARTIFACTS+=("${OUT_PREFIX}_security.json")
    [ -f "${OUT_PREFIX}_security_trivy.json" ] && ARTIFACTS+=("${OUT_PREFIX}_security_trivy.json")
    [ -f "${OUT_PREFIX}_security.md" ] && ARTIFACTS+=("${OUT_PREFIX}_security.md")
    [ -f "${OUT_PREFIX}_security.html" ] && ARTIFACTS+=("${OUT_PREFIX}_security.html")
    [ -f "${OUT_PREFIX}_security_epss.json" ] && ARTIFACTS+=("${OUT_PREFIX}_security_epss.json")
    sync_artifacts
fi
# A security scan that was asked for and gave no result (Trivy failed, its
# database was missing, the step failed, or Trivy is not in the image) makes the
# result partial: the SBOM is stamped (bomlens:vulnerability-check-failed), so
# the NOTICE, the risk report, the refreshed conformance check and the closing
# summary written below state it as the security report does. A database that
# is only old is not stamped: the check ran (it is recorded as degraded above).
if [ "${GENERATE_SECURITY:-false}" = "true" ]; then
    _vc_reason=""
    if [ "$_trivy_db_ready" != true ]; then
        _vc_reason="no Trivy database in the trivy-db mount"
    elif [ "$_ss_status" = ok ] && [ ! -f "${OUT_PREFIX}_security.json" ] && ! command -v trivy >/dev/null 2>&1; then
        _vc_reason="Trivy is not in this image"
    fi
    _vc_stamped="$(mark_vulnerability_check "$OUTPUT_FILE" "$OUT_PREFIX" "$_vc_reason" "$_ss_status")"
    [ -z "$_vc_stamped" ] || echo "[WARN] the vulnerability check did not run or failed (${_vc_stamped}); the result is graded partial. Fix: let the scan reach the vulnerability database (SBOM_EXTRA_CA_CERTS for a proxy that inspects HTTPS, TRIVY_DB_REPOSITORY for a mirror) and scan again." >&2
fi
# Deep CVE matching (--deep-cve): scan-security.sh runs grype's CPE matcher
# when grype is in this image (the deep-cve image) and DEEP_CVE is not false.
# Asked for with no grype here, it is skipped: fallback when the CLI ran this
# stage without the deep-cve image (see BOMLENS_DEEP_CVE_FALLBACK below).
# A firmware or AI model scan has no package purls for grype to match: the
# step is disabled there whatever was asked, as it is without --security.
case "$SCAN_MODE" in
    FIRMWARE|AIBOM|MODELFILE|DATASET|AIDECLARE)
        if [ "${DEEP_CVE:-}" = "true" ]; then
            er_record deep-cve disabled "" "grype CPE matching does not apply to a $SCAN_MODE scan"
        else
            er_record deep-cve disabled
        fi ;;
    *) if [ "${GENERATE_SECURITY:-false}" != "true" ]; then
           er_record deep-cve disabled
       elif [ "${DEEP_CVE:-}" = "false" ] || { [ "${DEEP_CVE:-}" != "true" ] && ! command -v grype >/dev/null 2>&1; }; then
           er_record deep-cve disabled
       elif ! command -v grype >/dev/null 2>&1; then
           # BOMLENS_DEEP_CVE_FALLBACK: why the CLI ran this stage without
           # the deep-cve image (it could not be pulled, or no deep-cve image
           # of the scanner image's own build is known).
           if [ -n "${BOMLENS_DEEP_CVE_FALLBACK:-}" ]; then
               er_record deep-cve skipped fallback "${BOMLENS_DEEP_CVE_FALLBACK}"
           else
               er_record deep-cve skipped not_installed "grype is not in this image"
           fi
       elif [ "$_trivy_db_ready" != true ]; then
           er_record deep-cve skipped no_input "the security scan did not run"
       else
           _dc_status=""; _dc_detail=""
           if [ -s "$BOMLENS_DEEP_CVE_STATUS_FILE" ]; then
               _dc_status="$(jq -r '.status // empty' "$BOMLENS_DEEP_CVE_STATUS_FILE" 2>/dev/null || true)"
               _dc_detail="$(jq -r '.detail // empty' "$BOMLENS_DEEP_CVE_STATUS_FILE" 2>/dev/null || true)"
           fi
           [ -z "$_dc_detail" ] || tls_trust_hint "deep-cve (grype)" - <<< "$_dc_detail"
           if [ -f "${OUT_PREFIX}_security_grype.json" ]; then
               if [ "$_dc_status" = degraded ]; then
                   er_record deep-cve degraded unavailable "$_dc_detail"
               else
                   er_record deep-cve ok
               fi
           else
               er_record deep-cve failed failed "${_dc_detail:-grype did not write its result}"
           fi
       fi ;;
esac
if [ -n "$BOMLENS_DEEP_CVE_STATUS_FILE" ]; then rm -f "$BOMLENS_DEEP_CVE_STATUS_FILE"; fi

# Go vulnerability database (default on, BOMLENS_GO_VULNDB=false turns it off):
# scan-security.sh matched the SBOM's Go modules against the snapshot bundled
# in this image, or the export BOMLENS_GO_VULNDB_PATH names (vulndb.zip from
# vuln.go.dev, or that archive unpacked), and left _security_govulndb.json.
# Recorded here from scan-go-vulndb.py's status file and that file. A
# database older than BOMLENS_GO_VULNDB_MAX_AGE_DAYS (7) days that was not
# replaced by a newer download degrades the step: advisories published since
# are missing. With no status, scan-security.sh did not get as far as the
# match, and the step follows scan-security's own outcome.
_gv_db="${BOMLENS_GO_VULNDB_PATH:-$LIBDIR/go-vulndb.zip}"
_gv_sidecar="${OUT_PREFIX}_security_govulndb.json"
_gv_status=""; _gv_detail=""
if [ -n "$BOMLENS_GO_VULNDB_STATUS_FILE" ] && [ -s "$BOMLENS_GO_VULNDB_STATUS_FILE" ]; then
    _gv_status="$(jq -r '.status // empty' "$BOMLENS_GO_VULNDB_STATUS_FILE" 2>/dev/null || true)"
    _gv_detail="$(jq -r '.detail // empty' "$BOMLENS_GO_VULNDB_STATUS_FILE" 2>/dev/null || true)"
fi
[ -z "$_gv_detail" ] || tls_trust_hint "go-vulndb" - <<< "$_gv_detail"
_gv_counts=""
if [ -f "$_gv_sidecar" ]; then
    _gv_counts="$(jq -c '.GoVulnDB | {components: (.Components // 0), findings: (.New // 0), already_reported: (.AlreadyReported // 0)}' "$_gv_sidecar" 2>/dev/null)" || _gv_counts=""
fi
if [ "${GENERATE_SECURITY:-false}" != "true" ] || [ "${BOMLENS_GO_VULNDB:-true}" = "false" ]; then
    er_record go-vulndb disabled
elif [ "$_trivy_db_ready" != true ]; then
    er_record go-vulndb skipped no_input "the security scan did not run"
elif ! jq -e '[.components[]? | objects | recurse(.components[]? | objects) | .purl? | strings | select(test("^pkg:golang/[^@]+@."; "i") or test("^pkg:github/golang/go@go."; "i"))] | length > 0' "$OUTPUT_FILE" >/dev/null 2>&1; then
    # The standard library is written as pkg:github/golang/go (go-components.py)
    # and is matched as stdlib all the same.
    er_record go-vulndb skipped no_input "no Go module (pkg:golang) in the SBOM"
elif [ ! -e "$_gv_db" ]; then
    if [ -n "${BOMLENS_GO_VULNDB_PATH:-}" ]; then
        echo "[WARN] Go vulnerability database check skipped: BOMLENS_GO_VULNDB_PATH ($_gv_db) does not exist inside the container. Mount vulndb.zip from https://vuln.go.dev/vulndb.zip and point the variable at its path inside the container." >&2
        er_record go-vulndb skipped not_installed "BOMLENS_GO_VULNDB_PATH ($_gv_db) does not exist"
    else
        echo "[WARN] Go vulnerability database check skipped: this image has no snapshot of it ($_gv_db; the download failed when the image was built). Refresh the image (docker pull), or mount vulndb.zip from https://vuln.go.dev/vulndb.zip and set BOMLENS_GO_VULNDB_PATH to it." >&2
        er_record go-vulndb skipped not_installed "no Go vulnerability database snapshot in this image ($_gv_db)"
    fi
elif [ -z "$_gv_status" ]; then
    # scan-security.sh stopped before the match: Trivy is missing (the script
    # then exits early), or the step failed or was stopped.
    _gv_ss=""
    if [ -n "${ER_STEPS:-}" ] && [ -f "$ER_STEPS" ]; then
        _gv_ss="$(jq -r 'select(.id == "scan-security") | .status' "$ER_STEPS" 2>/dev/null | tail -n 1)" || _gv_ss=""
    fi
    if [ "$_gv_ss" = failed ]; then
        er_record go-vulndb failed failed "the security scan failed before the Go vulnerability database match ran"
    elif ! command -v trivy >/dev/null 2>&1; then
        er_record go-vulndb skipped no_input "the security scan did not run: trivy is not in this image"
    else
        er_record go-vulndb failed failed "the security scan ended before the Go vulnerability database match ran"
    fi
else
    case "$_gv_status" in
        ok) er_record go-vulndb ok "" "" "" "" "$_gv_counts" ;;
        degraded)
            case "$_gv_detail" in
                "the downloaded "*)
                    # The download worked; the source itself offered an old copy.
                    echo "[WARN] go-vulndb: ${_gv_detail}. A newer copy was downloaded, but the source (vuln.go.dev, or the mirror in BOMLENS_GO_VULNDB_URL) offered no newer one, so Go advisories published since may be missing. Check the mirror, or raise the limit with BOMLENS_GO_VULNDB_MAX_AGE_DAYS." >&2 ;;
                *)
                    echo "[WARN] go-vulndb: ${_gv_detail}. Go advisories published since are not reported. Allow the download (vuln.go.dev, or a mirror in BOMLENS_GO_VULNDB_URL), refresh the image, or mount a newer vulndb.zip with BOMLENS_GO_VULNDB_PATH." >&2 ;;
            esac
            er_record go-vulndb degraded unavailable "$_gv_detail" "" "" "$_gv_counts" ;;
        no_input) er_record go-vulndb skipped no_input "$_gv_detail" "" "" "$_gv_counts" ;;
        *) er_record go-vulndb failed failed "${_gv_detail:-the Go vulnerability database match failed}" ;;
    esac
fi
if [ -n "$BOMLENS_GO_VULNDB_STATUS_FILE" ]; then rm -f "$BOMLENS_GO_VULNDB_STATUS_FILE"; fi

# NOTICE: after the security scan, so the completeness notice it carries
# includes a vulnerability check that did not run or failed (stamped above).
if [ "${GENERATE_NOTICE:-false}" != "true" ]; then
    er_record generate-notice disabled
fi
if [ "${GENERATE_NOTICE:-false}" = "true" ]; then
    run_optional_step generate-notice bash "$LIBDIR/generate-notice.sh" "$OUTPUT_FILE" "$OUT_PREFIX" "$PROJECT_NAME"
    [ -f "${OUT_PREFIX}_NOTICE.txt" ] && ARTIFACTS+=("${OUT_PREFIX}_NOTICE.txt")
    [ -f "${OUT_PREFIX}_NOTICE.html" ] && ARTIFACTS+=("${OUT_PREFIX}_NOTICE.html")
    # PDF is produced only when a renderer is in the image (SBOM_PDF=true).
    [ -f "${OUT_PREFIX}_NOTICE.pdf" ] && ARTIFACTS+=("${OUT_PREFIX}_NOTICE.pdf")
    sync_artifacts
fi

# The conformance report was written before NOTICE and the security scan: bring
# its failed steps and completeness row up to date before the --fail-on gate and
# the risk report read it.
refresh_conformance

# A supplier's CycloneDX VEX (--vex): keep the statements that apply to this
# SBOM in ${OUT_PREFIX}_vex_imported.json. The SBOM and the security report are
# left as they are. An explicit request the document cannot satisfy is said
# plainly and does not stop the scan: the SBOM is already complete. A document
# with nothing that applies leaves an earlier received file as it was, as the
# web UI's import does.
if [ -n "${VEX_FILE:-}" ]; then
    vex_out="${OUT_PREFIX}_vex_imported.json"
    if [ ! -f "$VEX_FILE" ]; then
        echo "[WARN] --vex skipped: the document is not visible inside the container ($VEX_FILE). If it is a symbolic link, pass the real file." >&2
    elif [ ! -f "$LIBDIR/import-vex.py" ]; then
        echo "[WARN] --vex skipped: this scanner image predates --vex. Refresh it (docker pull) and run again." >&2
    else
        vex_tmp="${vex_out}.tmp.$$"
        vex_rc=0
        vex_json="$(python3 "$LIBDIR/import-vex.py" "$OUTPUT_FILE" "$VEX_FILE" "$vex_tmp" 2>/dev/null)" || vex_rc=$?
        case "$vex_rc" in
            0)
                if [ "$(printf '%s' "$vex_json" | jq -r '.imported')" = "0" ]; then
                    echo "[WARN] --vex: no statement in the document applies to a component of this SBOM ($(printf '%s' "$vex_json" | jq -r '.unmatched') name components it does not contain, $(printf '%s' "$vex_json" | jq -r '.ignored') ignored); nothing was saved." >&2
                elif mv "$vex_tmp" "$vex_out"; then
                    ARTIFACTS+=("$vex_out")
                    echo "[vex] $(printf '%s' "$vex_json" | jq -r '"\(.imported) statement(s) apply to this SBOM, \(.unmatched) name a component it does not contain, \(.ignored) ignored"') -> $(basename "$vex_out")"
                else
                    echo "[WARN] --vex: could not save $(basename "$vex_out") in the output folder." >&2
                fi
                ;;
            3)
                echo "[WARN] --vex skipped: the document describes $(printf '%s' "$vex_json" | jq -r '.vexProduct'), but this scan is $(printf '%s' "$vex_json" | jq -r '.scanProduct')$(printf '%s' "$vex_json" | jq -r 'if (.reason // "") != "" then ": " + .reason else "" end'). Use the VEX for this product and version." >&2
                ;;
            4)
                echo "[WARN] --vex skipped: the document holds too many statements to import." >&2
                ;;
            *)
                echo "[WARN] --vex skipped: the file is not a readable CycloneDX VEX document (JSON with bomFormat CycloneDX and a vulnerabilities list)." >&2
                ;;
        esac
        rm -f "$vex_tmp"
    fi
    sync_artifacts
fi

# --fail-on: judge the requested conditions now that the security report and the
# SBOM enrichments (malicious-package, license conflict) are final. The verdict
# goes to a small sidecar the CLI turns into an exit code; if this step cannot run
# there is no sidecar, and the CLI reports that rather than passing.
if [ -n "${FAIL_ON:-}" ]; then
    bash "$LIBDIR/evaluate-gate.sh" "$OUTPUT_FILE" "$OUT_PREFIX" "$FAIL_ON" \
        || echo "[WARN] --fail-on: the conditions could not be evaluated." >&2
    [ -f "${OUT_PREFIX}_gate.result" ] && ARTIFACTS+=("${OUT_PREFIX}_gate.result")
    sync_artifacts
fi

# The conformance check report is delivered whenever the check ran, also with
# --no-report, which skips only the risk report.
# "result" is the bare pass/fail sidecar --fail-on-conformance reads; it
# never appears in server.py's ARTIFACT_SUFFIXES (not human-facing), only
# in ARTIFACTS here so it actually reaches HOST_OUTPUT_DIR.
for ext in json md html result; do
    [ -f "${OUT_PREFIX}_conformance.${ext}" ] && ARTIFACTS+=("${OUT_PREFIX}_conformance.${ext}")
done

# Risk report (오픈소스위험분석보고서): always for ANALYZE, and for every other
# mode when GENERATE_REPORT=true (the CLI/UI default, opt-out via --no-report).
# It re-aggregates the notice + security artifacts already produced above.
# Conformance artifacts now exist in every generation mode (ANALYZE, the AI SBOM
# modes, and SOURCE/POSTPROCESS/ROOTFS/IMAGE/BINARY/FIRMWARE/MERGE); the [ -f ]
# guard only matters for the remaining modes (UI/DIFF), where generate-risk-report.sh
# drops the 포맷 검증 section accordingly.
# Placed before SPDX export/signing below: on failure, run_optional_step stamps
# $OUTPUT_FILE, and a stamp written after cosign has already signed it would
# invalidate that signature (the .sig would no longer verify against the
# now-different file).
if [ "$SCAN_MODE" = "ANALYZE" ] || [ "${GENERATE_REPORT:-false}" = "true" ]; then
    # Facts for the CLI's closing summary (written by validate-sbom.sh; not
    # human-facing, so it is not in server.py's ARTIFACT_SUFFIXES either).
    [ -f "${OUT_PREFIX}_summary.result" ] && ARTIFACTS+=("${OUT_PREFIX}_summary.result")
    run_optional_step generate-risk-report bash "$LIBDIR/generate-risk-report.sh" "$OUT_PREFIX" "$PROJECT_NAME" "$SCAN_MODE"
    [ -f "${OUT_PREFIX}_risk-report.md" ] && ARTIFACTS+=("${OUT_PREFIX}_risk-report.md")
    [ -f "${OUT_PREFIX}_risk-report.html" ] && ARTIFACTS+=("${OUT_PREFIX}_risk-report.html")
fi
# Once more for a risk report that failed (refresh_conformance is a no-op when
# nothing it reports has changed).
refresh_conformance

# SBOM body size cap: a scan run against --target (not through the web UI's
# upload) never passes through docker/web/server.py's MAX_BYTES["sbom"] check,
# and the UI's own /results and download paths read a generated SBOM off disk
# with no size gate of their own -- so nothing has ever refused an oversized
# document produced this way, and a browser tab fetching + parsing one in full
# is a real memory/hang risk. This reuses MAX_BYTES["sbom"]'s already-measured
# 100 MB figure as a consistent budget for one document rather than inventing
# a second number; the two are not wired together, so a legitimate change to
# one is not expected to move the other in lockstep. Placed after every
# enrichment step and before SPDX export/signing below, for the same reason
# generate-risk-report is: a stamp written after cosign has already signed
# would invalidate that signature. Oversized is stamped, not truncated or
# rejected -- a cut CycloneDX component list is a worse blind spot than a
# large file, and the scan already succeeded.
SBOM_SIZE_CAP="${SBOM_SIZE_CAP_BYTES:-$((100 * 1024 * 1024))}"   # 100 MB default; override for testing
# The `| tr` here is deliberate, not incidental: under `set -e`, a bare
# `wc -c < "$OUTPUT_FILE"` failing would abort the whole scan at its last
# step, so the pipeline's exit status is `tr`'s (always 0) instead -- an
# unreadable/missing OUTPUT_FILE just yields an empty $SBOM_BYTES, guarded
# below. SBOM_SIZE_CAP_BYTES is a test-only override (never documented for
# end users); a non-numeric value here would make the -gt comparison print
# "integer expression expected" and skip the cap rather than fail the scan.
SBOM_BYTES="$(wc -c < "$OUTPUT_FILE" 2>/dev/null | tr -d '[:space:]')"
if [ -n "$SBOM_BYTES" ] && [ "$SBOM_BYTES" -gt "$SBOM_SIZE_CAP" ]; then
    echo "[WARN] SBOM is $SBOM_BYTES bytes, over the $SBOM_SIZE_CAP-byte budget the web UI expects." >&2
    mark_document_status "$OUTPUT_FILE" "bomlens:sbom-oversized" "${SBOM_BYTES} bytes"
fi

# SPDX export (opt-in): convert the FINISHED CycloneDX BOM to SPDX 2.3 JSON as an
# additional artifact. Runs after every enrichment (so the SPDX reflects the final
# BOM) and before signing (so an enabled --sign covers it too). CycloneDX remains
# the working/upload format — Trivy, notice and Dependency-Track all consume it.
SPDX_FILE="${OUT_PREFIX}_bom.spdx.json"
if [ "${GENERATE_SPDX:-false}" = "true" ]; then
    SPDX_ARGS=("$OUTPUT_FILE" "$SPDX_FILE")
    [ "${BYTE_STABLE:-false}" = "true" ] && SPDX_ARGS+=(--stable)
    if bash "$LIBDIR/convert-to-spdx.sh" "${SPDX_ARGS[@]}"; then
        ARTIFACTS+=("$SPDX_FILE")
    else
        echo "[WARN] SPDX export failed; the CycloneDX SBOM and other artifacts are unaffected." >&2
    fi
fi

# SPDX 3.0.1 export (opt-in, GENERATE_SPDX3_SBOM): the software SBOM in SPDX
# 3.0.1, under its own name so it never collides with the AI document below. An
# AI model or dataset scan has that document as its SPDX 3.0.1 output instead.
SPDX3_SBOM_FILE="${OUT_PREFIX}_bom.spdx-3.0.json"
if [ "${GENERATE_SPDX3_SBOM:-false}" = "true" ]; then
    if [ "$AI_MODEL_SCAN" = "true" ]; then
        echo "[INFO] SPDX 3.0.1: an AI scan writes the AI document (_bom.spdx3.json); no separate software export."
    else
        SPDX3_SBOM_ARGS=("$OUTPUT_FILE" "$SPDX3_SBOM_FILE")
        [ "${BYTE_STABLE:-false}" = "true" ] && SPDX3_SBOM_ARGS+=(--stable)
        if bash "$LIBDIR/convert-to-spdx3.sh" "${SPDX3_SBOM_ARGS[@]}"; then
            ARTIFACTS+=("$SPDX3_SBOM_FILE")
        else
            echo "[WARN] SPDX 3.0.1 export failed; the CycloneDX SBOM and other artifacts are unaffected." >&2
        fi
    fi
fi

# SPDX 3.0.1 AI document (AI scans, on unless GENERATE_SPDX3=false): the
# finished CycloneDX BOM written with the AI and Dataset profiles, plus a check
# saying which fields came from the scan, which from the publisher's declaration,
# and which required ones are still open. The declaration is the file given with
# --ai-declare, or else the one a previous run or the web UI left in the output
# folder. A refused declaration is reported and the document is written without
# it, as a draft. Like the SPDX 2.3 export, a failure here leaves the CycloneDX
# SBOM and everything else untouched. Before signing, so --sign covers it.
SPDX3_FILE="${OUT_PREFIX}_bom.spdx3.json"
if [ "$AI_MODEL_SCAN" = "true" ] && [ "${GENERATE_SPDX3:-true}" != "false" ]; then
    SPDX3_DECL=""
    if [ -n "${AI_DECLARATION_FILE:-}" ]; then
        if [ -f "$AI_DECLARATION_FILE" ]; then
            SPDX3_DECL="$AI_DECLARATION_FILE"
        else
            echo "[WARN] --ai-declare: the declaration is not visible inside the container ($AI_DECLARATION_FILE). If it is a symbolic link, pass the real file." >&2
        fi
    elif [ -n "$HOST_OUTPUT_DIR" ] && [ -f "$HOST_OUTPUT_DIR/${OUT_PREFIX}_ai-declaration.json" ]; then
        SPDX3_DECL="$HOST_OUTPUT_DIR/${OUT_PREFIX}_ai-declaration.json"
        echo "[INFO] SPDX 3.0.1: applying the declaration kept in the output folder (${OUT_PREFIX}_ai-declaration.json)."
    fi
    # --prefix= keeps a prefix that begins with "-" from reading as an option.
    SPDX3_ARGS=(convert --bom "$OUTPUT_FILE" --out-dir . "--prefix=$OUT_PREFIX")
    [ "${BYTE_STABLE:-false}" = "true" ] && SPDX3_ARGS+=(--stable)
    spdx3_rc=0
    if [ -n "$SPDX3_DECL" ]; then
        # With --declaration-fallback a refused declaration still gives the
        # document (exit 2), and the check records the refusal for the web UI.
        python3 "$LIBDIR/convert-to-spdx3-ai.py" "${SPDX3_ARGS[@]}" --declaration "$SPDX3_DECL" \
            --declaration-fallback || spdx3_rc=$?
        if [ "$spdx3_rc" -eq 2 ] && [ "$SCAN_MODE" = "AIDECLARE" ]; then
            # Here the declaration is the input, not a supplement: without it
            # the result is a model with a name and nothing else.
            echo "[ERROR] The AI declaration was refused (reasons above). Fix the file and run again." >&2
            exit 1
        fi
        if [ "$spdx3_rc" -eq 2 ]; then
            echo "[ERROR] The AI declaration was refused (reasons above). The SPDX 3.0.1 document is written without it, as a draft. Fix the file and run again." >&2
            SPDX3_DECL=""
            spdx3_rc=0
        fi
    else
        python3 "$LIBDIR/convert-to-spdx3-ai.py" "${SPDX3_ARGS[@]}" || spdx3_rc=$?
    fi
    if [ "$spdx3_rc" -eq 0 ] && [ -f "$SPDX3_FILE" ]; then
        ARTIFACTS+=("$SPDX3_FILE" "${OUT_PREFIX}_spdx3-check.json" "${OUT_PREFIX}_spdx3-check.md")
        # The empty declaration for this scan: the fields a person fills, for
        # the datasets and base models this scan found. Edit it and pass it
        # back with --ai-declare. Not over a filled-in one passed back (see
        # AD_INPUT_IS_TEMPLATE above), which stays as it is; what a new one
        # would name that it lacks is said in a warning.
        # Not listed in ARTIFACTS then: sync_artifacts copies from the folder
        # this runs in, which is not always the output folder.
        if [ "$AD_INPUT_IS_TEMPLATE" = true ]; then
            _ad_tmp="$(mktemp -d)"
            if python3 "$LIBDIR/convert-to-spdx3-ai.py" template --bom "$OUTPUT_FILE" --out-dir "$_ad_tmp" \
                   "--prefix=$OUT_PREFIX" 2>/dev/null; then
                _ad_new="$(jq -nr --slurpfile old "$AI_DECLARATION_FILE" \
                    --slurpfile new "$_ad_tmp/${OUT_PREFIX}_ai-declaration.template.json" '
                    def refs: [(.model.baseModels[]?.ref), (.datasets[]?.ref)] | map(select(type == "string" and . != ""));
                    (($new[0] | refs) - ($old[0] | refs)) | unique | join(", ")' 2>/dev/null)"
                [ -z "$_ad_new" ] || echo "[WARN] this scan found base models or datasets that ${OUT_PREFIX}_ai-declaration.template.json, passed back with --ai-declare, does not list: ${_ad_new}. Add them to the file and run again." >&2
            fi
            rm -rf "$_ad_tmp"; unset _ad_tmp _ad_new
        elif python3 "$LIBDIR/convert-to-spdx3-ai.py" template --bom "$OUTPUT_FILE" --out-dir . \
               "--prefix=$OUT_PREFIX" 2>/dev/null; then
            ARTIFACTS+=("${OUT_PREFIX}_ai-declaration.template.json")
        fi
        # Keep an accepted --ai-declare file with the results, so a re-scan and
        # the web UI start from it. A file already in the output folder is
        # that same file and is left where it is.
        if [ -n "${AI_DECLARATION_FILE:-}" ] && [ "$SPDX3_DECL" = "$AI_DECLARATION_FILE" ]; then
            cp "$AI_DECLARATION_FILE" "${OUT_PREFIX}_ai-declaration.json" \
                && ARTIFACTS+=("${OUT_PREFIX}_ai-declaration.json")
        fi
    else
        echo "[WARN] SPDX 3.0.1 AI document failed; the CycloneDX SBOM and other artifacts are unaffected." >&2
    fi
fi

final_sbom_check
if [ "${SIGN_SBOM:-false}" = "true" ]; then
    if command -v cosign >/dev/null 2>&1 && [ -n "${COSIGN_KEY:-}" ]; then
        echo "[INFO] Signing SBOM with cosign..."
        _sign_started="$(er_now)"
        SIGN_FAILED=0
        # COSIGN_SIGN_FLAGS keeps the detached `.sig` next to the SBOM and keeps
        # the signature local. cosign 3 defaults to the Sigstore bundle format and
        # to resolving a signing config, both of which reject --output-signature
        # and --tlog-upload=false; the two opt-outs restore the documented
        # artifact. They are accepted by cosign 2 as well, so the command works
        # on either pinned version. cosign marks them deprecated, so the bundle
        # format is where this has to move once a plain detached signature is no
        # longer offered.
        COSIGN_SIGN_FLAGS=(--yes --use-signing-config=false --tlog-upload=false --new-bundle-format=false)
        if cosign sign-blob "${COSIGN_SIGN_FLAGS[@]}" --key "$COSIGN_KEY" \
               --output-signature "${OUTPUT_FILE}.sig" "$OUTPUT_FILE"; then
            ARTIFACTS+=("${OUTPUT_FILE}.sig")
        else
            echo "[ERROR] cosign could not sign the SBOM (check COSIGN_KEY / COSIGN_PASSWORD)." >&2; SIGN_FAILED=1
        fi
        if [ -f "$SPDX_FILE" ]; then
            if cosign sign-blob "${COSIGN_SIGN_FLAGS[@]}" --key "$COSIGN_KEY" \
                   --output-signature "${SPDX_FILE}.sig" "$SPDX_FILE"; then
                ARTIFACTS+=("${SPDX_FILE}.sig")
            else
                echo "[ERROR] cosign could not sign the SPDX SBOM." >&2; SIGN_FAILED=1
            fi
        fi
        if [ -f "$SPDX3_SBOM_FILE" ]; then
            if cosign sign-blob "${COSIGN_SIGN_FLAGS[@]}" --key "$COSIGN_KEY" \
                   --output-signature "${SPDX3_SBOM_FILE}.sig" "$SPDX3_SBOM_FILE"; then
                ARTIFACTS+=("${SPDX3_SBOM_FILE}.sig")
            else
                echo "[ERROR] cosign could not sign the SPDX 3.0.1 SBOM." >&2; SIGN_FAILED=1
            fi
        fi
        # A draft is signed too: the signature says this file came from this
        # scan, not that the document is complete.
        if [ -f "$SPDX3_FILE" ]; then
            if cosign sign-blob "${COSIGN_SIGN_FLAGS[@]}" --key "$COSIGN_KEY" \
                   --output-signature "${SPDX3_FILE}.sig" "$SPDX3_FILE"; then
                ARTIFACTS+=("${SPDX3_FILE}.sig")
            else
                echo "[ERROR] cosign could not sign the SPDX 3.0.1 AI document." >&2; SIGN_FAILED=1
            fi
        fi
        # The conformance sidecar files (generated earlier, before signing could
        # run at all) still say the SBOM author signature element is missing.
        # That was true then, but the signing outcome above is the fact that
        # actually matters now. Re-run validate-sbom.sh so the report reflects
        # it: the script only ever reads $OUTPUT_FILE and writes the
        # ${OUT_PREFIX}_conformance.* sidecar files, so re-running it after
        # signing cannot touch the just-signed SBOM, which would invalidate the
        # signature. Unlike run_optional_step, whose failure path stamps
        # $OUTPUT_FILE, this call is unwrapped so a failure here cannot do that
        # either. Skipped when this mode never produced a conformance report.
        if [ -f "${OUT_PREFIX}_conformance.json" ]; then
            MODE="$CONFORMANCE_MODE" SIGN_FAILED="$SIGN_FAILED" bash "$LIBDIR/validate-sbom.sh" "$OUTPUT_FILE" "$OUT_PREFIX" "$PROJECT_NAME" \
                || echo "[WARN] could not refresh the conformance check report's signature status after signing." >&2
        fi
        # A requested signature that was not produced is a failure on a
        # supply-chain tool. Do not exit 0 leaving the user to believe their
        # SBOM is signed when no .sig exists.
        if [ "$SIGN_FAILED" != "0" ]; then
            er_record sign failed failed "" "$_sign_started"
            echo "[ERROR] --sign was requested but a signature could not be produced. The SBOM and other artifacts were still written." >&2
            # The refreshed conformance report above only lives in the container;
            # the next sync_artifacts pass (near the end of this script) is what
            # copies it to the host, and exit below skips straight past that.
            # Run it here too so a supplier reading the failure still gets the
            # accurate report, not the pre-signing snapshot. Re-copying files
            # this run already sent to the host (the SBOM, NOTICE, ...) is a
            # harmless no-op (see sync_artifacts's own comment).
            refresh_summary_failed_steps "$OUTPUT_FILE" "${OUT_PREFIX}_summary.result"
            refresh_summary_counts "$OUTPUT_FILE" "${OUT_PREFIX}_summary.result"
            sync_artifacts
            exit 1
        fi
        er_record sign ok "" "" "$_sign_started"
    elif ! command -v cosign >/dev/null 2>&1; then
        echo "[WARN] --sign requested but cosign/COSIGN_KEY unavailable; skipping." >&2
        er_record sign skipped not_installed "cosign is not in this image"
    else
        echo "[WARN] --sign requested but cosign/COSIGN_KEY unavailable; skipping." >&2
        er_record sign skipped no_input "COSIGN_KEY is not set"
    fi
else
    er_record sign disabled
fi

# AI compliance profile (AI SBOMs only): a governance one-pager that re-aggregates
# the G7 conformance status, the regulatory crosswalk and the license-review flags
# — no new scan. generate-ai-profile.sh self-gates on the presence of G7 checks in
# the conformance report, so it is a clean no-op for a plain (non-AI) SBOM; we wire
# it only for the modes that can carry a machine-learning-model component.
if [ "$AI_MODEL_SCAN" = "true" ] || [ "$SCAN_MODE" = "ANALYZE" ]; then
    if bash "$LIBDIR/generate-ai-profile.sh" "$OUT_PREFIX" "$PROJECT_NAME"; then
        for ext in json md; do
            [ -f "${OUT_PREFIX}_ai-profile.${ext}" ] && ARTIFACTS+=("${OUT_PREFIX}_ai-profile.${ext}")
        done
    fi
fi

# ========================================================
# Copy artifacts to host output (always) — final pass. sync_artifacts already
# ran after the BOM was fully enriched and after NOTICE/security, so this
# call's real job is the tail end: SPDX, signatures, conformance, risk-report
# and the AI profile.
# ========================================================
# The closing summary's failed steps, from the SBOM as it is now: the sidecar
# was written by the conformance step, before NOTICE and the security scan.
refresh_summary_failed_steps "$OUTPUT_FILE" "${OUT_PREFIX}_summary.result"
# The counts too: under --analyze the conformance step judged the supplier's
# own document, which conversion changes (an SPDX file of 853 packages becomes
# 425 libraries and their files).
refresh_summary_counts "$OUTPUT_FILE" "${OUT_PREFIX}_summary.result"
sync_artifacts

# A refused --component-versions file: everything above is written, without
# the versions it held. Said last so it is the line the user reads, and a
# non-zero exit, since the user asked for those versions and did not get them.
if [ -n "$CV_REFUSED" ]; then
    echo "[ERROR] --component-versions: the file was refused, so none of its versions were applied: ${CV_REFUSED}" >&2
    echo "[ERROR]   The SBOM and the other files were written without them. Fix the file (CSV: name,version[,reason]) and run the scan again." >&2
    exit 1
fi

# ========================================================
# Upload handling (optional — Dependency-Track or TRUSCA)
# ========================================================
# UPLOAD_TARGET selects the wire contract:
#   dependency-track (default) — POST /api/v1/bom, X-Api-Key, autoCreate
#   trusca                     — POST /v1/projects/{id}/sbom-ingest, Bearer token.
#                                TRUSCA's native ingest is NOT Dependency-Track
#                                compatible (different path/auth/fields), so it
#                                needs a distinct uploader mode.
if [ "${UPLOAD_ENABLED:-true}" = "false" ]; then
    echo "[INFO] Generate-only mode. Done."
    exit 0
fi

# curl exits non-zero when the request never completes — connection refused, DNS
# failure, timeout. Under `set -e` that ended the run with curl's own exit code
# and no explanation, so a closed upload server looked like a failed scan even
# though every artifact had already been written. Report what happened, say the
# artifacts are fine, and exit 1 like the HTTP-rejected path does.
report_unreachable_upload() {
    local rc="$1" url="$2"
    [ "$rc" -eq 0 ] && return 0
    echo "[ERROR] Upload to $url did not complete (curl exit $rc: no response)." >&2
    echo "[INFO] The artifacts listed above are complete and were saved."
    echo "[INFO] Use --generate-only to skip the upload, or set API_URL to a server that is up."
    exit 1
}

if [ "${UPLOAD_TARGET:-dependency-track}" = "trusca" ]; then
    echo "[2/2] Uploading to TRUSCA..."
    if [ -z "$API_URL" ] || [ -z "$API_KEY" ] || [ -z "${TRUSCA_PROJECT_ID:-}" ]; then
        echo "[ERROR] TRUSCA upload needs API_URL, API_KEY (Bearer token), and TRUSCA_PROJECT_ID." >&2; exit 1
    fi
    # The ingest endpoint accepts the already-generated CycloneDX SBOM and runs
    # the back half of TRUSCA's scan pipeline (components + trivy + findings).
    CURL_RC=0
    RESPONSE=$(curl -s -w "\n%{http_code}" --connect-timeout 10 -X POST "$API_URL/v1/projects/$TRUSCA_PROJECT_ID/sbom-ingest" \
        -H "Authorization: Bearer $API_KEY" \
        -F "sbom=@$OUTPUT_FILE" \
        -F "ref=${TRUSCA_REF:-main}" \
        -F "release=${TRUSCA_RELEASE:-$PROJECT_VERSION}") || CURL_RC=$?
    report_unreachable_upload "$CURL_RC" "$API_URL"
    HTTP_CODE=$(echo "$RESPONSE" | tail -n1)
    BODY=$(echo "$RESPONSE" | sed '$d')
    # A successful ingest is accepted asynchronously (202 + queued scan id). We
    # confirm acceptance and print the scan id; tracking to completion is done
    # in the TRUSCA UI (GET /v1/scans/{id}).
    if [ "$HTTP_CODE" = "202" ]; then
        SCAN_ID=$(echo "$BODY" | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
        echo "[SUCCESS] Accepted by TRUSCA (HTTP 202). scan id: ${SCAN_ID:-unknown}"
        [ -n "$SCAN_ID" ] && echo "[INFO] Track status: $API_URL/v1/scans/$SCAN_ID"
    else
        echo "[ERROR] TRUSCA ingest failed (HTTP $HTTP_CODE)" >&2; echo "Response: $BODY"; exit 1
    fi
    exit 0
fi

echo "[2/2] Uploading to Dependency Track..."
if [ -z "$API_KEY" ] || [ -z "$API_URL" ]; then
    echo "[ERROR] API_KEY and API_URL are required for upload." >&2; exit 1
fi
DT_VERSION_JSON=""
if ! DT_VERSION_JSON="$(curl -s --max-time 5 "$API_URL/api/version" 2>/dev/null)"; then
    echo "[WARN] Cannot reach Dependency Track at $API_URL." >&2
fi
# The server's version, when /api/version gives one in the x.y.z form.
DT_VERSION="$(printf '%s' "$DT_VERSION_JSON" | jq -r '.version // empty' 2>/dev/null \
    | grep -E '^[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
dt_upload() {
    CURL_RC=0
    RESPONSE=$(curl -s -w "\n%{http_code}" --connect-timeout 10 -X POST "$API_URL/api/v1/bom" \
        -H "Content-Type: multipart/form-data" \
        -H "X-Api-Key: $API_KEY" \
        -F "autoCreate=true" \
        -F "projectName=$PROJECT_NAME" \
        -F "projectVersion=$PROJECT_VERSION" \
        -F "bom=@$1") || CURL_RC=$?
    report_unreachable_upload "$CURL_RC" "$API_URL"
    HTTP_CODE=$(echo "$RESPONSE" | tail -n1)
    BODY=$(echo "$RESPONSE" | sed '$d')
}
dt_upload "$OUTPUT_FILE"
# Dependency-Track reads CycloneDX 1.7 from 4.14.4 and 5.1.0 on; an older
# server refuses a 1.7 BOM (a scan that asked for 1.7, and AI model and dataset SBOMs)
# as invalid. When /api/version names such a server, or names no version at
# all, a 400 is answered once more with a 1.6 copy (cdx-copy-as-1.6.sh, which
# also rewrites what 1.6 does not allow), and the delivered SBOM keeps its
# version. A server that reads 1.7 gets no second try: its 400 is about
# something else.
dt_reads_17() {
    # 0: reads 1.7; 1: does not; 2: the version is not known.
    [ -n "$DT_VERSION" ] || return 2
    local major minor patch
    major="${DT_VERSION%%.*}"
    minor="${DT_VERSION#*.}"; minor="${minor%%.*}"
    patch="${DT_VERSION#*.*.}"; patch="${patch%%[!0-9]*}"
    [ -n "$patch" ] || patch=0
    if [ "$major" -lt 4 ]; then return 1; fi
    if [ "$major" -eq 4 ]; then
        if [ "$minor" -lt 14 ] || { [ "$minor" -eq 14 ] && [ "$patch" -lt 4 ]; }; then return 1; fi
        return 0
    fi
    if [ "$major" -eq 5 ] && [ "$minor" -eq 0 ]; then return 1; fi
    return 0
}
if [ "$HTTP_CODE" = "400" ] && [ "$(jq -r '.specVersion // ""' "$OUTPUT_FILE" 2>/dev/null)" = "1.7" ]; then
    DT_READS_17=0
    dt_reads_17 || DT_READS_17=$?
    if [ "$DT_READS_17" = 0 ]; then
        echo "[WARN] Dependency-Track $DT_VERSION reads CycloneDX 1.7, so the refusal (HTTP 400) is not about the version; the SBOM is not sent again." >&2
    else
        DT_COPY="$(mktemp)"
        if bash "$LIBDIR/cdx-copy-as-1.6.sh" "$OUTPUT_FILE" "$DT_COPY" 2>/dev/null; then
            if [ "$DT_READS_17" = 1 ]; then
                echo "[WARN] Dependency-Track $DT_VERSION refused the CycloneDX 1.7 SBOM (HTTP 400); it reads 1.7 from 4.14.4 and 5.1.0 on. Sending a CycloneDX 1.6 copy instead (delivered SBOM unchanged)." >&2
            else
                echo "[WARN] Dependency-Track refused the CycloneDX 1.7 SBOM (HTTP 400) and its version is not known; servers before 4.14.4 and 5.1.0 do not read 1.7. Sending a CycloneDX 1.6 copy once (delivered SBOM unchanged)." >&2
            fi
            DT_FIRST_BODY="$BODY"
            dt_upload "$DT_COPY"
            if ! { [[ "$HTTP_CODE" =~ ^[0-9]+$ ]] && [ "$HTTP_CODE" -ge 200 ] && [ "$HTTP_CODE" -lt 300 ]; }; then
                echo "[ERROR] The CycloneDX 1.6 copy was refused too (HTTP $HTTP_CODE)." >&2
                echo "Response to the 1.7 SBOM: $DT_FIRST_BODY"
            fi
        fi
        rm -f "$DT_COPY"
    fi
fi
# A response that is not a status line at all (proxy banner, truncated body)
# would make the numeric comparison below abort the script instead of reporting.
if ! [[ "$HTTP_CODE" =~ ^[0-9]+$ ]]; then
    echo "[ERROR] Upload to $API_URL returned no status code." >&2; echo "Response: $BODY"; exit 1
fi
if [ "$HTTP_CODE" -ge 200 ] && [ "$HTTP_CODE" -lt 300 ] && echo "$BODY" | grep -q "token"; then
    echo "[SUCCESS] Upload complete!"
else
    echo "[ERROR] Upload failed (HTTP $HTTP_CODE)" >&2; echo "Response: $BODY"; exit 1
fi
