#!/usr/bin/env bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-windows.sh — Windows / no-Docker contract & orchestration tests.
#
# Why this exists: every other test in tests/ needs a running Docker daemon and
# the built scanner image, so a Windows user who just cloned the repo has no way
# to sanity-check it before installing a multi-gigabyte engine. This suite runs
# in Git Bash (or any POSIX shell) with NO Docker daemon: it puts a stub `docker`
# on PATH that records each invocation and fakes success, then drives the REAL
# scripts/bomlens.sh. That exercises the host-side orchestration end to end —
# argument parsing, language detection, per-language image selection, target-mode
# routing (source / image / binary / firmware / analyze), zip + git ingestion,
# and the mutual-exclusivity guards — exactly as it runs on a user's machine.
#
# It does NOT validate the container internals (cdxgen/syft/trivy) or Docker
# Desktop path mounting; those need a real daemon and are covered by test-e2e.sh.
#
# Usage:   bash tests/test-windows.sh
# Env:     VERBOSE=true   show the captured scan output for failing cases
set -uo pipefail

# TEST_SHARD=i/N runs one shard of the sections below (tests/lib/test-shard.sh).
if [ -n "${TEST_SHARD:-}" ] && [ -z "${TEST_SHARD_CHILD:-}" ]; then
  # shellcheck source=tests/lib/test-shard.sh
  . "$(dirname "${BASH_SOURCE[0]}")/lib/test-shard.sh"
  test_shard_run "${BASH_SOURCE[0]}" '^section "' "$@"
fi

SCRIPT_DIR="$(cd "$(dirname "${TEST_SHARD_SELF:-${BASH_SOURCE[0]}}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
SCAN="$REPO/scripts/bomlens.sh"
VERBOSE="${VERBOSE:-false}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sbom-win.XXXXXX")"
# A mirror set by whoever runs this must not change the image names checked.
unset CDXGEN_IMAGE_PREFIX CDXGEN_JAVA_IMAGE
BIN="$WORK/bin"; mkdir -p "$BIN"
cleanup() { cd "$REPO" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT INT TERM

c_green='\033[0;32m'; c_red='\033[0;31m'; c_yellow='\033[0;33m'; c_reset='\033[0m'
PASS=0; FAIL=0; SKIP=0; FAILED=()
pass() { echo -e "  ${c_green}PASS${c_reset} $1"; PASS=$((PASS+1)); }
fail() { echo -e "  ${c_red}FAIL${c_reset} $1"; FAIL=$((FAIL+1)); FAILED+=("$1"); [ -n "${2:-}" ] && echo "        ↳ $2"; }
skip() { echo -e "  ${c_yellow}SKIP${c_reset} $1"; SKIP=$((SKIP+1)); }
section() { echo ""; echo "▶ $1"; }

# --------------------------------------------------------
# Stub `docker`: fakes daemon checks and `docker run`, logging every call to
# $DOCKER_STUB_LOG. When the post-process / single-shot stage runs (it is the
# only stage carrying PROJECT_NAME/PROJECT_VERSION env), it writes the SBOM the
# real container would have dropped on the host, so `--generate-only`'s final
# "artifact reached the host" check passes and the script completes cleanly.
# --------------------------------------------------------
cat > "$BIN/docker" <<'STUB'
#!/usr/bin/env bash
log="${DOCKER_STUB_LOG:-/dev/null}"
echo "docker $*" >> "$log"
# DOCKER_STUB_ARGV_DUMP=1 additionally logs each argv element on its own
# bracketed line, so a test can tell "one element containing a space" apart
# from "word-split into several" -- something a substring grep on the `$*`
# line above cannot, since that line always has spaces between elements
# either way.
if [ "${DOCKER_STUB_ARGV_DUMP:-0}" = "1" ]; then
  for a in "$@"; do
    printf '<%s>\n' "$a" >> "$log"
  done
fi
case "${1:-}" in
  info)
    # DOCKER_STUB_NO_ENGINE=1 models a Docker CLI whose engine is not running.
    [ "${DOCKER_STUB_NO_ENGINE:-0}" != "1" ] || exit 1
    # DOCKER_STUB_ROOTLESS=1 models a rootless engine in `docker info
    # --format '{{json .SecurityOptions}}'`. DOCKER_STUB_PODMAN_ROOTLESS=1
    # models rootless Podman's CLI: that template fails, and
    # `{{.Host.Security.Rootless}}` prints true.
    case "$*" in
      *SecurityOptions*)
        [ "${DOCKER_STUB_PODMAN_ROOTLESS:-0}" != "1" ] || exit 125
        [ "${DOCKER_STUB_ROOTLESS:-0}" != "1" ] || echo '["name=seccomp,profile=builtin","name=rootless","name=cgroupns"]'
        exit 0 ;;
      *Host.Security.Rootless*)
        [ "${DOCKER_STUB_PODMAN_ROOTLESS:-0}" != "1" ] && exit 125
        echo true; exit 0 ;;
    esac
    # `docker info --format '{{.MemTotal}}'`: the engine's memory in bytes.
    # DOCKER_STUB_MEMTOTAL models it; unset prints nothing, as an engine whose
    # value cannot be read would.
    [ -z "${DOCKER_STUB_MEMTOTAL:-}" ] || echo "$DOCKER_STUB_MEMTOTAL"
    exit 0 ;;
  pull)
    # DOCKER_STUB_MISSING_IMAGE names one image that is neither present nor
    # pullable (not published, an offline host).
    # (`docker pull -q <image>` carries the image as its third argument.)
    [ -n "${DOCKER_STUB_MISSING_IMAGE:-}" ] && { [ "${2:-}" = "$DOCKER_STUB_MISSING_IMAGE" ] || [ "${3:-}" = "$DOCKER_STUB_MISSING_IMAGE" ]; } && exit 1
    # DOCKER_STUB_MISSING_PULL names an image that is present but cannot be
    # pulled now (an offline host).
    [ -n "${DOCKER_STUB_MISSING_PULL:-}" ] && [ "${2:-}" = "$DOCKER_STUB_MISSING_PULL" ] && exit 1
    # DOCKER_STUB_PULL_SLEEP: seconds a pull prints nothing first, as a large
    # layer downloading with no terminal does.
    [ -z "${DOCKER_STUB_PULL_SLEEP:-}" ] || sleep "$DOCKER_STUB_PULL_SLEEP"
    echo "${2:-}: Pull complete"
    exit 0 ;;
  stop)
    # Marks the stop for a run that DOCKER_STUB_HANG keeps waiting (below).
    [ -z "${DOCKER_STUB_HANG:-}" ] || : > "$log.stopped"
    # ... and for the web UI container DOCKER_STUB_UI_HANG keeps running.
    [ -z "${DOCKER_STUB_UI_HANG:-}" ] || echo "${2:-}" >> "$log.ui-stopped"
    exit 0 ;;
  version|rm) exit 0 ;;
  image)
    # `docker image ls --format '{{.Repository}}'`: DOCKER_STUB_IMAGE_LS lists
    # the repositories the engine holds (the Android SDK image check reads it).
    if [ "${2:-}" = "ls" ]; then
      [ -z "${DOCKER_STUB_IMAGE_LS:-}" ] || printf '%s\n' $DOCKER_STUB_IMAGE_LS
      exit 0
    fi
    # DOCKER_STUB_ABSENT_IMAGE names one image that is not present but can be
    # pulled (a first use).
    for a in "$@"; do
      [ -n "${DOCKER_STUB_MISSING_IMAGE:-}" ] && [ "$a" = "$DOCKER_STUB_MISSING_IMAGE" ] && exit 1
      [ -n "${DOCKER_STUB_ABSENT_IMAGE:-}" ] && [ "$a" = "$DOCKER_STUB_ABSENT_IMAGE" ] && exit 1
    done
    # `docker image inspect -f '{{index .Config.Labels "com.sktelecom.sbom.engine-contract"}}'`:
    # the stub models an image as new as this CLI. DOCKER_STUB_OLD_IMAGE=1
    # models one from before the engine contract (no label).
    case "$*" in
      *engine-contract*) [ "${DOCKER_STUB_OLD_IMAGE:-0}" = "1" ] || echo "1.0.0" ;;
    esac
    exit 0 ;;
  ps)
    # `docker ps -a --filter label=bomlens.scan=cli --filter status=exited
    # --format '{{.ID}} {{.Status}}'`: the startup sweep for a scan container
    # an earlier, killed run left behind. DOCKER_STUB_EXITED_CLI_CONTAINERS
    # models what that query finds, one "<id> <status text>" per line; unset/
    # empty means the ordinary no-leftover case, same as this stub's own
    # silence for any other `docker ps` call (the name-lookup one elsewhere
    # in bomlens.sh falls through here too, and must stay empty).
    has_label=0; has_exited=0
    for a in "$@"; do
      case "$a" in
        label=bomlens.scan=cli) has_label=1 ;;
        status=exited) has_exited=1 ;;
      esac
    done
    if [ "$has_label" = 1 ] && [ "$has_exited" = 1 ] && [ -n "${DOCKER_STUB_EXITED_CLI_CONTAINERS:-}" ]; then
      printf '%s\n' "$DOCKER_STUB_EXITED_CLI_CONTAINERS"
    fi
    # DOCKER_STUB_RUNNING_DL_CONTAINERS: a licence scan an earlier run left
    # running, found by its output-file label.
    case "$*" in
      *label=bomlens.deep-license-out=*) [ -z "${DOCKER_STUB_RUNNING_DL_CONTAINERS:-}" ] || printf '%s\n' $DOCKER_STUB_RUNNING_DL_CONTAINERS ;;
    esac
    exit 0 ;;
  create)
    # `docker create --entrypoint true <image>`: a container to copy a file
    # out of (--reachability takes govulncheck from the scanner image).
    echo "stub-container"; exit 0 ;;
  cp)
    # `docker cp <container>:<path> <dest>`: leave a file where it would land.
    [ -n "${3:-}" ] && : > "$3"; exit 0 ;;
  inspect)
    # -f '{{.State.OOMKilled}}' (stage 1's fallback classification): the stub
    # container never OOMs, so this is always "false", matching real docker's
    # own output shape (the templated field's value, not a JSON blob).
    echo "false"; exit 0 ;;
  wait)
    # Stage 1 reads the container's exit code from `docker wait`, not the
    # `docker run | tee` pipeline's own status (that would be tee's).
    # DOCKER_STUB_RUN_RC models a container that ran and reported this rc
    # instead of 0; unset/empty means the ordinary successful-run case below.
    # DOCKER_STUB_WAIT_RC_IF="<text> <rc>": that rc for a container whose run
    # arguments contained the text.
    if [ -n "${DOCKER_STUB_WAIT_RC_IF:-}" ] && grep -F -- "${2:-x} " "$log.names" 2>/dev/null | grep -qF -- "${DOCKER_STUB_WAIT_RC_IF% *}"; then
      echo "${DOCKER_STUB_WAIT_RC_IF##* }"; exit 0
    fi
    echo "${DOCKER_STUB_RUN_RC:-0}"; exit 0 ;;
  run)
    # Each named container's arguments, for `docker wait` above.
    _prev=""; for a in "$@"; do [ "$_prev" != "--name" ] || echo "$a $*" >> "$log.names"; _prev="$a"; done
    # DOCKER_STUB_HANG: a run whose arguments contain this text keeps running
    # (up to 20s) until a `docker stop` or a signal ends it, as a long scan.
    if [ -n "${DOCKER_STUB_HANG:-}" ]; then
      case "$*" in
        *"$DOCKER_STUB_HANG"*)
          : > "$log.running"
          for _i in $(seq 1 100); do [ -f "$log.stopped" ] && exit 143; sleep 0.2; done
          exit 0 ;;
      esac
    fi
    # DOCKER_STUB_TOOLCHAIN_MISSING="<image text> <N>": a stage 1 run in an
    # image whose name contains that text prints build-prep.sh's marker for a
    # Gradle toolchain (Java N) the image lacks.
    if [ -n "${DOCKER_STUB_TOOLCHAIN_MISSING:-}" ]; then
      case "$*" in
        *"${DOCKER_STUB_TOOLCHAIN_MISSING% *}"*build-prep*)
          echo "[build-prep] gradle-dependencies: Gradle asked for a Java ${DOCKER_STUB_TOOLCHAIN_MISSING##* } toolchain, which this image does not have (java-toolchain-missing=${DOCKER_STUB_TOOLCHAIN_MISSING##* })" ;;
      esac
    fi
    # The preflight probes (bomlens.sh preflight_scan_paths: /probe-in and
    # /probe-out; check-setup.sh: /probe). DOCKER_STUB_UNSHARED names a path
    # prefix the engine's VM does not share, as Colima does not share /tmp: a
    # folder under it is mounted as an empty one, so the probe sees nothing.
    case "$*" in
      *":/probe-in:ro"*)
        pin=""; pout=""; pent=""; prev=""
        for a in "$@"; do
          case "$prev" in -v) case "$a" in *:/probe-in:ro) pin="${a%:/probe-in:ro}" ;; *:/probe-out:ro) pout="${a%:/probe-out:ro}" ;; esac ;; esac
          case "$a" in BOMLENS_PROBE_ENTRY=*) pent="${a#BOMLENS_PROBE_ENTRY=}" ;; esac
          prev="$a"
        done
        hidden() {  # compared as real paths: /var is /private/var on macOS
          [ -n "${DOCKER_STUB_UNSHARED:-}" ] || return 1
          local u p; u="$(cd "$DOCKER_STUB_UNSHARED" 2>/dev/null && pwd -P)"; p="$(cd "$1" 2>/dev/null && pwd -P)"
          case "$p" in "$u"|"$u"/*) return 0 ;; esac; return 1
        }
        # Run the probe's own command (the last argument) against the host
        # folders, an empty one standing in for a folder the VM does not share,
        # so the stub checks what the script really asks and not a copy of it.
        pcmd="${!#}"; pempty="$log.probe-empty"; mkdir -p "$pempty"
        hidden "$pin" && pin="$pempty"
        hidden "$pout" && pout="$pempty"
        pcmd="$(printf '%s' "$pcmd" | sed "s#/probe-in#$pin#g; s#/probe-out#$pout#g")"
        BOMLENS_PROBE_ENTRY="$pent" sh -c "$pcmd"
        exit 0 ;;
      *":/probe:ro"*)
        pdir=""; prev=""
        for a in "$@"; do case "$prev" in -v) pdir="${a%:/probe:ro}" ;; esac; prev="$a"; done
        # DOCKER_STUB_MSYS=1: Git Bash, which rewrites "<folder>:/probe:ro"
        # into a Windows path list unless MSYS_NO_PATHCONV is set: the
        # container then sees an empty folder.
        [ "${DOCKER_STUB_MSYS:-0}" != 1 ] || [ "${MSYS_NO_PATHCONV:-}" = 1 ] || exit 0
        if [ -n "${DOCKER_STUB_UNSHARED:-}" ]; then
          u="$(cd "$DOCKER_STUB_UNSHARED" 2>/dev/null && pwd -P)"; p="$(cd "$pdir" 2>/dev/null && pwd -P)"
          case "$p" in "$u"|"$u"/*) exit 0 ;; esac
        fi
        # A name that is not a path is a named volume to docker: empty.
        case "$pdir" in /*|[A-Za-z]:*) ;; *) exit 0 ;; esac
        ls -A "$pdir" 2>/dev/null; exit 0 ;;
    esac
    # `docker run --rm --entrypoint sh <image> -c 'command -v grype'`: grype
    # is only in the images DOCKER_STUB_GRYPE_IMAGES names.
    case "$*" in
      *"command -v grype"*)
        for a in "$@"; do
          case " ${DOCKER_STUB_GRYPE_IMAGES:-} " in *" $a "*) exit 0 ;; esac
        done
        exit 1 ;;
    esac
    # DOCKER_STUB_UI_HANG=1: the web UI container (MODE=UI) keeps running (up
    # to 20s) until a `docker stop` of the id it wrote to --cidfile (137) or a
    # TERM to this docker process (recorded in "$log.ui-term", 143).
    if [ -n "${DOCKER_STUB_UI_HANG:-}" ]; then
      case "$*" in
        *"MODE=UI"*)
          _prev=""; for a in "$@"; do [ "$_prev" != "--cidfile" ] || echo stub-ui-container > "$a"; _prev="$a"; done
          trap 'echo TERM >> "$log.ui-term"; exit 143' TERM
          : > "$log.ui-running"
          for _i in $(seq 1 100); do [ -f "$log.ui-stopped" ] && exit 137; sleep 0.2; done
          exit 0 ;;
      esac
    fi
    # DOCKER_STUB_UI_EXIT: the web UI container (MODE=UI) ends with this exit
    # code. With DOCKER_STUB_UI_READY=1 it first serves: the curl stub in
    # $UI_CURL_BIN answers while "$log.ui-serving" exists, and the container
    # ends only after the launcher's readiness check got that answer.
    if [ -n "${DOCKER_STUB_UI_EXIT:-}" ]; then
      case "$*" in
        *"MODE=UI"*)
          if [ "${DOCKER_STUB_UI_READY:-0}" = 1 ]; then
            : > "$log.ui-serving"
            for _i in $(seq 1 50); do [ -f "$log.ui-answered" ] && break; sleep 0.2; done
            sleep 1
            rm -f "$log.ui-serving"
          fi
          exit "$DOCKER_STUB_UI_EXIT" ;;
      esac
    fi
    # DOCKER_STUB_RUN_OUTPUT: what a container prints (its log), verbatim.
    [ -z "${DOCKER_STUB_RUN_OUTPUT:-}" ] || printf '%s\n' "$DOCKER_STUB_RUN_OUTPUT"
    # Drop the SBOM where the real container would: the host dir bind-mounted to
    # /host-output (post-process / single-shot) or /out (source stage 1) — i.e.
    # the per-run subfolder bomlens.sh now creates. Falls back to cwd so the
    # legacy flat layout (SBOM_OUTPUT_FLAT) still works.
    pn=""; pv=""; hostout=""; mode=""; diffout=""; prev=""
    for a in "$@"; do
      case "$prev" in
        -v)
          case "$a" in
            *:/host-output) hostout="${a%:/host-output}" ;;
            *:/out)         [ -z "$hostout" ] && hostout="${a%:/out}" ;;
          esac ;;
      esac
      case "$a" in
        PROJECT_NAME=*)    pn="${a#PROJECT_NAME=}" ;;
        PROJECT_VERSION=*) pv="${a#PROJECT_VERSION=}" ;;
        MODE=*)            mode="${a#MODE=}" ;;
        DIFF_OUT_NAME=*)   diffout="${a#DIFF_OUT_NAME=}" ;;
      esac
      prev="$a"
    done
    # DOCKER_STUB_SWEEP=1 models entrypoint.sh's stale-artifact cleanup of
    # /host-output (a few of the names it removes), which runs before the
    # container reads its inputs; DOCKER_STUB_EMPTY_DECLARATION=1 then writes
    # the empty declaration template an AI scan leaves. As entrypoint.sh does,
    # a declaration template passed back as the --ai-declare file is neither
    # swept nor written over. DOCKER_STUB_INPUT_SEEN (a path) keeps what the
    # container read: the --analyze SBOM, and the --vex, --ai-declare and first
    # --model-sbom files as <path>.vex, <path>.declare and <path>.model.
    if [ -n "$pn" ] && [ -n "$pv" ]; then
      sw_dest="${hostout:-.}"
      sw_pre="$(printf '%s_%s' "$pn" "$pv" | sed 's/[^a-zA-Z0-9.-]/_/g' | sed 's/__*/_/g' | sed 's/^_//; s/_$//')"
      sw_in=""; sw_name=""; sw_vex=""; sw_decl=""; sw_model=""; sw_prev=""
      for a in "$@"; do
        case "$sw_prev" in
          -v) case "$a" in
                *:/input:ro) sw_in="${a%:/input:ro}" ;;
                *:/vex-in/vex.json:ro) sw_vex="${a%:/vex-in/vex.json:ro}" ;;
                *:/declare-in/declaration.json:ro) sw_decl="${a%:/declare-in/declaration.json:ro}" ;;
                *:/model-sbom-in/0.cdx.json:ro) sw_model="${a%:/model-sbom-in/0.cdx.json:ro}" ;;
              esac ;;
        esac
        case "$a" in ANALYZE_SBOM=/input/*) sw_name="${a#ANALYZE_SBOM=/input/}" ;; esac
        sw_prev="$a"
      done
      sw_decl_kept=0
      [ -z "$sw_decl" ] || ! cmp -s "$sw_decl" "$sw_dest/${sw_pre}_ai-declaration.template.json" || sw_decl_kept=1
      if [ "${DOCKER_STUB_SWEEP:-0}" = 1 ] && case "$*" in *BOMLENS_ARTIFACT_CLEANUP=1*|*BOMLENS_RUN_INPUT=*) true ;; *) false ;; esac; then
        for sw_suf in _bom.json _bom.spdx.json _vex.cdx.json _ai-declaration.template.json; do
          [ "$sw_decl_kept" = 1 ] && [ "$sw_suf" = _ai-declaration.template.json ] && continue
          rm -f "$sw_dest/$sw_pre$sw_suf"
        done
      fi
      [ "${DOCKER_STUB_EMPTY_DECLARATION:-0}" != 1 ] || [ "$sw_decl_kept" = 1 ] || printf '{}\n' > "$sw_dest/${sw_pre}_ai-declaration.template.json"
      if [ -n "${DOCKER_STUB_INPUT_SEEN:-}" ]; then
        [ -z "$sw_in" ] || [ -z "$sw_name" ] || cp "$sw_in/$sw_name" "$DOCKER_STUB_INPUT_SEEN" 2>/dev/null
        [ -z "$sw_vex" ] || cp "$sw_vex" "$DOCKER_STUB_INPUT_SEEN.vex" 2>/dev/null
        [ -z "$sw_decl" ] || cp "$sw_decl" "$DOCKER_STUB_INPUT_SEEN.declare" 2>/dev/null
        [ -z "$sw_model" ] || cp "$sw_model" "$DOCKER_STUB_INPUT_SEEN.model" 2>/dev/null
      fi
    fi
    # DOCKER_STUB_NOWRITE=1 models a container that ran and reported success but
    # whose /host-output mount never reached the host (folder outside Docker
    # Desktop file sharing / Colima's home-only mount) — nothing lands on disk.
    # DOCKER_STUB_NOWRITE_IF: the same, for a run whose arguments contain this text.
    if [ -n "${DOCKER_STUB_NOWRITE_IF:-}" ]; then
      case "$*" in *"$DOCKER_STUB_NOWRITE_IF"*) pn="" ;; esac
    fi
    if [ -n "$pn" ] && [ -n "$pv" ] && [ "${DOCKER_STUB_NOWRITE:-0}" != "1" ]; then
      dest="${hostout:-.}"; mkdir -p "$dest" 2>/dev/null
      # The container names every output with entrypoint.sh's cleaning rule (only
      # [A-Za-z0-9.-], runs of _ folded, edges trimmed); do the same here.
      spn="$(printf '%s' "$pn" | sed 's/[^a-zA-Z0-9.-]/_/g' | sed 's/__*/_/g' | sed 's/^_//; s/_$//')"
      spv="$(printf '%s' "$pv" | sed 's/[^a-zA-Z0-9.-]/_/g' | sed 's/__*/_/g' | sed 's/^_//; s/_$//')"
      from=""; keep=""
      case "$*" in *cdxgen-temurin-java21*build-prep*) from=java21 ;; *cdxgen-temurin-java25*build-prep*) from=java25 ;; esac
      # A stage 1 SBOM a test marked stays for post-processing to read.
      [ -n "$from" ] || ! grep -q 'stage1-from=java' "$dest/${spn}_${spv}_bom.json" 2>/dev/null || keep=1
      # DOCKER_STUB_STAGE1_FAILED: the preprocessing steps a stage 1 run
      # records as failed (bomlens:pipeline-step-failed), space-separated.
      failed_props=""
      case "$*" in *build-prep*)
        for st in ${DOCKER_STUB_STAGE1_FAILED:-}; do failed_props="$failed_props,{\"name\":\"bomlens:pipeline-step-failed\",\"value\":\"$st\"}"; done
        # DOCKER_STUB_STAGE1_APPLIED: the steps it records as applied
        # (bomlens:prep-step-applied), space-separated.
        for st in ${DOCKER_STUB_STAGE1_APPLIED:-}; do failed_props="$failed_props,{\"name\":\"bomlens:prep-step-applied\",\"value\":\"$st\"}"; done ;;
      esac
      [ -n "$keep" ] || printf '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","name":"%s","version":"%s"},"properties":[{"name":"stub","value":"stage1-from=%s"}%s]},"components":[]}\n' \
        "$pn" "$pv" "$from" "$failed_props" > "$dest/${spn}_${spv}_bom.json"
      # DOCKER_STUB_CONFORMANCE_RESULT models validate-sbom.sh's bare pass/fail
      # sidecar (--fail-on-conformance reads it). Unset means this run produced
      # no conformance report, same as a mode/step that never generates one.
      if [ -n "${DOCKER_STUB_CONFORMANCE_RESULT:-}" ]; then
        printf '%s' "$DOCKER_STUB_CONFORMANCE_RESULT" > "$dest/${spn}_${spv}_conformance.result"
      fi
      # DOCKER_STUB_GATE_RESULT models evaluate-gate.sh's sidecar (--fail-on reads
      # it): its lines, tab-separated, written verbatim. Unset means the run
      # produced none.
      if [ -n "${DOCKER_STUB_GATE_RESULT:-}" ]; then
        printf '%b' "$DOCKER_STUB_GATE_RESULT" > "$dest/${spn}_${spv}_gate.result"
      fi
      # DOCKER_STUB_SUMMARY_RESULT models validate-sbom.sh's closing-summary
      # sidecar (key<TAB>value lines), written verbatim. Unset means none.
      if [ -n "${DOCKER_STUB_SUMMARY_RESULT:-}" ]; then
        printf '%b' "$DOCKER_STUB_SUMMARY_RESULT" > "$dest/${spn}_${spv}_summary.result"
      fi
      # DOCKER_STUB_VERSIONS_TEMPLATE models the component-versions template a
      # firmware, root filesystem or binary scan writes, verbatim. Unset means none.
      if [ -n "${DOCKER_STUB_VERSIONS_TEMPLATE:-}" ]; then
        printf '%b' "$DOCKER_STUB_VERSIONS_TEMPLATE" > "$dest/${spn}_${spv}_component-versions.template.csv"
      fi
    fi
    # DOCKER_STUB_MANIFEST=1: the result manifest lists the SBOM it wrote.
    if [ "${DOCKER_STUB_MANIFEST:-0}" = 1 ] && [ -n "$pn" ] && [ -n "${dest:-}" ]; then
      printf '{"outputs":[{"path":"%s_%s_bom.json"}]}\n' "$spn" "$spv" > "$dest/bomlens-result.json"
      chmod 640 "$dest/bomlens-result.json" 2>/dev/null
    fi
    # DOCKER_STUB_RUN_EXIT: a container that wrote its files and then failed
    # with this exit code (a step that broke after the SBOM was written).
    [ -z "${DOCKER_STUB_RUN_EXIT:-}" ] || [ -z "$pn" ] || exit "$DOCKER_STUB_RUN_EXIT"
    # MODE=DIFF carries no PROJECT_NAME/VERSION at all — it names its own
    # output file (DIFF_OUT_NAME) instead, so it needs its own stub write.
    if [ "$mode" = "DIFF" ] && [ -n "$diffout" ] && [ "${DOCKER_STUB_NOWRITE:-0}" != "1" ]; then
      dest="${hostout:-.}"; mkdir -p "$dest" 2>/dev/null
      printf '{"generatedAt":"stub","old":{},"new":{},"matched":[],"unmatched":[],"summary":{}}\n' \
        > "$dest/$diffout"
    fi
    exit 0 ;;
  *) exit 0 ;;
esac
STUB
chmod +x "$BIN/docker"
# --ui opens the UI in a browser after a short delay; stub the openers so a
# test run never opens a real browser tab on a page no server is behind.
for opener in open xdg-open; do
  printf '#!/bin/sh\nexit 0\n' > "$BIN/$opener"
  chmod +x "$BIN/$opener"
done
export PATH="$BIN:$PATH"
# A curl for the --ui readiness check, put on PATH only by the cases that use
# it: it answers while the stubbed UI container serves (DOCKER_STUB_UI_READY).
UI_CURL_BIN="$WORK/uibin"; mkdir -p "$UI_CURL_BIN"
cat > "$UI_CURL_BIN/curl" <<'CURL'
#!/bin/sh
[ -f "${DOCKER_STUB_LOG:-/nonexistent}.ui-serving" ] || exit 7
: > "$DOCKER_STUB_LOG.ui-answered"
exit 0
CURL
chmod +x "$UI_CURL_BIN/curl"

# Run bomlens.sh in $dir with a fresh docker log. Sets globals OUT, LOG, RC.
N=0
scan_in() {
  local dir="$1"; shift
  N=$((N+1))
  LOG="$WORK/docker.$N.log"; : > "$LOG"
  OUT="$WORK/out.$N"
  # --ui listens on UI_PORT (default 8080) and refuses a busy port. With none given
  # and 8080 busy on this machine, the run takes a free port, so it does not fail here.
  local ui_port="${UI_PORT:-}"
  case " $* " in
    *" --ui "*) [ -n "$ui_port" ] || { ui_port_busy 8080 && ui_port="$(free_ui_port)"; } ;;
  esac
  ( cd "$dir" && { [ -z "$ui_port" ] || export UI_PORT="$ui_port"; } && DOCKER_STUB_LOG="$LOG" bash "$SCAN" "$@" ) > "$OUT" 2>&1
  RC=$?
  return 0
}
ui_port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
free_ui_port() {
  local p
  for _ in $(seq 1 50); do
    p=$((20000 + RANDOM % 20000))
    ui_port_busy "$p" || { echo "$p"; return 0; }
  done
  echo 39999
}
show() { [ "$VERBOSE" = "true" ] && sed 's/^/        /' "$OUT"; return 0; }
in_out() { grep -qF -- "$1" "$OUT"; }
in_log() { grep -qF -- "$1" "$LOG"; }

new_proj() { local d="$WORK/proj.$N.$1"; mkdir -p "$d"; echo "$d"; }

# Shared by more than one section, so a shard (TEST_SHARD) that runs only the
# later one still has them.
is_windows_bash() {
    case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*) return 0 ;; *) return 1 ;; esac
}
host_form() { if is_windows_bash; then cygpath -m -- "$1" 2>/dev/null || printf '%s' "$1"; else printf '%s' "$1"; fi; }
guard() { # label | expected-substring | args...
  local label="$1" want="$2"; shift 2
  local d; d="$(new_proj guard)"
  scan_in "$d" "$@"
  if [ "$RC" -ne 0 ] && in_out "$want"; then pass "$label"; else
    fail "$label" "rc=$RC; expected '$want'"; show; fi
}
CDX='{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","name":"a","version":"1"}},"components":[]}'

echo "=================================================="
echo " BomLens — Windows / no-Docker tests"
echo " bash: $(bash --version | head -1)"
echo " scan: $SCAN"
echo "=================================================="

# --------------------------------------------------------
section "CLI contract (no docker daemon touched)"
# --------------------------------------------------------
HELP="$(bash "$SCAN" --help 2>&1)"; hrc=$?
[ "$hrc" -eq 0 ] && pass "--help exits 0" || fail "--help exits 0" "rc=$hrc"
for flag in --project --version --target --git --branch --exclude --firmware --analyze \
            --generate-only --notice --security --all --no-report --deep-license \
            --byte-stable --sign --output-dir --timestamp --ui \
            --license --sbom-author --supplier --model --model-file --usage --merge --merge-root \
            --diff --trusca --upload-target --deep-cve --identify-vendored --verify-weights --spdx --spdx3 --lang \
            --purl --first-party --first-party-hash --conformance-profile --fail-on-conformance --fail-on --vex --ai-declare --no-spdx3 --as-source --component-versions --reachability; do
  if grep -q -- "$flag" <<<"$HELP"; then pass "help documents $flag"
  else fail "help documents $flag"; fi
done

# Required args are validated BEFORE the docker daemon check, so this needs no stub.
err="$(bash "$SCAN" --generate-only 2>&1)"; rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$err" | grep -q "required"; then
  pass "missing --project/--version exits non-zero with a clear message"
else
  fail "missing --project/--version exits non-zero" "rc=$rc: $err"
fi

err="$(bash "$SCAN" --project p --version 1 --bogus-flag 2>&1)"; rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$err" | grep -q "Unknown option"; then
  pass "unknown option is rejected"
else
  fail "unknown option is rejected" "rc=$rc: $err"
fi

# --------------------------------------------------------
section "Language detection → per-language cdxgen image (source mode)"
# --------------------------------------------------------
# table: label | manifest file | manifest body | expected lang | expected image substring
detect_case() {
  local label="$1" file="$2" body="$3" lang="$4" img="$5"
  local d; d="$(new_proj "$label")"
  printf '%s' "$body" > "$d/$file"
  scan_in "$d" --project "P$label" --version 1.0.0 --generate-only
  local ok=1
  in_out "Mode: SOURCE"                 || ok=0
  in_out "Language: $lang"              || ok=0
  in_log "$img"                         || ok=0
  if [ "$ok" = 1 ]; then pass "$label → $lang ($img)"; else
    fail "$label → $lang ($img)" "rc=$RC; mode/lang/image mismatch"; show; fi
}
detect_case node   package.json     '{"name":"a","dependencies":{"express":"^4"}}' node   cdxgen-alpine-node24
detect_case python requirements.txt 'flask==3.0.0'                                  python cdxgen-python312
detect_case java   pom.xml          '<project><modelVersion>4.0.0</modelVersion></project>' java cdxgen-temurin-java21
detect_case go     go.mod           'module x\n\ngo 1.21\n'                          go     cdxgen-debian-golang124
detect_case rust   Cargo.toml       '[package]\nname="x"\nversion="0.1.0"'          rust   cdxgen-debian-rust
detect_case ruby   Gemfile          "source 'https://rubygems.org'\ngem 'rack'"     ruby   cdxgen-debian-ruby34
detect_case php    composer.json    '{"require":{"monolog/monolog":"^3"}}'          php    cdxgen-debian-php84

# Gradle asked for a toolchain JDK the first image lacks: stage 1 runs once
# more in the image with that JDK, unless CDXGEN_JAVA_IMAGE chose the image or
# that image is not here under SBOM_PULL=never.
stage1_runs() { grep 'docker run .*build-prep' "$LOG" | grep -vc RESTORE_ONLY; }
J25_IMG="cdxgen-temurin-java25:$(sed -n 's/^CDXGEN_TAG="${CDXGEN_TAG:-\([^}]*\)}".*/\1/p' "$REPO/docker/lib/source-detect.sh")"
d="$(new_proj gradle-retry)"
printf 'rootProject.name = "r"\n' > "$d/settings.gradle"
printf "plugins { id 'java' }\njava { toolchain { languageVersion = JavaLanguageVersion.of(providers.gradleProperty('jdk').get().toInteger()) } }\n" > "$d/build.gradle"
DOCKER_STUB_TOOLCHAIN_MISSING="cdxgen-temurin-java21 25" scan_in "$d" --project Pretry --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_out "[INFO] Gradle asked for Java 25; rerunning in ghcr.io/cdxgen/$J25_IMG" \
    && [ "$(grep 'docker run .*build-prep' "$LOG" | grep -vc RESTORE_ONLY)" -eq 2 ] && grep 'docker run .*build-prep' "$LOG" | grep -v RESTORE_ONLY | tail -1 | grep -qF "$J25_IMG"; } \
  && pass "a Gradle toolchain the Java 21 image lacks reruns stage 1 in the Java 25 image" \
  || { fail "no rerun in the Java 25 image" "rc=$RC"; show; }
DOCKER_STUB_TOOLCHAIN_MISSING="cdxgen-temurin-java21 25" CDXGEN_JAVA_IMAGE="ghcr.io/cdxgen/cdxgen-temurin-java21:x" \
  scan_in "$d" --project Pretry --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && ! in_out "rerunning in" && [ "$(grep 'docker run .*build-prep' "$LOG" | grep -vc RESTORE_ONLY)" -eq 1 ]; } \
  && pass "CDXGEN_JAVA_IMAGE: no rerun" || { fail "a rerun despite CDXGEN_JAVA_IMAGE" "rc=$RC"; show; }
DOCKER_STUB_TOOLCHAIN_MISSING="cdxgen-temurin-java21 25" SBOM_PULL=never DOCKER_STUB_ABSENT_IMAGE="ghcr.io/cdxgen/$J25_IMG" \
  scan_in "$d" --project Pretry --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_out "[WARN] ghcr.io/cdxgen/$J25_IMG is not here (SBOM_PULL=never); keeping the result from" \
    && [ "$(stage1_runs)" -eq 1 ] && ! in_log "docker pull ghcr.io/cdxgen/$J25_IMG"; } \
  && pass "SBOM_PULL=never with the Java 25 image absent: no pull, no rerun" || { fail "SBOM_PULL=never still reruns or pulls" "rc=$RC"; show; }
DOCKER_STUB_TOOLCHAIN_MISSING="cdxgen-temurin-java21 25" DOCKER_STUB_ABSENT_IMAGE="ghcr.io/cdxgen/$J25_IMG" \
  scan_in "$d" --project Pretry --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_log "docker pull ghcr.io/cdxgen/$J25_IMG" && [ "$(stage1_runs)" -eq 2 ] \
    && [ "$(grep -n 'rerunning in' "$OUT" | cut -d: -f1)" -lt "$(grep -n "Pulling ghcr.io/cdxgen/$J25_IMG" "$OUT" | cut -d: -f1)" ]; } \
  && pass "an absent Java 25 image is pulled with progress, after the INFO line, then the rerun" || { fail "the rerun image is not pulled as expected" "rc=$RC"; show; }
SBOM_PULL=always DOCKER_STUB_TOOLCHAIN_MISSING="cdxgen-temurin-java21 25" scan_in "$d" --project Pretry --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_log "docker pull ghcr.io/cdxgen/$J25_IMG" && [ "$(stage1_runs)" -eq 2 ]; } \
  && pass "SBOM_PULL=always pulls the present Java 25 image before the rerun" || { fail "SBOM_PULL=always does not pull the rerun image" "rc=$RC"; show; }
DOCKER_STUB_TOOLCHAIN_MISSING="cdxgen-temurin-java21 25" DOCKER_STUB_NOWRITE_IF="$J25_IMG" \
  scan_in "$d" --project Pretry --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_out "[WARN] The rerun in ghcr.io/cdxgen/$J25_IMG left no SBOM" && in_out "keeping the result from ghcr.io/cdxgen/cdxgen-temurin-java21" \
    && ! in_out "Falling back to a manifest-only scan" && grep -q 'stage1-from=java21' "$d/Pretry_1.0.0/Pretry_1.0.0_bom.json"; } \
  && pass "a rerun that leaves no SBOM keeps the first result" || { fail "the first result is not kept when the rerun leaves none" "rc=$RC"; show; }
DOCKER_STUB_TOOLCHAIN_MISSING="cdxgen-temurin-java21 25" scan_in "$d" --project Pretry --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && grep -q 'stage1-from=java25' "$d/Pretry_1.0.0/Pretry_1.0.0_bom.json"; } \
  && pass "a successful rerun replaces the first SBOM" || { fail "the rerun's SBOM is not the one kept" "rc=$RC"; show; }
# The first pass exits 3 but writes an SBOM; the rerun leaves none: its exit
# code and log are the ones stage 1 reports, and the first SBOM is not used.
DOCKER_STUB_TOOLCHAIN_MISSING="cdxgen-temurin-java21 25" DOCKER_STUB_NOWRITE_IF="$J25_IMG" DOCKER_STUB_WAIT_RC_IF="cdxgen-temurin-java21 3" \
  scan_in "$d" --project Pretry --version 1.0.0 --generate-only
_first_log="$(grep -o '(log: [^)]*)' "$OUT" | head -1 | sed 's/^(log: //; s/)$//')"
{ in_out "keeping the result from ghcr.io/cdxgen/cdxgen-temurin-java21" && in_out "(rc=3)" && in_out "see $_first_log"; } \
  && pass "a kept first result brings back its exit code and log" || { fail "the first pass's exit code or log is not restored" "rc=$RC"; show; }
# The first pass leaves no SBOM at all: the rerun's result is used, and there
# is nothing to keep when it leaves none either.
DOCKER_STUB_TOOLCHAIN_MISSING="cdxgen-temurin-java21 25" DOCKER_STUB_NOWRITE_IF="cdxgen-temurin-java" \
  scan_in "$d" --project Pretry --version 1.0.0 --generate-only
{ [ "$(stage1_runs)" -eq 2 ] && ! in_out "keeping the result from" && in_out "Falling back to a manifest-only scan"; } \
  && pass "a first pass with no SBOM: the rerun runs and nothing is kept" || { fail "a first pass with no SBOM is handled wrongly" "rc=$RC"; show; }

# A Java build in an engine with too little memory is announced before it starts;
# a roomy engine, an unreadable value and other languages print nothing.
for mem_case in "2000000000:low" "6198534144:roomy" "3900000000:roomy" "bogus:unreadable"; do
  mem_bytes="${mem_case%%:*}"; mem_kind="${mem_case#*:}"
  d="$(new_proj "mem_$mem_kind")"; printf '<project><modelVersion>4.0.0</modelVersion></project>' > "$d/pom.xml"
  DOCKER_STUB_MEMTOTAL="$mem_bytes" scan_in "$d" --project "Pmem$mem_kind" --version 1.0.0 --generate-only
  if [ "$mem_kind" = low ]; then
    { [ "$RC" -eq 0 ] && in_out "The Docker engine has about 2 GB" && in_out "colima stop && colima start --memory 4" && in_out "Docker Desktop:  Settings" \
        && in_out ".wslconfig" && in_out "Rancher Desktop:"; } \
      && pass "a Java scan on a 2 GB engine warns and names the Colima and Docker Desktop settings" \
      || { fail "no memory warning on a 2 GB engine" "rc=$RC"; show; }
  else
    { [ "$RC" -eq 0 ] && ! in_out "The Docker engine has about"; } \
      && pass "a Java scan does not warn about memory ($mem_bytes: $mem_kind engine)" \
      || { fail "a spurious memory warning ($mem_bytes)" "rc=$RC"; show; }
  fi
done
# Every line of the warning starts with [WARN], the marker the web UI keeps.
d="$(new_proj mem_marker)"; printf '<project><modelVersion>4.0.0</modelVersion></project>' > "$d/pom.xml"
DOCKER_STUB_MEMTOTAL=2000000000 scan_in "$d" --project Pmemmarker --version 1.0.0 --generate-only
mem_lines=$(grep -c "Colima:\|Docker Desktop:\|Rancher Desktop:" "$OUT")
mem_marked=$(grep "Colima:\|Docker Desktop:\|Rancher Desktop:" "$OUT" | grep -c "^\[WARN\]")
{ [ "$mem_lines" -eq 3 ] && [ "$mem_marked" -eq 3 ]; } \
  && pass "every line of the memory warning starts with [WARN]" \
  || { fail "a memory warning line lacks the [WARN] marker" "$mem_lines lines, $mem_marked marked"; show; }
# A value with a carriage return (a Windows docker.exe) is still read.
d="$(new_proj mem_cr)"; printf '<project><modelVersion>4.0.0</modelVersion></project>' > "$d/pom.xml"
DOCKER_STUB_MEMTOTAL="$(printf '2000000000\r')" scan_in "$d" --project Pmemcr --version 1.0.0 --generate-only
in_out "The Docker engine has about 2 GB" \
  && pass "an engine memory value ending in a carriage return is still read" \
  || { fail "a CR-terminated value was ignored"; show; }
# A pom.xml next to a package.json (a mixed tree), or below the root, still runs Maven.
d="$(new_proj mem_mixed)"; printf '<project><modelVersion>4.0.0</modelVersion></project>' > "$d/pom.xml"; printf '{"name":"a"}' > "$d/package.json"
DOCKER_STUB_MEMTOTAL=2000000000 scan_in "$d" --project Pmemmixed --version 1.0.0 --generate-only
in_out "Language: mixed" && in_out "A Maven build needs about 4 GB" \
  && pass "a mixed tree with a pom.xml warns about a Maven build" || { fail "a mixed Java tree was not warned" "rc=$RC"; show; }
d="$(new_proj mem_nested)"; mkdir -p "$d/backend"; printf '<project><modelVersion>4.0.0</modelVersion></project>' > "$d/backend/pom.xml"
DOCKER_STUB_MEMTOTAL=2000000000 scan_in "$d" --project Pmemnested --version 1.0.0 --generate-only
in_out "A Maven build needs about 4 GB" \
  && pass "a pom.xml below the root of an unrecognised tree warns too" || { fail "a nested pom.xml was not warned" "rc=$RC"; show; }

d="$(new_proj mem_node)"; printf '{"name":"a"}' > "$d/package.json"
DOCKER_STUB_MEMTOTAL=2000000000 scan_in "$d" --project Pmemnode --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && ! in_out "The Docker engine has about"; } \
  && pass "a Node.js scan does not warn about engine memory" || { fail "a non-Java scan warned about memory" "rc=$RC"; show; }

# Go toolchain settings reach the cdxgen container. The Go image pins
# GOTOOLCHAIN=local, so the host value travels as HOST_GOTOOLCHAIN.
d="$(new_proj gotoolchain)"; printf 'module x\n\ngo 1.26.0\n' > "$d/go.mod"
GOTOOLCHAIN=local GOPROXY=https://goproxy.example scan_in "$d" --project Pgotc --version 1.0.0 --generate-only
{ in_log "HOST_GOTOOLCHAIN=local" && in_log "-e GOPROXY" && in_log "-e GOSUMDB"; } \
  && pass "GOTOOLCHAIN/GOPROXY/GOSUMDB passed to the cdxgen container" \
  || { fail "GOTOOLCHAIN/GOPROXY/GOSUMDB passed to the cdxgen container" "rc=$RC"; show; }

# The value goes through eval, so anything but a toolchain name is dropped.
d="$(new_proj gotoolchainbad)"; printf 'module x\n\ngo 1.26.0\n' > "$d/go.mod"
GOTOOLCHAIN='go1.26.0;touch x' scan_in "$d" --project Pgotcbad --version 1.0.0 --generate-only
{ in_out "Ignoring GOTOOLCHAIN" && in_log "HOST_GOTOOLCHAIN= " && ! in_log "touch x"; } \
  && pass "GOTOOLCHAIN that is not a toolchain name is not passed on" \
  || { fail "GOTOOLCHAIN that is not a toolchain name is not passed on" "rc=$RC"; show; }

# Source-scan options for build-prep.sh reach the cdxgen container by name only.
d="$(new_proj prepenv)"; printf '{"name":"a"}' > "$d/package.json"
BOMLENS_KEEP_BUILD_OUTPUT=1 BOMLENS_MAVEN_FULL_GRAPH=1 BOMLENS_ANDROID_FULL_GRAPH=1 BOMLENS_GRADLE_FULL_GRAPH=1 BOMLENS_NODE_FULL_GRAPH=1 BOMLENS_PHP_FULL_GRAPH=1 \
  scan_in "$d" --project Pprepenv --version 1.0.0 --generate-only
ok=1
for n in BOMLENS_KEEP_BUILD_OUTPUT BOMLENS_MAVEN_FULL_GRAPH BOMLENS_ANDROID_FULL_GRAPH BOMLENS_GRADLE_FULL_GRAPH BOMLENS_NODE_FULL_GRAPH BOMLENS_PHP_FULL_GRAPH; do
  in_log "-e $n" || ok=0
  in_log "$n=" && ok=0
done
[ "$ok" = 1 ] && pass "BOMLENS_* source-scan options passed to the cdxgen container by name" \
  || { fail "BOMLENS_* source-scan options passed to the cdxgen container by name" "rc=$RC"; show; }

# A host override of the scan-cancel grace period reaches the web UI
# container: server.py (which runs inside it) reads BOMLENS_CANCEL_GRACE
# itself, so a value set only on the host would otherwise never be seen
# there. --ui waits for docker run (stubbed) and exits with it, so there is
# nothing further to await.
d="$(new_proj uicancelgrace)"
BOMLENS_CANCEL_GRACE=45 scan_in "$d" --ui --output-dir "$d"
in_log "-e BOMLENS_CANCEL_GRACE" \
  && pass "BOMLENS_CANCEL_GRACE passed to the web UI container" \
  || { fail "BOMLENS_CANCEL_GRACE passed to the web UI container" "rc=$RC"; show; }

# A web UI stopped from outside after it answered (docker stop ends it with
# 137, SIGTERM with 143) is a normal stop, not a failed start. A container that
# ends before the UI answered still reports the failure and its exit code.
for _ui_rc in 130 137 143; do
  d="$(new_proj "uistop$_ui_rc")"
  PATH="$UI_CURL_BIN:$PATH" UI_PORT=18097 DOCKER_STUB_UI_EXIT=$_ui_rc DOCKER_STUB_UI_READY=1 scan_in "$d" --ui --output-dir "$d"
  { [ "$RC" -eq 0 ] && in_out "BomLens has stopped." && ! in_out "did not start correctly"; } \
    && pass "--ui: exit $_ui_rc after the UI answered is reported as a stop, exit 0" \
    || { fail "--ui: exit $_ui_rc after the UI answered is reported as a stop, exit 0" "rc=$RC"; show; }
done
d="$(new_proj uistopearly)"
PATH="$UI_CURL_BIN:$PATH" UI_PORT=18097 DOCKER_STUB_UI_EXIT=137 scan_in "$d" --ui --output-dir "$d"
{ [ "$RC" -eq 137 ] && in_out "did not start correctly (exit code: 137)" && ! in_out "BomLens has stopped."; } \
  && pass "--ui: exit 137 before the UI answered is reported as a failed start" \
  || { fail "--ui: exit 137 before the UI answered is reported as a failed start" "rc=$RC"; show; }
d="$(new_proj uiintearly)"
PATH="$UI_CURL_BIN:$PATH" UI_PORT=18097 DOCKER_STUB_UI_EXIT=130 scan_in "$d" --ui --output-dir "$d"
{ [ "$RC" -eq 130 ] && in_out "BomLens UI start was interrupted." && ! in_out "did not start correctly"; } \
  && pass "--ui: Ctrl+C (130) before the UI answered is reported as an interrupted start, exit 130" \
  || { fail "--ui: Ctrl+C (130) before the UI answered is reported as an interrupted start, exit 130" "rc=$RC"; show; }

# A signal to the launcher itself (kill, a supervisor, an IDE stop) stops the
# UI container too, and the launcher ends. ui_signal <signal> <dir>: started
# with job control in its own process group, like a terminal session; INT goes
# to the group as Ctrl+C does, TERM and HUP to the launcher alone.
ui_signal() {
  local sig="$1" dir="$2" pid
  N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
  set -m
  ( cd "$dir" && DOCKER_STUB_UI_HANG=1 UI_PORT=18096 DOCKER_STUB_LOG="$LOG" exec bash "$SCAN" --ui --output-dir "$dir" ) > "$OUT" 2>&1 &
  pid=$!
  set +m
  for _ in $(seq 1 600); do [ -f "$LOG.ui-running" ] && break; sleep 0.1; done
  [ -f "$LOG.ui-running" ] || echo "  note: the stubbed UI container never started within 60s (run $N)" >&2
  if [ "$sig" = INT ]; then kill -INT -- "-$pid" 2>/dev/null; else kill -"$sig" "$pid" 2>/dev/null; fi
  UI_LAUNCHER_GONE=0
  for _ in $(seq 1 200); do kill -0 "$pid" 2>/dev/null || { UI_LAUNCHER_GONE=1; break; }; sleep 0.1; done
  wait "$pid" 2>/dev/null; RC=$?
  UI_STOPPED_IDS="$(cat "$LOG.ui-stopped" 2>/dev/null)"
  # A stub left running by a launcher that did not stop it ends here.
  echo test-cleanup >> "$LOG.ui-stopped"
}
for _ui_sig in TERM HUP; do
  d="$(new_proj "uisig$_ui_sig")"
  ui_signal "$_ui_sig" "$d"
  _ui_want=143; [ "$_ui_sig" = HUP ] && _ui_want=129
  { [ "$UI_LAUNCHER_GONE" = 1 ] && [ "$RC" -eq "$_ui_want" ] && [ -f "$LOG.ui-term" ] \
    && [ "$UI_STOPPED_IDS" = stub-ui-container ] && in_out "BomLens has stopped."; } \
    && pass "--ui: $_ui_sig to the launcher stops the UI container (TERM to docker run, docker stop by --cidfile) and exits $_ui_want" \
    || { fail "--ui: $_ui_sig to the launcher stops the UI container and exits $_ui_want" "rc=$RC gone=$UI_LAUNCHER_GONE term=$([ -f "$LOG.ui-term" ] && echo yes || echo no)"; show; }
done
d="$(new_proj uisigint)"
ui_signal INT "$d"
{ [ "$UI_LAUNCHER_GONE" = 1 ] && [ "$RC" -eq 130 ] && in_out "BomLens UI start was interrupted."; } \
  && pass "--ui: Ctrl+C reaches docker run in the background and the launcher ends with 130" \
  || { fail "--ui: Ctrl+C reaches docker run in the background and the launcher ends with 130" "rc=$RC gone=$UI_LAUNCHER_GONE"; show; }

# --reachability is a per-scan option of the UI (its new-scan form), so with
# --ui it is accepted and left to that form, like --deep-license.
d="$(new_proj ui_reach)"
scan_in "$d" --ui --reachability --output-dir "$d"
{ [ "$RC" -eq 0 ] && in_log "MODE=UI" && ! in_out "--reachability"; } \
  && pass "--ui --reachability starts the web UI" \
  || { fail "--ui --reachability starts the web UI" "rc=$RC"; show; }

d="$(new_proj ui_mirror)"
CDXGEN_IMAGE_PREFIX=registry.example/mirror/cdxgen/ CDXGEN_JAVA_IMAGE=registry.example/java25:1 scan_in "$d" --ui --output-dir "$d"
in_log "-e CDXGEN_IMAGE_PREFIX" && in_log "-e CDXGEN_JAVA_IMAGE" && in_log "-e SBOM_PULL" && in_log "-e BOMLENS_OS_LICENSES" \
  && in_log "-e BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES" \
  && pass "CDXGEN_IMAGE_PREFIX, CDXGEN_JAVA_IMAGE, SBOM_PULL, BOMLENS_OS_LICENSES and BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES passed to the web UI container" \
  || { fail "CDXGEN_IMAGE_PREFIX passed to the web UI container" "rc=$RC"; show; }
in_log "-e BOMLENS_MATCH_ENGINE " && in_log "-e BOMLENS_MATCH_ENGINE_IMAGE" && ! in_log "BOMLENS_MATCH_ENGINE=" \
  && pass "BOMLENS_MATCH_ENGINE and BOMLENS_MATCH_ENGINE_IMAGE passed to the web UI container by name only" \
  || { fail "BOMLENS_MATCH_ENGINE passed to the web UI container by name" "rc=$RC"; show; }

# The UI's security scans keep Trivy's database in SBOM_TRIVY_CACHE too, and a
# proxy at the host's loopback address is not passed into the container.
d="$(new_proj ui_trivy_cache)"
DOCKER_STUB_ARGV_DUMP=1 SBOM_TRIVY_CACHE="$WORK/ui trivy cache" HTTPS_PROXY=http://127.0.0.1:3128 HTTP_PROXY=http://proxy.example:8080 \
  scan_in "$d" --ui --output-dir "$d"
{ in_log "ui trivy cache:/trivy-cache>" && in_log "<TRIVY_CACHE_DIR=/trivy-cache>" \
  && in_log "<HTTP_PROXY>" && ! in_log "<HTTPS_PROXY>"; } \
  && pass "--ui mounts SBOM_TRIVY_CACHE; a loopback proxy is left out, another proxy is passed" \
  || { fail "--ui trivy cache / proxy"; show; cat "$LOG"; }

# The sibling cdxgen container the UI starts uses --volumes-from the UI container,
# so the package caches the CLI mounts into stage 1 are mounted into the UI
# container at the same places (Maven, Gradle, Cargo, Go, pip, npm).
ui_ok=1
for m in "m2:/tmp/sbomhome/.m2" "gradle:/root/.gradle" "cargo/registry:/usr/local/cargo/registry" "go/mod:/tmp/sbomhome/go/pkg/mod" \
         "go/build:/tmp/sbomhome/go-build" "pip:/tmp/sbomhome/.cache/pip" "npm:/tmp/sbomhome/.npm"; do
    grep -q -- "/bomlens/${m%%:*}:${m#*:}\|\\bomlens\\cache\\${m%%:*}:${m#*:}\|/bomlens/cache/${m%%:*}:${m#*:}" "$LOG" || ui_ok=0
done
[ "$ui_ok" = 1 ] \
  && pass "--ui mounts the Maven, Gradle, Cargo, Go, pip and npm caches into the UI container for its source scans" \
  || { fail "--ui package cache mounts" "rc=$RC"; grep -o -- '-v [^ ]*bomlens[^ ]*' "$LOG" | head -12; }

# --------------------------------------------------------
section "Startup sweep for a killed scan's leftover container"
# --------------------------------------------------------
# Every scan container carries a bomlens.scan=cli label; each run's startup
# sweeps up only its own label's EXITED containers that finished an hour or
# more ago (a process killed before its own cleanup could run leaves one
# behind for good otherwise). A container that finished seconds or minutes ago
# may be a running scan's own stage 1 container, so it is left alone.
d="$(new_proj sweepleftover)"; printf '{"name":"a"}' > "$d/package.json"
DOCKER_STUB_EXITED_CLI_CONTAINERS="$(printf '%s\n' \
  "oldcont1 Exited (0) 3 hours ago" \
  "oldcont2 Exited (137) 2 days ago" \
  "oldcont3 Exited (0) About an hour ago" \
  "newcont1 Exited (0) 5 seconds ago" \
  "newcont2 Exited (0) Less than a second ago" \
  "newcont3 Exited (0) About a minute ago" \
  "newcont4 Exited (0) 12 minutes ago")" \
  scan_in "$d" --project Psweep --version 1.0.0 --generate-only
{ in_log "ps -a --filter label=bomlens.scan=cli --filter status=exited" \
    && in_log "rm oldcont1 oldcont2 oldcont3"; } \
  && pass "an exited leftover from an earlier run is swept up at startup" \
  || { fail "an exited leftover from an earlier run is swept up at startup" "rc=$RC"; show; }
! grep -E '^docker rm .*newcont' "$LOG" | grep -q . \
  && pass "a container that finished moments ago (a running scan's own) is left alone" \
  || { fail "a just-finished container was removed by the sweep" "rc=$RC"; grep '^docker rm' "$LOG"; }

d="$(new_proj sweepnone)"; printf '{"name":"a"}' > "$d/package.json"
scan_in "$d" --project Psweepnone --version 1.0.0 --generate-only
# The sweep's own removal is a plain "rm <id...>", distinct from the per-run
# container's "rm -f <name>" cleanup elsewhere in the same log -- an empty
# leftover query must produce none of the former, some of the latter still
# expected as usual.
! grep -qE '^docker rm bomlens-scan-' "$LOG" \
  && pass "no leftover found means nothing named by the sweep query is removed" \
  || { fail "no leftover found means nothing named by the sweep query is removed" "rc=$RC"; show; }

# --------------------------------------------------------
section "Host-persistent guard state"
# --------------------------------------------------------
# The web UI container needs /bomlens-state mounted so entrypoint.sh (running
# inside it) can find the same host-persistent record the CLI path writes.
d="$(new_proj uiguardmount)"
scan_in "$d" --ui --output-dir "$d"
in_log ":/bomlens-state" \
  && pass "web UI container mounts /bomlens-state" \
  || { fail "web UI container mounts /bomlens-state" "rc=$RC"; show; }

# bomlens.sh's own GUARD_STATE_DIR branch (mirrored here so a test can both
# override it, portably, and know where to look/plant a record): Windows/MSYS
# keys off LOCALAPPDATA, everywhere else it is XDG_STATE_HOME (or
# $HOME/.local/state) -- both end in .../bomlens/scan-guard, but a different env
# var, so a test cannot just set XDG_STATE_HOME and assume it took effect.
# $1 = the POSIX dir a test wants bomlens.sh to use as its guard-state root.
# Exports the right override var for this platform in the CALLING shell (no
# $(...) here -- a subshell's export never reaches scan_in afterward) and sets
# GUARD_OVERRIDE_DIR to the on-disk path (…/bomlens/scan-guard) to plant a record
# under.
guard_state_dir_override() {
    if is_windows_bash; then
        LOCALAPPDATA="$(cygpath -w "$1" 2>/dev/null || printf '%s' "$1")"
        export LOCALAPPDATA
    else
        XDG_STATE_HOME="$1"
        export XDG_STATE_HOME
    fi
    GUARD_OVERRIDE_DIR="$1/bomlens/scan-guard"
}

# --output-dir reaches the container resolved (pwd -P), not as the symlink the
# user passed: a "current-dir" scan of a symlinked path must hash to the same
# guard-state key a CLI scan of the resolved path would (both use pwd -P), so
# a scan interrupted from one side is still found by a rescan from the other.
# Skipped where `ln -s` cannot make a real symlink (e.g. Git Bash on a Windows
# runner without symlink privilege falls back to a plain-file stand-in) --
# nothing this test exercises would be true of a copy.
d="$(new_proj uisymlinktarget)"
d_real="$(cd "$d" && pwd -P)"
LINK="$WORK/ui-symlink-in.$N"
ln -s "$d" "$LINK" 2>/dev/null
if [ -L "$LINK" ]; then
    # hostpath() in bomlens.sh runs the resolved path through `cygpath -m`
    # before it reaches -v (Windows drive form, e.g. C:/Users/...), not the
    # POSIX form (/c/Users/...) pwd -P itself returns on Git Bash.
    if command -v cygpath >/dev/null 2>&1; then
        d_real_host="$(cygpath -m -- "$d_real" 2>/dev/null || printf '%s' "$d_real")"
    else
        d_real_host="$d_real"
    fi
    scan_in "$d" --ui --output-dir "$LINK"
    if in_log "$d_real_host:/src"; then
        pass "--ui --output-dir resolves a symlinked path before mounting it"
    else
        fail "--ui --output-dir resolves a symlinked path before mounting it" \
            "expected '$d_real_host:/src'; docker invocation was: $(cat "$LOG" 2>/dev/null)"
        show
    fi
else
    skip "--ui --output-dir resolves a symlinked path before mounting it (ln -s did not make a real symlink here)"
fi

# The guard-state folder reaches the web UI container resolved (pwd -P), as
# the scan base does, so the UI can tell when one lies inside the other.
_prev_xdg="${XDG_STATE_HOME-__unset__}"; _prev_lad="${LOCALAPPDATA-__unset__}"
mkdir -p "$WORK/state-real.$N"; ln -s "$WORK/state-real.$N" "$WORK/state-link.$N" 2>/dev/null
if [ -L "$WORK/state-link.$N" ]; then
    _sreal="$(cd "$WORK/state-real.$N" && pwd -P)/bomlens/scan-guard"
    command -v cygpath >/dev/null 2>&1 && _sreal="$(cygpath -m -- "$_sreal" 2>/dev/null || printf '%s' "$_sreal")"
    guard_state_dir_override "$WORK/state-link.$N"
    d="$(new_proj uistatelink)"
    scan_in "$d" --ui --output-dir "$d"
    in_log "$_sreal:/bomlens-state" \
      && pass "--ui mounts a symlinked guard-state folder by its resolved path" \
      || { fail "--ui mounts a symlinked guard-state folder by its resolved path" "expected '$_sreal:/bomlens-state'"; show; }
else
    skip "--ui mounts a symlinked guard-state folder by its resolved path (ln -s did not make a real symlink here)"
fi
[ "$_prev_xdg" = "__unset__" ] && unset XDG_STATE_HOME || export XDG_STATE_HOME="$_prev_xdg"
[ "$_prev_lad" = "__unset__" ] && unset LOCALAPPDATA || export LOCALAPPDATA="$_prev_lad"

# A leftover guard-state record only names a folder's own leftovers as safe to
# clean up when the recorded absolute path matches this scan's target exactly
# (defense against a hash collision or a stale/tampered record naming the
# wrong folder). A mismatch must be left untouched, not treated as clearable.
guard_hash_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s' "$1" | sha256sum | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
    else
        return 1
    fi
}
if command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1; then
    _prev_xdg="${XDG_STATE_HOME-__unset__}"; _prev_lad="${LOCALAPPDATA-__unset__}"
    d="$(new_proj guardmismatch)"; printf '{"name":"a"}' > "$d/package.json"
    d_real="$(cd "$d" && pwd -P)"
    key="$(guard_hash_of "$d_real")"
    guard_home="$WORK/guard-state-home"
    guard_state_dir_override "$guard_home"
    guard_dir="$GUARD_OVERRIDE_DIR"
    mkdir -p "$guard_dir/$key"
    printf 'stale-owner-container\n' > "$guard_dir/$key/owner"
    printf '/some/unrelated/other/path\n' > "$guard_dir/$key/path"
    printf 'ghcr.io/sktelecom/bomlens:cdxgen-alpine-node24\n' > "$guard_dir/$key/image"

    scan_in "$d" --project Pguardmismatch --version 1.0.0 --generate-only
    ok=1
    [ "$RC" -eq 0 ] || ok=0
    in_out "does not match" || ok=0
    [ "$(cat "$guard_dir/$key/path" 2>/dev/null)" = "/some/unrelated/other/path" ] || ok=0
    [ "$(cat "$guard_dir/$key/owner" 2>/dev/null)" = "stale-owner-container" ] || ok=0
    if [ "$ok" = 1 ]; then
        pass "a guard-state record naming a different path is left untouched"
    else
        fail "a guard-state record naming a different path is left untouched" \
            "rc=$RC guard_dir=$guard_dir key=$key; scan output: $(cat "$OUT" 2>/dev/null)"
    fi
    # Stage 1 gets only this scan's own snapshot folder, never the state folder.
    # A new record is keyed like the folder lock: the host form of the path
    # (C:/... on Windows), drive letter and path lower-cased there, with no
    # trailing slash.
    d="$(new_proj guardsnap)"; printf '{"name":"a"}' > "$d/package.json"
    snap_path="$(cd "$d" && pwd -P)"
    snap_path="$(cygpath -m -- "$snap_path" 2>/dev/null || printf '%s' "$snap_path")"
    case "$snap_path" in
        [A-Za-z]:/*) snap_path="$(printf '%s' "$snap_path" | tr '[:upper:]' '[:lower:]')" ;;
    esac
    key="$(guard_hash_of "${snap_path%/}")"
    scan_in "$d" --project Pguardsnap --version 1.0.0 --generate-only
    if in_log "/$key/snap:/bomlens-state/$key" && ! in_log "scan-guard:/bomlens-state"; then
        pass "stage 1 mounts only this scan's own guard-state snapshot folder"
    else
        fail "stage 1 mounts only this scan's own guard-state snapshot folder" "$(grep -o '[^ ]*bomlens-state[^ ]*' "$LOG" | head -n 3)"
    fi
    [ "$_prev_xdg" = "__unset__" ] && unset XDG_STATE_HOME || export XDG_STATE_HOME="$_prev_xdg"
    [ "$_prev_lad" = "__unset__" ] && unset LOCALAPPDATA || export LOCALAPPDATA="$_prev_lad"
else
    skip "a guard-state record naming a different path is left untouched (no sha256sum/shasum)"
fi

# .NET needs a *.csproj glob, swift needs Package.swift — handled specially.
d="$(new_proj dotnet)"; printf '<Project></Project>' > "$d/app.csproj"
scan_in "$d" --project Pdotnet --version 1.0.0 --generate-only
{ in_out "Language: dotnet" && in_log "cdxgen-debian-dotnet9"; } \
  && pass "dotnet (*.csproj) → dotnet image" || { fail "dotnet (*.csproj) → dotnet image" "rc=$RC"; show; }

d="$(new_proj swift)"; printf '// swift-tools-version:5.9\n' > "$d/Package.swift"
scan_in "$d" --project Pswift --version 1.0.0 --generate-only
{ in_out "Language: swift" && in_log "cdxgen-debian-swift"; } \
  && pass "swift (Package.swift) → swift image" || { fail "swift (Package.swift) → swift image" "rc=$RC"; show; }

# Layouts found below the root: a Kotlin DSL Android app goes to the Android SDK
# image, and a .NET solution with its projects under src/ goes to the .NET image
# despite the e2e-only package.json at its root.
d="$(new_proj androidkts)"; mkdir -p "$d/app"
printf 'rootProject.name = "k"\n' > "$d/settings.gradle.kts"
printf 'android {\n    namespace = "com.example.k"\n    compileSdk = 34\n}\n' > "$d/app/build.gradle.kts"
scan_in "$d" --project Pandroidkts --version 1.0.0 --generate-only
{ in_out "Android source detected" && in_log "bomlens-android-sdk34"; } \
  && pass "Kotlin DSL Android app → Android SDK image" \
  || { fail "Kotlin DSL Android app → Android SDK image" "rc=$RC"; show; }

# --------------------------------------------------------
section "Preflight: stop before the scan, leave no empty result folder"
# --------------------------------------------------------
# A folder the engine does not share (Colima shares only the home folder) is
# mounted empty: the run stops at once with SCAN_TARGET_NOT_VISIBLE, in English
# and Korean, instead of failing minutes later, and no folder holding only
# .scanmeta.json is left behind.
UNSHARED="$WORK/unshared"; mkdir -p "$UNSHARED/한글 프로젝트"
printf '{"name":"x","version":"1.0.0","dependencies":{}}' > "$UNSHARED/한글 프로젝트/package.json"
N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
( cd "$UNSHARED/한글 프로젝트" && DOCKER_STUB_LOG="$LOG" DOCKER_STUB_UNSHARED="$UNSHARED" bash "$SCAN" --project Hidden --version 1.0 --generate-only ) > "$OUT" 2>&1; RC=$?
{ [ "$RC" -eq 1 ] && in_out "SCAN_TARGET_NOT_VISIBLE: the folder to scan is not visible" && in_out "컨테이너 안에서 보이지 않습니다" && in_out "한글 프로젝트"; } \
  && pass "an unshared folder stops the scan with SCAN_TARGET_NOT_VISIBLE (English and Korean, Korean path intact)" \
  || { fail "unshared folder is refused" "rc=$RC"; show; }
! grep -q "build-prep" "$LOG" && ! in_out "Generating SBOM" \
  && pass "no build started for an unshared folder" || { fail "a build started for an unshared folder"; show; }
[ ! -e "$UNSHARED/한글 프로젝트/Hidden_1.0" ] \
  && pass "no empty result folder (.scanmeta.json only) is left after the refusal" \
  || fail "an empty result folder was left" "$(ls -A "$UNSHARED/한글 프로젝트/Hidden_1.0")"

# The same folder is fine once it is visible.
N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
( cd "$UNSHARED/한글 프로젝트" && DOCKER_STUB_LOG="$LOG" bash "$SCAN" --project Visible --version 1.0 --generate-only ) > "$OUT" 2>&1; RC=$?
{ [ "$RC" -eq 0 ] && ! in_out "SCAN_TARGET_NOT_VISIBLE"; } \
  && pass "a visible folder (Korean and a space in the path) passes the preflight and scans" \
  || { fail "a visible folder was refused" "rc=$RC"; show; }

# Git bash on Windows cannot always create links; these two checks need real ones.
d="$(new_proj linkprobe)"; ln -s ../x "$d/.probe" 2>/dev/null
if [ ! -L "$d/.probe" ]; then
  pass "link entry checks skipped: this shell cannot create symbolic links"
else
# A first entry that is a link the container cannot follow (dangling, or out of
# the mount, like .clang-format -> ../tools/...) is still an entry: not refused.
d="$(new_proj linkfirst)"; printf '{"name":"x","version":"1.0.0"}' > "$d/package.json"
ln -s ../tools/missing-config "$d/.a-link"
N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
( cd "$d" && DOCKER_STUB_LOG="$LOG" bash "$SCAN" --project LinkFirst --version 1.0 --generate-only ) > "$OUT" 2>&1; RC=$?
{ [ "$RC" -eq 0 ] && ! in_out "SCAN_TARGET_NOT_VISIBLE"; } \
  && pass "a dangling link as the first entry of the folder does not stop the preflight" \
  || { fail "a dangling first entry was refused" "rc=$RC"; show; }
# A folder that holds only such a link, in an unshared place, is still refused.
mkdir -p "$UNSHARED/onlylink"; ln -s ../tools/missing-config "$UNSHARED/onlylink/.a-link"
N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
( cd "$UNSHARED/onlylink" && DOCKER_STUB_LOG="$LOG" DOCKER_STUB_UNSHARED="$UNSHARED" bash "$SCAN" --project OnlyLink --version 1.0 --generate-only ) > "$OUT" 2>&1; RC=$?
{ [ "$RC" -eq 1 ] && in_out "SCAN_TARGET_NOT_VISIBLE: the folder to scan is not visible"; } \
  && pass "an unshared folder holding only a link is still refused" \
  || { fail "an unshared folder with only a link was not refused" "rc=$RC"; show; }
fi

# A result folder the user made beforehand survives a failed run.
d="$(new_proj premade)"; printf '{"name":"x","version":"1.0.0"}' > "$d/package.json"
mkdir -p "$WORK/premade-out/Premade_1.0"
N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
( cd "$d" && DOCKER_STUB_LOG="$LOG" DOCKER_STUB_UNSHARED="$d" bash "$SCAN" --project Premade --version 1.0 --generate-only --output-dir "$WORK/premade-out" ) > "$OUT" 2>&1; RC=$?
{ [ "$RC" -eq 1 ] && [ -d "$WORK/premade-out/Premade_1.0" ]; } \
  && pass "an empty result folder the user made beforehand is kept after a failed run" \
  || { fail "a pre-made result folder was removed or the run did not fail" "rc=$RC"; show; }

# Only the output folder hidden: the same stop, naming the output folder.
SHARED_PROJ="$(new_proj shared)"; printf '{"name":"x","version":"1.0.0"}' > "$SHARED_PROJ/package.json"
mkdir -p "$UNSHARED/out"
N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
( cd "$SHARED_PROJ" && DOCKER_STUB_LOG="$LOG" DOCKER_STUB_UNSHARED="$UNSHARED" bash "$SCAN" --project HiddenOut --version 1.0 --generate-only --output-dir "$UNSHARED/out" ) > "$OUT" 2>&1; RC=$?
{ [ "$RC" -eq 1 ] && in_out "SCAN_TARGET_NOT_VISIBLE: the output folder is not visible" && [ ! -e "$UNSHARED/out/HiddenOut_1.0" ]; } \
  && pass "an unshared output folder is refused the same way, with no empty folder left" \
  || { fail "unshared output folder not refused" "rc=$RC"; show; }

# A first use shows the download instead of waiting silently.
d="$(new_proj firstuse)"; printf '{"name":"x","version":"1.0.0"}' > "$d/package.json"
N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
( cd "$d" && DOCKER_STUB_LOG="$LOG" DOCKER_STUB_ABSENT_IMAGE="ghcr.io/cdxgen/cdxgen-alpine-node24:13.9.0" bash "$SCAN" --project FirstUse --version 1.0 --detection build --generate-only ) > "$OUT" 2>&1; RC=$?
{ in_out "First use of" && in_out "내려받습니다" && in_log "docker pull"; } \
  && pass "an image that is not here is pulled up front with a visible message (English and Korean)" \
  || { fail "first-use pull message missing" "rc=$RC"; show; }

# Android without its SDK image: stops at once with the code, no fallback, no empty folder.
d="$(new_proj androidnoimg)"; mkdir -p "$d/app"
printf 'rootProject.name = "k"\n' > "$d/settings.gradle.kts"
printf 'android {\n    namespace = "com.example.k"\n    compileSdk = 34\n}\n' > "$d/app/build.gradle.kts"
N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
( cd "$d" && DOCKER_STUB_LOG="$LOG" DOCKER_STUB_MISSING_IMAGE="bomlens-android-sdk34:latest" bash "$SCAN" --project AndroidNo --version 1.0 --generate-only ) > "$OUT" 2>&1; RC=$?
{ [ "$RC" -eq 1 ] && in_out "[ERROR] ANDROID_SDK_IMAGE_MISSING: Android SDK image not found: bomlens-android-sdk34:latest" \
    && in_out "ANDROID_SDK_IMAGE_MISSING: 안드로이드 SDK 이미지가 없어" && in_out "docker build --build-arg ANDROID_API=34 -t bomlens-android-sdk34:latest"; } \
  && pass "Android without the SDK image stops at once with ANDROID_SDK_IMAGE_MISSING (English and Korean)" \
  || { fail "Android missing-image stop" "rc=$RC"; show; }
! in_out "Generating SBOM" && [ ! -e "$d/AndroidNo_1.0" ] \
  && pass "the Android stop leaves no empty result folder and starts no build" \
  || { fail "Android stop left a folder or started a build"; show; }
# The build command that guidance prints reads the recipe at the release tag of
# the image in use, not at main; a build that is not a release reads main.
SRCDET="$REPO/docker/lib/source-detect.sh"
ctx_rel="$(BOMLENS_VERSION=1.15.0 bash -c ". '$SRCDET'; android_sdk_image_missing bomlens-android-sdk34:latest 34 ''" 2>&1)"
ctx_tag="$(BOMLENS_VERSION=v1.15.0 bash -c ". '$SRCDET'; android_sdk_image_missing bomlens-android-sdk34:latest 34 ''" 2>&1)"
ctx_dev="$(BOMLENS_VERSION=latest-abc1234 bash -c ". '$SRCDET'; android_sdk_image_missing bomlens-android-sdk34:latest 34 ''" 2>&1)"
{ printf '%s' "$ctx_rel" | grep -q 'bomlens.git#v1.15.0:docker/android' && printf '%s' "$ctx_tag" | grep -q 'bomlens.git#v1.15.0:docker/android' \
    && printf '%s' "$ctx_dev" | grep -q 'bomlens.git#main:docker/android' && ! printf '%s' "$ctx_rel" | grep -q '#main'; } \
  && pass "the Android SDK build guidance pins the recipe to the release tag (main only when the version is not a release)" \
  || { fail "the build guidance recipe address is not pinned to the release" "$ctx_rel"; }

d="$(new_proj dotnetsub)"; mkdir -p "$d/src/App"
printf '<Solution />\n' > "$d/App.slnx"
printf '{"name":"e2e","devDependencies":{"@playwright/test":"^1"}}' > "$d/package.json"
printf '<Project Sdk="Microsoft.NET.Sdk"></Project>' > "$d/src/App/App.csproj"
scan_in "$d" --project Pdotnetsub --version 1.0.0 --generate-only
{ in_out "Language: dotnet" && in_log "cdxgen-debian-dotnet9"; } \
  && pass ".NET solution with projects in src/ → dotnet image" \
  || { fail ".NET solution with projects in src/ → dotnet image" "rc=$RC"; show; }

# Unknown (no manifest) and mixed (two manifests) both fall back to all-in-one.
d="$(new_proj unknown)"; printf 'hello\n' > "$d/README"
scan_in "$d" --project Punknown --version 1.0.0 --generate-only
{ in_out "Language: unknown" && in_out "No package manifest" && in_log "ghcr.io/cdxgen/cdxgen:"; } \
  && pass "no manifest → unknown → all-in-one image + warning" || { fail "no manifest → all-in-one"; show; }

d="$(new_proj mixed)"; printf '{}' > "$d/package.json"; printf 'module x\ngo 1.21\n' > "$d/go.mod"
scan_in "$d" --project Pmixed --version 1.0.0 --generate-only
{ in_out "Language: mixed" && in_log "ghcr.io/cdxgen/cdxgen:"; } \
  && pass "two manifests → mixed → all-in-one image" || { fail "mixed → all-in-one"; show; }

# A completed source scan must print success and leave the SBOM on the host,
# isolated in the per-run <proj>_<ver>/ subfolder (not flat in the source tree).
d="$(new_proj complete)"; printf '{"name":"a"}' > "$d/package.json"
scan_in "$d" --project Done --version 2.0.0 --generate-only
{ [ "$RC" -eq 0 ] && { in_out "Analysis Complete" || in_out "Analysis finished"; } \
    && [ -f "$d/Done_2.0.0/Done_2.0.0_bom.json" ] && [ ! -f "$d/Done_2.0.0_bom.json" ]; } \
  && pass "source scan completes and writes <proj>_<ver>/<proj>_<ver>_bom.json" \
  || { fail "source scan completes and writes SBOM" "rc=$RC"; show; }

# Stage 2 (POSTPROCESS) must be told stage 1's output filename, so
# entrypoint.sh's stale-artifact cleanup can tell this run's own fresh SBOM
# apart from a leftover of an earlier run at the same --project/--version.
in_log "-e BOMLENS_RUN_INPUT=Done_2.0.0_bom.json" \
  && pass "POSTPROCESS is told this run's own SBOM filename (BOMLENS_RUN_INPUT)" \
  || { fail "BOMLENS_RUN_INPUT missing from the POSTPROCESS docker run"; show; }

# A failed preprocessing step recorded on the stage 1 SBOM: one that resolves
# dependencies warns that some may be missing; the skipped registry licence
# lookup (license-fetch) only says where licences come from, and the kept
# cdxgen log is named either way.
DOCKER_STUB_STAGE1_FAILED="license-fetch" scan_in "$d" --project Lfetch --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_out "[INFO] The registry license lookup was skipped; licenses come from lock files and package metadata." \
    && ! in_out "may lack dependencies" && in_out "[INFO] cdxgen log (a diagnostic file"; } \
  && pass "license-fetch alone: one [INFO] line, no missing-dependency warning, the log path" \
  || { fail "license-fetch alone is still reported as missing dependencies" "rc=$RC"; show; }
DOCKER_STUB_STAGE1_FAILED="pip-install license-fetch" scan_in "$d" --project Lfetch --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_out "a preprocessing step failed (pip-install); the SBOM may lack dependencies." \
    && in_out "[INFO] The registry license lookup was skipped"; } \
  && pass "license-fetch beside pip-install: the warning names pip-install only, and the [INFO] line follows" \
  || { fail "license-fetch beside pip-install is reported wrongly" "rc=$RC"; show; }
# An offline npm install that found every dependency in npm's cache: one [INFO]
# line saying where the versions came from, and no warning.
DOCKER_STUB_STAGE1_APPLIED="npm-offline-cache" scan_in "$d" --project Ncache --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_out "[INFO] The npm registry did not answer, so the dependencies were resolved from BomLens's npm cache" \
    && ! in_out "may lack dependencies"; } \
  && pass "npm-offline-cache: one [INFO] line says the versions came from the npm cache" \
  || { fail "npm-offline-cache is not reported" "rc=$RC"; show; }
scan_in "$d" --project Ncache --version 1.0.0 --generate-only
! in_out "resolved from BomLens's npm cache" \
  && pass "no npm-offline-cache: no npm cache line" \
  || { fail "the npm cache line is printed without npm-offline-cache"; show; }

# Fail-closed on an empty host mount, in the DEFAULT (non --generate-only) path.
# Regression: the "did the artifact reach the host?" guard used to run ONLY under
# --generate-only, so a full scan whose /host-output mount silently landed nothing
# on the host still printed "Analysis Complete!" over an empty folder. The stub's
# DOCKER_STUB_NOWRITE=1 models exactly that (container succeeds, writes nothing);
# the script must now exit non-zero with a "not found on host" diagnostic.
d="$(new_proj nowrite)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_NOWRITE=1
scan_in "$d" --project Empty --version 3.0.0
unset DOCKER_STUB_NOWRITE
{ [ "$RC" -ne 0 ] && in_out "not found on host" && ! in_out "Analysis Complete"; } \
  && pass "empty host mount (no --generate-only) fails closed with 'not found on host'" \
  || { fail "empty host mount not caught in the default path" "rc=$RC"; show; }

# The completion summary must describe what is ON DISK, not what was requested.
# Regression: it printed a line per request flag, so a scanner image that predates
# a feature (or a step that degraded) still produced "SPDX: <proj>_<ver>_bom.spdx.json"
# for a file the user did not have — the exact symptom of running --spdx/--all on a
# pre-v1.8.0 image. The stub writes only _bom.json, so every other requested
# artifact is missing and must be reported as such instead of announced.
d="$(new_proj summary)"; printf '{"name":"a"}' > "$d/package.json"
scan_in "$d" --project Sum --version 4.0.0 --all --generate-only
{ [ "$RC" -eq 0 ] && in_out "Analysis finished with errors" && ! in_out "Analysis Complete" \
    && ! in_out "_bom.spdx.json" \
    && in_out "requested but not produced" \
    && in_out "SPDX export" && in_out "notice" && in_out "security report"; } \
  && pass "summary reports only artifacts on disk and names the missing ones" \
  || { fail "summary announced artifacts that were never produced" "rc=$RC"; show; }

# The mirror case: artifacts that DID land are listed, with no false warning.
d="$(new_proj summary_ok)"; printf '{"name":"a"}' > "$d/package.json"
scan_in "$d" --project SumOk --version 4.1.0 --generate-only --no-report
{ [ "$RC" -eq 0 ] && in_out "SBOM: SumOk_4.1.0_bom.json" \
    && ! in_out "requested but not produced"; } \
  && pass "summary lists the delivered SBOM without a spurious missing-artifact warning" \
  || { fail "summary warned about artifacts that were not requested" "rc=$RC"; show; }

# The closing summary states what the result holds, from the scan's own
# measurement. With the sidecar present it prints the counts; without one (an
# older image, an AI SBOM) it prints nothing extra.
d="$(new_proj sumfacts)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t176\nlicensed\t169\nlicensePercent\t96\npurlPercent\t100\n'
scan_in "$d" --project Facts --version 5.0.0 --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && in_out "Components:" && in_out "176 identified (purl on 100%, license declared on 96% (169 of 176))" \
    && ! in_out "[WARN] No software" && ! in_out "No component declares" && ! in_out "Reduced analysis"; } \
  && pass "closing summary states the component count and the purl and license shares" \
  || { fail "closing summary did not state the result" "rc=$RC"; show; }

# A merge: the licence share is over what the conformance check measures,
# which keeps the input roots the component count leaves out, and says so; a
# merge whose only components are those roots is not "no software identified".
# Outside a merge there are no input roots, and the lines are not printed.
sum_merge() { # <name> <summary sidecar>
    d="$(new_proj "$1")"; printf '%s' "$CDX" > "$d/a.json"; printf '%s' "$CDX" > "$d/b.json"
    export DOCKER_STUB_SUMMARY_RESULT="$2"
    scan_in "$d" --project "$1" --version 5.0.1 --merge a.json b.json --generate-only
    unset DOCKER_STUB_SUMMARY_RESULT
}
sum_merge sumroots 'components\t158\nlicensed\t158\nlicenseTotal\t160\nlicensePercent\t98\nempty\tfalse\npurlPercent\t100\n'
{ [ "$RC" -eq 0 ] && in_out "158 identified (purl on 100%, license declared on 98% (158 of 160, counting the 2 merged SBOM roots))"; } \
  && pass "closing summary of a merge gives the licence share over the measured total and names the roots in it" \
  || { fail "closing summary licence share of a merge" "rc=$RC"; show; }
sum_merge sumrootsonly 'components\t0\nlicensed\t1\nlicenseTotal\t2\nlicensePercent\t50\nempty\tfalse\npurlPercent\t100\n'
{ [ "$RC" -eq 0 ] && in_out "0 identified beside the roots of the merged SBOMs" && ! in_out "No software was identified"; } \
  && pass "a merge holding only the roots of its inputs is not reported as empty" \
  || { fail "a merge of roots only was reported as empty" "rc=$RC"; show; }
d="$(new_proj sumnomerge)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t0\nlicensed\t0\nlicenseTotal\t0\nlicensePercent\t-\nempty\tfalse\npurlPercent\t-\n'
scan_in "$d" --project NoMerge --version 5.0.3 --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && in_out "[WARN] No software was identified" && ! in_out "merged SBOMs"; } \
  && pass "outside a merge the closing summary never mentions merged roots" \
  || { fail "a source scan's summary mentioned merged roots" "rc=$RC"; show; }

# A received image or firmware SBOM: the scanned artifact is in the licence
# share and not in the component count, and the summary says so.
d="$(new_proj sumana)"; printf '%s' "$CDX" > "$d/in.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t3\nlicensed\t3\nlicenseTotal\t4\nlicensePercent\t75\nempty\tfalse\npurlPercent\t100\n'
scan_in "$d" --project Ana --version 5.0.4 --analyze in.json --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && in_out "3 identified (purl on 100%, license declared on 75% (3 of 4, counting the scanned artifact))"; } \
  && pass "the closing summary of a received image SBOM names the scanned artifact in the licence share" \
  || { fail "closing summary licence share of a received image SBOM" "rc=$RC"; show; }

d="$(new_proj sumempty)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t0\nlicensed\t0\nlicensePercent\t-\npurlPercent\t-\n'
scan_in "$d" --project Empty0 --version 5.1.0 --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && { in_out "Analysis Complete" || in_out "Analysis finished"; } && in_out "0 identified" && in_out "[WARN] No software was identified"; } \
  && pass "a scan with no components says so after 'Analysis Complete!'" \
  || { fail "an empty result ended without a warning" "rc=$RC"; show; }

d="$(new_proj sumnolic)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t81\nlicensed\t0\nlicensePercent\t0\npurlPercent\t100\nreduced\tcdxgen-unavailable\nfailedSteps\tpip-install, composer-install\n'
scan_in "$d" --project NoLic --version 5.2.0 --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && in_out "81 identified (purl on 100%, license declared on 0% (0 of 81))" \
    && in_out "[WARN] No component declares a license" \
    && in_out "[WARN] Reduced analysis: the dependency analyzer could not run, so only direct dependencies were identified." \
    && in_out "[WARN] Steps that failed: pip-install, composer-install"; } \
  && pass "closing summary warns on 0% license coverage, a reduced analysis and failed steps" \
  || { fail "closing summary missed a warning" "rc=$RC"; show; }

# A skipped registry licence lookup is reported as [INFO], so it is not listed
# among the failed steps; the other steps still are.
d="$(new_proj sumlicfetch)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t5\nlicensed\t5\nlicensePercent\t100\npurlPercent\t100\nfailedSteps\tlicense-fetch, pip-install\n'
scan_in "$d" --project LicFetch --version 5.3.0 --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && in_out "[WARN] Steps that failed: pip-install (details" && ! in_out "license-fetch"; } \
  && pass "license-fetch is left out of the failed-steps warning, other steps stay" \
  || { fail "license-fetch was listed as a failed step" "rc=$RC"; show; }
d="$(new_proj sumlicfetch2)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t5\nlicensed\t5\nlicensePercent\t100\npurlPercent\t100\nfailedSteps\tlicense-fetch\n'
scan_in "$d" --project LicFetch2 --version 5.3.1 --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && ! in_out "Steps that failed"; } \
  && pass "a run whose only failed step is license-fetch prints no failed-steps warning" \
  || { fail "a skipped licence lookup alone produced a failed-steps warning" "rc=$RC"; show; }

d="$(new_proj sumtiny)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t200\nlicensed\t1\nlicensePercent\t0\npurlPercent\t100\n'
scan_in "$d" --project Tiny --version 5.15.0 --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && in_out "(1 of 200)" && ! in_out "No component declares a license"; } \
  && pass "one licensed component out of many is not reported as none" \
  || { fail "the no-license warning followed the rounded percent" "rc=$RC"; show; }

# The completeness lines: the grade with its exact reason codes, one fix per reason,
# and the wording that depends on the reason when manifests declare dependencies.
d="$(new_proj sumcomplete)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t0\nlicensed\t0\nlicensePercent\t-\npurlPercent\t-\nemptyManifests\tpackage.json\ncompleteness\tunreliable\ncompletenessReasons\tempty-with-manifests,lockfile-corrupt\ncompletenessFix\tempty-with-manifests\tFind the cause in the log.\ncompletenessFix\tlockfile-corrupt\tRegenerate the lock file.\n'
scan_in "$d" --project Compl --version 5.4.0 --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && in_out "Completeness: unreliable (empty-with-manifests,lockfile-corrupt)" \
    && in_out "[WARN] empty-with-manifests: Find the cause in the log." \
    && in_out "[WARN] lockfile-corrupt: Regenerate the lock file." \
    && in_out "A lock file is damaged: re-create it" && ! in_out "Commit a lock file" \
    && in_out "--fail-on incomplete-result"; } \
  && pass "closing summary prints the completeness grade, each reason code with its fix, and the lock-file-specific advice" \
  || { fail "closing summary missed the completeness lines" "rc=$RC"; show; }

d="$(new_proj sumresfail)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t0\nlicensed\t0\nlicensePercent\t-\npurlPercent\t-\nemptyManifests\tpom.xml\nfailedSteps\tmaven-dependency-resolve\ncompleteness\tpartial\ncompletenessReasons\tresolution-failed\ncompletenessFix\tresolution-failed\tLook for the first error.\n'
scan_in "$d" --project ResFail --version 5.5.0 --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && in_out "Completeness: partial (resolution-failed)" \
    && in_out "Resolution failed at: maven-dependency-resolve" && ! in_out "Commit a lock file"; } \
  && pass "closing summary names the failed step when resolution failed" \
  || { fail "closing summary did not name the failed resolution step" "rc=$RC"; show; }

d="$(new_proj sumcomplete2)"; printf '{"name":"a"}' > "$d/package.json"
export DOCKER_STUB_SUMMARY_RESULT='components\t5\nlicensed\t5\nlicensePercent\t100\npurlPercent\t100\n'
scan_in "$d" --project Compl2 --version 5.6.0 --generate-only
unset DOCKER_STUB_SUMMARY_RESULT
{ [ "$RC" -eq 0 ] && ! in_out "Completeness:"; } \
  && pass "a complete result prints no completeness line" \
  || { fail "a complete result printed a completeness line" "rc=$RC"; show; }

d="$(new_proj sumnone)"; printf '{"name":"a"}' > "$d/package.json"
scan_in "$d" --project NoFacts --version 5.3.0 --generate-only
{ [ "$RC" -eq 0 ] && { in_out "Analysis Complete" || in_out "Analysis finished"; } && ! in_out "Components:" && ! in_out "identified"; } \
  && pass "no summary sidecar, no invented counts" \
  || { fail "counts were printed without a sidecar" "rc=$RC"; show; }

# A sidecar left by an earlier scan of the same project and version is not this run's.
d="$(new_proj sumstale)"; printf '{"name":"a"}' > "$d/package.json"
mkdir -p "$d/Stale_5.4.0"; printf 'components\t999\n' > "$d/Stale_5.4.0/Stale_5.4.0_summary.result"
scan_in "$d" --project Stale --version 5.4.0 --generate-only
{ [ "$RC" -eq 0 ] && ! in_out "999"; } \
  && pass "a summary sidecar from an earlier scan is not reported" \
  || { fail "a stale summary sidecar was reported" "rc=$RC"; show; }

# --------------------------------------------------------
section "Target-mode routing"
# --------------------------------------------------------
d="$(new_proj img)"
scan_in "$d" --project Img --version 1 --target nginx:latest --generate-only
{ in_out "Mode: IMAGE" && in_log "TARGET_IMAGE=nginx:latest"; } \
  && pass "--target nginx:latest → IMAGE mode" || { fail "--target image → IMAGE mode" "rc=$RC"; show; }
d="$(new_proj imgsock)"
scan_in "$d" --project Img --version 1 --target nginx:latest --generate-only
in_log "/var/run/docker.sock:/var/run/docker.sock" \
  && pass "an image name gets the engine socket" || { fail "an image name gets the engine socket" "rc=$RC"; show; }
for _t in docker-archive:/nonexistent/a.tar oci-archive:/nonexistent/a.tar oci-dir:/nonexistent/layout registry:nginx:latest; do
  scan_in "$d" --project Img --version 1 --target "$_t" --generate-only
  { in_log "TARGET_IMAGE=$_t" && ! in_log "docker.sock"; } \
    && pass "--target $_t: no engine socket" || { fail "--target $_t: no engine socket" "rc=$RC"; show; }
done
printf 'x' > "$d/a.tar"
scan_in "$d" --project Img --version 1 --target "docker-archive:$d/a.tar" --generate-only
{ in_log "TARGET_IMAGE=docker-archive:/target/a.tar" && ! in_log "docker.sock"; } \
  && pass "an existing image archive is mounted and the scan has no engine socket" \
  || { fail "an existing image archive: no engine socket" "rc=$RC"; show; }
in_log "-e BOMLENS_ARTIFACT_CLEANUP=1" \
  && pass "the single-container docker run opts into stale-artifact cleanup (BOMLENS_ARTIFACT_CLEANUP)" \
  || { fail "BOMLENS_ARTIFACT_CLEANUP missing from the single-container docker run"; show; }

d="$(new_proj bin)"; printf 'ELFish\n' > "$d/app.out"
scan_in "$d" --project Bin --version 1 --target app.out --generate-only
in_out "Mode: BINARY" && pass "--target regular-file → BINARY mode" || { fail "--target file → BINARY" "rc=$RC"; show; }
{ in_log ".bin:/target:ro" && in_log "TARGET_FILE=/target/app.out"; } \
  && pass "a BINARY target's folder is mounted read-only" \
  || { fail "a BINARY target's folder is not mounted read-only" "rc=$RC"; show; }

d="$(new_proj fw)"; printf 'blob\n' > "$d/dev.bin"
scan_in "$d" --project Fw --version 1 --target dev.bin --generate-only
in_out "Mode: FIRMWARE" && pass "--target *.bin → FIRMWARE mode (extension)" || { fail "--target .bin → FIRMWARE" "rc=$RC"; show; }

d="$(new_proj rootfs)"; mkdir -p "$d/rootfs/etc" "$d/rootfs/usr/bin" "$d/rootfs/var"; printf 'x' > "$d/rootfs/usr/bin/f"
SBOM_FIRMWARE_IMAGE=fw-absent:1 DOCKER_STUB_ABSENT_IMAGE=fw-absent:1 scan_in "$d" --project Root --version 1 --target rootfs --generate-only
{ in_out "Mode: ROOTFS" && in_out "docker pull fw-absent:1" && ! in_out "Re-run with"; } \
  && pass "--target directory → ROOTFS mode, with how to get the firmware image" || { fail "--target dir → ROOTFS" "rc=$RC"; show; }
{ in_log "/rootfs:/target:ro" && in_log "TARGET_DIR=/target"; } \
  && pass "a ROOTFS target is mounted read-only" \
  || { fail "a ROOTFS target is not mounted read-only" "rc=$RC"; show; }

# With the firmware image here, a root filesystem with no package database is
# identified by signature: the folder is mounted read-only under its own name.
scan_in "$d" --project Root --version 1 --target rootfs --generate-only
{ in_out "Mode: FIRMWARE" && in_out "identifying its binaries by signature" \
  && in_log "/rootfs:/target/rootfs:ro" && in_log "TARGET_FILE=/target/rootfs"; } \
  && pass "a rootfs with no package database → FIRMWARE when the firmware image is present" \
  || { fail "a package-less rootfs was not routed to FIRMWARE" "rc=$RC"; show; }

# --firmware takes any folder as an unpacked tree.
d="$(new_proj fwdir)"; mkdir -p "$d/tree/usr/bin"; printf 'x' > "$d/tree/usr/bin/f"
scan_in "$d" --project Fwd --version 1 --target tree --firmware --generate-only
{ in_out "Mode: FIRMWARE" && in_log "/tree:/target/tree:ro" && in_log "TARGET_FILE=/target/tree"; } \
  && pass "--firmware with a folder → FIRMWARE of the unpacked tree" \
  || { fail "--firmware with a folder was not scanned as FIRMWARE" "rc=$RC"; show; }

# A rootfs that records its packages stays ROOTFS whatever images are present.
d="$(new_proj rootfsdb)"; mkdir -p "$d/rootfs/etc" "$d/rootfs/usr/bin" "$d/rootfs/var/lib/dpkg"; : > "$d/rootfs/var/lib/dpkg/status"
scan_in "$d" --project Rdb --version 1 --target rootfs --generate-only
{ in_out "Mode: ROOTFS" && ! in_out "no package database"; } \
  && pass "a rootfs with a package database stays ROOTFS" \
  || { fail "a rootfs with a package database left ROOTFS" "rc=$RC"; show; }

d="$(new_proj analyze)"; printf '{"bomFormat":"CycloneDX"}' > "$d/supplier.json"
scan_in "$d" --project Sup --version 1 --analyze supplier.json --generate-only
in_out "Mode: ANALYZE" && pass "--analyze <sbom> → ANALYZE mode" || { fail "--analyze → ANALYZE" "rc=$RC"; show; }

# A release folder: built artifacts side by side and no source of its own.
# One root filesystem or firmware image in it is scanned as that, with a notice;
# several stop the scan with the commands to choose from; --as-source keeps the
# plain source scan; a source project holding a rootfs-shaped fixture stays source.
mk_rootfs() { mkdir -p "$1/etc" "$1/bin" "$1/usr/bin" "$1/lib"; printf 'x' > "$1/usr/bin/f"; }
d="$(new_proj relfs)"; mk_rootfs "$d/images/rootfs"; mkdir -p "$d/images/install" "$d/images/kernel"
printf 'x' > "$d/images/install/app"; printf 'opaque\n' > "$d/images/dev-1.0.pak"
SBOM_FIRMWARE_IMAGE=fw-absent:1 DOCKER_STUB_ABSENT_IMAGE=fw-absent:1 scan_in "$d" --project Rel --version 1 --target images --generate-only
{ in_out "Mode: ROOTFS" && in_out "images/rootfs" && in_out "add --as-source" \
  && in_log "images/rootfs:/target:ro"; } \
  && pass "release folder with one rootfs → ROOTFS of that rootfs, with a notice" \
  || { fail "release folder with one rootfs did not switch to it" "rc=$RC"; show; }

d="$(new_proj relfw)"; mkdir -p "$d/images/docs"; printf 'blob\n' > "$d/images/device-1.0.trx"
printf 'readme\n' > "$d/images/README.txt"
scan_in "$d" --project Rel --version 1 --target images/ --generate-only
{ in_out "Mode: FIRMWARE" && in_out "images/device-1.0.trx" && in_log "images:/target:ro" && in_log "TARGET_FILE=/target/device-1.0.trx"; } \
  && pass "release folder with one firmware image → FIRMWARE of that file" \
  || { fail "release folder with one firmware image did not switch to it" "rc=$RC"; show; }

d="$(new_proj reltwo)"; mk_rootfs "$d/images/rootfs"; printf 'blob\n' > "$d/images/device.ubi"
scan_in "$d" --project Rel --version 1 --target images --generate-only
{ [ "$RC" -ne 0 ] && in_out '--target "images/rootfs"' && in_out '--target "images/device.ubi" --firmware' \
  && ! in_out "Mode:" && ! grep -q '^docker run' "$LOG"; } \
  && pass "release folder with two candidates stops before scanning and lists both" \
  || { fail "two candidates were not refused with a list" "rc=$RC"; show; }

# The rootfs it switched to has no package database, so the large file beside
# it (not a recognized firmware type) is offered as a --firmware command.
d="$(new_proj relbig)"; mk_rootfs "$d/images/rootfs"; mkdir -p "$d/images/install"
head -c 2097152 /dev/zero > "$d/images/vendor-image.pak"; printf 'notes\n' > "$d/images/notes.txt"
SBOM_FIRMWARE_IMAGE=fw-absent:1 DOCKER_STUB_ABSENT_IMAGE=fw-absent:1 scan_in "$d" --project Rel --version 1 --target images --generate-only
{ in_out "Mode: ROOTFS" && in_out "no package database" \
  && in_out '--target "images/vendor-image.pak" --firmware' && ! in_out 'notes.txt'; } \
  && pass "a rootfs with no package database names the large file beside it as a --firmware command" \
  || { fail "the large file beside a package-less rootfs was not offered" "rc=$RC"; show; }

# A .bix image is recognized, so a folder holding it next to a rootfs, an
# install tree and a kernel has two candidates (the kernel is not one).
d="$(new_proj relbix)"; mk_rootfs "$d/images/rootfs"; printf 'opaque\n' > "$d/images/dev-1.0.bix"
mkdir -p "$d/images/install"; printf 'kernel\n' > "$d/images/vmlinuz"
scan_in "$d" --project Rel --version 1 --target images --generate-only
{ [ "$RC" -ne 0 ] && in_out '--target "images/rootfs"' && in_out '--target "images/dev-1.0.bix" --firmware' \
  && ! in_out 'vmlinuz'; } \
  && pass "rootfs/, install/, a kernel and a .bix stop with the two candidates listed" \
  || { fail "a .bix image next to a rootfs was not listed" "rc=$RC"; show; }
d="$(new_proj bix)"; printf 'opaque\n' > "$d/dev-1.0.bix"
scan_in "$d" --project Bix --version 1 --target dev-1.0.bix --generate-only
in_out "Mode: FIRMWARE" && pass "--target *.bix → FIRMWARE mode (extension)" || { fail "--target .bix → FIRMWARE" "rc=$RC"; show; }

# Folders that hold a .bin but are an application, a model or a build output
# stay a SOURCE scan: no switch and no stop.
d="$(new_proj relapp)"; mkdir -p "$d/app/resources/app" "$d/app/locales"
for f in App.exe ffmpeg.dll libEGL.dll snapshot_blob.bin v8_context_snapshot.bin resources.pak; do printf 'x\n' > "$d/app/$f"; done
: > "$d/app/resources/app.asar"
scan_in "$d" --project App --version 1 --target app --generate-only
{ in_out "Mode: SOURCE" && ! in_out "is not a source tree" && [ "$RC" -eq 0 ]; } \
  && pass "an Electron app folder stays SOURCE" \
  || { fail "an Electron app folder was rerouted or stopped" "rc=$RC"; show; }
d="$(new_proj relmodel)"; mkdir -p "$d/snap"
printf '{}\n' > "$d/snap/config.json"; printf '{}\n' > "$d/snap/tokenizer.json"
{ printf 'PK\003\004'; head -c 200 /dev/zero; } > "$d/snap/pytorch_model.bin"
scan_in "$d" --project Model --version 1 --target snap --generate-only
{ in_out "Mode: SOURCE" && ! in_out "Mode: FIRMWARE" && ! in_out "is not a source tree"; } \
  && pass "a model snapshot folder stays SOURCE, pytorch_model.bin is not taken as firmware" \
  || { fail "a model snapshot folder was rerouted" "rc=$RC"; show; }
d="$(new_proj relstage)"; mkdir -p "$d/staging/usr/lib" "$d/staging/bin"
printf 'x\n' > "$d/staging/usr/lib/libfoo.so.1"; printf 'x\n' > "$d/staging/bin/app"
printf 'x\n' > "$d/staging/app.bin"; printf 'x\n' > "$d/staging/libbar.so"
scan_in "$d" --project Stage --version 1 --target staging --generate-only
{ in_out "Mode: SOURCE" && ! in_out "is not a source tree"; } \
  && pass "a build output staging folder stays SOURCE" \
  || { fail "a build output staging folder was rerouted" "rc=$RC"; show; }

d="$(new_proj relsrc)"; printf '{"name":"app","version":"1.0.0"}\n' > "$d/package.json"
mk_rootfs "$d/rootfs"; printf 'blob\n' > "$d/sample.bin"
mkdir -p "$d/wrap"; cp "$d/package.json" "$d/wrap/"; mk_rootfs "$d/wrap/rootfs"
scan_in "$d" --project Src --version 1 --target wrap --generate-only
{ in_out "Mode: SOURCE" && ! in_out "is not a source tree"; } \
  && pass "a source project holding a rootfs fixture stays SOURCE" \
  || { fail "a source project with a rootfs fixture was rerouted" "rc=$RC"; show; }

d="$(new_proj relopt)"; mk_rootfs "$d/images/rootfs"; printf 'blob\n' > "$d/images/device.bin"
scan_in "$d" --project Rel --version 1 --target images --as-source --generate-only
{ in_out "Mode: SOURCE" && ! in_out "is not a source tree" && [ "$RC" -eq 0 ]; } \
  && pass "--as-source keeps a release folder a SOURCE scan" \
  || { fail "--as-source did not keep SOURCE" "rc=$RC"; show; }

d="$(new_proj relopt2)"; mk_rootfs "$d/rootfs"
scan_in "$d" --project Rel --version 1 --target rootfs --as-source --generate-only
in_out "Mode: SOURCE" && pass "--as-source scans a rootfs directory itself as SOURCE" \
  || { fail "--as-source on a rootfs directory" "rc=$RC"; show; }
d="$(new_proj relopt3)"; printf 'blob\n' > "$d/dev.bin"
scan_in "$d" --project Rel --version 1 --target dev.bin --as-source --generate-only
{ [ "$RC" -ne 0 ] && in_out "--as-source applies to a directory --target only"; } \
  && pass "--as-source on a file target is refused" || { fail "--as-source on a file was not refused" "rc=$RC"; show; }

# --------------------------------------------------------
section "Mutual-exclusivity & input guards"
# --------------------------------------------------------
guard "--git + --target rejected"      "mutually exclusive" --project p --version 1 --git https://github.com/x/y --target z
guard "--git + --analyze rejected"     "mutually exclusive" --project p --version 1 --git https://github.com/x/y --analyze s.json
guard "--analyze + --target rejected"  "mutually exclusive" --project p --version 1 --analyze s.json --target z
guard "--firmware without --target"    "--firmware requires" --project p --version 1 --firmware
guard "unsafe git URL (shell metachar)" "unsafe or unsupported" --project p --version 1 --git "https://github.com/x/y;rm -rf /"
guard "unsafe git URL (path traversal)" "unsafe or unsupported" --project p --version 1 --git "https://github.com/../../etc"
guard "--merge + --target rejected"     "mutually exclusive" --project p --version 1 --merge a.json b.json --target z
guard "--fail-on rejects an unknown condition" "unknown condition 'critical'" --project p --version 1 --target z --fail-on critical
guard "--fail-on rejects an unknown severity"  "unknown condition 'vulnerability=urgent'" --project p --version 1 --target z --fail-on vulnerability=urgent
guard "--fail-on needs a value"                "unknown condition ''" --project p --version 1 --target z --fail-on
guard "--fail-on license-coverage needs a value"  "needs a whole percentage from 0 to 100" --project p --version 1 --target z --fail-on license-coverage=
guard "--fail-on license-coverage rejects text"   "needs a whole percentage from 0 to 100" --project p --version 1 --target z --fail-on license-coverage=high
guard "--fail-on license-coverage rejects >100"   "needs a whole percentage from 0 to 100" --project p --version 1 --target z --fail-on license-coverage=101
guard "--fail-on license-coverage rejects a leading zero" "without leading zeros" --project p --version 1 --target z --fail-on license-coverage=08
guard "--fail-on license-coverage has no bare form" "unknown condition 'license-coverage'" --project p --version 1 --target z --fail-on license-coverage
guard "--fail-on is refused with --ui"         "--fail-on is not offered with --ui" --ui --fail-on malicious-package
guard "--fail-on is refused with --diff"       "--fail-on cannot be combined with --diff" --project p --version 1 --diff a.json b.json --fail-on malicious-package
guard "--vex file must exist"           "--vex file not found" --project p --version 1 --target z --vex no-such-vex.json
guard "--vex is refused with --diff"    "--vex cannot be combined with --diff" --project p --version 1 --diff a.json b.json --vex v.json
guard "--vex is refused with --ui"      "--vex is not offered with --ui" --ui --vex v.json
guard "--purl is refused with --ui"      "are not offered with --ui" --ui --purl pkg:generic/p@1
guard "--first-party is refused with --ui" "are not offered with --ui" --ui --first-party
guard "--first-party-hash is refused with --ui" "are not offered with --ui" --ui --first-party-hash v.json
guard "--purl is refused with --diff"    "cannot be combined with --diff" --project p --version 1 --diff a.json b.json --purl pkg:generic/p@1
guard "--first-party is refused with --diff" "cannot be combined with --diff" --project p --version 1 --diff a.json b.json --first-party
guard "--first-party-hash is refused with --diff" "cannot be combined with --diff" --project p --version 1 --diff a.json b.json --first-party-hash v.json
guard "--ai-declare file must exist"    "--ai-declare file not found" --project p --version 1 --model o/r --ai-declare no-such.json
guard "--ai-declare is refused with --diff" "--ai-declare cannot be combined with --diff" --project p --version 1 --diff a.json b.json --ai-declare d.json
guard "--ai-declare is refused with --ui" "--ai-declare is not offered with --ui" --ui --ai-declare d.json
guard "--component-versions file must exist" "--component-versions file not found" --project p --version 1 --target z --component-versions no-such.csv
guard "--component-versions is refused with --diff" "--component-versions cannot be combined with --diff" --project p --version 1 --diff a.json b.json --component-versions v.csv
guard "--component-versions is refused with --ui" "--component-versions is not offered with --ui" --ui --component-versions v.csv
guard "--merge needs >=2 files"         "needs at least 2" --project p --version 1 --merge one.json
guard "--merge-root without --merge"    "only applies with --merge" --project p --version 1 --merge-root x.json
guard "--merge-root not in --merge list" "must be one of the --merge input files" \
  --project p --version 1 --merge a.json b.json --merge-root c.json
guard "--usage without --model/--model-file" "AI model and dataset scans only" --project p --version 1 --target x --usage internal
guard "--verify-weights without --model" "AI model scans only" --project p --version 1 --target x --verify-weights

# --------------------------------------------------------
section "Archive ingestion (auto-extract → source scan)"
# --------------------------------------------------------
# Exercises ingest_archive end to end. We prefer a .tar.gz fixture because
# `tar` ships with Git Bash whereas `zip` usually does not, so the common
# Windows install can still cover the extract→flatten→source-scan path. A .zip
# case is added on top when a `zip` binary is available.
archive_case() { # label | archive-name | build-cmd... (run inside $d, must create the archive)
  local label="$1" arc="$2"; shift 2
  local d; d="$(new_proj "$label")"; mkdir -p "$d/app"
  printf '{"name":"arcapp","dependencies":{"express":"^4"}}' > "$d/app/package.json"
  ( cd "$d" && "$@" ) >/dev/null 2>&1
  scan_in "$d" --project "P$label" --version 1.0.0 --target "$arc" --generate-only
  { in_out "Extracting archive" && in_out "Mode: SOURCE" && in_out "Language: node" && [ "$RC" -eq 0 ]; } \
    && pass "$label → extracted → SOURCE node scan completes" || { fail "$label ingestion" "rc=$RC"; show; }
  if ls -d "$d"/.sbom-arc.* >/dev/null 2>&1; then
    fail "$label ingestion cleans up temp extraction dir"
  else
    pass "$label ingestion cleans up temp extraction dir"
  fi
}

if command -v tar >/dev/null 2>&1; then
  archive_case "tar.gz" app.tar.gz tar -czf app.tar.gz app
else
  skip "tar.gz ingestion (tar unavailable)"
fi

if command -v zip >/dev/null 2>&1 && command -v unzip >/dev/null 2>&1; then
  archive_case "zip" app.zip zip -qr app.zip app
else
  skip "zip ingestion (zip/unzip unavailable — tar.gz case covers ingest_archive)"
fi

# --------------------------------------------------------
section "Git ingestion (offline file:// clone)"
# --------------------------------------------------------
if ! command -v git >/dev/null 2>&1; then
  skip "git ingestion (git unavailable)"
else
  g="$(new_proj git)"; mkdir -p "$g/src"
  printf '{"name":"gitapp","dependencies":{"lodash":"^4"}}' > "$g/src/package.json"
  ( cd "$g/src" && git init -q && git config user.email t@t && git config user.name t \
      && git add -A && git commit -qm init ) >/dev/null 2>&1
  ( cd "$g" && git clone -q --bare src fixture.git ) >/dev/null 2>&1
  run="$(new_proj gitrun)"
  # file:// URL must satisfy the strict is_git_url allowlist on Windows paths too.
  scan_in "$run" --project Git --version 1.0.0 --git "file://$g/fixture.git" --generate-only
  { in_out "Cloning" && in_out "Mode: SOURCE" && in_out "Language: node" && [ "$RC" -eq 0 ]; } \
    && pass "git file:// clone → SOURCE node scan completes" || { fail "git ingestion" "rc=$RC"; show; }
  if ls -d "$run"/.sbom-git.* >/dev/null 2>&1; then
    fail "git ingestion cleans up temp clone dir"
  else
    pass "git ingestion cleans up temp clone dir"
  fi
fi

# --------------------------------------------------------
section "AI model modes (--model, --model-file, auto-detect)"
# --------------------------------------------------------
d="$(new_proj model)"
scan_in "$d" --project M --version 1 --model owner/repo --generate-only
in_out "Mode: AIBOM" && pass "--model <owner/name> -> AIBOM mode" || { fail "--model -> AIBOM"; show; }

d="$(new_proj modelfile)"; printf 'not-a-real-gguf' > "$d/weights.gguf"
scan_in "$d" --project MF --version 1 --model-file weights.gguf --generate-only
in_out "Mode: MODELFILE" && pass "--model-file <path> -> MODELFILE mode" || { fail "--model-file -> MODELFILE"; show; }

d="$(new_proj modelfile_missing)"
scan_in "$d" --project MF --version 1 --model-file nope.gguf --generate-only
{ [ "$RC" -ne 0 ] && in_out "not found"; } \
  && pass "--model-file <missing path> fails with 'not found'" || { fail "--model-file missing"; show; }

d="$(new_proj modelfile_autodetect)"; printf 'not-a-real-safetensor' > "$d/weights.safetensors"
scan_in "$d" --project MFA --version 1 --target weights.safetensors --generate-only
{ in_out "AI model file; reading its header" && in_out "Mode: MODELFILE"; } \
  && pass "--target *.safetensors auto-routes to MODELFILE" || { fail "--target *.safetensors -> MODELFILE"; show; }

d="$(new_proj usage_bad)"; printf 'x' > "$d/w.gguf"
scan_in "$d" --project MU --version 1 --model-file w.gguf --usage bogus --generate-only
{ [ "$RC" -ne 0 ] && in_out "internal, product, redistribute, outputs-only"; } \
  && pass "--usage rejects an unknown scenario" || { fail "--usage rejects unknown scenario"; show; }

d="$(new_proj ai_declare)"; mkdir -p "$d/dir with space"; printf '{}\n' > "$d/dir with space/my decl.json"
DOCKER_STUB_ARGV_DUMP=1 \
  scan_in "$d" --project MAD --version 1 --model owner/repo --generate-only --ai-declare "dir with space/my decl.json"
{ in_log "<AI_DECLARATION_FILE=/declare-in/declaration.json>" && in_log "/dir with space/my decl.json:/declare-in/declaration.json:ro>"; } \
  && pass "--ai-declare mounts the file alone, read-only, at a fixed path, across a space in its path" \
  || { fail "--ai-declare is not mounted as one read-only file"; show; cat "$LOG"; }
in_log "<GENERATE_SPDX3=true>" && pass "AI scans write the SPDX 3.0.1 document by default" \
  || { fail "GENERATE_SPDX3 default not forwarded"; show; cat "$LOG"; }

# An image archive given as the target is mounted read-only and named by its
# path in the container; registry credentials go by name only.
d="$(new_proj image_archive)"; : > "$d/img.tar"
DOCKER_STUB_ARGV_DUMP=1 SYFT_REGISTRY_AUTH_PASSWORD=reg_secret_value \
  scan_in "$d" --project IA --version 1 --target "docker-archive:$d/img.tar" --generate-only
{ in_out "Mode: IMAGE" && in_log "<TARGET_IMAGE=docker-archive:/target/img.tar>" && in_log ":/target:ro>" \
  && in_log "<SYFT_REGISTRY_AUTH_PASSWORD>" && ! in_log "reg_secret_value"; } \
  && pass "an image archive target is mounted read-only and named in the container; credentials by name only" \
  || { fail "image archive target not mounted"; show; cat "$LOG"; }
# Network settings reach the post-processing container by name: the proxy, the
# Trivy database settings (any TRIVY_* set), EPSS/KEV mirrors; a host path in
# TRIVY_CACHE_DIR does not, SBOM_TRIVY_CACHE is mounted instead.
d="$(new_proj netenv)"; printf '{"name":"a","dependencies":{"x":"1"}}' > "$d/package.json"
DOCKER_STUB_ARGV_DUMP=1 HTTPS_PROXY=http://proxy.example:3128 TRIVY_DB_REPOSITORY=mirror.example/trivy-db \
  TRIVY_SOMETHING_NEW=1 TRIVY_CACHE_DIR=/host/only/path KEV_URL=https://mirror.example/kev.json \
  SBOM_TRIVY_CACHE="$WORK/trivy cache" \
  scan_in "$d" --project NE --version 1
{ in_log "<HTTPS_PROXY>" && in_log "<TRIVY_DB_REPOSITORY>" && in_log "<TRIVY_SOMETHING_NEW>" && in_log "<KEV_URL>" \
  && ! in_log "proxy.example" && ! in_log "mirror.example" && ! in_log "<TRIVY_CACHE_DIR>" \
  && in_log "trivy cache:/trivy-cache>" && in_log "<TRIVY_CACHE_DIR=/trivy-cache>" && [ -d "$WORK/trivy cache" ]; } \
  && pass "network settings go by name, a host TRIVY_CACHE_DIR does not, SBOM_TRIVY_CACHE is mounted (space in path)" \
  || { fail "network settings not passed as expected"; show; cat "$LOG"; }

# SBOM_EXTRA_CA_CERTS: a proxy's CA bundle, bind-mounted read-only (--mount,
# which fails at once when the engine cannot see the file) into stage 1 and
# stage 2 at a fixed path that BOMLENS_EXTRA_CA_CERTS names (a host value of
# that variable is not passed on). A file that is missing, holds no PEM
# certificate or has a comma in its path stops the scan before any container
# runs.
printf -- '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n' > "$WORK/proxy ca.pem"
CA_ABS="$(cd "$WORK" && pwd)/proxy ca.pem"
# On Windows the CLI hands docker the C:/... form of the path (hostpath).
CA_HOST="$CA_ABS"
command -v cygpath >/dev/null 2>&1 && CA_HOST="$(cygpath -m "$CA_ABS")"
CA_MOUNT="type=bind,source=$CA_HOST,target=/bomlens-ca/extra.pem,readonly"
d="$(new_proj extraca)"; printf '{"name":"a","dependencies":{"x":"1"}}' > "$d/package.json"
DOCKER_STUB_ARGV_DUMP=1 SBOM_EXTRA_CA_CERTS="$WORK/proxy ca.pem" BOMLENS_EXTRA_CA_CERTS=/host/only/ca.pem \
  scan_in "$d" --project CA --version 1
{ [ "$RC" -eq 0 ] && [ "$(grep -cxF "<$CA_MOUNT>" "$LOG")" -ge 2 ] && [ "$(grep -cxF "<--mount>" "$LOG")" -ge 2 ] \
  && [ "$(grep -cF '<BOMLENS_EXTRA_CA_CERTS=/bomlens-ca/extra.pem>' "$LOG")" -ge 2 ] && ! in_log "/host/only/ca.pem"; } \
  && pass "SBOM_EXTRA_CA_CERTS is mounted read-only into stage 1 and stage 2 (space in path); a host BOMLENS_EXTRA_CA_CERTS is not passed" \
  || { fail "SBOM_EXTRA_CA_CERTS not mounted into both stages" "rc=$RC"; show; cat "$LOG"; }
# A Windows path typed with backslashes in Git Bash (C:\certs\ca.pem) is
# read as a path: with cygpath on Windows, with the backslashes as slashes here.
d="$(new_proj extraca_backslash)"; printf '{"name":"a","dependencies":{"x":"1"}}' > "$d/package.json"
CA_BACKSLASH="${CA_ABS//\//\\}"
command -v cygpath >/dev/null 2>&1 && CA_BACKSLASH="$(cygpath -w "$CA_ABS")"
DOCKER_STUB_ARGV_DUMP=1 SBOM_EXTRA_CA_CERTS="$CA_BACKSLASH" scan_in "$d" --project CA --version 1 --generate-only
{ [ "$RC" -eq 0 ] && in_log "<$CA_MOUNT>"; } \
  && pass "SBOM_EXTRA_CA_CERTS written with backslashes is mounted as the same file" \
  || { fail "SBOM_EXTRA_CA_CERTS with backslashes not handled" "rc=$RC"; show; }
printf 'not a certificate\n' > "$WORK/not-a-ca.txt"
mkdir -p "$WORK/a,b"; cp "$WORK/proxy ca.pem" "$WORK/a,b/ca.pem"
for bad in "$WORK/no-such-ca.pem" "$WORK/not-a-ca.txt" "$WORK" "$WORK/a,b/ca.pem"; do
  d="$(new_proj extraca_bad)"; printf '{"name":"a","dependencies":{"x":"1"}}' > "$d/package.json"
  SBOM_EXTRA_CA_CERTS="$bad" scan_in "$d" --project CA --version 1
  { [ "$RC" -ne 0 ] && in_out "[ERROR] SBOM_EXTRA_CA_CERTS=$bad" && ! grep -q "^docker run" "$LOG"; } \
    && pass "SBOM_EXTRA_CA_CERTS=$(basename "$bad") is refused before any container runs" \
    || { fail "a bad SBOM_EXTRA_CA_CERTS ($(basename "$bad")) was not refused" "rc=$RC"; show; }
done
d="$(new_proj extraca_ui)"
DOCKER_STUB_ARGV_DUMP=1 SBOM_EXTRA_CA_CERTS="$WORK/proxy ca.pem" scan_in "$d" --ui --output-dir "$d"
{ in_log "MODE=UI" && in_log "<$CA_MOUNT>" && in_log "<BOMLENS_EXTRA_CA_CERTS=/bomlens-ca/extra.pem>"; } \
  && pass "--ui mounts SBOM_EXTRA_CA_CERTS into the web UI container" \
  || { fail "--ui does not mount SBOM_EXTRA_CA_CERTS" "rc=$RC"; show; cat "$LOG"; }
# A stage 1 log with a certificate the container did not trust gets one line
# naming SBOM_EXTRA_CA_CERTS.
d="$(new_proj extraca_hint)"; printf '{"name":"a","dependencies":{"x":"1"}}' > "$d/package.json"
DOCKER_STUB_RUN_OUTPUT="Could not transfer artifact: PKIX path building failed: unable to find valid certification path" \
  scan_in "$d" --project CA --version 1
{ [ "$(grep -c 'a TLS certificate was not trusted' "$OUT")" = 1 ] && in_out "[WARN] cdxgen: a TLS certificate was not trusted" && in_out "Set SBOM_EXTRA_CA_CERTS" \
  && [ "$(grep -c -- '-e _BOMLENS_TLS_HINT_SHOWN=1' "$LOG")" = 1 ] && grep -- '-e _BOMLENS_TLS_HINT_SHOWN=1' "$LOG" | grep -q 'MODE=POSTPROCESS'; } \
  && pass "a PKIX failure in the stage 1 log prints one [WARN] naming SBOM_EXTRA_CA_CERTS, and stage 2 is told not to repeat it" \
  || { fail "no TLS trust hint for a PKIX failure in stage 1" "rc=$RC"; show; }
# cdxgen refusing its package install over a .npmrc key: the [WARN] names the
# key, the advice names the fix, and stage 2 gets the reason.
d="$(new_proj npmrc_refused)"; printf '{"name":"a","packageManager":"pnpm@9.15.0","dependencies":{"x":"1"}}' > "$d/package.json"
DOCKER_STUB_RUN_OUTPUT="Error: Refusing to run pnpm install with the dangerous configuration strict-ssl in /app/.npmrc." \
  DOCKER_STUB_NOWRITE_IF="cdxgen-alpine-node24" DOCKER_STUB_WAIT_RC_IF="cdxgen-alpine-node24 1" \
  scan_in "$d" --project NR --version 1 --generate-only
{ in_out "[WARN] cdxgen refused to run the package install because the project's .npmrc sets strict-ssl (rc=1)." \
  && in_out "[HINT] Commit a lock file, or remove that setting from .npmrc (pass a proxy or CA through HTTPS_PROXY and SBOM_EXTRA_CA_CERTS instead)" \
  && ! in_out "cdxgen failed processing the dependency data" \
  && grep -- '-e BOMLENS_STAGE1_REASON=npmrc-refused' "$LOG" | grep -q 'MODE=POSTPROCESS'; } \
  && pass "a .npmrc key cdxgen refuses is named in the [WARN], with its fix, and passed to stage 2 as npmrc-refused" \
  || { fail "no npmrc-refused message for a refused install" "rc=$RC"; show; }

# A registry mirror for the cdxgen images.
d="$(new_proj mirror)"; printf '{"name":"a","dependencies":{"x":"1"}}' > "$d/package.json"
CDXGEN_IMAGE_PREFIX=registry.example/mirror/cdxgen/ scan_in "$d" --project MI --version 1 --generate-only
{ in_log "registry.example/mirror/cdxgen/cdxgen-alpine-node24:" && ! in_log "ghcr.io/cdxgen/cdxgen-alpine-node24"; } \
  && pass "CDXGEN_IMAGE_PREFIX: the source scan's cdxgen image comes from the mirror" \
  || { fail "cdxgen image not taken from CDXGEN_IMAGE_PREFIX"; show; cat "$LOG"; }

d="$(new_proj hf_dataset)"
DOCKER_STUB_ARGV_DUMP=1 HF_TOKEN=hf_secret_value \
  scan_in "$d" --project D --version 1 --model "https://huggingface.co/datasets/allenai/tulu-3-sft-mixture/tree/main" --generate-only
{ in_out "Mode: DATASET" && in_log "<DATASET_REF=hf:allenai/tulu-3-sft-mixture>" && in_log "<HF_TOKEN>" \
  && ! in_log "hf_secret_value"; } \
  && pass "--model <dataset address> -> DATASET with hf:<id>, HF_TOKEN by name only" \
  || { fail "--model <dataset address> not routed to DATASET"; show; cat "$LOG"; }
d="$(new_proj hf_dataset_notoken)"
DOCKER_STUB_ARGV_DUMP=1 HF_TOKEN='' HUGGING_FACE_HUB_TOKEN='' \
  scan_in "$d" --project D --version 1 --model "datasets/org/ds" --generate-only
{ in_log "<DATASET_REF=hf:org/ds>" && ! in_log "<HF_TOKEN>"; } \
  && pass "no token set: HF_TOKEN is not passed at all" || { fail "HF_TOKEN passed without a token"; cat "$LOG"; }
d="$(new_proj hf_dataset_oldname)"
DOCKER_STUB_ARGV_DUMP=1 HF_TOKEN='' HUGGING_FACE_HUB_TOKEN=hf_old_name_value \
  scan_in "$d" --project D --version 1 --model "datasets/org/ds" --generate-only
{ in_log "<HF_TOKEN>" && ! in_log "hf_old_name_value"; } \
  && pass "a token under the older name is passed as HF_TOKEN, by name only" || { fail "older token name not passed"; cat "$LOG"; }

d="$(new_proj spdx3_sbom)"; printf '{"name":"a"}' > "$d/package.json"
DOCKER_STUB_ARGV_DUMP=1 scan_in "$d" --project S3S --version 1 --generate-only --spdx3
in_log "<GENERATE_SPDX3_SBOM=true>" && pass "--spdx3 reaches the container" || { fail "--spdx3 not forwarded"; show; }
d="$(new_proj no_spdx3)"
DOCKER_STUB_ARGV_DUMP=1 scan_in "$d" --project MNS --version 1 --model owner/repo --generate-only --no-spdx3
in_log "<GENERATE_SPDX3=false>" && pass "--no-spdx3 reaches the container" || { fail "--no-spdx3 not forwarded"; show; cat "$LOG"; }

d="$(new_proj ai_declare_source)"; printf '{"name":"x","version":"1.0.0"}\n' > "$d/package.json"; printf '{}\n' > "$d/d.json"
scan_in "$d" --project ADS --version 1 --generate-only --target . --ai-declare d.json
{ [ "$RC" -ne 0 ] && in_out "--ai-declare applies to AI model and dataset scans only"; } \
  && pass "--ai-declare is refused for a source scan" || { fail "--ai-declare accepted for a source scan"; show; }
d="$(new_proj ai_declare_alone)"; printf '{}\n' > "$d/d.json"
DOCKER_STUB_ARGV_DUMP=1 HF_TOKEN='' HUGGING_FACE_HUB_TOKEN='' \
  scan_in "$d" --project ADA --version 1 --generate-only --ai-declare d.json
{ in_out "Mode: AIDECLARE" && in_log "<MODE=AIDECLARE>" && in_log "<AI_DECLARATION_FILE=/declare-in/declaration.json>" \
  && ! in_log "<HF_TOKEN>"; } \
  && pass "--ai-declare alone describes the model from the declaration (AIDECLARE, file mounted)" \
  || { fail "--ai-declare alone did not select AIDECLARE"; show; cat "$LOG"; }
DOCKER_STUB_ARGV_DUMP=1 HF_TOKEN=hf_decl_value \
  scan_in "$d" --project ADA --version 1 --generate-only --ai-declare d.json
{ in_log "<HF_TOKEN>" && ! in_log "hf_decl_value"; } \
  && pass "a declared model passes HF_TOKEN by name only" || { fail "HF_TOKEN not passed for AIDECLARE"; cat "$LOG"; }
scan_in "$d" --project ADA --version 1 --generate-only --ai-declare d.json --no-spdx3
{ [ "$RC" -ne 0 ] && in_out "--no-spdx3 cannot be used when --ai-declare is the input"; } \
  && pass "--no-spdx3 is refused when the declaration is the input" || { fail "--no-spdx3 accepted for AIDECLARE"; show; }
scan_in "$d" --project ADA --version 1 --generate-only --ai-declare d.json --usage product
in_out "Mode: AIDECLARE" && pass "--usage applies to a declared model too" || { fail "--usage refused for AIDECLARE"; show; }
scan_in "$d" --project ADS --version 1 --generate-only --no-spdx3
{ [ "$RC" -ne 0 ] && in_out "--no-spdx3 applies to AI model and dataset scans only"; } \
  && pass "--no-spdx3 is refused for a source scan" || { fail "--no-spdx3 accepted for a source scan"; show; }

d="$(new_proj verify_weights)"
scan_in "$d" --project MVW --version 1 --model owner/repo --verify-weights --generate-only
{ in_out "Mode: AIBOM" && in_log "VERIFY_MODEL_WEIGHTS=true"; } \
  && pass "--verify-weights (with --model) reaches the container" \
  || { fail "--verify-weights reaches the container"; show; }

# --------------------------------------------------------
section "Merge mode (--merge)"
# --------------------------------------------------------
d="$(new_proj merge)"
printf '%s' "$CDX" > "$d/a.json"
printf '%s' "$CDX" > "$d/b.json"
scan_in "$d" --project Merged --version 1.0.0 --merge a.json b.json --generate-only
{ in_out "Mode: MERGE" && [ "$RC" -eq 0 ] && { in_out "Analysis Complete" || in_out "Analysis finished"; }; } \
  && pass "--merge a.json b.json -> MERGE mode completes" || { fail "--merge -> MERGE mode"; show; }

d="$(new_proj merge_root)"
printf '%s' "$CDX" > "$d/a.json"
printf '%s' "$CDX" > "$d/b.json"
scan_in "$d" --project MergedR --version 1.0.0 --merge a.json b.json --merge-root a.json --generate-only
{ in_out "Mode: MERGE" && [ "$RC" -eq 0 ]; } \
  && pass "--merge-root naming one of the --merge inputs succeeds" || { fail "--merge-root valid input"; show; }

# --------------------------------------------------------
section "Inputs that are an earlier result in the result folder"
# --------------------------------------------------------
# Re-checking a generated SBOM with the same --project/--version writes to the
# folder it sits in, under its own name: this script and the container's
# stale-artifact cleanup (DOCKER_STUB_SWEEP) both remove that name.
MARK='{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","name":"earlier-run","version":"1.0.0"}},"components":[]}'
earlier_result() {  # <dir>: an earlier run's SBOM in <dir>/myserver_1.0.0/
  mkdir -p "$1/myserver_1.0.0"; printf '%s\n' "$MARK" > "$1/myserver_1.0.0/myserver_1.0.0_bom.json"
}
no_copy_left() { [ -z "$(find "$1" -name '.bomlens-input.*' -print 2>/dev/null)" ]; }
d="$(new_proj reanalyze)"; earlier_result "$d"; seen="$WORK/seen.reanalyze"
DOCKER_STUB_SWEEP=1 DOCKER_STUB_INPUT_SEEN="$seen" \
  scan_in "$d" --analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_out "Mode: ANALYZE" && grep -q earlier-run "$seen" 2>/dev/null \
  && grep -q '"stub"' "$d/myserver_1.0.0/myserver_1.0.0_bom.json" && ! in_log "$(host_form "$d")/myserver_1.0.0:/input:ro" \
  && no_copy_left "$d"; } \
  && pass "--analyze of the earlier SBOM at the same path reads it and writes the new one in its place" \
  || { fail "--analyze of the earlier SBOM at the same path" "rc=$RC"; show; }

d="$(new_proj reanalyze_fail)"; earlier_result "$d"
DOCKER_STUB_SWEEP=1 DOCKER_STUB_NOWRITE=1 \
  scan_in "$d" --analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0 --generate-only
{ [ "$RC" -ne 0 ] && grep -q earlier-run "$d/myserver_1.0.0/myserver_1.0.0_bom.json" 2>/dev/null \
  && in_out "Put back" && no_copy_left "$d"; } \
  && pass "a failed --analyze run puts the earlier SBOM it read back" \
  || { fail "a failed --analyze run lost the earlier SBOM" "rc=$RC"; show; }

# Another spelling of the same file: a relative path from another folder with
# -o, and a symlink elsewhere that points at it.
d="$(new_proj reanalyze_rel)"; earlier_result "$d"; mkdir -p "$d/sub"; seen="$WORK/seen.reanalyze_rel"
DOCKER_STUB_SWEEP=1 DOCKER_STUB_INPUT_SEEN="$seen" \
  scan_in "$d/sub" --analyze ../myserver_1.0.0/./myserver_1.0.0_bom.json -o .. --project myserver --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && grep -q earlier-run "$seen" 2>/dev/null && no_copy_left "$d"; } \
  && pass "a relative path with -o to the same file is read from a copy" \
  || { fail "a relative path with -o to the same file" "rc=$RC"; show; }
d="$(new_proj reanalyze_link)"; earlier_result "$d"; seen="$WORK/seen.reanalyze_link"
if ln -s "$d/myserver_1.0.0/myserver_1.0.0_bom.json" "$d/link.json" 2>/dev/null && [ -L "$d/link.json" ]; then
  DOCKER_STUB_SWEEP=1 DOCKER_STUB_NOWRITE=1 DOCKER_STUB_INPUT_SEEN="$seen" \
    scan_in "$d" --analyze link.json --project myserver --version 1.0.0 --generate-only
  { [ "$RC" -ne 0 ] && grep -q earlier-run "$seen" 2>/dev/null \
    && grep -q earlier-run "$d/myserver_1.0.0/myserver_1.0.0_bom.json" 2>/dev/null && no_copy_left "$d"; } \
    && pass "a symlink to the earlier SBOM is read from a copy, and the file is put back after a failed run" \
    || { fail "a symlink to the earlier SBOM" "rc=$RC"; show; }
else
  skip "symlinks are not available here"
fi

# An input anywhere else is read where it is.
d="$(new_proj reanalyze_elsewhere)"; printf '%s\n' "$MARK" > "$d/supplier.json"
DOCKER_STUB_SWEEP=1 scan_in "$d" --analyze supplier.json --project myserver --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_log "$(host_form "$d"):/input:ro" && ! in_out "reading a copy" && grep -q earlier-run "$d/supplier.json"; } \
  && pass "an --analyze input outside the result folder is read in place" \
  || { fail "an --analyze input outside the result folder" "rc=$RC"; show; }

# A VEX the web UI exported beside the SBOM, which the scan does not write again.
d="$(new_proj reanalyze_vex)"; earlier_result "$d"; seen="$WORK/seen.reanalyze_vex"
printf '%s\n' "$MARK" > "$d/supplier.json"
printf '{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"CVE-0000-0001"}]}\n' > "$d/myserver_1.0.0/myserver_1.0.0_vex.cdx.json"
DOCKER_STUB_SWEEP=1 DOCKER_STUB_INPUT_SEEN="$seen" \
  scan_in "$d" --analyze supplier.json --vex myserver_1.0.0/myserver_1.0.0_vex.cdx.json --project myserver --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && grep -q CVE-0000-0001 "$seen.vex" 2>/dev/null \
  && grep -q CVE-0000-0001 "$d/myserver_1.0.0/myserver_1.0.0_vex.cdx.json" 2>/dev/null && no_copy_left "$d" \
  && in_out "the earlier file this run read" && in_out "It is not a result of this run"; } \
  && pass "a --vex file in the result folder is read, put back after the run, and the log says it is the earlier file" \
  || { fail "a --vex file in the result folder" "rc=$RC"; show; }

# A declaration filled in where the template was written: the container
# neither sweeps nor writes over it, and the run reads it from a copy.
d="$(new_proj redeclare)"; mkdir -p "$d/decl_1"; seen="$WORK/seen.redeclare"
printf '{"model":{"name":"filled"}}\n' > "$d/decl_1/decl_1_ai-declaration.template.json"
DOCKER_STUB_SWEEP=1 DOCKER_STUB_EMPTY_DECLARATION=1 DOCKER_STUB_INPUT_SEEN="$seen" HF_TOKEN='' HUGGING_FACE_HUB_TOKEN='' \
  scan_in "$d" --project decl --version 1 --generate-only --ai-declare decl_1/decl_1_ai-declaration.template.json
{ [ "$RC" -eq 0 ] && grep -q filled "$seen.declare" 2>/dev/null \
  && grep -q filled "$d/decl_1/decl_1_ai-declaration.template.json" 2>/dev/null && ! in_out "Put back" && no_copy_left "$d"; } \
  && pass "a filled-in declaration template is read and stays as written" \
  || { fail "a filled-in declaration template" "rc=$RC"; show; }

# --merge with the earlier SBOM as one input and as the root.
d="$(new_proj remerge)"; earlier_result "$d"; printf '%s' "$CDX" > "$d/b.json"
DOCKER_STUB_SWEEP=1 DOCKER_STUB_ARGV_DUMP=1 \
  scan_in "$d" --project myserver --version 1.0.0 --merge myserver_1.0.0/myserver_1.0.0_bom.json b.json \
    --merge-root myserver_1.0.0/myserver_1.0.0_bom.json --generate-only
{ [ "$RC" -eq 0 ] && in_out "Mode: MERGE" && in_log "MERGE_ROOT_FROM=/merge-in-0/myserver_1.0.0_bom.json" && no_copy_left "$d"; } \
  && pass "--merge of the earlier SBOM at the same path, also as --merge-root, runs" \
  || { fail "--merge of the earlier SBOM at the same path" "rc=$RC"; show; }

# The run wrote over the input and then failed: the earlier file is put back
# and what the run wrote is kept aside under a name no scan reads.
d="$(new_proj reanalyze_partial)"; earlier_result "$d"
DOCKER_STUB_SWEEP=1 DOCKER_STUB_RUN_EXIT=1 DOCKER_STUB_MANIFEST=1 \
  scan_in "$d" --analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0 --generate-only
{ [ "$RC" -ne 0 ] && grep -q earlier-run "$d/myserver_1.0.0/myserver_1.0.0_bom.json" 2>/dev/null \
  && grep -q '"stub"' "$d/myserver_1.0.0/myserver_1.0.0_bom.json.incomplete" 2>/dev/null \
  && in_out "This run did not finish" && in_out "myserver_1.0.0_bom.json.incomplete" && no_copy_left "$d" \
  && { ! command -v jq >/dev/null 2>&1 \
       || { [ "$(jq -c '[.outputs[].path]' "$d/myserver_1.0.0/bomlens-result.json" 2>/dev/null)" = '["myserver_1.0.0_bom.json.incomplete"]' ] \
            && { is_windows_bash || [ "$(ls -l "$d/myserver_1.0.0/bomlens-result.json" | cut -c1-10)" = "-rw-r-----" ]; }; }; }; } \
  && pass "a run that failed after writing over the input puts the earlier SBOM back and keeps its own as _bom.json.incomplete" \
  || { fail "a run that failed after writing over the input" "rc=$RC"; show; }
# The next run removes it, as it removes the other results of an earlier run.
DOCKER_STUB_SWEEP=1 \
  scan_in "$d" --analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && [ ! -e "$d/myserver_1.0.0/myserver_1.0.0_bom.json.incomplete" ] \
  && grep -q '"stub"' "$d/myserver_1.0.0/myserver_1.0.0_bom.json"; } \
  && pass "the next run removes the _bom.json.incomplete an earlier run left" \
  || { fail "the next run left _bom.json.incomplete" "rc=$RC"; show; }
# A result manifest an earlier run left (this run's container wrote none) is not changed.
d="$(new_proj reanalyze_oldmanifest)"; earlier_result "$d"
printf '{"outputs":[{"path":"myserver_1.0.0_bom.json"}]}\n' > "$d/myserver_1.0.0/bomlens-result.json"
cp "$d/myserver_1.0.0/bomlens-result.json" "$WORK/oldmanifest.json"
touch -t 200001010000 "$d/myserver_1.0.0/bomlens-result.json"
DOCKER_STUB_SWEEP=1 DOCKER_STUB_RUN_EXIT=1 \
  scan_in "$d" --analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0 --generate-only
{ [ "$RC" -ne 0 ] && [ -f "$d/myserver_1.0.0/myserver_1.0.0_bom.json.incomplete" ] \
  && cmp -s "$WORK/oldmanifest.json" "$d/myserver_1.0.0/bomlens-result.json"; } \
  && pass "a result manifest an earlier run left is not rewritten" \
  || { fail "an earlier run's result manifest was rewritten" "rc=$RC"; show; }

# A symlink in the result folder under the SBOM's name: the file it points to
# is never touched, and the link is back after a failed run.
d="$(new_proj reanalyze_inlink)"; mkdir -p "$d/myserver_1.0.0"; printf '%s\n' "$MARK" > "$d/supplier.json"
if ln -s ../supplier.json "$d/myserver_1.0.0/myserver_1.0.0_bom.json" 2>/dev/null && [ -L "$d/myserver_1.0.0/myserver_1.0.0_bom.json" ]; then
  seen="$WORK/seen.reanalyze_inlink"
  DOCKER_STUB_SWEEP=1 DOCKER_STUB_NOWRITE=1 DOCKER_STUB_INPUT_SEEN="$seen" \
    scan_in "$d" --analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0 --generate-only
  { [ "$RC" -ne 0 ] && grep -q earlier-run "$seen" 2>/dev/null && [ -L "$d/myserver_1.0.0/myserver_1.0.0_bom.json" ] \
    && [ "$(readlink "$d/myserver_1.0.0/myserver_1.0.0_bom.json")" = ../supplier.json ] \
    && grep -q earlier-run "$d/supplier.json" && no_copy_left "$d"; } \
    && pass "a symlink in the result folder is read through, and put back as a link after a failed run" \
    || { fail "a symlink in the result folder" "rc=$RC"; show; }
  DOCKER_STUB_SWEEP=1 scan_in "$d" --analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0 --generate-only
  { [ "$RC" -eq 0 ] && [ ! -L "$d/myserver_1.0.0/myserver_1.0.0_bom.json" ] \
    && grep -q '"stub"' "$d/myserver_1.0.0/myserver_1.0.0_bom.json" && grep -q earlier-run "$d/supplier.json"; } \
    && pass "after a run that finished, the new SBOM takes the link's place and the file it pointed to is unchanged" \
    || { fail "a symlink in the result folder, finished run" "rc=$RC"; show; }
else
  skip "symlinks are not available here"
fi

# A copy that cannot be made stops the run before anything is removed.
d="$(new_proj reanalyze_nocopy)"; earlier_result "$d"
chmod 000 "$d/myserver_1.0.0/myserver_1.0.0_bom.json"
if ! cat "$d/myserver_1.0.0/myserver_1.0.0_bom.json" >/dev/null 2>&1; then
  scan_in "$d" --analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0 --generate-only
  chmod 644 "$d/myserver_1.0.0/myserver_1.0.0_bom.json"
  { [ "$RC" -ne 0 ] && in_out "Cannot copy" && in_out "Nothing was removed" \
    && grep -q earlier-run "$d/myserver_1.0.0/myserver_1.0.0_bom.json" && ! in_log "MODE=ANALYZE" && no_copy_left "$d"; } \
    && pass "an input that cannot be copied stops the run with the reason, and stays where it is" \
    || { fail "an input that cannot be copied" "rc=$RC"; show; }
else
  chmod 644 "$d/myserver_1.0.0/myserver_1.0.0_bom.json"
  skip "an unreadable file cannot be made here (running as root, or no permissions)"
fi

# --merge refuses a name with .. as given, even when it is read from a copy.
d="$(new_proj remerge_dots)"; earlier_result "$d"; printf '%s' "$CDX" > "$d/b.json"; mkdir -p "$d/sub"
scan_in "$d" --project myserver --version 1.0.0 --merge sub/../myserver_1.0.0/myserver_1.0.0_bom.json b.json --generate-only
{ [ "$RC" -ne 0 ] && in_out "not a CycloneDX SBOM (or unsafe path): sub/../myserver_1.0.0/myserver_1.0.0_bom.json" \
  && grep -q earlier-run "$d/myserver_1.0.0/myserver_1.0.0_bom.json" && no_copy_left "$d"; } \
  && pass "--merge checks and names the input as given, and the input is back after the refusal" \
  || { fail "--merge with .. in the name given" "rc=$RC"; show; }

# --model-sbom with an SBOM of the same name, from a source scan.
d="$(new_proj remodel)"; earlier_result "$d"; printf '{"name":"x","version":"1.0.0"}\n' > "$d/package.json"; seen="$WORK/seen.remodel"
DOCKER_STUB_SWEEP=1 DOCKER_STUB_INPUT_SEEN="$seen" \
  scan_in "$d" --project myserver --version 1.0.0 --target . --generate-only --model-sbom myserver_1.0.0/myserver_1.0.0_bom.json
{ [ "$RC" -eq 0 ] && grep -q earlier-run "$seen.model" 2>/dev/null && no_copy_left "$d"; } \
  && pass "--model-sbom with the earlier SBOM at the same path is read from a copy" \
  || { fail "--model-sbom with the earlier SBOM at the same path" "rc=$RC"; show; }

# Ctrl+C, and a run killed outright: the input is back at once, or on the next
# run of the same --project/--version.
signal_scan() {  # <signal> <dir> args...: started with job control, stopped once the container runs
  local sig="$1" dir="$2"; shift 2
  N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
  rm -f "$LOG.running" "$LOG.stopped"
  set -m
  ( cd "$dir" && DOCKER_STUB_HANG="MODE=ANALYZE" DOCKER_STUB_LOG="$LOG" exec bash "$SCAN" "$@" ) > "$OUT" 2>&1 &
  local pid=$!
  set +m
  # Wait for the stage's container to be running before sending the signal.
  # A slow runner can take well over ten seconds to get there.
  for _i in $(seq 1 600); do [ -f "$LOG.running" ] && break; sleep 0.1; done
  [ -f "$LOG.running" ] || echo "  note: the stubbed container never started within 60s (run $N)" >&2
  if [ "$sig" = KILL ]; then kill -KILL "$pid" 2>/dev/null; kill -KILL -- "-$pid" 2>/dev/null; else kill -"$sig" -- "-$pid" 2>/dev/null; fi
  wait "$pid" 2>/dev/null; RC=$?
}
d="$(new_proj reanalyze_int)"; earlier_result "$d"
signal_scan INT "$d" --analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0 --generate-only
{ [ "$RC" = 130 ] && grep -q earlier-run "$d/myserver_1.0.0/myserver_1.0.0_bom.json" 2>/dev/null && no_copy_left "$d"; } \
  && pass "Ctrl+C during the run puts the earlier SBOM back" \
  || { fail "Ctrl+C during the run" "rc=$RC"; show; }
d="$(new_proj reanalyze_kill)"; earlier_result "$d"
signal_scan KILL "$d" --analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0 --generate-only
if [ ! -e "$d/myserver_1.0.0/myserver_1.0.0_bom.json" ] && ! no_copy_left "$d"; then
  printf '%s\n' "$MARK" > "$d/supplier.json"
  scan_in "$d" --analyze supplier.json --project myserver --version 1.0.0 --generate-only
  { [ "$RC" -eq 0 ] && in_out "that was stopped before it could" && no_copy_left "$d" \
    && [ -f "$d/myserver_1.0.0/myserver_1.0.0_bom.json" ]; } \
    && pass "a run killed outright leaves its copy, and the next run of the same name puts it back first" \
    || { fail "the next run after a killed one" "rc=$RC"; show; }
else
  fail "a killed run did not leave the state this case needs" "rc=$RC $(ls -A "$d/myserver_1.0.0" 2>&1 | tr '\n' ' ')"; show
fi
# A leftover whose original has changed since stays, with a warning.
d="$(new_proj reanalyze_leftover)"; earlier_result "$d"
lo="$d/myserver_1.0.0/.bomlens-input.myserver_1.0.0.abc123/0"; mkdir -p "$lo/data"
printf 'myserver_1.0.0' > "${lo%/0}/run"
printf '{"older":true}\n' > "$lo/data/myserver_1.0.0_bom.json"
printf '%s' "$d/myserver_1.0.0/myserver_1.0.0_bom.json" > "$lo/r0.path"; printf 'file' > "$lo/r0.kind"; : > "$lo/r0.link"
printf '%s\n' "$MARK" > "$d/supplier.json"
scan_in "$d" --analyze supplier.json --project myserver --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && in_out "which has changed since" && [ -f "$lo/data/myserver_1.0.0_bom.json" ]; } \
  && pass "a leftover copy whose original has changed since is kept, with a warning" \
  || { fail "a leftover copy whose original has changed" "rc=$RC"; show; }
# In a flat output folder shared by several versions, only this name's own
# folders are taken: not another version's (p_1.0 against p_1.0.1), not one
# whose record names another run, and no record that points outside this
# run's own result names.
d="$(new_proj reanalyze_flat)"; printf '%s\n' "$MARK" > "$d/supplier.json"
leftover() {  # <dir name> <run record> <original path>
  local lo="$d/$1/0"; mkdir -p "$lo/data"; printf '%s' "$2" > "$d/$1/run"
  printf '%s\n' "$MARK" > "$lo/data/$(basename "$3")"
  printf '%s' "$3" > "$lo/r0.path"; printf 'file' > "$lo/r0.kind"; : > "$lo/r0.link"
}
leftover .bomlens-input.myserver_1.0.0.1.Ab3dEf myserver_1.0.0.1 "$d/myserver_1.0.0.1_bom.json"
leftover .bomlens-input.myserver_1.0.0.Zz9Yy8 someone_else "$d/myserver_1.0.0_bom.json"
leftover .bomlens-input.myserver_1.0.0.Qq1Ww2 myserver_1.0.0 "$d/supplier-copy.json"
SBOM_OUTPUT_FLAT=1 scan_in "$d" --analyze supplier.json --project myserver --version 1.0.0 --generate-only
{ [ "$RC" -eq 0 ] && [ -d "$d/.bomlens-input.myserver_1.0.0.1.Ab3dEf/0" ] && [ ! -e "$d/myserver_1.0.0.1_bom.json" ] \
  && [ -d "$d/.bomlens-input.myserver_1.0.0.Zz9Yy8/0" ] \
  && [ -d "$d/.bomlens-input.myserver_1.0.0.Qq1Ww2/0" ] && [ ! -e "$d/supplier-copy.json" ] \
  && in_out "which is not a result of myserver 1.0.0 in this folder"; } \
  && pass "a leftover of another version, another run or another path is left alone" \
  || { fail "leftovers of others in a flat output folder" "rc=$RC $(ls -A "$d" | tr '\n' ' ')"; show; }

# --------------------------------------------------------
section "Model diff mode (--diff)"
# --------------------------------------------------------
d="$(new_proj diff)"
printf '%s' "$CDX" > "$d/old.json"
printf '%s' "$CDX" > "$d/new.json"

scan_in "$d" --diff old.json
{ [ "$RC" -ne 0 ] && in_out "requires two files"; } \
  && pass "--diff with only one file is rejected" || { fail "--diff one file"; show; }

scan_in "$d" --diff missing.json new.json
{ [ "$RC" -ne 0 ] && in_out "old SBOM not found"; } \
  && pass "--diff rejects a missing old file" || { fail "--diff missing old file"; show; }

scan_in "$d" --diff old.json missing.json
{ [ "$RC" -ne 0 ] && in_out "new SBOM not found"; } \
  && pass "--diff rejects a missing new file" || { fail "--diff missing new file"; show; }

# No --project/--version at all: --diff only reads two files and writes a report.
scan_in "$d" --diff old.json new.json
{ [ "$RC" -eq 0 ] && in_log "MODE=DIFF" && [ -f "$d/new_model-diff.json" ]; } \
  && pass "--diff old.json new.json -> DIFF mode writes a report with no --project/--version" \
  || { fail "--diff -> DIFF mode"; show; }

# --------------------------------------------------------
section "Yocto build directory detection"
# --------------------------------------------------------
d="$(new_proj yocto)"; mkdir -p "$d/conf" "$d/tmp/deploy/images/qemux86-64"
: > "$d/conf/bblayers.conf"
printf '{"spdxVersion":"SPDX-3.0","creationInfo":{"createdBy":["bitbake"]}}' \
  > "$d/tmp/deploy/images/qemux86-64/core-image-minimal.rootfs.spdx.json"
scan_in "$d" --project Yocto --version 1.0.0 --target "$d" --generate-only
{ in_out "Yocto build directory" && in_out "Mode: ANALYZE" \
    && in_out "Image SBOM:" && [ "$RC" -eq 0 ]; } \
  && pass "Yocto build dir (bblayers.conf + image SPDX) -> ANALYZE mode" \
  || { fail "Yocto build dir -> ANALYZE mode"; show; }
scan_in "$d" --project Yocto --version 1.0.0 --target "$d" --generate-only --purl pkg:generic/Yocto@1.0.0
{ [ "$RC" -ne 0 ] && in_out "do not apply to a Yocto build directory" && ! grep -q "^docker run" "$LOG"; } \
  && pass "--purl is refused for a Yocto build directory" || { fail "--purl accepted for a Yocto build directory" "rc=$RC"; show; }

d="$(new_proj yocto_empty)"; mkdir -p "$d/conf"
: > "$d/conf/bblayers.conf"
scan_in "$d" --project YoctoEmpty --version 1 --target "$d" --generate-only
{ [ "$RC" -ne 0 ] && in_out "neither an SPDX SBOM" && in_out "image package manifest to read"; } \
  && pass "Yocto build dir with no SPDX/manifest fails with guidance" \
  || { fail "Yocto build dir with no SPDX/manifest"; show; }

# --------------------------------------------------------
section "Formats that need unpacking (installer / app package)"
# --------------------------------------------------------
if command -v zip >/dev/null 2>&1 && command -v file >/dev/null 2>&1; then
  d="$(new_proj apk)"; printf 'x' > "$d/classes.dex"
  ( cd "$d" && zip -q app.apk classes.dex ) >/dev/null 2>&1
  scan_in "$d" --project Apk --version 1 --target app.apk --generate-only
  { in_out "app package" && in_out "unpacking it to read what is inside" \
      && in_out "Mode: FIRMWARE" && in_log "bomlens-firmware"; } \
    && pass "--target *.apk (zip w/ firmware image available) -> FIRMWARE mode (unpacked)" \
    || { fail "--target *.apk -> FIRMWARE (unpacking)"; show; }
else
  skip "unpacking-required format detection (zip/file unavailable)"
fi

# --------------------------------------------------------
section "Container image archive (docker save tar)"
# --------------------------------------------------------
if command -v tar >/dev/null 2>&1; then
  d="$(new_proj cimg)"; mkdir -p "$d/blobs/sha256"
  printf '[{"Config":"cfg"}]' > "$d/manifest.json"
  printf 'layer' > "$d/blobs/sha256/abc123"
  ( cd "$d" && tar -cf image.tar manifest.json blobs ) >/dev/null 2>&1
  scan_in "$d" --project Cimg --version 1 --target image.tar --generate-only
  { in_out "Container image archive detected" && in_out "Mode: IMAGE"; } \
    && pass "--target <docker save tar> is recognized and not auto-extracted as source" \
    || { fail "docker-save tar container-archive detection"; show; }
else
  skip "container image archive detection (tar unavailable)"
fi

# --------------------------------------------------------
section "Pass-through flags reach the container"
# --------------------------------------------------------
d="$(new_proj passthrough)"; printf 'ELFish\n' > "$d/app.out"
scan_in "$d" --project PT --version 1 --target app.out --generate-only \
  --license Apache-2.0 --sbom-author "ACME Corp" --supplier "ACME Corp <https://acme.example>" --identify-vendored --deep-cve \
  --trusca proj-123
{ in_log "PROJECT_LICENSE=Apache-2.0" && in_log "SBOM_AUTHOR=ACME Corp" && in_log "PRODUCT_SUPPLIER=ACME Corp <https://acme.example>" \
    && in_log "IDENTIFY_VENDORED=true" && in_log "UPLOAD_TARGET=trusca" \
    && in_log "TRUSCA_PROJECT_ID=proj-123" && in_log "bomlens-deep-cve"; } \
  && pass "--license/--sbom-author/--supplier/--identify-vendored/--trusca/--deep-cve reach the container" \
  || { fail "pass-through flags reach the container"; show; }

# --purl, --first-party and --first-party-hash: checked before a container runs, passed on as values.
d="$(new_proj rootpurl)"; printf 'ELFish\n' > "$d/app.out"; printf 'delivered file\n' > "$WORK/delivered.bin"; ln -sf "$WORK/delivered.bin" "$WORK/delivered.lnk"
if command -v sha512sum >/dev/null 2>&1; then
  want512="$(sha512sum "$WORK/delivered.bin" | awk '{print $1}')"
  scan_in "$d" --project PT --version 1.2.0 --target app.out --generate-only --purl 'pkg:generic/PT@1.2.0' \
    --supplier "ACME Corp <https://acme.example>" --first-party-hash "$WORK/delivered.bin"
  { [ "$RC" -eq 0 ] && in_log "PROJECT_PURL=pkg:generic/PT@1.2.0" && in_log "PROJECT_FIRST_PARTY=true" && in_log "PROJECT_FIRST_PARTY_SHA512=$want512"; } \
    && pass "--purl, --first-party-hash (SHA-512 computed here) reach the container" \
    || { fail "--purl/--first-party-hash not passed on" "rc=$RC"; show; }
  if [ -L "$WORK/delivered.lnk" ]; then
    scan_in "$d" --project PT --version 1.2.0 --target app.out --generate-only --first-party-hash "$WORK/delivered.lnk"
    { [ "$RC" -ne 0 ] && in_out "[ERROR] --first-party-hash needs a regular file" && ! grep -q "^docker run" "$LOG"; } \
      && pass "--first-party-hash refuses a link before any container runs" || { fail "link accepted by --first-party-hash" "rc=$RC"; show; }
  else
    skip "--first-party-hash refuses a link (ln -s did not make a real symlink here)"
  fi
fi
for bad in "not-a-purl|is not a valid package URL" "pkg:generic/PT@2.0.0|has version '2.0.0' but --version is '1.2.0'"; do
  scan_in "$d" --project PT --version 1.2.0 --target app.out --generate-only --purl "${bad%%|*}"
  { [ "$RC" -ne 0 ] && in_out "${bad#*|}" && ! grep -q "^docker run" "$LOG"; } \
    && pass "--purl ${bad%%|*} is refused before any container runs" || { fail "bad --purl ${bad%%|*} not refused" "rc=$RC"; show; }
done
scan_in "$d" --project PT --version 1.2.0 --target app.out --generate-only --first-party
{ [ "$RC" -eq 0 ] && in_out "[WARN] --first-party without --supplier" && in_out "[WARN] --first-party without --first-party-hash"; } \
  && pass "--first-party alone warns what the exemption still needs" || { fail "--first-party warnings" "rc=$RC"; show; }

# A Windows-style name (backslashes) is read on stdin, so no "\" lands in front of the hash.
printf 'delivered\n' > "$WORK"'/C:\build\app.exe' 2>/dev/null || true
d="$(new_proj rootbs)"; printf 'ELFish\n' > "$d/app.out"
if [ ! -f "$WORK"'/C:\build\app.exe' ]; then
  skip "--first-party-hash with a backslash in the file name (such a name cannot be made here)"
elif command -v sha512sum >/dev/null 2>&1; then
  want512="$(sha512sum < "$WORK"'/C:\build\app.exe' | awk '{print $1}')"
  scan_in "$d" --project PT --version 1 --target app.out --generate-only --first-party-hash "$WORK"'/C:\build\app.exe'
  { [ "$RC" -eq 0 ] && in_log "PROJECT_FIRST_PARTY_SHA512=$want512"; } \
    && pass "--first-party-hash reads a file whose name has backslashes" || { fail "--first-party-hash with a backslash name" "rc=$RC"; show; }
fi
# On Windows the same file given as C:\... (what cmd passes through bomlens.bat) is read.
if command -v cygpath >/dev/null 2>&1 && command -v sha512sum >/dev/null 2>&1; then
  want512="$(sha512sum < "$WORK/delivered.bin" | awk '{print $1}')"
  scan_in "$d" --project PT --version 1 --target app.out --generate-only --first-party-hash "$(cygpath -w "$WORK/delivered.bin")"
  { [ "$RC" -eq 0 ] && in_log "PROJECT_FIRST_PARTY_SHA512=$want512"; } \
    && pass "--first-party-hash reads a Windows path (C:\\...)" || { fail "--first-party-hash with a Windows path" "rc=$RC"; show; }
else
  skip "--first-party-hash with a Windows path (no cygpath here)"
fi
# Where the root is not stamped, the options are refused; a control character in --purl is too.
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "$WORK/rootopt-a.json"; cp "$WORK/rootopt-a.json" "$WORK/rootopt-b.json"
printf 'x' > "$d/w.gguf"; printf '{}\n' > "$d/decl.json"
for refusal in "--analyze $WORK/rootopt-a.json|--analyze or --merge" "--merge $WORK/rootopt-a.json $WORK/rootopt-b.json|--analyze or --merge" \
               "--model owner/repo|AIBOM mode" "--model-file w.gguf|MODELFILE mode" \
               "--model https://huggingface.co/datasets/allenai/tulu-3-sft-mixture/tree/main|DATASET mode" \
               "--model owner/repo --ai-declare decl.json|AIBOM mode"; do
  scan_in "$d" --project PT --version 1 --first-party ${refusal%%|*}
  { [ "$RC" -ne 0 ] && in_out "${refusal#*|}" && ! grep -q "^docker run" "$LOG"; } \
    && pass "--first-party with ${refusal%%|*} is refused before any container runs" || { fail "--first-party with ${refusal%%|*} not refused" "rc=$RC"; show; }
done
scan_in "$d" --project PT --version 1 --target app.out --generate-only --purl "$(printf 'pkg:generic/PT@1\nx')"
{ [ "$RC" -ne 0 ] && in_out "control character" && ! grep -q "^docker run" "$LOG"; } \
  && pass "--purl with a line break is refused" || { fail "--purl with a line break accepted" "rc=$RC"; show; }

d="$(new_proj reach-bin)"; printf 'ELFish\n' > "$d/app.out"
scan_in "$d" --project RB --version 1 --target app.out --generate-only --reachability
{ in_log "REACHABILITY=true" && in_log "GENERATE_SECURITY=true"; } \
  && pass "--reachability on an executable reaches the container and turns the security report on" \
  || { fail "--reachability on an executable"; show; }
# A Go source scan hands stage 1 govulncheck in a folder of its own, mounted
# read-only apart from the run folder, with a nonce stage 2 is given too; the
# folder is gone when the scan ends.
d="$(new_proj reach-src)"; printf 'module x\n\ngo 1.21\n' > "$d/go.mod"
_rs_state="$WORK/reach-state"; mkdir -p "$_rs_state"
XDG_STATE_HOME="$_rs_state" scan_in "$d" --project RS --version 1 --generate-only --reachability
_rs_nonce="$(sed -n 's/.*BOMLENS_REACHABILITY_NONCE=\([0-9a-zA-Z]*\).*/\1/p' "$LOG" | head -1)"
{ in_log ":/bomlens-tools:ro" && in_log "BOMLENS_GOVULNCHECK=/bomlens-tools/govulncheck" \
  && [ -n "$_rs_nonce" ] && in_log "REACHABILITY_NONCE=$_rs_nonce " && ! in_log "/out/.bomlens-govulncheck" \
  && [ -z "$(ls -A "$_rs_state/bomlens/tools" 2>/dev/null)" ] && [ -z "$(find "$d" -name '*govulncheck*' -print)" ]; } \
  && pass "--reachability on Go source mounts govulncheck from its own folder, passes one nonce to both stages, and removes the folder" \
  || { fail "--reachability on Go source"; show; sed 's/^/        /' "$LOG" | grep -i reach; }
d="$(new_proj reach-rootfs)"; mkdir -p "$d/rfs/etc" "$d/rfs/usr" "$d/rfs/bin"
scan_in "$d" --project RR --version 1 --target rfs --generate-only --reachability
{ in_out "--reachability applies to a Go source tree or a Go executable" && in_log "REACHABILITY=false"; } \
  && pass "--reachability on a root filesystem is refused with a warning and not passed on" \
  || { fail "--reachability on a root filesystem"; show; }

# --------------------------------------------------------
section "Opt-in images follow SBOM_SCANNER_IMAGE"
# --------------------------------------------------------
# Each run sets the opt-in variables empty (the same as unset to bomlens.sh),
# so a runner's own SBOM_*_IMAGE does not change what is checked.
optin_scan() {
  SBOM_FIRMWARE_IMAGE="${OPT_FW:-}" SBOM_AIBOM_IMAGE="" SBOM_DEEP_CVE_IMAGE="${OPT_DC:-}" \
    SBOM_DEEP_LICENSE_IMAGE="${OPT_DL:-}" SBOM_SCANNER_IMAGE="$1" scan_in "${@:2}"
}
d="$(new_proj optin_dl)"; printf '{"name":"x","version":"1.0.0"}\n' > "$d/package.json"
optin_scan ghcr.io/sktelecom/bomlens:1.13.2 "$d" --project OD --version 1 --target . --generate-only --deep-license
in_log "ghcr.io/sktelecom/bomlens-deep-license:1.13.2" \
  && pass "--deep-license runs on bomlens-deep-license with the scanner image's tag" \
  || { fail "--deep-license does not follow SBOM_SCANNER_IMAGE's tag" "rc=$RC"; show; }
optin_scan "" "$d" --project OD --version 1 --target . --generate-only --deep-license
in_log "ghcr.io/sktelecom/bomlens-deep-license:latest" \
  && pass "--deep-license with no SBOM_SCANNER_IMAGE keeps bomlens-deep-license:latest" \
  || { fail "--deep-license default image changed" "rc=$RC"; show; }
OPT_DL=registry.example/team/dl:9 optin_scan ghcr.io/sktelecom/bomlens:1.13.2 "$d" --project OD --version 1 --target . --generate-only --deep-license
{ in_log "registry.example/team/dl:9" && ! in_log "bomlens-deep-license"; } \
  && pass "SBOM_DEEP_LICENSE_IMAGE still wins over the derived image" \
  || { fail "SBOM_DEEP_LICENSE_IMAGE override lost" "rc=$RC"; show; }
optin_scan sbom-scanner:local "$d" --project OD --version 1 --target . --generate-only --deep-license
{ ! in_log "bomlens-deep-license" && in_out "has no registry path"; } \
  && pass "a short local name (docker/README.md's sbom-scanner:local) keeps the scanner image for --deep-license" \
  || { fail "a short local SBOM_SCANNER_IMAGE with --deep-license" "rc=$RC"; show; }
optin_scan registry.example/team/scanner:2.0 "$d" --project OD --version 1 --target . --generate-only --deep-license
{ ! in_log "bomlens-deep-license" && in_out "is not a BomLens image name" && in_out "SBOM_DEEP_LICENSE_IMAGE"; } \
  && pass "another image name keeps the scanner image for --deep-license and says so in one line" \
  || { fail "a non-BomLens SBOM_SCANNER_IMAGE with --deep-license" "rc=$RC"; show; }

d="$(new_proj optin_fw)"; printf 'FW\n' > "$d/router.bin"
optin_scan ghcr.io/sktelecom/sbom-scanner:1.13.3 "$d" --project OF --version 1 --target router.bin --generate-only
{ in_out "Mode: FIRMWARE" && in_log "ghcr.io/sktelecom/bomlens-firmware:1.13.3"; } \
  && pass "the firmware image follows a legacy-alias scanner image's path and tag" \
  || { fail "firmware image does not follow SBOM_SCANNER_IMAGE" "rc=$RC"; show; }
optin_scan ghcr.io/sktelecom/bomlens:1.13.1 "$d" --project OF --version 1 --target router.bin --generate-only
{ in_log "ghcr.io/sktelecom/bomlens-firmware:latest" && in_out "version before 1.13.2"; } \
  && pass "a scanner image tagged before 1.13.2 keeps the firmware image's earlier default, with a note" \
  || { fail "a scanner image before 1.13.2 and the firmware image" "rc=$RC"; show; }
optin_scan "ghcr.io/sktelecom/bomlens@sha256:$(printf '%064d' 0)" "$d" --project OF --version 1 --target router.bin --generate-only
{ in_log "ghcr.io/sktelecom/bomlens-firmware:latest" && in_out "pinned by digest with no tag" && in_out "SBOM_FIRMWARE_IMAGE"; } \
  && pass "a digest-only scanner image gives the firmware image :latest, with a note" \
  || { fail "digest-only SBOM_SCANNER_IMAGE and the firmware image" "rc=$RC"; show; }

d="$(new_proj optin_cve)"; printf 'ELFish\n' > "$d/app.out"
optin_scan registry.example:5000/mirror/bomlens:1.13.2 "$d" --project OC --version 1 --target app.out --generate-only --deep-cve
in_log "registry.example:5000/mirror/bomlens-deep-cve:1.13.2" \
  && pass "--deep-cve follows a mirrored scanner image's path and tag" \
  || { fail "--deep-cve image does not follow SBOM_SCANNER_IMAGE" "rc=$RC"; show; }

# A source scan runs --deep-cve's grype in its post-processing stage, so that
# stage must run on the deep-cve image (the base image has no grype).
pp_line() { grep -F -- "MODE=POSTPROCESS" "$LOG" | grep -F -- "docker run"; }
d="$(new_proj optin_src_cve)"; printf '{"name":"x","version":"1.0.0"}\n' > "$d/package.json"
NVD_API_KEY=k optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens-deep-cve:latest$' && pp_line | grep -qF -- '-e DEEP_CVE=true' \
    && pp_line | grep -qF -- '-e NVD_API_KEY ' && pp_line | grep -qF 'BOMLENS_DEEP_CVE_FALLBACK= '; } \
  && pass "a source scan with --deep-cve post-processes on the deep-cve image, with NVD_API_KEY by name" \
  || { fail "source scan --deep-cve post-process image" "rc=$RC $(pp_line)"; show; }
DOCKER_STUB_MISSING_IMAGE=ghcr.io/sktelecom/bomlens-deep-cve:latest SBOM_PULL=never \
  optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve
{ [ "$RC" = 0 ] && pp_line | grep -qE ' ghcr.io/sktelecom/bomlens:latest$' \
    && pp_line | grep -qF 'BOMLENS_DEEP_CVE_FALLBACK=the grype image was not available: ghcr.io/sktelecom/bomlens-deep-cve:latest ' \
    && in_out "the grype image ghcr.io/sktelecom/bomlens-deep-cve:latest is not available" && ! in_log "docker pull"; } \
  && pass "with the deep-cve image unavailable, a source scan goes on with the base image and says so" \
  || { fail "source scan --deep-cve fallback" "rc=$RC $(pp_line)"; show; }
# Both options: the licence scan runs first, alone, in the deep-license image,
# and the post-processing stage on the deep-cve image takes its exit code.
dl_line() { grep -F -- "--entrypoint bash" "$LOG" | grep -F -- "deep-license.sh"; }
optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens-deep-cve:latest$' && pp_line | grep -qF -- '-e BOMLENS_DEEP_LICENSE_RC=0 ' \
    && pp_line | grep -qF -- '-e DEEP_LICENSE=true' \
    && dl_line | grep -qF -- 'ghcr.io/sktelecom/bomlens-deep-license:latest /usr/local/lib/sbom/deep-license.sh /src /host-output/SC_1_scancode.json' \
    && dl_line | grep -qF -- ':/src:ro' \
    && [ "$(grep -n -F -- 'deep-license.sh' "$LOG" | head -1 | cut -d: -f1)" -lt "$(grep -n -F -- 'MODE=POSTPROCESS' "$LOG" | head -1 | cut -d: -f1)" ]; } \
  && pass "--deep-cve with --deep-license runs the licence scan in the deep-license image first, then post-processes on the deep-cve image" \
  || { fail "source scan --deep-cve --deep-license" "rc=$RC $(dl_line) / $(pp_line)"; show; }
DOCKER_STUB_MISSING_IMAGE=ghcr.io/sktelecom/bomlens-deep-cve:latest SBOM_PULL=never \
  optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens-deep-license:latest$' && [ -z "$(dl_line)" ] \
    && pp_line | grep -qF 'BOMLENS_DEEP_CVE_FALLBACK=the grype image was not available: ghcr.io/sktelecom/bomlens-deep-cve:latest '; } \
  && pass "with the deep-cve image unavailable, --deep-license still gets the deep-license image, in one container" \
  || { fail "source scan --deep-cve fallback with --deep-license" "rc=$RC $(pp_line)"; show; }
DOCKER_STUB_MISSING_IMAGE=ghcr.io/sktelecom/bomlens-deep-license:latest SBOM_PULL=never \
  optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens-deep-cve:latest$' && [ -z "$(dl_line)" ] \
    && pp_line | grep -qF 'BOMLENS_DEEP_LICENSE_FALLBACK=ghcr.io/sktelecom/bomlens-deep-license:latest '; } \
  && pass "with the deep-license image unavailable, the deep-cve stage runs and records the licence scan as fallback" \
  || { fail "source scan --deep-license fallback with --deep-cve" "rc=$RC $(pp_line)"; show; }
# The scanner image is the deep-cve image itself: no swap, NVD_API_KEY still
# passed, and --deep-license must not move the stage off grype.
NVD_API_KEY=k optin_scan ghcr.io/sktelecom/bomlens-deep-cve:1.13.3 "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens-deep-cve:1.13.3$' && pp_line | grep -qF -- '-e NVD_API_KEY ' \
    && dl_line | grep -qF -- 'ghcr.io/sktelecom/bomlens-deep-license:1.13.3 '; } \
  && pass "a scanner image that is the deep-cve image keeps grype with --deep-license, and gets NVD_API_KEY" \
  || { fail "SBOM_SCANNER_IMAGE = deep-cve image" "rc=$RC $(dl_line) / $(pp_line)"; show; }
# A local build or a version before 1.13.2: no deep-cve image of that build is
# known, so the stage stays on it and the step is recorded as fallback.
optin_scan bomlens:dev "$d" --project SC --version 1 --target . --generate-only --deep-cve
{ [ "$RC" = 0 ] && pp_line | grep -qE ' bomlens:dev$' && ! in_log "bomlens-deep-cve" \
    && pp_line | grep -qF 'BOMLENS_DEEP_CVE_FALLBACK=SBOM_SCANNER_IMAGE (bomlens:dev) is a local build' \
    && [ "$(grep -c -- '--deep-cve' "$OUT")" = 1 ] && in_out "Set SBOM_DEEP_CVE_IMAGE"; } \
  && pass "a short local scanner name keeps post-processing on it, says so in one line, and hands the reason on" \
  || { fail "local SBOM_SCANNER_IMAGE with --deep-cve" "rc=$RC $(pp_line)"; show; }
optin_scan ghcr.io/sktelecom/bomlens:1.13.1 "$d" --project SC --version 1 --target . --generate-only --deep-cve
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens:1.13.1$' && ! in_log "bomlens-deep-cve" \
    && pp_line | grep -qF 'is a version before 1.13.2 and SBOM_DEEP_CVE_IMAGE is not set'; } \
  && pass "a scanner image before 1.13.2 keeps post-processing on it with the reason handed on" \
  || { fail "pinned old SBOM_SCANNER_IMAGE with --deep-cve" "rc=$RC $(pp_line)"; show; }
optin_scan registry.example/team/scanner:2.0 "$d" --project SC --version 1 --target . --generate-only --deep-cve
{ pp_line | grep -qE ' registry.example/team/scanner:2.0$' && ! in_log "bomlens-deep-cve" \
    && pp_line | grep -qF 'is not a BomLens image name and SBOM_DEEP_CVE_IMAGE is not set' \
    && [ "$(grep -c -- '--deep-cve' "$OUT")" = 1 ] && in_out "has no grype"; } \
  && pass "another scanner image name keeps post-processing on it, says so in one line, and hands the reason on" \
  || { fail "non-BomLens SBOM_SCANNER_IMAGE with --deep-cve" "rc=$RC $(pp_line)"; show; }
OPT_DC=registry.example/team/dc:7 optin_scan bomlens:dev "$d" --project SC --version 1 --target . --generate-only --deep-cve
{ pp_line | grep -qE ' registry.example/team/dc:7$' && pp_line | grep -qF 'BOMLENS_DEEP_CVE_FALLBACK= '; } \
  && pass "SBOM_DEEP_CVE_IMAGE set with a local scanner image is used as it is" \
  || { fail "SBOM_DEEP_CVE_IMAGE with a local scanner image" "rc=$RC $(pp_line)"; show; }
# A first pull shows docker's lines; SBOM_PULL=always pulls the image once.
DOCKER_STUB_ABSENT_IMAGE=ghcr.io/sktelecom/bomlens-deep-cve:latest \
  optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens-deep-cve:latest$' && in_out "[INFO] Pulling ghcr.io/sktelecom/bomlens-deep-cve:latest" \
    && in_out "ghcr.io/sktelecom/bomlens-deep-cve:latest: Pull complete"; } \
  && pass "a first pull of the deep-cve image shows docker's progress" \
  || { fail "deep-cve first pull progress" "rc=$RC"; show; }
SBOM_PULL=always optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve
[ "$(grep -c -F -- 'docker pull ghcr.io/sktelecom/bomlens-deep-cve:latest' "$LOG")" = 1 ] \
  && pass "SBOM_PULL=always pulls the deep-cve image once" \
  || { fail "SBOM_PULL=always and the deep-cve image" "$(grep -F 'docker pull' "$LOG" | tr '\n' ' ')"; show; }
# A scanner image of one's own that has grype keeps it with --deep-license:
# grype is looked for before the stage could move to the deep-license image.
DOCKER_STUB_GRYPE_IMAGES=registry.example/team/scanner:2.0 OPT_DL=ghcr.io/sktelecom/bomlens-deep-license:1.13.2 \
  optin_scan registry.example/team/scanner:2.0 "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
{ pp_line | grep -qE ' registry.example/team/scanner:2.0$' && pp_line | grep -qF 'BOMLENS_DEEP_CVE_FALLBACK= ' \
    && dl_line | grep -qF -- 'ghcr.io/sktelecom/bomlens-deep-license:1.13.2 ' && in_log "command -v grype" && ! in_out "has no grype"; } \
  && pass "a scanner image of one's own with grype keeps post-processing with --deep-license, the licence scan running first" \
  || { fail "SBOM_SCANNER_IMAGE with grype and --deep-license" "rc=$RC $(dl_line) / $(pp_line)"; show; }
OPT_DL=ghcr.io/sktelecom/bomlens-deep-license:1.13.2 \
  optin_scan registry.example/team/scanner:2.0 "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens-deep-license:1.13.2$' && [ -z "$(dl_line)" ] && in_out "has no grype" \
    && pp_line | grep -qF 'is not a BomLens image name and SBOM_DEEP_CVE_IMAGE is not set'; } \
  && pass "a scanner image of one's own without grype moves to the deep-license image and records deep-cve as fallback" \
  || { fail "SBOM_SCANNER_IMAGE without grype and --deep-license" "rc=$RC $(pp_line)"; show; }
# The licence scan's container: --init so a stop signal reaches the script, a
# name of its own per run and the scan label so cleanup() and the next run's
# sweep find it, and the calling user's ids.
optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
_dl_name1="$(dl_line | sed -n 's/.*--name \(bomlens-deep-license-[0-9]*-[0-9]*\) .*/\1/p')"
{ dl_line | grep -qF -- 'run --rm --init ' && [ -n "$_dl_name1" ] && dl_line | grep -qF -- '--label bomlens.scan=cli' \
    && dl_line | grep -qF -- '--label bomlens.deep-license-out=' && dl_line | grep -qF -- "-e HOST_UID=$(id -u) " \
    && pp_line | grep -qE -- '-e BOMLENS_DEEP_LICENSE_ENDED=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z'; } \
  && pass "the licence scan runs with --init, a run-specific name, the scan label and HOST_UID, and its end time is handed on" \
  || { fail "licence scan container options" "$(dl_line)"; show; }
# A rootless engine: the containers' root is this user already, so every
# stage gets 0:0 and no file is handed to a subordinate uid.
if [ "$(id -u)" != 0 ]; then
  DOCKER_STUB_ROOTLESS=1 optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
  { dl_line | grep -qF -- "-e HOST_UID=0 -e HOST_GID=0 " && pp_line | grep -qF -- "-e HOST_UID=0 -e HOST_GID=0 " \
      && grep -F -- "build-prep.sh" "$LOG" | grep -F -- "docker run" | grep -qF -- "-e HOST_UID=0 -e HOST_GID=0 "; } \
    && pass "under a rootless engine every stage gets HOST_UID=0 HOST_GID=0" \
    || { fail "rootless engine HOST_UID" "$(grep -F -- 'HOST_UID' "$LOG" | sed 's/.*\(-e HOST_UID=[^ ]* -e HOST_GID=[^ ]*\).*/\1/' | tr '\n' ' ')"; show; }
  DOCKER_STUB_PODMAN_ROOTLESS=1 optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
  { [ "$RC" = 0 ] && dl_line | grep -qF -- "-e HOST_UID=0 -e HOST_GID=0 " && pp_line | grep -qF -- "-e HOST_UID=0 -e HOST_GID=0 " \
      && grep -F -- "build-prep.sh" "$LOG" | grep -F -- "docker run" | grep -qF -- "-e HOST_UID=0 -e HOST_GID=0 "; } \
    && pass "under rootless Podman (no SecurityOptions field) every stage gets HOST_UID=0 HOST_GID=0" \
    || { fail "rootless Podman HOST_UID" "rc=$RC $(grep -F -- 'HOST_UID' "$LOG" | sed 's/.*\(-e HOST_UID=[^ ]* -e HOST_GID=[^ ]*\).*/\1/' | tr '\n' ' ')"; show; }
  HANDBACK_UID='1;x' HANDBACK_GID=1 optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
  { pp_line | grep -qF -- "-e HOST_UID=$(id -u) -e HOST_GID=$(id -g) " && ! grep -qF -- '1;x' "$LOG"; } \
    && pass "a HANDBACK_UID override that is not digits is ignored" \
    || { fail "non-digit HANDBACK_UID override" "$(pp_line)"; show; }
  # Every docker info call made for this run: one on Docker (engine check and
  # rootless answer together).
  scan_in "$d" --project SC --version 1 --target . --generate-only
  [ "$(grep -c '^docker info' "$LOG")" = 1 ] \
    && pass "Docker is asked once (docker info) for the engine check and the rootless answer" \
    || { fail "docker info calls" "$(grep '^docker info' "$LOG" | tr '\n' '|')"; show; }
fi
optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
_dl_name2="$(dl_line | sed -n 's/.*--name \(bomlens-deep-license-[0-9]*-[0-9]*\) .*/\1/p')"
[ -n "$_dl_name2" ] && [ "$_dl_name1" != "$_dl_name2" ] \
  && pass "each run's licence scan container has its own name" \
  || { fail "licence scan container name is not per run" "$_dl_name1 / $_dl_name2"; show; }
DOCKER_STUB_RUNNING_DL_CONTAINERS=oldscan1 \
  optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve --deep-license
{ in_log "docker stop -t 5 oldscan1" \
    && [ "$(grep -n -F -- 'docker stop -t 5 oldscan1' "$LOG" | head -1 | cut -d: -f1)" -lt "$(grep -n -F -- 'deep-license.sh' "$LOG" | head -1 | cut -d: -f1)" ]; } \
  && pass "a licence scan an earlier run left running on the same output is stopped first" \
  || { fail "earlier licence scan container not stopped" "$(grep -F 'docker stop' "$LOG" | tr '\n' ' ')"; show; }
# A first pull that prints nothing for a while (a large layer, no terminal)
# is not stopped: there is no limit on silence, only an optional total one.
DOCKER_STUB_ABSENT_IMAGE=ghcr.io/sktelecom/bomlens-deep-cve:latest DOCKER_STUB_PULL_SLEEP=3 _SBOM_OPTIN_PULL_STALL_SECS=1 \
  optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens-deep-cve:latest$' && ! in_out "stopped" && ! in_out "not available"; } \
  && pass "a deep-cve image pull that prints nothing for a while runs to the end" \
  || { fail "silent deep-cve pull was stopped" "rc=$RC $(pp_line)"; show; }
DOCKER_STUB_ABSENT_IMAGE=ghcr.io/sktelecom/bomlens-deep-cve:latest DOCKER_STUB_PULL_SLEEP=5 _SBOM_OPTIN_PULL_MAX_SECS=1 \
  optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens:latest$' && in_out "did not finish within 1s" \
    && pp_line | grep -qF 'BOMLENS_DEEP_CVE_FALLBACK=the grype image was not available'; } \
  && pass "_SBOM_OPTIN_PULL_MAX_SECS stops a pull after that long in all, and says so" \
  || { fail "_SBOM_OPTIN_PULL_MAX_SECS" "rc=$RC $(pp_line)"; show; }
# SBOM_PULL=always with a pull that fails: an opt-in image already here is used.
DOCKER_STUB_MISSING_PULL=ghcr.io/sktelecom/bomlens-deep-cve:latest SBOM_PULL=always \
  optin_scan "" "$d" --project SC --version 1 --target . --generate-only --deep-cve
{ pp_line | grep -qE ' ghcr.io/sktelecom/bomlens-deep-cve:latest$' && in_out "using the copy already here" \
    && [ "$(grep -c -F -- 'docker pull ghcr.io/sktelecom/bomlens-deep-cve:latest' "$LOG")" = 1 ]; } \
  && pass "SBOM_PULL=always offline uses a deep-cve image already here" \
  || { fail "SBOM_PULL=always offline with a local deep-cve image" "rc=$RC $(pp_line)"; show; }
# Ctrl+C ends the run with 130 after stopping the stage's container, in
# stage 1, in the licence scan run first and in stage 2, and no later step
# runs. The run is started with job control so it gets SIGINT as a terminal's
# foreground group does (a background job of a script ignores it).
ctrl_c_scan() {
  local hang="$1"; shift
  N=$((N+1)); LOG="$WORK/docker.$N.log"; : > "$LOG"; OUT="$WORK/out.$N"
  rm -f "$LOG.running" "$LOG.stopped"
  set -m
  ( cd "$d" && SBOM_DEEP_LICENSE_IMAGE="" SBOM_DEEP_CVE_IMAGE="" SBOM_SCANNER_IMAGE="" \
      DOCKER_STUB_HANG="$hang" DOCKER_STUB_LOG="$LOG" exec bash "$SCAN" "$@" ) > "$OUT" 2>&1 &
  local pid=$!
  set +m
  # Wait for the stage's container to be running before sending the signal.
  # A slow runner can take well over ten seconds to get there.
  for _i in $(seq 1 600); do [ -f "$LOG.running" ] && break; sleep 0.1; done
  [ -f "$LOG.running" ] || echo "  note: the stubbed container never started within 60s (run $N)" >&2
  kill -INT -- "-$pid" 2>/dev/null
  wait "$pid"; RC=$?
}
ctrl_c_scan build-prep.sh --project CC --version 1 --target . --generate-only
{ [ "$RC" = 130 ] && grep -qE '^docker stop -t [0-9]+ bomlens-scan-' "$LOG" && ! in_log "MODE=POSTPROCESS" \
    && [ "$(grep -c '^docker stop ' "$LOG")" = 1 ]; } \
  && pass "Ctrl+C in stage 1 stops its container and ends the run with 130, without stage 2" \
  || { fail "Ctrl+C in stage 1" "rc=$RC"; show; }
ctrl_c_scan deep-license.sh --project CC --version 1 --target . --generate-only --deep-cve --deep-license
{ [ "$RC" = 130 ] && grep -qE '^docker stop -t [0-9]+ bomlens-deep-license-' "$LOG" && ! in_log "MODE=POSTPROCESS"; } \
  && pass "Ctrl+C in the licence scan run first stops its container and ends the run with 130, without stage 2" \
  || { fail "Ctrl+C in the licence scan" "rc=$RC"; show; }
ctrl_c_scan MODE=POSTPROCESS --project CC --version 1 --target . --generate-only
{ [ "$RC" = 130 ] && ! in_out "[ERROR]" && ! in_out "[WARN] cdxgen"; } \
  && pass "Ctrl+C in stage 2 ends the run with 130" \
  || { fail "Ctrl+C in stage 2" "rc=$RC"; show; }
# A firmware scan has no use for grype: no swap and DEEP_CVE=false.
d="$(new_proj optin_fw_cve)"; printf 'FW\n' > "$d/router.bin"
optin_scan "" "$d" --project FC --version 1 --target router.bin --generate-only --deep-cve
{ in_out "Mode: FIRMWARE" && in_log "-e DEEP_CVE=false" && ! in_log "-e DEEP_CVE=true" && ! in_log "bomlens-deep-cve" \
    && in_out "does not apply to a FIRMWARE scan"; } \
  && pass "a firmware scan with --deep-cve stays on the firmware image and is handed DEEP_CVE=false" \
  || { fail "firmware scan with --deep-cve" "rc=$RC"; show; }

d="$(new_proj optin_ui)"
optin_scan ghcr.io/sktelecom/bomlens:1.13.2 "$d" --ui --output-dir "$d"
{ in_log "SBOM_SCANNER_IMAGE=ghcr.io/sktelecom/bomlens:1.13.2" && in_log "SBOM_FIRMWARE_IMAGE=ghcr.io/sktelecom/bomlens-firmware:1.13.2" \
    && in_log "SBOM_AIBOM_IMAGE=ghcr.io/sktelecom/bomlens-aibom:1.13.2" && in_log "SBOM_DEEP_CVE_IMAGE=ghcr.io/sktelecom/bomlens-deep-cve:1.13.2"; } \
  && pass "--ui hands the web UI container the opt-in images resolved the same way" \
  || { fail "--ui opt-in image references" "rc=$RC"; show; }

# --------------------------------------------------------
section "--spec-version picks the CycloneDX version the container writes"
# --------------------------------------------------------
d="$(new_proj specversion)"; printf 'ELFish\n' > "$d/app.out"
scan_in "$d" --project SV --version 1 --target app.out --generate-only --spec-version 1.7
in_log "-e CYCLONEDX_SPEC_VERSION=1.7" \
  && pass "--spec-version 1.7 reaches the container as CYCLONEDX_SPEC_VERSION" \
  || { fail "--spec-version 1.7 not forwarded"; show; }
scan_in "$d" --project SV --version 1 --target app.out --generate-only
in_log "-e CYCLONEDX_SPEC_VERSION=1.6" \
  && pass "without --spec-version the container is asked for 1.6" \
  || { fail "default spec version not forwarded"; show; }
scan_in "$d" --project SV --version 1 --target app.out --generate-only --spec-version 1.5
{ [ "$RC" -ne 0 ] && in_out "--spec-version '1.5' is not supported. Use 1.6 (the default) or 1.7." \
    && ! in_log "docker run"; } \
  && pass "an unsupported --spec-version stops before any container runs" \
  || { fail "--spec-version 1.5 accepted (rc=$RC)"; show; }

# --------------------------------------------------------
section "--sbom-author reaches the container verbatim (legal-entity names, shell metacharacters)"
# --------------------------------------------------------
# The web UI's server.py path checked ("SK Telecom Co., Ltd.", parens/ampersand)
# is a subprocess env var, never shell syntax. The CLI path is different: it
# goes through printf %q into an `eval "$DOCKER_MSYS"docker run ...
# $(pp_env)...` command line (scripts/bomlens.sh), which only round-trips a
# value correctly if %q's escaping actually gets re-parsed by that eval. Argv
# dumped one bracketed element per line (DOCKER_STUB_ARGV_DUMP), not just
# grepped as a substring of the joined `docker $*` line, so a value split
# across multiple `-e` tokens (silently narrower than intended) would be
# caught too: `<SBOM_AUTHOR=one` and `two>` on separate lines would not match
# the single-line assertion below.
d="$(new_proj sbom-author-verbatim)"; printf 'ELFish\n' > "$d/app.out"
DOCKER_STUB_ARGV_DUMP=1 \
  scan_in "$d" --project SA1 --version 1 --target app.out --generate-only \
  --sbom-author 'SK Telecom Co., Ltd.'
in_log "<SBOM_AUTHOR=SK Telecom Co., Ltd.>" \
  && pass "a legal-entity name with a comma reaches the container as one unbroken argv element" \
  || { fail "SK Telecom Co., Ltd. was split or mangled crossing the eval boundary"; show; cat "$LOG"; }

d="$(new_proj sbom-author-korean)"; printf 'ELFish\n' > "$d/app.out"
DOCKER_STUB_ARGV_DUMP=1 \
  scan_in "$d" --project SA2 --version 1 --target app.out --generate-only \
  --sbom-author '(주)에스케이 & 파트너스'
in_log "<SBOM_AUTHOR=(주)에스케이 & 파트너스>" \
  && pass "a Korean legal-entity name with parens/ampersand reaches the container as one unbroken argv element" \
  || { fail "(주)에스케이 & 파트너스 was split or mangled crossing the eval boundary"; show; cat "$LOG"; }

# --vex: the received document is mounted read-only under /vex-in and named by
# its container path, and it survives a directory name with a space.
d="$(new_proj vex-mount)"; printf 'ELFish\n' > "$d/app.out"; mkdir -p "$d/dir with space"
printf '{"bomFormat":"CycloneDX","vulnerabilities":[]}\n' > "$d/dir with space/supplier vex.json"
DOCKER_STUB_ARGV_DUMP=1 \
  scan_in "$d" --project VX1 --version 1 --target app.out --generate-only \
  --vex "dir with space/supplier vex.json"
in_log "<VEX_FILE=/vex-in/vex.json>" \
  && pass "--vex reaches the container as one argv element naming the mounted path" \
  || { fail "--vex path was split or mangled crossing the eval boundary"; show; cat "$LOG"; }
in_log "/dir with space/supplier vex.json:/vex-in/vex.json:ro>" \
  && pass "--vex mounts the file alone, read-only, not the folder it sits in" \
  || { fail "--vex is not mounted as a single read-only file"; show; cat "$LOG"; }
in_log "<GENERATE_SECURITY=true>" \
  && pass "--vex turns the security report on" \
  || { fail "--vex did not enable the security report"; show; cat "$LOG"; }

# --component-versions: the supplier's version file is mounted read-only under
# /component-versions-in and named by its container path, for a binary scan.
d="$(new_proj cv-mount)"; printf 'ELFish\n' > "$d/app.out"; mkdir -p "$d/dir with space"
printf 'name,version\nncurses,5.7\n' > "$d/dir with space/versions list.csv"
DOCKER_STUB_ARGV_DUMP=1 \
  scan_in "$d" --project CV1 --version 1 --target app.out --generate-only \
  --component-versions "dir with space/versions list.csv"
in_log "<COMPONENT_VERSIONS_FILE=/component-versions-in/versions.csv>" \
  && in_log "/dir with space/versions list.csv:/component-versions-in/versions.csv:ro>" \
  && pass "--component-versions mounts the file alone, read-only, and names its container path" \
  || { fail "--component-versions was not mounted as a single read-only file"; show; cat "$LOG"; }
# The closing count is the template rows still without a version: the
# template can be the filled-in file this run read, left as the supplier wrote it.
d="$(new_proj cv-count)"; printf 'ELFish\n' > "$d/app.out"
DOCKER_STUB_VERSIONS_TEMPLATE='# note\nname,version\nncurses,5.7\nnet-snmp,\nzlib,1.2.3\r\nbusybox,\r\n' \
  scan_in "$d" --project CV3 --version 1 --target app.out --generate-only
[ "$RC" -eq 0 ] && in_out "[WARN] 2 component(s) have no version" \
  && pass "the closing count takes only the template rows with an empty version" \
  || { fail "versionless count: rc=$RC"; show; }
DOCKER_STUB_VERSIONS_TEMPLATE='name,version\nncurses,5.7\nnet-snmp,5.7.1\n' \
  scan_in "$d" --project CV3 --version 1 --target app.out --generate-only
[ "$RC" -eq 0 ] && ! in_out "have no version" \
  && pass "a template with every row filled prints no versionless count" \
  || { fail "a filled template still printed a count: rc=$RC"; show; }
# A source scan has nothing for it to fill, and is refused before any container runs.
d="$(new_proj cv-source)"; printf '{"name":"x","version":"1.0.0"}\n' > "$d/package.json"
printf 'name,version\nx,1\n' > "$d/v.csv"
scan_in "$d" --project CV2 --version 1 --generate-only --component-versions v.csv
[ "$RC" -ne 0 ] && grep -q "applies to firmware, root filesystem and binary scans only" "$OUT" \
  && pass "--component-versions is refused for a source scan" \
  || { fail "--component-versions on a source scan: rc=$RC"; show; }

# The SOURCE path runs a second (post-process) container: it must get the mount too.
d="$(new_proj vex-source)"; printf '{"name":"x","version":"1.0.0"}\n' > "$d/package.json"
printf '{"bomFormat":"CycloneDX","vulnerabilities":[]}\n' > "$d/v.json"
DOCKER_STUB_ARGV_DUMP=1 \
  scan_in "$d" --project VX3 --version 1 --generate-only --vex v.json
in_log "<MODE=POSTPROCESS>" && in_log "<VEX_FILE=/vex-in/vex.json>" \
  && pass "the source-scan post-process container receives --vex as well" \
  || { fail "the source-scan post-process container did not receive --vex"; show; cat "$LOG"; }

# A file name ending in a space must not swallow the image argument after it.
d="$(new_proj vex-trailing-space)"; printf 'ELFish\n' > "$d/app.out"
printf '{"bomFormat":"CycloneDX","vulnerabilities":[]}\n' > "$d/trail "
DOCKER_STUB_ARGV_DUMP=1 \
  scan_in "$d" --project VX4 --version 1 --target app.out --generate-only --vex "trail "
in_log "<VEX_FILE=/vex-in/vex.json>" && in_log "/trail :/vex-in/vex.json:ro>" && in_log "<ghcr.io/sktelecom/bomlens:latest>" \
  && pass "a --vex file name ending in a space reaches the container intact and keeps the image argument" \
  || { fail "a trailing-space --vex file name broke the docker command line"; show; cat "$LOG"; }

# A missing file is reported before anything is cloned.
guard "--vex file is checked before a git clone" "--vex file not found" --project p --version 1 --git https://github.com/x/y --vex missing.json

# Command substitution stays literal text -- eval re-parses the %q-escaped
# value as one shell word, so $(...) and `...` inside it are data, not syntax.
rm -f /tmp/bomlens-test-pwned-eval /tmp/bomlens-test-pwned-backtick
d="$(new_proj sbom-author-injection)"; printf 'ELFish\n' > "$d/app.out"
scan_in "$d" --project SA3 --version 1 --target app.out --generate-only \
  --sbom-author 'Evil $(touch /tmp/bomlens-test-pwned-eval) `touch /tmp/bomlens-test-pwned-backtick`'
if [ ! -e /tmp/bomlens-test-pwned-eval ] && [ ! -e /tmp/bomlens-test-pwned-backtick ] \
   && in_log 'SBOM_AUTHOR=Evil $(touch /tmp/bomlens-test-pwned-eval) `touch /tmp/bomlens-test-pwned-backtick`'; then
    pass "command substitution in --sbom-author is not executed and reaches the container as literal text"
else
    fail "--sbom-author let a shell command run"; show
    rm -f /tmp/bomlens-test-pwned-eval /tmp/bomlens-test-pwned-backtick
fi

# No flag -> the container sees the default profile.
d="$(new_proj profdefault)"; printf 'ELFish\n' > "$d/app.out"
scan_in "$d" --project PD --version 1 --target app.out --generate-only
in_log "CONFORMANCE_PROFILE=default" \
  && pass "no --conformance-profile -> CONFORMANCE_PROFILE=default reaches the container" \
  || { fail "conformance profile default pass-through"; show; }

d="$(new_proj profskt)"; printf 'ELFish\n' > "$d/app.out"
scan_in "$d" --project PS --version 1 --target app.out --generate-only \
  --conformance-profile skt-submission
in_log "CONFORMANCE_PROFILE=skt-submission" \
  && pass "--conformance-profile skt-submission reaches the container" \
  || { fail "--conformance-profile skt-submission pass-through"; show; }

# An unknown profile warns and falls back to default rather than failing the scan.
d="$(new_proj profbad)"; printf 'ELFish\n' > "$d/app.out"
scan_in "$d" --project PB --version 1 --target app.out --generate-only \
  --conformance-profile bogus
{ in_out "not supported" && in_log "CONFORMANCE_PROFILE=default"; } \
  && pass "an unknown --conformance-profile warns and falls back to default" \
  || { fail "unknown --conformance-profile handling"; show; }

# --------------------------------------------------------
section "--fail-on-conformance exit codes"
# --------------------------------------------------------
# Host-only logic (bomlens.sh reads validate-sbom.sh's bare pass/fail
# sidecar itself), so the stub models it via DOCKER_STUB_CONFORMANCE_RESULT
# rather than anything on the docker-run argv.
d="$(new_proj foc_pass)"; printf 'ELFish\n' > "$d/app.out"
export DOCKER_STUB_CONFORMANCE_RESULT=pass
scan_in "$d" --project FP --version 1 --target app.out --generate-only --fail-on-conformance
rc_pass=$RC
unset DOCKER_STUB_CONFORMANCE_RESULT
[ "$rc_pass" -eq 0 ] && pass "--fail-on-conformance: a pass report exits 0" \
  || { fail "--fail-on-conformance pass case" "rc=$rc_pass"; show; }

d="$(new_proj foc_fail)"; printf 'ELFish\n' > "$d/app.out"
export DOCKER_STUB_CONFORMANCE_RESULT=fail
scan_in "$d" --project FF --version 1 --target app.out --generate-only --fail-on-conformance
rc_fail=$RC
unset DOCKER_STUB_CONFORMANCE_RESULT
{ [ "$rc_fail" -eq 2 ] && in_out "Conformance check failed"; } \
  && pass "--fail-on-conformance: a fail report exits 2" \
  || { fail "--fail-on-conformance fail case" "rc=$rc_fail"; show; }

d="$(new_proj foc_none)"; printf 'ELFish\n' > "$d/app.out"
scan_in "$d" --project FN --version 1 --target app.out --generate-only --fail-on-conformance
rc_none=$RC
{ [ "$rc_none" -eq 3 ] && in_out "no conformance check report to judge"; } \
  && pass "--fail-on-conformance: no report exits 3" \
  || { fail "--fail-on-conformance no-report case" "rc=$rc_none"; show; }

section "--fail-on exit codes and how the conditions reach the container"
# The judgement is made in the container (docker/lib/evaluate-gate.sh); here the
# stub models its sidecar, and this checks how the host turns it into an exit code.
TAB=$'\t'
gate_case() { # <label> <expected rc> <expected output fragment> <sidecar text or -> <args...>
  local label="$1" want_rc="$2" want_out="$3" sidecar="$4"; shift 4
  local d; d="$(new_proj gate)"; printf 'ELFish\n' > "$d/app.out"
  if [ "$sidecar" = "-" ]; then unset DOCKER_STUB_GATE_RESULT; else export DOCKER_STUB_GATE_RESULT="$sidecar"; fi
  scan_in "$d" --project GT --version 1 --target app.out --generate-only "$@"
  unset DOCKER_STUB_GATE_RESULT
  if [ "$RC" -eq "$want_rc" ] && in_out "$want_out"; then pass "$label"
  else fail "$label" "rc=$RC (want $want_rc); expected output containing '$want_out'"; show; fi
}
gate_case "--fail-on: every condition judged and none met exits 0" 0 "none is met" \
  "ok${TAB}malicious-package${TAB}clean\n" --fail-on malicious-package
gate_case "--fail-on: a met condition exits 4 and names it" 4 "--fail-on vulnerability=high: 2 finding(s)" \
  "met${TAB}vulnerability=high${TAB}2 finding(s) at HIGH or worse\n" --fail-on vulnerability=high
gate_case "--fail-on: a condition that cannot be judged exits 5 and says why" 5 "cannot be judged: no security report" \
  "unjudged${TAB}vulnerability=high${TAB}no security report was produced for this scan\n" --fail-on vulnerability=high
gate_case "--fail-on: a met condition wins over one that cannot be judged (4)" 4 "cannot be judged" \
  "unjudged${TAB}license-conflict${TAB}no license\nmet${TAB}malicious-package${TAB}1 component(s)\n" --fail-on license-conflict --fail-on malicious-package
gate_case "--fail-on: no result from the scan exits 5, never 0" 5 "produced no result to judge" \
  "-" --fail-on malicious-package

gate_case "--fail-on: empty-result met exits 4 and states the count" 4 "--fail-on empty-result: the scan found 0 components" \
  "met${TAB}empty-result${TAB}the scan found 0 components\n" --fail-on empty-result
gate_case "--fail-on: incomplete-result met exits 4 and states the grade" 4 "--fail-on incomplete-result: the result is partial (lockfile-missing)" \
  "met${TAB}incomplete-result${TAB}the result is partial (lockfile-missing)\n" --fail-on incomplete-result
gate_case "--fail-on: incomplete-result=unreliable is accepted and met exits 4" 4 "--fail-on incomplete-result=unreliable: the result is unreliable (no-components-supplied)" \
  "met${TAB}incomplete-result=unreliable${TAB}the result is unreliable (no-components-supplied)\n" --fail-on incomplete-result=unreliable
gate_case "--fail-on: license-coverage met exits 4 and shows the measured value" 4 "0% (1/157)" \
  "met${TAB}license-coverage=80${TAB}license coverage is 0% (1/157), below 80%\n" --fail-on license-coverage=80
gate_case "--fail-on: license-coverage ok exits 0" 0 "none is met" \
  "ok${TAB}license-coverage=80${TAB}license coverage is 100% (3/3), at or above 80%\n" --fail-on license-coverage=80
gate_case "--fail-on: empty-result without a conformance report exits 5" 5 "no conformance check report was produced" \
  "unjudged${TAB}empty-result${TAB}no conformance check report was produced for this scan\n" --fail-on empty-result
guard "--fail-on empty-result is refused for an AI model input" "not available for AI model and dataset inputs" --project M --version 1 --model owner/repo --fail-on empty-result

gate_case "--fail-on: a condition an older image does not know exits 5 and says to refresh the image" 5 "docker pull" \
  "unjudged${TAB}empty-result${TAB}not a known condition\n" --fail-on empty-result
# A judgement that is cut off, or that the host does not understand, is not a pass.
gate_case "--fail-on: a result with fewer lines than conditions exits 5 as incomplete" 5 "holds 1 of 2 conditions" \
  "ok${TAB}malicious-package${TAB}clean\n" --fail-on malicious-package --fail-on license-conflict
gate_case "--fail-on: a result line with an unknown status is not a pass (5)" 5 "cannot be judged" \
  "fine${TAB}malicious-package${TAB}clean\n" --fail-on malicious-package

# A project name the container cleans differently from this script still finds its result.
d="$(new_proj gate_name)"; printf 'ELFish\n' > "$d/app.out"
export DOCKER_STUB_GATE_RESULT="met${TAB}malicious-package${TAB}1 component(s)\n"
scan_in "$d" --project '@acme' --version 1 --target app.out --generate-only --fail-on malicious-package
unset DOCKER_STUB_GATE_RESULT
{ [ "$RC" -eq 4 ] && in_out "--fail-on malicious-package: 1 component"; } \
  && pass "--fail-on finds its result for a project name the container renames (\"@acme\")" \
  || { fail "the gate result was looked for under the wrong name" "rc=$RC"; show; }

# AI model and dataset inputs have no dependencies to scan, so no security report exists.
guard "--fail-on vulnerability is refused for an AI model input" "not available for AI model and dataset inputs" --project M --version 1 --model owner/repo --fail-on vulnerability=high

# Precedence with the conformance gate: 2 wins over a met condition.
d="$(new_proj gate_conf)"; printf 'ELFish\n' > "$d/app.out"
export DOCKER_STUB_CONFORMANCE_RESULT=fail DOCKER_STUB_GATE_RESULT="met${TAB}malicious-package${TAB}1 component(s)\n"
scan_in "$d" --project GC --version 1 --target app.out --generate-only --fail-on-conformance --fail-on malicious-package
unset DOCKER_STUB_CONFORMANCE_RESULT DOCKER_STUB_GATE_RESULT
{ [ "$RC" -eq 2 ] && in_out "--fail-on malicious-package: 1 component"; } \
  && pass "--fail-on with --fail-on-conformance: a failed conformance report (2) wins, and the met condition is still printed" \
  || { fail "--fail-on / --fail-on-conformance precedence" "rc=$RC"; show; }

# A result left by an earlier run at the same project/version must not decide this run.
d="$(new_proj gate_stale)"; printf 'ELFish\n' > "$d/app.out"
mkdir -p "$d/GS_1"; printf 'ok%smalicious-package%sstale\n' "$TAB" "$TAB" > "$d/GS_1/GS_1_gate.result"
scan_in "$d" --project GS --version 1 --target app.out --generate-only --fail-on malicious-package
{ [ "$RC" -eq 5 ] && in_out "produced no result to judge"; } \
  && pass "--fail-on ignores a result left by an earlier run" \
  || { fail "a stale gate result decided this run" "rc=$RC"; show; }

# The conditions travel as one comma-separated value; a vulnerability condition turns the report on.
d="$(new_proj gate_env)"; printf 'ELFish\n' > "$d/app.out"
DOCKER_STUB_ARGV_DUMP=1 DOCKER_STUB_GATE_RESULT="ok${TAB}malicious-package${TAB}x\n" \
  scan_in "$d" --project GE --version 1 --target app.out --generate-only \
  --fail-on malicious-package --fail-on vulnerability=critical --fail-on license-conflict
in_log "<FAIL_ON=malicious-package,vulnerability=critical,license-conflict>" \
  && pass "--fail-on reaches the container as one comma-separated value, in the order given" \
  || { fail "--fail-on value did not reach the container"; show; cat "$LOG"; }
in_log "<GENERATE_SECURITY=true>" \
  && pass "a vulnerability condition turns the security report on" \
  || { fail "--fail-on vulnerability=... did not enable the security report"; show; cat "$LOG"; }

# A stale .result from an earlier run at the same project/version (this run's
# folder is reused, not recreated) must not be read as this run's verdict:
# this run produces no report, so the gate must still see "no report" (3),
# not the leftover "pass".
d="$(new_proj foc_stale)"; printf 'ELFish\n' > "$d/app.out"
export DOCKER_STUB_CONFORMANCE_RESULT=pass
scan_in "$d" --project FS --version 1 --target app.out --generate-only --fail-on-conformance
[ "$RC" -eq 0 ] || { fail "--fail-on-conformance stale-result setup" "rc=$RC"; show; }
unset DOCKER_STUB_CONFORMANCE_RESULT
scan_in "$d" --project FS --version 1 --target app.out --generate-only --fail-on-conformance
rc_stale=$RC
{ [ "$rc_stale" -eq 3 ] && in_out "no conformance check report to judge"; } \
  && pass "--fail-on-conformance: a stale pass file from an earlier run is not mistaken for this run's verdict" \
  || { fail "--fail-on-conformance stale-result case" "rc=$rc_stale"; show; }

d="$(new_proj foc_ui)"
err="$(bash "$SCAN" --ui --fail-on-conformance 2>&1)"; rc=$?
{ [ "$rc" -ne 0 ] && printf '%s' "$err" | grep -q "not offered with --ui"; } \
  && pass "--fail-on-conformance is rejected with --ui" \
  || fail "--fail-on-conformance + --ui rejection" "rc=$rc: $err"

# --------------------------------------------------------
section "Stage 1 Maven and Gradle caches"
# --------------------------------------------------------
# Stage 1 runs as root, so it gets BomLens's own cache folders, never the
# user's ~/.m2 or ~/.gradle; the user's settings files go in read-only, at
# paths outside the cache folders.
# --------------------------------------------------------
section "--detection: build, static or auto"
# --------------------------------------------------------
# auto reads a covering lock file instead of building: no stage 1, and the
# post-process step is told to read the lock file.
d="$(new_proj det_auto_node)"; printf '{"name":"a","dependencies":{"debug":"4.3.1"}}' > "$d/package.json"; printf '{"lockfileVersion":3}' > "$d/package-lock.json"
scan_in "$d" --project Det --version 1 --generate-only
{ in_out "Detection: static (package-lock.json)" && in_log "BOMLENS_DETECTION=static" && in_log "BOMLENS_DETECTION_WHY=package-lock.json" \
    && ! in_log "build-prep.sh" && in_log "LICENSE_REGISTRY=true"; } \
  && pass "auto with a package-lock.json skips the build, reads the lock file and turns the registry license lookup on" \
  || { fail "--detection auto with a lock file" "rc=$RC"; show; cat "$LOG"; }
d="$(new_proj det_build)"; printf '{"name":"a","dependencies":{"debug":"4.3.1"}}' > "$d/package.json"; printf '{"lockfileVersion":3}' > "$d/package-lock.json"
scan_in "$d" --project Det --version 1 --generate-only --detection build
{ in_log "build-prep.sh" && ! in_log "BOMLENS_DETECTION=static" && ! in_out "Detection: static"; } \
  && pass "--detection build builds even with a lock file" \
  || { fail "--detection build" "rc=$RC"; show; }
d="$(new_proj det_nolock)"; printf '{"name":"a","dependencies":{"debug":"^4"}}' > "$d/package.json"
scan_in "$d" --project Det --version 1 --generate-only
{ in_log "build-prep.sh" && ! in_log "BOMLENS_DETECTION=static"; } \
  && pass "auto builds a Node project that has no lock file" \
  || { fail "auto without a lock file" "rc=$RC"; show; }
d="$(new_proj det_bytestable)"; printf '{"name":"a","dependencies":{"debug":"4.3.1"}}' > "$d/package.json"; printf '{"lockfileVersion":3}' > "$d/package-lock.json"
scan_in "$d" --project Det --version 1 --generate-only --byte-stable
{ in_log "build-prep.sh" && ! in_log "BOMLENS_DETECTION=static"; } \
  && pass "auto builds under --byte-stable, which allows no registry license lookup" \
  || { fail "auto with --byte-stable" "rc=$RC"; show; }
d="$(new_proj det_pom)"; printf '<project><modelVersion>4.0.0</modelVersion></project>' > "$d/pom.xml"
scan_in "$d" --project Det --version 1 --generate-only
{ in_log "build-prep.sh" && ! in_log "BOMLENS_DETECTION=static"; } \
  && pass "auto builds a Maven project" \
  || { fail "auto with a Maven project" "rc=$RC"; show; }
d="$(new_proj det_static_nolock)"; printf '{"name":"a","dependencies":{"debug":"^4"}}' > "$d/package.json"
scan_in "$d" --project Det --version 1 --generate-only --detection static
{ in_out "--detection static: no package-lock.json" && in_log "BOMLENS_DETECTION=static" && ! in_log "build-prep.sh"; } \
  && pass "--detection static on a project with no lock file warns that the SBOM may be incomplete and still reads statically" \
  || { fail "--detection static without a lock file" "rc=$RC"; show; }
scan_in "$d" --project Det --version 1 --generate-only --detection fast
{ [ "$RC" -ne 0 ] && in_out "--detection takes build, static or auto"; } \
  && pass "--detection with another word is refused" \
  || { fail "--detection fast" "rc=$RC"; show; }
d="$(new_proj det_env)"; printf '{"name":"a","dependencies":{"debug":"4.3.1"}}' > "$d/package.json"; printf '{"lockfileVersion":3}' > "$d/package-lock.json"
( cd "$d" && DETECTION=build DOCKER_STUB_LOG="$LOG" bash "$SCAN" --project Det --version 1 --generate-only ) > "$OUT" 2>&1
in_log "build-prep.sh" \
  && pass "DETECTION=build in the environment does what --detection build does" \
  || { fail "DETECTION=build" ; show; }

cache_home="$WORK/cachehome"; fake_home="$WORK/fakehome"
mkdir -p "$fake_home/.m2/repository" "$fake_home/.gradle/init.d"
: > "$fake_home/.m2/settings.xml"; : > "$fake_home/.m2/settings-security.xml"
: > "$fake_home/.gradle/gradle.properties"; : > "$fake_home/.gradle/init.gradle"; : > "$fake_home/.gradle/init.gradle.kts"
_prev_xch="${XDG_CACHE_HOME-__unset__}"; _prev_lad="${LOCALAPPDATA-__unset__}"
if is_windows_bash; then
    LOCALAPPDATA="$(cygpath -w "$cache_home" 2>/dev/null || printf '%s' "$cache_home")"; export LOCALAPPDATA
    cache_dir="$cache_home/bomlens/cache"
else
    XDG_CACHE_HOME="$cache_home"; export XDG_CACHE_HOME
    cache_dir="$cache_home/bomlens"
fi
d="$(new_proj cachemounts)"; printf '<project><modelVersion>4.0.0</modelVersion></project>' > "$d/pom.xml"
HOME="$fake_home" scan_in "$d" --project Pcache --version 1.0.0 --generate-only
{ in_log "$(host_form "$cache_dir/m2"):/tmp/sbomhome/.m2 " && [ -d "$cache_dir/m2/repository" ]; } \
  && pass "the Maven cache is BomLens's .m2-shaped cache folder" \
  || { fail "the Maven cache is BomLens's .m2-shaped cache folder" "rc=$RC; $(grep -o -- '-v [^ ]*m2[^ ]*' "$LOG" | head -3 | tr '\n' ' ')"; show; }
in_log "$(host_form "$cache_dir/gradle"):/root/.gradle " \
  && pass "the Gradle home is BomLens's cache folder" \
  || { fail "the Gradle home is BomLens's cache folder" "rc=$RC"; show; }
cm_ok=1
for m in "cargo/registry:/usr/local/cargo/registry" "go/mod:/tmp/sbomhome/go/pkg/mod" "go/build:/tmp/sbomhome/go-build" \
         "pip:/tmp/sbomhome/.cache/pip" "npm:/tmp/sbomhome/.npm"; do
    in_log "$(host_form "$cache_dir/${m%%:*}"):${m#*:} " && [ -d "$cache_dir/${m%%:*}" ] || cm_ok=0
done
[ "$cm_ok" = 1 ] \
  && pass "the Cargo registry, Go module and build caches, and pip and npm download caches are BomLens's cache folders" \
  || { fail "package download caches are not mounted from BomLens's cache folder" "rc=$RC"; show; }
ok=1
for m in ".m2/settings.xml:/bomlens-settings/m2/settings.xml:ro" ".m2/settings-security.xml:/bomlens-settings/m2/settings-security.xml:ro" \
         ".gradle/gradle.properties:/bomlens-settings/gradle/gradle.properties:ro" ".gradle/init.gradle:/bomlens-settings/gradle/init.gradle:ro" \
         ".gradle/init.gradle.kts:/bomlens-settings/gradle/init.gradle.kts:ro" ".gradle/init.d:/bomlens-settings/gradle/init.d:ro"; do
    in_log "$(host_form "$fake_home")/$m" || ok=0
done
[ "$ok" = 1 ] && pass "the user's Maven and Gradle settings files are mounted read-only" \
  || { fail "the user's Maven and Gradle settings files are mounted read-only" "rc=$RC"; show; }
! in_log "$(host_form "$fake_home/.m2"):" && ! in_log "$(host_form "$fake_home/.gradle"):" \
  && ! grep -qE ':/(tmp/sbomhome/\.m2|root/\.gradle)/[^ ]' "$LOG" \
  && pass "neither ~/.m2 nor ~/.gradle is mounted whole, and nothing is mounted inside a cache folder" \
  || { fail "neither ~/.m2 nor ~/.gradle is mounted whole, and nothing is mounted inside a cache folder" "rc=$RC"; show; }
BOMLENS_CANCEL_GRACE=45 HOME="$fake_home" scan_in "$d" --ui --output-dir "$d"
ok=1
for m in ".m2/settings.xml:/bomlens-settings/m2/settings.xml:ro" ".m2/settings-security.xml:/bomlens-settings/m2/settings-security.xml:ro" \
         ".gradle/gradle.properties:/bomlens-settings/gradle/gradle.properties:ro" ".gradle/init.gradle:/bomlens-settings/gradle/init.gradle:ro" \
         ".gradle/init.gradle.kts:/bomlens-settings/gradle/init.gradle.kts:ro" ".gradle/init.d:/bomlens-settings/gradle/init.d:ro"; do
    in_log "$(host_form "$fake_home")/$m" || ok=0
done
[ "$ok" = 1 ] && pass "--ui mounts the user's Maven and Gradle settings read-only, like the CLI scan" \
  || { fail "--ui mounts the user's Maven and Gradle settings read-only" "rc=$RC"; show; }
[ "$_prev_xch" = "__unset__" ] && unset XDG_CACHE_HOME || export XDG_CACHE_HOME="$_prev_xch"
[ "$_prev_lad" = "__unset__" ] && unset LOCALAPPDATA || export LOCALAPPDATA="$_prev_lad"

# --------------------------------------------------------
section "Windows path & filesystem adversarial matrix"
# --------------------------------------------------------
# Windows path/filename grammar differs from Linux in ways "works in CI"
# hides: reserved device names, case-insensitive-but-preserving comparison,
# a 260-char default path ceiling, and characters cmd/PowerShell treat
# specially. These cases were shaped from empirical probing on a real
# Windows Git Bash shell (not assumption): mkdir/touch on CON, NUL.txt,
# aux.js, COM1, a trailing-dot dir and a trailing-space dir all SUCCEED via
# the MSYS POSIX layer here, even though Explorer/cmd would refuse them —
# so a tree checked out or built by a POSIX-side tool can contain a name a
# native Windows tool cannot even open. That mismatch, not the mkdir call
# itself, is what these cases are really probing.
#
# Assertion contract (matches the adversarial-testing plan): every case
# must land in one of three sane outcomes — succeeds with the SBOM on disk,
# or fails with a readable message — never a silent empty "success", a raw
# traceback, or a truncated/mangled artifact name. sane_outcome() below
# encodes that contract once so each case only has to state the args.
sane_outcome() {
  # sane_outcome <label> [-- expect-in-out ...]
  local label="$1"; shift
  if [ "$RC" -eq 0 ]; then
    if in_out "Analysis Complete" || in_out "Analysis finished"; then
      local ok=1
      for want in "$@"; do in_out "$want" || ok=0; done
      [ "$ok" = 1 ] && pass "$label" || { fail "$label" "rc=0 but missing expected output"; show; }
    else
      fail "$label" "rc=0 but no 'Analysis Complete' — silent no-op success"; show
    fi
  else
    if printf '%s' "$OUT" | grep -qiE 'traceback|unbound variable|line [0-9]+:.*(not found|syntax error)'; then
      fail "$label" "rc=$RC but the failure looks like a raw crash, not a clean message"; show
    else
      pass "$label (failed closed with a message rather than crashing)"
    fi
  fi
}

# A1. Reserved device names as ordinary FILES inside an otherwise normal
# project (not the project root itself) — a build tool or a Linux-authored
# checkout can produce these; the scan must not choke walking past them.
d="$(new_proj reserved_files)"
printf '{"name":"a","dependencies":{"express":"^4"}}' > "$d/package.json"
: > "$d/CON" 2>/dev/null; : > "$d/NUL.txt" 2>/dev/null
: > "$d/aux.js" 2>/dev/null; mkdir -p "$d/COM1" 2>/dev/null
scan_in "$d" --project ResFiles --version 1.0.0 --generate-only
sane_outcome "reserved device names (CON/NUL.txt/aux.js/COM1) beside a real manifest don't break the scan" "Language: node"

# A2. A reserved device name AS THE PROJECT DIRECTORY ITSELF.
d="$WORK/aux"
mkdir -p "$d" 2>/dev/null
if [ -d "$d" ]; then
  printf '{"name":"a"}' > "$d/package.json"
  scan_in "$d" --project ResDir --version 1.0.0 --generate-only
  sane_outcome "project directory literally named a reserved device name (aux/)" "Language: node"
else
  skip "project directory named a reserved device name (mkdir refused on this host)"
fi

# A3. Trailing dot / trailing space in the project directory name — Explorer
# silently strips these on creation, but a POSIX-side tool can still produce
# them, so the two spellings are NOT the same folder to the OS.
for suffix in "." " "; do
  label="trailing-$([ "$suffix" = "." ] && echo dot || echo space)"
  d="$WORK/trail_proj$suffix"
  mkdir -p "$d" 2>/dev/null
  if [ -d "$d" ]; then
    printf '{"name":"a"}' > "$d/package.json"
    scan_in "$d" --project "Trail" --version 1.0.0 --generate-only
    sane_outcome "project directory with a $label ('trail_proj$suffix')" "Language: node"
  else
    skip "project directory with a $label (mkdir refused on this host)"
  fi
done

# A4. Two manifests differing only by case in the same directory. On a
# case-insensitive-but-preserving filesystem these are ONE file on disk
# (confirmed empirically: `mkdir CaseTest` then `mkdir CASETEST` fails with
# "File exists"), so this checks the scan doesn't double-count or choke on
# what it thinks are two distinct inputs.
d="$(new_proj case_collide)"
printf '{"name":"lower","dependencies":{"express":"^4"}}' > "$d/package.json"
# On a case-preserving FS this silently overwrites the same inode; on a
# genuinely case-sensitive one (e.g. this suite running on Linux CI) it is a
# second, separate file — both are legitimate to exercise here.
printf '{"name":"upper","dependencies":{"express":"^4"}}' > "$d/Package.json" 2>/dev/null
scan_in "$d" --project CaseCollide --version 1.0.0 --generate-only
sane_outcome "package.json / Package.json in the same directory" "Language: node"

# A5. Shell-metacharacter and space-bearing directory names. These must
# reach bomlens.sh's OWN bash quoting correctly — a separate concern from
# bomlens.bat's cmd delayed-expansion handling of '!', which
# test-bat-contract.ps1 already covers.
for name in "has space" "a&b" "a(b)" "a!b" "café"; do
  d="$WORK/meta_$(printf '%s' "$name" | tr -c 'A-Za-z0-9' '_')"
  mkdir -p "$d" 2>/dev/null
  if [ -d "$d" ]; then
    printf '{"name":"a"}' > "$d/package.json"
    scan_in "$d" --project "Meta" --version 1.0.0 --generate-only
    sane_outcome "project directory containing '$name'" "Language: node"
  else
    skip "project directory containing '$name' (mkdir refused on this host)"
  fi
done

# A6. A non-ASCII (Korean) project directory name. This product's own user
# base is disproportionately Korean-language, so this is not an edge case
# for them — it is Tuesday. --project/--version are passed explicitly, so
# this isolates directory-name handling from the (separately documented)
# web-upload filename sanitizer.
d="$WORK/한글 프로젝트"
mkdir -p "$d" 2>/dev/null
if [ -d "$d" ]; then
  printf '{"name":"a","dependencies":{"express":"^4"}}' > "$d/package.json"
  scan_in "$d" --project "Hangul" --version 1.0.0 --generate-only
  sane_outcome "Korean (non-ASCII) project directory name" "Language: node"
else
  skip "Korean project directory name (mkdir refused on this host)"
fi

# A7. Output-path length amplification: the INPUT path can be well within
# any limit while the tool's own generated output path
# (<dir>/<Project>_<Version>/<Project>_<Version>_bom.json) is not, because
# nothing in bomlens.sh budgets for that expansion. Build a deep, long
# tree under $WORK and pair it with a long --project/--version so the
# constructed output path lands past Windows' classic 260-char MAX_PATH.
# This only probes bomlens.sh's OWN bash-level path handling (mkdir/cd/
# glob) — it says nothing about Docker Desktop's or cdxgen's own limits
# when a real engine is involved; that needs windows-smoke.ps1 (real
# engine) and is out of reach of this stub-docker harness.
deep="$WORK/deep"
seg="segment_of_reasonable_length"
for _ in 1 2 3 4 5 6; do deep="$deep/$seg"; done
mkdir -p "$deep" 2>/dev/null
if [ -d "$deep" ]; then
  printf '{"name":"a","dependencies":{"express":"^4"}}' > "$deep/package.json"
  longname="LongProjectNameThatPushesTheGeneratedOutputPathPastTheClassicWindowsPathCeiling"
  scan_in "$deep" --project "$longname" --version "1.0.0-a-fairly-long-version-suffix" --generate-only
  sane_outcome "long project/version name under a deep path (output-path length stress)" "Language: node"
  # Total path length actually produced, for triage context in -v runs.
  if [ "$VERBOSE" = "true" ]; then
    outpath="$deep/${longname}_1.0.0-a-fairly-long-version-suffix/${longname}_1.0.0-a-fairly-long-version-suffix_bom.json"
    echo "        (constructed output path is ${#outpath} chars: $outpath)"
  fi
else
  skip "output-path length stress (deep mkdir refused on this host)"
fi

# A8. A read-only source manifest. Scanning only needs to READ the source
# tree, so a read-only file (chmod 444 -> the Windows read-only attribute
# via Git Bash, confirmed empirically to actually block writes) must not be
# treated as a failure.
d="$(new_proj readonly_src)"
printf '{"name":"a","dependencies":{"express":"^4"}}' > "$d/package.json"
chmod 444 "$d/package.json" 2>/dev/null
scan_in "$d" --project ReadOnly --version 1.0.0 --generate-only
sane_outcome "read-only manifest file (source tree needs no write access)" "Language: node"
chmod 644 "$d/package.json" 2>/dev/null

# --------------------------------------------------------
section "Windows wrappers (static checks)"
# --------------------------------------------------------
UI_BAT="$REPO/scripts/bomlens-ui.bat"
SCAN_BAT="$REPO/scripts/bomlens.bat"
CHECK_BAT="$REPO/scripts/check-setup.bat"
CHECK_SH="$REPO/scripts/check-setup.sh"
[ -f "$UI_BAT" ]   && pass "scripts/bomlens-ui.bat present"   || fail "scripts/bomlens-ui.bat present"
[ -f "$SCAN_BAT" ] && pass "scripts/bomlens.bat present" || fail "scripts/bomlens.bat present"
if [ -f "$UI_BAT" ]; then
  grep -q "MODE=UI" "$UI_BAT"            && pass "bomlens-ui.bat sets MODE=UI"               || fail "bomlens-ui.bat sets MODE=UI"
  grep -qE '^ +-e BOMLENS_MATCH_ENGINE \^' "$UI_BAT" && grep -qE '^ +-e BOMLENS_MATCH_ENGINE_IMAGE \^' "$UI_BAT" \
    && pass "bomlens-ui.bat passes BOMLENS_MATCH_ENGINE and BOMLENS_MATCH_ENGINE_IMAGE to the web UI by name" \
    || fail "bomlens-ui.bat passes BOMLENS_MATCH_ENGINE and BOMLENS_MATCH_ENGINE_IMAGE to the web UI by name"
  { grep -q 'set "GUARD_DIR=%LOCALAPPDATA%\\bomlens\\scan-guard"' "$UI_BAT" && grep -q ':/bomlens-state"' "$UI_BAT" \
      && grep -q '%GUARD_V% ^' "$UI_BAT"; } \
    && pass "bomlens-ui.bat mounts the guard-state folder the CLI and the app use at /bomlens-state" \
    || fail "bomlens-ui.bat mounts the guard-state folder at /bomlens-state"
  grep -qi "docker version" "$UI_BAT"    && pass "bomlens-ui.bat preflight-checks docker"    || fail "bomlens-ui.bat preflight-checks docker"
  # New onboarding behaviors: artifacts go to a dedicated home-dir folder, and the
  # image is pre-pulled on first run so the user sees download progress.
  grep -q "sbom-output" "$UI_BAT"        && pass "bomlens-ui.bat isolates output to a dedicated sbom-output folder" || fail "bomlens-ui.bat isolates output folder"
  grep -qi "docker image inspect" "$UI_BAT"      && pass "bomlens-ui.bat checks for the image before run" || fail "bomlens-ui.bat checks for image"
  grep -qi "docker pull" "$UI_BAT"               && pass "bomlens-ui.bat pre-pulls the image on first run" || fail "bomlens-ui.bat pre-pulls image"
  # SBOM_EXTRA_CA_CERTS: read from the settings file, made absolute (a bare
  # name would be a named volume), comma refused, bind-mounted with --mount.
  { grep -q 'SBOM_IMAGE_TAR SBOM_EXTRA_CA_CERTS HTTP_PROXY HTTPS_PROXY NO_PROXY) do' "$UI_BAT" \
    && grep -qF 'for %%F in ("%SBOM_EXTRA_CA_CERTS%") do set "SBOM_EXTRA_CA_CERTS=%%~fF"' "$UI_BAT" \
    && grep -qF 'if not "%SBOM_EXTRA_CA_CERTS:,=%"=="%SBOM_EXTRA_CA_CERTS%" set "BAD_CHAR=1"' "$UI_BAT" \
    && grep -qF -- '--mount "type=bind,source=%SBOM_EXTRA_CA_CERTS%,target=/bomlens-ca/extra.pem,readonly"' "$UI_BAT" \
    && grep -q '^    %CA_V% ^' "$UI_BAT" && ! grep -q ':/bomlens-ca/extra.pem:ro' "$UI_BAT"; } \
    && pass "bomlens-ui.bat bind-mounts SBOM_EXTRA_CA_CERTS by its absolute path, read-only, refusing a comma" \
    || fail "bomlens-ui.bat SBOM_EXTRA_CA_CERTS handling"
  # The message blocks stay key-for-key identical (both languages).
  _ui_en=$(tr -d '\r' < "$UI_BAT" | sed -n '/^:load_msgs$/,/^:msgs_ko$/p' | grep -o '^set "M_[A-Z0-9_]*' | sort)
  _ui_ko=$(tr -d '\r' < "$UI_BAT" | sed -n '/^:msgs_ko$/,$p' | grep -o '^set "M_[A-Z0-9_]*' | sort)
  { [ -n "$_ui_en" ] && [ "$_ui_en" = "$_ui_ko" ] && printf '%s\n' "$_ui_en" | grep -q M_ERR_CA_NOT_PEM; } \
    && pass "bomlens-ui.bat has the same message keys in English and Korean (CA errors included)" \
    || fail "bomlens-ui.bat message keys differ between English and Korean"
  # The proxy reaches the UI container by name in both cases when set, a
  # loopback proxy left out (the run itself is checked in test-bat-contract.ps1).
  { grep -q '^    %PROXY_E% ^' "$UI_BAT" \
    && grep -qF 'if defined HTTP_PROXY if not defined PV_LOOP set "PROXY_E=-e HTTP_PROXY -e http_proxy"' "$UI_BAT" \
    && grep -qF 'set "PROXY_E=%PROXY_E% -e HTTPS_PROXY -e https_proxy"' "$UI_BAT" \
    && grep -qF 'if defined NO_PROXY set "PROXY_E=%PROXY_E% -e NO_PROXY -e no_proxy"' "$UI_BAT" \
    && grep -qF 'if not "%PV:://127.=%"=="%PV%" set "PV_LOOP=1"' "$UI_BAT"; } \
    && pass "bomlens-ui.bat passes HTTP_PROXY, HTTPS_PROXY and NO_PROXY by name, a loopback proxy left out" \
    || fail "bomlens-ui.bat proxy forwarding"
  for n in CDXGEN_IMAGE_PREFIX CDXGEN_JAVA_IMAGE SBOM_PULL BOMLENS_OS_LICENSES BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES; do
    grep -q -- "-e $n ^" "$UI_BAT" && pass "bomlens-ui.bat passes $n to the UI container by name" || fail "bomlens-ui.bat does not pass $n"
  done
  # A stop after the UI answered (130, 137, 143) is not reported as a failed
  # start, the same rule as bomlens.sh --ui (the run itself is checked in
  # test-bat-contract.ps1).
  { grep -qF '&& (echo ready>%READY_FILE%& %OPEN_CMD% & exit)' "$UI_BAT" \
    && grep -qF 'if defined READY_FILE if exist "%READY_FILE%" set "UI_WAS_READY=1"' "$UI_BAT" \
    && grep -qF 'if defined UI_WAS_READY if "%RC%"=="130" set "STOP_OK=1"' "$UI_BAT" \
    && grep -qF 'if defined UI_WAS_READY if "%RC%"=="137" set "STOP_OK=1"' "$UI_BAT" \
    && grep -qF 'if defined UI_WAS_READY if "%RC%"=="143" set "STOP_OK=1"' "$UI_BAT" \
    && grep -qF 'if not defined STOP_OK if "%RC%"=="130" set "UI_END=interrupted"' "$UI_BAT" \
    && grep -qF 'if "%UI_END%"=="failed" call :say M_RUN_FAILED' "$UI_BAT" \
    && grep -qF 'for /f "eol=| tokens=1 delims=%%=,; " %%a in ("%READY_FILE%") do set "RF_HEAD=%%a"' "$UI_BAT" \
    && grep -qF 'if "%BOMLENS_UI_NO_BROWSER%"=="1" set "OPEN_CMD=ver >nul"' "$UI_BAT"; } \
    && pass "bomlens-ui.bat reports a stop after the UI answered as a stop, not a failed start" \
    || fail "bomlens-ui.bat stop after ready"
fi
if [ -f "$SCAN_BAT" ]; then
  grep -q "bomlens.sh" "$SCAN_BAT"     && pass "bomlens.bat delegates to bomlens.sh" || fail "bomlens.bat delegates to bomlens.sh"
  grep -qi "where bash" "$SCAN_BAT"      && pass "bomlens.bat checks for Git Bash"        || fail "bomlens.bat checks for Git Bash"
  # --fail-on-conformance's exit codes (2/3) are only useful to a CI author if
  # bomlens.bat actually forwards bomlens.sh's real exit code instead of
  # cmd's own (e.g. an "endlocal" alone always reports 0). No Windows/Wine here
  # to run it, so this is a static check for the two lines that make it work.
  { grep -qi "%ERRORLEVEL%" "$SCAN_BAT" && grep -qi "exit /b" "$SCAN_BAT"; } \
    && pass "bomlens.bat forwards bomlens.sh's real exit code (ERRORLEVEL)" \
    || fail "bomlens.bat exit code forwarding"
fi
# check-setup helper exists on both platforms and inspects the same prerequisites.
[ -f "$CHECK_BAT" ] && pass "scripts/check-setup.bat present" || fail "scripts/check-setup.bat present"
[ -f "$CHECK_SH" ]  && pass "scripts/check-setup.sh present"  || fail "scripts/check-setup.sh present"
if [ -f "$CHECK_SH" ]; then
  grep -qi "docker image inspect" "$CHECK_SH" && pass "check-setup.sh inspects the scanner image" || fail "check-setup.sh inspects image"
fi

# check-setup.sh runs against the stub docker: language, memory hint and exit codes.
if [ -f "$CHECK_SH" ]; then
  cs_run() {  # cs_run <memtotal> [ENV=VALUE...]
    local mem="$1"; shift
    CS_OUT="$WORK/check-setup.out"
    env -u SBOM_LANG -u LC_ALL -u LC_MESSAGES -u LANG "$@" DOCKER_STUB_MEMTOTAL="$mem" UI_PORT=$((49152 + RANDOM % 16000)) bash "$CHECK_SH" > "$CS_OUT" 2>&1
    CS_RC=$?
  }
  cs_run 6198534144 SBOM_LANG=en
  { [ "$CS_RC" -eq 0 ] && grep -q "BomLens setup check" "$CS_OUT" && grep -q "Docker engine memory is enough for Java builds: 5.8 GiB" "$CS_OUT" \
      && grep -q "everything is ready" "$CS_OUT"; } \
    && pass "check-setup.sh: a ready environment exits 0 and reports the engine memory (English)" \
    || { fail "check-setup.sh ready case" "rc=$CS_RC"; cat "$CS_OUT"; }
  cs_run 2000000000 SBOM_LANG=en
  { [ "$CS_RC" -eq 2 ] && grep -q "too little memory" "$CS_OUT" && grep -q "colima start --memory 4" "$CS_OUT" && grep -q "wsl --shutdown" "$CS_OUT" \
      && grep -q "Items to review: 1" "$CS_OUT"; } \
    && pass "check-setup.sh: low engine memory is a non-blocking problem (exit 2, counted, fix named)" \
    || { fail "check-setup.sh low-memory case" "rc=$CS_RC"; cat "$CS_OUT"; }
  cs_run 6198534144 SBOM_LANG=ko
  { [ "$CS_RC" -eq 0 ] && grep -q "설치 점검" "$CS_OUT" && ! grep -q "setup check" "$CS_OUT"; } \
    && pass "check-setup.sh: SBOM_LANG=ko prints Korean" || { fail "check-setup.sh Korean output" "rc=$CS_RC"; cat "$CS_OUT"; }
  cs_run 6198534144 LANG=ko_KR.UTF-8
  grep -q "설치 점검" "$CS_OUT" \
    && pass "check-setup.sh: a Korean locale selects Korean" || { fail "check-setup.sh locale detection"; cat "$CS_OUT"; }
  cs_run 6198534144 SBOM_LANG=en DOCKER_STUB_NO_ENGINE=1
  { [ "$CS_RC" -eq 1 ] && grep -q "engine is not running" "$CS_OUT"; } \
    && pass "check-setup.sh: a stopped engine is blocking (exit 1)" || { fail "check-setup.sh stopped-engine case" "rc=$CS_RC"; cat "$CS_OUT"; }
  # The memory is shown as the engine reports it (3.8 GiB for a 4 GB setting), with the rule.
  cs_run 4102000000 SBOM_LANG=en
  { [ "$CS_RC" -eq 0 ] && grep -q "enough for Java builds: 3.8 GiB" "$CS_OUT"; } \
    && pass "check-setup.sh: engine memory is shown with one decimal (3.8 GiB, not a rounded 4 GB)" \
    || { fail "check-setup.sh memory decimal" "rc=$CS_RC"; cat "$CS_OUT"; }
  cs_run 3700000000 SBOM_LANG=en
  { [ "$CS_RC" -eq 2 ] && grep -q "too little memory.*3.4 GiB" "$CS_OUT" && grep -q "passes from 3.5 GiB" "$CS_OUT"; } \
    && pass "check-setup.sh: below the documented line the exact figure and the rule are shown" \
    || { fail "check-setup.sh below-line memory" "rc=$CS_RC"; cat "$CS_OUT"; }
  # The Android SDK image is a note until it is built, then listed.
  cs_run 6198534144 SBOM_LANG=en
  { [ "$CS_RC" -eq 0 ] && grep -q "Android SDK image (for Android Gradle scans) is not built yet" "$CS_OUT" && grep -q "docker build --build-arg ANDROID_API=34" "$CS_OUT"; } \
    && pass "check-setup.sh: a missing Android SDK image is a note with the build command, not a problem" \
    || { fail "check-setup.sh android note" "rc=$CS_RC"; cat "$CS_OUT"; }
  cs_run 6198534144 SBOM_LANG=en DOCKER_STUB_IMAGE_LS="bomlens-android-sdk34 ghcr.io/sktelecom/bomlens"
  grep -q "Android SDK image is present: bomlens-android-sdk34" "$CS_OUT" \
    && pass "check-setup.sh: a built Android SDK image is listed" || { fail "check-setup.sh android present"; cat "$CS_OUT"; }
  cs_run 6198534144 SBOM_LANG=ko
  grep -q "안드로이드(Gradle) 스캔에 쓰는 SDK 이미지가 아직 없습니다" "$CS_OUT" \
    && pass "check-setup.sh: the Android note is in Korean too" || { fail "check-setup.sh android Korean"; cat "$CS_OUT"; }
  # The container must be able to see the folder that is scanned. The folder
  # is shown in Windows form under Git Bash (C:\Users\...).
  cs_shown() {
    local p; p="$(cd "$1" && pwd)"
    if is_windows_bash; then cygpath -w -l -- "$p" 2>/dev/null || cygpath -w -- "$p"; else printf '%s' "$p"; fi
  }
  CS_VIS="$WORK/cs-visible"; mkdir -p "$CS_VIS"; : > "$CS_VIS/pom.xml"
  CS_HID="$WORK/cs-hidden"; mkdir -p "$CS_HID"; : > "$CS_HID/pom.xml"
  CS_OUT="$WORK/check-setup.out"
  env -u SBOM_LANG -u LC_ALL -u LC_MESSAGES -u LANG SBOM_LANG=en DOCKER_STUB_MEMTOTAL=6198534144 UI_PORT=$((49152 + RANDOM % 16000)) bash "$CHECK_SH" "$CS_VIS" > "$CS_OUT" 2>&1
  grep -qF "The scanner container can see this folder: $(cs_shown "$CS_VIS")" "$CS_OUT" \
    && pass "check-setup.sh: a shared folder is reported as visible" || { fail "check-setup.sh visible folder"; cat "$CS_OUT"; }
  env -u SBOM_LANG -u LC_ALL -u LC_MESSAGES -u LANG SBOM_LANG=ko DOCKER_STUB_UNSHARED="$CS_HID" DOCKER_STUB_MEMTOTAL=6198534144 UI_PORT=$((49152 + RANDOM % 16000)) bash "$CHECK_SH" "$CS_HID" > "$CS_OUT" 2>&1
  CS_RC=$?
  { [ "$CS_RC" -eq 2 ] && grep -q "스캐너 컨테이너가 이 폴더를 보지 못합니다" "$CS_OUT" && grep -q "Colima는 홈 폴더" "$CS_OUT"; } \
    && pass "check-setup.sh: a folder the container cannot see is a problem, with the fix (Korean)" \
    || { fail "check-setup.sh hidden folder" "rc=$CS_RC"; cat "$CS_OUT"; }
  # A relative folder argument is turned into a path first: docker would read
  # it as a named volume and report an empty folder.
  ( cd "$WORK" && env -u SBOM_LANG -u LC_ALL -u LC_MESSAGES -u LANG SBOM_LANG=en DOCKER_STUB_MEMTOTAL=6198534144 UI_PORT=$((49152 + RANDOM % 16000)) bash "$CHECK_SH" cs-visible ) > "$CS_OUT" 2>&1
  grep -qF "The scanner container can see this folder: $(cs_shown "$CS_VIS")" "$CS_OUT" \
    && pass "check-setup.sh: a relative folder argument is passed to docker as an absolute path" \
    || { fail "check-setup.sh relative folder"; cat "$CS_OUT"; }
  # Git Bash: a stand-in uname and cygpath (-m keeps the path so the stub can
  # read it, -w marks it as the Windows form). The probe reaches docker
  # unconverted, and the folder is shown in the Windows form.
  CS_MSYS="$WORK/cs-msys-bin"; mkdir -p "$CS_MSYS"
  printf '#!/bin/sh\necho MINGW64_NT-10.0-19045\n' > "$CS_MSYS/uname"
  cat > "$CS_MSYS/cygpath" <<'CYG'
#!/bin/sh
form="$1"; shift
[ "$1" = -l ] && shift
[ "$1" = -- ] && shift
case "$form" in -w) printf 'WIN:%s' "$1" ;; *) printf '%s' "$1" ;; esac
CYG
  chmod +x "$CS_MSYS/uname" "$CS_MSYS/cygpath"
  env -u SBOM_LANG -u LC_ALL -u LC_MESSAGES -u LANG SBOM_LANG=en DOCKER_STUB_MSYS=1 PATH="$CS_MSYS:$PATH" DOCKER_STUB_MEMTOTAL=6198534144 UI_PORT=$((49152 + RANDOM % 16000)) bash "$CHECK_SH" "$CS_VIS" > "$CS_OUT" 2>&1
  grep -q "The scanner container can see this folder: WIN:$(cd "$CS_VIS" && pwd)" "$CS_OUT" \
    && pass "check-setup.sh under Git Bash: the folder probe reaches docker unconverted and the folder is shown in Windows form" \
    || { fail "check-setup.sh Git Bash folder probe"; cat "$CS_OUT"; }
  # Run from this clone, which has docker/android/Dockerfile: the build
  # command names that folder; a copy of the script without it names GitHub.
  cs_run 6198534144 SBOM_LANG=en
  grep -qF "docker build --build-arg ANDROID_API=34 -t bomlens-android-sdk34:latest \"$(host_form "$REPO/docker/android")\"" "$CS_OUT" \
    && pass "check-setup.sh: run from a clone, the Android build command names the local docker/android folder" \
    || { fail "check-setup.sh local Android build folder"; cat "$CS_OUT"; }
  mkdir -p "$WORK/cs-bundle/scripts"; cp "$CHECK_SH" "$WORK/cs-bundle/scripts/check-setup.sh"
  env -u SBOM_LANG -u LC_ALL -u LC_MESSAGES -u LANG SBOM_LANG=en DOCKER_STUB_MEMTOTAL=6198534144 UI_PORT=$((49152 + RANDOM % 16000)) bash "$WORK/cs-bundle/scripts/check-setup.sh" > "$CS_OUT" 2>&1
  grep -qF "https://github.com/sktelecom/bomlens.git#main:docker/android" "$CS_OUT" \
    && pass "check-setup.sh: without a local docker/android folder the command names the copy on GitHub" \
    || { fail "check-setup.sh GitHub Android build folder"; cat "$CS_OUT"; }
fi
# check-setup.bat (static: no cmd.exe here). The scanner image's own name is
# matched without findstr's $ (it needs a CR, and docker ends lines with LF),
# then kept only when exact; the Android command names the local folder.
if [ -f "$CHECK_BAT" ]; then
  _csb=$(tr -d '\r' < "$CHECK_BAT")
  { grep -qF '/C:" %DOCKER_IMAGE%"'"'"') do call :img_line' <<< "$_csb" \
    && ! grep -qF '%DOCKER_IMAGE%$' <<< "$_csb" \
    && grep -qF 'if /I "%IMG_REF%"=="%DOCKER_IMAGE%" goto :img_count' <<< "$_csb"; } \
    && pass "check-setup.bat lists the scanner image in the size list by its exact name, without an end-of-line anchor" \
    || fail "check-setup.bat scanner image size filter"
  grep -qF 'if exist "%~dp0..\docker\android\Dockerfile" for %%I in ("%~dp0..\docker\android") do set "ANDROID_CTX="%%~fI""' <<< "$_csb" \
    && pass "check-setup.bat names the local docker/android folder when it is there" \
    || fail "check-setup.bat local Android build folder"
  # check-setup.bat must find the bash that bomlens.bat runs: the same search,
  # line for line.
  _gb_scan=$(tr -d '\r' < "$SCAN_BAT" | awk '/^set "BASH_EXE="$/{on=1} /^    echo \[ERROR\] Git Bash not found/{exit} on' | sed '$d' | sed '/^$/d')
  _gb_check=$(printf '%s\n' "$_csb" | awk '/^REM --- same as bomlens.bat: end/{exit} on; /^REM --- same as bomlens.bat: begin/{on=1}' | sed '/^$/d')
  { [ -n "$_gb_check" ] && [ "$_gb_check" = "$_gb_scan" ]; } \
    && pass "check-setup.bat looks for Git Bash exactly as bomlens.bat does" \
    || fail "check-setup.bat Git Bash search differs from bomlens.bat"
fi
# shownpath in bomlens.sh (Git Bash branch): the long form of a short (8.3)
# name when cygpath has -l, the plain Windows form when it does not.
_sp_def=$(grep -m1 '^        shownpath() { cygpath -w -l' "$SCAN")
if [ -n "$_sp_def" ]; then
  _sp_long=$( eval "cygpath() { case \"\$2\" in -l) echo 'C:\\Users\\sktelecom user\\AppData' ;; *) echo 'C:\\Users\\SKTELE~1\\AppData' ;; esac; }; $_sp_def"; shownpath /c/Users/SKTELE~1/AppData )
  _sp_old=$( eval "cygpath() { case \"\$2\" in -l) return 1 ;; *) echo 'C:\\Users\\SKTELE~1\\AppData' ;; esac; }; $_sp_def"; shownpath /c/Users/SKTELE~1/AppData )
  _sp_none=$( eval "cygpath() { return 1; }; $_sp_def"; shownpath /c/x )
  { [ "$_sp_long" = 'C:\Users\sktelecom user\AppData' ] && [ "$_sp_old" = 'C:\Users\SKTELE~1\AppData' ] && [ "$_sp_none" = /c/x ]; } \
    && pass "bomlens.sh shownpath gives the long Windows form, falling back to the plain form and to the path itself" \
    || fail "bomlens.sh shownpath long form" "long=$_sp_long old=$_sp_old none=$_sp_none"
else
  fail "bomlens.sh shownpath long form" "no Git Bash shownpath definition with -l found"
fi
# The lock error and the closing summary print the result folder through
# shownpath (C:\... on Windows), not the Git Bash form.
{ grep -qF 'already running into this folder: $(shownpath "$OUTPUT_HOST_DIR")' "$SCAN" \
  && grep -qF 'remove the leftover lock and run again: $(shownpath "$SCAN_LOCK_DIR")' "$SCAN" \
  && grep -qF 'echo "  Output dir: $(shownpath "$OUTPUT_HOST_DIR")"' "$SCAN"; } \
  && pass "bomlens.sh prints the result folder and its lock through shownpath" \
  || fail "bomlens.sh result folder paths through shownpath"

# shard: closing summary
# --------------------------------------------------------
echo ""
echo "=================================================="
echo -e " ${c_green}PASS=$PASS${c_reset}  ${c_red}FAIL=$FAIL${c_reset}  ${c_yellow}SKIP=$SKIP${c_reset}"
if [ "$FAIL" -gt 0 ]; then echo " Failed:"; for t in "${FAILED[@]}"; do echo "   - $t"; done; fi
echo "=================================================="
[ "$FAIL" -eq 0 ]
