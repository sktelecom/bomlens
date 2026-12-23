#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-e2e.sh — user-perspective end-to-end tests for BomLens.
# Exercises the CLI exactly as a user would: SBOM generation, notice, security
# report, byte-stable output, image scanning, the web UI, and helper libraries.
#
# Usage:
#   ./tests/test-e2e.sh
# Env:
#   SBOM_SCANNER_IMAGE   scanner image to test (default: sbom-scanner:test)
#   VERBOSE=true         show scan logs on failure
set -uo pipefail

# Scans default to a per-run {Project}_{Version}/ subfolder. This comprehensive
# harness asserts flat artifact paths (e.g. testapp_1.0_bom.json) in ~40 places,
# so pin the legacy flat layout for it; the documented subfolder default is
# covered by tests/test-docs-walkthrough.sh.
export SBOM_OUTPUT_FLAT=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
SCAN="$REPO/scripts/bomlens.sh"
LIB="$REPO/docker/lib"
EXAMPLES="$REPO/examples"
SCANNER_IMG="${SBOM_SCANNER_IMAGE:-sbom-scanner:test}"
FW_IMG="${SBOM_FIRMWARE_IMAGE:-sbom-scanner-firmware:test}"
AIBOM_IMG="${SBOM_AIBOM_IMAGE:-sbom-scanner-aibom:test}"
VERBOSE="${VERBOSE:-false}"

# Work under the repo (/Users/...) so Docker Desktop file sharing mounts it.
# macOS `mktemp -d` defaults to /var/folders, which Docker does not share.
WORK_ROOT="$SCRIPT_DIR/test-workspace/e2e"
rm -rf "$WORK_ROOT"; mkdir -p "$WORK_ROOT"

PASS=0; FAIL=0; SKIP=0
FAILED_TESTS=()

c_green='\033[0;32m'; c_red='\033[0;31m'; c_yellow='\033[0;33m'; c_reset='\033[0m'
pass() { echo -e "  ${c_green}PASS${c_reset} $1"; PASS=$((PASS+1)); }
fail() { echo -e "  ${c_red}FAIL${c_reset} $1"; FAIL=$((FAIL+1)); FAILED_TESTS+=("$1"); [ -n "${2:-}" ] && echo "        ↳ $2"; }
skip() { echo -e "  ${c_yellow}SKIP${c_reset} $1"; SKIP=$((SKIP+1)); }
section() { echo ""; echo "▶ $1"; }

have_docker=0
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then have_docker=1; fi
have_image=0
if [ "$have_docker" = 1 ] && docker image inspect "$SCANNER_IMG" >/dev/null 2>&1; then have_image=1; fi
have_fw_image=0
if [ "$have_docker" = 1 ] && docker image inspect "$FW_IMG" >/dev/null 2>&1; then have_fw_image=1; fi
have_aibom_image=0
if [ "$have_docker" = 1 ] && docker image inspect "$AIBOM_IMG" >/dev/null 2>&1; then have_aibom_image=1; fi

# Run a source scan in an isolated copy of a project. Echoes the work dir.
run_source_scan() {
    local src="$1"; shift
    local work; work="$(mktemp -d "$WORK_ROOT/src.XXXXXX")"
    cp -R "$src/." "$work/" 2>/dev/null
    ( cd "$work" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
        --project "testapp" --version "1.0" "$@" --generate-only ) > "$work/_scan.log" 2>&1
    echo "$work"
}

show_log_if_verbose() { [ "$VERBOSE" = "true" ] && sed 's/^/        /' "$1/_scan.log"; }

echo "=================================================="
echo " BomLens E2E Tests"
echo " image: $SCANNER_IMG (present=$have_image, docker=$have_docker)"
echo "=================================================="

# --------------------------------------------------------
# Group 1: CLI contract (no Docker image required)
# --------------------------------------------------------
section "CLI contract"

if bash "$SCAN" --help 2>&1 | grep -q -- "--notice"; then
    pass "--help lists new flags"
else
    fail "--help lists new flags"
fi

# The help was printed from an unquoted heredoc, so bash read the backticks in
# it as a command substitution: `--help` ran `docker save` with no argument,
# printed that tool's usage error to stderr, and left the hole where the words
# had been ("a  tar is scanned as the image it is"). Help text is text; it must
# not run anything. Both halves are checked because either alone passes while
# the defect stands — the words come back if the backticks are simply deleted,
# and stderr goes quiet on a machine with no docker installed.
if [ -z "$(bash "$SCAN" --help 2>&1 1>/dev/null)" ]; then
    pass "--help writes nothing to stderr"
else
    fail "--help writes to stderr" \
         "$(bash "$SCAN" --help 2>&1 1>/dev/null | head -1)"
fi

if bash "$SCAN" --help 2>/dev/null | grep -q '`docker save`'; then
    pass "--help keeps the text inside its backticks"
else
    fail "--help lost the text inside its backticks" \
         "a command substitution ate it; the heredoc delimiter must be quoted"
fi

if ! bash "$SCAN" --generate-only >/dev/null 2>&1; then
    pass "missing --project/--version exits non-zero"
else
    fail "missing --project/--version exits non-zero" "expected failure"
fi

if bash "$SCAN" --help 2>&1 | grep -q -- "--ui"; then
    pass "--ui documented in help"
else
    fail "--ui documented in help"
fi

if bash "$SCAN" --help 2>&1 | grep -q -- "--firmware"; then
    pass "--firmware documented in help"
else
    fail "--firmware documented in help"
fi

if bash "$SCAN" --help 2>&1 | grep -q -- "--analyze"; then
    pass "--analyze documented in help"
else
    fail "--analyze documented in help"
fi

if bash "$SCAN" --help 2>&1 | grep -q -- "--git"; then
    pass "--git documented in help"
else
    fail "--git documented in help"
fi

if bash "$SCAN" --help 2>&1 | grep -q -- "--no-report"; then
    pass "--no-report documented in help"
else
    fail "--no-report documented in help"
fi

# --git + --target are mutually exclusive (validated after docker_check).
if [ "$have_docker" = 1 ]; then
    ge_err="$(bash "$SCAN" --project p --version 1 --git https://github.com/x/y --target z 2>&1 || true)"
    if printf '%s' "$ge_err" | grep -q "mutually exclusive"; then
        pass "--git + --target rejected (mutually exclusive)"
    else
        fail "--git + --target rejected (mutually exclusive)" "$ge_err"
    fi
else
    skip "--git/--target exclusivity (docker daemon unavailable)"
fi

# --analyze + --model are mutually exclusive. The ANALYZE branch is evaluated
# before the --model branch, so without an explicit guard the combination would
# fall through to ANALYZE mode silently (regression: D-1.5.1 / D-3).
if [ "$have_docker" = 1 ]; then
    am_err="$(bash "$SCAN" --project p --version 1 --analyze /nonexistent-sbom.json --model org/m 2>&1 || true)"
    if printf '%s' "$am_err" | grep -q "mutually exclusive"; then
        pass "--analyze + --model rejected (mutually exclusive)"
    else
        fail "--analyze + --model rejected (mutually exclusive)" "$am_err"
    fi
else
    skip "--analyze/--model exclusivity (docker daemon unavailable)"
fi

# SECURITY_ENRICH must reach the post-process container so the EPSS/CISA KEV
# opt-out works from the host CLI for air-gapped runs. The variable was missing
# from pp_env's forwarding list (regression: D-1.5.1 / D-1). Run the function in
# isolation and assert it carries the host value through.
pp_out="$( set +e +u
    # The helpers pp_env calls are not under test here.
    stage2_network_env_args() { :; }; trivy_cache_args() { :; }
    go_vulndb_mount() { :; }; extra_ca_run() { :; }
    eval "$(sed -n '/^pp_env() {/,/^}/p' "$SCAN")"
    SECURITY_ENRICH=false pp_env )"
if printf '%s' "$pp_out" | grep -q -- "-e SECURITY_ENRICH=false"; then
    pass "pp_env forwards SECURITY_ENRICH to the container"
else
    fail "pp_env forwards SECURITY_ENRICH to the container" "$pp_out"
fi

# --firmware with no target must fail fast with a clear message (needs docker daemon:
# the guard runs after docker_check in the orchestrator).
if [ "$have_docker" = 1 ]; then
    # Capture first (pipefail would otherwise see the intended non-zero exit as a failure).
    fw_err="$(bash "$SCAN" --project p --version 1 --firmware 2>&1 || true)"
    if printf '%s' "$fw_err" | grep -q -- "--firmware requires"; then
        pass "--firmware without --target errors clearly"
    else
        fail "--firmware without --target errors clearly"
    fi
else
    skip "--firmware without --target (docker daemon unavailable)"
fi

# --------------------------------------------------------
# Group 1b: Yocto build directory (host-side, no Docker)
#
# A Yocto build directory used to be scanned as a plain directory tree, which
# reads sysroots and native build tools that never ship in the image. The
# orchestrator now recognizes it and analyzes the SBOM the build wrote instead.
# The decision functions are pure, so lift them out of the script and drive them
# against fixture trees (same isolation trick as pp_env above).
# --------------------------------------------------------
section "Yocto build directory (host)"

eval "$(sed -n '/^is_yocto_build_dir() {/,/^}/p' "$SCAN")"
eval "$(sed -n '/^is_yocto_spdx_doc() {/,/^}/p' "$SCAN")"
eval "$(sed -n '/^yocto_spdx_candidates() {/,/^}/p' "$SCAN")"
eval "$(sed -n '/^is_spdx2_doc() {/,/^}/p' "$SCAN")"
eval "$(sed -n '/^resolve_file_path() {/,/^}/p' "$SCAN")"
eval "$(sed -n '/^yocto_pick_spdx() {/,/^}/p' "$SCAN")"

# What the orchestrator does: enumerate, then choose.
ypick() { yocto_spdx_candidates "$1" | yocto_pick_spdx; }

yb="$WORK_ROOT/yocto"; rm -rf "$yb"; mkdir -p "$yb"
# Both Yocto fixtures name bitbake as the creating tool, as a real document
# does — that is what tells a deploy folder apart from any other folder that
# happens to hold an SBOM.
spdx3='{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"Tool","name":"bitbake"}]}'
spdx2='{"spdxVersion": "SPDX-2.2", "creationInfo": {"creators": ["Tool: bitbake"]}, "packages": []}'
spdxother='{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'

# A build directory: bitbake's conf/bblayers.conf, with the image SBOM published
# under tmp/deploy/images/<machine>/.
mkdir -p "$yb/build/conf" "$yb/build/tmp/deploy/images/qemux86-64"
echo 'BBLAYERS = "x"' > "$yb/build/conf/bblayers.conf"
img="$yb/build/tmp/deploy/images/qemux86-64/core-image-minimal-qemux86-64.rootfs.spdx.json"
printf '%s' "$spdx3" > "$img"

if is_yocto_build_dir "$yb/build"; then
    pass "a Yocto build directory is recognized"
else
    fail "a Yocto build directory is recognized"
fi

if [ "$(ypick "$yb/build")" = "$img" ]; then
    pass "the image SBOM is found under tmp/deploy/images/"
else
    fail "the image SBOM is found under tmp/deploy/images/" "$(ypick "$yb/build")"
fi

# TMPDIR carries the C library suffix outside poky, so an oe-core build writes
# tmp-glibc/. Missing it used to end in "this build has no SBOM" for a build
# that had one.
mkdir -p "$yb/oecore/conf" "$yb/oecore/tmp-glibc/deploy/images/qemuarm"
echo 'BBLAYERS = "x"' > "$yb/oecore/conf/bblayers.conf"
oeimg="$yb/oecore/tmp-glibc/deploy/images/qemuarm/core-image-base-qemuarm.rootfs.spdx.json"
printf '%s' "$spdx3" > "$oeimg"
if is_yocto_build_dir "$yb/oecore" && [ "$(ypick "$yb/oecore")" = "$oeimg" ]; then
    pass "an oe-core build directory (tmp-glibc) is recognized and read"
else
    fail "an oe-core build directory (tmp-glibc) is recognized and read" "$(ypick "$yb/oecore")"
fi

# The deploy directory itself (build/tmp/deploy), passed directly.
mkdir -p "$yb/deploydir/images/qemux86"
ddimg="$yb/deploydir/images/qemux86/img.rootfs.spdx.json"
printf '%s' "$spdx3" > "$ddimg"
if is_yocto_build_dir "$yb/deploydir" && [ "$(ypick "$yb/deploydir")" = "$ddimg" ]; then
    pass "a deploy directory passed directly is recognized and read"
else
    fail "a deploy directory passed directly is recognized and read" "$(ypick "$yb/deploydir")"
fi

# The per-machine deploy folder, passed directly: recognized by the SBOM sitting
# beside the package manifest bitbake writes for the same image.
mdir="$yb/build/tmp/deploy/images/qemux86-64"
: > "$mdir/core-image-minimal-qemux86-64.rootfs.manifest"
if is_yocto_build_dir "$mdir"; then
    pass "the per-machine deploy folder is recognized on its own"
else
    fail "the per-machine deploy folder is recognized on its own"
fi

# An ordinary directory must stay a directory scan — the detection may not
# capture rootfs targets, which are the reason ROOTFS mode exists.
mkdir -p "$yb/plain/etc" "$yb/plain/usr/lib"
echo 'ID=debian' > "$yb/plain/etc/os-release"
if is_yocto_build_dir "$yb/plain"; then
    fail "a plain rootfs directory is NOT taken for a Yocto build"
else
    pass "a plain rootfs directory is NOT taken for a Yocto build"
fi

# `deploy/images` is not a Yocto signal on its own — plenty of projects ship
# one — so a folder that has it but no SPDX document must stay a directory scan
# rather than being refused for lacking an SBOM it was never meant to have.
mkdir -p "$yb/deployonly/deploy/images/banners"
: > "$yb/deployonly/deploy/images/banners/logo.png"
if is_yocto_build_dir "$yb/deployonly"; then
    fail "a plain deploy/images folder is NOT taken for a Yocto build"
else
    pass "a plain deploy/images folder is NOT taken for a Yocto build"
fi

# Nor is any SBOM in such a folder enough: it has to be one bitbake wrote.
mkdir -p "$yb/otherbom/deploy/images/dist"
printf '%s' "$spdxother" > "$yb/otherbom/deploy/images/dist/release.spdx.json"
if is_yocto_build_dir "$yb/otherbom"; then
    fail "a non-Yocto SBOM under deploy/images does NOT trigger detection"
else
    pass "a non-Yocto SBOM under deploy/images does NOT trigger detection"
fi

# Same for the manifest rule: *.manifest is a common filename, so a release
# folder holding one next to somebody else's SBOM stays a directory scan.
mkdir -p "$yb/release"
: > "$yb/release/app.manifest"
printf '%s' "$spdxother" > "$yb/release/release.spdx.json"
if is_yocto_build_dir "$yb/release"; then
    fail "a manifest beside a non-Yocto SBOM does NOT trigger detection"
else
    pass "a manifest beside a non-Yocto SBOM does NOT trigger detection"
fi

# The deploy tree shape, with a document bitbake wrote, is read.
mkdir -p "$yb/deploytree/deploy/images/qemuarm64"
dtimg="$yb/deploytree/deploy/images/qemuarm64/img.rootfs.spdx.json"
printf '%s' "$spdx3" > "$dtimg"
if is_yocto_build_dir "$yb/deploytree" && [ "$(ypick "$yb/deploytree")" = "$dtimg" ]; then
    pass "a deploy tree holding an image SBOM is read"
else
    fail "a deploy tree holding an image SBOM is read"
fi

# An image name without the .rootfs infix still resolves, through the looser
# second tier of the candidate globs.
mkdir -p "$yb/noinfix/conf" "$yb/noinfix/tmp/deploy/images/m1"
echo 'BBLAYERS = "x"' > "$yb/noinfix/conf/bblayers.conf"
niimg="$yb/noinfix/tmp/deploy/images/m1/custom-image.spdx.json"
printf '%s' "$spdx3" > "$niimg"
if [ "$(ypick "$yb/noinfix")" = "$niimg" ]; then
    pass "an image SBOM without the .rootfs infix is found"
else
    fail "an image SBOM without the .rootfs infix is found" "$(ypick "$yb/noinfix")"
fi

# A real build directory is not a handful of files: bitbake leaves a per-recipe
# SPDX document for every recipe under tmp/deploy/spdx/, a work tree, an sstate
# cache and an SDK's own documents. None of those describe the image, and the
# published artifacts cannot show this shape — they only carry what is deployed.
# So it is built here: what has to hold is that the image SBOM is still the one
# found, out of hundreds of documents that are not it.
mkdir -p "$yb/bigtree/conf" "$yb/bigtree/tmp/deploy/images/qemux86-64" \
         "$yb/bigtree/tmp/deploy/spdx/qemux86-64" "$yb/bigtree/tmp/deploy/sdk" \
         "$yb/bigtree/tmp/work/core2-64-poky-linux/busybox/1.36.1-r0" \
         "$yb/bigtree/sstate-cache/universal"
echo 'BBLAYERS = "x"' > "$yb/bigtree/conf/bblayers.conf"
bigimg="$yb/bigtree/tmp/deploy/images/qemux86-64/core-image-minimal-qemux86-64.rootfs.spdx.json"
printf '%s' "$spdx3" > "$bigimg"
# The per-recipe documents bitbake deploys beside the image, and an SDK's.
for i in $(seq 1 300); do
    printf '%s' "$spdx3" > "$yb/bigtree/tmp/deploy/spdx/qemux86-64/recipe-pkg$i.spdx.json"
done
printf '%s' "$spdx3" > "$yb/bigtree/tmp/deploy/sdk/poky-glibc-x86_64-core-image-minimal.spdx.json"
printf '%s' "$spdx3" > "$yb/bigtree/tmp/deploy/sdk/poky-glibc-x86_64-core-image-minimal.rootfs.spdx.json"
# Work and sstate: thousands of files that are not SBOMs, and one that looks like
# a manifest but belongs to a recipe's work directory.
for i in $(seq 1 200); do
    : > "$yb/bigtree/tmp/work/core2-64-poky-linux/busybox/1.36.1-r0/file$i"
    : > "$yb/bigtree/sstate-cache/universal/sstate-$i.tar.zst"
done
: > "$yb/bigtree/tmp/work/core2-64-poky-linux/busybox/1.36.1-r0/busybox.manifest"

big_pick="$(ypick "$yb/bigtree")"
if [ "$big_pick" = "$bigimg" ]; then
    pass "in a full build tree the image SBOM is the one found"
else
    fail "a full build tree picked the wrong document" "$big_pick"
fi
big_count=$(yocto_spdx_candidates "$yb/bigtree" | wc -l | tr -d ' ')
if [ "$big_count" = "1" ]; then
    pass "the per-recipe and SDK documents are not candidates"
else
    fail "a full build tree offered $big_count candidates (expected 1)"
fi
# Detection must not walk the tree looking for an answer it can get from the
# markers; a build directory with tens of thousands of files is normal.
big_start=$(date +%s)
is_yocto_build_dir "$yb/bigtree" || fail "a full build tree is not recognized"
big_elapsed=$(( $(date +%s) - big_start ))
if [ "$big_elapsed" -le 5 ]; then
    pass "recognizing a full build tree stays fast (${big_elapsed}s)"
else
    fail "recognizing a full build tree took ${big_elapsed}s"
fi

# A path with spaces must survive the globs and the picker.
mkdir -p "$yb/with space/conf" "$yb/with space/tmp/deploy/images/qemu x86"
echo 'BBLAYERS = "x"' > "$yb/with space/conf/bblayers.conf"
spimg="$yb/with space/tmp/deploy/images/qemu x86/core image.rootfs.spdx.json"
printf '%s' "$spdx3" > "$spimg"
if is_yocto_build_dir "$yb/with space" && [ "$(ypick "$yb/with space")" = "$spimg" ]; then
    pass "a build directory whose path has spaces is handled"
else
    fail "a build directory whose path has spaces is handled" "$(ypick "$yb/with space")"
fi

# bitbake publishes the image artifacts twice: a timestamped file and an
# IMAGE_LINK_NAME symlink to it. Both match the globs, and resolving them must
# collapse to one file so a single-image build is not reported as a choice.
mkdir -p "$yb/linked/conf" "$yb/linked/tmp/deploy/images/m1"
echo 'BBLAYERS = "x"' > "$yb/linked/conf/bblayers.conf"
lreal="$yb/linked/tmp/deploy/images/m1/img-m1-20260101010101.rootfs.spdx.json"
printf '%s' "$spdx3" > "$lreal"
( cd "$yb/linked/tmp/deploy/images/m1" && ln -sf "img-m1-20260101010101.rootfs.spdx.json" "img-m1.rootfs.spdx.json" )
if [ "$(resolve_file_path "$yb/linked/tmp/deploy/images/m1/img-m1.rootfs.spdx.json")" \
   = "$(resolve_file_path "$lreal")" ]; then
    pass "a link and the file it points at resolve to one path"
else
    fail "a link and the file it points at resolve to one path"
fi

# Two machines built from one directory: the most recent is analyzed.
mkdir -p "$yb/multi/conf" "$yb/multi/tmp/deploy/images/m1" "$yb/multi/tmp/deploy/images/m2"
echo 'BBLAYERS = "x"' > "$yb/multi/conf/bblayers.conf"
printf '%s' "$spdx3" > "$yb/multi/tmp/deploy/images/m1/a.rootfs.spdx.json"
sleep 1
printf '%s' "$spdx3" > "$yb/multi/tmp/deploy/images/m2/b.rootfs.spdx.json"
if [ "$(ypick "$yb/multi")" = "$yb/multi/tmp/deploy/images/m2/b.rootfs.spdx.json" ]; then
    pass "the most recently written image SBOM wins"
else
    fail "the most recently written image SBOM wins" "$(ypick "$yb/multi")"
fi

# SPDX 2.x is only an index for a Yocto build (the packages live in the
# per-recipe documents inside <image>.spdx.tar.zst), so a 3.x document wins even
# when the 2.x one was written later.
mkdir -p "$yb/mixed/conf" "$yb/mixed/tmp/deploy/images/m1" "$yb/mixed/tmp/deploy/images/m2"
echo 'BBLAYERS = "x"' > "$yb/mixed/conf/bblayers.conf"
printf '%s' "$spdx3" > "$yb/mixed/tmp/deploy/images/m1/new.rootfs.spdx.json"
sleep 1
printf '%s' "$spdx2" > "$yb/mixed/tmp/deploy/images/m2/old.rootfs.spdx.json"
if [ "$(ypick "$yb/mixed")" = "$yb/mixed/tmp/deploy/images/m1/new.rootfs.spdx.json" ]; then
    pass "an SPDX 3.x document is preferred over a newer SPDX 2.x one"
else
    fail "an SPDX 3.x document is preferred over a newer SPDX 2.x one"
fi

if is_spdx2_doc "$yb/mixed/tmp/deploy/images/m2/old.rootfs.spdx.json" \
   && ! is_spdx2_doc "$img"; then
    pass "SPDX 2.x is told apart from SPDX 3.x"
else
    fail "SPDX 2.x is told apart from SPDX 3.x"
fi

# The guards below run after docker_check in the orchestrator, hence the daemon
# requirement. None of them starts a scan: the image name is deliberately absent,
# so what is asserted is the routing and what the user is told.
if [ "$have_docker" = 1 ]; then
    absent_img="bomlens-absent-for-tests:notag"

    # A build directory with neither an SBOM nor a manifest must say so and name
    # the setting that produces one, instead of falling back to a directory scan
    # of the build tree.
    mkdir -p "$yb/nosbom/conf" "$yb/nosbom/tmp/deploy/images/qemuarm"
    echo 'BBLAYERS = "x"' > "$yb/nosbom/conf/bblayers.conf"
    ns_err="$(bash "$SCAN" --project p --version 1 --target "$yb/nosbom" --generate-only 2>&1 || true)"
    if printf '%s' "$ns_err" | grep -q "neither an SPDX SBOM" \
       && printf '%s' "$ns_err" | grep -q "create-spdx-3.0" \
       && printf '%s' "$ns_err" | grep -q -- "--analyze"; then
        pass "a build directory with nothing to read errors with the setting to add"
    else
        fail "a build directory with nothing to read errors with the setting to add" "$ns_err"
    fi

    # With no SPDX but the manifests a build writes anyway, the scan reads those
    # instead of refusing: the image manifest is the installed set.
    mkdir -p "$yb/mfonly/conf" "$yb/mfonly/tmp/deploy/images/qemuarm"
    echo 'BBLAYERS = "x"' > "$yb/mfonly/conf/bblayers.conf"
    printf 'busybox core2-64 1.36.1\n' \
        > "$yb/mfonly/tmp/deploy/images/qemuarm/img-qemuarm.rootfs.manifest"
    mf_out="$(mktemp -d "$WORK_ROOT/yocto-mf.XXXXXX")"
    mf_log="$( cd "$mf_out" && SBOM_SCANNER_IMAGE="$absent_img" \
        bash "$SCAN" --project p --version 1 --target "$yb/mfonly" --generate-only 2>&1 || true )"
    if printf '%s' "$mf_log" | grep -q "reading the manifests it wrote" \
       && printf '%s' "$mf_log" | grep -q "Mode: ANALYZE"; then
        pass "a build with no SPDX falls back to the manifests it did write"
    else
        fail "a build with no SPDX falls back to the manifests it did write" "$mf_log"
    fi

    # End to end through the orchestrator: the build directory routes to ANALYZE
    # on the SBOM found inside it, and the sidecar records where it came from.
    yr_out="$(mktemp -d "$WORK_ROOT/yocto-run.XXXXXX")"
    yr_log="$( cd "$yr_out" && SBOM_SCANNER_IMAGE="$absent_img" \
        bash "$SCAN" --project p --version 1 --target "$yb/build" --generate-only 2>&1 || true )"
    if printf '%s' "$yr_log" | grep -q "Mode: ANALYZE" \
       && printf '%s' "$yr_log" | grep -q "Image SBOM: .*rootfs.spdx.json"; then
        pass "a build directory is analyzed as its image SBOM (mode ANALYZE)"
    else
        fail "a build directory is analyzed as its image SBOM (mode ANALYZE)" "$yr_log"
    fi

    # The whole frontend provenance mapping hangs off this one literal.
    yr_meta="$(find "$yr_out" -name '.scanmeta.json' | head -1)"
    if [ -n "$yr_meta" ] && grep -q '"source":"yocto-build-dir"' "$yr_meta" \
       && grep -q "yocto/build" "$yr_meta"; then
        pass "the scan sidecar records yocto-build-dir and the folder"
    else
        fail "the scan sidecar records yocto-build-dir and the folder" "${yr_meta:-no sidecar}"
    fi

    # One image, published as a timestamped file plus a link: one SBOM, so no
    # "several SBOMs" prompt to choose between two names for the same document.
    yl_out="$(mktemp -d "$WORK_ROOT/yocto-link.XXXXXX")"
    yl_log="$( cd "$yl_out" && SBOM_SCANNER_IMAGE="$absent_img" \
        bash "$SCAN" --project p --version 1 --target "$yb/linked" --generate-only 2>&1 || true )"
    if printf '%s' "$yl_log" | grep -q "Several image SBOMs"; then
        fail "a link to the image SBOM is not counted as a second SBOM" "$yl_log"
    else
        pass "a link to the image SBOM is not counted as a second SBOM"
    fi

    # With a real choice, the candidates and the reason are on stdout: a CI log
    # that keeps only stdout must still show which one was analyzed.
    ym_out="$(mktemp -d "$WORK_ROOT/yocto-multi.XXXXXX")"
    ym_log="$( cd "$ym_out" && SBOM_SCANNER_IMAGE="$absent_img" \
        bash "$SCAN" --project p --version 1 --target "$yb/mixed" --generate-only 2>/dev/null || true )"
    if printf '%s' "$ym_log" | grep -q "Several image SBOMs" \
       && printf '%s' "$ym_log" | grep -q "old.rootfs.spdx.json" \
       && printf '%s' "$ym_log" | grep -q "new.rootfs.spdx.json  <- analyzing this one"; then
        pass "the candidates and the chosen one are reported on stdout"
    else
        fail "the candidates and the chosen one are reported on stdout" "$ym_log"
    fi

    # An SPDX 2.x image document is only an index: the packages are in the archive
    # beside it. Which of the two situations the user is in decides what they are
    # told, so both are checked.
    mkdir -p "$yb/only22/conf" "$yb/only22/tmp/deploy/images/m1"
    echo 'BBLAYERS = "x"' > "$yb/only22/conf/bblayers.conf"
    printf '%s' "$spdx2" > "$yb/only22/tmp/deploy/images/m1/img.rootfs.spdx.json"
    y2_out="$(mktemp -d "$WORK_ROOT/yocto-22.XXXXXX")"
    y2_log="$( cd "$y2_out" && SBOM_SCANNER_IMAGE="$absent_img" \
        bash "$SCAN" --project p --version 1 --target "$yb/only22" --generate-only 2>&1 || true )"
    if printf '%s' "$y2_log" | grep -q "SPDX 2.x document" \
       && printf '%s' "$y2_log" | grep -q "not beside it" \
       && printf '%s' "$y2_log" | grep -q "spdx.tar.zst"; then
        pass "an SPDX 2.x document with no archive beside it is called out"
    else
        fail "an SPDX 2.x document with no archive beside it is called out" "$y2_log"
    fi

    # A real SPDX 2.x deploy directory holds the archive and nothing else, so the
    # archive alone has to be found and read.
    mkdir -p "$yb/archive-only/conf" "$yb/archive-only/tmp/deploy/images/m1"
    echo 'BBLAYERS = "x"' > "$yb/archive-only/conf/bblayers.conf"
    : > "$yb/archive-only/tmp/deploy/images/m1/img.rootfs.spdx.tar.zst"
    if is_yocto_build_dir "$yb/archive-only" \
       && [ "$(ypick "$yb/archive-only")" = "$yb/archive-only/tmp/deploy/images/m1/img.rootfs.spdx.tar.zst" ]; then
        pass "an archive with no document beside it is the one analyzed"
    else
        fail "archive-only build directory not found" "$(ypick "$yb/archive-only")"
    fi
    ao_out="$(mktemp -d "$WORK_ROOT/yocto-ao.XXXXXX")"
    ao_log="$( cd "$ao_out" && SBOM_SCANNER_IMAGE="$absent_img" \
        bash "$SCAN" --project p --version 1 --target "$yb/archive-only" --generate-only 2>&1 || true )"
    if printf '%s' "$ao_log" | grep -q "packages come from inside this archive" \
       && printf '%s' "$ao_log" | grep -q "Mode: ANALYZE"; then
        pass "an archive-only build directory routes to ANALYZE on the archive"
    else
        fail "archive-only routing wrong" "$ao_log"
    fi

    # A document AND an archive: the document wins (a 3.0 build writes one, a 2.2
    # build writes the other, so this only happens across rebuilds).
    : > "$yb/only22/tmp/deploy/images/m1/img.rootfs.spdx.tar.zst"
    y2b_out="$(mktemp -d "$WORK_ROOT/yocto-22b.XXXXXX")"
    y2b_log="$( cd "$y2b_out" && SBOM_SCANNER_IMAGE="$absent_img" \
        bash "$SCAN" --project p --version 1 --target "$yb/only22" --generate-only 2>&1 || true )"
    if printf '%s' "$y2b_log" | grep -q "packages come from" \
       && printf '%s' "$y2b_log" | grep -q "matched from the CPEs" \
       && printf '%s' "$y2b_log" | grep -q "img.rootfs.spdx.json"; then
        pass "a document beside an archive is still the one analyzed"
    else
        fail "a document beside an archive is still the one analyzed" "$y2b_log"
    fi

    # --firmware with a build directory is refused: it is not an unpacked image,
    # and the Yocto branch must not answer for it with a missing-SBOM message.
    fw_err="$(bash "$SCAN" --project p --version 1 --firmware --target "$yb/nosbom" --generate-only 2>&1 || true)"
    if printf '%s' "$fw_err" | grep -q -- "is a Yocto build directory, not an unpacked image"; then
        pass "--firmware with a build directory reports the firmware error"
    else
        fail "--firmware with a build directory reports the firmware error" "$fw_err"
    fi

    # Machine and image folder names come from the filesystem, and the path is
    # interpolated into an evaluated docker command. A name that would be more
    # than a path there is refused instead of run.
    mkdir -p "$yb/evil/conf" "$yb/evil/tmp/deploy/images/\$(id)"
    echo 'BBLAYERS = "x"' > "$yb/evil/conf/bblayers.conf"
    printf '%s' "$spdx3" > "$yb/evil/tmp/deploy/images/\$(id)/img.rootfs.spdx.json"
    ev_err="$( cd "$WORK_ROOT" && SBOM_SCANNER_IMAGE="$absent_img" \
        bash "$SCAN" --project p --version 1 --target "$yb/evil" --generate-only 2>&1 || true )"
    if printf '%s' "$ev_err" | grep -q "cannot be passed through safely" \
       && ! printf '%s' "$ev_err" | grep -q "uid="; then
        pass "a discovered path with shell syntax in it is refused"
    else
        fail "a discovered path with shell syntax in it is refused" "$ev_err"
    fi
else
    skip "Yocto build-directory CLI guards (docker daemon unavailable)"
fi

# --------------------------------------------------------
# Group 2: helper libraries (host-side, no Docker)
# --------------------------------------------------------
section "Helper libraries (host)"

tmp="$(mktemp -d)"
cat > "$tmp/bom.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:rand",
 "metadata":{"timestamp":"2026-01-01T00:00:00Z"},
 "components":[
   {"name":"z","version":"1","purl":"pkg:x/z@1","licenses":[{"license":{"id":"MIT"}}]},
   {"name":"a","version":"2","purl":"pkg:x/a@2","licenses":[{"license":{"id":"Apache-2.0"}}]},
   {"name":"n","version":"3","purl":"pkg:x/n@3"}]}
EOF

cp "$tmp/bom.json" "$tmp/b2.json"
bash "$LIB/normalize-sbom.sh" "$tmp/bom.json" --stable >/dev/null 2>&1
# mutate only non-semantic fields in b2, then normalize
jq '.serialNumber="urn:uuid:other" | .metadata.timestamp="2026-12-31T23:59:59Z"' "$tmp/b2.json" > "$tmp/b2b.json"
bash "$LIB/normalize-sbom.sh" "$tmp/b2b.json" --stable >/dev/null 2>&1
if diff -q "$tmp/bom.json" "$tmp/b2b.json" >/dev/null 2>&1; then
    pass "normalize --stable is byte-reproducible"
else
    fail "normalize --stable is byte-reproducible"
fi

if [ "$(jq 'has("serialNumber")' "$tmp/bom.json")" = "false" ] \
   && [ "$(jq -r '.metadata.timestamp' "$tmp/bom.json")" = "1970-01-01T00:00:00Z" ] \
   && [ "$(jq -r '.components[0].name' "$tmp/bom.json")" = "a" ]; then
    pass "normalize pins timestamp, drops serial, sorts components"
else
    fail "normalize pins timestamp, drops serial, sorts components"
fi

bash "$LIB/generate-notice.sh" "$tmp/bom.json" "$tmp/out" "Demo" >/dev/null 2>&1
if grep -q "Apache-2.0" "$tmp/out_NOTICE.txt" && grep -q "NOASSERTION" "$tmp/out_NOTICE.txt"; then
    pass "notice groups licenses incl. NOASSERTION"
else
    fail "notice groups licenses incl. NOASSERTION"
fi
if grep -q "<h2>MIT</h2>" "$tmp/out_NOTICE.html"; then
    pass "notice html renders license sections"
else
    fail "notice html renders license sections"
fi

# scan-firmware.sh: present + syntactically valid (host-side, no tools needed)
if [ -f "$LIB/scan-firmware.sh" ] && bash -n "$LIB/scan-firmware.sh" 2>/dev/null; then
    pass "scan-firmware.sh present and parses"
else
    fail "scan-firmware.sh present and parses"
fi
# Its component-merge/dedupe is the core jq logic — verify it standalone.
cat > "$tmp/pkg.cdx.json" <<'EOF'
{"components":[{"name":"zlib","version":"1.2.13","purl":"pkg:deb/zlib@1.2.13"},{"name":"busybox","version":"1.36"}]}
EOF
cat > "$tmp/bin.cdx.json" <<'EOF'
{"components":[{"name":"zlib","version":"1.2.13","purl":"pkg:deb/zlib@1.2.13"},{"name":"openssl","version":"3.0.1"}]}
EOF
pkgc=$(jq -c '[.components[]? | select((.name // "") != "")]' "$tmp/pkg.cdx.json")
binc=$(jq -c '[.components[]? | select((.name // "") != "")]' "$tmp/bin.cdx.json")
merged=$(jq -n --argjson a "$pkgc" --argjson b "$binc" '($a + $b) | group_by(.purl // ((.name // "") + "@" + (.version // ""))) | map(.[0]) | length')
if [ "$merged" = "3" ]; then
    pass "firmware merge dedupes by purl (3 unique of 4)"
else
    fail "firmware merge dedupes by purl (3 unique of 4)" "got $merged"
fi

# The cve.db download progress filter (_cvedb_progress_filter) is gone: the
# CPE index ships in the image, so nothing is downloaded at scan time and
# scan-firmware.sh must no longer emit the progress marker. Guard against it
# coming back, since nothing reads it any more.
if [ -f "$LIB/scan-firmware.sh" ] && grep -q "firmware-cvedb-progress" "$LIB/scan-firmware.sh"; then
    fail "scan-firmware.sh emits firmware-cvedb-progress again; nothing reads it, so remove it"
else
    pass "scan-firmware.sh no longer emits cve.db download progress (bundled CPE index)"
fi
rm -rf "$tmp"

# --------------------------------------------------------
# Group 2b: supplier SBOM analysis libraries (host-side, no Docker)
# Exercises validate-sbom.sh / convert-to-cdx.sh / generate-risk-report.sh
# against tests/fixtures/, matching the design's host-verification plan.
# --------------------------------------------------------
section "Supplier SBOM analysis (host)"

FIX="$REPO/tests/fixtures"
atmp="$(mktemp -d)"

# Good CycloneDX -> pass
bash "$LIB/validate-sbom.sh" "$FIX/good-cyclonedx.json" "$atmp/gc" "demo" >/dev/null 2>&1
if [ "$(jq -r '.result' "$atmp/gc_conformance.json" 2>/dev/null)" = "pass" ]; then
    pass "validate: good CycloneDX -> pass"
else
    fail "validate: good CycloneDX -> pass" "$(jq -c '[.checks[]|select(.required and .status==\"fail\")|.id]' "$atmp/gc_conformance.json" 2>/dev/null)"
fi

# Good SPDX -> pass + conversion yields components + licenses
bash "$LIB/validate-sbom.sh" "$FIX/good-spdx.json" "$atmp/gs" "demo" >/dev/null 2>&1
[ "$(jq -r '.result' "$atmp/gs_conformance.json" 2>/dev/null)" = "pass" ] \
    && pass "validate: good SPDX -> pass" || fail "validate: good SPDX -> pass"
bash "$LIB/convert-to-cdx.sh" "$FIX/good-spdx.json" "$atmp/gs_bom.json" >/dev/null 2>&1
ncdx=$(jq '[.components[]?]|length' "$atmp/gs_bom.json" 2>/dev/null || echo 0)
if jq -e '.bomFormat=="CycloneDX"' "$atmp/gs_bom.json" >/dev/null 2>&1 && [ "${ncdx:-0}" -gt 0 ]; then
    pass "convert: SPDX -> CycloneDX with components ($ncdx)"
else
    fail "convert: SPDX -> CycloneDX with components" "got $ncdx"
fi
if [ "$(jq -r '[.components[].licenses[]?.license.id]|length' "$atmp/gs_bom.json" 2>/dev/null || echo 0)" -gt 0 ]; then
    pass "convert: SPDX licenses preserved"
else
    fail "convert: SPDX licenses preserved"
fi

# Defective SBOMs -> fail with the specific violated check + non-empty missing list where applicable
check_bad() {
    local fixture="$1" expect_id="$2" label="$3"
    bash "$LIB/validate-sbom.sh" "$FIX/$fixture" "$atmp/b" "demo" >/dev/null 2>&1
    local res fails
    res=$(jq -r '.result' "$atmp/b_conformance.json" 2>/dev/null)
    fails=$(jq -rc '[.checks[]|select(.required and .status=="fail")|.id]' "$atmp/b_conformance.json" 2>/dev/null)
    if [ "$res" = "fail" ] && printf '%s' "$fails" | grep -q "\"$expect_id\""; then
        pass "validate: $label -> fail ($expect_id)"
    else
        fail "validate: $label -> fail ($expect_id)" "result=$res fails=$fails"
    fi
}
check_bad bad-nopurl-cyclonedx.json  purl        "missing PURL"
check_bad bad-notools-cyclonedx.json tools       "no tools"
check_bad bad-nodeps-cyclonedx.json  transitive  "no dependencies"

# Nothing to measure is not a coverage failure. pct() returns 0 on an empty
# denominator to avoid dividing by zero, and comparing that placeholder against
# the minimum used to fail the purl check for a field that had no subject,
# while its sibling name-version passed the same input, because it asks whether
# the missing list is empty rather than whether a percentage clears a bar. The
# two must agree. Both now report the state as not-applicable rather than as met,
# so an empty denominator no longer counts toward coverage. Covered for both JSON
# formats and for a BOM whose only components are data (a training dataset
# carries no purl: purl defines no type for one).
empty_denominator() {
    local label="$1" src="$2" filter="$3"
    jq "$filter" "$src" > "$atmp/empty-src.json"
    bash "$LIB/validate-sbom.sh" "$atmp/empty-src.json" "$atmp/ed" "demo" >/dev/null 2>&1
    local nv purl nv_na purl_na
    nv=$(jq -r '.checks[]|select(.id=="name-version")|.status' "$atmp/ed_conformance.json" 2>/dev/null)
    purl=$(jq -r '.checks[]|select(.id=="purl")|.status' "$atmp/ed_conformance.json" 2>/dev/null)
    nv_na=$(jq -r '.checks[]|select(.id=="name-version")|.naKind // ""' "$atmp/ed_conformance.json" 2>/dev/null)
    purl_na=$(jq -r '.checks[]|select(.id=="purl")|.naKind // ""' "$atmp/ed_conformance.json" 2>/dev/null)
    if [ "$nv" = "$purl" ] && [ "$nv" != "fail" ] && \
       [ "$nv_na" = "not-applicable" ] && [ "$purl_na" = "not-applicable" ]; then
        pass "validate: $label -> coverage checks agree (both not-applicable)"
    else
        fail "validate: $label -> coverage checks agree" \
             "name-version=$nv/$nv_na purl=$purl/$purl_na"
    fi
}
empty_denominator "CycloneDX with no components" "$FIX/good-cyclonedx.json" '.components = []'
empty_denominator "CycloneDX with only data components" "$FIX/aibom-datasets-1_7.json" \
    '.components = [.components[] | select(.type=="data")]'
empty_denominator "SPDX with no packages" "$FIX/good-spdx.json" '.packages = []'
# The guard must not soften a real gap: a BOM that HAS packages and is missing
# their purls still fails (check_bad above pins this for bad-nopurl).

# pkg:generic is advisory (eff9a9a): it no longer fails conformance, but is
# surfaced as an untraceable-component warning carrying a count.
bash "$LIB/validate-sbom.sh" "$FIX/bad-generic-cyclonedx.json" "$atmp/bg" "demo" >/dev/null 2>&1
bg_gen=$(jq -r '.checks[]|select(.id=="no-generic")|.status' "$atmp/bg_conformance.json" 2>/dev/null)
bg_unt=$(jq -r '.untraceableComponents // 0' "$atmp/bg_conformance.json" 2>/dev/null)
if [ "$bg_gen" = "warn" ] && [ "${bg_unt:-0}" -gt 0 ]; then
    pass "validate: pkg:generic -> advisory warn + untraceable count"
else
    fail "validate: pkg:generic -> advisory warn" "no-generic=$bg_gen untraceable=$bg_unt"
fi

# Missing list populated for the no-PURL case
bash "$LIB/validate-sbom.sh" "$FIX/bad-nopurl-cyclonedx.json" "$atmp/mp" "demo" >/dev/null 2>&1
if jq -e '.checks[]|select(.id=="purl")|.missing|index("mysterylib")' "$atmp/mp_conformance.json" >/dev/null 2>&1; then
    pass "validate: missing-PURL report lists the offending component"
else
    fail "validate: missing-PURL report lists the offending component"
fi

# Risk report: re-aggregate a fail-conformance + synthetic Trivy findings.
# Use a fixture with a real mandatory failure (missing PURL) so the report has
# an unmet conformance item to surface — pkg:generic alone is advisory now.
bash "$LIB/validate-sbom.sh" "$FIX/bad-nopurl-cyclonedx.json" "$atmp/rr" "demo" >/dev/null 2>&1
cat > "$atmp/rr_security.json" <<'EOF'
{"Results":[{"Vulnerabilities":[
 {"VulnerabilityID":"CVE-2024-0001","PkgName":"express","InstalledVersion":"4.18.2","Severity":"CRITICAL","FixedVersion":"4.19.0"},
 {"VulnerabilityID":"CVE-2024-0002","PkgName":"lodash","InstalledVersion":"4.17.21","Severity":"HIGH","FixedVersion":""}
]}]}
EOF
printf 'License: MIT\n' > "$atmp/rr_NOTICE.txt"
bash "$LIB/generate-risk-report.sh" "$atmp/rr" "demo" ANALYZE >/dev/null 2>&1
if grep -q "7 days" "$atmp/rr_risk-report.md" && grep -q "30 days" "$atmp/rr_risk-report.md"; then
    pass "risk report: Critical-7d / High-30d deadlines present (md, en default)"
else
    fail "risk report: Critical-7d / High-30d deadlines present (md, en default)"
fi
if grep -q "7 days" "$atmp/rr_risk-report.html" && grep -q "30 days" "$atmp/rr_risk-report.html"; then
    pass "risk report: deadlines present (html, en default)"
else
    fail "risk report: deadlines present (html, en default)"
fi
if grep -qE "Critical \| High" "$atmp/rr_risk-report.md" && grep -q "CVE-2024-0001" "$atmp/rr_risk-report.md"; then
    pass "risk report: severity table + CVE rows present"
else
    fail "risk report: severity table + CVE rows present"
fi
if grep -q "Unmet conformance check" "$atmp/rr_risk-report.md"; then
    pass "risk report: surfaces unmet conformance items (en default)"
else
    fail "risk report: surfaces unmet conformance items (en default)"
fi
# REPORT_LANG=ko renders the same report in Korean (deadlines + unmet-items note).
REPORT_LANG=ko bash "$LIB/generate-risk-report.sh" "$atmp/rr" "demo" ANALYZE >/dev/null 2>&1
if grep -q "7일 이내" "$atmp/rr_risk-report.md" && grep -q "30일 이내" "$atmp/rr_risk-report.md" \
   && grep -q "적합성 검사 미충족 항목" "$atmp/rr_risk-report.md" && grep -q 'lang="ko"' "$atmp/rr_risk-report.html"; then
    pass "risk report (ko): deadlines + unmet-items note localized"
else
    fail "risk report (ko): deadlines + unmet-items note localized"
fi
rm -rf "$atmp"

# Self-generated risk report (no conformance artifact) — the all-modes default.
# Without a *_conformance.json the report must drop the conformance check section
# and retitle to the open-source risk report with sections renumbered
# from 1. English is the default; REPORT_LANG=ko swaps to Korean.
stmp="$(mktemp -d)"
cat > "$stmp/self_security.json" <<'EOF'
{"Results":[{"Vulnerabilities":[
 {"VulnerabilityID":"CVE-2025-0001","PkgName":"openssl","InstalledVersion":"3.0.0","Severity":"CRITICAL","FixedVersion":"3.0.1"}
]}]}
EOF
printf 'License: MIT\nLicense: Apache-2.0\n' > "$stmp/self_NOTICE.txt"
bash "$LIB/generate-risk-report.sh" "$stmp/self" "SelfApp" >/dev/null 2>&1
if grep -q "Open-source risk report" "$stmp/self_risk-report.md" \
   && ! grep -q "Requirements met" "$stmp/self_risk-report.md"; then
    pass "risk report (self): titled Open-source risk report, no conformance check section"
else
    fail "risk report (self): titled Open-source risk report, no conformance check section"
fi
if grep -q "## 1. Vulnerability" "$stmp/self_risk-report.md" \
   && grep -q "7 days" "$stmp/self_risk-report.md" && grep -q "CVE-2025-0001" "$stmp/self_risk-report.md"; then
    pass "risk report (self): renumbered from 1, vuln table present"
else
    fail "risk report (self): renumbered from 1, vuln table present"
fi
if grep -q "<h1>Open-source risk report</h1>" "$stmp/self_risk-report.html"; then
    pass "risk report (self): html titled Open-source risk report"
else
    fail "risk report (self): html titled Open-source risk report"
fi
REPORT_LANG=ko bash "$LIB/generate-risk-report.sh" "$stmp/self" "SelfApp" >/dev/null 2>&1
if grep -q "오픈소스 위험 보고서" "$stmp/self_risk-report.md" \
   && ! grep -q "요구사항 충족" "$stmp/self_risk-report.md" \
   && grep -q "<h1>오픈소스 위험 보고서</h1>" "$stmp/self_risk-report.html"; then
    pass "risk report (self, ko): titled 오픈소스 위험 보고서, no 적합성 검사 section"
else
    fail "risk report (self, ko): titled 오픈소스 위험 보고서, no 적합성 검사 section"
fi
rm -rf "$stmp"

# --------------------------------------------------------
# Group 3: full source-scan E2E (requires image)
# --------------------------------------------------------
section "Source scan E2E"

if [ "$have_image" != 1 ]; then
    skip "source scan group (scanner image '$SCANNER_IMG' not available)"
else
    # 3a: nodejs --all -> 6 artifacts, valid SBOM. The lock-less fixture, not
    # examples/nodejs (which has a lock file and is read statically): 3a to 3a3
    # check what the build path produces (copyright lines from the installed
    # packages, BOMLENS_NODE_FULL_GRAPH reaching build-prep.sh).
    nodesrc="$REPO/tests/fixtures/node-no-lock"
    if [ -d "$nodesrc" ]; then
        w="$(run_source_scan "$nodesrc" --all)"
        ok=1
        [ -f "$w/testapp_1.0_bom.json" ] || { ok=0; }
        if [ "$ok" = 1 ] && jq -e '.bomFormat=="CycloneDX"' "$w/testapp_1.0_bom.json" >/dev/null 2>&1; then :; else ok=0; fi
        if [ "$ok" = 1 ]; then pass "nodejs --all: SBOM is valid CycloneDX"; else fail "nodejs --all: SBOM is valid CycloneDX" "$(tail -3 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"; fi

        ncomp=$(jq '[.components[]?]|length' "$w/testapp_1.0_bom.json" 2>/dev/null || echo 0)
        if [ "${ncomp:-0}" -gt 0 ]; then pass "nodejs SBOM has components ($ncomp)"; else fail "nodejs SBOM has components" "got $ncomp"; fi

        [ -f "$w/testapp_1.0_NOTICE.txt" ] && [ -f "$w/testapp_1.0_NOTICE.html" ] \
            && pass "nodejs --all: notice files produced" || fail "nodejs --all: notice files produced"
        # The installed packages' license files carry the attribution; it must reach the NOTICE.
        grep -q "^ *Copyright: ." "$w/testapp_1.0_NOTICE.txt" 2>/dev/null \
            && pass "nodejs --all: NOTICE prints copyright lines read from the installed packages" \
            || fail "nodejs --all: NOTICE prints copyright lines read from the installed packages"
        [ -f "$w/testapp_1.0_security.json" ] && [ -f "$w/testapp_1.0_security.md" ] && [ -f "$w/testapp_1.0_security.html" ] \
            && pass "nodejs --all: security files produced" || fail "nodejs --all: security files produced"

        if [ -f "$w/testapp_1.0_security.json" ] && jq -e '.Results' "$w/testapp_1.0_security.json" >/dev/null 2>&1; then
            pass "security json is valid Trivy output"
        else
            fail "security json is valid Trivy output"
        fi
        # Risk report is now generated in SOURCE mode too (not only ANALYZE).
        if [ -f "$w/testapp_1.0_risk-report.md" ] && [ -f "$w/testapp_1.0_risk-report.html" ] \
           && grep -q "Open-source risk report" "$w/testapp_1.0_risk-report.md"; then
            pass "nodejs SOURCE: Open-source risk report generated (all-modes default)"
        else
            fail "nodejs SOURCE: Open-source risk report generated (all-modes default)"
        fi
        # Conformance check now runs on generation modes too (not only ANALYZE/AI SBOM).
        [ -f "$w/testapp_1.0_conformance.json" ] && pass "nodejs SOURCE: conformance artifact generated" || fail "nodejs SOURCE: conformance artifact generated"
        rm -rf "$w"

        # 3a2: BOMLENS_NODE_FULL_GRAPH=1 set on the host reaches build-prep.sh in the
        # cdxgen container, so the production-only filter is skipped and the
        # dev-plus-production graph is larger than the default one above.
        w="$(BOMLENS_NODE_FULL_GRAPH=1 run_source_scan "$nodesrc")"
        nfull=$(jq '[.components[]?]|length' "$w/testapp_1.0_bom.json" 2>/dev/null || echo 0)
        if [ "${ncomp:-0}" -gt 0 ] && [ "${nfull:-0}" -gt "$ncomp" ]; then
            pass "nodejs BOMLENS_NODE_FULL_GRAPH=1 keeps the full graph ($nfull > $ncomp)"
        else
            fail "nodejs BOMLENS_NODE_FULL_GRAPH=1 keeps the full graph" "full=$nfull default=$ncomp"; show_log_if_verbose "$w"
        fi
        rm -rf "$w"

        # 3a3: re-scanning the same project/version reuses the output folder.
        # A CLI SOURCE scan writes its SBOM in two containers -- stage 1
        # (cdxgen) here on the host, stage 2 (POSTPROCESS, entrypoint.sh)
        # after -- and entrypoint.sh's stale-artifact cleanup runs at stage
        # 2's startup. Regression: it could not tell stage 1's own
        # just-written SBOM apart from a leftover of the PREVIOUS scan at the
        # same project/version, and deleted it, so POSTPROCESS immediately
        # failed with "SBOM not found for post-processing".
        rescan_dir="$(mktemp -d "$WORK_ROOT/rescan.XXXXXX")"
        cp -R "$nodesrc/." "$rescan_dir/" 2>/dev/null
        ( cd "$rescan_dir" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
            --project rescan --version 1.0 --generate-only ) > "$rescan_dir/_scan1.log" 2>&1
        first_n=$(jq '[.components[]?]|length' "$rescan_dir/rescan_1.0_bom.json" 2>/dev/null || echo 0)
        # Second scan with different options (--no-report), same project/version,
        # same folder: stage 1's fresh SBOM must survive, and the first scan's
        # now-stale notice/security/risk-report artifacts must be cleaned.
        ( cd "$rescan_dir" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
            --project rescan --version 1.0 --generate-only --no-report ) > "$rescan_dir/_scan2.log" 2>&1
        second_n=$(jq '[.components[]?]|length' "$rescan_dir/rescan_1.0_bom.json" 2>/dev/null || echo 0)
        if [ -f "$rescan_dir/rescan_1.0_bom.json" ] && [ "${first_n:-0}" -gt 0 ] && [ "${second_n:-0}" -eq "${first_n:-0}" ]; then
            pass "re-scanning the same project/version: stage 1's own SBOM survives stage 2's cleanup ($second_n components)"
        else
            fail "re-scan lost the SBOM (stage 2 cleanup deleted stage 1's own output)" \
                "first=$first_n second=$second_n; $(tail -5 "$rescan_dir/_scan2.log" 2>/dev/null)"
            show_log_if_verbose "$rescan_dir"
        fi
        if [ -f "$rescan_dir/rescan_1.0_NOTICE.txt" ] || [ -f "$rescan_dir/rescan_1.0_security.json" ]; then
            fail "re-scan with --no-report left the previous run's notice/security artifacts behind"
        else
            pass "re-scan with different options cleans the previous run's now-stale artifacts"
        fi
        rm -rf "$rescan_dir"
    else
        skip "nodejs example not found"
    fi

    # 3b: python --notice
    pysrc="$EXAMPLES/python"
    if [ -d "$pysrc" ]; then
        w="$(run_source_scan "$pysrc" --notice)"
        if [ -f "$w/testapp_1.0_NOTICE.txt" ] && [ -s "$w/testapp_1.0_NOTICE.txt" ]; then
            pass "python --notice: non-empty notice"
        else
            fail "python --notice: non-empty notice" "$(tail -3 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
        fi
        rm -rf "$w"
    else
        skip "python example not found"
    fi

    # 3c: byte-stable reproducibility across two independent scans
    gosrc="$EXAMPLES/go"
    if [ -d "$gosrc" ]; then
        w1="$(run_source_scan "$gosrc" --byte-stable)"
        w2="$(run_source_scan "$gosrc" --byte-stable)"
        if [ -f "$w1/testapp_1.0_bom.json" ] && [ -f "$w2/testapp_1.0_bom.json" ]; then
            if diff -q "$w1/testapp_1.0_bom.json" "$w2/testapp_1.0_bom.json" >/dev/null 2>&1; then
                pass "go --byte-stable: two scans byte-identical"
            else
                echo "    [diag] go --byte-stable diff (sorted-key, first 50 lines):"
                diff <(jq -S . "$w1/testapp_1.0_bom.json" 2>/dev/null) \
                     <(jq -S . "$w2/testapp_1.0_bom.json" 2>/dev/null) | head -50 | sed 's/^/    /'
                fail "go --byte-stable: two scans byte-identical"
            fi
        else
            fail "go --byte-stable: SBOMs generated" "$(tail -3 "$w1/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w1"
        fi
        rm -rf "$w1" "$w2"
    else
        skip "go example not found"
    fi

    # 3d: go.mod requiring a newer Go than the cdxgen Go image carries. The image
    # pins GOTOOLCHAIN=local, so without a toolchain download `go list` fails and
    # the transitive dependency (spf13/pflag, pulled in by cobra) is missing.
    gotc="$REPO/tests/fixtures/go-newer-toolchain"
    if [ -d "$gotc" ]; then
        w="$(run_source_scan "$gotc")"
        if jq -e '[.components[]?.purl // empty] | any(startswith("pkg:golang/github.com/spf13/pflag@"))' \
               "$w/testapp_1.0_bom.json" >/dev/null 2>&1; then
            pass "go newer toolchain: transitive dependency resolved (spf13/pflag)"
        else
            fail "go newer toolchain: transitive dependency resolved (spf13/pflag)" "$(tail -3 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
        fi
        # The module cache's license files carry the attribution; it must reach the SBOM.
        if jq -e '[.components[]? | select((.purl // "") | startswith("pkg:golang/")) | select(.copyright)] | length > 0' \
               "$w/testapp_1.0_bom.json" >/dev/null 2>&1; then
            pass "go newer toolchain: copyright read from the module cache"
        else
            fail "go newer toolchain: copyright read from the module cache" "$(grep 'copyright:' "$w/_scan.log" 2>/dev/null | tail -3)"
        fi
        rm -rf "$w"
    else
        skip "go-newer-toolchain fixture not found"
    fi

    # 3g: cdxgen up to 13.3.0 crashed on a `retract (` block right after a
    # `replace (` block (getGoPkgComponent built a purl with no name), and the
    # CLI fell back to syft. cdxgen 13.5.0 reads this go.mod, so the scan
    # stays on cdxgen. The syft fallback itself is covered by
    # test-engine-contract.sh.
    gra="$REPO/tests/fixtures/go-retract-after-replace"
    if [ -d "$gra" ]; then
        w="$(run_source_scan "$gra")"
        if jq -e '([.components[]?.purl // empty] | any(startswith("pkg:golang/github.com/spf13/cobra@")))
                  and ([.metadata.properties[]? | select(.name=="bomlens:sbom-tool-degraded")] | length == 0)' \
               "$w/testapp_1.0_bom.json" >/dev/null 2>&1; then
            pass "go retract-after-replace: cdxgen reads the go.mod and finds cobra"
        else
            fail "go retract-after-replace: cdxgen reads the go.mod and finds cobra" "$(tail -5 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
        fi
        if grep -qE 'TypeError|Invalid purl|Schema validation failed' "$w/_scan.log" 2>/dev/null; then
            fail "go retract-after-replace: raw cdxgen stack trace reached the terminal output" "$(grep -E 'TypeError|Invalid purl|Schema validation failed' "$w/_scan.log")"
        else
            pass "go retract-after-replace: no raw cdxgen stack trace in the terminal output"
        fi
        rm -rf "$w"
    else
        skip "go-retract-after-replace fixture not found"
    fi

    # 3g2: --maven-args. The fixture lists commons-lang3 and has a profile,
    # extra, that adds commons-codec: without the profile only the first is in
    # the SBOM, with -Pextra both are, and the log shows the arguments.
    mvp="$REPO/tests/fixtures/maven-profile"
    if [ -d "$mvp" ]; then
        w0="$(run_source_scan "$mvp")"
        w1="$(run_source_scan "$mvp" --maven-args "-Pextra")"
        has() {  # <sbom> <artifact>
            jq -e --arg n "$2" '[.components[]? | select(.name == $n)] | length > 0' "$1" >/dev/null 2>&1
        }
        if has "$w0/testapp_1.0_bom.json" commons-lang3 && ! has "$w0/testapp_1.0_bom.json" commons-codec; then
            pass "maven profile: without -Pextra the SBOM lists commons-lang3 and not commons-codec"
        else
            fail "maven profile: without -Pextra the SBOM lists commons-lang3 and not commons-codec" "$(tail -5 "$w0/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w0"
        fi
        if has "$w1/testapp_1.0_bom.json" commons-lang3 && has "$w1/testapp_1.0_bom.json" commons-codec; then
            pass "maven profile: with --maven-args -Pextra the SBOM lists commons-lang3 and commons-codec"
        else
            fail "maven profile: with --maven-args -Pextra the SBOM lists commons-lang3 and commons-codec" "$(tail -5 "$w1/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w1"
        fi
        if grep -q 'extra arguments from BOMLENS_MAVEN_ARGS: -Pextra' "$w1/testapp_1.0_cdxgen.log" 2>/dev/null; then
            pass "maven profile: the cdxgen log names the extra arguments"
        else
            fail "maven profile: the cdxgen log names the extra arguments" "$(head -5 "$w1/testapp_1.0_cdxgen.log" 2>/dev/null)"
        fi
        rm -rf "$w0" "$w1"
    else
        skip "maven-profile fixture not found"
    fi

    # 3h: the web UI's SOURCE mode without a docker.sock (its own no-cdxgen
    # path, entrypoint.sh's "else" branch) against a Node project with real
    # declared dependencies (tests/fixtures/node-no-lock) but no lockfile: syft
    # has nothing to read and resolves none of them. Runs the scanner image
    # directly, not through bomlens.sh (which always has docker.sock), to
    # exercise this exact branch with a real image rather than a stub. The
    # scan now fails with guidance instead of reporting a near-empty SBOM as
    # a successful, complete result when the fallback resolves none of the
    # project's own dependencies.
    ndocker="$REPO/tests/fixtures/node-no-lock"
    if [ -d "$ndocker" ]; then
        w="$(mktemp -d "$WORK_ROOT/nodocker.XXXXXX")"
        docker run --rm -v "$ndocker":/src:ro -v "$w":/host-output -w /host-output \
            -e MODE=SOURCE -e PROJECT_NAME=nodocktest -e PROJECT_VERSION=1.0 \
            "$SCANNER_IMG" > "$w/_scan.log" 2>&1
        rc=$?
        if [ "$rc" -ne 0 ] \
            && grep -q "docker.sock/CLI/host-path unavailable" "$w/_scan.log" \
            && grep -q "declared dependencies" "$w/_scan.log" \
            && [ ! -f "$w/nodocktest_1.0_bom.json" ]; then
            pass "no-docker syft fallback: a 0-coverage result is discarded and the scan fails with guidance"
        else
            fail "no-docker syft fallback: a 0-coverage result is discarded and the scan fails with guidance" "rc=$rc $(tail -10 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
        fi
        rm -rf "$w"
    else
        skip "tests/fixtures/node-no-lock not found"
    fi

    # 3d': the same direct run on a tree whose lock file covers it. It is read as it
    # is, with no docker socket and no build: the components come from the lock
    # file, the SBOM says it was read statically, and the lock file entry itself
    # is not one of the components.
    w="$(mktemp -d "$WORK_ROOT/static.XXXXXX")"; mkdir -p "$w/src" "$w/out"
    printf '{"name":"a","version":"1.0.0","dependencies":{"ms":"2.1.2"}}' > "$w/src/package.json"
    printf '{"name":"a","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"a","version":"1.0.0","dependencies":{"ms":"2.1.2"}},"node_modules/ms":{"version":"2.1.2","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.2.tgz"}}}' > "$w/src/package-lock.json"
    docker run --rm -v "$w/src":/src:ro -v "$w/out":/host-output -w /host-output \
        -e MODE=SOURCE -e PROJECT_NAME=statictest -e PROJECT_VERSION=1.0 -e UPLOAD_ENABLED=false \
        "$SCANNER_IMG" > "$w/_scan.log" 2>&1
    rc=$?
    sb="$w/out/statictest_1.0_bom.json"
    if [ "$rc" -eq 0 ] && grep -q "static: source dir" "$w/_scan.log" && [ -f "$sb" ] \
        && [ "$(jq -r '[.components[]|select(.purl=="pkg:npm/ms@2.1.2")]|length' "$sb")" = "1" ] \
        && [ "$(jq -r '[.components[]|select((.purl // "")=="")]|length' "$sb")" = "0" ] \
        && [ "$(jq -r '[.metadata.properties[]?|select(.name=="bomlens:detection")|.value]|first' "$sb")" = "static" ]; then
        pass "no-docker static read: a lock file that covers the tree is read as it is, with no build"
    else
        fail "no-docker static read: a lock file that covers the tree is read as it is, with no build" "rc=$rc $(tail -8 "$w/_scan.log" 2>/dev/null | tr '\n' '|')"
    fi
    rm -rf "$w"

    # 3e: interrupt regression, driven through the real script path (not a
    # stub): interrupt a SOURCE scan while cdxgen is actually mid-resolve and
    # confirm neither the cdxgen container nor build artifacts in the source
    # tree survive it. swiftsrc has no committed Package.resolved, so cdxgen
    # takes the real network-resolve path (git-clones its two dependencies)
    # instead of the near-instant committed-lockfile fast path, giving the
    # interrupt a real window to land in.
    swiftsrc="$EXAMPLES/swift"
    if [ -d "$swiftsrc" ]; then
        # Pull the cdxgen swift image outside the timed window below: this is
        # the only test in this file that uses it, so on a fresh CI runner
        # (no local layer cache) the pull itself can take longer than a
        # resolve step would, and the wait below is measuring build-prep.sh's
        # own responsiveness, not network/registry variance.
        docker pull -q "ghcr.io/cdxgen/cdxgen-debian-swift:${CDXGEN_TAG:-13.8.0}" >/dev/null 2>&1
        w="$(mktemp -d "$WORK_ROOT/interrupt.XXXXXX")"
        out="$(mktemp -d "$WORK_ROOT/interrupt-out.XXXXXX")"
        cp -R "$swiftsrc/." "$w/"
        ( cd "$w" && git init -q && printf '.build/\n' > .gitignore \
              && git add -A && git -c user.email=t@t -c user.name=t commit -q -m init )
        ( cd "$w" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
              --project interrupttest --version 1.0 --generate-only --output-dir "$out" ) \
            > "$out/_scan.log" 2>&1 &
        scan_pid=$!

        # examples/swift has no committed Package.resolved, so build-prep.sh
        # itself runs a real `swift package resolve` (cloning its two
        # dependencies from GitHub) before cdxgen even starts — budget for
        # that network step too, not just the image pull above.
        #
        # Stage 1's own output goes to a log file, not the terminal, so the
        # "cdxgen" trace is no longer in _scan.log itself; the terminal only
        # gets that log file's path (the "(live log: <path>; ...)" line). Wait
        # for that line first, then poll the file it names for the same cdxgen
        # marker as before.
        n=0
        stage1_log=""
        while [ -z "$stage1_log" ] && [ "$n" -lt 1200 ]; do
            stage1_log="$(sed -n 's/^ *(live log: \([^;]*\);.*$/\1/p' "$out/_scan.log" 2>/dev/null | head -1)"
            if [ -z "$stage1_log" ]; then sleep 0.1; n=$((n + 1)); fi
        done
        while [ -n "$stage1_log" ] && ! grep -q '\[build-prep\] cdxgen' "$stage1_log" 2>/dev/null && [ "$n" -lt 1200 ]; do
            sleep 0.1; n=$((n + 1))
        done

        if [ -z "$stage1_log" ] || ! grep -q '\[build-prep\] cdxgen' "$stage1_log" 2>/dev/null; then
            fail "scan never reached the cdxgen stage within 120s (test setup, not the fix)" \
                 "$(tail -20 "$out/_scan.log") $(tail -20 "$stage1_log" 2>/dev/null)"
            kill -KILL "$scan_pid" 2>/dev/null
        else
            kill -TERM "$scan_pid" 2>/dev/null
            n=0
            while kill -0 "$scan_pid" 2>/dev/null && [ "$n" -lt 400 ]; do sleep 0.1; n=$((n + 1)); done
            if kill -0 "$scan_pid" 2>/dev/null; then
                fail "interrupted bomlens.sh did not exit within 40s of SIGTERM"
                kill -KILL "$scan_pid" 2>/dev/null
            else
                pass "interrupted bomlens.sh exited promptly"
            fi

            # small grace: --rm's own removal can lag a moment behind `docker
            # stop` returning.
            leftover=""
            n=0
            while [ "$n" -lt 30 ]; do
                leftover=$(docker ps -a --format '{{.Names}}' | grep '^bomlens-scan-' || true)
                [ -z "$leftover" ] && break
                sleep 0.2; n=$((n + 1))
            done
            if [ -z "$leftover" ]; then
                pass "no bomlens-scan-* container left running after the interrupt"
            else
                fail "a bomlens-scan-* container was left behind after the interrupt" "$leftover"
                docker rm -f $leftover >/dev/null 2>&1 || true
            fi

            if [ -z "$(cd "$w" && git status --ignored --short)" ]; then
                pass "the source tree is clean (git status --ignored) after the interrupt"
            else
                fail "the source tree is not clean after the interrupt" \
                     "$(cd "$w" && git status --ignored --short)"
            fi
        fi
        rm -rf "$w" "$out"
    else
        skip "swift example not found"
    fi

    # 3f: manifests under tests/ and examples/ and the .github/workflows actions
    # are left out by default and listed in the SBOM; the root requirements.txt
    # still counts. BOMLENS_INCLUDE_NON_SHIPPED=1 keeps them.
    nsm="$REPO/tests/fixtures/non-shipped-manifests"
    if [ -d "$nsm" ]; then
        w="$(run_source_scan "$nsm")"
        if jq -e '([.components[]?.purl // empty]) as $p
                  | ($p | any(startswith("pkg:pypi/six@")))
                    and (($p | any(test("bomlens-test-fixture-only|bomlens-example-only|pkg:github/actions/checkout"))) | not)
                    and (([.metadata.properties[]? | select(.name=="bomlens:excluded-manifests") | .value][0] // "")
                         | contains("tests/fixtures/requirements.txt"))' \
               "$w/testapp_1.0_bom.json" >/dev/null 2>&1; then
            pass "non-shipped manifests and workflows left out and recorded"
        else
            fail "non-shipped manifests and workflows left out and recorded" "$(tail -3 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
        fi
        rm -rf "$w"
        w="$(BOMLENS_INCLUDE_NON_SHIPPED=1 run_source_scan "$nsm")"
        if jq -e '[.components[]?.purl // empty] | any(startswith("pkg:pypi/bomlens-test-fixture-only@"))' \
               "$w/testapp_1.0_bom.json" >/dev/null 2>&1; then
            pass "BOMLENS_INCLUDE_NON_SHIPPED=1 keeps the non-shipped manifests"
        else
            fail "BOMLENS_INCLUDE_NON_SHIPPED=1 keeps the non-shipped manifests" "$(tail -3 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
        fi
        rm -rf "$w"
    else
        skip "non-shipped-manifests fixture not found"
    fi
fi

# --------------------------------------------------------
# Group 3b: source ingestion E2E — ZIP archive + offline git clone
# --------------------------------------------------------
section "Source ingestion E2E (zip + git)"
if [ "$have_image" != 1 ]; then
    skip "ingestion scan (scanner image not available)"
else
    # ZIP: archive an example, then scan the .zip (auto-extract -> SOURCE).
    if command -v zip >/dev/null 2>&1 && [ -d "$EXAMPLES/nodejs" ]; then
        z="$(mktemp -d "$WORK_ROOT/zip.XXXXXX")"
        ( cd "$EXAMPLES" && zip -qr "$z/app.zip" nodejs )
        ( cd "$z" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
            --project ziptest --version 1.0 --target app.zip --all --generate-only ) > "$z/_scan.log" 2>&1
        if [ -f "$z/ziptest_1.0_bom.json" ] && jq -e '.bomFormat=="CycloneDX"' "$z/ziptest_1.0_bom.json" >/dev/null 2>&1; then
            pass "zip ingestion: extracted + scanned to valid SBOM"
        else
            fail "zip ingestion: extracted + scanned to valid SBOM" "$(tail -3 "$z/_scan.log" 2>/dev/null)"; show_log_if_verbose "$z"
        fi
        if [ -f "$z/ziptest_1.0_risk-report.md" ]; then
            pass "zip ingestion: risk-report produced"
        else
            fail "zip ingestion: risk-report produced"
        fi
        # the temp extraction dir must be cleaned up (only artifacts remain).
        # build-prep chowns the scanned tree back to the host user so the host can
        # remove the root-created build files; this guards that path.
        if ! ls -d "$z"/.sbom-arc.* >/dev/null 2>&1; then
            pass "zip ingestion: temp extraction dir cleaned up"
        else
            echo "    [diag] leftover .sbom-arc contents (ownership):"
            ls -la "$z"/.sbom-arc.*/ 2>/dev/null | head -8 | sed 's/^/    /'
            fail "zip ingestion: temp extraction dir cleaned up"
        fi
        rm -rf "$z"
    else
        skip "zip ingestion (zip command or nodejs example unavailable)"
    fi

    # GIT: build a local bare repo (offline, no network) and clone via file://.
    if command -v git >/dev/null 2>&1 && [ -d "$EXAMPLES/nodejs" ]; then
        g="$(mktemp -d "$WORK_ROOT/git.XXXXXX")"
        ( cd "$g" && git init -q proj && cp -R "$EXAMPLES/nodejs/." proj/ \
          && cd proj && git config user.email t@t && git config user.name t \
          && git add -A && git commit -qm init )
        ( cd "$g" && git clone -q --bare proj fixture.git )
        ( cd "$g" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
            --project gittest --version 1.0 --git "file://$g/fixture.git" --all --generate-only ) > "$g/_scan.log" 2>&1
        if [ -f "$g/gittest_1.0_bom.json" ] && jq -e '.bomFormat=="CycloneDX"' "$g/gittest_1.0_bom.json" >/dev/null 2>&1; then
            pass "git ingestion: cloned + scanned to valid SBOM"
        else
            fail "git ingestion: cloned + scanned to valid SBOM" "$(tail -3 "$g/_scan.log" 2>/dev/null)"; show_log_if_verbose "$g"
        fi
        if [ -f "$g/gittest_1.0_risk-report.md" ]; then
            pass "git ingestion: risk-report produced"
        else
            fail "git ingestion: risk-report produced"
        fi
        rm -rf "$g"
    else
        skip "git ingestion (git command or nodejs example unavailable)"
    fi

    # GIT + commit SHA: `clone --branch` only resolves a branch or tag on the
    # remote, so a commit SHA (documented as accepted alongside them, cli.md:27)
    # failed every time before the fix. Same offline bare-repo fixture as above,
    # --branch given the commit's own SHA instead of a branch name.
    if command -v git >/dev/null 2>&1 && [ -d "$EXAMPLES/nodejs" ]; then
        gc="$(mktemp -d "$WORK_ROOT/gitsha.XXXXXX")"
        ( cd "$gc" && git init -q proj && cp -R "$EXAMPLES/nodejs/." proj/ \
          && cd proj && git config user.email t@t && git config user.name t \
          && git add -A && git commit -qm init )
        sha="$(git -C "$gc/proj" rev-parse HEAD)"
        ( cd "$gc" && git clone -q --bare proj fixture.git )
        ( cd "$gc" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
            --project gitsha --version 1.0 --git "file://$gc/fixture.git" \
            --branch "$sha" --all --generate-only ) > "$gc/_scan.log" 2>&1
        if [ -f "$gc/gitsha_1.0_bom.json" ] && jq -e '.bomFormat=="CycloneDX"' "$gc/gitsha_1.0_bom.json" >/dev/null 2>&1; then
            pass "git ingestion: --branch resolves a commit SHA"
        else
            fail "git ingestion: --branch resolves a commit SHA" "$(tail -5 "$gc/_scan.log" 2>/dev/null)"; show_log_if_verbose "$gc"
        fi
        rm -rf "$gc"
    else
        skip "git ingestion with a commit SHA (git command or nodejs example unavailable)"
    fi
fi

# --------------------------------------------------------
# Group 4: image scan E2E (requires image + docker)
# --------------------------------------------------------
section "Image scan E2E"
if [ "$have_image" != 1 ]; then
    skip "image scan (scanner image not available)"
else
    w="$(mktemp -d "$WORK_ROOT/img.XXXXXX")"
    ( cd "$w" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
        --project "alpinetest" --version "3.19" --target "alpine:3.19" --notice --generate-only ) > "$w/_scan.log" 2>&1
    if [ -f "$w/alpinetest_3.19_bom.json" ] && jq -e '.bomFormat' "$w/alpinetest_3.19_bom.json" >/dev/null 2>&1; then
        pass "alpine image scan: valid SBOM"
    else
        fail "alpine image scan: valid SBOM" "$(tail -3 "$w/_scan.log" 2>/dev/null)"; [ "$VERBOSE" = true ] && sed 's/^/        /' "$w/_scan.log"
    fi
    [ -f "$w/alpinetest_3.19_NOTICE.txt" ] && pass "alpine image scan: notice produced" || fail "alpine image scan: notice produced"
    [ -f "$w/alpinetest_3.19_conformance.json" ] && pass "alpine image scan: conformance artifact produced" || fail "alpine image scan: conformance artifact produced"
    rm -rf "$w"
fi

# --------------------------------------------------------
# Group 4b: firmware scan E2E (firmware image) + base-image regression
# --------------------------------------------------------
section "Firmware scan E2E"

# Regression: the base (permissive-only) image must NOT carry firmware tools.
if [ "$have_image" = 1 ]; then
    if docker run --rm --entrypoint sh "$SCANNER_IMG" -c 'command -v unblob || command -v cve-bin-tool' >/dev/null 2>&1; then
        fail "base image stays firmware-tool-free" "unblob/cve-bin-tool unexpectedly present"
    else
        pass "base image stays firmware-tool-free (GPL isolated to firmware image)"
    fi
else
    skip "base-image firmware regression (scanner image not available)"
fi

# The image redistributes our shell scripts, so it must carry the terms they
# ship under (Apache-2.0 section 4). tests/check-notice-sync.sh proves the
# copies under docker/lib/notices/ match the repository root; this proves the
# build actually lands them in the image, along with the SPDX license texts
# THIRD_PARTY_LICENSES.md tells readers to look for.
if [ "$have_image" = 1 ]; then
    if docker run --rm --entrypoint sh "$SCANNER_IMG" -c '
            for f in notices/LICENSE notices/NOTICE notices/THIRD_PARTY_LICENSES.md \
                     licenses/Apache-2.0.txt licenses/MIT.txt; do
                [ -s "/usr/local/lib/sbom/$f" ] || { echo "missing: $f"; exit 1; }
            done' >/dev/null 2>&1; then
        pass "image ships its own LICENSE/NOTICE and the SPDX license texts"
    else
        missing="$(docker run --rm --entrypoint sh "$SCANNER_IMG" -c '
            for f in notices/LICENSE notices/NOTICE notices/THIRD_PARTY_LICENSES.md \
                     licenses/Apache-2.0.txt licenses/MIT.txt; do
                [ -s "/usr/local/lib/sbom/$f" ] || echo "$f"
            done' 2>&1)"
        fail "image ships its own LICENSE/NOTICE and the SPDX license texts" "missing: $missing"
    fi
else
    skip "image license files (scanner image not available)"
fi

if [ "$have_fw_image" != 1 ]; then
    skip "firmware scan (firmware image '$FW_IMG' not available — build with --build-arg SBOM_FIRMWARE=true)"
else
    w="$(mktemp -d "$WORK_ROOT/fw.XXXXXX")"
    # Minimal rootfs with a dpkg status DB so syft catalogs at least one package.
    mkdir -p "$w/rootfs/var/lib/dpkg" "$w/rootfs/bin" "$w/rootfs/etc"
    cat > "$w/rootfs/var/lib/dpkg/status" <<'EOF'
Package: zlib1g
Status: install ok installed
Architecture: amd64
Version: 1:1.2.13.dfsg-1
Description: compression library - runtime
EOF
    echo "fixture" > "$w/rootfs/bin/busybox"
    echo "NAME=Fixture" > "$w/rootfs/etc/os-release"

    # Pack into a standard squashfs using the firmware image's mksquashfs.
    if docker run --rm -v "$w":/w --entrypoint mksquashfs "$FW_IMG" \
            /w/rootfs /w/fw.squashfs -noappend -no-progress >/dev/null 2>&1 && [ -f "$w/fw.squashfs" ]; then
        pass "firmware fixture: squashfs packed"
        ( cd "$w" && SBOM_FIRMWARE_IMAGE="$FW_IMG" bash "$SCAN" \
            --project "fwtest" --version "1.0" --target fw.squashfs --all --generate-only ) > "$w/_scan.log" 2>&1

        bom="$w/fwtest_1.0_bom.json"
        if [ -f "$bom" ] && jq -e '.bomFormat=="CycloneDX" and .metadata.component.type=="firmware"' "$bom" >/dev/null 2>&1; then
            pass "firmware scan: valid CycloneDX with firmware metadata"
        else
            fail "firmware scan: valid CycloneDX with firmware metadata" "$(tail -5 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
        fi

        ncomp=$(jq '[.components[]?]|length' "$bom" 2>/dev/null || echo 0)
        if [ "${ncomp:-0}" -gt 0 ]; then
            pass "firmware scan: components detected after unpack ($ncomp)"
        else
            fail "firmware scan: components detected after unpack" "got $ncomp (unpack/syft may have found nothing)"
        fi

        { [ -f "$w/fwtest_1.0_NOTICE.txt" ] && [ -f "$w/fwtest_1.0_security.json" ]; } \
            && pass "firmware scan: notice + security artifacts produced" \
            || fail "firmware scan: notice + security artifacts produced"

        # Firmware CVE matching: cve-bin-tool identifies binaries and
        # firmware-cpe-match.py matches their CPEs against the bundled CPE index
        # (cpe_match.sqlite, distilled from the NVD data feeds). Probe the index and
        # SKIP (never FAIL) when it is absent — a firmware image built without it —
        # so the assertion self-heals once an index-backed image is published.
        cpe_index="/opt/cve-bin-tool-home/cpe_match.sqlite"
        idx_rows=$(docker run --rm --entrypoint python3 "$FW_IMG" -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("select count(*) from cpe_match").fetchone()[0])' "$cpe_index" 2>/dev/null || echo 0)
        if [ "${idx_rows:-0}" -gt 0 ]; then
            wc="$(mktemp -d "$WORK_ROOT/fwcve.XXXXXX")"
            # Pack a fixture with a REAL binary cve-bin-tool detects by signature.
            # A version-banner text file is NOT detected (cve-bin-tool needs an actual
            # binary), so build the rootfs inside the firmware image from one of its
            # own binaries (curl), then squash it. curl has known CVEs in the index.
            # As this user, so the fixture files can be removed afterwards.
            if docker run --rm -u "$(id -u):$(id -g)" -v "$wc":/wc --entrypoint sh "$FW_IMG" -c '
                    mkdir -p /wc/rootfs/bin /wc/rootfs/etc
                    cp /usr/bin/curl /wc/rootfs/bin/curl
                    echo NAME=Fixture > /wc/rootfs/etc/os-release
                    mksquashfs /wc/rootfs /wc/fw.squashfs -noappend -no-progress' >/dev/null 2>&1 \
                    && [ -f "$wc/fw.squashfs" ]; then
                ( cd "$wc" && SBOM_FIRMWARE_IMAGE="$FW_IMG" bash "$SCAN" \
                    --project "fwcve" --version "1.0" --target fw.squashfs --all --generate-only ) \
                    > "$wc/_scan.log" 2>&1
                nvuln=0
                if [ -f "$wc/fwcve_1.0_security.json" ]; then
                    nvuln=$(jq '[.Results[]?.Vulnerabilities[]?] | length' "$wc/fwcve_1.0_security.json" 2>/dev/null || echo 0)
                fi
                # Fall back to the cve-bin-tool sidecar if scan-security.sh did not run.
                if [ "${nvuln:-0}" -le 0 ] && [ -f "$wc/fwcve_1.0_security_cvebintool.json" ]; then
                    nvuln=$(jq '[.Results[]?.Vulnerabilities[]?] | length' "$wc/fwcve_1.0_security_cvebintool.json" 2>/dev/null || echo 0)
                fi
                if [ "${nvuln:-0}" -gt 0 ]; then
                    pass "firmware CVE matching: CPE index found $nvuln vuln(s)"
                else
                    fail "firmware CVE matching: CPE index found vulns" \
                        "got $nvuln (index present but no CVE matched)"; show_log_if_verbose "$wc"
                fi
            else
                fail "firmware CVE fixture: squashfs packed" "mksquashfs unavailable in $FW_IMG"
            fi
            rm -rf "$wc"
        else
            skip "firmware CVE matching (no CPE index in firmware image; skipping until an index-backed image is published)"
        fi
    else
        fail "firmware fixture: squashfs packed" "mksquashfs unavailable in $FW_IMG"
    fi
    rm -rf "$w"
fi

# --------------------------------------------------------
# Group 4b2: vendored-OSS identification (SCANOSS). Network + opt-in image, so
# it is gated behind SCANOSS_E2E=1 and never part of the default/CI run (OSSKB
# is rate-limited and identification-only). The deterministic half (the
# off-by-default suggestion) runs whenever the image is available.
# --------------------------------------------------------
section "Vendored-OSS identification E2E"

have_scanoss=0
if [ "$have_image" = 1 ] && \
   docker run --rm --entrypoint sh "$SCANNER_IMG" -c 'command -v scanoss-py' >/dev/null 2>&1; then
    have_scanoss=1
fi

if [ "$have_image" != 1 ]; then
    skip "vendored-OSS identification (scanner image not available)"
else
    # Deterministic: a C/C++ tree with no package manager and a near-empty scan
    # must record the off-by-default suggestion (no SCANOSS needed for this).
    w="$(mktemp -d "$WORK_ROOT/vend.XXXXXX")"
    mkdir -p "$w/src"
    cat > "$w/src/main.c" <<'EOF'
int main(void) { return 0; }
EOF
    ( cd "$w" && bash "$SCAN" --project "vendtest" --version "1.0" \
        --generate-only ) > "$w/_suggest.log" 2>&1 || true
    sbom="$w/vendtest_1.0_bom.json"
    if [ -f "$sbom" ] && jq -e '.metadata.properties[]? | select(.name=="bomlens:suggest-identify-vendored" and .value=="true")' "$sbom" >/dev/null 2>&1; then
        pass "C/C++ source with no manifest records the identify-vendored suggestion"
    else
        fail "vendored suggestion not recorded for a bare C/C++ tree" "$(tail -5 "$w/_suggest.log" 2>/dev/null)"; show_log_if_verbose "$w"
    fi

    # Real identification needs scanoss-py in the image + OSSKB reachability.
    if [ "$have_scanoss" != 1 ]; then
        skip "vendored identification scan (image lacks scanoss-py — build --build-arg SBOM_SCANOSS=true)"
    elif [ "${SCANOSS_E2E:-0}" != "1" ]; then
        skip "vendored identification scan (set SCANOSS_E2E=1 to hit the OSSKB API)"
    else
        ( cd "$w" && bash "$SCAN" --project "vendtest2" --version "1.0" \
            --identify-vendored --all --generate-only ) > "$w/_identify.log" 2>&1 || true
        # Wiring check is deterministic; a specific match is not (depends on OSSKB).
        if grep -q "Identifying vendored open source" "$w/_identify.log" 2>/dev/null; then
            pass "--identify-vendored runs the SCANOSS step inside the container"
        else
            fail "--identify-vendored did not invoke the SCANOSS step" "$(tail -8 "$w/_identify.log" 2>/dev/null)"; show_log_if_verbose "$w"
        fi
        sbom2="$w/vendtest2_1.0_bom.json"
        if [ -f "$sbom2" ] && jq -e '.bomFormat=="CycloneDX"' "$sbom2" >/dev/null 2>&1; then
            pass "--identify-vendored produces a valid CycloneDX SBOM"
        else
            fail "--identify-vendored SBOM invalid/missing"
        fi

        # Over-detection guard (the scenario raised in review): enabling
        # --identify-vendored on a normal package-managed project must NOT balloon
        # the component count. Reconciliation drops SCANOSS matches that the npm
        # scan already declared, so the count stays ~equal to baseline.
        if [ -d "$EXAMPLES/nodejs" ]; then
            wb="$(run_source_scan "$EXAMPLES/nodejs" --all)"
            base_n=$(jq '[.components[]?]|length' "$wb/testapp_1.0_bom.json" 2>/dev/null || echo 0)
            wv="$(run_source_scan "$EXAMPLES/nodejs" --all --identify-vendored)"
            vend_n=$(jq '[.components[]?]|length' "$wv/testapp_1.0_bom.json" 2>/dev/null || echo 0)
            if [ "${base_n:-0}" -gt 0 ] && [ "${vend_n:-0}" -le "$((base_n + 3))" ]; then
                pass "managed project: --identify-vendored does not over-detect (base=$base_n, with=$vend_n)"
            else
                fail "managed project over-detection" "base=$base_n, with=$vend_n (expected with <= base+3)"
            fi
            rm -rf "$wb" "$wv"
        fi

        # False-positive probe: unique proprietary C must NOT match any OSS, so a
        # genuinely-private source tree gains no spurious vendored components.
        fp="$(mktemp -d "$WORK_ROOT/fp.XXXXXX")"; mkdir -p "$fp/src"
        cat > "$fp/src/widget.c" <<'EOF'
/* Proprietary, not open source. */
static int skt_widget_counter_xyz9f3a = 0;
int skt_widget_frobnicate_9f3a(int zorp){ skt_widget_counter_xyz9f3a += zorp*7+13; return skt_widget_counter_xyz9f3a ^ 0xC0FFEE; }
int main(void){ return skt_widget_frobnicate_9f3a(42); }
EOF
        wf="$(run_source_scan "$fp" --identify-vendored)"
        fpn=$(jq '[.components[]? | select(.properties[]?|select(.name=="bomlens:identifiedBy" and .value=="scanoss"))] | length' "$wf/testapp_1.0_bom.json" 2>/dev/null || echo 0)
        [ "${fpn:-0}" = "0" ] && pass "proprietary C tree -> no false vendored matches" || fail "false positive: $fpn vendored component(s) on proprietary code"
        rm -rf "$wf"

        # Graceful degrade: a bad SCANOSS endpoint must not abort the scan; a valid
        # SBOM is still produced (vendored step degrades to empty).
        wg="$(SCANOSS_API_URL=https://invalid.nonexistent.invalid run_source_scan "$fp" --identify-vendored 2>/dev/null)"
        if [ -f "$wg/testapp_1.0_bom.json" ] && jq -e '.bomFormat=="CycloneDX"' "$wg/testapp_1.0_bom.json" >/dev/null 2>&1; then
            pass "bad SCANOSS endpoint degrades gracefully (valid SBOM still produced)"
        else
            fail "bad SCANOSS endpoint did not degrade gracefully"
        fi
        rm -rf "$fp" "$wg"
    fi
    rm -rf "$w"
fi

# --------------------------------------------------------
# Group 4c: supplier SBOM analysis E2E through the container (requires image)
# --------------------------------------------------------
section "Supplier SBOM analysis E2E"
if [ "$have_image" != 1 ]; then
    skip "analyze scan (scanner image not available)"
else
    w="$(mktemp -d "$WORK_ROOT/analyze.XXXXXX")"
    cp "$REPO/tests/fixtures/good-spdx.json" "$w/" 2>/dev/null
    ( cd "$w" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
        --project "supplier" --version "2.3.1" --analyze good-spdx.json --generate-only ) > "$w/_scan.log" 2>&1

    if jq -e '.result=="pass"' "$w/supplier_2.3.1_conformance.json" >/dev/null 2>&1; then
        pass "analyze: SPDX conformance pass (container)"
    else
        fail "analyze: SPDX conformance pass (container)" "$(tail -5 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
    fi
    nbom=$(jq '[.components[]?]|length' "$w/supplier_2.3.1_bom.json" 2>/dev/null || echo 0)
    if jq -e '.bomFormat=="CycloneDX"' "$w/supplier_2.3.1_bom.json" >/dev/null 2>&1 && [ "${nbom:-0}" -gt 0 ]; then
        pass "analyze: SPDX converted to CycloneDX with components ($nbom)"
    else
        fail "analyze: SPDX converted to CycloneDX with components" "got $nbom"
    fi
    { [ -f "$w/supplier_2.3.1_risk-report.md" ] && grep -q "7 days" "$w/supplier_2.3.1_risk-report.md" && grep -q "30 days" "$w/supplier_2.3.1_risk-report.md"; } \
        && pass "analyze: risk report with 7d/30d deadlines (container)" \
        || fail "analyze: risk report with 7d/30d deadlines (container)"
    # The docs promise a _conformance.{json,md,html} trio; only the .json was
    # asserted above, so a renderer regression in the md/html twins was invisible.
    [ -s "$w/supplier_2.3.1_conformance.md" ] \
        && pass "analyze: conformance markdown report produced" \
        || fail "analyze: conformance markdown report produced"
    [ -s "$w/supplier_2.3.1_conformance.html" ] \
        && pass "analyze: conformance HTML report produced" \
        || fail "analyze: conformance HTML report produced"
    rm -rf "$w"

    # --fail-on-conformance: a passing document exits 0 (real container run,
    # not the stub test-windows.sh uses).
    wp="$(mktemp -d "$WORK_ROOT/focpass.XXXXXX")"
    cp "$REPO/tests/fixtures/good-spdx.json" "$wp/" 2>/dev/null
    ( cd "$wp" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
        --project "focpass" --version "1.0" --analyze good-spdx.json \
        --generate-only --fail-on-conformance ) > "$wp/_scan.log" 2>&1
    foc_pass_rc=$?
    [ "$foc_pass_rc" -eq 0 ] \
        && pass "--fail-on-conformance: a passing document exits 0 (container)" \
        || fail "--fail-on-conformance pass case (container)" "rc=$foc_pass_rc; $(tail -5 "$wp/_scan.log" 2>/dev/null)"
    rm -rf "$wp"

    # --fail-on-conformance: a document missing every mandatory field (no spec
    # version, no timestamp, no tools, no top component, no packages) fails
    # every required check, so the container's own conformance result is
    # "fail" regardless of any local scoring. Exit 2 with the report already
    # on disk to look at.
    wf="$(mktemp -d "$WORK_ROOT/focfail.XXXXXX")"
    printf '{"bomFormat":"CycloneDX","specVersion":"9.9","components":[]}' > "$wf/bad.json"
    ( cd "$wf" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
        --project "focfail" --version "1.0" --analyze bad.json \
        --generate-only --fail-on-conformance ) > "$wf/_scan.log" 2>&1
    foc_fail_rc=$?
    { [ "$foc_fail_rc" -eq 2 ] && [ -f "$wf/focfail_1.0_conformance.json" ]; } \
        && pass "--fail-on-conformance: a failing document exits 2, report still written (container)" \
        || fail "--fail-on-conformance fail case (container)" "rc=$foc_fail_rc; $(tail -5 "$wf/_scan.log" 2>/dev/null)"
    rm -rf "$wf"
fi

# --------------------------------------------------------
# Group 4d: a closed upload server (requires image)
# --------------------------------------------------------
# Uploading is on unless --generate-only is passed, so anyone running without an
# upload server hits this path. curl's own exit code used to end the run with no
# explanation, which read as a failed scan even though the artifacts were all
# written. Port 9 (discard) is closed inside the container, so the connection is
# refused with no network access and no waiting.
section "Closed upload server"
if [ "$have_image" != 1 ]; then
    skip "closed upload server (scanner image not available)"
else
    w="$(mktemp -d "$WORK_ROOT/upfail.XXXXXX")"
    cp "$REPO/tests/fixtures/good-spdx.json" "$w/" 2>/dev/null
    up_rc=0
    ( cd "$w" && API_URL="http://127.0.0.1:9" API_KEY="test-key" \
        SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
        --project "upfail" --version "1.0" --analyze good-spdx.json ) > "$w/_scan.log" 2>&1 || up_rc=$?

    [ "$up_rc" = "1" ] \
        && pass "closed upload server exits 1 (not curl's own code)" \
        || fail "closed upload server exits 1 (not curl's own code)" "exit=$up_rc"
    grep -q '\[ERROR\] Upload to http://127.0.0.1:9 did not complete' "$w/_scan.log" \
        && pass "the error names the server that could not be reached" \
        || fail "the error names the server that could not be reached" "$(tail -5 "$w/_scan.log")"
    grep -q -- '--generate-only' "$w/_scan.log" \
        && pass "the error says how to scan without uploading" \
        || fail "the error says how to scan without uploading"
    # The point of the fix: a failed upload must not cost the reader the scan.
    # Analyze output lands flat or in a per-run subfolder depending on the run, so
    # accept either rather than pinning one layout.
    up_bom="$(ls "$w"/upfail_1.0_bom.json "$w"/upfail_1.0/upfail_1.0_bom.json 2>/dev/null | head -n1)"
    if [ -n "$up_bom" ] && jq -e '.bomFormat=="CycloneDX"' "$up_bom" >/dev/null 2>&1; then
        pass "the SBOM is still written when the upload fails"
    else
        fail "the SBOM is still written when the upload fails" "$(ls -R "$w" 2>&1 | head -6)"
    fi
    rm -rf "$w"
fi

# --------------------------------------------------------
# Group 5: web UI E2E (requires image + docker)
# --------------------------------------------------------
section "Web UI E2E"
if [ "$have_image" != 1 ]; then
    skip "web UI (scanner image not available)"
else
    port=18080
    cid="$(docker run -d --rm -p "${port}:8080" -e MODE=UI -e UI_PORT=8080 \
        -v /var/run/docker.sock:/var/run/docker.sock "$SCANNER_IMG" 2>/dev/null)"
    if [ -n "$cid" ]; then
        ready=0
        for _ in $(seq 1 15); do
            if curl -fsS "http://localhost:${port}/" >/dev/null 2>&1; then ready=1; break; fi
            sleep 1
        done
        if [ "$ready" = 1 ]; then
            pass "web UI serves index page"
            if curl -fsS "http://localhost:${port}/results" | jq -e 'type=="array"' >/dev/null 2>&1; then
                pass "web UI /results returns JSON array"
            else
                fail "web UI /results returns JSON array"
            fi
            # /capabilities drives input-type gating (firmware tab etc.)
            if curl -fsS "http://localhost:${port}/capabilities" | jq -e 'has("firmware") and has("docker")' >/dev/null 2>&1; then
                pass "web UI /capabilities reports firmware/docker support"
            else
                fail "web UI /capabilities reports firmware/docker support"
            fi
            # The base image has no firmware tools, but with the docker socket
            # mounted it reaches the firmware image as a sibling container, so
            # firmware is usable via sibling dispatch (firmware_usable() in
            # server.py). Assert that path is what is offered.
            caps="$(curl -fsS "http://localhost:${port}/capabilities")"
            if [ "$(printf '%s' "$caps" | jq -r '.firmware')" = "true" ] \
               && [ "$(printf '%s' "$caps" | jq -r '.firmwareSibling')" = "true" ]; then
                pass "web UI: firmware offered via sibling dispatch on base image"
            else
                fail "web UI: firmware offered via sibling dispatch on base image" "$caps"
            fi
            # path traversal guard
            code=$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:${port}/file?name=../../etc/passwd")
            [ "$code" = "404" ] && pass "web UI blocks path traversal" || fail "web UI blocks path traversal" "http=$code"
        else
            fail "web UI serves index page" "server did not become ready"
        fi
        docker stop "$cid" >/dev/null 2>&1
    else
        fail "web UI container starts"
    fi
fi

# --------------------------------------------------------
# Group 6: cosign signing E2E (requires image + docker)
# --------------------------------------------------------
section "Cosign signing E2E"
if [ "$have_image" != 1 ]; then
    skip "cosign signing (scanner image not available)"
else
    keydir="$(mktemp -d "$WORK_ROOT/keys.XXXXXX")"
    docker run --rm -v "$keydir":/keys -w /keys -e COSIGN_PASSWORD="" \
        --entrypoint cosign "$SCANNER_IMG" generate-key-pair >/dev/null 2>&1
    if [ -f "$keydir/cosign.key" ]; then
        pass "cosign keypair generated"
        w="$(mktemp -d "$WORK_ROOT/sign.XXXXXX")"
        cp -R "$EXAMPLES/go/." "$w/" 2>/dev/null
        ( cd "$w" && COSIGN_KEY="$keydir/cosign.key" COSIGN_PASSWORD="" SBOM_SCANNER_IMAGE="$SCANNER_IMG" \
            bash "$SCAN" --project signtest --version 1.0 --sign --generate-only ) > "$w/_scan.log" 2>&1
        if [ -f "$w/signtest_1.0_bom.json.sig" ]; then
            pass "cosign produced detached signature"
            if docker run --rm -v "$w":/w -v "$keydir":/keys -w /w --entrypoint cosign "$SCANNER_IMG" \
                verify-blob --key /keys/cosign.pub --signature signtest_1.0_bom.json.sig \
                --insecure-ignore-tlog signtest_1.0_bom.json >/dev/null 2>&1; then
                pass "cosign verify-blob succeeds"
            else
                fail "cosign verify-blob succeeds"
            fi
            # entrypoint.sh re-runs validate-sbom.sh once signing finishes, so the
            # conformance report this SOURCE scan generated before signing (SOURCE
            # is in CONFORMANCE_GEN_MODE) should end up crediting the signature:
            # proof the re-check ran, and proof it did not touch the just-signed
            # SBOM (verify-blob above already confirms that independently).
            sig_conf="$w/signtest_1.0_conformance.json"
            if [ -f "$sig_conf" ]; then
                sig_status="$(jq -r '.checks[] | select(.id=="cisa-sbom-author-signature") | .status' "$sig_conf" 2>/dev/null)"
                [ "$sig_status" = "pass" ] && pass "conformance report credits the signature after the post-sign re-check" \
                    || fail "conformance report credits the signature after the post-sign re-check" "status='$sig_status'"
            else
                fail "conformance report credits the signature after the post-sign re-check" "no conformance report produced"
            fi
        else
            fail "cosign produced detached signature" "$(tail -3 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
        fi
        rm -rf "$w"
    else
        fail "cosign keypair generated"
    fi
    rm -rf "$keydir"
fi

# --------------------------------------------------------
# Group 7: MERGE mode E2E (layered SBOM combine, requires image)
# --------------------------------------------------------
section "Merge mode E2E"
if [ "$have_image" != 1 ]; then
    skip "merge mode (scanner image not available)"
else
    w="$(mktemp -d "$WORK_ROOT/mrg.XXXXXX")"
    # Two overlapping CycloneDX layers: {express,lodash} + {lodash,express,axios}.
    # The union has three unique purls: the shared two must dedupe. Each layer's
    # own root (supplier-app, webapp) is kept too, marked bomlens:layerRoot.
    cp "$FIX/good-cyclonedx.json" "$w/layer-a.json"
    cp "$FIX/cdxgen-node-managed.json" "$w/layer-b.json"
    ( cd "$w" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
        --project "mergetest" --version "1.0" --merge layer-a.json layer-b.json --generate-only ) > "$w/_scan.log" 2>&1
    bom="$w/mergetest_1.0_bom.json"
    if [ -f "$bom" ] && jq -e '.bomFormat=="CycloneDX"' "$bom" >/dev/null 2>&1; then
        pass "merge: valid CycloneDX produced"
    else
        fail "merge: valid CycloneDX produced" "$(tail -5 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
    fi
    if [ -f "$bom" ]; then
        roots="$(jq -c '[.components[] | select(any(.properties[]?; .name == "bomlens:layerRoot" and .value == "true")) | .name] | sort' "$bom" 2>/dev/null)"
        ntotal="$(jq '[.components[] | select(any(.properties[]?; .name == "bomlens:layerRoot" and .value == "true") | not)] | length' "$bom" 2>/dev/null)"
        nuniq="$(jq '[.components[].purl] | map(select(.)) | unique | length' "$bom" 2>/dev/null)"
        if [ "${ntotal:-0}" = "3" ] && [ "${nuniq:-0}" = "3" ]; then
            pass "merge: deduped overlapping layers by purl (3 unique)"
        else
            fail "merge: deduped overlapping layers by purl" "got total=$ntotal unique=$nuniq (expected 3/3, layer roots not counted)"
        fi
        if [ "$roots" = '["supplier-app","webapp"]' ]; then
            pass "merge: each layer root is kept as a component"
        else
            fail "merge: each layer root is kept as a component" "got $roots (expected supplier-app and webapp)"
        fi
    fi
    rm -rf "$w"
fi

# --------------------------------------------------------
# Group 7b: --timestamp output layout (requires image)
# --------------------------------------------------------
# cli.md promises: with --timestamp each run lands in its own
# {Project}_{Version}_{YYYYMMDD-HHMMSS}/ folder (repeat scans don't overwrite),
# while the files inside keep the plain {Project}_{Version}_ prefix. Nothing
# executed this flag before. The suite-global SBOM_OUTPUT_FLAT=1 must be
# cleared here — flat layout and timestamped folders are mutually exclusive.
section "Timestamped output folder"
if [ "$have_image" != 1 ]; then
    skip "--timestamp layout (scanner image not available)"
else
    w="$(mktemp -d "$WORK_ROOT/ts.XXXXXX")"
    cp "$FIX/good-cyclonedx.json" "$w/"
    ( cd "$w" && SBOM_OUTPUT_FLAT='' SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
        --project "tstest" --version "1.0" --analyze good-cyclonedx.json --timestamp --generate-only ) > "$w/_scan.log" 2>&1
    tsdir="$(find "$w" -maxdepth 1 -type d -name 'tstest_1.0_[0-9]*-[0-9]*' | head -1)"
    if [ -n "$tsdir" ] && [[ "$(basename "$tsdir")" =~ ^tstest_1\.0_[0-9]{8}-[0-9]{6}$ ]]; then
        pass "--timestamp: run folder named {prefix}_{YYYYMMDD-HHMMSS}"
    else
        fail "--timestamp: run folder named {prefix}_{YYYYMMDD-HHMMSS}" "$(ls "$w"; tail -3 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
    fi
    if [ -n "$tsdir" ] && jq -e '.bomFormat=="CycloneDX"' "$tsdir/tstest_1.0_bom.json" >/dev/null 2>&1; then
        pass "--timestamp: files inside keep the plain {prefix}_ names"
    else
        fail "--timestamp: files inside keep the plain {prefix}_ names" "$(ls "$tsdir" 2>/dev/null)"
    fi
    rm -rf "$w"
fi

# --------------------------------------------------------
# Group 8: ROOTFS mode E2E (real distribution root filesystems)
# --------------------------------------------------------
# The previous version of this group pointed --target at examples/nodejs,
# which has no etc/, so _is_rootfs_dir (scripts/bomlens.sh) was false and
# the scan actually took the SOURCE branch -- "ROOTFS mode E2E" never
# exercised ROOTFS mode. This version scans real exported root filesystems
# instead, so syft's dir: cataloger, its distro-qualified purls, and the
# operating-system component it synthesizes from etc/os-release are all
# exercised for real, once per package family (deb/apk/rpm).
section "Rootfs mode E2E"
if [ "$have_image" != 1 ]; then
    skip "rootfs mode (scanner image not available)"
else
    # Digest-pinned (index/multi-arch digest, same convention as
    # docker/Dockerfile's base images): a moved tag would silently change the
    # library-count ranges and purl distro= values asserted below.
    ROOTFS_DEBIAN_IMG="debian:12-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171"
    ROOTFS_ALPINE_IMG="alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
    ROOTFS_ROCKY_IMG="rockylinux:9-minimal@sha256:305de618a5681ff75b1d608fd22b10f362867dff2f550a4f1d427d21cd7f42b4"
    ROOTFS_BUSYBOX_IMG="busybox:musl@sha256:32b5cdad7cce41dfd53d0ae06baebcf8357a147ee7694dc706911c373bc30c37"

    # Always removes the exported container and the (up to a few hundred MB)
    # extracted rootfs, on pass, fail, or an early return -- a CI runner
    # cannot be left to accumulate these across reruns. A real rootfs export
    # (rockylinux especially) carries read-only directories from its own
    # package database (e.g. rpm-owned usr/sbin, usr/lib at 0555): plain
    # `rm -rf` cannot unlink through those without write permission on the
    # parent directory first, and silently leaves the tree behind.
    _rootfs_cleanup() {
        [ -n "${ROOTFS_CID:-}" ] && docker rm -f "$ROOTFS_CID" >/dev/null 2>&1
        if [ -n "${ROOTFS_WORK:-}" ] && [ -d "$ROOTFS_WORK" ]; then
            chmod -R u+w "$ROOTFS_WORK" 2>/dev/null
            rm -rf "$ROOTFS_WORK"
        fi
        ROOTFS_CID=""; ROOTFS_WORK=""
    }
    # A RETURN trap set inside a function outlives that function: it stays
    # registered on the shell and fires again the next time ANY function
    # returns, not just this one. Each case below self-clears it as the first
    # thing the handler does. A RETURN trap also never fires at all if the
    # process is killed (CI cancellation) or the script exits mid-case, so an
    # EXIT trap backs it up -- set once, here, since this is the only trap in
    # this file; _rootfs_cleanup is a no-op once the RETURN trap has already
    # cleared ROOTFS_WORK/ROOTFS_CID.
    trap _rootfs_cleanup EXIT

    # docker export the image's index digest into a directory. Echoes the
    # extracted rootfs path, or nothing (and fails) if the pull itself fails.
    _rootfs_export() {
        local image="$1" dest="$2"
        mkdir -p "$dest"
        if ! docker pull -q "$image" >/dev/null 2>&1; then return 1; fi
        ROOTFS_CID="$(docker create "$image")"
        docker export "$ROOTFS_CID" | tar -x -C "$dest"
        docker rm "$ROOTFS_CID" >/dev/null 2>&1; ROOTFS_CID=""
    }

    # One real distro rootfs end to end: MODE=ROOTFS, syft's distro-qualified
    # library purls, and the operating-system component it derives from
    # etc/os-release. One function per distro family, parameterized, so a
    # later addition can extend the same case with its own assertions instead
    # of duplicating the scan.
    #   label image purl_type distro_value os_name os_version lo hi
    rootfs_distro_case() {
        local label="$1" image="$2" purl_type="$3" distro_value="$4" \
              os_name="$5" os_version="$6" lo="$7" hi="$8"
        ROOTFS_WORK="$(mktemp -d "$WORK_ROOT/rfs-$label.XXXXXX")"
        ROOTFS_CID=""
        trap 'trap - RETURN; _rootfs_cleanup' RETURN

        if ! _rootfs_export "$image" "$ROOTFS_WORK/rootfs"; then
            skip "rootfs ($label): could not pull $image (network?)"
            return
        fi

        ( cd "$ROOTFS_WORK" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
            --project "rootfs$label" --version "1.0" \
            --target "$ROOTFS_WORK/rootfs" --generate-only \
        ) > "$ROOTFS_WORK/_scan.log" 2>&1
        local bom="$ROOTFS_WORK/rootfs${label}_1.0_bom.json"
        if [ ! -f "$bom" ]; then
            fail "rootfs ($label): scan produced a bom" "$(tail -5 "$ROOTFS_WORK/_scan.log")"
            show_log_if_verbose "$ROOTFS_WORK"; return
        fi

        if grep -q "Mode: ROOTFS" "$ROOTFS_WORK/_scan.log"; then
            pass "rootfs ($label): a real rootfs directory routes to ROOTFS mode"
        else
            fail "rootfs ($label): a real rootfs directory routes to ROOTFS mode"
        fi

        local libn; libn=$(jq '[.components[]? | select(.type=="library")] | length' "$bom")
        if [ "$libn" -ge "$lo" ] 2>/dev/null && [ "$libn" -le "$hi" ] 2>/dev/null; then
            pass "rootfs ($label): library component count in range ($libn, expected $lo-$hi)"
        else
            fail "rootfs ($label): library component count in range" "got $libn, expected $lo-$hi"
        fi

        if [ "$libn" -gt 0 ] 2>/dev/null && jq -e --arg pt "pkg:$purl_type/" --arg dv "distro=$distro_value" \
            '[.components[]? | select(.type=="library") | select((.purl // "") | (startswith($pt) and ((split("#")[0] | split("?")[1] // "" | split("&")) | index([$dv]) != null)) | not)] | length == 0' \
            "$bom" >/dev/null 2>&1; then
            pass "rootfs ($label): every library purl is pkg:$purl_type/... with distro=$distro_value"
        else
            fail "rootfs ($label): every library purl is pkg:$purl_type/... with distro=$distro_value"
        fi

        local os_count; os_count=$(jq '[.components[]? | select(.type=="operating-system")] | length' "$bom")
        if [ "$os_count" = "1" ] && jq -e --arg n "$os_name" --arg v "$os_version" \
            '.components[] | select(.type=="operating-system") | .name==$n and .version==$v' \
            "$bom" >/dev/null 2>&1; then
            pass "rootfs ($label): one operating-system component, $os_name $os_version"
        else
            fail "rootfs ($label): one operating-system component, $os_name $os_version" "found $os_count"
        fi

        # cpe coverage baseline: every library component still carries a cpe
        # (syft has done this natively since before this repo touched cpe at
        # all -- this only guards against a future change accidentally
        # dropping one).
        local cpen; cpen=$(jq '[.components[]? | select(.type=="library") | select((.cpe // "") != "")] | length' "$bom")
        if [ "$cpen" = "$libn" ]; then
            pass "rootfs ($label): every library component still carries a cpe ($cpen/$libn)"
        else
            fail "rootfs ($label): every library component still carries a cpe" "$cpen/$libn"
        fi

        # At least half the library components got a bomlens:cpeSource (name-map
        # or distro-version-strip) -- a proportion, not the exact measured count,
        # so this does not flake when a distro point release adds or drops a
        # no-hyphen-version package the strip rule intentionally leaves alone.
        local cpesrcn; cpesrcn=$(jq '[.components[]? | select(.type=="library")
            | select((.properties // []) | any(.name=="bomlens:cpeSource"))] | length' "$bom")
        if [ "$libn" -gt 0 ] 2>/dev/null && [ "$((cpesrcn * 2))" -ge "$libn" ] 2>/dev/null; then
            pass "rootfs ($label): at least half the library cpes were touched (name-map or version-stripped): $cpesrcn/$libn"
        else
            fail "rootfs ($label): at least half the library cpes were touched" "$cpesrcn/$libn"
        fi

        # A name-map-corrected component's cpe version must no longer carry the
        # distro revision marker for this package format -- catches a future
        # change to strip_distro_revision (or its whitelist-branch caller) that
        # stops applying to whitelisted names.
        local marker_re
        case "$purl_type" in
            deb) marker_re='\+deb|ubuntu|~' ;;
            rpm) marker_re='\.el[0-9]|\.fc[0-9]' ;;
            apk) marker_re='-r[0-9]' ;;
            *) marker_re='(?!)' ;;  # matches nothing
        esac
        if jq -e --arg re "$marker_re" \
            '[.components[]? | select(.type=="library")
              | select((.properties // []) | any(.name=="bomlens:cpeSource" and .value=="name-map"))
              | select(((.cpe // "") | split(":")[5]? // "") | test($re))] | length == 0' \
            "$bom" >/dev/null 2>&1; then
            pass "rootfs ($label): name-map cpes carry no leftover distro revision marker"
        else
            fail "rootfs ($label): name-map cpes carry no leftover distro revision marker"
        fi

        # RPM keeps its real Vendor-derived operating-system cpe; deb/apk never
        # had one, and this step does not add one -- pins that asymmetry so it
        # is a visible regression, not a silent drift, if it ever changes.
        if [ "$purl_type" = "rpm" ]; then
            if jq -e --arg n "$os_name" \
                '.components[] | select(.type=="operating-system") | (.cpe // "") | startswith("cpe:2.3:o:" + $n + ":")' \
                "$bom" >/dev/null 2>&1; then
                pass "rootfs ($label): operating-system component keeps a real cpe:2.3:o:$os_name:... "
            else
                fail "rootfs ($label): operating-system component keeps a real cpe:2.3:o:$os_name:..."
            fi
        else
            if jq -e '.components[] | select(.type=="operating-system") | (.cpe // null) == null' \
                "$bom" >/dev/null 2>&1; then
                pass "rootfs ($label): operating-system component has no cpe (unchanged, deb/apk never had one)"
            else
                fail "rootfs ($label): operating-system component has no cpe (unchanged, deb/apk never had one)"
            fi
        fi
    }

    rootfs_distro_case "debian" "$ROOTFS_DEBIAN_IMG" "deb" "debian-12.15" "debian" "12.15" 40 200
    rootfs_distro_case "alpine" "$ROOTFS_ALPINE_IMG" "apk" "3.20.10" "alpine" "3.20.10" 5 40
    rootfs_distro_case "rocky" "$ROOTFS_ROCKY_IMG" "rpm" "rocky-9.3" "rocky" "9" 50 250

    # A rootfs with no apk/dpkg/rpm database still routes to ROOTFS (etc/ plus
    # two of bin/sbin/usr/lib/var is enough), but has no packages to read --
    # legitimately near-zero library components, and the host-side
    # has_package_db warning should name that, rather than the generic
    # "SBOM has 0 components" warning misleadingly suggesting the scan found
    # nothing at all (file-type components still populate it).
    rootfs_nopkgdb_case() {
        ROOTFS_WORK="$(mktemp -d "$WORK_ROOT/rfs-nopkgdb.XXXXXX")"
        ROOTFS_CID=""
        trap 'trap - RETURN; _rootfs_cleanup' RETURN

        if ! _rootfs_export "$ROOTFS_BUSYBOX_IMG" "$ROOTFS_WORK/rootfs"; then
            skip "rootfs (no package db): could not pull $ROOTFS_BUSYBOX_IMG (network?)"
            return
        fi
        ( cd "$ROOTFS_WORK" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
            --project "rootfsnopkgdb" --version "1.0" \
            --target "$ROOTFS_WORK/rootfs" --generate-only \
        ) > "$ROOTFS_WORK/_scan.log" 2>&1
        if grep -q "no package database" "$ROOTFS_WORK/_scan.log"; then
            pass "rootfs (no package db): has_package_db warning fires"
        else
            fail "rootfs (no package db): has_package_db warning fires"
        fi
        if grep -q "SBOM has 0 components" "$ROOTFS_WORK/_scan.log"; then
            fail "rootfs (no package db): no misleading 0-components warning"
        else
            pass "rootfs (no package db): no misleading 0-components warning"
        fi
    }
    rootfs_nopkgdb_case

    # Archive input: the same real rootfs, packed as a .tar.gz instead of
    # passed as a directory. find_rootfs_dir (scripts/bomlens.sh) must find
    # it at the archive root and route to ROOTFS the same way; the two-level
    # nested-in-a-release-folder case is already covered at the shell-function
    # level by tests/test-input-routing.sh, so this only needs the flat case.
    rootfs_archive_case() {
        ROOTFS_WORK="$(mktemp -d "$WORK_ROOT/rfs-archive.XXXXXX")"
        ROOTFS_CID=""
        trap 'trap - RETURN; _rootfs_cleanup' RETURN

        if ! _rootfs_export "$ROOTFS_DEBIAN_IMG" "$ROOTFS_WORK/rootfs"; then
            skip "rootfs (archive): could not pull $ROOTFS_DEBIAN_IMG (network?)"
            return
        fi
        tar -czf "$ROOTFS_WORK/rootfs.tar.gz" -C "$ROOTFS_WORK/rootfs" .
        ( cd "$ROOTFS_WORK" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
            --project "rootfsarchive" --version "1.0" \
            --target "$ROOTFS_WORK/rootfs.tar.gz" --generate-only \
        ) > "$ROOTFS_WORK/_scan.log" 2>&1
        local bom="$ROOTFS_WORK/rootfsarchive_1.0_bom.json"
        local libn; libn=$(jq '[.components[]? | select(.type=="library")] | length' "$bom" 2>/dev/null || echo 0)
        if grep -q "scanning as ROOTFS" "$ROOTFS_WORK/_scan.log" && [ "$libn" -ge 40 ] 2>/dev/null; then
            pass "rootfs (archive): a .tar.gz root filesystem routes to ROOTFS ($libn library components)"
        else
            fail "rootfs (archive): a .tar.gz root filesystem routes to ROOTFS" "$(tail -5 "$ROOTFS_WORK/_scan.log")"
            show_log_if_verbose "$ROOTFS_WORK"
        fi
    }
    rootfs_archive_case

    # Contrast case: a plain source directory passed via --target (not itself
    # a rootfs, no nested one either) must NOT take the ROOTFS branch above --
    # this is the one place in this suite that exercises --target pointed at a
    # directory other than the cwd (run_source_scan always scans the cwd), so
    # it is kept, corrected to assert what it actually exercises now that the
    # ROOTFS name above no longer covers it.
    w="$(mktemp -d "$WORK_ROOT/rfs-source.XXXXXX")"
    ( cd "$w" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
        --project "rootfssourcedir" --version "1.0" --target "$EXAMPLES/nodejs" --generate-only ) > "$w/_scan.log" 2>&1
    bom="$w/rootfssourcedir_1.0_bom.json"
    if [ -f "$bom" ] && grep -q "Mode: SOURCE" "$w/_scan.log" \
        && jq -e '.bomFormat=="CycloneDX" and .metadata.component.name=="rootfssourcedir"' "$bom" >/dev/null 2>&1; then
        pass "rootfs (contrast): a --target directory that is not a rootfs stays on SOURCE"
    else
        fail "rootfs (contrast): a --target directory that is not a rootfs stays on SOURCE" "$(tail -5 "$w/_scan.log" 2>/dev/null)"
        show_log_if_verbose "$w"
    fi
    rm -rf "$w"
fi

# --------------------------------------------------------
# Group 9: BINARY mode E2E (file target -> syft, requires image)
# --------------------------------------------------------
section "Binary mode E2E"
if [ "$have_image" != 1 ]; then
    skip "binary mode (scanner image not available)"
else
    w="$(mktemp -d "$WORK_ROOT/bin.XXXXXX")"
    # A regular file target routes to BINARY (syft file). The name avoids the
    # firmware extensions (.bin/.img/.fw/…) that would route to FIRMWARE, and a
    # small file keeps syft fast; the point is that the file path produces a
    # valid SBOM rather than being misrouted to firmware or an image pull.
    printf 'placeholder artifact\n' > "$w/sample.dat"
    ( cd "$w" && SBOM_SCANNER_IMAGE="$SCANNER_IMG" bash "$SCAN" \
        --project "bintest" --version "1.0" --target sample.dat --generate-only ) > "$w/_scan.log" 2>&1
    bom="$w/bintest_1.0_bom.json"
    if [ -f "$bom" ] && jq -e '.bomFormat=="CycloneDX"' "$bom" >/dev/null 2>&1; then
        pass "binary: file target produced valid CycloneDX"
    else
        fail "binary: file target produced valid CycloneDX" "$(tail -5 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
    fi
    rm -rf "$w"
fi

# --------------------------------------------------------
# Group 10: AIBOM mode E2E (AI model SBOM). Opt-in image + HuggingFace network,
# so it is gated behind AIBOM_E2E=1 and never part of the default/CI run.
# --------------------------------------------------------
section "AI model SBOM (AIBOM) E2E"
if [ "$have_aibom_image" != 1 ]; then
    skip "aibom scan (image lacks the AIBOM generator — build --build-arg SBOM_AIBOM=true)"
elif [ "${AIBOM_E2E:-0}" != "1" ]; then
    skip "aibom scan (set AIBOM_E2E=1 to reach the HuggingFace API)"
else
    w="$(mktemp -d "$WORK_ROOT/aib.XXXXXX")"
    ( cd "$w" && SBOM_AIBOM_IMAGE="$AIBOM_IMG" bash "$SCAN" \
        --project "aibomtest" --version "1.0" --model "google-bert/bert-base-uncased" --generate-only ) > "$w/_scan.log" 2>&1
    bom="$w/aibomtest_1.0_bom.json"
    if [ -f "$bom" ] && jq -e '.specVersion=="1.7" and (.components[]? | select(.type=="machine-learning-model"))' "$bom" >/dev/null 2>&1; then
        pass "aibom: CycloneDX 1.7 ML-BOM with a machine-learning-model component"
    else
        fail "aibom: CycloneDX 1.7 ML-BOM" "$(tail -5 "$w/_scan.log" 2>/dev/null)"; show_log_if_verbose "$w"
    fi
    rm -rf "$w"
fi

# --------------------------------------------------------
# Summary
# --------------------------------------------------------
echo ""
echo "=================================================="
echo -e " ${c_green}PASS=$PASS${c_reset}  ${c_red}FAIL=$FAIL${c_reset}  ${c_yellow}SKIP=$SKIP${c_reset}"
if [ "$FAIL" -gt 0 ]; then
    echo " Failed tests:"
    for t in "${FAILED_TESTS[@]}"; do echo "   - $t"; done
fi
echo "=================================================="
[ "$FAIL" -eq 0 ]
