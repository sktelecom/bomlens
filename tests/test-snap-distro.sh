#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-snap-distro.sh: packages inside a snap (/snap/<name>/<revision>) are
# labelled with the snap's own base distro, not the host's
# (docker/lib/snap-distro.py). No Docker; syft and Trivy are stubbed.
#   1. The script alone: the distro of the purl comes from the snap's
#      os-release (etc/ first, then usr/lib/), bomlens:snap, -revision and
#      -base-distro are added, every revision is kept, a snap with no readable
#      os-release (or one that links out of the snap) loses the distro
#      qualifier, host packages and non-snap locations are untouched.
#   2. entrypoint.sh in ROOTFS mode runs it on the syft result.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT_DIR/docker/lib"
ENTRY="$ROOT_DIR/docker/entrypoint.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }
check() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "got [$2], expected [$3]"; fi; }
command -v jq >/dev/null 2>&1 || { echo "[ERROR] jq is required"; exit 1; }

R="$WORK/root"
mkdir -p "$R/etc" "$R/snap/core22/1/etc" "$R/snap/core22/2/etc" "$R/snap/myapp/5/usr/lib" \
    "$R/snap/noinfo/3" "$R/snap/evil/1/etc" "$R/outside" "$R/snap/alp/7/etc"
printf 'ID=ubuntu\nVERSION_ID="24.04"\n' > "$R/etc/os-release"
printf 'ID=ubuntu\nVERSION_ID="22.04"\n' > "$R/snap/core22/1/etc/os-release"
printf 'ID=ubuntu\nVERSION_ID="22.04"\n' > "$R/snap/core22/2/etc/os-release"
printf 'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="20.04"\n' > "$R/snap/myapp/5/usr/lib/os-release"
printf 'ID=debian\nVERSION_ID="99"\n' > "$R/outside/os-release"
ln -s ../../../outside/os-release "$R/snap/evil/1/etc/os-release"
printf 'ID=alpine\nVERSION_ID=3.19.1\n' > "$R/snap/alp/7/etc/os-release"

comp() {  # comp <name> <purl> <path>
    jq -n --arg n "$1" --arg p "$2" --arg l "$3" \
        '{type: "library", name: $n, version: "1.0", purl: $p, "bom-ref": ($n + $l),
          properties: [{name: "syft:location:0:path", value: $l}]}'
}
D=pkg:deb/ubuntu; Q='?arch=amd64&distro=ubuntu-24.04'
{
    comp host-a "$D/host-a@1.0$Q" /var/lib/dpkg/status
    comp libc6 "$D/libc6@1.0$Q" /snap/core22/1/var/lib/dpkg/status
    comp libc6 "$D/libc6@1.0$Q" /snap/core22/2/var/lib/dpkg/status
    comp app-pkg "$D/app-pkg@1.0$Q" /snap/myapp/5/var/lib/dpkg/status
    comp plain "$D/plain@1.0$Q" /snap/noinfo/3/var/lib/dpkg/status
    comp linked "$D/linked@1.0$Q" /snap/evil/1/var/lib/dpkg/status
    comp musl "pkg:apk/alpine/musl@1.2?arch=x86_64&distro=alpine-3.20.0" /snap/alp/7/lib/apk/db/installed
    comp npmpkg "pkg:npm/left-pad@1.0.0" /var/lib/snapd/snap/core22/2/usr/lib/node/package.json
    comp nolocation "$D/nolocation@1.0$Q" ""
} | jq -s '{bomFormat: "CycloneDX", specVersion: "1.6", version: 1, components: .}' > "$WORK/in.json"

echo "== the script =="
cp "$WORK/in.json" "$WORK/out.json"
python3 "$LIB/snap-distro.py" "$WORK/out.json" "$R" 2>"$WORK/err"
purl() { jq -r --arg n "$1" --arg l "${2:-}" '[.components[] | select(.name == $n and (($l == "") or (.properties[0].value == $l))) | .purl] | first' "$WORK/out.json"; }
prop() { jq -r --arg n "$1" --arg p "$2" --arg l "${3:-}" '[.components[] | select(.name == $n and (($l == "") or (.properties[0].value == $l))) | .properties[] | select(.name == $p) | .value] | first // "-"' "$WORK/out.json"; }
check "a host package keeps the host distro" "$(purl host-a)" "$D/host-a@1.0$Q"
check "a base snap package takes the snap's distro" "$(purl libc6 /snap/core22/1/var/lib/dpkg/status)" "$D/libc6@1.0?arch=amd64&distro=ubuntu-22.04"
check "an app snap reads usr/lib/os-release" "$(purl app-pkg)" "$D/app-pkg@1.0?arch=amd64&distro=ubuntu-20.04"
check "a snap with no os-release loses the distro qualifier" "$(purl plain)" "$D/plain@1.0?arch=amd64"
check "an os-release that links out of the snap is not read" "$(purl linked)" "$D/linked@1.0?arch=amd64"
check "an apk package takes the snap's distro and namespace" "$(purl musl)" "pkg:apk/alpine/musl@1.2?arch=x86_64&distro=alpine-3.19.1"
check "a package with no distro purl keeps its purl" "$(purl npmpkg)" "pkg:npm/left-pad@1.0.0"
check "a component with no purl or location is untouched" "$(purl nolocation)" "$D/nolocation@1.0$Q"
check "both revisions are kept" "$(jq '[.components[] | select(.name == "libc6")] | length' "$WORK/out.json")" "2"
check "bomlens:snap names the snap" "$(prop libc6 bomlens:snap /snap/core22/2/var/lib/dpkg/status)" "core22"
check "bomlens:snap-revision names the revision" "$(prop libc6 bomlens:snap-revision /snap/core22/2/var/lib/dpkg/status)" "2"
check "bomlens:snap-base-distro names the base" "$(prop app-pkg bomlens:snap-base-distro)" "ubuntu-20.04"
check "no base distro property when it is unknown" "$(prop plain bomlens:snap-base-distro)" "-"
check "the snapd folder layout is recognised" "$(prop npmpkg bomlens:snap)" "core22"
check "a host package has no snap property" "$(prop host-a bomlens:snap)" "-"
check "a second run changes nothing" "$(python3 "$LIB/snap-distro.py" "$WORK/out.json" "$R" 2>/dev/null; jq -S . "$WORK/out.json" | md5sum)" "$(jq -S . "$WORK/out.json" | md5sum)"
cp "$WORK/in.json" "$WORK/none.json"; jq '.components |= map(select(.name == "host-a"))' "$WORK/in.json" > "$WORK/none.json"
cp "$WORK/none.json" "$WORK/none.before"; python3 "$LIB/snap-distro.py" "$WORK/none.json" "$R" 2>/dev/null
cmp -s "$WORK/none.json" "$WORK/none.before" && pass "a scan with no snap leaves the file untouched" || fail "no-snap file changed"

echo "== a ROOTFS scan (syft and Trivy stubbed) =="
STUB="$WORK/bin"; mkdir -p "$STUB"
{ echo '#!/bin/bash'; echo '[ "${1:-}" = version ] && { echo "Version: 0.0.0-stub"; exit 0; }'
  echo "cat <<'JSON'"; cat "$WORK/in.json"; echo; echo JSON; } > "$STUB/syft"
cat > "$STUB/trivy" <<'SH'
#!/bin/bash
[ "${1:-}" = version ] && { echo '{"Version":"0.0.0-stub"}'; exit 0; }
out=""; prev=""; for a in "$@"; do [ "$prev" = "--output" ] && out="$a"; prev="$a"; done
[ -n "$out" ] && echo '{"components":[]}' > "$out"
exit 0
SH
printf '#!/bin/sh\nexit 1\n' > "$STUB/docker"
chmod +x "$STUB/syft" "$STUB/trivy" "$STUB/docker"
D="$WORK/run"; mkdir -p "$D"
( cd "$D" && env PATH="$STUB:$PATH" MODE=ROOTFS TARGET_DIR="$R" PROJECT_NAME=demo PROJECT_VERSION=1.0 \
    HOST_OUTPUT_DIR="$D" BOMLENS_LIBDIR="$LIB" UPLOAD_ENABLED=false GENERATE_SECURITY=false \
    GENERATE_NOTICE=false SECURITY_ENRICH=false ENRICH_EOL=false ENRICH_MALICIOUS=false bash "$ENTRY" ) > "$D.log" 2>&1
B="$D/demo_1.0_bom.json"
check "the scan labels a core22 package 22.04" \
    "$(jq -r '[.components[] | select(.name == "libc6") | .purl | capture("distro=(?<d>[^&]*)").d] | unique | join(",")' "$B" 2>/dev/null)" "ubuntu-22.04"
check "the scan keeps the host package on 24.04" \
    "$(jq -r '[.components[] | select(.name == "host-a") | .purl | capture("distro=(?<d>[^&]*)").d] | first' "$B" 2>/dev/null)" "ubuntu-24.04"
check "the scan keeps both revisions with their property" \
    "$(jq -r '[.components[] | select(.name == "libc6") | .properties[] | select(.name == "bomlens:snap-revision") | .value] | sort | join(",")' "$B" 2>/dev/null)" "1,2"

echo
echo "Passed: $PASS, Failed: $FAIL"
[ "$FAIL" -eq 0 ]
