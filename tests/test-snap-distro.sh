#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-snap-distro.sh: packages inside a snap (/snap/<name>/<revision>) are
# labelled with the snap's own base distro, not the host's
# (docker/lib/snap-distro.py). No Docker; syft and Trivy are stubbed.
#   A tree laid out as real snaps are: a base snap (ID=ubuntu-core) with
#   usr/share/snappy/dpkg.yaml and no dpkg status file, app snaps with no
#   os-release and a "base:" in meta/snap.yaml, snapd with no base.
#   1. The script alone: Ubuntu Core N reads as Ubuntu N.04, an app snap takes
#      its base's distro (from an installed revision, else from the name),
#      bare and no-base snaps get none, links out of the snap or the root are
#      not followed, only location 0 counts, every revision is kept.
#   2. Real syft, when installed, on that tree: the purls it writes are
#      relabelled.
#   3. entrypoint.sh in ROOTFS mode runs it on the syft result.
#   4. scan-security.sh matches each snap base distro on its own.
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
mkdir -p "$R/etc"
printf 'NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\n' > "$R/etc/os-release"
mkbase() {  # mkbase <name> <rev> <N>: a base snap as Ubuntu builds it
    local d="$R/snap/$1/$2"
    mkdir -p "$d/etc" "$d/usr/lib" "$d/usr/share/snappy" "$d/meta" "$d/snap"
    printf 'NAME="Ubuntu Core"\nVERSION="%s"\nID=ubuntu-core\nPRETTY_NAME="Ubuntu Core %s"\nVERSION_ID="%s"\n' "$3" "$3" "$3" > "$d/etc/os-release"
    cp "$d/etc/os-release" "$d/usr/lib/os-release"
    printf 'name: %s\ntype: base\n' "$1" > "$d/meta/snap.yaml"
    printf 'packages:\n- libc6=2.39-0ubuntu8\n- bash=5.2.21-2ubuntu4\n' > "$d/usr/share/snappy/dpkg.yaml"
}
mkapp() {  # mkapp <name> <rev> <base line, or empty> [built-on release]
    local d="$R/snap/$1/$2"
    mkdir -p "$d/meta" "$d/snap"
    printf 'name: %s\nversion: 1\n%s\n' "$1" "$3" > "$d/meta/snap.yaml"
    printf 'name: %s\n' "$1" > "$d/snap/manifest.yaml"
    [ -z "${4:-}" ] || printf "snapcraft-os-release-id: ubuntu\nsnapcraft-os-release-version-id: '%s'\n" "$4" >> "$d/snap/manifest.yaml"
}
mkbase core24 2307 24
mkbase core22 1 22; mkbase core22 2 22
mkbase core18 3 18
mkapp firefox 9372 "base: core24"
mkapp gimp 5 "base: core22"
mkapp oldapp 1 "base: core20"
mkapp snapd 28332 "" 22.04
mkapp barefoo 2 "base: bare"
mkapp evil 1 "base: ../../../outside"
mkdir -p "$R/outside/snap"; ln -s ../../../../outside "$R/snap/link-out"

D=pkg:deb/ubuntu
comp() {  # comp <name> <purl> <location 0> [location 1]
    jq -n --arg n "$1" --arg p "$2" --arg l "$3" --arg l1 "${4:-}" \
        '{type: "library", name: $n, version: "1.0", purl: $p, "bom-ref": ($n + $l),
          properties: ([{name: "syft:location:0:path", value: $l}]
                       + (if $l1 == "" then [] else [{name: "syft:location:1:path", value: $l1}] end))}'
}
# syft writes a snap package's purl with no distro.
{
    comp host-a "$D/host-a@1.0" /var/lib/dpkg/status
    comp libc6 "$D/libc6@1.0" /snap/core24/2307/usr/share/snappy/dpkg.yaml
    comp libc6 "$D/libc6@1.0" /snap/core22/1/usr/share/snappy/dpkg.yaml
    comp libc6 "$D/libc6@1.0" /snap/core22/2/usr/share/snappy/dpkg.yaml
    comp libc6 "$D/libc6@1.0" /snap/core18/3/usr/share/snappy/dpkg.yaml
    comp ffpkg "$D/ffpkg@1.0" /snap/firefox/9372/snap/manifest.yaml
    comp gimppkg "$D/gimppkg@1.0?arch=amd64&distro=ubuntu-24.04" /snap/gimp/5/snap/manifest.yaml
    comp oldpkg "$D/oldpkg@1.0" /snap/oldapp/1/snap/manifest.yaml
    comp snapdpkg "$D/snapdpkg@1.0?arch=amd64&distro=ubuntu-24.04" /snap/snapd/28332/snap/manifest.yaml
    comp barepkg "$D/barepkg@1.0" /snap/barefoo/2/snap/manifest.yaml
    comp evilpkg "$D/evilpkg@1.0" /snap/evil/1/snap/manifest.yaml
    comp linkpkg "$D/linkpkg@1.0" /snap/link-out/1/snap/manifest.yaml
    comp viahost "$D/viahost@1.0" /var/lib/dpkg/status /snap/core22/1/x
    comp npmpkg "pkg:npm/left-pad@1.0.0" /var/lib/snapd/snap/core22/2/usr/lib/node/package.json
    comp rh "pkg:rpm/rhel/rhpkg@1.0" /snap/nonexistent/1/x
} | jq -s '{bomFormat: "CycloneDX", specVersion: "1.6", version: 1, components: .}' > "$WORK/in.json"

echo "== the script =="
cp "$WORK/in.json" "$WORK/out.json"
python3 "$LIB/snap-distro.py" "$WORK/out.json" "$R" 2>"$WORK/err"
purl() { jq -r --arg n "$1" --arg l "${2:-}" '[.components[] | select(.name == $n and (($l == "") or (.properties[0].value == $l))) | .purl] | first' "$WORK/out.json"; }
prop() { jq -r --arg n "$1" --arg p "$2" --arg l "${3:-}" '[.components[] | select(.name == $n and (($l == "") or (.properties[0].value == $l))) | .properties[] | select(.name == $p) | .value] | first // "-"' "$WORK/out.json"; }
check "a host package is untouched" "$(purl host-a)" "$D/host-a@1.0"
check "Ubuntu Core 24 reads as ubuntu-24.04 (not ubuntu-core)" "$(purl libc6 /snap/core24/2307/usr/share/snappy/dpkg.yaml)" "$D/libc6@1.0?distro=ubuntu-24.04"
check "Ubuntu Core 22 reads as ubuntu-22.04" "$(purl libc6 /snap/core22/2/usr/share/snappy/dpkg.yaml)" "$D/libc6@1.0?distro=ubuntu-22.04"
check "Ubuntu Core 18 reads as ubuntu-18.04" "$(purl libc6 /snap/core18/3/usr/share/snappy/dpkg.yaml)" "$D/libc6@1.0?distro=ubuntu-18.04"
check "an app snap takes its base's distro from the installed base snap" "$(purl ffpkg)" "$D/ffpkg@1.0?distro=ubuntu-24.04"
check "an app snap replaces the host's distro with its base's" "$(purl gimppkg)" "$D/gimppkg@1.0?arch=amd64&distro=ubuntu-22.04"
check "an app snap whose base is not installed reads it from the name" "$(purl oldpkg)" "$D/oldpkg@1.0?distro=ubuntu-20.04"
check "a snap with no base takes the release it was built on (manifest)" "$(purl snapdpkg)" "$D/snapdpkg@1.0?arch=amd64&distro=ubuntu-22.04"
check "base: bare with no build release has no distro" "$(purl barepkg)" "$D/barepkg@1.0"
check "a base outside the snap folders is not followed" "$(purl evilpkg)" "$D/evilpkg@1.0"
check "a snap folder that links out of the root is not read" "$(purl linkpkg)" "$D/linkpkg@1.0"
check "only location 0 decides: a host package also seen in a snap stays the host's" "$(purl viahost)" "$D/viahost@1.0"
check "a package that is no deb, rpm or apk keeps its purl" "$(purl npmpkg)" "pkg:npm/left-pad@1.0.0"
check "a snap that is not on disk adds no distro" "$(purl rh)" "pkg:rpm/rhel/rhpkg@1.0"
check "all four core22/core24/core18 revisions are kept" "$(jq '[.components[] | select(.name == "libc6")] | length' "$WORK/out.json")" "4"
check "bomlens:snap names the snap" "$(prop libc6 bomlens:snap /snap/core22/2/usr/share/snappy/dpkg.yaml)" "core22"
check "bomlens:snap-revision names the revision" "$(prop libc6 bomlens:snap-revision /snap/core22/2/usr/share/snappy/dpkg.yaml)" "2"
check "bomlens:snap-base-distro names the distro" "$(prop ffpkg bomlens:snap-base-distro)" "ubuntu-24.04"
check "no base distro property when it is unknown" "$(prop barepkg bomlens:snap-base-distro)" "-"
check "the snap property is there when the distro is unknown" "$(prop barepkg bomlens:snap)" "barefoo"
check "the snapd folder layout is recognised" "$(prop npmpkg bomlens:snap)" "core22"
check "a host package has no snap property" "$(prop host-a bomlens:snap)" "-"
check "a second run changes nothing" "$(python3 "$LIB/snap-distro.py" "$WORK/out.json" "$R" 2>/dev/null; jq -S . "$WORK/out.json" | md5sum)" "$(jq -S . "$WORK/out.json" | md5sum)"
jq '.components |= map(select(.name == "host-a"))' "$WORK/in.json" > "$WORK/none.json"
cp "$WORK/none.json" "$WORK/none.before"; python3 "$LIB/snap-distro.py" "$WORK/none.json" "$R" 2>/dev/null
cmp -s "$WORK/none.json" "$WORK/none.before" && pass "a scan with no snap leaves the file untouched" || fail "no-snap file changed"
# Ubuntu Core with an unknown ID or a version that is no Ubuntu Core number.
printf 'ID=ubuntu-core\nVERSION_ID="abc"\n' > "$R/snap/core22/1/etc/os-release"; cp "$R/snap/core22/1/etc/os-release" "$R/snap/core22/1/usr/lib/os-release"
printf 'ID=mystery\nVERSION_ID="1"\n' > "$R/snap/core22/2/etc/os-release"; cp "$R/snap/core22/2/etc/os-release" "$R/snap/core22/2/usr/lib/os-release"
cp "$WORK/in.json" "$WORK/out2.json"; python3 "$LIB/snap-distro.py" "$WORK/out2.json" "$R" 2>/dev/null
check "an os-release that names no known distro gives none" \
    "$(jq -r '[.components[] | select(.properties[0].value == "/snap/core22/2/usr/share/snappy/dpkg.yaml") | .purl] | first' "$WORK/out2.json")" "$D/libc6@1.0"
mkbase core22 1 22; mkbase core22 2 22

echo "== real syft =="
if command -v syft >/dev/null 2>&1; then
    syft "dir:$R" -o cyclonedx-json 2>/dev/null > "$WORK/syft.json"
    got="$(jq -r '[.components[]? | select(.name == "libc6") | (.purl // "-")] | unique | join(" ")' "$WORK/syft.json")"
    if [ -n "$got" ] && [ "$got" != "-" ]; then
        python3 "$LIB/snap-distro.py" "$WORK/syft.json" "$R" 2>/dev/null
        check "syft's libc6 of each base snap, relabelled by release" \
            "$(jq -r '[.components[] | select(.name == "libc6") | .purl | capture("distro=(?<d>[^&]*)").d] | unique | join(",")' "$WORK/syft.json")" \
            "ubuntu-18.04,ubuntu-22.04,ubuntu-24.04"
        check "none carries the host or the ubuntu-core name" \
            "$(jq -r '[.components[] | select(.name == "libc6") | .purl | select(test("ubuntu-core|26.04"))] | length' "$WORK/syft.json")" "0"
    else
        echo "  SKIP: this syft reads no dpkg.yaml from the tree"
    fi
else
    echo "  SKIP: syft is not installed"
fi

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
D2="$WORK/run"; mkdir -p "$D2"
( cd "$D2" && env PATH="$STUB:$PATH" MODE=ROOTFS TARGET_DIR="$R" PROJECT_NAME=demo PROJECT_VERSION=1.0 \
    HOST_OUTPUT_DIR="$D2" BOMLENS_LIBDIR="$LIB" UPLOAD_ENABLED=false GENERATE_SECURITY=false \
    GENERATE_NOTICE=false SECURITY_ENRICH=false ENRICH_EOL=false ENRICH_MALICIOUS=false bash "$ENTRY" ) > "$D2.log" 2>&1
B="$D2/demo_1.0_bom.json"
check "the scan labels the base snaps by release" \
    "$(jq -r '[.components[] | select(.name == "libc6") | .purl | capture("distro=(?<d>[^&]*)").d] | unique | join(",")' "$B" 2>/dev/null)" "ubuntu-18.04,ubuntu-22.04,ubuntu-24.04"
check "the scan keeps the revisions with their property" \
    "$(jq -r '[.components[] | select(.name == "libc6") | .properties[] | select(.name == "bomlens:snap-revision") | .value] | sort | join(",")' "$B" 2>/dev/null)" "1,2,2307,3"

echo "== the security scan =="
# A Trivy that reports one finding per package, under a target named after the
# operating-system component it was given: the way it attaches packages to one OS.
cat > "$STUB/trivy" <<'SH'
#!/bin/bash
[ "${1:-}" = version ] && { echo '{"Version":"0.0.0-stub"}'; exit 0; }
out=""; prev=""; for a in "$@"; do [ "$prev" = "--output" ] && out="$a"; prev="$a"; done
in="${!#}"
jq '([.components[]? | select(.type == "operating-system") | .name + " " + .version] | first // "none") as $os
    | {Results: [{Target: ("sbom (" + $os + ")"), Class: "os-pkgs",
        Vulnerabilities: [.components[]? | select((.purl // "") | startswith("pkg:deb/"))
            | {VulnerabilityID: "CVE-2000-0001", PkgName: .name, PkgIdentifier: {PURL: .purl}}]}]}' "$in" > "$out"
exit 0
SH
chmod +x "$STUB/trivy"
SEC="$WORK/sec"; mkdir -p "$SEC"
jq '.components += [{type: "operating-system", "bom-ref": "os:ubuntu@24.04", name: "ubuntu", version: "24.04"}]' "$B" > "$SEC/bom.json"
( cd "$SEC" && PATH="$STUB:$PATH" bash "$LIB/scan-security.sh" "$SEC/bom.json" "$SEC/out" demo ) > "$SEC.log" 2>&1
J="$SEC/out_security.json"
check "the host's packages are matched against the host release" \
    "$(jq -r '[.Results[] | select(.Target | endswith("(ubuntu 24.04)")) | .Vulnerabilities[].PkgName] | index("host-a") != null' "$J" 2>/dev/null)" "true"
check "the packages of a snap on Ubuntu 22.04 are matched against 22.04" \
    "$(jq -r '[.Results[] | select(.Target | endswith("(ubuntu 22.04)")) | .Vulnerabilities[].PkgIdentifier.PURL | select(test("libc6|gimppkg"))] | length' "$J" 2>/dev/null)" "3"
check "the 18.04 and 20.04 snap packages are matched on their own" \
    "$(jq -r '[.Results[] | select((.Target | endswith("(ubuntu 18.04)")) or (.Target | endswith("(ubuntu 20.04)"))) | .Vulnerabilities[].PkgName] | sort | join(",")' "$J" 2>/dev/null)" "libc6,oldpkg"
check "a package matched against 24.04 carries no other distro" \
    "$(jq -r '[.Results[] | select(.Target | endswith("(ubuntu 24.04)")) | .Vulnerabilities[].PkgIdentifier.PURL | select(test("distro=") and (test("distro=ubuntu-24.04") | not))] | length' "$J" 2>/dev/null)" "0"
check "the host package appears once (the main pass leaves the snaps out)" \
    "$(jq -r '[.Results[].Vulnerabilities[] | select(.PkgName == "host-a")] | length' "$J" 2>/dev/null)" "1"
check "a snap package with no known distro is listed as not checked, with its own reason" \
    "$(jq -r '[.UncheckedComponents.Components[] | select(.Reason == "snap-distro") | .Name] | sort | join(",")' "$J" 2>/dev/null)" "barepkg,evilpkg,linkpkg,rh"
check "it is not a scan failure" "$(jq -r 'has("ScanError")' "$J" 2>/dev/null)" "false"
check "the report reads as a normal result" "$(grep -c 'did not complete' "$SEC/out_security.md")" "0"
check "the report names the reason" "$(grep -c 'package in a snap whose base distro is unknown' "$SEC/out_security.md")" "4"
bash "$LIB/evaluate-gate.sh" "$SEC/bom.json" "$SEC/out" vulnerability=critical >/dev/null 2>&1
check "the gate judges the scan" "$(cut -f1 "$SEC/out_gate.result" 2>/dev/null)" "ok"
# A snap pass that fails lists its packages as not checked, and nothing else.
cp "$STUB/trivy" "$STUB/trivy.ok"
cat > "$STUB/trivy" <<'SH'
#!/bin/bash
in="${!#}"
if jq -e 'any(.components[]?; .type == "operating-system" and .version == "22.04")' "$in" >/dev/null 2>&1; then exit 1; fi
exec "$(dirname "$0")/trivy.ok" "$@"
SH
chmod +x "$STUB/trivy"
SEC2="$WORK/sec2"; mkdir -p "$SEC2"; cp "$SEC/bom.json" "$SEC2/bom.json"
( cd "$SEC2" && PATH="$STUB:$PATH" bash "$LIB/scan-security.sh" "$SEC2/bom.json" "$SEC2/out" demo ) > "$SEC2.log" 2>&1
J2="$SEC2/out_security.json"
check "a failed snap pass is not a scan failure" "$(jq -r 'has("ScanError")' "$J2" 2>/dev/null)" "false"
check "its packages are listed as not checked (the 22.04 snaps, once per package, and the four with none)" \
    "$(jq -r '[.UncheckedComponents.Components[] | select(.Reason == "snap-distro")] | length' "$J2" 2>/dev/null)" "7"
check "the other passes still report" "$(jq -r '[.Results[].Target] | map(select(endswith("(ubuntu 18.04)"))) | length' "$J2" 2>/dev/null)" "1"

echo
echo "Passed: $PASS, Failed: $FAIL"
[ "$FAIL" -eq 0 ]
