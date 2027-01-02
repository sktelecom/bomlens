#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-firmware-unpack.sh — No-Docker unit tests for the firmware unpack and
# component-merge stage of scan-firmware.sh.
#
# The defects these guard:
#   - cve-bin-tool writes one placeholder component named after the directory it
#     scanned, whether or not it identified anything. Shipping it turned "found
#     nothing" into "found one component", which reads as a result.
#   - the failure message named the whole unpacker chain regardless of which
#     tools were installed, sending people after a format problem when the tool
#     simply was not in the image.
#   - Windows installers (NSIS) went unextracted even though 7z, which reads
#     them, was already in the image.
#
# The merge filter is lifted out of the shipping script rather than
# re-implemented, from its `name() {` line to the first line that is exactly `}`.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT_DIR/docker/lib/scan-firmware.sh"
FIX="$ROOT_DIR/tests/fixtures"
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }

if ! command -v jq >/dev/null 2>&1; then
    echo "[ERROR] jq is required for firmware unpack unit tests"; exit 1
fi

body="$(awk '
    /^comps_of\(\) \{/ { inside = 1 }
    inside { print }
    inside && $0 == "}" { exit }
' "$SCRIPT")"
if [ -z "$body" ]; then
    echo "[ERROR] could not lift comps_of out of scan-firmware.sh (was it renamed?)"; exit 1
fi
eval "$body"
# comps_of reads the scan's work directory.
export WORK=/tmp/tmp.aBcD

echo "== an identification that found nothing reports nothing =="

n=$(comps_of "$FIX/cvebintool-placeholder-only.json" | jq 'length')
if [ "$n" = "0" ]; then
    pass "a scan with only the cve-bin-tool placeholder yields no components"
else
    fail "the placeholder survived into the component list" "got $n component(s)"
fi

echo "== real identifications are kept, and their names cleaned =="

got="$(comps_of "$FIX/cvebintool-identified.json")"
n=$(printf '%s' "$got" | jq 'length')
if [ "$n" = "4" ]; then
    pass "the placeholder is dropped and the real components are kept"
else
    fail "unexpected component count" "expected 4, got $n: $got"
fi

# The second pass names its output `<image>.extracted/`, so the same file arrives
# both as `bin/openssl` and as `sqfs.img.extracted/bin/openssl`. Strip both that
# marker and unblob's `_extract/`, or the two survive as separate components with
# different dedupe keys.
same=$(printf '%s' "$got" | jq '[.[] | select(.name == "bin/openssl")] | length')
if [ "$same" = "2" ]; then
    pass "the second pass's own directory name is stripped too"
else
    fail "an .extracted/ prefix survived into a component name" \
         "both entries should reduce to bin/openssl; got $same of 2"
fi

if printf '%s' "$got" | jq -e 'any(.[]; .name == "openssl" and .version == "1.1.1v")' >/dev/null; then
    pass "an identified library keeps its name and version"
else
    fail "openssl 1.1.1v missing from the merged components" "$got"
fi

# cve-bin-tool names a file it cannot attribute by its full path on disk, which
# at that point is the throwaway unpack directory. Only the path inside the
# firmware is meaningful to anyone reading the delivered SBOM.
if printf '%s' "$got" | jq -e 'any(.[]; .name == "usr/bin/busybox")' >/dev/null; then
    pass "an unattributed binary is named by its path inside the firmware"
else
    fail "the scanning machine's temp path leaked into the component name" "$got"
fi

if printf '%s' "$got" | jq -e 'any(.[]; .name | startswith("CVEBINTOOL"))' >/dev/null; then
    fail "a CVEBINTOOL placeholder is still present"
else
    pass "no CVEBINTOOL placeholder in the merged output"
fi

echo "== the unpacker chain reaches Windows installer formats =="

# 7z reads NSIS and Inno Setup installers, which unblob does not unpack. It is
# already in the image, so its absence from the chain was the whole reason a
# supplier's product installer produced an empty SBOM.
if grep -q 'command -v 7z' "$SCRIPT"; then
    pass "7z is part of the unpacker fallback chain"
else
    fail "7z is missing from the unpacker fallback chain"
fi

# The chain must stay ordered: format-aware unpackers first, 7z last, because 7z
# will also carve fragments out of files it does not really understand.
unblob_at=$(grep -n 'command -v unblob' "$SCRIPT" | head -1 | cut -d: -f1)
sevenzip_at=$(grep -n 'command -v 7z' "$SCRIPT" | head -1 | cut -d: -f1)
if [ -n "$unblob_at" ] && [ -n "$sevenzip_at" ] && [ "$unblob_at" -lt "$sevenzip_at" ]; then
    pass "7z runs only after the format-aware unpackers"
else
    fail "7z is not ordered after unblob" "unblob at ${unblob_at:-?}, 7z at ${sevenzip_at:-?}"
fi

echo "== the failure message names only what was actually run =="

# Naming a tool that is not installed sends the reader after a format problem
# that does not exist.
if grep -q 'tried: ' "$SCRIPT"; then
    pass "the message reports the unpackers that ran"
else
    fail "the message does not report which unpackers ran"
fi

for absent in BANG bang-scanner; do
    if grep -q "no unpacker produced files.*$absent" "$SCRIPT"; then
        fail "the failure message still names $absent, which the image does not install"
    else
        pass "the failure message does not claim $absent was tried"
    fi
done

echo "== a carved-but-unopened filesystem image is opened on a second pass =="

# unblob carves a squashfs out of a firmware blob but cannot always extract it,
# and that carve counts as "unblob produced files" — so the fallback chain is
# skipped and the pipeline catalogs one opaque blob. Measured on an OpenWrt
# rootfs: 1 component before the second pass, 199 after. The checks below guard
# the two ways this silently regresses.
if grep -q 'extract_carved_filesystems' "$SCRIPT"; then
    pass "the carved-filesystem pass exists"
else
    fail "the carved-filesystem pass is gone"
fi

# The whole point is that it runs even though unblob reported success. Gating it
# on `unpacked = 0` would restore the defect while leaving the function in place.
carve_line=$(grep -n 'while \[ "\$carve_round"' "$SCRIPT" | head -1 | cut -d: -f1)
if [ -n "$carve_line" ]; then
    guard=$(sed -n "${carve_line}p" "$SCRIPT")
    case "$guard" in
        *'unpacked'*) fail "the carved-filesystem pass is gated on the unpack result" "$guard" ;;
        *) pass "the carved-filesystem pass runs regardless of the unpack result" ;;
    esac
else
    fail "could not find the carved-filesystem loop"
fi

# Nested images need more than one pass, but an unbounded loop on a crafted image
# would never end.
if sed -n "${carve_line:-1}p" "$SCRIPT" | grep -qE '\-lt [0-9]+'; then
    pass "the retry loop is bounded"
else
    fail "the retry loop has no bound"
fi

# When the extractor is missing the function must report "no progress", or the
# caller loops doing nothing and marks the firmware as unpacked.
if awk '/^extract_carved_filesystems\(\) \{/,/^}/' "$SCRIPT" \
   | grep -q 'command -v unsquashfs .* || return 1'; then
    pass "a missing extractor reports no progress"
else
    fail "a missing extractor does not report no progress" \
         "the caller would mark the firmware unpacked and skip the warning"
fi

echo "== an empty result says why it is empty =="

# Seven vendor firmware images were scanned; three returned zero components, for
# three different reasons — encrypted payload, a squashfs variant the bundled
# extractor rejects, and a tree that unpacked but matched no signature. Reporting
# all three as a bare "components=0" leaves the reader unable to tell a clean scan
# from a failed one, and only one of the three is theirs to act on.
if grep -q 'no components identified' "$SCRIPT"; then
    pass "an empty result is called out"
else
    fail "an empty result is reported as a bare component count"
fi

# The distinguishing input is the list of images that were found but not opened.
# Drop the recording and every empty result collapses to the same generic message.
if awk '/^extract_carved_filesystems\(\) \{/,/^}/' "$SCRIPT" | grep -q 'CARVED_UNOPENED='; then
    pass "images that could not be opened are recorded, not just skipped"
else
    fail "an unopenable filesystem image is skipped without a trace" \
         "every empty result would then report the same generic cause"
fi

# The reason must come from the extractor, not from a guess. Guessing once shipped
# a message telling readers to find sasquatch when unsquashfs was actually refusing
# to write an SELinux attribute — a one-flag problem, sent in the wrong direction.
if grep -q '2>"\$err"' "$SCRIPT"; then
    pass "the extractor's own error output is captured"
else
    fail "the extractor's error output is discarded" \
         "the cause can then only be guessed at"
fi

if awk '/^extract_carved_filesystems\(\) \{/,/^}/' "$SCRIPT" | grep -q 'reason='; then
    pass "the recorded entry carries the reason, not just the path"
else
    fail "no reason is recorded alongside the unopenable image"
fi

# unsquashfs restores extended attributes by default and treats a refused
# security.selinux write as fatal, aborting mid-extraction. Both call sites must
# turn that off or a standard squashfs comes out empty.
# Every extractor invocation, including the one that runs the tool through a
# variable, has to pass the flag — a new call site without it aborts the same way.
calls=$(grep -cE '_tmo (unsquashfs|sasquatch|"\$tool")' "$SCRIPT")
noxattr=$(grep -cE '_tmo (unsquashfs|sasquatch|"\$tool") -no-xattrs' "$SCRIPT")
if [ "$noxattr" -ge 1 ] && [ "$noxattr" -eq "$calls" ]; then
    pass "every extractor call disables extended-attribute restore ($noxattr/$calls)"
else
    fail "an extractor call still restores extended attributes" \
         "$noxattr of $calls calls pass -no-xattrs; the others abort on SELinux writes"
fi

# Three branches, so the reader gets a cause rather than a catch-all.
branches=$(sed -n '/no components identified/,/^fi$/p' "$SCRIPT" | grep -cE '^\s*(if|elif)')
if [ "${branches:-0}" -ge 3 ]; then
    pass "the diagnostic distinguishes at least three causes"
else
    fail "the diagnostic does not distinguish the known causes" "found $branches branch(es)"
fi

echo "== a byte-swapped squashfs is still recognized as one =="

# `file` calls a vendor image with swapped magic plain "data". A Zyxel switch keeps
# its whole system in such an image, so trusting `file` meant walking past a 3.9 MB
# root filesystem and cataloguing the boot initramfs instead — 1 component against
# the 17 the vendor declares in its own notice.
fn="$(awk '/^is_squashfs_image\(\) \{/,/^}/' "$SCRIPT")"
if [ -n "$fn" ]; then
    pass "squashfs detection is a dedicated check"
else
    fail "is_squashfs_image is gone"
fi

if awk '/^extract_carved_filesystems\(\) \{/,/^}/' "$SCRIPT" | grep -q 'file -b'; then
    fail "the carve pass decides from \`file\` output again" \
         "a swapped-magic image reports as \"data\" and would be walked past"
else
    pass "the carve pass does not depend on \`file\` output"
fi

# All four arrangements: both endiannesses, each with and without 16-bit word swap.
for magic in 68737173 73717368 73687371 71736873; do
    if printf '%s' "$fn" | grep -q "$magic"; then
        pass "magic $magic accepted"
    else
        fail "magic $magic not accepted" "one of the four squashfs arrangements is missing"
    fi
done

echo "== the two passes' records of one component are merged, not both shipped =="

# syft's binary classifier and cve-bin-tool describe the same component
# differently: `application` with a purl against `library` with a CPE and none.
# Keyed on `.purl // name@version` those landed in different groups and both
# shipped. Measured on the vendor firmware corpus: busybox, curl and openssl were
# duplicated on every image that yielded components.
#
# The filter is lifted out of the shipping script rather than re-implemented.
# The invocation spans several lines (one --slurpfile each) before the quote that
# opens the filter, so skip forward to that quote rather than assuming line one.
merge_filter="$(awk '
    /^jq -n --slurpfile a "\$WORK\/pkg-comps.json"/ { inside = 1; next }
    inside && !started { if ($0 ~ /'"'"'$/) started = 1; next }
    started && /^'"'"' > "\$WORK\/merged.json"$/ { exit }
    started { print }
' "$SCRIPT")"
if [ -z "$merge_filter" ]; then
    echo "[ERROR] could not lift the merge filter out of scan-firmware.sh (was it renamed?)"; exit 1
fi

merged="$(jq -n --slurpfile a "$FIX/merge-pkg-comps.json" \
                --slurpfile b "$FIX/merge-bin-comps.json" \
                --slurpfile c <(echo '[]') --slurpfile d <(echo '[]') \
                --slurpfile e <(echo '[]') --slurpfile f <(echo '[]') --slurpfile g <(echo '[]') "$merge_filter")"

# A gcc record marked compiler-mark keeps the mark only when every record it is
# merged with has it too.
cm_rec() { jq -n --arg r "$1" --argjson m "$2" '{type: "library", name: "gcc", version: "4.4.6", "bom-ref": $r}
    + (if $m then {properties: [{name: "bomlens:evidenceGrade", value: "compiler-mark"}]} else {} end)'; }
cm_merge() { # <records a> <records e>: the grade of the merged gcc record
    jq -n --slurpfile a <(printf '%s' "$1") --slurpfile b <(echo '[]') --slurpfile c <(echo '[]') --slurpfile d <(echo '[]') \
        --slurpfile e <(printf '%s' "$2") --slurpfile f <(echo '[]') --slurpfile g <(echo '[]') "$merge_filter" \
        | jq -c '[.[] | select(.name == "gcc") | [.properties[]? | select(.name == "bomlens:evidenceGrade") | .value]]'
}
got="$(cm_merge "[$(cm_rec bin true)]" "[$(cm_rec extra false)]") $(cm_merge "[$(cm_rec bin true)]" "[$(cm_rec extra true)]") $(cm_merge "[$(cm_rec bin true)]" '[]')"
[ "$got" = '[[]] [["compiler-mark"]] [["compiler-mark"]]' ] \
    && pass "merging a compiler-mark gcc record with another record drops the mark; two marked records, or one alone, keep it" \
    || fail "compiler-mark across a merge" "$got"

n=$(printf '%s' "$merged" | jq '[.[] | select(.name == "openssl" and .version == "1.0.2h")] | length')
if [ "$n" = "1" ]; then
    pass "one component described by both passes is reported once"
else
    fail "the same component is still reported twice" "openssl 1.0.2h appears $n time(s)"
fi

# The purl is what the CVE step matches on, so it has to survive the merge; the
# CPE and the other pass's file location are what a reader checks the claim with.
one="$(printf '%s' "$merged" | jq '[.[] | select(.name == "openssl" and .version == "1.0.2h")][0]')"
if printf '%s' "$one" | jq -e '.purl == "pkg:generic/openssl@1.0.2h" and (.cpe | length) > 0' >/dev/null; then
    pass "the merged record keeps the purl and the CPE"
else
    fail "the merged record lost the purl or the CPE" "$one"
fi

locs=$(printf '%s' "$one" | jq '[.evidence.occurrences[]?.location] | length')
if [ "$locs" = "1" ]; then
    pass "the location only one pass recorded is carried over"
else
    fail "an occurrence was dropped or duplicated" "got $locs location(s): $one"
fi

# Two versions of the same component at the same path are two findings, not one.
if printf '%s' "$merged" | jq -e 'any(.[]; .name == "openssl" and .version == "1.0.2r")' >/dev/null; then
    pass "a different version of the same component stays separate"
else
    fail "a distinct version was merged away"
fi

# enrich-os-context.py looks for exactly `operating-system` to give Trivy its OS
# context. Folding syft's distro record into the busybox binary would remove it.
os_n=$(printf '%s' "$merged" | jq '[.[] | select(.type == "operating-system")] | length')
if [ "$os_n" = "1" ]; then
    pass "the distro record survives the merge"
else
    fail "the operating-system component was merged away" \
         "Trivy loses its OS context; got $os_n"
fi

# `file` entries are the file listing, not components.
if printf '%s' "$merged" | jq -e 'any(.[]; .type == "file" and .name == "bin/openssl")' >/dev/null; then
    pass "file entries are left alone"
else
    fail "a file entry was merged into a component"
fi

# Left alone is not the same as passed through untouched. The two extraction
# passes hold the same rootfs twice, so one file arrives as two identical `file`
# entries; excluding them from the merge without deduping them ships both.
fn=$(printf '%s' "$merged" | jq '[.[] | select(.type == "file" and .name == "bin/openssl")] | length')
if [ "$fn" = "1" ]; then
    pass "an identical file entry from both extraction passes is reported once"
else
    fail "the same file is reported $fn time(s)" \
         "types excluded from the merge still have to be deduped among themselves"
fi

# Same name and version, two different purls: nothing here can tell whether those
# are one component or two, so they stay separate.
z=$(printf '%s' "$merged" | jq '[.[] | select(.name == "zlib")] | length')
if [ "$z" = "2" ]; then
    pass "two different purls under one name and version are not merged"
else
    fail "entries with different purls were merged" "expected 2 zlib entries, got $z"
fi

# A purl written from a container layer's own os-release is shorter than the one
# syft writes for the same package in the rootfs, because the architecture is not
# in the SBOM to copy. Counted as a second purl it would split every package
# installed in both the rootfs and a container into one component per container:
# measured on one switch OS, 5,619 entries where 192 belonged.
store_merge="$(jq -n \
    --slurpfile a "$FIX/merge-pkg-comps.json" \
    --slurpfile b <(echo '[]') --slurpfile c <(echo '[]') --slurpfile d <(echo '[]') \
    --slurpfile e '/dev/stdin' --slurpfile f <(echo '[]') --slurpfile g <(echo '[]') "$merge_filter" <<'EOF'
[{"type":"library","name":"openssl","version":"1.0.2h",
  "purl":"pkg:deb/debian/openssl@1.0.2h?distro=debian-13",
  "properties":[{"name":"bomlens:purlSource","value":"container-store-distro"},
                {"name":"bomlens:container:image","value":"app-one@1.0"}]},
 {"type":"library","name":"openssl","version":"1.0.2h",
  "purl":"pkg:deb/debian/openssl@1.0.2h?distro=debian-13",
  "properties":[{"name":"bomlens:purlSource","value":"container-store-distro"},
                {"name":"bomlens:container:image","value":"app-two@2.0"}]},
 {"type":"library","name":"only-in-container","version":"1.0",
  "purl":"pkg:deb/debian/only-in-container@1.0?distro=debian-13",
  "properties":[{"name":"bomlens:purlSource","value":"container-store-distro"},
                {"name":"bomlens:container:image","value":"app-one@1.0"}]},
 {"type":"library","name":"only-in-container","version":"1.0",
  "purl":"pkg:deb/debian/only-in-container@1.0?distro=debian-13",
  "properties":[{"name":"bomlens:purlSource","value":"container-store-distro"},
                {"name":"bomlens:container:image","value":"app-two@2.0"}]}]
EOF
)"
n=$(printf '%s' "$store_merge" | jq '[.[] | select(.name == "openssl" and .version == "1.0.2h")] | length')
if [ "$n" = "1" ]; then
    pass "a package in the rootfs and in containers stays one component"
else
    fail "a package was split once per container" "openssl 1.0.2h appears $n time(s)"
fi

# The rootfs is the filesystem the device boots, so its record stays the base of
# the group and the identifier read off the rootfs is the one that ships.
got="$(printf '%s' "$store_merge" | jq -r '
    [.[] | select(.name == "openssl" and .version == "1.0.2h")][0].purl')"
if [ "$got" = "pkg:generic/openssl@1.0.2h" ]; then
    pass "the merged record keeps syft's purl over the synthesized one"
else
    fail "the synthesized purl displaced syft's" "got $got"
fi

# Every container the package was found in still has to be readable off it.
imgs=$(printf '%s' "$store_merge" | jq '[.[] | select(.name == "openssl")
    | .properties[]? | select(.name == "bomlens:container:image")] | length')
if [ "$imgs" = "2" ]; then
    pass "the merged record still names every container the package is in"
else
    fail "a container membership was lost in the merge" "got $imgs of 2"
fi

# A package that only exists inside containers keeps the purl written for it —
# that identifier is the only thing the vulnerability step can match on.
n=$(printf '%s' "$store_merge" | jq '[.[] | select(.name == "only-in-container")] | length')
got="$(printf '%s' "$store_merge" | jq -r '[.[] | select(.name == "only-in-container")][0].purl')"
if [ "$n" = "1" ] && [ "$got" = "pkg:deb/debian/only-in-container@1.0?distro=debian-13" ]; then
    pass "a package found only in containers is reported once, with its purl"
else
    fail "a container-only package lost its identifier or was duplicated" \
         "$n entr(y/ies), purl $got"
fi

echo "== a component with no version left is still reported, and marked as such =="

# Signature identification only reports what it can read a version out of, so a
# component whose version string did not survive is missing from the SBOM
# entirely. On a Zyxel switch that is net-snmp, libradius and libtacplus — three
# of the seventeen the vendor declares in its own notice.
with_presence="$(jq -n --slurpfile a "$FIX/merge-pkg-comps.json" \
                       --slurpfile b "$FIX/merge-bin-comps.json" \
                       --slurpfile c "$FIX/elf-presence-comps.json" \
                       --slurpfile d <(echo '[]') \
                       --slurpfile e <(echo '[]') --slurpfile f <(echo '[]') --slurpfile g <(echo '[]') "$merge_filter")"

if printf '%s' "$with_presence" | jq -e 'any(.[]; .name == "net-snmp")' >/dev/null; then
    pass "a component only the ELF structure proves is carried into the SBOM"
else
    fail "the presence-only component was dropped" "$with_presence"
fi

# It has to be marked. Without the grade it is an ordinary row with an empty
# version field, and a reader takes "0 vulnerabilities" as covering it.
if printf '%s' "$with_presence" | jq -e '
      [.[] | select(.name == "net-snmp")][0]
      | any(.properties[]?; .name == "bomlens:evidenceGrade" and .value == "presence-only")
   ' >/dev/null; then
    pass "the presence-only grade survives the merge"
else
    fail "the evidence grade was lost" "nothing downstream can then tell the two apart"
fi

# No version means no purl and no CPE. Attaching either would let a matcher pair
# the component with some other release's advisories.
if printf '%s' "$with_presence" | jq -e '
      [.[] | select(.name == "net-snmp")][0]
      | (has("version") | not) and (has("purl") | not) and (has("cpe") | not)
   ' >/dev/null; then
    pass "a presence-only component carries no version, purl or CPE"
else
    fail "a presence-only component carries an identifier" \
         "a versionless component with an identifier can be matched to the wrong advisory"
fi

# The evidence is the point: a reader has to be able to check the claim.
if printf '%s' "$with_presence" | jq -e '
      [.[] | select(.name == "net-snmp")][0].evidence.occurrences | length > 0
   ' >/dev/null; then
    pass "the file that proves it is recorded"
else
    fail "no evidence recorded for a presence-only component"
fi

# openssl is in the ELF list too, but cve-bin-tool read 1.0.2h out of a binary.
# Reporting both lists openssl twice, once without a version, which reads as two
# findings when it is one component described twice.
n=$(printf '%s' "$with_presence" | jq '[.[] | select(.name == "openssl")] | length')
if [ "$n" = "2" ]; then
    pass "a presence-only judgement yields to the versioned ones for the same component"
else
    fail "presence-only openssl was kept alongside the versioned findings" \
         "expected the two versioned entries (1.0.2h, 1.0.2r), got $n"
fi

if printf '%s' "$with_presence" | jq -e '
      any(.[]; .name == "openssl"
          and any(.properties[]?; .name == "bomlens:evidenceGrade"))' >/dev/null; then
    fail "the versioned openssl was marked presence-only"
else
    pass "the versioned entries keep their grade"
fi

# The signature checker calls dropbear by its CPE product name. A name that only
# contains it, or that adds "lib" to that product name, is not a repeat.
dropbear="$(jq -n --slurpfile a <(echo '[]') \
    --slurpfile b <(echo '[{"type":"library","name":"dropbear_ssh","version":"2024.86"},{"type":"library","name":"libssh","version":"0.10.5"}]') \
    --slurpfile c <(jq -n '[("dropbear", "libdropbear-ssh", "dropbear-extras", "libssh2") | {type: "library", name: ., properties: [{name: "bomlens:evidenceGrade", value: "presence-only"}]}]') \
    --slurpfile d <(echo '[]') --slurpfile e <(echo '[]') --slurpfile f <(echo '[]') --slurpfile g <(echo '[]') "$merge_filter" \
    | jq -r '[.[] | .name + "@" + (.version // "")] | sort | join(" ")')"
if [ "$dropbear" = "dropbear-extras@ dropbear_ssh@2024.86 libdropbear-ssh@ libssh2@ libssh@0.10.5" ]; then
    pass "dropbear is listed once, with its version, and other names stay apart"
else
    fail "dropbear and dropbear_ssh in one image" "$dropbear"
fi

echo "== the ELF reader is wired in and its dependency is declared =="

# A NEEDED entry with no library file behind it is a link-time name a vendor is
# free to reuse, and it leaves a reader nothing to check. MikroTik RouterOS lists
# `libubox.so` beside its own libumsg, liburadius, libucrypto and libuc++ — its
# own `libu*` family, not OpenWrt's libubox — and it was reported as ubox with an
# empty evidence list until the file was made a requirement.
if grep -q 'if not e\["files"\]' "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "a NEEDED entry with no library file behind it is not reported"
else
    fail "a bare NEEDED entry can still produce a component" \
         "the claim would carry no evidence a reader can check"
fi


if [ -x "$ROOT_DIR/docker/lib/identify-elf-presence.py" ] || \
   [ -f "$ROOT_DIR/docker/lib/identify-elf-presence.py" ]; then
    pass "the ELF presence reader ships in lib/"
else
    fail "identify-elf-presence.py is missing"
fi

# readelf prints what it finds, and what it finds is attacker-supplied. A symbol
# name or section string that is not valid UTF-8 made the decode raise, and the
# exception escaped the whole pass — so one stray byte anywhere in a rootfs cost
# every judgement in the image, not just the file it came from. Measured on a
# switch OS image of some 38,000 files: the pass died and reported nothing.
if grep -qE 'text=True, *errors="replace"|errors="replace", *text=True' \
     "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "undecodable bytes in the reader's input do not abort the pass"
else
    fail "the ELF reader decodes strictly" \
         "one non-UTF-8 byte anywhere in the rootfs loses every judgement"
fi

# The behaviour, not just the flag: a stream carrying a byte that is not valid
# UTF-8 must be read to the end rather than raising partway.
if command -v python3 >/dev/null 2>&1; then
    if python3 - <<'PY'
import subprocess, sys, tempfile, os
fd, p = tempfile.mkstemp()
os.write(fd, b"File: x\nsym \xff\xfe bad\nFile: y\n")
os.close(fd)
try:
    proc = subprocess.Popen(["cat", p], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, errors="replace")
    n = sum(1 for _ in proc.stdout)
    proc.wait()
    sys.exit(0 if n == 3 else 1)
except UnicodeDecodeError:
    sys.exit(1)
finally:
    os.unlink(p)
PY
    then
        pass "a stream with an undecodable byte is read to the end"
    else
        fail "reading stopped at the undecodable byte"
    fi
fi

echo "== a cap the warning tells you to raise can actually be raised =="

# Both identification passes bound how many files they read, and both say so when
# they stop: "raise FW_VERSTR_MAX_FILES to cover the rest." That advice was false
# — bomlens.sh forwarded the presentation caps to the container and not these
# two, so the variable a reader set on the command line never arrived and the pass
# stopped in the same place as before. Measured on a switch OS image of some
# 38,000 files, where the version-string pass covered barely half of them.
for v in FW_VERSTR_MAX_FILES FW_VERSTR_MAX_BYTES FW_ELF_MAX_FILES \
         FW_KERNEL_MAX_FILES FW_KERNEL_MAX_BYTES FW_KERNEL_MAX_VERSIONS \
         FW_EXTRA_ROOTS FW_MAX_EXTRA_ROOTS \
         FW_BINKB_MAX_FILES FW_BINKB_MAX_BYTES FW_BINKB_TRUST_NEWEST FW_LOW_CONFIDENCE_CVE; do
    if grep -q -- "-e $v=" "$ROOT_DIR/scripts/bomlens.sh"; then
        pass "$v reaches the container"
    else
        fail "$v is never forwarded" \
             "the warning naming it tells the reader to do something that does nothing"
    fi
done

# The documented switches are forwarded by name, so one that is not set stays
# unset in the container and its default holds.
ppenv="$(awk '/^_pp_env_words\(\) \{/{on=1} on{print} on && /^}/{exit}' "$ROOT_DIR/scripts/bomlens.sh")"
forwarded() {
    if printf '%s\n' "$ppenv" | grep -qE -- "-e $1( |'|\$)"; then
        pass "$1 reaches the container"
    else
        fail "$1 is documented but never forwarded"
    fi
}
forwarded FW_DROP_OWNED
forwarded ENRICH_UPSTREAM_PURL

# Those variables are forwarded as `-e NAME=` whether or not anyone set one, so an
# unset cap arrives as an empty string. A bare int("") raises, which would abort
# the pass on every scan rather than fall back to the default.
for f in identify-version-strings identify-elf-presence identify-kernel-version; do
    if grep -q 'def cap(name, default)' "$ROOT_DIR/docker/lib/$f.py"; then
        pass "$f falls back when a cap arrives empty or malformed"
    else
        fail "$f reads its cap with a bare int()" \
             "an unset cap arrives as an empty string and would abort the pass"
    fi
done

# And the helper has to behave: empty and zero fall back, a real value is used.
cap_probe="$ROOT_DIR/tests/fixtures/cap-probe.py"
if [ -f "$cap_probe" ] && command -v python3 >/dev/null 2>&1; then
    if python3 "$cap_probe" "$ROOT_DIR/docker/lib/identify-version-strings.py" >/dev/null 2>&1; then
        pass "an empty or zero cap falls back, a real one is honoured"
    else
        fail "the cap helper does not behave as documented"
    fi
    if python3 "$cap_probe" "$ROOT_DIR/docker/lib/identify-kernel-version.py" >/dev/null 2>&1; then
        pass "identify-kernel-version's cap helper behaves the same way"
    else
        fail "identify-kernel-version's cap helper does not behave as documented"
    fi
fi

echo "== a version-string pattern reads its own stamp and nothing that resembles it =="

# The table is closed precisely because a loose pattern reads version-shaped text
# everywhere. Two sample files hold the strings a media player's codec plugins
# actually carry, and ten that look like them but are something else: a text
# editor of the same name, a columnar file format of the same name, a two-digit
# form the binary builds its string from, a format name without the vendor stamp.
# Both halves have to hold — reading none of the real four is as wrong as reading
# any of the ten.
verstr_dir="$ROOT_DIR/tests/fixtures/verstr-samples"
if [ -d "$verstr_dir" ] && command -v python3 >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
    verstr_out="$(python3 "$ROOT_DIR/docker/lib/identify-version-strings.py" \
                  "$verstr_dir" "$ROOT_DIR/docker/lib/version-string-map.json" 2>/dev/null)"
    for want in "libkate 0.4.1" "libtheora 1.1" "schroedinger 1.0.11" "orc 0.4.33"; do
        nm="${want% *}"; ver="${want#* }"
        if printf '%s' "$verstr_out" | jq -e --arg n "$nm" --arg v "$ver" \
            'any(.[]; .name == $n and .version == $v)' >/dev/null 2>&1; then
            pass "$nm is read from its own stamp as $ver"
        else
            fail "$nm $ver was not read from the sample stamp" "$verstr_out"
        fi
    done
    # Every judgement must come from the file holding real stamps. A hit in the
    # look-alike file means a pattern reaches text that is not a version stamp.
    if printf '%s' "$verstr_out" | jq -e \
        'all(.[]; .evidence.occurrences[0].location | test("codec-plugin"))' >/dev/null 2>&1; then
        pass "nothing is read out of the look-alike strings"
    else
        fail "a pattern matched text that only resembles a version stamp" "$verstr_out"
    fi
    # The theora entry is the one carrying a CPE, and a wrong one hands a codec
    # another project's advisories. xiph:theora is checked against the bundled
    # index at build time; here we only hold it to the vendor it was verified as.
    if printf '%s' "$verstr_out" | jq -e \
        'any(.[]; .name == "libtheora" and ((.cpe // "") | test("^cpe:2.3:a:xiph:theora:")))' \
        >/dev/null 2>&1; then
        pass "libtheora carries the xiph CPE and not another project's"
    else
        fail "libtheora lost its CPE or carries the wrong vendor" "$verstr_out"
    fi

    # Past the file cap the files left out must be the same on every run. The
    # walk is sorted, so with a cap of one the file in the first directory in
    # name order is the one read, whichever directory was made first.
    cap_root="$(mktemp -d)"
    mkdir -p "$cap_root/z" "$cap_root/a"
    cp "$verstr_dir/lookalikes.bin" "$cap_root/z/x.bin"
    cp "$verstr_dir/codec-plugin.bin" "$cap_root/a/x.bin"
    cap_out="$(FW_VERSTR_MAX_FILES=1 python3 "$ROOT_DIR/docker/lib/identify-version-strings.py" \
               "$cap_root" "$ROOT_DIR/docker/lib/version-string-map.json" 2>/dev/null)"
    if printf '%s' "$cap_out" | jq -e 'any(.[]; .name == "libkate")' >/dev/null 2>&1; then
        pass "the files read under the cap come in name order"
    else
        fail "the capped walk did not start with the first directory in name order" "$cap_out"
    fi
    # The same with the two trees swapped, so one of the two cases fails
    # whichever way the filesystem lists the directories.
    cp "$verstr_dir/codec-plugin.bin" "$cap_root/z/x.bin"
    cp "$verstr_dir/lookalikes.bin" "$cap_root/a/x.bin"
    cap_out="$(FW_VERSTR_MAX_FILES=1 python3 "$ROOT_DIR/docker/lib/identify-version-strings.py" \
               "$cap_root" "$ROOT_DIR/docker/lib/version-string-map.json" 2>/dev/null)"
    if printf '%s' "$cap_out" | jq -e 'any(.[]; .name == "libkate") | not' >/dev/null 2>&1; then
        pass "the capped walk leaves out the later directory, not the first one"
    else
        fail "the capped walk read a later directory before the first in name order" "$cap_out"
    fi
    rm -rf "$cap_root"
fi

# readelf had been arriving as another package's dependency. That is how a
# runtime file goes missing from a release without any build step failing.
if grep -qE '^\s+lzop zstd lz4 liblzo2-2 zlib1g binutils' "$ROOT_DIR/docker/Dockerfile"; then
    pass "binutils is installed by name, not inherited"
else
    fail "binutils is not named in the firmware install list" \
         "readelf would then be present only by luck"
fi

if grep -q 'readelf --version' "$ROOT_DIR/docker/Dockerfile"; then
    pass "the build fails if readelf is not runnable"
else
    fail "no build gate on readelf"
fi

# A string search would report busybox's help text mentioning "readline" as
# evidence that readline is linked in. The reader must work off the dynamic
# section instead.
if grep -qE '"readelf".*"-d"' "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "evidence comes from the ELF dynamic section, not from strings"
else
    fail "the reader does not read the dynamic section"
fi

# The digits in a SONAME are an ABI number. libcrypto.so.1.0.0 is not OpenSSL
# 1.0.0, and a wrong version draws another component's CVEs.
if grep -qE '"[^"]*":\s*"[^"]*[0-9]+\.[0-9]+' "$ROOT_DIR/docker/lib/elf-soname-map.json" \
   | grep -v '_comment'; then
    fail "the SONAME map carries a version" "filename digits are ABI numbers, not versions"
else
    pass "the SONAME map maps names only, never versions"
fi

echo "== a version cve-bin-tool's checkers do not match is still read =="

# Its checkers want a fixed string and regex per component: a three-digit
# requirement drops `FFmpeg version 4.1`, a CLI-only marker drops a library build.
with_verstr="$(jq -n --slurpfile a "$FIX/merge-pkg-comps.json" \
                     --slurpfile b "$FIX/merge-bin-comps.json" \
                     --slurpfile c "$FIX/elf-presence-comps.json" \
                     --slurpfile d "$FIX/version-string-comps.json" \
                     --slurpfile e <(echo '[]') --slurpfile f <(echo '[]') --slurpfile g <(echo '[]') "$merge_filter")"

if printf '%s' "$with_verstr" | jq -e '
      any(.[]; .name == "net-tools" and .version == "1.60")' >/dev/null; then
    pass "a version string form the checkers miss reaches the SBOM"
else
    fail "the version-string judgement was dropped" "$with_verstr"
fi

# The string it was read from, or the claim cannot be checked.
if printf '%s' "$with_verstr" | jq -e '
      [.[] | select(.name == "net-tools")][0]
      | any(.properties[]?; .name == "bomlens:versionEvidence" and (.value | length) > 0)
   ' >/dev/null; then
    pass "the matched string is recorded as evidence"
else
    fail "no evidence string recorded for a version-string judgement"
fi

# net-tools has no product anywhere in the NVD CPE index, and five unrelated
# products are called hydra. Attaching a CPE would hand the component another
# project's advisories, so the table leaves it off and the SBOM says so.
if printf '%s' "$with_verstr" | jq -e '
      [.[] | select(.name == "net-tools")][0]
      | (has("cpe") | not)
        and any(.properties[]?; .name == "bomlens:cpeUnmapped" and .value == "true")
   ' >/dev/null; then
    pass "a component with no safe identifier carries none, and is marked"
else
    fail "an unmapped component was given an identifier or left unmarked"
fi

# The presence-only uclibc from the ELF pass and the versioned one from here are
# one component. The versioned judgement wins.
n=$(printf '%s' "$with_verstr" | jq '[.[] | select(.name == "uclibc")] | length')
if [ "$n" = "1" ]; then
    pass "a version found here supersedes the presence-only judgement"
else
    fail "uclibc is reported $n time(s)" "the presence-only entry should have yielded"
fi

# The two passes do not always spell a component the same way. A library is read
# from its SONAME, so the structural pass calls it what the file is called, while
# a signature checker calls it what the project is called. Measured on an Extreme
# EXOS image: `expat` from the ELF pass stood beside `libexpat 2.5.0`, and `zstd`
# beside `zstandard 1.5.2` — the versionless judgement surviving is exactly what
# the rule above exists to prevent, and comparing the names as written missed it.
forms_in="$(jq -n '[
  {type:"library", name:"expat",
   properties:[{name:"bomlens:evidenceGrade", value:"presence-only"}]},
  {type:"library", name:"zstd",
   properties:[{name:"bomlens:evidenceGrade", value:"presence-only"}]},
  {type:"library", name:"openssl",
   properties:[{name:"bomlens:evidenceGrade", value:"presence-only"}]}
]')"
forms_versioned="$(jq -n '[
  {type:"library", name:"libexpat", version:"2.5.0"},
  {type:"library", name:"zstandard", version:"1.5.2"},
  {type:"library", name:"busybox", version:"1.35.0"}
]')"
forms_out="$(jq -n --slurpfile a <(echo "$forms_versioned") \
                   --slurpfile b <(echo "$forms_in") \
                   --slurpfile c <(echo '[]') --slurpfile d <(echo '[]') \
                   --slurpfile e <(echo '[]') --slurpfile f <(echo '[]') --slurpfile g <(echo '[]') "$merge_filter")"

for pair in expat:libexpat zstd:zstandard; do
    bare="${pair%%:*}"; full="${pair#*:}"
    n=$(printf '%s' "$forms_out" | jq --arg n "$bare" '[.[] | select(.name == $n)] | length')
    if [ "$n" = "0" ]; then
        pass "a presence-only $bare yields to the versioned $full"
    else
        fail "$bare survived beside $full" "the same component is reported twice"
    fi
done

# The versioned entries themselves must not be touched by the comparison.
if printf '%s' "$forms_out" | jq -e '
      ([.[] | select(.name == "libexpat" and .version == "2.5.0")] | length) == 1
      and ([.[] | select(.name == "zstandard" and .version == "1.5.2")] | length) == 1' >/dev/null; then
    pass "the versioned entries keep the names their producers gave them"
else
    fail "a versioned entry was renamed or dropped"
fi

# Written too loosely this would swallow a genuine presence-only finding. openssl
# is present only without a version here, and nothing versioned matches it.
if printf '%s' "$forms_out" | jq -e '
      [.[] | select(.name == "openssl")] | length == 1' >/dev/null; then
    pass "a presence-only component with no versioned counterpart survives"
else
    fail "a presence-only component was dropped with nothing to yield to"
fi

if printf '%s' "$with_verstr" | jq -e '
      [.[] | select(.name == "uclibc")][0] | .version == "0.9.28"' >/dev/null; then
    pass "the surviving uclibc is the versioned one"
else
    fail "the versionless uclibc won over the versioned one"
fi

echo "== the kernel is read from wherever in the image it sits =="

# Every pass above reads only inside the rootfs. Two firmware images measured
# this session both boot a kernel that sits outside it: an install ISO whose
# boot catalog and install payload are sibling top-level trees, and an image
# where the kernel is an intermediate decompression stage unblob unpacks
# *through* on the way down to the rootfs rather than a file inside it. In
# both a rootfs-scoped search never reads the file naming the kernel version.
if command -v python3 >/dev/null 2>&1; then
    KTREE="$(mktemp -d)"

    mkdir -p "$KTREE/boot_extract/mod_extract" \
             "$KTREE/a_extract" "$KTREE/b_extract" \
             "$KTREE/lookalike" "$KTREE/rootfs/lib/modules/5.10.177"

    python3 - "$KTREE" <<'PY'
import sys
root = sys.argv[1]
# The kernel image's own boot banner. The byte before "Linux version" is a NUL
# here, as it is in a real gzip-uncompressed vmlinux -- never a newline, which
# is what cve-bin-tool's own pattern (built for pre-extracted strings, not raw
# bytes) anchors on instead.
open(f"{root}/boot_extract/vmlinux.uncompressed", "wb").write(
    b"\x00\x00garbage\x00Linux version 5.10.177 (b@h) (gcc 8.4) "
    b"#1 SMP Tue Apr 4 01:02:03 UTC 2023\x00more")
# A loadable module's vermagic -- the strongest signature, and it should win
# over the banner above even though both are present in this tree.
open(f"{root}/boot_extract/mod_extract/drv.ko", "wb").write(
    b"ELF\x00...\x00vermagic=5.10.177 SMP mod_unload \x00...")
# Two files that collide under identify-version-strings.py's marker-stripping
# dedupe (both reduce to "lzma.uncompressed") but sit under different
# branches. Only one carries a kernel string; both must still be read.
open(f"{root}/a_extract/lzma.uncompressed", "wb").write(
    b"junk\x00Linux version 4.4.153 (foo) (gcc 7) #1 Mon Jan 1 00:00:00 UTC 2024\x00pad")
open(f"{root}/b_extract/lzma.uncompressed", "wb").write(
    b"completely unrelated content, no kernel here at all")
# Text that resembles both patterns but must not match: a missing "vermagic="
# prefix, a missing "Linux version " prefix, and prose mentioning a version
# without the trailing "#<n> <weekday>" the real banner always carries.
open(f"{root}/lookalike/notes.txt", "wb").write(
    b"Requires Linux version 2.6 or later.\n2.6.32 #1 SMP\nvermagic\nHTTP/1.1 200 OK\n")
PY

    kernel_out="$(python3 "$ROOT_DIR/docker/lib/identify-kernel-version.py" \
                  "$KTREE" "$KTREE/rootfs" 2>/dev/null)"

    if printf '%s' "$kernel_out" | jq -e \
        'any(.[]; .name == "linux_kernel" and .version == "5.10.177")' >/dev/null 2>&1; then
        pass "the kernel is identified from a file outside the rootfs entirely"
    else
        fail "the kernel signature outside the rootfs was not read" "$kernel_out"
    fi

    if printf '%s' "$kernel_out" | jq -e \
        'any(.[]; .name == "linux_kernel" and .version == "5.10.177")
         and (any(.[]; .properties[]? | .name == "bomlens:identifiedBy" and .value == "kernel-signature"))' \
        >/dev/null 2>&1; then
        pass "a vermagic hit outranks a banner hit for the same tree"
    else
        fail "the wrong evidence grade won" "$kernel_out"
    fi

    if printf '%s' "$kernel_out" | jq -e \
        '([.[] | select(.name == "linux_kernel") | .version] | sort) == ["4.4.153", "5.10.177"]
         and all(.[]; has("cpe"))' >/dev/null 2>&1; then
        pass "a second image's banner is reported beside the matching release"
    else
        fail "a kernel image's release was lost" "$kernel_out"
    fi

    # cpe:/a:, not cpe:/o: -- firmware-cpe-match.py's parser only reads part
    # `a` out of either CPE form, and this is the form cve-bin-tool's own
    # scan output and the Dockerfile's kernel smoke test both use.
    if printf '%s' "$kernel_out" | jq -e \
        'any(.[]; .cpe == "cpe:/a:linux:linux_kernel:5.10.177")' >/dev/null 2>&1; then
        pass "the kernel's cpe uses part a, matching what firmware-cpe-match.py parses"
    else
        fail "the kernel's cpe is not cpe:/a:linux:linux_kernel:<version>" "$kernel_out"
    fi

    # Drop the vermagic file and confirm the banner-only fallback still works,
    # picks the version with an actual file behind it (not the empty b_extract
    # file), and reads no evidence from the lookalikes.
    rm -rf "$KTREE/boot_extract"
    fallback_out="$(python3 "$ROOT_DIR/docker/lib/identify-kernel-version.py" \
                     "$KTREE" "$KTREE/rootfs" 2>/dev/null)"
    if printf '%s' "$fallback_out" | jq -e \
        'any(.[]; .name == "linux_kernel" and .version == "4.4.153")' >/dev/null 2>&1; then
        pass "falls back to the banner signature when no vermagic is present"
    else
        fail "the banner-only fallback did not read the kernel version" "$fallback_out"
    fi
    if printf '%s' "$fallback_out" | jq -e \
        'all(.[]; .evidence.occurrences[0].location | test("lzma.uncompressed|drv.ko|vmlinux.uncompressed"))
         and (all(.[]; .evidence.occurrences[0].location | test("notes.txt") | not))' \
        >/dev/null 2>&1; then
        pass "nothing is read out of the version-shaped lookalike text"
    else
        fail "a pattern matched text that only resembles a kernel signature" "$fallback_out"
    fi

    # The two identically-named files after marker-stripping (a_extract and
    # b_extract's "lzma.uncompressed") are the exact collision
    # identify-version-strings.py's dedupe would hit -- this pass must not
    # reuse that dedupe, or reading either file becomes a coin flip on walk
    # order. Confirmed above (4.4.153 was read from a_extract); this checks
    # the evidence points at the right one, not b_extract's unrelated content.
    if printf '%s' "$fallback_out" | jq -e \
        '[.[] | select(.name == "linux_kernel")][0].evidence.occurrences[0].location
         == "lzma.uncompressed"' >/dev/null 2>&1; then
        pass "a marker-stripped name collision does not hide the kernel-bearing file"
    else
        fail "the path-collision regression guard failed" "$fallback_out"
    fi

    # choose() is importable and its answer must not depend on the order
    # candidates arrive in -- the same property pick_shallowest's own test
    # checks for rootfs selection, for the same MikroTik-shaped reason.
    order_out="$(python3 - "$ROOT_DIR/docker/lib/identify-kernel-version.py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("ikv", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

forward = [
    ("banner", "4.4.153", "a", "Linux version 4.4.153 ..."),
    ("banner", "4.4.153", "b", "Linux version 4.4.153 ..."),
    ("banner", "3.10.20", "c", "Linux version 3.10.20 ..."),
]
reversed_ = list(reversed(forward))
r1 = m.choose(forward)
r2 = m.choose(reversed_)
print("OK" if r1 == r2 and r1[0][0] == "4.4.153" else f"MISMATCH {r1} {r2}")
PY
)"
    if [ "$order_out" = "OK" ]; then
        pass "choose() picks the same answer regardless of candidate order"
    else
        fail "choose() is order-dependent" "$order_out"
    fi

    # The hard-won part: identification alone is not the fix, matching
    # against the index is. A synthetic index with one linux_kernel row
    # proves the component this pass emits actually reaches a CVE through
    # firmware-cpe-match.py unmodified -- this is the check that would have
    # caught shipping cpe:/o: instead of cpe:/a:.
    if command -v sqlite3 >/dev/null 2>&1; then
        KIDX="$(mktemp -u).sqlite"
        sqlite3 "$KIDX" "CREATE TABLE cpe_match (vendor TEXT NOT NULL, product TEXT NOT NULL,
            exact_version TEXT, version_start TEXT, vs_incl INTEGER, version_end TEXT,
            ve_incl INTEGER, cve_id TEXT NOT NULL, severity TEXT, cvss_version TEXT, cvss_score REAL);
            INSERT INTO cpe_match VALUES ('linux','linux_kernel',NULL,'4.4.0',1,'4.4.180',0,
            'CVE-TEST-KERNEL','HIGH','3',7.5);"
        ksbom="$(mktemp -u).json"
        jq -n --argjson comps "$fallback_out" '{components: $comps}' > "$ksbom"
        match_out="$(python3 "$ROOT_DIR/docker/lib/firmware-cpe-match.py" "$ksbom" "$KIDX" 2>/dev/null)"
        rm -f "$KIDX" "$ksbom"
        if printf '%s' "$match_out" | jq -e \
            'any(.[]; .cve_number == "CVE-TEST-KERNEL")' >/dev/null 2>&1; then
            pass "the emitted component reaches a CVE through the real matcher unmodified"
        else
            fail "the kernel component did not reach a CVE through firmware-cpe-match.py" "$match_out"
        fi
    fi

    rm -rf "$KTREE"
fi

# Wiring guard: the whole point is reading $EXTRACT, not $ROOTFS. If this pass
# is ever called with the rootfs like every other identification step, this
# fix silently stops doing anything on exactly the images that motivated it.
if grep -q 'identify-kernel-version.py" "\$EXTRACT" "\$ROOTFS"' "$ROOT_DIR/docker/lib/scan-firmware.sh"; then
    pass "the kernel pass is wired to the whole extraction, not the rootfs"
else
    fail "identify-kernel-version.py is not called with \$EXTRACT" \
         "the fix only works if this pass sees outside the rootfs"
fi

echo "== a program is also evidence of the component that ships it =="

# The plan had these eight down as statically linked or in the bootloader, with
# neither a string nor a filename to go on. Four of them are standalone binaries
# sitting in /bin under their own names. The name a program is installed under is
# often not its component: brctl ships in bridge-utils, chat and pppd in ppp,
# hostapd_cli in hostapd, ip and tc in iproute2.
PTBL="$ROOT_DIR/docker/lib/elf-program-map.json"
if [ -f "$PTBL" ] && jq -e 'to_entries | map(select(.key | startswith("_") | not)) | length > 0' \
     "$PTBL" >/dev/null 2>&1; then
    pass "the program-name map ships and has entries"
else
    fail "elf-program-map.json is missing or empty"
fi

for pair in brctl:bridge-utils pppd:ppp hostapd_cli:hostapd ip:iproute2; do
    k="${pair%%:*}"; v="${pair#*:}"
    got=$(jq -r --arg k "$k" '.[$k] // "MISSING"' "$PTBL")
    if [ "$got" = "$v" ]; then
        pass "$k maps to $v, not to itself"
    else
        fail "$k maps to '$got'" "the installed name is not always the component"
    fi
done

# No versions here either: nothing about an installed filename gives one.
if jq -e 'to_entries | map(select(.key | startswith("_") | not))
          | all(.value | type == "string" and (test("[0-9]+\\.[0-9]") | not))' \
     "$PTBL" >/dev/null 2>&1; then
    pass "the program map carries names only, never versions"
else
    fail "the program map carries a version"
fi

# Only under bin/ or sbin/, so a data file sharing a name cannot stand in for the
# program — `ip`, `tc` and `chat` are ordinary words.
if grep -q 'parts\[-2\] in ("bin", "sbin")' "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "only executables under bin/ or sbin/ are matched by name"
else
    fail "any file matching a program name would be counted"
fi

# An image that installs /bin/telnetd as a copy of busybox is carrying busybox,
# which is already identified with a version.
if grep -q 'BusyBox v' "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "a busybox copy under an applet name is not reported as that component"
else
    fail "a busybox applet copy would be reported as a separate component"
fi

echo "== a component linked into another binary is read from its symbols =="

# The Zyxel notice declares ncurses, readline and quagga; all three are inside
# one 400 KB executable with no version string left for any of them, so neither
# a signature checker nor a version-string pass can see them. The binary exports
# its dynamic symbols, and those name the components.
STBL="$ROOT_DIR/docker/lib/elf-symbol-map.json"
if [ -f "$STBL" ] && jq -e 'to_entries | map(select(.key | startswith("_") | not)) | length > 0' \
     "$STBL" >/dev/null 2>&1; then
    pass "the symbol map ships and has entries"
else
    fail "elf-symbol-map.json is missing or empty"
fi

# One shared name is a coincidence. The threshold is what makes a match evidence,
# and it also has to be reachable — a min above the number of symbols listed
# would mean the entry can never fire.
if jq -e 'to_entries | map(select(.key | startswith("_") | not))
          | all((.value.symbols | length) >= 3
                and .value.min >= 2
                and .value.min <= (.value.symbols | length))' "$STBL" >/dev/null 2>&1; then
    pass "every entry needs several symbols to agree, and can reach its own threshold"
else
    fail "an entry matches on too few symbols, or on a threshold it cannot reach"
fi

# The public API is what a compatible reimplementation also provides: libedit
# exports readline's rl_* entry points, and tgetent/tputs/tparm belong to every
# termcap there has ever been. Matching on those would report GNU readline for a
# BSD library. The internals do not travel.
for banned in rl_initialize readline add_history tgetent tputs tparm setupterm; do
    if jq -e --arg s "$banned" '[.[] | select(type == "object") | .symbols[]?] | any(. == $s)' \
         "$STBL" >/dev/null 2>&1; then
        fail "the symbol map matches on $banned" \
             "a compatible reimplementation exports it too"
    else
        pass "the symbol map does not match on the shared name $banned"
    fi
done

# Same rule as the other two maps: presence, never a version, and no identifier
# for anything downstream to match against an advisory.
if jq -e 'to_entries | map(select(.key | startswith("_") | not))
          | all(.value | has("purl") == false and has("cpe") == false
                and has("version") == false)' "$STBL" >/dev/null 2>&1; then
    pass "the symbol map carries no version and no identifier"
else
    fail "the symbol map carries a version or an identifier"
fi

# -W or the long names come back as `rl_completion_qu[...]` and every symbol
# worth matching on is silently missed.
if grep -q '"readelf", "-W"' "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "symbol names are read unabbreviated"
else
    fail "readelf is called without -W" "long symbol names would be truncated"
fi

# Which symbols matched has to reach the SBOM. A count cannot be checked by
# anyone; the names and the file they were found in can.
if grep -q 'bomlens:elfSymbols' "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "the matched symbols are recorded as evidence"
else
    fail "a symbol judgement lands with no evidence to check"
fi

echo "== a fork that kept its parent's symbols is told apart by the file =="

# FRRouting forked from quagga in 2017 and kept its symbol names, its command
# library and much of its wording — an FRR zebra still writes /var/tmp/quagga —
# so nothing in the dynamic symbol table separates them. A Zyxel XGS1210-12
# carries both and its vendor notice declares both: bin/cli has the quagga
# markers and no FRR marker, bin/zebra has FRRouting three times and neither
# quagga marker. Reporting the family name for both would have lost frr.
if jq -e '.quagga.variants.candidates | length >= 2' "$STBL" >/dev/null 2>&1; then
    pass "the symbol map records the members of a shared-symbol family"
else
    fail "quagga has no variants entry" "an FRR image would be reported as quagga"
fi

# Each member needs markers of its own and a record of where they were seen.
if jq -e '.quagga.variants.candidates
          | all((.name | length) > 0 and (.markers | length) >= 1
                and (.where | length) > 0)' "$STBL" >/dev/null 2>&1; then
    pass "every member carries its own markers and where they were seen"
else
    fail "a variant member has no marker, no name, or no recorded sighting"
fi

# The two marker sets must not overlap, or no file could ever be decided.
if jq -e '[.quagga.variants.candidates[].markers[]] as $all
          | ($all | length) == ($all | unique | length)' "$STBL" >/dev/null 2>&1; then
    pass "the members do not share a marker"
else
    fail "two members claim the same marker" "no file could be decided"
fi

# A file matching both, or neither, is not something these markers settle. It
# keeps the family name rather than picking a member at random.
if jq -e '.quagga.variants | has("default")' "$STBL" >/dev/null 2>&1; then
    pass "an undecided file falls back to the family name"
else
    fail "the variants entry has no default" "an undecided file would name a member anyway"
fi

if grep -q 'if len(names) == 1' "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "a member is named only when exactly one of them matches"
else
    fail "the variant rule does not require a single match"
fi

echo "== a SONAME that names a slot is settled by the file in it =="

# `libc` says something is the C library, not which one, so elf-soname-map.json
# leaves it out. Three projects fill that slot across the seven vendor images and
# their licences differ — musl is MIT, glibc and uClibc LGPL — so a notice saying
# `libc` has not answered the question a notice exists to answer. The library
# writes its own name inside: MikroTik and Ubiquiti carry `musl libc`, D-Link
# `GNU C Library`.
ATBL="$ROOT_DIR/docker/lib/elf-ambiguous-soname-map.json"
if [ -f "$ATBL" ] && jq -e 'to_entries | map(select(.key | startswith("_") | not)) | length > 0' \
     "$ATBL" >/dev/null 2>&1; then
    pass "the slot map ships and has entries"
else
    fail "elf-ambiguous-soname-map.json is missing or empty"
fi

# Every candidate needs a marker to match on and a record of where it was seen.
if jq -e 'to_entries | map(select(.key | startswith("_") | not))
          | all((.value.candidates | length) >= 2
                and all(.value.candidates[];
                        (.name | length) > 0 and (.marker | length) > 0
                        and (.where | length) > 0))' "$ATBL" >/dev/null 2>&1; then
    pass "every candidate carries a marker and where it was seen"
else
    fail "a candidate has no marker, no name, or no recorded sighting"
fi

# Same rule as the other maps: presence, never a version or an identifier.
if jq -e '[.. | objects | select(has("marker"))]
          | all(has("version") == false and has("purl") == false and has("cpe") == false)' \
     "$ATBL" >/dev/null 2>&1; then
    pass "the slot map carries no version and no identifier"
else
    fail "the slot map carries a version or an identifier"
fi

# uClibc is left out on purpose. Its filename already carries the upstream
# version, which version-string-map.json reads, and the marker would not settle
# the identity anyway: uclibc ended at 0.9.33 and uclibc-ng picks up at 1.0, both
# writing `uClibc`. Adding it would trade a correct answer for an ambiguous one.
if jq -e '[.. | objects | select(has("marker")) | .marker] | any(test("uclibc"; "i"))' \
     "$ATBL" >/dev/null 2>&1; then
    fail "uClibc was added as a slot candidate" \
         "the filename rule already names it, and the marker cannot separate uclibc from uclibc-ng"
else
    pass "uClibc is left to the filename rule that can name its version"
fi

# One marker or nothing. Two mean the file is not what the SONAME said, none mean
# the slot holds something unlisted, and neither is a basis for naming anything.
if grep -q 'len(hit) == 1' "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "a slot is named only when exactly one candidate matches"
else
    fail "the slot rule does not require a single match" \
         "an ambiguous file would be reported as one of its candidates"
fi

# Only listed slots are ever read for content. Without that gate this becomes the
# open string search the script exists to avoid.
if grep -q 'cands = slot_rules.get(key)' "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "only a listed slot SONAME has its file read"
else
    fail "file content is read for SONAMEs that are not listed slots"
fi

# The marker and its file have to reach the SBOM, or the judgement cannot be checked.
if grep -q 'bomlens:elfSlotMarker' "$ROOT_DIR/docker/lib/identify-elf-presence.py"; then
    pass "the matched marker is recorded as evidence"
else
    fail "a slot judgement lands with no evidence to check"
fi

echo "== the version-string table is closed, and its CPEs are checked =="

TBL="$ROOT_DIR/docker/lib/version-string-map.json"
if [ -f "$TBL" ] && jq -e '(.entries | length) > 0' "$TBL" >/dev/null 2>&1; then
    pass "the version-string table ships and has entries"
else
    fail "version-string-map.json is missing or empty"
fi

# Every entry needs its own anchored pattern. An open `<name> <version>` sweep of
# a rootfs returns XMP namespaces, HTTP/1.1, netmasks and IP addresses by the
# hundred — measured on the corpus before the table was written.
if jq -e 'all(.entries[]; (.pattern | length) > 0 and (.pattern | test("\\(")))' \
     "$TBL" >/dev/null 2>&1; then
    pass "every entry carries its own capturing pattern"
    # A prerelease is not the release. 0.18-pre1 precedes 0.18, so trimming the
    # suffix would claim a version the image does not carry — and quietly line the
    # component up against the wrong advisories.
    if command -v python3 >/dev/null 2>&1 && python3 - "$TBL" <<'PY'
import json, re, sys
t = json.load(open(sys.argv[1]))
e = next((x for x in t["entries"] if x["name"] == "netkit-ftp"), None)
if not e:
    sys.exit(1)
m = re.search(e["pattern"], "$NetKit: netkit-ftp-0.18-pre1 $")
sys.exit(0 if m and m.group(1) == "0.18-pre1" else 1)
PY
    then
        pass "a prerelease version is read whole, not trimmed to the release"
    else
        fail "the netkit-ftp pattern does not capture 0.18-pre1 intact"
    fi
else
    fail "an entry has no pattern, or no capture group for the version"
fi

# The reason a CPE is or is not attached has to be written down, or the next
# person adding an entry guesses.
if jq -e 'all(.entries[]; (.why | length) > 0 and (.where | length) > 0)' \
     "$TBL" >/dev/null 2>&1; then
    pass "every entry records why its CPE decision was made and where it was seen"
else
    fail "an entry is missing its why/where note"
fi

if [ -f "$ROOT_DIR/docker/check-version-string-map.py" ] \
   && grep -q 'check-version-string-map.py' "$ROOT_DIR/docker/Dockerfile"; then
    pass "the build checks every CPE in the table against the bundled index"
else
    fail "no build gate ties the table's CPEs to the index they are matched against"
fi

# A version-shaped token inside a cross-toolchain path describes how the firmware
# was built, not what it ships. A D-Link image records
# `crosstools-arm-gcc-5.5-linux-4.1-glibc-2.26` in binaries that run against uClibc.
if grep -q 'TOOLCHAIN = re.compile' "$ROOT_DIR/docker/lib/identify-version-strings.py"; then
    pass "matches inside cross-toolchain paths are ignored"
else
    fail "a build-toolchain path can still be read as a shipped component"
fi

echo "== the vendor squashfs variant has an extractor =="

if grep -q 'sasquatch' "$ROOT_DIR/docker/Dockerfile"; then
    pass "sasquatch is installed into the firmware image"
else
    fail "sasquatch is not installed" "byte-swapped and LZMA squashfs stay unreadable"
fi

# Standard tool first: nothing is lost by trying it, and its error is the more
# useful one to report when both fail.
order=$(awk '/^opened_squashfs\(\) \{/,/^}/' "$SCRIPT" | grep -oE 'unsquashfs sasquatch|sasquatch unsquashfs' | head -1)
if [ "$order" = "unsquashfs sasquatch" ]; then
    pass "the standard extractor is tried before the patched one"
else
    fail "extractor order is wrong or missing" "got: ${order:-none}"
fi

echo "== the rootfs is the shallowest one, not whichever the filesystem lists first =="

# Lifted from the shipping script for the same reason comps_of is: a copy here
# would keep passing after the real one changed.
#
# pick_shallowest is fed a list rather than left to search a directory, which is
# what makes these checks worth running. Handed a real tree, the old rule
# ("take the first line") returns the right answer whenever the filesystem
# happens to list the root first — it does on macOS — so a directory fixture
# would pass against the defect it is meant to catch. Feeding the deep candidate
# first fails the old rule on every platform.
rootfs_body="$(awk '
    /^pick_shallowest\(\) \{/ { inside = 1 }
    inside { print }
    inside && $0 == "}" { exit }
' "$SCRIPT")"
if [ -z "$rootfs_body" ]; then
    fail "could not lift pick_shallowest out of scan-firmware.sh" "was it renamed?"
else
    eval "$rootfs_body"

    # A MikroTik RouterOS image in miniature: bundled sub-packages that carry
    # bin, etc and lib exactly as the real root does. Nothing but depth tells
    # them apart, and a bundle came first on the scanner's filesystem, which
    # cost the whole image's components.
    got=$(printf '%s\n' \
        /x/bndl/ppp/nova/etc /x/bndl/wifi/nova/etc /x/bndl/hotspot/nova/etc /x/etc \
        | pick_shallowest)
    if [ "$got" = "/x/etc" ]; then
        pass "the root's own etc wins over a bundle listed before it"
    else
        fail "a bundled sub-package was taken for the rootfs" "got ${got:-nothing}"
    fi

    # Order of arrival must not matter at all; the same set has one answer.
    got=$(printf '%s\n' /x/etc /x/bndl/ppp/nova/etc | pick_shallowest)
    if [ "$got" = "/x/etc" ]; then
        pass "the same set gives the same answer whichever order it arrives in"
    else
        fail "the choice depends on input order" "got ${got:-nothing}"
    fi

    # Ties have to resolve somewhere, and the path is the only ordering left.
    got=$(printf '%s\n' /x/zzz/etc /x/aaa/etc | pick_shallowest)
    if [ "$got" = "/x/aaa/etc" ]; then
        pass "equally deep candidates resolve by path"
    else
        fail "a tie between equally deep candidates is unresolved" "got ${got:-nothing}"
    fi

    # No candidates is a real case (a carved partition with no rootfs); the
    # caller falls back to the whole tree only when this says nothing.
    if [ -z "$(printf '' | pick_shallowest)" ]; then
        pass "no candidates yields nothing to fall back from"
    else
        fail "an empty candidate list still named a rootfs"
    fi

    # The search half has to actually reach the choosing half.
    if awk '/^shallowest_etc\(\) \{/,/^}/' "$SCRIPT" | grep -q 'pick_shallowest'; then
        pass "the etc search feeds its candidates through the choice"
    else
        fail "shallowest_etc no longer uses pick_shallowest" \
             "the tested rule is not the one that runs"
    fi
fi

echo "== a filesystem sitting beside the rootfs is found, and one inside it is not =="

# The defect: the scan read one filesystem per image. A switch image that ships
# its root filesystem and a container image store as siblings had the store's
# contents — every daemon the switch runs — missing from the SBOM entirely.
#
# Both halves of the rule are checked, because both can be got wrong in a way that
# still looks right. Recognising the store by the archive's name would pass on the
# one vendor whose archive is called dockerfs.tar.gz and no others; and offering up
# a store that lives *under* the rootfs would scan the same files twice, since the
# package catalogers already match their evidence files at any depth.
lift_fn() {
    awk -v fn="$1" '
        $0 ~ "^" fn "\\(\\) \\{" { inside = 1 }
        inside { print }
        inside && $0 == "}" { exit }
    ' "$SCRIPT"
}
# The searches read find's output through fw_tree_paths, which drops a path
# with a control character using container-stores.sh.
# shellcheck source=docker/lib/container-stores.sh
. "$ROOT_DIR/docker/lib/container-stores.sh"
roots_body="$(lift_fn fw_tree_paths)
$(lift_fn docker_data_dirs)
$(lift_fn package_db_roots)
$(lift_fn language_package_roots)
$(lift_fn extra_scan_roots)
$(lift_fn extra_root_excludes)
$(lift_fn syft_exclude_args)"
if ! printf '%s' "$roots_body" | grep -q 'extra_scan_roots()'; then
    fail "could not lift the extra-root search out of scan-firmware.sh" "was it renamed?"
else
    eval "$roots_body"

    TREE="$(mktemp -d)"
    # A SONiC installer in miniature: the root filesystem and the container image
    # store are siblings, neither inside the other. The store's directory is
    # deliberately not named after any archive, so only the image index can
    # identify it.
    mkdir -p "$TREE/fs.zip_extract/fs.squashfs_extract/etc"
    mkdir -p "$TREE/fs.zip_extract/blob_extract/gzip.uncompressed_extract/image/overlay2"
    mkdir -p "$TREE/fs.zip_extract/blob_extract/gzip.uncompressed_extract/overlay2/aaa/diff/etc"
    echo '{"Repositories":{"docker-lldp":{}}}' \
        > "$TREE/fs.zip_extract/blob_extract/gzip.uncompressed_extract/image/overlay2/repositories.json"

    # Read by the two functions lifted out of the shipping script above. The
    # linter cannot follow a use through the eval that defined them.
    # shellcheck disable=SC2034
    EXTRACT="$TREE"
    # shellcheck disable=SC2034
    ROOTFS="$TREE/fs.zip_extract/fs.squashfs_extract"
    want="$TREE/fs.zip_extract/blob_extract/gzip.uncompressed_extract	container-store"
    got="$(extra_scan_roots)"
    if [ "$got" = "$want" ]; then
        pass "the container image store beside the rootfs is offered for cataloging"
    else
        fail "the sibling container image store was not found" "got ${got:-nothing}"
    fi

    # Same tree, plus a store where an ordinary Linux install keeps it. syft reads
    # that one already as part of the rootfs, so offering it again is duplicate
    # work — and this is the case that decides whether every other firmware in the
    # corpus keeps the output it has today.
    mkdir -p "$TREE/fs.zip_extract/fs.squashfs_extract/var/lib/docker/image/overlay2"
    mkdir -p "$TREE/fs.zip_extract/fs.squashfs_extract/var/lib/docker/overlay2/bbb/diff"
    echo '{"Repositories":{}}' \
        > "$TREE/fs.zip_extract/fs.squashfs_extract/var/lib/docker/image/overlay2/repositories.json"
    got="$(extra_scan_roots)"
    if [ "$got" = "$want" ]; then
        pass "a store inside the rootfs is left to the rootfs scan"
    else
        fail "a store under the rootfs was offered for a second scan" "got ${got:-nothing}"
    fi

    # An index with no layer directory beside it describes nothing readable.
    rm -rf "$TREE/fs.zip_extract/blob_extract/gzip.uncompressed_extract/overlay2"
    got="$(extra_scan_roots)"
    if [ -z "$got" ]; then
        pass "an image index with no layer directory yields nothing to scan"
    else
        fail "a store with no layer directory was still offered" "got $got"
    fi

    # An image carrying no containers at all must come out exactly as before.
    rm -rf "$TREE/fs.zip_extract/blob_extract" \
           "$TREE/fs.zip_extract/fs.squashfs_extract/var"
    got="$(extra_scan_roots)"
    if [ -z "$got" ]; then
        pass "an image with no container store adds no roots"
    else
        fail "an extra root appeared on an image with no container store" "got $got"
    fi

    # A second filesystem beside the rootfs, identified by the record of what is
    # installed in it rather than by a container index. One vendor ships its root
    # filesystem and a second install as siblings; without this the second one is
    # absent from the SBOM the same way the container store was.
    mkdir -p "$TREE/fs.zip_extract/second_extract/var/lib/dpkg"
    : > "$TREE/fs.zip_extract/second_extract/var/lib/dpkg/status"
    got="$(extra_scan_roots)"
    if [ "$got" = "$TREE/fs.zip_extract/second_extract	package-db" ]; then
        pass "a filesystem with its own package database is offered for cataloging"
    else
        fail "the sibling filesystem was not found by its package database" "got ${got:-nothing}"
    fi

    # The same rootfs has a package database too, and it is already read.
    mkdir -p "$TREE/fs.zip_extract/fs.squashfs_extract/var/lib/dpkg"
    : > "$TREE/fs.zip_extract/fs.squashfs_extract/var/lib/dpkg/status"
    got="$(extra_scan_roots)"
    if [ "$got" = "$TREE/fs.zip_extract/second_extract	package-db" ]; then
        pass "the rootfs is not offered to itself for a second scan"
    else
        fail "the rootfs was offered as an extra root" "got ${got:-nothing}"
    fi

    # Language packages recorded per package instead of in a system database. This
    # is the measured case: an interpreter's library set beside the rootfs, whose
    # packages the vendor declares and the scan did not report.
    SP="$TREE/fs.zip_extract/tools_extract/lib/python3.10/site-packages"
    mkdir -p "$SP/flask-2.3.3.dist-info"
    got="$(extra_scan_roots | grep -c 'language-packages')"
    if [ "$got" = "1" ]; then
        pass "an installed set of language packages beside the rootfs is offered"
    else
        fail "the sibling language packages were not found" "matched $got"
    fi
    # Metadata outside an interpreter's own directory is not a library set, and
    # opening any directory that holds a *.dist-info would scan arbitrary trees.
    mkdir -p "$TREE/fs.zip_extract/docs_extract/notes-1.0.dist-info"
    if [ "$(extra_scan_roots | grep -c 'language-packages')" = "1" ]; then
        pass "metadata outside an interpreter directory is left alone"
    else
        fail "a directory holding metadata was opened without being a library set"
    fi

    # A tree inside one already offered must not be read twice. Every Debian layer
    # in a container store carries its own package database, so without this the
    # store is read once as a store and again once per layer.
    mkdir -p "$TREE/fs.zip_extract/second_extract/rootfs/var/lib/dpkg"
    : > "$TREE/fs.zip_extract/second_extract/rootfs/var/lib/dpkg/status"
    if [ "$(extra_scan_roots | grep -c 'package-db')" = "1" ]; then
        pass "a tree inside one already offered is not offered again"
    else
        fail "a nested tree was offered on top of the tree containing it" \
             "$(extra_scan_roots)"
    fi
    rm -rf "$TREE"

    # An extra root that holds the rootfs (the unpacked folder itself) is kept,
    # with the rootfs subtree named to be left out; a root inside the rootfs is
    # dropped; a sibling has nothing to leave out.
    TREE="$(mktemp -d)"
    mkdir -p "$TREE/u/fs/etc" "$TREE/u/fs/var/lib/dpkg" "$TREE/u/side/var/lib/dpkg" \
             "$TREE/u/var/lib/dpkg" "$TREE/u/fs/opt/inner/var/lib/dpkg"
    : > "$TREE/u/fs/var/lib/dpkg/status"
    : > "$TREE/u/side/var/lib/dpkg/status"
    : > "$TREE/u/var/lib/dpkg/status"
    : > "$TREE/u/fs/opt/inner/var/lib/dpkg/status"
    ln -s "$TREE/u/fs/opt/inner" "$TREE/u/link_inner"
    # shellcheck disable=SC2034
    EXTRACT="$TREE/u"
    # shellcheck disable=SC2034
    ROOTFS="$TREE/u/fs"
    got="$(extra_scan_roots | cut -f1 | sort | tr '\n' ' ')"
    if [ "$got" = "$TREE/u " ]; then
        pass "an extra root holding the rootfs is kept (it also covers the sibling inside it) and a root inside the rootfs is dropped"
    else
        fail "extra roots around the rootfs are wrong" "got $got"
    fi
    if [ "$(extra_root_excludes "$TREE/u")" = "fs" ] \
       && [ -z "$(extra_root_excludes "$TREE/u/side")" ]; then
        pass "only the root holding the rootfs has a subtree to leave out"
    else
        fail "the subtree to leave out is wrong" \
             "holder=$(extra_root_excludes "$TREE/u") sibling=$(extra_root_excludes "$TREE/u/side")"
    fi
    # Offered alone: the sibling case is unchanged.
    rm -rf "$TREE/u/var"
    rm -f "$TREE/u/link_inner"
    got="$(extra_scan_roots | cut -f1)"
    [ "$got" = "$TREE/u/side" ] \
        && pass "a sibling extra root is offered as before" \
        || fail "the sibling extra root changed" "got $got"

    # With the real catalogue tool: the rootfs packages appear once, and the
    # package outside the rootfs is still found.
    if command -v syft >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
        mkpkg() { printf 'Package: %s\nStatus: install ok installed\nVersion: 1\nArchitecture: all\nMaintainer: a\n\n' "$1" > "$2"; }
        mkpkg inrootfs "$TREE/u/fs/var/lib/dpkg/status"
        mkdir -p "$TREE/u/var/lib/dpkg"
        mkpkg outside "$TREE/u/var/lib/dpkg/status"
        ex_args=() subs=()
        while IFS= read -r a; do subs+=("$a"); done < <(extra_root_excludes "$TREE/u")
        while IFS= read -r a; do ex_args+=("$a"); done < <(syft_exclude_args "${subs[@]}")
        names="$(syft "dir:$TREE/u" "${ex_args[@]}" -o cyclonedx-json 2>/dev/null \
            | jq -r '[.components[]? | select(.type == "library") | .name] | sort | join(" ")')"
        if [ "$names" = "outside" ]; then
            pass "the extra root holding the rootfs adds only what lies outside the rootfs"
        else
            fail "the holding root still catalogs the rootfs files" "got '$names'"
        fi
        # Rootfs names with glob characters: the sibling keeps its package and
        # the rootfs copy is excluded, for each name.
        for nm in 'r*' 'r[1]' 'r{x}' 'a b'; do
            G="$(mktemp -d)"
            mkdir -p "$G/$nm/var/lib/dpkg" "$G/rz/var/lib/dpkg" "$G/r1/var/lib/dpkg" "$G/rx/var/lib/dpkg"
            mkpkg inrootfs "$G/$nm/var/lib/dpkg/status"
            mkpkg sibpkg "$G/rz/var/lib/dpkg/status"
            mkpkg sib1 "$G/r1/var/lib/dpkg/status"
            mkpkg sibx "$G/rx/var/lib/dpkg/status"
            args=()
            while IFS= read -r a; do args+=("$a"); done < <(syft_exclude_args "$nm")
            names="$(syft "dir:$G" "${args[@]}" -o cyclonedx-json 2>/dev/null \
                | jq -r '[.components[]? | select(.type == "library") | .name] | sort | join(" ")')"
            want="sib1 sibpkg sibx"
            [ "$nm" = "a b" ] && want="sib1 sibpkg sibx"
            if [ "$names" = "$want" ]; then
                pass "a rootfs named '$nm' is excluded and its siblings keep their packages"
            else
                fail "excluding a rootfs named '$nm' went wrong" "got '$names'"
            fi
            rm -rf "$G"
        done
    else
        echo "  skip: syft or jq not installed; the real-catalogue case was not run"
    fi
    rm -rf "$TREE"
fi

# The cap has to be visible when it fires. A silently truncated read reports the
# same way a complete one does, and the reader has no way to tell them apart.
if grep -q 'FW_MAX_EXTRA_ROOTS is ' "$SCRIPT" \
   && grep -q 'were found and NOT read' "$SCRIPT"; then
    pass "reaching the extra-root cap is reported, not silent"
else
    fail "the extra-root cap does not say when it truncated the scan"
fi

echo "== each component says which container image it came from =="

# The membership is the point. A library present somewhere in a switch image and
# the same library present in the routing daemon's container are different facts,
# and the vendor's own declaration records the second one, a scope per component.
#
# The fixture is a store in miniature, built so that the one indirection this can
# get wrong is load-bearing: an image config names its layers by diff_id, the
# directory the files sit in is named by cache-id, and only layerdb joins the two.
# The two strings here share nothing, so an implementation that matched diff_ids
# against the paths syft recorded would attribute nothing at all.
MEMBER="$ROOT_DIR/docker/lib/container-membership.py"
if [ ! -f "$MEMBER" ]; then
    fail "container-membership.py is missing" "the store's components cannot be attributed"
elif ! command -v python3 >/dev/null 2>&1; then
    echo "  SKIP: python3 not available"
else
    STORE="$(mktemp -d)"
    IMG="$STORE/image/overlay2"
    mkdir -p "$IMG/imagedb/content/sha256" "$IMG/layerdb/sha256"
    A=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    B=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    # Two images over three layers: one base they share, one of their own each.
    cat > "$IMG/repositories.json" <<EOF
{"Repositories": {
  "app-one": {"app-one:1.0": "sha256:$A", "app-one:latest": "sha256:$A"},
  "app-two": {"app-two:2.0": "sha256:$B", "app-two:latest": "sha256:$B"}}}
EOF
    echo '{"rootfs":{"diff_ids":["sha256:d1","sha256:d2"]}}' \
        > "$IMG/imagedb/content/sha256/$A"
    echo '{"rootfs":{"diff_ids":["sha256:d1","sha256:d3"]}}' \
        > "$IMG/imagedb/content/sha256/$B"
    n=0
    for pair in d1:LAYERBASE d2:LAYERONE d3:LAYERTWO; do
        n=$((n + 1))
        mkdir -p "$IMG/layerdb/sha256/chain$n" "$STORE/overlay2/${pair#*:}/diff"
        printf 'sha256:%s\n' "${pair%%:*}" > "$IMG/layerdb/sha256/chain$n/diff"
        printf '%s\n' "${pair#*:}" > "$IMG/layerdb/sha256/chain$n/cache-id"
    done

    # A syft run over that store: one package in the shared base and one in each
    # image's own layer. Paths are relative to the store, the way syft records
    # them when pointed at a directory.
    cat > "$STORE/store.cdx.json" <<'EOF'
{"bomFormat":"CycloneDX","components":[
 {"type":"library","name":"shared-lib","version":"1.0","properties":[
   {"name":"syft:location:0:path","value":"/overlay2/LAYERBASE/diff/usr/lib/libshared.so"}]},
 {"type":"library","name":"one-only","version":"2.0","properties":[
   {"name":"syft:location:0:path","value":"/overlay2/LAYERONE/diff/usr/bin/one"}]},
 {"type":"library","name":"two-only","version":"3.0","properties":[
   {"name":"syft:location:0:path","value":"/overlay2/LAYERTWO/diff/usr/bin/two"}]},
 {"type":"library","name":"nowhere","version":"4.0","properties":[
   {"name":"syft:location:0:path","value":"/engine-id"}]}]}
EOF
    out="$(python3 "$MEMBER" "$STORE" "$STORE/store.cdx.json" 2>/dev/null)"

    imgs_of() {
        printf '%s' "$out" | jq -r --arg n "$1" '
            [.components[] | select(.name == $n)
             | .properties[]? | select(.name == "bomlens:container:image") | .value]
            | sort | join(",")'
    }

    if [ "$(imgs_of shared-lib)" = "app-one@1.0,app-two@2.0" ]; then
        pass "a package in a shared base layer belongs to every image built on it"
    else
        fail "a shared base layer's package was attributed to the wrong set" \
             "got: $(imgs_of shared-lib)"
    fi

    if [ "$(imgs_of one-only)" = "app-one@1.0" ] \
       && [ "$(imgs_of two-only)" = "app-two@2.0" ]; then
        pass "a package in one image's own layer belongs to that image alone"
    else
        fail "a package was attributed to an image that does not carry its layer" \
             "one-only: $(imgs_of one-only); two-only: $(imgs_of two-only)"
    fi

    # Nothing outside a layer may be attributed. A file at the store's root
    # belongs to the store, not to any image built from it.
    if [ -z "$(imgs_of nowhere)" ]; then
        pass "a file that is not in a layer is attributed to no image"
    else
        fail "a file outside every layer was given an image" "got: $(imgs_of nowhere)"
    fi

    # The layer is what makes the membership checkable: it names the directory the
    # files were read out of, so a reader can go and look.
    got="$(printf '%s' "$out" | jq -r '
        [.components[] | select(.name == "shared-lib")
         | .properties[]? | select(.name == "bomlens:container:layer") | .value] | join(",")')"
    if [ "$got" = "LAYERBASE" ]; then
        pass "the layer a component was read from is recorded as evidence"
    else
        fail "the layer behind a membership is not recorded" "got: ${got:-nothing}"
    fi

    # The images themselves, at the version the vendor uses. A store tags each
    # image twice, with the build's version and as `latest`; a purl reading
    # @latest says nothing and would not match any declaration.
    got="$(printf '%s' "$out" | jq -r '
        [.components[] | select(.type == "container") | .purl] | sort | join(",")')"
    if [ "$got" = "pkg:oci/app-one@1.0,pkg:oci/app-two@2.0" ]; then
        pass "each image is a component at its real version, not at latest"
    else
        fail "the container components are missing or versioned as latest" "got: ${got:-none}"
    fi

    # Attribution is an addition, never a filter: every component that arrived
    # still has to leave.
    if [ "$(printf '%s' "$out" | jq '[.components[] | select(.type != "container")] | length')" = "4" ]; then
        pass "no component is dropped on the way through"
    else
        fail "a component was lost during attribution" \
             "got $(printf '%s' "$out" | jq '[.components[] | select(.type != "container")] | length') of 4"
    fi

    # One repository name can hold two images. Reporting the repository as one
    # component would name one version, hide the other, and hand the hidden
    # image's layer to the one that was kept.
    C=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
    python3 - "$IMG" "$A" "$C" <<'EOF'
import json, sys
img, a, c = sys.argv[1], sys.argv[2], sys.argv[3]
index = json.load(open(img + "/repositories.json"))
index["Repositories"]["app-one"]["app-one:1.1"] = "sha256:" + c
json.dump(index, open(img + "/repositories.json", "w"))
json.dump({"rootfs": {"diff_ids": ["sha256:d1", "sha256:d3"]}},
          open(img + "/imagedb/content/sha256/" + c, "w"))
EOF
    two="$(python3 "$MEMBER" "$STORE" "$STORE/store.cdx.json" 2>/dev/null)"
    got="$(printf '%s' "$two" | jq -r '
        [.components[] | select(.type == "container") | .purl] | sort | join(",")')"
    if [ "$got" = "pkg:oci/app-one@1.0,pkg:oci/app-one@1.1,pkg:oci/app-two@2.0" ]; then
        pass "a repository holding two images yields two components"
    else
        fail "two images under one repository name were collapsed into one" "got: $got"
    fi
    got="$(printf '%s' "$two" | jq -r '
        [.components[] | select(.name == "two-only")
         | .properties[]? | select(.name == "bomlens:container:image") | .value]
        | sort | join(",")')"
    if [ "$got" = "app-one@1.1,app-two@2.0" ]; then
        pass "the second image under that name gets its own layer's components"
    else
        fail "the second image's layer was attributed to the wrong image" "got: $got"
    fi

    # A store that is only partly there is the normal case for a firmware
    # extraction, and it must cost the memberships, not the components.
    rm -rf "$IMG/layerdb"
    part="$(python3 "$MEMBER" "$STORE" "$STORE/store.cdx.json" 2>/dev/null)"
    n_comp="$(printf '%s' "$part" | jq '[.components[] | select(.type != "container")] | length')"
    n_img="$(printf '%s' "$part" | jq '[.components[] | select(any(.properties[]?;
                 .name == "bomlens:container:image"))] | length')"
    if [ "$n_comp" = "4" ] && [ "$n_img" = "0" ]; then
        pass "a store missing its layer index loses the memberships, not the components"
    else
        fail "an incomplete store did not degrade cleanly" \
             "components $n_comp of 4, attributed $n_img (expected 0)"
    fi

    # And a directory that is not a store at all leaves the document alone.
    rm -rf "$STORE/image"
    plain="$(python3 "$MEMBER" "$STORE" "$STORE/store.cdx.json" 2>/dev/null)"
    if [ "$(printf '%s' "$plain" | jq '[.components[] | select(.type == "container")] | length')" = "0" ] \
       && [ "$(printf '%s' "$plain" | jq '.components | length')" = "4" ]; then
        pass "a directory that is not a container store is handed back untouched"
    else
        fail "a non-store directory was treated as one"
    fi
    rm -rf "$STORE"
fi

# The scan must not lose the store's components when attribution fails, and the
# only way to guarantee that is to keep the original until the new file is known
# good.
if awk '/container-membership.py/,/^        fi$/' "$SCRIPT" | grep -q 'attributed.json'; then
    pass "attribution replaces the store's SBOM only after it is checked"
else
    fail "attribution writes over the store's SBOM in place" \
         "a failure there would drop every component the store contributed"
fi

echo "== a deb read out of a layer gets the purl its distribution decides =="

# syft writes a deb's purl only when it knows the distribution, and it looks for
# that in /etc/os-release at the root of what it was pointed at. A store keeps
# each image's files under <driver>/<cache-id>/diff/, so every deb read out of one
# arrives with no purl — and the vulnerability step keys on the purl, so those
# packages are matched against nothing. Measured on one switch OS: 192 packages
# with no purl; with the purl written from the layer's own os-release, the scan
# reports 1,000 advisories it did not report before.
if [ ! -f "$MEMBER" ]; then
    fail "container-membership.py is missing" "layer debs cannot be identified"
elif ! command -v python3 >/dev/null 2>&1; then
    echo "  SKIP: python3 not available"
else
    STORE="$(mktemp -d)"
    IMG="$STORE/image/overlay2"
    mkdir -p "$IMG/imagedb/content/sha256" "$IMG/layerdb/sha256"
    ONE=1111111111111111111111111111111111111111111111111111111111111111
    TWO=2222222222222222222222222222222222222222222222222222222222222222
    THREE=3333333333333333333333333333333333333333333333333333333333333333
    cat > "$IMG/repositories.json" <<EOF
{"Repositories": {
  "deb-one":  {"deb-one:1.0": "sha256:$ONE"},
  "deb-two":  {"deb-two:2.0": "sha256:$TWO"},
  "nodistro": {"nodistro:3.0": "sha256:$THREE"}}}
EOF
    echo '{"rootfs":{"diff_ids":["sha256:e1","sha256:e2"]}}' \
        > "$IMG/imagedb/content/sha256/$ONE"
    echo '{"rootfs":{"diff_ids":["sha256:e3","sha256:e4"]}}' \
        > "$IMG/imagedb/content/sha256/$TWO"
    echo '{"rootfs":{"diff_ids":["sha256:e5"]}}' \
        > "$IMG/imagedb/content/sha256/$THREE"
    n=0
    for pair in e1:BASEONE e2:APPONE e3:BASETWO e4:APPTWO e5:PLAIN; do
        n=$((n + 1))
        mkdir -p "$IMG/layerdb/sha256/link$n" "$STORE/overlay2/${pair#*:}/diff/etc"
        printf 'sha256:%s\n' "${pair%%:*}" > "$IMG/layerdb/sha256/link$n/diff"
        printf '%s\n' "${pair#*:}" > "$IMG/layerdb/sha256/link$n/cache-id"
    done
    # Two images on two Debian releases, and one that does not say what it runs.
    printf 'ID=debian\nVERSION_ID="13"\n' > "$STORE/overlay2/BASEONE/diff/etc/os-release"
    printf 'ID=debian\nVERSION_ID="14"\n' > "$STORE/overlay2/BASETWO/diff/etc/os-release"

    cat > "$STORE/store.cdx.json" <<'EOF'
{"bomFormat":"CycloneDX","components":[
 {"type":"library","name":"bash","version":"5.2.37-2+b9","properties":[
   {"name":"syft:package:type","value":"deb"},
   {"name":"syft:location:0:path","value":"/overlay2/APPONE/diff/var/lib/dpkg/status"}]},
 {"type":"library","name":"libssl3","version":"3.0.15-1","properties":[
   {"name":"syft:package:type","value":"deb"},
   {"name":"syft:metadata:source","value":"openssl"},
   {"name":"syft:metadata:sourceVersion","value":"3.0.15"},
   {"name":"syft:location:0:path","value":"/overlay2/APPONE/diff/var/lib/dpkg/status"}]},
 {"type":"library","name":"curl","version":"8.0","purl":"pkg:deb/debian/curl@8.0?arch=amd64",
  "properties":[
   {"name":"syft:package:type","value":"deb"},
   {"name":"syft:location:0:path","value":"/overlay2/APPONE/diff/var/lib/dpkg/status"}]},
 {"type":"library","name":"pylib","version":"1.0","properties":[
   {"name":"syft:package:type","value":"python"},
   {"name":"syft:location:0:path","value":"/overlay2/APPONE/diff/usr/lib/x.dist-info/METADATA"}]},
 {"type":"library","name":"shared","version":"1.0","properties":[
   {"name":"syft:package:type","value":"deb"},
   {"name":"syft:location:0:path","value":"/overlay2/APPONE/diff/var/lib/dpkg/status"},
   {"name":"syft:location:1:path","value":"/overlay2/APPTWO/diff/var/lib/dpkg/status"}]},
 {"type":"library","name":"plain","version":"1.0","properties":[
   {"name":"syft:package:type","value":"deb"},
   {"name":"syft:location:0:path","value":"/overlay2/PLAIN/diff/var/lib/dpkg/status"}]}]}
EOF
    out="$(python3 "$MEMBER" "$STORE" "$STORE/store.cdx.json" 2>/dev/null)"
    purl_of() {
        printf '%s' "$out" | jq -r --arg n "$1" \
            '.components[] | select(.name == $n) | .purl // "(none)"'
    }

    if [ "$(purl_of bash)" = "pkg:deb/debian/bash@5.2.37-2%2Bb9?distro=debian-13" ]; then
        pass "a deb with no purl gets one from the os-release in its image's layers"
    else
        fail "the layer's distribution was not turned into a purl" "got $(purl_of bash)"
    fi

    # Trivy matches a distribution advisory on the SOURCE package (libssl3 is
    # fixed by an openssl advisory) and the normalize stage reads that out of the
    # `upstream` qualifier, so a purl without it identifies the wrong thing.
    if [ "$(purl_of libssl3)" = "pkg:deb/debian/libssl3@3.0.15-1?distro=debian-13&upstream=openssl%403.0.15" ]; then
        pass "the source package syft recorded travels in the purl's upstream qualifier"
    else
        fail "the source package is missing from the synthesized purl" "got $(purl_of libssl3)"
    fi

    # An identifier syft wrote is evidence; one written here is a reading of the
    # store. Overwriting the first with the second would lose the architecture and
    # move the component to a different purl than the rootfs scan gives it.
    if [ "$(purl_of curl)" = "pkg:deb/debian/curl@8.0?arch=amd64" ]; then
        pass "a purl syft already wrote is left alone"
    else
        fail "an existing purl was overwritten" "got $(purl_of curl)"
    fi

    # Only deb packages are decided by the distribution. A Python package in the
    # same layer is identified by its own metadata, wherever it is installed.
    if [ "$(purl_of pylib)" = "(none)" ]; then
        pass "a package that is not a deb is not given a distribution's purl"
    else
        fail "a non-deb component was identified as one" "got $(purl_of pylib)"
    fi

    # The same package in two images on different releases: the store says it is
    # in both and nothing there says which build this copy is.
    if [ "$(purl_of shared)" = "(none)" ]; then
        pass "a package spanning two distributions is left unidentified"
    else
        fail "a package was assigned one of two possible distributions" "got $(purl_of shared)"
    fi

    # An image that never says what it runs yields no purl, rather than borrowing
    # the distribution of some other image in the same store.
    if [ "$(purl_of plain)" = "(none)" ]; then
        pass "an image with no os-release does not borrow another image's distribution"
    else
        fail "a distribution was borrowed from an unrelated image" "got $(purl_of plain)"
    fi

    # os-release is allowed to live in /usr/lib, and a layer above the base
    # replaces the one below it the way the running container would see it.
    mkdir -p "$STORE/overlay2/APPONE/diff/usr/lib"
    printf 'ID=debian\nVERSION_ID="13.5"\n' \
        > "$STORE/overlay2/APPONE/diff/usr/lib/os-release"
    out="$(python3 "$MEMBER" "$STORE" "$STORE/store.cdx.json" 2>/dev/null)"
    if [ "$(purl_of bash)" = "pkg:deb/debian/bash@5.2.37-2%2Bb9?distro=debian-13.5" ]; then
        pass "a higher layer's os-release wins, and /usr/lib is read as well as /etc"
    else
        fail "the upper layer's os-release was not read" "got $(purl_of bash)"
    fi
    rm -rf "$STORE"
fi

echo "== the bundled CPE index is still offered what was identified from a layer =="

# The index answers a different question from the distribution advisories, and
# the two disagree. Writing a purl for a container's deb moved it onto the purl
# path and out of this one, which cost four CVEs on a switch OS — `snmp` and
# `pkgconf` were reported by the index alone. Components are offered to both;
# whatever both find is deduplicated on (component, CVE) further downstream.
# The selection lives in vuln-coverage.jq, shared by match-cpe-index.sh and the
# security report's list of components no check reached.
COVERAGE_JQ="$ROOT_DIR/docker/lib/vuln-coverage.jq"
if [ ! -f "$COVERAGE_JQ" ]; then
    fail "vuln-coverage.jq is missing" "the CPE index input filter lives there"
else
    offered="$(jq -r "$(cat "$COVERAGE_JQ")"' [.[] | select(vc_cpe_index_candidate) | .name] | sort | join(",")' <<'EOF'
[{"name":"no-purl","version":"1.0","cpe":"cpe:2.3:a:x:no-purl:1.0:*:*:*:*:*:*:*"},
 {"name":"generic","version":"1.0","purl":"pkg:generic/generic@1.0"},
 {"name":"upstream","version":"1.0","purl":"pkg:github/acme/upstream@v1.0"},
 {"name":"site","version":"1.0","purl":"pkg:sourceforge/site@1.0"},
 {"name":"openwrt","version":"1.0-1","purl":"pkg:opkg/openwrt@1.0-1"},
 {"name":"real-purl","version":"1.0","purl":"pkg:deb/debian/real-purl@1.0?arch=amd64&distro=debian-13"},
 {"name":"from-layer","version":"1.0","purl":"pkg:deb/debian/from-layer@1.0?distro=debian-13",
  "properties":[{"name":"bomlens:purlSource","value":"container-store-distro"}]}]
EOF
)"
    if [ "$offered" = "from-layer,generic,no-purl,openwrt,site,upstream" ]; then
        pass "a purl written from a layer keeps the component on the CPE index path"
    else
        fail "the CPE index input no longer holds what it needs" "offered: ${offered:-nothing}"
    fi
fi

echo "== an app package's own record of its libraries is read =="

# An app written in Kotlin or Java alone carries no package database and no
# native library, so every other identification pass reads nothing out of it.
# Measured on one app: 964 files unpacked, 0 components — while the package
# carried a list of 55 libraries the whole time, one file each under META-INF.
ANDROID="$ROOT_DIR/docker/lib/identify-android-libraries.py"
if [ ! -f "$ANDROID" ]; then
    fail "identify-android-libraries.py is missing" "an app package yields nothing"
elif ! command -v python3 >/dev/null 2>&1; then
    echo "  SKIP: python3 not available"
else
    APP="$(mktemp -d)"
    mkdir -p "$APP/META-INF" "$APP/assets/META-INF" "$APP/res"
    printf '1.8.0\n' > "$APP/META-INF/androidx.activity_activity-ktx.version"
    printf '1.7.0'   > "$APP/META-INF/androidx.appcompat_appcompat.version"
    # Gradle writes its own task description here when a build never resolves the
    # value. Shipping that as a version is worse than leaving the library out.
    printf "task ':arch:core:core-runtime:writeVersionFile' property 'version'\n" \
        > "$APP/META-INF/androidx.arch.core_core-runtime.version"
    # No `_`, so there is no artifact to name.
    printf '2.0\n' > "$APP/META-INF/nogroup.version"
    # Same file name, somewhere that is not the record Gradle writes.
    printf '9.9\n' > "$APP/res/androidx.fake_fake.version"
    out="$(python3 "$ANDROID" "$APP" 2>/dev/null)"

    got="$(printf '%s' "$out" | jq -r '[.[] | .purl] | sort | join(",")')"
    want="pkg:maven/androidx.activity/activity-ktx@1.8.0,pkg:maven/androidx.appcompat/appcompat@1.7.0"
    if [ "$got" = "$want" ]; then
        pass "each declared library becomes a component at its Maven coordinate"
    else
        fail "the package's own library list was not read" "got: ${got:-nothing}"
    fi

    if printf '%s' "$out" | jq -e 'any(.[]; .version | test("task|property")) | not' >/dev/null; then
        pass "a file holding prose instead of a version yields no component"
    else
        fail "a Gradle task description was shipped as a version"
    fi

    if printf '%s' "$out" | jq -e 'any(.[]; .name == "nogroup") | not' >/dev/null; then
        pass "a version file that names no artifact is left alone"
    else
        fail "a file with no artifact in its name became a component"
    fi

    # The evidence is the directory, not the file name: `META-INF` is where the
    # build records what it put in, and a file of the same name elsewhere is not
    # that record.
    if printf '%s' "$out" | jq -e 'any(.[]; .name == "fake") | not' >/dev/null; then
        pass "a version file outside META-INF is not read as a declaration"
    else
        fail "a file outside the build's own record was read as one"
    fi

    # The coordinate is the identifier the vulnerability step keys on, so the
    # group has to survive the split at the first underscore.
    got="$(printf '%s' "$out" | jq -r '[.[] | select(.name == "activity-ktx") | .group][0]')"
    if [ "$got" = "androidx.activity" ]; then
        pass "the group and the artifact are split at the right underscore"
    else
        fail "the Maven coordinate was split wrong" "group came out as $got"
    fi

    # A nested app package (an app inside an installer, an app's own bundle) keeps
    # its record in a META-INF of its own, wherever it lands in the tree.
    mkdir -p "$APP/inner/base/META-INF"
    printf '1.6.8\n' > "$APP/inner/base/META-INF/androidx.compose.runtime_runtime.version"
    if [ "$(python3 "$ANDROID" "$APP" 2>/dev/null | jq 'length')" = "3" ]; then
        pass "a record nested deeper in the tree is read too"
    else
        fail "only the top-level META-INF was read"
    fi
    rm -rf "$APP"
fi

echo "== an iOS package's frameworks are read from what each one states =="

# An iOS package has no package database and its binaries are Mach-O, which the
# ELF reader does not open, so nothing above finds anything in one. What it does
# carry is a bundle per shipped framework, each stating its name and version.
# Measured on four packages: a supplier's app ships CocoaLumberjack 3.0.0 and two
# more frameworks, and three public apps ship OpenSSL at an exact version — all
# previously reported as nothing.
IOS="$ROOT_DIR/docker/lib/identify-ios-frameworks.py"
if [ ! -f "$IOS" ]; then
    fail "identify-ios-frameworks.py is missing" "an iOS package yields nothing"
elif ! command -v python3 >/dev/null 2>&1; then
    echo "  SKIP: python3 not available"
else
    IPA="$(mktemp -d)"
    APPDIR="$IPA/Payload/Demo.app"
    mkdir -p "$APPDIR/Frameworks"
    plist() {
        # $1 = destination directory, rest = key/value pairs
        local dest="$1"; shift
        {
            printf '<?xml version="1.0" encoding="UTF-8"?>\n'
            printf '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            printf '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            printf '<plist version="1.0"><dict>\n'
            while [ "$#" -ge 2 ]; do
                printf '  <key>%s</key><string>%s</string>\n' "$1" "$2"
                shift 2
            done
            printf '</dict></plist>\n'
        } > "$dest/Info.plist"
    }
    plist "$APPDIR" CFBundleIdentifier com.example.demo CFBundleShortVersionString 1.0
    mkdir -p "$APPDIR/Frameworks/OpenSSL.framework"
    plist "$APPDIR/Frameworks/OpenSSL.framework" \
        CFBundleName OpenSSL CFBundleIdentifier com.github.krzyzanowskim.OpenSSL \
        CFBundleShortVersionString 3.3.3001
    # A bundle can be named one thing and hold another, so the directory name is
    # the fallback and not the answer.
    mkdir -p "$APPDIR/Frameworks/CydiaSubstrate.framework"
    plist "$APPDIR/Frameworks/CydiaSubstrate.framework" \
        CFBundleName ElleKit CFBundleIdentifier libellekit.dylib \
        CFBundleShortVersionString 1.1.3
    # Swift Package Manager puts a build hash in the name, in the bundle as well
    # as in the directory. It identifies one build, not a component.
    mkdir -p "$APPDIR/Frameworks/KeychainAccess_2B8FF55066FFBF8C_PackageProduct.framework"
    plist "$APPDIR/Frameworks/KeychainAccess_2B8FF55066FFBF8C_PackageProduct.framework" \
        CFBundleName KeychainAccess_2B8FF55066FFBF8C_PackageProduct \
        CFBundleIdentifier keychainaccess.KeychainAccess CFBundleShortVersionString 1.0
    # The app's own code, split into a framework rather than brought in.
    mkdir -p "$APPDIR/Frameworks/DemoCore.framework"
    plist "$APPDIR/Frameworks/DemoCore.framework" \
        CFBundleName DemoCore CFBundleIdentifier com.example.demo.DemoCore \
        CFBundleShortVersionString 1.0
    # States no version at all.
    mkdir -p "$APPDIR/Frameworks/Silent.framework"
    plist "$APPDIR/Frameworks/Silent.framework" CFBundleName Silent
    out="$(python3 "$IOS" "$IPA" 2>/dev/null)"
    ios_names="$(printf '%s' "$out" | jq -r '[.[] | "\(.name)@\(.version)"] | sort | join(",")')"

    if [ "$ios_names" = "DemoCore@1.0,ElleKit@1.1.3,KeychainAccess@1.0,OpenSSL@3.3.3001" ]; then
        pass "each shipped framework becomes a component at the version it states"
    else
        fail "the package's frameworks were not read as stated" "got: ${ios_names:-nothing}"
    fi

    # `CydiaSubstrate.framework` holding ElleKit is the measured case.
    if printf '%s' "$out" | jq -e 'any(.[]; .name == "ElleKit")' >/dev/null; then
        pass "the name comes from the bundle, not from the directory it sits in"
    else
        fail "a framework was named after its directory"
    fi

    # The hash identifies one build. Keeping it would make the same library a new
    # component on every rebuild.
    if printf '%s' "$out" | jq -e 'any(.[]; .name == "KeychainAccess")' >/dev/null; then
        pass "a Swift Package Manager build hash is not part of the name"
    else
        fail "the build hash stayed in the component name"
    fi

    # Marked, not dropped: the rule reads a hand-written identifier and one of the
    # four packages measured spells it without the separator, so it misses there.
    owned="$(printf '%s' "$out" | jq -r '[.[] | select(any(.properties[];
        .name == "bomlens:appOwnedFramework")) | .name] | join(",")')"
    if [ "$owned" = "DemoCore" ]; then
        pass "a framework that is the app's own code is marked, and still reported"
    else
        fail "the app-owned mark is wrong" "marked: ${owned:-none}"
    fi

    # A framework in the package that states no version is a different answer from
    # a framework that is not there, so the count is said out loud.
    if python3 "$IOS" "$IPA" 2>&1 >/dev/null | grep -q "1 framework(s) stated no version"; then
        pass "a framework that states no version is reported as left out"
    else
        fail "a framework with no version was dropped silently"
    fi

    # An app extension carries its own frameworks, and they ship in the package
    # just the same.
    mkdir -p "$APPDIR/PlugIns/Share.appex/Frameworks/Alamofire.framework"
    plist "$APPDIR/PlugIns/Share.appex/Frameworks/Alamofire.framework" \
        CFBundleName Alamofire CFBundleIdentifier org.alamofire.Alamofire \
        CFBundleShortVersionString 5.9.1
    if python3 "$IOS" "$IPA" 2>/dev/null | jq -e 'any(.[]; .name == "Alamofire")' >/dev/null; then
        pass "a framework under an app extension is read too"
    else
        fail "only the top-level Frameworks directory was read"
    fi
    rm -rf "$IPA"
fi

echo "== the dependency graph survives the merge instead of being dropped =="

# syft reads what each package depends on out of the package database and writes
# it beside the components. The merge took component arrays only, so the graph
# never reached the SBOM and the conformance report reported "0 edges" as a
# required failure — which read as a limit of reading an unpacked image and was
# in fact this. Measured on one root filesystem: 8,158 components, 317 of them
# with a dependency recorded.
CARRY="$ROOT_DIR/docker/lib/carry-dependencies.py"
if [ ! -f "$CARRY" ]; then
    fail "carry-dependencies.py is missing" "the SBOM ships without a dependency graph"
elif ! command -v python3 >/dev/null 2>&1; then
    echo "  SKIP: python3 not available"
else
    DEPW="$(mktemp -d)"
    cat > "$DEPW/merged.json" <<'EOF'
[{"bom-ref":"kept","type":"library","name":"openssl","version":"3.0.1"},
 {"bom-ref":"survivor","type":"library","name":"zlib","version":"1.3"},
 {"bom-ref":"lonely","type":"library","name":"solo","version":"1.0"}]
EOF
    # What a pass produced before the merge: one reference that survives as it is,
    # one whose record was merged into another, and one whose component is gone.
    cat > "$DEPW/src.json" <<'EOF'
{"components":[
  {"bom-ref":"kept","type":"library","name":"openssl","version":"3.0.1"},
  {"bom-ref":"merged-away","type":"library","name":"zlib","version":"1.3"},
  {"bom-ref":"dropped","type":"library","name":"gone","version":"9.9"}],
 "dependencies":[
  {"ref":"kept","dependsOn":["merged-away","dropped"]},
  {"ref":"dropped","dependsOn":["kept"]},
  {"ref":"merged-away","dependsOn":[]}]}
EOF
    out="$(python3 "$CARRY" "$DEPW/merged.json" "$DEPW/src.json" 2>/dev/null)"

    got="$(printf '%s' "$out" | jq -r '[.[] | "\(.ref)->\(.dependsOn | join("+"))"] | sort | join(",")')"
    if [ "$got" = "kept->survivor" ]; then
        pass "a reference is followed to the record that survived the merge"
    else
        fail "the graph was not carried across correctly" "got: ${got:-nothing}"
    fi

    # A reference to a component that is not in the SBOM makes the document
    # invalid for a reader that resolves them — worse than a missing edge.
    if printf '%s' "$out" | jq -e 'all(.[]; all(.dependsOn[]; . != "dropped"))' >/dev/null \
       && printf '%s' "$out" | jq -e 'all(.[]; .ref != "dropped")' >/dev/null; then
        pass "an edge whose endpoint did not survive is dropped, not left dangling"
    else
        fail "a dangling reference reached the dependency graph"
    fi

    # Two records that turned out to be one must not become a self-loop.
    cat > "$DEPW/self.json" <<'EOF'
{"components":[
  {"bom-ref":"one","type":"library","name":"openssl","version":"3.0.1"},
  {"bom-ref":"two","type":"library","name":"openssl","version":"3.0.1"}],
 "dependencies":[{"ref":"one","dependsOn":["two"]}]}
EOF
    if [ "$(python3 "$CARRY" "$DEPW/merged.json" "$DEPW/self.json" 2>/dev/null | jq 'length')" = "0" ]; then
        pass "two records of one component do not become a dependency on itself"
    else
        fail "the merge produced a self-referencing edge"
    fi

    # More than one pass contributes, and an edge named by both is one edge.
    cat > "$DEPW/second.json" <<'EOF'
{"components":[{"bom-ref":"kept","type":"library","name":"openssl","version":"3.0.1"},
               {"bom-ref":"survivor","type":"library","name":"zlib","version":"1.3"}],
 "dependencies":[{"ref":"kept","dependsOn":["survivor"]}]}
EOF
    n=$(python3 "$CARRY" "$DEPW/merged.json" "$DEPW/src.json" "$DEPW/second.json" 2>/dev/null \
        | jq '[.[].dependsOn[]] | length')
    if [ "$n" = "1" ]; then
        pass "the same edge from two passes is reported once"
    else
        fail "an edge was duplicated across passes" "got $n"
    fi
    rm -rf "$DEPW"
fi

# The graph has to reach the document, not just be computed.
if grep -q 'dependencies: \$deps\[0\]' "$SCRIPT"; then
    pass "the SBOM carries the dependency graph it computed"
else
    fail "the computed dependency graph is not written to the SBOM" \
         "the conformance report would keep reporting 0 edges"
fi

echo "== a version is compared as a number, and an uncomparable one matches nothing =="

# The CPE index records version bounds as plain numbers, while projects write
# releases with prefixes (the Go toolchain's `go1.25.6`, a Go module's `v0.37.0`).
# A bound holds only when both sides can be compared as versions.
if command -v python3 >/dev/null 2>&1; then
    if python3 - "$ROOT_DIR/docker/lib/firmware-cpe-match.py" <<'CPEPY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("m", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

# A prefixed version compares as the number it is.
assert m.vcmp("go1.25.6", "1.25.6") == 0, m.vcmp("go1.25.6", "1.25.6")
assert m.vcmp("v0.37.0", "0.37.0") == 0
assert m.vcmp("go1.24.0", "1.25.0") < 0
assert m.vcmp("v1.2.0", "1.1.9") > 0

# A bounded range rejects a version above it, prefix or not.
assert m.in_range("go1.25.6", None, "1.20.0", 1, "1.24.0", 0) is False
assert m.in_range("go1.22.0", None, "1.20.0", 1, "1.24.0", 0) is True
assert m.in_range("v0.99.0", None, None, None, "0.40.0", 0) is False

# Only `go`/`v` immediately before a digit are dropped. A version is not a
# free-text field: stripping more would match releases that are genuinely
# different.
assert m._strip_version_prefix("vendor-1.0") == "vendor-1.0"
assert m._strip_version_prefix("golang1.2") == "golang1.2"
assert m._strip_version_prefix("v1.0") == "1.0"
assert m._strip_version_prefix("go1.0") == "1.0"
assert m._strip_version_prefix(None) is None

# An advisory with no bounds at all still means every version, which is NVD's
# own way of saying so and must not be broken by the above.
assert m.in_range("1.0", None, None, None, None, None) is True

# A value that is not a version matches nothing. UNKNOWN is what this pipeline
# writes when no version was recovered.
assert m.usable_version("UNKNOWN") is False
assert m.usable_version("unknown") is False
assert m.usable_version("-") is False
assert m.usable_version("") is False
assert m.usable_version(None) is False
assert m.in_range("UNKNOWN", None, "1.0", 1, "2.0", 0) is False
assert m.in_range("UNKNOWN", None, None, None, None, None) is False

# A git commit id is not a version: it carries digits but orders arbitrarily
# against every bound, so it must never produce a range match.
c40 = "0123456789abcdef0123456789abcdef01234567"
assert m.usable_version(c40) is False
assert m.usable_version(c40.upper()) is False
assert m.usable_version("a" * 64) is False
assert m.usable_version("1a2b3c4d") is False
assert m.usable_version("deadbee") is False
assert m.usable_version("DEADBEEF1") is False
assert m.usable_version("20240101") is True      # a date is still a version
assert m.usable_version("1234567") is True
assert m.in_range(c40, None, "2.0", 1, "2.9", 0) is False
assert m.in_range(c40, None, None, None, None, None) is False
assert m.in_range(c40, c40, None, None, None, None) is False

# Real release forms stay usable: letter suffixes and Debian epochs included.
for v in ("1.0.2h", "2:9.1.1230-2", "1.7.1", "4.9.2-1", "0.11.0"):
    assert m.usable_version(v), v

# The comparator used where cve-bin-tool is not installed (the base image, for
# rootfs and binary scans) reads letter releases as later and pre-release
# words as earlier, so an OpenSSL or OpenSSH range bounds the same way there.
f = m._fallback_cmp
assert f("1.0.2h", "1.0.2") > 0 and f("1.0.2h", "1.0.2i") < 0 and f("1.0.2h", "1.0.3") < 0
assert f("1.0.2a", "1.0.2") > 0
assert f("6.2p2", "6.2") > 0 and f("6.2p2", "7.0") < 0
assert f("2.0.0rc1", "2.0.0") < 0 and f("2.0.0beta2", "2.0.0beta10") < 0
assert f("1.00", "1.0") == 0 and f("1.10", "1.9") > 0 and f("2.6.19", "2.6.19.1") < 0
# Trailing zero components are equal to their absence, in either order, while
# a pre-release or a further non-zero component after them still orders.
assert f("1.0", "1.0.0") == 0 and f("1.0.0", "1.0") == 0
assert f("5.4.0", "5.4") == 0 and f("5.4", "5.4.0.0") == 0
assert f("5.4.0rc1", "5.4") < 0 and f("5.4", "5.4.0rc1") > 0
assert f("5.4.0.1", "5.4") > 0 and f("1.0.0a", "1.0") > 0
assert f("1.0.2", "1.0.2.0h") < 0
assert m.in_range("1.0", "1.0.0", None, None, None, None) is True
assert m.in_range("5.4", None, "5.4.0", 1, "5.5", 0) is True
assert m.in_range("5.4.0", None, None, None, "5.4", 0) is False
CPEPY
    then
        pass "a prefixed version compares as its number, and a bounded range still bounds"
    else
        fail "version prefix handling is wrong (see assertion above)"
    fi
else
    echo "  SKIP: python3 not available"
fi

# The security report lists the components no check reached. Its notion of a
# usable version (vuln-coverage.jq) must be the matcher's, or a component the
# matcher skipped is reported as checked. Both run on the same components against
# an index row that marks every version vulnerable, so the matcher answers
# exactly "was this version usable".
if command -v python3 >/dev/null 2>&1 && [ -f "$ROOT_DIR/docker/lib/vuln-coverage.jq" ]; then
    AGW="$(mktemp -d)"
    python3 -I - "$AGW" <<'AGPY'
import json, sqlite3, sys
d = sys.argv[1]
c = sqlite3.connect(d + "/i.sqlite")
c.execute("create table cpe_match(vendor,product,exact_version,version_start,vs_incl,version_end,ve_incl,cve_id,severity,cvss_version,cvss_score)")
c.execute("insert into cpe_match values('v','p',NULL,NULL,NULL,NULL,NULL,'CVE-0','HIGH','3',7.5)")
c.commit()
H = "0123456789abcdef0123456789abcdef01234567"
cases = [
    ("commit-version", H, "cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*"),
    ("commit-cpe-version", "", "cpe:2.3:a:v:p:" + H + ":*:*:*:*:*:*:*"),
    ("short-hex", "deadbee", "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"),
    ("upper-hex", "DEADBEEF1", "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"),
    ("unknown-with-cpe-version", "UNKNOWN", "cpe:2.3:a:v:p:2.8.0:*:*:*:*:*:*:*"),
    ("empty-with-cpe-version", "", "cpe:2.3:a:v:p:2.8.0:*:*:*:*:*:*:*"),
    ("empty-empty", "", "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"),
    ("real", "2.8.0", "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"),
    ("date", "20240101", "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"),
]
comps = [{"type": "library", "name": n, "version": v, "cpe": cpe} for n, v, cpe in cases]
json.dump({"components": comps}, open(d + "/s.json", "w"))
AGPY
    matched="$(python3 -I "$ROOT_DIR/docker/lib/firmware-cpe-match.py" "$AGW/s.json" "$AGW/i.sqlite" 2>/dev/null | jq -c '[.[].version] | sort')"
    # firmware-cpe-match reports the version it used; compare per component by
    # running it once per component.
    agree=true; detail=""
    for i in 0 1 2 3 4 5 6 7 8; do
        jq -c --argjson i "$i" '{components: [.components[$i]]}' "$AGW/s.json" > "$AGW/one.json"
        n="$(python3 -I "$ROOT_DIR/docker/lib/firmware-cpe-match.py" "$AGW/one.json" "$AGW/i.sqlite" 2>/dev/null | jq 'length')"
        u="$(jq -r "$(cat "$ROOT_DIR/docker/lib/vuln-coverage.jq")"' .components[0] | vc_usable_version' "$AGW/one.json" 2>&1)"
        want=false; [ "$n" -gt 0 ] && want=true
        if [ "$want" != "$u" ]; then agree=false; detail="$detail $(jq -r --argjson i "$i" '.components[$i].name' "$AGW/s.json"): matcher=$want classifier=$u;"; fi
    done
    [ "$agree" = true ] && [ -n "$matched" ] \
        && pass "the coverage classifier and the matcher agree on which versions are usable" \
        || fail "classifier and matcher disagree" "$detail"
    rm -rf "$AGW"
fi

# A commit-like version makes a component unchecked only where the CPE index is
# the check (no ecosystem purl). Trivy reads a component with an ecosystem purl by
# its purl, so its own version field does not matter there.
if [ -f "$ROOT_DIR/docker/lib/vuln-coverage.jq" ]; then
    vr="$(jq -r "$(cat "$ROOT_DIR/docker/lib/vuln-coverage.jq")"' .[] | "\(.name)=\(vc_unchecked_reason(true) // "checked")"' <<'EOF'
[{"type":"library","name":"okio","version":"e0dcfb64a1b2c3d4e5f60718293a4b5c6d7e8f90","purl":"pkg:maven/com.squareup.okio/okio@3.10.2"},
 {"type":"library","name":"grpc-core","version":"e0dcfb64a1b2c3d4e5f60718293a4b5c6d7e8f90","purl":"pkg:maven/io.grpc/grpc-core@1.56.0"},
 {"type":"library","name":"guava","version":"e0dcfb64a1b2c3d4e5f60718293a4b5c6d7e8f90","purl":"pkg:maven/com.google.guava/guava@33.3.1-android"},
 {"type":"library","name":"libxml2","version":"e0dcfb64a1b2c3d4e5f60718293a4b5c6d7e8f90","cpe":"cpe:2.3:a:xmlsoft:libxml2:2.9.0:*:*:*:*:*:*:*"}]
EOF
)"
    [ "$vr" = "$(printf 'okio=checked\ngrpc-core=checked\nguava=checked\nlibxml2=no-version')" ] \
        && pass "a commit-like version leaves an ecosystem-purl component checked and only a CPE-index one unchecked" \
        || fail "commit-like version classification wrong" "$vr"
fi

# The matching runs over the final SBOM, after every CPE enrichment step, so a
# component named by any pass, with a CPE from any step, is offered to it.
if grep -q 'match-cpe-index.sh" "$OUTPUT_FILE"' "$ROOT_DIR/docker/entrypoint.sh"; then
    pass "CPE matching reads the final, enriched SBOM"
else
    fail "CPE matching does not read the final SBOM"
fi

echo "== a failed syft pass leaves its cause in the log and a signal for the SBOM =="
# syft's stderr used to go to /dev/null and a failure became an empty component
# list with a one-line warning, so the reason never reached the log and the
# SBOM carried no trace of the missing packages. Lift the helper both syft
# passes now go through and drive it with a stub syft.
body="$(awk '
    /^(syft_memory_limit|firmware_image_tag|catalog_packages)\(\) \{/ { inside = 1 }
    inside { print }
    inside && $0 == "}" { inside = 0 }
' "$SCRIPT")"
if [ -z "$body" ]; then
    fail "could not lift catalog_packages out of scan-firmware.sh" "was it renamed?"
else
    eval "$body"
    export CDX_SPEC_VERSION=1.6
    SYFT_FAILED=""; SYFT_SINGLE_TRY=""
    stub="$(mktemp -d)"
    cat > "$stub/syft" <<'STUB'
#!/bin/sh
if [ "${SYFT_STUB_FAIL:-0}" = 1 ]; then
    echo "boom: cannot read layer" >&2
    exit 1
fi
echo '{"components":[{"name":"busybox"}]}'
STUB
    chmod +x "$stub/syft"
    out="$(mktemp)"; errlog="$(mktemp)"

    PATH="$stub:$PATH" SYFT_STUB_FAIL=1 catalog_packages /tree "$out" firmware-packages 2>"$errlog"; rc=$?
    case "$(cat "$errlog")" in
        *"boom: cannot read layer"*) pass "syft's stderr reaches the scan log" ;;
        *) fail "syft's stderr was dropped" "$(cat "$errlog")" ;;
    esac
    if [ "$rc" -ne 0 ] && [ "$(jq -c . "$out" 2>/dev/null)" = '{"components":[]}' ]; then
        pass "a failed pass returns non-zero and writes an empty component list"
    else
        fail "a failed pass did not leave an empty component list" "rc=$rc out=$(cat "$out")"
    fi
    [ "$SYFT_FAILED" = "firmware-packages" ] \
        && pass "the failed pass is queued for the SBOM signal" \
        || fail "the failed pass was not queued" "SYFT_FAILED=[$SYFT_FAILED]"

    PATH="$stub:$PATH" SYFT_STUB_FAIL=1 catalog_packages /a "$out" firmware-extra-roots 2>/dev/null
    PATH="$stub:$PATH" SYFT_STUB_FAIL=1 catalog_packages /b "$out" firmware-extra-roots 2>/dev/null
    [ "$SYFT_FAILED" = "firmware-packages firmware-extra-roots" ] \
        && pass "each kind of failed pass is queued once" \
        || fail "failed passes queued wrongly" "SYFT_FAILED=[$SYFT_FAILED]"

    SYFT_FAILED=""
    PATH="$stub:$PATH" catalog_packages /c "$out" firmware-packages 2>"$errlog"; rc=$?
    if [ "$rc" -eq 0 ] && [ -z "$SYFT_FAILED" ] && jq -e '.components[0].name == "busybox"' "$out" >/dev/null 2>&1; then
        pass "a successful pass keeps syft's output and queues nothing"
    else
        fail "a successful pass was mishandled" "rc=$rc SYFT_FAILED=[$SYFT_FAILED] out=$(cat "$out")"
    fi

    # A pass that fails once is tried once more. The stub crashes on its first
    # call (counted in a file), or, with SYFT_STUB_NEED_GOGC_OFF=1, whenever the
    # garbage collector is on, the way syft does under amd64 emulation, where
    # the scan turns the collector off.
    cat > "$stub/syft" <<'STUB'
#!/bin/sh
n=$(( $(cat "$SYFT_STUB_COUNT" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$SYFT_STUB_COUNT"
if [ "${SYFT_STUB_NEED_GOGC_OFF:-0}" = 1 ]; then
    [ "${GOGC:-}" = off ] || { echo "fatal error: found bad pointer in Go heap" >&2; exit 2; }
elif [ "$n" = 1 ]; then
    echo "fatal error: fault" >&2; exit 2
fi
echo '{"components":[{"name":"busybox"}]}'
STUB
    chmod +x "$stub/syft"
    export SYFT_STUB_COUNT="$stub/count"
    # shellcheck source=docker/lib/pipeline-step.sh
    . "$ROOT_DIR/docker/lib/pipeline-step.sh"
    printf 'processor\t: 0\nCPU implementer\t: 0x61\nCPU architecture: 8\n' > "$stub/cpuinfo-arm"
    printf 'processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu sse2\n' > "$stub/cpuinfo-x86"

    SYFT_FAILED=""; rm -f "$SYFT_STUB_COUNT"
    PATH="$stub:$PATH" BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-x86" \
        catalog_packages /d "$out" firmware-packages 2>"$errlog"; rc=$?
    if [ "$rc" -eq 0 ] && [ -z "$SYFT_FAILED" ] && [ "$(cat "$SYFT_STUB_COUNT")" = 2 ] \
       && jq -e '.components[0].name == "busybox"' "$out" >/dev/null 2>&1 \
       && ! grep -q "emulation" "$errlog"; then
        pass "a pass that fails once succeeds on the second try, with no emulation notice on a native host"
    else
        fail "the retry was mishandled" "rc=$rc calls=$(cat "$SYFT_STUB_COUNT") SYFT_FAILED=[$SYFT_FAILED] log=$(cat "$errlog")"
    fi

    SYFT_FAILED=""; rm -f "$SYFT_STUB_COUNT"
    PATH="$stub:$PATH" SYFT_STUB_NEED_GOGC_OFF=1 BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-arm" \
        catalog_packages /e "$out" firmware-packages 2>"$errlog"; rc=$?
    if [ "$rc" -eq 0 ] && [ -z "$SYFT_FAILED" ] && [ "$(cat "$SYFT_STUB_COUNT")" = 1 ] \
       && grep -q "under emulation on an arm64 host; syft runs with GOGC=off" "$errlog"; then
        pass "under amd64 emulation syft runs with GOGC=off from the first try"
    else
        fail "the emulated retry was mishandled" "rc=$rc SYFT_FAILED=[$SYFT_FAILED] log=$(cat "$errlog")"
    fi

    # A syft that fails on every call.
    printf '#!/bin/sh\necho "fatal error: fault" >&2\nexit 2\n' > "$stub/syft"
    SYFT_FAILED=""; rm -f "$SYFT_STUB_COUNT"
    PATH="$stub:$PATH" BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-arm" \
        catalog_packages /g "$out" firmware-packages 2>"$errlog"; rc=$?
    if [ "$rc" -ne 0 ] && [ "$SYFT_FAILED" = "firmware-packages" ] \
       && grep -q "docker pull --platform linux/arm64 ghcr.io/sktelecom/bomlens-firmware:latest" "$errlog"; then
        pass "a pass that fails twice under emulation is queued and says to run the native image"
    else
        fail "the emulated double failure was mishandled" "rc=$rc SYFT_FAILED=[$SYFT_FAILED] log=$(cat "$errlog")"
    fi
    SYFT_FAILED=""
    PATH="$stub:$PATH" BOMLENS_UNAME_M=aarch64 catalog_packages /h "$out" firmware-packages 2>"$errlog"
    grep -q "emulation" "$errlog" \
        && fail "a native arm64 host was taken for emulation" "$(cat "$errlog")" \
        || pass "a native host gets no emulation notice"

    # A pass that ran out of time (124) or was killed (137) is not tried again.
    # The stub exits with SYFT_STUB_RC and writes the GOGC and GOMEMLIMIT it ran
    # with to SYFT_STUB_ENV.
    cat > "$stub/syft" <<'STUB'
#!/bin/sh
n=$(( $(cat "$SYFT_STUB_COUNT" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$SYFT_STUB_COUNT"
echo "${GOGC:-} ${GOMEMLIMIT:-}" > "$SYFT_STUB_ENV"
if [ "${SYFT_STUB_RC:-0}" != 0 ]; then echo "stub: exit $SYFT_STUB_RC" >&2; exit "$SYFT_STUB_RC"; fi
echo '{"components":[{"name":"busybox"}]}'
STUB
    chmod +x "$stub/syft"
    export SYFT_STUB_ENV="$stub/env"
    # Memory as the scan reads it: a cgroup v2 limit of 1 GiB on an 8 GB machine.
    mkdir -p "$stub/cg2" "$stub/cg-max" "$stub/cg1/memory"
    echo 1073741824 > "$stub/cg2/memory.max"
    echo max > "$stub/cg-max/memory.max"
    echo 9223372036854771712 > "$stub/cg1/memory/memory.limit_in_bytes"
    printf 'MemTotal:        8000000 kB\nMemFree:         100 kB\n' > "$stub/meminfo"
    for rc_case in 124 137; do
        SYFT_FAILED=""; SYFT_SINGLE_TRY=""; rm -f "$SYFT_STUB_COUNT"
        PATH="$stub:$PATH" SYFT_STUB_RC=$rc_case BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-x86" \
            catalog_packages /t "$out" firmware-packages 2>"$errlog"; rc=$?
        if [ "$rc" -ne 0 ] && [ "$(cat "$SYFT_STUB_COUNT")" = 1 ] && [ "$SYFT_FAILED" = firmware-packages ] \
           && grep -q "not trying again" "$errlog" && ! grep -q "trying once more" "$errlog"; then
            pass "a pass that ends with exit $rc_case is not tried again, and is queued"
        else
            fail "exit $rc_case was retried or mishandled" "rc=$rc calls=$(cat "$SYFT_STUB_COUNT") SYFT_FAILED=[$SYFT_FAILED] log=$(cat "$errlog")"
        fi
    done
    SYFT_FAILED=""; SYFT_SINGLE_TRY=""; rm -f "$SYFT_STUB_COUNT"
    PATH="$stub:$PATH" SYFT_STUB_RC=2 BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-x86" \
        catalog_packages /t "$out" firmware-packages 2>/dev/null
    [ "$(cat "$SYFT_STUB_COUNT")" = 2 ] \
        && pass "an ordinary crash (exit 2) is still tried twice" \
        || fail "exit 2 was tried $(cat "$SYFT_STUB_COUNT") times"

    # Under emulation the collector is off with a memory limit of 75% of the
    # container's, and once a pass has failed for good the next one (an extra
    # root) runs once.
    SYFT_FAILED=""; SYFT_SINGLE_TRY=""; rm -f "$SYFT_STUB_COUNT"
    PATH="$stub:$PATH" SYFT_STUB_RC=2 BOMLENS_CGROUP_ROOT="$stub/cg2" BOMLENS_MEMINFO_FILE="$stub/meminfo" BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-arm" \
        catalog_packages /r "$out" firmware-packages 2>"$errlog"
    if [ "$(cat "$SYFT_STUB_COUNT")" = 2 ] && [ "$(cat "$SYFT_STUB_ENV")" = "off 786432KiB" ] && [ "$SYFT_SINGLE_TRY" = 1 ]; then
        pass "under emulation syft gets GOGC=off with GOMEMLIMIT at 75% of the cgroup limit, and a pass failing twice ends the retries"
    else
        fail "emulated settings" "calls=$(cat "$SYFT_STUB_COUNT") env=[$(cat "$SYFT_STUB_ENV")] single=[$SYFT_SINGLE_TRY] log=$(cat "$errlog")"
    fi
    rm -f "$SYFT_STUB_COUNT"
    PATH="$stub:$PATH" SYFT_STUB_RC=2 BOMLENS_CGROUP_ROOT="$stub/cg2" BOMLENS_MEMINFO_FILE="$stub/meminfo" BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-arm" \
        catalog_packages /x "$out" firmware-extra-roots 2>/dev/null
    [ "$(cat "$SYFT_STUB_COUNT")" = 1 ] && [ "$SYFT_FAILED" = "firmware-packages firmware-extra-roots" ] \
        && pass "after that, an extra root runs once and is queued" \
        || fail "the extra root after a failed pass" "calls=$(cat "$SYFT_STUB_COUNT") SYFT_FAILED=[$SYFT_FAILED]"
    SYFT_SINGLE_TRY=""
    # The limit read: cgroup v2 "max" and a v1 "no limit" fall back to MemTotal,
    # nothing readable gives no limit.
    [ "$(BOMLENS_CGROUP_ROOT="$stub/cg-max" BOMLENS_MEMINFO_FILE="$stub/meminfo" syft_memory_limit)" = 6000000KiB ] \
        && [ "$(BOMLENS_CGROUP_ROOT="$stub/cg1" BOMLENS_MEMINFO_FILE="$stub/meminfo" syft_memory_limit)" = 6000000KiB ] \
        && [ -z "$(BOMLENS_CGROUP_ROOT="$stub/none" BOMLENS_MEMINFO_FILE="$stub/none" syft_memory_limit)" ] \
        && pass "memory.max of max, or a v1 limit near 2^63, uses 75% of MemTotal; nothing readable sets no limit" \
        || fail "syft_memory_limit" "max=$(BOMLENS_CGROUP_ROOT="$stub/cg-max" BOMLENS_MEMINFO_FILE="$stub/meminfo" syft_memory_limit) v1=$(BOMLENS_CGROUP_ROOT="$stub/cg1" BOMLENS_MEMINFO_FILE="$stub/meminfo" syft_memory_limit)"

    # With timeout installed the emulated pass runs under it; without it the
    # pass still runs, with no time limit, and the log says so. A stand-in
    # timeout records its arguments; the second PATH has no timeout at all.
    printf '#!/bin/sh\necho "$@" > "%s/timeout-args"\nshift 3\nexec "$@"\n' "$stub" > "$stub/timeout"
    chmod +x "$stub/timeout"
    SYFT_FAILED=""; rm -f "$SYFT_STUB_COUNT" "$stub/timeout-args"
    PATH="$stub:$PATH" BOMLENS_CGROUP_ROOT="$stub/cg2" BOMLENS_MEMINFO_FILE="$stub/meminfo" BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-arm" \
        catalog_packages /k "$out" firmware-packages 2>"$errlog"; rc=$?
    [ "$rc" -eq 0 ] && grep -q '^-k 10 1800 env GOGC=off GOMEMLIMIT=786432KiB syft dir:/k' "$stub/timeout-args" 2>/dev/null \
        && grep -q "and a 30-minute limit" "$errlog" \
        && pass "with timeout installed the emulated pass runs under a 30-minute limit" \
        || fail "the timeout path" "rc=$rc args=$(cat "$stub/timeout-args" 2>&1) log=$(cat "$errlog")"
    nt="$stub/no-timeout"; mkdir -p "$nt"
    for t in sh env mktemp rm tail sed cat head awk tr grep uname; do
        p="$(command -v "$t")" && ln -sf "$p" "$nt/$t"
    done
    cp "$stub/syft" "$nt/syft"
    SYFT_FAILED=""; rm -f "$SYFT_STUB_COUNT"
    PATH="$nt" BOMLENS_CGROUP_ROOT="$stub/cg2" BOMLENS_MEMINFO_FILE="$stub/meminfo" BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-arm" \
        catalog_packages /n "$out" firmware-packages 2>"$errlog"; rc=$?
    [ "$rc" -eq 0 ] && [ "$(cat "$SYFT_STUB_ENV")" = "off 786432KiB" ] \
        && grep -q "no time limit: timeout is not installed" "$errlog" \
        && pass "without timeout the emulated pass still runs with GOGC=off, and the log says there is no time limit" \
        || fail "the no-timeout path" "rc=$rc env=[$(cat "$SYFT_STUB_ENV")] log=$(cat "$errlog")"

    # armv7 cores are "arm", for which there is no linux/arm64 image to point to.
    printf 'processor\t: 0\nmodel name\t: ARMv7 Processor rev 4 (v7l)\nCPU implementer\t: 0x41\nCPU architecture: 7\n' > "$stub/cpuinfo-armv7"
    [ "$(BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-armv7" emulated_host_arch)" = arm ] \
        && [ "$(BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-arm" emulated_host_arch)" = arm64 ] \
        && ! BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-x86" emulated_host_arch >/dev/null \
        && pass "CPU architecture 8 is arm64, 7 is arm, an x86 cpuinfo is no emulation" \
        || fail "emulated_host_arch" "armv7=$(BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-armv7" emulated_host_arch)"
    SYFT_FAILED=""; SYFT_SINGLE_TRY=""; rm -f "$SYFT_STUB_COUNT"
    PATH="$stub:$PATH" SYFT_STUB_RC=2 BOMLENS_CGROUP_ROOT="$stub/cg2" BOMLENS_MEMINFO_FILE="$stub/meminfo" BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-armv7" \
        catalog_packages /v "$out" firmware-packages 2>"$errlog"
    grep -q "under emulation on an arm host" "$errlog" && ! grep -q "linux/arm64" "$errlog" \
        && pass "a pass failing under emulation on armv7 says so without pointing to linux/arm64" \
        || fail "armv7 notice" "$(cat "$errlog")"
    # The image named in the notice carries this image's release version.
    SYFT_FAILED=""; SYFT_SINGLE_TRY=""
    PATH="$stub:$PATH" SYFT_STUB_RC=2 BOMLENS_VERSION=1.13.3 BOMLENS_CGROUP_ROOT="$stub/cg2" BOMLENS_MEMINFO_FILE="$stub/meminfo" BOMLENS_UNAME_M=x86_64 BOMLENS_CPUINFO_FILE="$stub/cpuinfo-arm" \
        catalog_packages /w "$out" firmware-packages 2>"$errlog"
    grep -q "Use the linux/arm64 image instead (for example docker pull --platform linux/arm64 ghcr.io/sktelecom/bomlens-firmware:1.13.3)" "$errlog" \
        && [ "$(BOMLENS_VERSION=latest-0a1b2c3 firmware_image_tag)" = latest ] && [ "$(BOMLENS_VERSION='' firmware_image_tag)" = latest ] \
        && pass "the notice names the image of this release (1.13.3), and latest for a main build or an unknown version" \
        || fail "the image tag in the notice" "log=$(cat "$errlog") main=$(BOMLENS_VERSION=latest-0a1b2c3 firmware_image_tag)"
    SYFT_FAILED=""; SYFT_SINGLE_TRY=""
    unset SYFT_STUB_ENV
    unset SYFT_STUB_COUNT
    rm -rf "$stub" "$out" "$errlog"
fi

# Both syft passes go through the helper, and the signal is written only after
# the final SBOM exists, so it cannot be overwritten.
n_direct=$(grep -c 'syft "dir:' "$SCRIPT")
[ "$n_direct" -eq 1 ] \
    && pass "the only direct syft call is the one inside catalog_packages" \
    || fail "a syft call bypasses catalog_packages" "found $n_direct direct calls"
write_line=$(grep -n '> "\$OUTPUT"$' "$SCRIPT" | tail -1 | cut -d: -f1)
mark_line=$(grep -n 'mark_pipeline_warning "\$OUTPUT"' "$SCRIPT" | head -1 | cut -d: -f1)
if [ -n "$write_line" ] && [ -n "$mark_line" ] && [ "$mark_line" -gt "$write_line" ]; then
    pass "failed passes are recorded after the SBOM is written"
else
    fail "the SBOM signal is not written after the SBOM" "write=$write_line mark=$mark_line"
fi

echo "== analysis scope: totals from the unpacker's own report =="
# Totals come from unblob --report. Everything called "unrecognized" is measured at
# the top level against the input file, so one sentence never mixes bases: the
# fixture has 250000 of 1000000 bytes outside any recognized region (25%), plus
# one nested unrecognized region that is counted apart. Two steps did not
# complete (an extractor that ran and failed, and one whose dependency is
# missing), and one region is encrypted.
SUMJQ="$ROOT_DIR/docker/lib/summarize-unblob-report.jq"
sum=$(jq -c -f "$SUMJQ" "$FIX/unblob-report-partial.json" 2>/dev/null)
chk() { [ "$(printf '%s' "$sum" | jq -c "$1")" = "$2" ] && pass "$3" || fail "$3" "$1 -> $(printf '%s' "$sum" | jq -c "$1")"; }
chk '.unknown_top_percent' 25 "top-level unrecognized share is measured against the input file"
chk '.unknown_bytes' 250000 "unrecognized bytes are the top-level bytes outside any recognized region"
chk '.unknown_chunks' 2 "unrecognized regions are counted at the top level"
chk '.nested_unknown_chunks' 1 "a nested unrecognized region is counted apart"
chk '.encrypted_chunks' 1 "encrypted regions are counted"
chk '.extract_failed' 2 "a failed extractor and a missing dependency each count as a step that did not complete"
chk '.extract_failed_formats' '["squashfs_v4_le","ubi"]' "the formats whose extraction did not complete are named"
chk '.missing_extractors' '["sasquatch"]' "a missing extractor dependency is named"
# The input size must not depend on where the root task sits in the array.
rev=$(jq -c 'reverse' "$FIX/unblob-report-partial.json" | jq -c -f "$SUMJQ" | jq -c '[.input_bytes,.unknown_top_percent]')
[ "$rev" = "[1000000,25]" ] && pass "a reordered report gives the same input size and share" || fail "reordered report" "$rev"
# A sliver of unrecognized bytes rounds up, so it never reads as "0%" beside a
# nonzero byte count.
tiny=$(jq -c -f "$SUMJQ" <<'EOF2'
[{"task":{"path":"/w/a","depth":0},"reports":[{"path":"/w/a","size":16777216,"__typename__":"StatReport"},
  {"id":"1:1","handler_name":"tar","start_offset":0,"end_offset":16772216,"size":16772216,"is_encrypted":false,"extraction_reports":[],"__typename__":"ChunkReport"}]}]
EOF2
)
[ "$(printf '%s' "$tiny" | jq -c '[.unknown_bytes,.unknown_top_percent]')" = "[5000,0.1]" ] \
    && pass "a few unrecognized bytes show as 0.1%, not 0%" || fail "tiny unrecognized share" "$tiny"
# An image no handler recognized has no unrecognized-region record to count, yet
# all of it is unrecognized: the share comes from what was covered, not from a
# count of unknown records.
none=$(jq -c -f "$SUMJQ" <<'EOF2'
[{"task":{"path":"/w/a","depth":0},"reports":[{"path":"/w/a","size":5000,"__typename__":"StatReport"}]}]
EOF2
)
[ "$(printf '%s' "$none" | jq -c '[.unknown_bytes,.unknown_top_percent,.unknown_chunks]')" = "[5000,100,0]" ] \
    && pass "an image nothing recognized is 100% unrecognized" || fail "unrecognized-only image" "$none"
# A report with nothing wrong reports zero, not absence.
clean=$(jq -c -f "$SUMJQ" <<'EOF2'
[{"task":{"path":"/w/a","depth":0},"reports":[{"path":"/w/a","size":100,"__typename__":"StatReport"},
  {"id":"1:1","handler_name":"tar","start_offset":0,"end_offset":100,"size":100,"is_encrypted":false,"extraction_reports":[],"__typename__":"ChunkReport"}]}]
EOF2
)
[ "$(printf '%s' "$clean" | jq -c '[.unknown_chunks,.extract_failed,.unknown_top_percent]')" = "[0,0,0]" ] \
    && pass "a fully recognized image summarizes to zeros" || fail "clean report summary" "$clean"
grep -q 'unblob-summary.json' "$SCRIPT" && grep -q -- '--report "\$UNBLOB_REPORT"' "$SCRIPT" \
    && pass "the scan asks unblob for its report and reads the summary" || fail "scan-firmware.sh does not request --report"

echo "== files a package database owns are not listed again =="
# shellcheck source=docker/lib/package-owned.sh
. "$ROOT_DIR/docker/lib/package-owned.sh"
grep -q '^\. "\$SCRIPT_DIR/package-owned.sh"' "$SCRIPT" \
    && pass "scan-firmware.sh reads the ownership rules from package-owned.sh" \
    || fail "scan-firmware.sh does not source package-owned.sh"
OWN="$(mktemp -d)"
# An apk package owning one module, an opkg package owning another (its .list
# file), and a third module nothing owns.
mkdir -p "$OWN/root/usr/lib/opkg/info"
printf '/lib/modules/6.1.0/e1000.ko\n/usr/lib/libold.so.1\n' > "$OWN/root/usr/lib/opkg/info/kmod-e1000.list"
cat > "$OWN/pkg.syft.json" <<'EOF2'
{"artifacts":[{"name":"kmod-bnx2","version":"6.1.0-r1","type":"apk","purl":"pkg:apk/openwrt/kmod-bnx2@6.1.0-r1","metadata":{"files":[{"path":"/lib/modules"},{"path":"/lib/modules/6.1.0/bnx2.ko"}]}},
              {"name":"libc","version":"1.2.5","type":"apk","metadata":{"files":[{"path":"/lib/libc.so"}]}}]}
EOF2
kmod() {
    printf '{"type":"library","name":"%s","purl":"pkg:generic/%s","bom-ref":"pkg:generic/%s?package-id=1","properties":[{"name":"syft:location:0:path","value":"/lib/modules/6.1.0/%s.ko"},{"name":"syft:metadata:kernelVersion","value":"6.1.0"},{"name":"syft:package:type","value":"linux-kernel-module"}]}' "$1" "$1" "$1" "$1"
}
printf '{"components":[%s,%s,%s,{"type":"library","name":"kmod-bnx2","version":"6.1.0-r1","purl":"pkg:apk/openwrt/kmod-bnx2@6.1.0-r1"},{"type":"library","name":"libc","version":"1.2.5"},{"type":"library","name":"kmod-e1000","version":"6.1.0-1","purl":"pkg:opkg/kmod-e1000@6.1.0-1"}]}' \
    "$(kmod bnx2)" "$(kmod e1000)" "$(kmod oot)" > "$OWN/pkg.json"
owned_set "$OWN/pkg.syft.json" "$OWN/root" "$OWN/owned.json" "$OWN/pkg.json"
settle_kernel_modules "$OWN/pkg.json" "$OWN/owned.json"
got=$(jq -c '[.components[] | [.name, .version, .purl]]' "$OWN/pkg.json")
[ "$got" = '[["oot","6.1.0","pkg:generic/oot@6.1.0"],["kmod-bnx2","6.1.0-r1","pkg:apk/openwrt/kmod-bnx2@6.1.0-r1"],["libc","1.2.5",null],["kmod-e1000","6.1.0-1","pkg:opkg/kmod-e1000@6.1.0-1"]]' ] \
    && pass "kernel modules an apk or opkg package owns are dropped; an unowned one gets the kernel version and a versioned purl" \
    || fail "kernel module settlement" "$got"
printf '[{"name":"musl","evidence":{"occurrences":[{"location":"lib/libc.so"}]}},
         {"name":"half","evidence":{"occurrences":[{"location":"usr/lib/libold.so.1"},{"location":"usr/lib/libnew.so.2"}]}},
         {"name":"bare"}]' > "$OWN/elf.json"
drop_owned_presence "$OWN/elf.json" "$OWN/owned.json"
got=$(jq -c 'map(.name)' "$OWN/elf.json")
[ "$got" = '["half","bare"]' ] \
    && pass "a presence-only library is dropped only when a package owns every file it was found in" \
    || fail "presence-only ownership" "$got"
# A version string that repeats an installed package of the same project and
# release (glibc in libc6, net-tools in net-tools) is dropped. Another release,
# another project's package, or a package of a similar release is kept.
cat > "$OWN/deb.json" <<'EOF2'
{"components":[{"type":"library","name":"libc6","version":"2.41-12+rpt1","purl":"pkg:deb/debian/libc6@2.41-12%2Brpt1","properties":[{"name":"syft:metadata:source","value":"glibc"}]},
               {"type":"library","name":"net-tools","version":"1:2.10-1.3","purl":"pkg:deb/debian/net-tools@1:2.10-1.3"},
               {"type":"library","name":"libavcodec61","version":"7:7.1.1-1","purl":"pkg:deb/debian/libavcodec61@7:7.1.1-1?upstream=ffmpeg"},
               {"type":"library","name":"mediaplayer","version":"3.0","purl":"pkg:deb/debian/mediaplayer@3.0"},
               {"type":"library","name":"orc","version":"0.4.400"},
               {"type":"library","name":"hydra","version":"9.5","properties":[{"name":"bomlens:identifiedBy","value":"version-string"}]}]}
EOF2
vs() { printf '{"name":"%s","version":"%s","properties":[{"name":"bomlens:identifiedBy","value":"%s"}]}' "$1" "$2" "${3:-version-string}"; }
printf '[%s,%s,%s,%s,%s,%s,%s,%s]' "$(vs glibc 2.41)" "$(vs net-tools 2.10)" "$(vs ffmpeg 7.1.1)" "$(vs glibc 2.17)" \
    "$(vs ffmpeg 6.1)" "$(vs orc 0.4.40)" "$(vs hydra 9.5)" "$(vs linux_kernel 2.41 kernel-signature)" > "$OWN/vs.json"
drop_known_versioned "$OWN/vs.json" "$OWN/deb.json"
got=$(jq -c 'map(.name + "@" + .version)' "$OWN/vs.json")
[ "$got" = '["glibc@2.17","ffmpeg@6.1","orc@0.4.40","hydra@9.5","linux_kernel@2.41"]' ] \
    && pass "a version string is dropped only when an installed package of the same project has the same release" \
    || fail "version string beside an installed package" "$got"
grep -q 'drop_known_versioned "\$VERSTR_COMPS" "\$PKG_SBOM"' "$SCRIPT" \
    && pass "the firmware scan drops version strings an installed package repeats" \
    || fail "scan-firmware.sh does not call drop_known_versioned"
# No package database at all: nothing owned, nothing dropped (a bare busybox rootfs).
printf '{"components":[%s]}' "$(kmod bnx2)" > "$OWN/bare.json"
owned_set "$OWN/none.syft.json" "$OWN/empty" "$OWN/none.json" "$OWN/bare.json"
settle_kernel_modules "$OWN/bare.json" "$OWN/none.json"
[ "$(jq -c '[.components[] | .version]' "$OWN/bare.json")" = '["6.1.0"]' ] \
    && pass "with no package database every module stays, versioned" \
    || fail "no package database" "$(cat "$OWN/bare.json")"
# A merged-/usr root (Debian 12): dpkg lists /lib/modules/..., the module is
# read at /usr/lib/modules/... because /lib links to usr/lib.
mkdir -p "$OWN/merged/usr/lib/modules/6.1.0"
ln -s usr/lib "$OWN/merged/lib"
cat > "$OWN/deb.syft.json" <<'EOF2'
{"artifacts":[{"id":"p1","name":"linux-image-6.1.0","version":"6.1.0-1","type":"deb","metadata":{"files":[{"path":"/lib/modules/6.1.0/kernel/e1000.ko"}]}}]}
EOF2
umod() {
    printf '{"type":"library","name":"%s","purl":"pkg:generic/%s","bom-ref":"km-%s","properties":[{"name":"syft:location:0:path","value":"/usr/lib/modules/6.1.0/%s.ko"},{"name":"syft:metadata:kernelVersion","value":"6.1.0"},{"name":"syft:package:type","value":"linux-kernel-module"}]}' "$1" "$1" "$1" "$2"
}
KIMG='{"type":"library","name":"linux-image-6.1.0","version":"6.1.0-1","bom-ref":"kimg"}'
printf '{"components":[%s,%s,'"$KIMG"'],"dependencies":[{"ref":"root","dependsOn":["km-e1000","km-vendor"]},{"ref":"km-e1000","dependsOn":[]}]}' \
    "$(umod e1000 kernel/e1000)" "$(umod vendor extra/vendor)" > "$OWN/deb.json"
owned_set "$OWN/deb.syft.json" "$OWN/merged" "$OWN/deb-owned.json" "$OWN/deb.json"
settle_kernel_modules "$OWN/deb.json" "$OWN/deb-owned.json"
got=$(jq -c '[[.components[] | .name], .dependencies]' "$OWN/deb.json")
[ "$got" = '[["vendor","linux-image-6.1.0"],[{"ref":"root","dependsOn":["km-vendor"]}]]' ] \
    && pass "on a merged-/usr root a module the package lists under /lib is owned at /usr/lib, and its graph entries go too" \
    || fail "merged-/usr ownership" "$got"
# Without the link the /usr form is not owned: a separate /usr/lib tree keeps its module.
mkdir -p "$OWN/split/lib" "$OWN/split/usr/lib"
owned_set "$OWN/deb.syft.json" "$OWN/split" "$OWN/split-owned.json" "$OWN/deb.json"
[ "$(jq -c 'keys' "$OWN/split-owned.json")" = '["lib/modules/6.1.0/kernel/e1000.ko"]' ] \
    && pass "a root without a merged /usr owns only the listed path" \
    || fail "split /usr ownership" "$(cat "$OWN/split-owned.json")"
# A ROOTFS or IMAGE scan reads the package records syft wrote beside the SBOM.
# With no directory at hand (an image), the "contains" relationship names the
# file by its real path.
printf '%s' '{"artifacts":[{"id":"p1","name":"linux-image-6.1.0","version":"6.1.0-1","type":"deb","metadata":{"files":[{"path":"/lib/modules/6.1.0/kernel/e1000.ko"}]}}],"files":[{"id":"f1","location":{"path":"/usr/lib/modules/6.1.0/kernel/e1000.ko"}}],"artifactRelationships":[{"parent":"p1","child":"f1","type":"contains"}]}' > "$OWN/img.syft.json"
printf '{"components":[%s,%s]}' "$(umod e1000 kernel/e1000)" "$KIMG" > "$OWN/img.json"
settle_scanned_modules "$OWN/img.json" "" image "$OWN/img.syft.json" > "$OWN/img.log"
[ "$(jq -c '[.components[] | .name]' "$OWN/img.json")" = '["linux-image-6.1.0"]' ] && grep -q 'left out 1 kernel module' "$OWN/img.log" \
    && pass "an image scan drops a module syft's package records own, and says so" \
    || fail "image scan module settlement" "$(cat "$OWN/img.json" "$OWN/img.log")"
# A package the SBOM does not list owns nothing: neither a .list file it left
# behind nor syft's record of it. A file component is no owner either.
mkdir -p "$OWN/stale/usr/lib/opkg/info"
printf '/usr/lib/modules/6.1.0/extra/vendor.ko\n' > "$OWN/stale/usr/lib/opkg/info/stale.list"
printf '{"components":[%s,%s,{"type":"file","name":"/usr/lib/modules/6.1.0/kernel/e1000.ko"},{"type":"library","name":"kept","version":"1","purl":"pkg:opkg/kept@1"}]}' \
    "$(umod e1000 kernel/e1000)" "$(umod vendor extra/vendor)" > "$OWN/stale.json"
settle_scanned_modules "$OWN/stale.json" "$OWN/stale" rootfs "$OWN/deb.syft.json" > "$OWN/stale.log"
[ "$(jq -c '[.components[] | .name]' "$OWN/stale.json")" = '["e1000","vendor","/usr/lib/modules/6.1.0/kernel/e1000.ko","kept"]' ] && [ ! -s "$OWN/stale.log" ] \
    && pass "a module stays when the package that lists it is not in the SBOM" \
    || fail "stale ownership record" "$(cat "$OWN/stale.json" "$OWN/stale.log")"
# Recorded at two places, owned at one of them: it stays. The same module at the
# owned place alone goes, so the second place is what keeps it. The SBOM also
# holds syft's file entry for the owned place, which changes nothing.
printf '{"components":[%s,%s,%s,{"type":"file","name":"/usr/lib/modules/6.1.0/kernel/e1000.ko"}]}' \
    "$(umod e1000 kernel/e1000)" "$(umod single kernel/e1000)" "$KIMG" \
    | jq -c '.components[0].properties += [{"name":"syft:location:1:path","value":"/opt/vendor/e1000.ko"}]' > "$OWN/two.json"
settle_scanned_modules "$OWN/two.json" "" image "$OWN/img.syft.json" > /dev/null
[ "$(jq -c '[.components[] | select(.type != "file") | .name]' "$OWN/two.json")" = '["e1000","linux-image-6.1.0"]' ] \
    && pass "a module found at a second place no package owns stays; at the owned place alone it goes" \
    || fail "module with two locations" "$(cat "$OWN/two.json")"
printf '{"components":[%s,%s]}' "$(umod e1000 kernel/e1000)" "$KIMG" > "$OWN/off.json"
cp "$OWN/off.json" "$OWN/off.before.json"; cp "$OWN/off.json" "$OWN/on.json"
FW_DROP_OWNED=false settle_scanned_modules "$OWN/off.json" "" image "$OWN/img.syft.json" > "$OWN/off.log"
FW_DROP_OWNED=true settle_scanned_modules "$OWN/on.json" "" image "$OWN/img.syft.json" > /dev/null
[ ! -s "$OWN/off.log" ] && cmp -s "$OWN/off.json" "$OWN/off.before.json" \
    && [ "$(jq -c '[.components[] | .name]' "$OWN/on.json")" = '["linux-image-6.1.0"]' ] \
    && pass "FW_DROP_OWNED=false leaves a ROOTFS or IMAGE SBOM as syft wrote it; with it on the same module goes" \
    || fail "FW_DROP_OWNED=false" "$(cat "$OWN/off.log" "$OWN/off.json" "$OWN/on.json")"
# A .list file counts only for a package of its own kind. syft reads opkg's
# status file with its dpkg reader, so an opkg package has the type deb too and
# is told apart by where it was read.
pkgcomp() {  # pkgcomp <name> <status file> [purl]
    jq -nc --arg n "$1" --arg s "$2" --arg p "${3:-}" '{type: "library", name: $n, version: "1", properties: [
        {name: "syft:package:type", value: "deb"}, {name: "syft:location:0:path", value: $s}]}
        + (if $p == "" then {} else {purl: $p} end)'
}
settled() {  # settled <root> <package component>: the kernel modules left
    printf '{"components":[%s,%s]}' "$(umod vendor extra/vendor)" "$2" > "$OWN/kind.json"
    settle_scanned_modules "$OWN/kind.json" "$1" rootfs "$OWN/none.syft.json" > /dev/null
    jq -c '[.components[] | select(any(.properties[]?; .value == "linux-kernel-module")) | .name]' "$OWN/kind.json"
}
mkdir -p "$OWN/kind/usr/lib/opkg/info"
printf '/usr/lib/modules/6.1.0/extra/vendor.ko\n' > "$OWN/kind/usr/lib/opkg/info/pkg.list"
got="$(settled "$OWN/kind" "$(pkgcomp pkg /var/lib/dpkg/status 'pkg:deb/debian/pkg@1?arch=amd64')") $(settled "$OWN/kind" "$(pkgcomp pkg /usr/lib/opkg/status)")"
[ "$got" = '["vendor"] []' ] \
    && pass "an opkg file list needs an opkg package: a Debian package of the same name does not vouch for it" \
    || fail "opkg list and package type" "$got"
# Every part of the path is resolved inside the root, the folders as well.
mkdir -p "$OWN/outside/info" "$OWN/linked/usr/lib" "$OWN/inside/usr/lib" "$OWN/inside/data/opkg/info"
printf '/usr/lib/modules/6.1.0/extra/vendor.ko\n' | tee "$OWN/outside/info/pkg.list" > "$OWN/inside/data/opkg/info/pkg.list"
ln -s "$OWN/outside" "$OWN/linked/usr/lib/opkg"
ln -s /data/opkg "$OWN/inside/usr/lib/opkg"
got="$(settled "$OWN/linked" "$(pkgcomp pkg /usr/lib/opkg/status)") $(settled "$OWN/inside" "$(pkgcomp pkg /usr/lib/opkg/status)")"
[ "$got" = '["vendor"] []' ] \
    && pass "a package folder linked to a place outside the root is not read; one linked to the root's own is" \
    || fail "linked package folder" "$got"
# dpkg writes no md5sums for a package built without them; its .list is used then.
mkdir -p "$OWN/dpkg/var/lib/dpkg/info"
printf '/.\n/usr\n/usr/lib/modules/6.1.0/extra/vendor.ko\n' > "$OWN/dpkg/var/lib/dpkg/info/pkg:amd64.list"
got="$(settled "$OWN/dpkg" "$(pkgcomp pkg /var/lib/dpkg/status 'pkg:deb/debian/pkg@1?arch=amd64')") $(settled "$OWN/dpkg" "$(pkgcomp other /var/lib/dpkg/status 'pkg:deb/debian/other@1?arch=amd64')")"
[ "$got" = '[] ["vendor"]' ] \
    && pass "a dpkg package with a .list and no md5sums owns the files listed, when the SBOM has it" \
    || fail "dpkg .list" "$got"
grep -q 'settle_scanned_modules "\$OUTPUT_FILE" "\$TARGET_DIR" rootfs "\$PACKAGE_SYFT_JSON"' "$ROOT_DIR/docker/entrypoint.sh" \
    && grep -q 'settle_scanned_modules "\$OUTPUT_FILE" "" image "\$PACKAGE_SYFT_JSON"' "$ROOT_DIR/docker/entrypoint.sh" \
    && pass "the ROOTFS and IMAGE scans settle kernel modules too" \
    || fail "entrypoint.sh does not settle kernel modules in ROOTFS and IMAGE"
rm -rf "$OWN"

echo "== a component's location is a path in the firmware, never one on the scanning machine =="

# cve-bin-tool gives each component the place where a directory of the same name
# sits on the machine running it (its own Python path, /usr/local/lib and the
# like), or "NotFound". zstandard 1.3.6, read out of an OpenWrt image's GRUB
# tool, was listed at the scanner image's own site-packages/zstandard.
body="$(lift_fn scanned_locations_only)"
if [ -z "$body" ]; then
    fail "could not lift scanned_locations_only out of scan-firmware.sh" "was it renamed?"
else
    eval "$body"
    LOC="$(mktemp -d)"
    mkdir -p "$LOC/rootfs/usr/sbin"
    cat > "$LOC/bin.json" <<JSON
{"components":[
 {"name":"zstandard","version":"1.3.6","evidence":{"occurrences":[{"location":"/usr/local/lib/python3.12/site-packages/zstandard"}]}},
 {"name":"busybox","version":"1.37.0","evidence":{"occurrences":[{"location":"NotFound"}]}},
 {"name":"grub2","version":"2.12","evidence":{"occurrences":[{"location":"$LOC/rootfs/usr/sbin/grub-bios-setup"},{"location":"/usr/lib/grub"}]}},
 {"name":"CVEBINTOOL-rootfs","type":"application"}
]}
JSON
    scanned_locations_only "$LOC/bin.json" "$LOC/rootfs"
    got=$(jq -c '[.components[] | [.name, .version, ([.evidence.occurrences[]?.location])]]' "$LOC/bin.json")
    want='[["zstandard","1.3.6",[]],["busybox","1.37.0",[]],["grub2","2.12",["/usr/sbin/grub-bios-setup"]],["CVEBINTOOL-rootfs",null,[]]]'
    [ "$got" = "$want" ] \
        && pass "a location outside the scanned tree is dropped, the component kept, and one inside it is made relative" \
        || fail "cve-bin-tool locations" "$got"
    [ "$(jq '[.components[] | select(has("evidence"))] | length' "$LOC/bin.json")" = 1 ] \
        && pass "a component left with no location carries no empty evidence" \
        || fail "empty evidence kept" "$(cat "$LOC/bin.json")"
    grep -q 'scanned_locations_only "\$BIN_SBOM" "\$ROOTFS"' "$SCRIPT" \
        && pass "cve-bin-tool's SBOM goes through the filter" \
        || fail "scan-firmware.sh no longer filters cve-bin-tool's locations"
    rm -rf "$LOC"
fi

echo "== unblob's copy of the rootfs is not read a second time =="

# The carve pass opens a squashfs image (<image>.extracted) that unblob may also
# have unpacked (<image>_extract/, or its chunk at offset 0). That second copy
# was catalogued again as a filesystem beside the rootfs. It is skipped when it
# can hold nothing the rootfs lacks, and read as before when unblob unpacked an
# archive inside it.
body="$(lift_fn fw_root_name)
$(lift_fn rootfs_twin)
$(lift_fn docker_data_dirs)
$(lift_fn package_db_roots)
$(lift_fn language_package_roots)
$(lift_fn extra_scan_roots)"
if ! printf '%s' "$body" | grep -q 'rootfs_twin()'; then
    fail "could not lift rootfs_twin out of scan-firmware.sh" "was it renamed?"
else
    eval "$body"
    TWIN="$(mktemp -d)"
    make_fs() { mkdir -p "$1/etc" "$1/lib/apk/db" "$1/usr/bin"; : > "$1/etc/passwd"; : > "$1/lib/apk/db/installed"; : > "$1/usr/bin/x"; }
    # shellcheck disable=SC2034
    EXTRACT="$TWIN"
    img="$TWIN/fw.img.gz_extract/gzip.uncompressed"
    : > "$img"
    make_fs "$img.extracted"
    # shellcheck disable=SC2034
    ROOTFS="$img.extracted"
    for layout in chunk whole; do
        rm -rf "${img:?}_extract"
        if [ "$layout" = chunk ]; then
            copy="${img}_extract/0-6098944.squashfs_v4_le_extract"
            mkdir -p "${img}_extract"; : > "${img}_extract/6098944-109051904.padding"
        else
            copy="${img}_extract"
        fi
        make_fs "$copy"
        mkdir -p "$copy/usr/lib/python3/site-packages/a-1.0.dist-info"
        mkdir -p "$ROOTFS/usr/lib/python3/site-packages/a-1.0.dist-info"
        ROOTFS_TWIN="$(rootfs_twin)"
        [ "$ROOTFS_TWIN" = "$copy" ] && [ -z "$(extra_scan_roots)" ] \
            && pass "unblob's copy ($layout layout) and the trees in it are not offered again" \
            || fail "unblob's copy ($layout layout) is still read" "twin=${ROOTFS_TWIN:-none} roots=$(extra_scan_roots)"
        mkdir -p "$copy/lib/apk/db/scripts.tar.gz_extract/gzip.uncompressed_extract"
        ROOTFS_TWIN="$(rootfs_twin)"
        [ -z "$ROOTFS_TWIN" ] && [ "$(extra_scan_roots | cut -f1)" = "$copy" ] \
            && pass "a copy holding an archive unblob unpacked ($layout layout) is still read" \
            || fail "a copy with an unpacked archive ($layout layout) was skipped" "twin=${ROOTFS_TWIN:-none}"
    done
    # More in unblob's copy than in the rootfs: read it.
    rm -rf "${img:?}_extract"; cp -R "$ROOTFS" "${img}_extract"; : > "${img}_extract/usr/bin/only-here"
    [ -z "$(rootfs_twin)" ] \
        && pass "a copy with more entries than the rootfs is still read" \
        || fail "a copy with more entries than the rootfs was skipped"
    # A rootfs unblob opened itself has no twin.
    # shellcheck disable=SC2034
    ROOTFS="${img}_extract"
    [ -z "$(rootfs_twin)" ] \
        && pass "a rootfs that is not the carve pass's copy has no twin" \
        || fail "a twin was found for unblob's own rootfs"
    rm -rf "$TWIN"
    ROOTFS_TWIN=""
fi

echo "== a copy of the rootfs reached through a link is not read =="

# rootfs_twin's candidate is read by the passes after it (the container store
# search, the whole-extraction walks). One that is a symbolic link, or whose
# real path is elsewhere, is dropped with a warning.
body="$(lift_fn fw_root_name)
$(lift_fn rootfs_twin)"
if ! printf '%s' "$body" | grep -q 'rootfs_twin()'; then
    fail "could not lift rootfs_twin out of scan-firmware.sh" "was it renamed?"
else
    eval "$body"
    TL="$(mktemp -d)"
    # shellcheck disable=SC2034
    EXTRACT="$TL/extract"
    img="$EXTRACT/fw.bin_extract/rootfs.img"
    mkdir -p "$EXTRACT/fw.bin_extract" "$TL/outside/0-100.squashfs_v4_le_extract/etc" "$EXTRACT/elsewhere/etc" \
        "$EXTRACT/inner/0-100.squashfs_v4_le_extract/etc"
    : > "$img"; mkdir -p "$img.extracted/etc" "$img.extracted/usr/bin"
    : > "$img.extracted/etc/passwd"; : > "$img.extracted/usr/bin/x"
    # shellcheck disable=SC2034
    ROOTFS="$img.extracted"
    for case_ in link-outside link-inside dangling via-link chunk-link; do
        rm -rf "${img:?}_extract"
        case "$case_" in
            link-outside) ln -s "$TL/outside" "${img}_extract" ;;
            link-inside)  ln -s "$EXTRACT/elsewhere" "${img}_extract" ;;
            dangling)     ln -s "$TL/nowhere" "${img}_extract" ;;
            via-link)     ln -s "$EXTRACT/inner" "${img}_extract" ;;
            chunk-link)   mkdir -p "${img}_extract"; ln -s "$TL/outside/0-100.squashfs_v4_le_extract" "${img}_extract/0-100.squashfs_v4_le_extract" ;;
        esac
        out="$(rootfs_twin 2>"$TL/err")"
        # With the chunk dropped, the folder around it is the next candidate:
        # a real folder of the extraction, so it may stand as the twin.
        [ "$case_" = chunk-link ] && [ "$out" = "${img}_extract" ] && out=""
        if [ "$case_" = via-link ] && ! grep -q '0-100.squashfs_v4_le_extract .*reached through a symbolic link' "$TL/err"; then
            fail "the chunk reached through a link was not named" "$(cat "$TL/err")"
        elif [ -z "$out" ] && grep -q 'WARN: .*not read as a copy of the rootfs' "$TL/err"; then
            pass "a twin candidate ($case_) is dropped with a warning"
        else
            fail "a twin candidate ($case_) was kept or dropped silently" "twin=${out:-none} err=$(cat "$TL/err")"
        fi
    done
    # A real folder is still the twin, with no warning.
    rm -rf "${img:?}_extract"; mkdir -p "${img}_extract/etc"
    out="$(rootfs_twin 2>"$TL/err")"
    [ "$out" = "${img}_extract" ] && [ ! -s "$TL/err" ] \
        && pass "a twin that is a folder of the extraction is still found, without a warning" \
        || fail "the normal twin changed" "twin=${out:-none} err=$(cat "$TL/err")"
    rm -rf "$TL"
    ROOTFS_TWIN=""
fi

echo "== absolute links in each opened filesystem stay in that filesystem =="

body="$(lift_fn contain_symlinks)"
if ! printf '%s' "$body" | grep -q 'contain_symlinks()'; then
    fail "could not lift contain_symlinks out of scan-firmware.sh" "was it renamed?"
else
    eval "$body"
    CL="$(mktemp -d)"
    CX="$CL/extract"
    A="$CX/fw_extract/a.img.extracted"
    B="$CX/fw_extract/b.img.extracted"
    mkdir -p "$A/bin" "$A/etc" "$A/usr/lib" "$A/x/y" "$A/ro" "$B/etc" "$CL/secret"
    : > "$A/bin/busybox"; echo a-passwd > "$A/etc/passwd"; echo b-passwd > "$B/etc/passwd"
    echo secret > "$CL/secret/passwd"
    ln -s /bin/busybox "$A/bin/sh"
    ln -s /etc/passwd "$A/etc/pw"
    ln -s /etc/missing "$A/etc/gone"
    ln -s usr/lib "$A/lib"
    ln -s ../../../secret/passwd "$A/etc/up"
    ln -s ../../b.img.extracted/etc/passwd "$A/etc/tob"
    ln -s /../../etc/passwd "$A/etc/absup"
    # Climbs past the root: reads the tree's own bin/busybox, as on the device.
    ln -s ../../../../bin/busybox "$A/usr/lib/bb"
    # Each link checked by its path alone stays inside; followed, the first
    # turns the second around.
    ln -s / "$A/x/y/s"
    ln -s s/../../../secret/passwd "$A/x/y/z"
    ln -s /etc/passwd "$A/ro/pw"; chmod 555 "$A/ro"
    declare -A FW_LINK_ORIG=()
    # shellcheck disable=SC2034
    FW_LINK_TREE="$CX"
    EXTRACT="$CX"
    # shellcheck disable=SC2034
    SCRIPT_DIR="$ROOT_DIR/docker/lib" FW_LINK_TARGETS="$CL/targets.jsonl"
    cl_work="$WORK"
    WORK="$CL"
    contain_symlinks "$A" "the filesystem a" > "$CL/out" 2>&1
    chmod 755 "$A/ro"
    [ "$(readlink -f "$A/bin/sh")" = "$(realpath "$A/bin/busybox")" ] \
        && [ "$(cat "$A/etc/pw")" = a-passwd ] && [ "$(cat "$A/ro/pw")" = a-passwd ] \
        && pass "an absolute link in a carved tree is read from that tree's root, in a read-only folder too" \
        || fail "an absolute link left the carved tree" "sh=$(readlink "$A/bin/sh") pw=$(readlink "$A/etc/pw") ro=$(readlink "$A/ro/pw")"
    case "$(readlink -m "$A/etc/gone")" in "$(realpath "$A")"/*) ok=1 ;; *) ok="" ;; esac
    [ -n "$ok" ] && [ -L "$A/etc/gone" ] \
        && pass "an absolute link to a file the tree lacks stays, pointing into the tree" \
        || fail "a dangling absolute link" "$(readlink "$A/etc/gone" 2>&1)"
    [ "$(cat "$A/etc/absup")" = a-passwd ] \
        && pass "a leading /.. stays at the tree's root, as it does at / on the device" \
        || fail "a leading /.. was not read from the tree's root" "$(readlink "$A/etc/absup" 2>&1)"
    [ "$(readlink "$A/bin/sh")" = busybox ] && [ "$(readlink "$A/etc/pw")" = passwd ] \
        && [ "$(readlink "$A/ro/pw")" = ../etc/passwd ] && [ "$(readlink "$A/x/y/s")" = ../.. ] \
        && pass "an absolute link is written as a relative target" \
        || fail "a rewritten link is not relative" "$(find "$A" -type l -printf '%p -> %l\n')"
    [ "$(readlink "$A/lib")" = usr/lib ] \
        && pass "a relative link inside the tree is left as it was" \
        || fail "a relative link was changed" "$(readlink "$A/lib")"
    [ "$(readlink "$A/usr/lib/bb")" = ../../bin/busybox ] \
        && [ "$(readlink -f "$A/usr/lib/bb")" = "$(realpath "$A/bin/busybox")" ] \
        && pass "a relative link that climbs past the root reads the tree's own file, with a relative target" \
        || fail "a link climbing past the root" "$(readlink "$A/usr/lib/bb" 2>&1)"
    ra="$(realpath "$A")"
    [ "$(readlink "$A/etc/up")" = ../secret/passwd ] && [ "$(readlink -m "$A/etc/up")" = "$ra/secret/passwd" ] \
        && [ "$(readlink -m "$A/etc/tob")" = "$ra/b.img.extracted/etc/passwd" ] \
        && pass "a dangling link that climbs past the root stays, pointing inside the tree, never to another tree" \
        || fail "a dangling link climbing past the root" "up=$(readlink "$A/etc/up" 2>&1) tob=$(readlink "$A/etc/tob" 2>&1)"
    [ ! -e "$A/x/y/z" ] && [ ! -L "$A/x/y/z" ] \
        && grep -q 'removed 1 symbolic link(s) that point outside the filesystem a' "$CL/out" \
        && pass "a link that leads out through another link is removed" \
        || fail "a link still leads out of the carved tree" "z=$(readlink -f "$A/x/y/z" 2>&1) out=$(cat "$CL/out")"
    [ "${FW_LINK_ORIG[fw_extract/a.img.extracted/bin/sh]:-}" = /bin/busybox ] \
        && pass "the original target of a rewritten link is kept for the container store search" \
        || fail "the original link target was not kept" "${FW_LINK_ORIG[fw_extract/a.img.extracted/bin/sh]:-none}"
    # No link in the tree resolves outside it afterwards.
    bad=""
    while IFS= read -r -d '' l; do
        r="$(readlink -m "$l")"
        case "$r" in "$(realpath "$A")"|"$(realpath "$A")"/*) ;; *) bad="$bad $l" ;; esac
    done < <(find "$A" -type l -print0)
    [ -z "$bad" ] && pass "every link left in the tree resolves inside it" || fail "links resolve outside the tree" "$bad"
    if command -v python3 >/dev/null 2>&1; then
        got="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import package_lists as p; print(p.resolve(sys.argv[2], "bin/sh"), p.resolve(sys.argv[2], "etc/pw"), p.resolve(sys.argv[2], "ro/pw"), p.resolve(sys.argv[2], "usr/lib/bb"))' "$ROOT_DIR/docker/lib" "$A")"
        [ "$got" = "bin/busybox etc/passwd etc/passwd bin/busybox" ] \
            && pass "package_lists.resolve follows a rewritten link inside the root" \
            || fail "package_lists.resolve did not follow a rewritten link" "$got"
        # What the file snapshot reports is the target the device sees.
        (cd "$CL" && bash "$ROOT_DIR/docker/lib/source-file-tree.sh" "$A" "$CL/t_files.json" >/dev/null 2>&1 \
            && BOMLENS_LINK_TARGETS="$CL/targets.jsonl" python3 "$ROOT_DIR/docker/lib/source-snapshot.py" \
                "$A" "$CL/t_files.json" "$CL/t_source.json" >/dev/null 2>&1)
        got="$(jq -c '[.links[] | select(.path == "bin/sh" or .path == "etc/pw" or .path == "lib" or .path == "usr/lib/bb") | [.path, .target]]' "$CL/t_source.json" 2>/dev/null)"
        [ "$got" = '[["bin/sh","/bin/busybox"],["etc/pw","/etc/passwd"],["lib","usr/lib"],["usr/lib/bb","../../../../bin/busybox"]]' ] \
            && pass "the file snapshot reports each rewritten link with its original target" \
            || fail "the file snapshot reports other link targets" "$got"
    else
        echo "  SKIP: python3 not available"
    fi
    # Moved elsewhere, as FW_KEEP_ROOTFS moves the rootfs, the links still work.
    mv "$A" "$CL/moved"
    [ "$(cat "$CL/moved/etc/pw")" = a-passwd ] && [ -e "$CL/moved/bin/sh" ] \
        && [ "$(readlink -f "$CL/moved/bin/sh")" = "$(realpath "$CL/moved/bin/busybox")" ] \
        && pass "the links still resolve inside the tree after it is moved" \
        || fail "the links broke when the tree was moved" "$(find "$CL/moved" -type l -printf '%p -> %l\n')"
    [ "$(cat "$B/etc/passwd")" = b-passwd ] && [ -z "$(find "$B" -type l)" ] \
        && pass "the other tree is untouched" || fail "the other tree changed"

    # A normal unpacked root filesystem (the folder copy): absolute busybox
    # links now lead to the tree's own busybox, relative links stay as they were
    # and nothing is removed.
    N="$CX"
    rm -rf "$CX"; mkdir -p "$N/bin" "$N/sbin" "$N/usr/lib" "$N/etc"
    : > "$N/bin/busybox"; : > "$N/usr/lib/libc.so.6"; : > "$N/etc/os-release"
    for a in ls cat; do ln -s busybox "$N/bin/$a"; done
    ln -s /bin/busybox "$N/sbin/init"
    ln -s ../usr/lib/libc.so.6 "$N/etc/libc"
    ln -s /etc/os-release "$N/usr/lib/os-release"
    FW_LINK_ORIG=()
    contain_symlinks "$N" > "$CL/out" 2>&1
    [ "$(readlink "$N/bin/ls")" = busybox ] && [ "$(readlink "$N/etc/libc")" = ../usr/lib/libc.so.6 ] \
        && [ "$(readlink -f "$N/sbin/init")" = "$(realpath "$N/bin/busybox")" ] \
        && [ "$(readlink -f "$N/usr/lib/os-release")" = "$(realpath "$N/etc/os-release")" ] \
        && [ "$(find "$N" -type l | wc -l)" = 5 ] && [ ! -s "$CL/out" ] \
        && pass "a normal tree keeps every link, relative ones unchanged, with no message" \
        || fail "a normal tree changed" "$(find "$N" -type l -printf '%p -> %l\n'; cat "$CL/out")"

    # A chain of 3000 links: each is followed with a limit of 40 links, as the
    # kernel does, so the helper does not fail and remove every link in the
    # tree. Only the links past the limit are removed.
    C="$CX/chain"; mkdir -p "$C/bin" "$C/c"
    : > "$C/bin/busybox"; : > "$C/c/end"
    ln -s /bin/busybox "$C/bin/sh"; ln -s busybox "$C/bin/ls"
    python3 -c 'import os, sys
d = sys.argv[1]
os.symlink("end", os.path.join(d, "l1"))
for k in range(2, 3001):
    os.symlink("l%d" % (k - 1), os.path.join(d, "l%d" % k))' "$C/c"
    FW_LINKS_FAILED=""
    contain_symlinks "$C" "the filesystem chain" > "$CL/out" 2>&1
    kept="$(find "$C/c" -type l | wc -l)"
    [ "$kept" = 40 ] && [ -L "$C/c/l40" ] && [ ! -L "$C/c/l41" ] && [ ! -L "$C/c/l3000" ] \
        && [ "$(readlink "$C/bin/sh")" = busybox ] && [ "$(readlink "$C/bin/ls")" = busybox ] \
        && [ -z "$FW_LINKS_FAILED" ] \
        && grep -q 'removed 2960 symbolic link(s) in the filesystem chain that take more than 40 links to follow' "$CL/out" \
        && ! grep -q 'could not be pointed inside it' "$CL/out" \
        && pass "a chain of 3000 links loses only the links past 40, and the other links stay" \
        || fail "a long chain of links changed more than its own links" "kept=$kept failed=${FW_LINKS_FAILED:-no} $(cat "$CL/out")"

    # When the helper cannot run, no link is left.
    FW_LINKS_FAILED=""
    SCRIPT_DIR="$CL/no-such-dir" contain_symlinks "$N" > "$CL/out" 2>&1
    [ -z "$(find "$N" -type l)" ] && [ "$FW_LINKS_FAILED" = 1 ] && grep -q 'could not be pointed inside it, so they are removed' "$CL/out" \
        && pass "when the link helper fails, the tree's links are removed with a warning" \
        || fail "links were left when the link helper failed" "$(find "$N" -type l; cat "$CL/out")"

    # Wiring: each image the carve pass opens gets its own containment.
    _tmo() { "$@"; }
    wire="$(lift_fn is_squashfs_image)
$(lift_fn fw_tree_paths)
$(lift_fn extract_carved_filesystems)
$(lift_fn opened_squashfs)"
    eval "$wire"
    cl_path="$PATH"
    rm -rf "$CX"; mkdir -p "$CX/fw_extract"
    SQ="$CL/sq"; mkdir -p "$SQ/bin" "$SQ/etc"
    : > "$SQ/bin/busybox"; echo carved > "$SQ/etc/passwd"
    ln -s /bin/busybox "$SQ/bin/sh"; ln -s /etc/passwd "$SQ/etc/pw"; ln -s ../../../../../secret/passwd "$SQ/etc/up"
    if command -v mksquashfs >/dev/null 2>&1 && command -v unsquashfs >/dev/null 2>&1; then
        head -c 300000 /dev/urandom > "$SQ/pad"
        mksquashfs "$SQ" "$CX/fw_extract/rootfs.img" -noappend -no-xattrs -quiet >/dev/null 2>&1
        how="unsquashfs"
    else
        # No squashfs-tools on this machine: a stand-in unsquashfs copies the tree.
        mkdir -p "$CL/bin"
        printf '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -d ] && { shift; mkdir -p "$1"; cp -a "%s/." "$1/"; }; shift; done\n' "$SQ" > "$CL/bin/unsquashfs"
        chmod +x "$CL/bin/unsquashfs"
        { printf 'hsqs'; head -c 300000 /dev/zero; } > "$CX/fw_extract/rootfs.img"
        PATH="$CL/bin:$PATH"
        how="a stand-in unsquashfs"
    fi
    # shellcheck disable=SC2034
    WORK="$CL"
    # shellcheck disable=SC2034
    CARVED_UNOPENED=""
    FW_LINK_ORIG=()
    extract_carved_filesystems > "$CL/out" 2>&1
    R="$CX/fw_extract/rootfs.img.extracted"
    [ "$(cat "$R/etc/pw" 2>/dev/null)" = carved ] \
        && [ "$(readlink -f "$R/bin/sh")" = "$(realpath "$R/bin/busybox" 2>/dev/null)" ] \
        && [ "$(readlink -m "$R/etc/up")" = "$(realpath "$R")/secret/passwd" ] \
        && [ "${FW_LINK_ORIG[fw_extract/rootfs.img.extracted/bin/sh]:-}" = /bin/busybox ] \
        && pass "a squashfs the carve pass opens ($how) has its links kept inside it" \
        || fail "the carve pass left links leading out of the opened tree ($how)" "$(cat "$CL/out"; find "$R" -type l -printf '%p -> %l\n' 2>&1)"
    chmod -R u+w "$CL" 2>/dev/null
    rm -rf "$CL"
    WORK="$cl_work"; PATH="$cl_path"
fi

# cve-bin-tool's sqlite checker downloads a version map from sqlite.org when it
# starts and, without network, stops before scanning anything. The image bakes
# the map and the scan copies it in, so a scan never needs that download.
echo
echo "== cve-bin-tool runs from the version map baked into the image =="
DOCKERFILE="$ROOT_DIR/docker/Dockerfile"
BAKE="$ROOT_DIR/docker/bake-sqlite-version-map.py"
if grep -qF 'python3 /tmp/bake-sqlite-version-map.py' "$DOCKERFILE" \
   && grep -qF 'from cve_bin_tool.checkers.sqlite import SqliteChecker' "$BAKE" \
   && grep -qF 'UPDATE latest_update_sqlite SET datestamp = ?' "$BAKE" \
   && grep -qF 'NO_REFRESH_UNTIL = 4102444800' "$BAKE"; then
    pass "the firmware image bakes the sqlite version map and holds off its refresh"
else
    fail "the Dockerfile no longer bakes the sqlite version map, or lets it refresh online"
fi
# shellcheck disable=SC2016
if grep -qF 'cp "$BUNDLED_VERSION_MAP" "$CVE_HOME/.cache/cve-bin-tool/version_map.db"' "$SCRIPT" \
   && grep -qF -- '--update=never --disable-version-check' "$SCRIPT"; then
    pass "scan-firmware.sh copies the map into the scan's cache and skips the version check"
else
    fail "scan-firmware.sh does not give cve-bin-tool the baked map, or lets it check PyPI"
fi

# The warning names why cve-bin-tool stopped. Its Rich log handler writes ERROR
# lines to stdout and the traceback to stderr; both land in one log.
echo
echo "== the no-SBOM warning names cve-bin-tool's own error =="
cause_fn="$(awk '
    /^cbt_failure_cause\(\) \{/ { inside = 1 }
    inside { print }
    inside && $0 == "}" { exit }
' "$SCRIPT")"
eval "$cause_fn"
CAUSE_DIR="$(mktemp -d)"
cat > "$CAUSE_DIR/both.log" <<'EOF'
[14:20:01] INFO     cve_bin_tool - Checkers loaded                       cli.py:812
[14:20:02] ERROR    cve_bin_tool - An error occurred while fetching https://www.sqlite.org/changes.html: NameResolutionError   util.py:306
╭───────────────────── Traceback (most recent call last) ─────────────────────╮
│ /usr/local/lib/python3.12/site-packages/cve_bin_tool/checkers/sqlite.py:34   │
│ ❱  34 │   lines = response.splitlines()                                      │
╰──────────────────────────────────────────────────────────────────────────────╯
AttributeError: 'NoneType' object has no attribute 'splitlines'

EOF
got="$(cbt_failure_cause "$CAUSE_DIR/both.log")"
[ "$got" = "ERROR cve_bin_tool - An error occurred while fetching https://www.sqlite.org/changes.html: NameResolutionError" ] \
    && pass "the last ERROR line is named, without its time and source line" \
    || fail "the ERROR line was not picked or not cleaned" "got: $got"
sed '/ERROR/d' "$CAUSE_DIR/both.log" > "$CAUSE_DIR/trace.log"
got="$(cbt_failure_cause "$CAUSE_DIR/trace.log")"
[ "$got" = "AttributeError: 'NoneType' object has no attribute 'splitlines'" ] \
    && pass "with no ERROR line, the exception the traceback ends with is named" \
    || fail "the traceback's last line was not picked" "got: $got"
printf '╭──────╮\n│ x │\n╰──────╯\n' > "$CAUSE_DIR/box.log"
got="$(cbt_failure_cause "$CAUSE_DIR/box.log")"
[ "$got" = "x" ] \
    && pass "a line of box-drawing characters alone is skipped" \
    || fail "box-drawing characters were left in the cause" "got: $got"
: > "$CAUSE_DIR/empty.log"
[ -z "$(cbt_failure_cause "$CAUSE_DIR/empty.log")" ] && [ -z "$(cbt_failure_cause "$CAUSE_DIR/missing.log")" ] \
    && pass "an empty or missing log gives no cause" \
    || fail "an empty or missing log gave a cause"
rm -rf "$CAUSE_DIR"

echo "== a self-built C library states its release in its name and its banner =="

if command -v python3 >/dev/null 2>&1; then
    LIBC_TREE="$(mktemp -d)"
    mkdir -p "$LIBC_TREE/name" "$LIBC_TREE/banner" "$LIBC_TREE/other" \
             "$LIBC_TREE/p1_extract/lib" "$LIBC_TREE/p2_extract/lib"
    printf '\177ELF\0GNU C Library\0' > "$LIBC_TREE/name/libc-2.31.so"
    printf '\177ELF\0GNU C Library (GNU libc) stable release version 2.27.\0' > "$LIBC_TREE/banner/libc.so.6"
    printf '\177ELF\0nothing\0' > "$LIBC_TREE/other/libc.so.6"
    printf '\177ELF\0musl libc (x86_64)\0Version 1.2.4\0' > "$LIBC_TREE/other/libc-1.2.so"
    printf '\177ELF\0uClibc\0' > "$LIBC_TREE/other/libuClibc-1.0.1.so"
    printf '\177ELF\0GNU C Library stable release version 2.17.\0' > "$LIBC_TREE/p1_extract/lib/libc.so.6"
    printf '\177ELF\0GNU C Library stable release version 2.19.\0' > "$LIBC_TREE/p2_extract/lib/libc.so.6"
    libc_out="$(python3 "$ROOT_DIR/docker/lib/identify-version-strings.py" "$LIBC_TREE" 2>/dev/null)"
    if printf '%s' "$libc_out" | jq -e '
          [.[] | select(.name == "glibc") | .version] | sort == ["2.17", "2.19", "2.27", "2.31"]' >/dev/null; then
        pass "glibc is read from a GNU library's name or banner, in every partition"
    else
        fail "glibc releases are wrong" "$libc_out"
    fi
    printf '%s' "$libc_out" | jq -e 'all(.[] | select(.name == "glibc");
          .cpe == ("cpe:2.3:a:gnu:glibc:" + .version + ":*:*:*:*:*:*:*"))' >/dev/null \
        && pass "each glibc release carries its CPE" || fail "a glibc CPE is wrong" "$libc_out"
    rm -rf "$LIBC_TREE"
fi

echo "== a tool version is replaced by the release the image states =="

if command -v python3 >/dev/null 2>&1; then
    REL_TREE="$(mktemp -d)"
    mkdir -p "$REL_TREE/usr/bin"
    printf "#!/bin/sh\nversion='5.7.99'\n" > "$REL_TREE/usr/bin/mysql_config"
    jq -n '[{name:"mysql",version:"14.14",type:"application",purl:"pkg:generic/mysql@14.14",
             cpe:"cpe:2.3:a:oracle:mysql:14.14:*:*:*:*:*:*:*",
             properties:[{name:"syft:location:0:path",value:"/usr/bin/mysql"}]},
            {name:"other",version:"14.14",cpe:"cpe:/a:x:other:14.14"}]' > "$REL_TREE/comps.json"
    python3 "$ROOT_DIR/docker/lib/refine-firmware-identity.py" release "$REL_TREE" "$REL_TREE/comps.json"
    if jq -e '.[0] | .version == "5.7.99" and .purl == "pkg:generic/mysql@5.7.99"
               and .cpe == "cpe:2.3:a:oracle:mysql:5.7.99:*:*:*:*:*:*:*"
               and any(.properties[]; .name == "bomlens:toolVersion" and .value == "14.14")' \
        "$REL_TREE/comps.json" >/dev/null; then
        pass "version, cpe and purl take the release"
    else
        fail "the release was not applied" "$(cat "$REL_TREE/comps.json")"
    fi
    jq -e '.[1].version == "14.14"' "$REL_TREE/comps.json" >/dev/null \
        && pass "a product with no entry is left alone" \
        || fail "an unlisted product was changed"
    mkdir -p "$REL_TREE/usr/include/mysql"
    printf '#define MYSQL_SERVER_VERSION "8.0.1"\n' > "$REL_TREE/usr/include/mysql/mysql_version.h"
    rel_run() {
        jq -n --arg p "$1" '[{name:"mysql",version:"14.14",evidence:{occurrences:[{location:$p}]}}]' > "$REL_TREE/comps.json"
        python3 "$ROOT_DIR/docker/lib/refine-firmware-identity.py" release "$REL_TREE" "$REL_TREE/comps.json"
        jq -r '.[0].version' "$REL_TREE/comps.json"
    }
    [ "$(rel_run usr/bin/mysql)" = "14.14" ] \
        && pass "sources that disagree change nothing" \
        || fail "a release was picked from disagreeing sources" "$(cat "$REL_TREE/comps.json")"
    rm "$REL_TREE/usr/include/mysql/mysql_version.h"
    [ "$(rel_run opt/other/bin/mysql)" = "14.14" ] \
        && pass "a program of another installation keeps its version" \
        || fail "a release crossed installations" "$(cat "$REL_TREE/comps.json")"
    for other in "10.6.1-MariaDB" "5.7.42-46"; do
        printf "version='%s'\n" "$other" > "$REL_TREE/usr/bin/mysql_config"
        [ "$(rel_run usr/bin/mysql)" = "14.14" ] \
            && pass "a $other source changes nothing" \
            || fail "another distribution's release was applied" "$other"
    done
    rm -rf "$REL_TREE"
fi

echo "== a module built for another kernel is listed but not matched =="

if command -v python3 >/dev/null 2>&1; then
    KM_TREE="$(mktemp -d)"
    mkdir -p "$KM_TREE/lib/modules/5.4.1" "$KM_TREE/usr/lib/extra"
    printf '\0vermagic=5.4.1 SMP\0' > "$KM_TREE/lib/modules/5.4.1/a.ko"
    printf '\0vermagic=3.2.9 SMP\0' > "$KM_TREE/usr/lib/extra/old.ko"
    km_run() { python3 "$ROOT_DIR/docker/lib/identify-kernel-version.py" "$KM_TREE" "$KM_TREE" 2>/dev/null; }
    km_out="$(km_run)"
    printf '%s' "$km_out" | jq -e 'length == 2 and all(.[]; has("cpe"))' >/dev/null \
        && pass "a modules directory alone excludes nothing" \
        || fail "a release was excluded with no kernel image" "$km_out"
    printf '%s' "$km_out" | jq -e 'all(.[]; any(.properties[];
          .name == "bomlens:kernelInferredFrom" and .value == "module"))' >/dev/null \
        && pass "a release only modules name is marked as inferred from them" \
        || fail "the module-inferred mark is missing" "$km_out"
    printf '\0Linux version 5.4.1 (a@b) (gcc 12) #1 Mon\0' > "$KM_TREE/vmlinux"
    km_out="$(km_run)"
    printf '%s' "$km_out" | jq -e 'any(.[]; .version == "5.4.1" and has("cpe"))
          and any(.[]; .version == "3.2.9" and (has("cpe") | not)
              and any(.properties[]; .name == "bomlens:kernelMatch"))' >/dev/null \
        && pass "the banner's release keeps its CPE; a module of another has none" \
        || fail "the leftover module's release still carries a CPE" "$km_out"
    printf '\0Linux version 6.1.2 (a@b) (gcc 12) #1 Mon\0' > "$KM_TREE/vmlinux"
    rm "$KM_TREE/usr/lib/extra/old.ko"
    km_out="$(km_run)"
    printf '%s' "$km_out" | jq -e '([.[].version] | sort) == ["5.4.1", "6.1.2"] and all(.[]; has("cpe"))' >/dev/null \
        && pass "a banner no module matches is kept beside the modules' release" \
        || fail "the banner or the module release was dropped" "$km_out"
    printf '%s' "$km_out" | jq -e 'any(.[]; .version == "6.1.2"
          and (any(.properties[]; .name == "bomlens:kernelInferredFrom") | not))' >/dev/null \
        && pass "the image's release is not marked as inferred" || fail "a banner release was marked" "$km_out"
    km_out="$(FW_KERNEL_MAX_VERSIONS=1 km_run)"
    printf '%s' "$km_out" | jq -e '[.[].version] == ["6.1.2"]' >/dev/null \
        && pass "the version cap counts banner and module releases together" \
        || fail "the cap was applied per group" "$km_out"
    mkdir -p "$KM_TREE/lib/modules/4.9.1"
    for m in b c; do printf '\0vermagic=5.4.1 SMP\0' > "$KM_TREE/lib/modules/5.4.1/$m.ko"; done
    for m in a b c; do printf '\0vermagic=4.9.1 SMP\0' > "$KM_TREE/lib/modules/4.9.1/$m.ko"; done
    printf '\0vermagic=6.1.2 SMP\0' > "$KM_TREE/usr/lib/extra/new.ko"
    km_out="$(km_run)"
    printf '%s' "$km_out" | jq -e 'length == 2 and .[0].version == "6.1.2"' >/dev/null \
        && pass "releases with more modules do not push out the image's release" \
        || fail "the image's release was dropped by the default cap" "$km_out"
    km_out="$(FW_KERNEL_MAX_VERSIONS=1 km_run)"
    printf '%s' "$km_out" | jq -e '[.[].version] == ["6.1.2"]' >/dev/null \
        && pass "a cap of one keeps the image's release" \
        || fail "the image's release was dropped by a cap of one" "$km_out"
    # A boot log quoted in a document or a configuration archive has the banner's
    # shape but names no compiler: it is not a kernel image.
    printf 'hdr\0\0Linux version 1.0.9 (quinlan@phaze) #1 Sat May 14 01:51:54 EDT 1994\n' > "$KM_TREE/gzip.uncompressed"
    km_out="$(km_run)"
    printf '%s' "$km_out" | jq -e '[.[].version] | index("1.0.9") == null' >/dev/null \
        && pass "a banner that names no compiler is not taken for a kernel" \
        || fail "a quoted banner was reported as a kernel" "$km_out"
    rm "$KM_TREE/gzip.uncompressed"
    rm -rf "$KM_TREE/lib/modules"
    mkdir -p "$KM_TREE/outside/5.4.1" "$KM_TREE/root/lib"
    ln -s ../../outside "$KM_TREE/root/lib/modules"
    km_dirs="$(python3 -c 'import importlib.util,sys
s=importlib.util.spec_from_file_location("k",sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
print(len(m.module_dir_versions(sys.argv[2])))' "$ROOT_DIR/docker/lib/identify-kernel-version.py" "$KM_TREE/root")"
    [ "$km_dirs" = "0" ] && pass "a linked modules directory is not read" \
        || fail "the modules directory lookup followed a link" "$km_dirs"
    printf '\0vermagic=5.4.1 SMP\0' > "$KM_TREE/usr/lib/extra/a.ko"
    # The other pass's CPE for the same release goes in the merge.
    km_merged="$(jq -n --slurpfile a <(echo '[]') \
        --slurpfile b <(echo '[{"name":"linux_kernel","version":"3.2.9","type":"library","cpe":"cpe:/a:linux:linux_kernel:3.2.9"}]') \
        --slurpfile c <(echo '[]') \
        --slurpfile d <(echo '[{"name":"linux_kernel","version":"3.2.9","type":"library","properties":[{"name":"bomlens:kernelMatch","value":"other-build"}]}]') \
        --slurpfile e <(echo '[]') --slurpfile f <(echo '[]') --slurpfile g <(echo '[]') "$merge_filter")"
    printf '%s' "$km_merged" | jq -e 'length == 1 and (.[0] | has("cpe") | not)' >/dev/null \
        && pass "the merged record of another build carries no CPE" \
        || fail "the merge put a CPE back" "$km_merged"
    rm -rf "$KM_TREE"
fi

echo "== a name/version string with no file of the product is low confidence =="

if command -v python3 >/dev/null 2>&1; then
    LC_TREE="$(mktemp -d)"
    mkdir -p "$LC_TREE/usr/sbin"
    : > "$LC_TREE/usr/sbin/webd"
    sig='[{"name":"php","version":"5.0.0","cpe":"cpe:/a:php:php:5.0.0"}]'
    printf '%s' "$sig" > "$LC_TREE/c.json"
    python3 "$ROOT_DIR/docker/lib/refine-firmware-identity.py" confidence "$LC_TREE" "$LC_TREE/c.json" 2>/dev/null
    jq -e '.[0] | (has("cpe") | not) and .evidence.identity[0].confidence < 0.5
           and any(.properties[]; .name == "bomlens:confidence" and .value == "low")
           and any(.properties[]; .name == "bomlens:suppressedCpe")' "$LC_TREE/c.json" >/dev/null \
        && pass "the component is marked low confidence and keeps no CPE" \
        || fail "the header string still carries a CPE" "$(cat "$LC_TREE/c.json")"
    printf '%s' "$sig" > "$LC_TREE/c.json"
    FW_LOW_CONFIDENCE_CVE=true python3 "$ROOT_DIR/docker/lib/refine-firmware-identity.py" \
        confidence "$LC_TREE" "$LC_TREE/c.json" 2>/dev/null
    jq -e '.[0] | has("cpe")' "$LC_TREE/c.json" >/dev/null \
        && pass "FW_LOW_CONFIDENCE_CVE=true keeps the CPE" \
        || fail "the opt-in did not keep the CPE"
    : > "$LC_TREE/usr/sbin/php-cgi"
    printf '%s' "$sig" > "$LC_TREE/c.json"
    python3 "$ROOT_DIR/docker/lib/refine-firmware-identity.py" confidence "$LC_TREE" "$LC_TREE/c.json"
    jq -e '.[0] | has("cpe") and (has("evidence") | not)' "$LC_TREE/c.json" >/dev/null \
        && pass "a file of the product leaves the component as it was" \
        || fail "a corroborated component was marked" "$(cat "$LC_TREE/c.json")"
    rm -rf "$LC_TREE"
fi

echo "== runtimes and vendored packages are read from their own files =="

if command -v python3 >/dev/null 2>&1; then
    RT_TREE="$(mktemp -d)"
    mkdir -p "$RT_TREE/usr/lib/python3.9/site-packages/tool/_vendor" "$RT_TREE/usr/include/python3.9" \
             "$RT_TREE/usr/include/node" "$RT_TREE/usr/lib/perl5/5.30.1" "$RT_TREE/opt/jre/lib"
    : > "$RT_TREE/usr/lib/python3.9/os.py"
    printf '#define PY_VERSION "3.9.7"\n' > "$RT_TREE/usr/include/python3.9/patchlevel.h"
    printf '#define NODE_MAJOR_VERSION 18\n#define NODE_MINOR_VERSION 2\n#define NODE_PATCH_VERSION 0\n' \
        > "$RT_TREE/usr/include/node/node_version.h"
    : > "$RT_TREE/usr/lib/perl5/5.30.1/strict.pm"
    printf 'JAVA_VERSION="11.0.9"\n' > "$RT_TREE/opt/jre/release"
    printf '# comment\nsix==1.15.0\n    msgpack==1.0.0\n' \
        > "$RT_TREE/usr/lib/python3.9/site-packages/tool/_vendor/vendor.txt"
    python3 - "$RT_TREE/usr/lib/wheel-1.0-py3-none-any.whl" <<'WHEEL'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("wheel/_vendor/vendor.txt", "packaging==20.4\n")
WHEEL
    printf '%s' '[{"name":"python","version":"3.9.1","cpe":"cpe:/a:python:python:3.9.1",
        "evidence":{"occurrences":[{"location":"usr/bin/python3.9"}]}}]' > "$RT_TREE/bin.json"
    printf '%s' '[{"name":"node","version":"18.2.0","purl":"pkg:generic/node@18.2.0"}]' > "$RT_TREE/pkg.json"
    rt_out="$(python3 "$ROOT_DIR/docker/lib/identify-embedded-runtimes.py" \
              "$RT_TREE" "$RT_TREE/pkg.json" "$RT_TREE/bin.json" 2>/dev/null)"
    if printf '%s' "$rt_out" | jq -e '
          ([.[] | select(.name == "python" or .name == "perl" or .name == "openjdk") | .name + " " + .version] | sort)
            == ["openjdk 11.0.9", "perl 5.30.1", "python 3.9.7"]' >/dev/null; then
        pass "Python, Perl and Java releases come from their version files"
    else
        fail "a runtime was not read" "$rt_out"
    fi
    rt_merged="$(jq -n --slurpfile a "$RT_TREE/pkg.json" --slurpfile b <(echo '[]') \
        --slurpfile c <(echo '[]') --slurpfile d <(printf '%s' "$rt_out") \
        --slurpfile e <(echo '[]') --slurpfile f <(echo '[]') --slurpfile g <(echo '[]') "$merge_filter")"
    printf '%s' "$rt_merged" | jq -e '[.[] | select(.name == "node")] | length == 1' >/dev/null \
        && pass "a runtime the package pass already versioned is listed once" \
        || fail "node was reported twice" "$rt_merged"
    jq -e 'length == 0' "$RT_TREE/bin.json" >/dev/null \
        && pass "a signature's other patch level gives way to the version file" \
        || fail "the signature record stayed" "$(cat "$RT_TREE/bin.json")"
    if printf '%s' "$rt_out" | jq -e '
          [.[] | .purl // empty] | sort == ["pkg:pypi/msgpack@1.0.0", "pkg:pypi/packaging@20.4", "pkg:pypi/six@1.15.0"]' >/dev/null; then
        pass "vendored packages are read from a directory and from inside a wheel"
    else
        fail "the vendor lists were not read" "$rt_out"
    fi
    rm -rf "$RT_TREE"
fi

echo "== version files are read inside the tree, per installation, with limits =="

if command -v python3 >/dev/null 2>&1; then
    EV_TREE="$(mktemp -d)"; EV_OUT="$(mktemp -d)"
    ev_run() { python3 "$ROOT_DIR/docker/lib/identify-embedded-runtimes.py" "$EV_TREE" "$@" 2>"$EV_OUT/err"; }
    mkdir -p "$EV_TREE/usr/lib/python3.9" "$EV_TREE/usr/include" "$EV_OUT/python3.9" "$EV_TREE/usr/include/php/main"
    : > "$EV_TREE/usr/lib/python3.9/os.py"
    printf '#define PY_VERSION "3.9.7"\n' > "$EV_OUT/python3.9/patchlevel.h"
    ln -s "$EV_OUT/python3.9" "$EV_TREE/usr/include/python3.9"
    mkfifo "$EV_TREE/usr/include/php/main/php_version.h"
    ev_out="$(ev_run)"
    [ "$ev_out" = "[]" ] && pass "a linked include directory and a named pipe are not read" \
        || fail "a file outside the tree or a pipe was read" "$ev_out"

    rm "$EV_TREE/usr/include/python3.9" "$EV_TREE/usr/include/php/main/php_version.h"
    cp -R "$EV_OUT/python3.9" "$EV_TREE/usr/include/python3.9"
    printf '%s' '[{"name":"python","version":"3.9.18","purl":"pkg:generic/python@3.9.18",
        "properties":[{"name":"syft:location:0:path","value":"/opt/py/bin/python3.9"}]},
      {"name":"python","version":"3.9.2","cpe":"cpe:/a:python:python:3.9.2"}]' > "$EV_OUT/known.json"
    ev_out="$(ev_run "$EV_OUT/known.json")"
    { printf '%s' "$ev_out" | jq -e 'any(.[]; .version == "3.9.7")' >/dev/null \
        && jq -e 'length == 2' "$EV_OUT/known.json" >/dev/null; } \
        && pass "another installation's records and the version file both stay" \
        || fail "a record of another installation was dropped" "$ev_out $(cat "$EV_OUT/known.json")"
    jq '[.[0] | .properties[0].value = "/usr/bin/python3.9"]' "$EV_OUT/known.json" > "$EV_OUT/same.json"
    ev_out="$(ev_run "$EV_OUT/same.json")"
    printf '%s' "$ev_out" | jq -e 'length == 0' >/dev/null \
        && pass "a package record of the same installation wins over the version file" \
        || fail "one installation was reported twice" "$ev_out"

    rm -rf "${EV_TREE:?}/usr"
    mkdir -p "$EV_TREE/p1_extract/usr/include/php/main" "$EV_TREE/p2_extract/usr/include/php/main"
    printf '#define PHP_VERSION "8.1.1"\n' > "$EV_TREE/p1_extract/usr/include/php/main/php_version.h"
    printf '#define PHP_VERSION "8.2.2"\n' > "$EV_TREE/p2_extract/usr/include/php/main/php_version.h"
    ev_out="$(ev_run)"
    printf '%s' "$ev_out" | jq -e '[.[].version] | sort == ["8.1.1", "8.2.2"]' >/dev/null \
        && pass "the same inner path in two partitions is read twice" \
        || fail "a second partition's version file was skipped" "$ev_out"

    rm -rf "${EV_TREE:?}"/*
    python3 - "$EV_TREE" <<'WHEELS'
import sys, zipfile
root = sys.argv[1]
with zipfile.ZipFile(f"{root}/old-1.0-py2-none-any.whl", "w") as z:
    z.writestr("old/_vendor/__init__.py", "")
    z.writestr("old/_vendor/six.py", "__version__ = '1.10.0'\n")
    z.writestr("old/_vendor/requests/__init__.py", "from .__version__ import __version__\n")
    z.writestr("old/_vendor/requests/__version__.py", "__version__ = '2.11.1'\n")
    z.writestr("old/_vendor/mystery/__init__.py", "import os\n")
    z.writestr("old/_vendor/appdirs-1.4.0.dist-info/METADATA", "Name: appdirs\nVersion: 1.4.0\n")
with zipfile.ZipFile(f"{root}/many-1.0-py3-none-any.whl", "w") as z:
    z.writestr("many/_vendor/vendor.txt", "toomany==1.0\n")
    for i in range(10001):
        z.writestr(f"many/{i}", "")
with zipfile.ZipFile(f"{root}/bad-1.0-py3-none-any.whl", "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("bad/_vendor/vendor.txt", "broken==1.0\n" * 200)
data = bytearray(open(f"{root}/bad-1.0-py3-none-any.whl", "rb").read())
start = 30 + len("bad/_vendor/vendor.txt")
data[start:start + 8] = b"\xff" * 8
open(f"{root}/bad-1.0-py3-none-any.whl", "wb").write(data)
WHEELS
    ev_out="$(ev_run)"
    printf '%s' "$ev_out" | jq -e '[.[].purl] | sort ==
        ["pkg:pypi/appdirs@1.4.0", "pkg:pypi/requests@2.11.1", "pkg:pypi/six@1.10.0"]' >/dev/null \
        && pass "a wheel with no list is read from constants and dist-info" \
        || fail "vendored versions were not read" "$ev_out"
    grep -q 'mystery' "$EV_OUT/err" && pass "a package with no readable version is named in a warning" \
        || fail "no warning for an unversioned package" "$(cat "$EV_OUT/err")"
    grep -q 'many-1.0.*too many entries' "$EV_OUT/err" && grep -q 'bad-1.0.*skipped' "$EV_OUT/err" \
        && pass "an oversized and a damaged wheel are skipped with a warning" \
        || fail "a wheel limit or damage went unreported" "$(cat "$EV_OUT/err")"
    rm -rf "$EV_TREE" "$EV_OUT"
fi

echo "== only a lone name/version string is low confidence =="

if command -v python3 >/dev/null 2>&1; then
    PH_TREE="$(mktemp -d)"
    mkdir -p "$PH_TREE/usr/sbin"
    ph_run() {
        printf '%s' '[{"name":"php","version":"8.2.0","cpe":"cpe:/a:php:php:8.2.0"}]' > "$PH_TREE/c.json"
        python3 "$ROOT_DIR/docker/lib/refine-firmware-identity.py" confidence "$PH_TREE" "$PH_TREE/c.json" 2>/dev/null
        jq -r '.[0] | has("cpe")' "$PH_TREE/c.json"
    }
    for bin in php-fpm8.2 php-cgi8.2 php8.2; do
        : > "$PH_TREE/usr/sbin/$bin"
        [ "$(ph_run)" = "true" ] && pass "$bin keeps the component matched" || fail "$bin was not recognised"
        rm "$PH_TREE/usr/sbin/$bin"
    done
    printf '\177ELF\0X-Powered-By: PHP/8.2.0\0Zend Engine\0' > "$PH_TREE/usr/sbin/webd"
    [ "$(ph_run)" = "true" ] && pass "a program carrying the interpreter's own strings keeps it" \
        || fail "a built-in interpreter was marked low confidence"
    for kind in 'PHP Warning:  %s' 'PHP Version %s' '/etc/php.ini' 'PHP_VERSION'; do
        printf '\177ELF\0X-Powered-By: PHP/8.2.0\0%s\0' "$kind" > "$PH_TREE/usr/sbin/webd"
        [ "$(ph_run)" = "true" ] && pass "a second kind of evidence ($kind) keeps it" \
            || fail "two kinds of evidence were taken as one string" "$kind"
    done
    printf '\177ELF\0X-Powered-By: PHP/8.2.0\0GET /a.php?PHP_AUTH_USER=%%s\0HACK_PHP_LOG_FORMAT\0' \
        > "$PH_TREE/usr/sbin/webd"
    [ "$(ph_run)" = "false" ] && pass "a header string beside mentions of PHP URLs is low confidence" \
        || fail "a lone header string kept its CPE"
    mkdir -p "$PH_TREE/usr/include/php/main"
    printf '#define PHP_VERSION "8.2.0"\n' > "$PH_TREE/usr/include/php/main/php_version.h"
    printf '%s' '[{"name":"php","version":"8.2.0","type":"library","cpe":"cpe:/a:php:php:8.2.0"}]' > "$PH_TREE/b.json"
    ph_hdr="$(python3 "$ROOT_DIR/docker/lib/identify-embedded-runtimes.py" "$PH_TREE" "$PH_TREE/b.json" 2>/dev/null)"
    jq -n --slurpfile a <(echo '[]') --slurpfile b "$PH_TREE/b.json" \
        --slurpfile c <(echo '[]') --slurpfile d <(printf '%s' "$ph_hdr") \
        --slurpfile e <(echo '[]') --slurpfile f <(echo '[]') --slurpfile g <(echo '[]') "$merge_filter" > "$PH_TREE/c.json"
    python3 "$ROOT_DIR/docker/lib/refine-firmware-identity.py" confidence "$PH_TREE" "$PH_TREE/c.json" 2>/dev/null
    jq -e 'length == 1 and (.[0] | has("cpe"))' "$PH_TREE/c.json" >/dev/null \
        && pass "a header file of the same version keeps the component matched" \
        || fail "header evidence was lost" "$(cat "$PH_TREE/c.json")"
    rm -rf "$PH_TREE"
fi

echo "== installations are compared one by one, and wheels stay within a budget =="

if command -v python3 >/dev/null 2>&1; then
    IN_TREE="$(mktemp -d)"; IN_OUT="$(mktemp -d)"
    for home in usr opt; do
        mkdir -p "$IN_TREE/$home/lib/python3.9" "$IN_TREE/$home/include/python3.9"
        : > "$IN_TREE/$home/lib/python3.9/os.py"
        printf '#define PY_VERSION "3.9.7"\n' > "$IN_TREE/$home/include/python3.9/patchlevel.h"
    done
    printf '%s' '[{"name":"python","version":"3.9.18","purl":"pkg:generic/python@3.9.18",
        "properties":[{"name":"syft:location:0:path","value":"/usr/bin/python3.9"}]}]' > "$IN_OUT/k.json"
    in_out="$(python3 "$ROOT_DIR/docker/lib/identify-embedded-runtimes.py" "$IN_TREE" "$IN_OUT/k.json" 2>/dev/null)"
    printf '%s' "$in_out" | jq -e 'length == 1 and .[0].version == "3.9.7"
          and [.[0].evidence.occurrences[].location] == ["opt/include/python3.9/patchlevel.h"]' >/dev/null \
        && pass "another installation's same release survives a package in this one" \
        || fail "the second installation was dropped" "$in_out"

    python3 - "$ROOT_DIR/docker/lib/identify-embedded-runtimes.py" "$IN_OUT" <<'BUDGET' > "$IN_OUT/result" 2>"$IN_OUT/err"
import importlib.util, os, sys, zipfile
spec = importlib.util.spec_from_file_location("r", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
root = sys.argv[2]
with zipfile.ZipFile(f"{root}/a.whl", "w") as z:
    z.writestr("a/_vendor/vendor.txt", "one==1.0\n")
with zipfile.ZipFile(f"{root}/z.whl", "w") as z:
    z.comment = b"x"
    z.writestr("z/_vendor/vendor.txt", "two==1.0\n")
    for i in range(10001):
        z.writestr(f"z/{i}", "")
opened = []
real = zipfile.ZipFile.open
zipfile.ZipFile.open = lambda self, *a, **k: opened.append(a) or real(self, *a, **k)
found, budget = {}, [m.MAX_ALL_WHEELS_READ]
m.wheel_vendor(root, "a.whl", f"{root}/a.whl", found, budget)
print("spent", len(opened), len(found))
init = zipfile.ZipFile.__init__
loaded = []
zipfile.ZipFile.__init__ = lambda self, *a, **k: loaded.append(1) or init(self, *a, **k)
m.wheel_vendor(root, "z.whl", f"{root}/z.whl", found, [0])
print("large", len(loaded), len(found))
BUDGET
    grep -qx 'spent 0 0' "$IN_OUT/result" \
        && pass "with the budget spent, no further entry is read" \
        || fail "an entry was read past the budget" "$(cat "$IN_OUT/result" "$IN_OUT/err")"
    grep -qx 'large 0 0' "$IN_OUT/result" \
        && pass "an oversized directory is refused before it is loaded" \
        || fail "the central directory was loaded" "$(cat "$IN_OUT/result" "$IN_OUT/err")"
    rm -rf "${IN_TREE:?}" "${IN_OUT:?}"
fi

# --------------------------------------------------------------------------
# Binary identification runs cve-bin-tool's signature checkers only, through
# cve-bin-tool-checkers.py. The fake package in fixtures/fake-cve-bin-tool has
# the shape the script patches: a parser table picked by a name in the path, a
# Python parser that runs pip, and checkers that read version strings.
echo "== binary identification: signature checkers only =="
CBT_FAKE="$FIX/fake-cve-bin-tool"
CBT_PY="$ROOT_DIR/docker/lib/cve-bin-tool-checkers.py"
SETTLE_PY="$ROOT_DIR/docker/lib/settle-binary-findings.py"
CBT_T="$(mktemp -d)"
mkdir -p "$CBT_T/bin" "$CBT_T/req/app"
printf '#!/bin/sh\necho "$@" >> "%s/pip-called"\n' "$CBT_T" > "$CBT_T/bin/pip3"
chmod +x "$CBT_T/bin/pip3"
printf 'flask==1.0\n' > "$CBT_T/req/app/requirements.txt"
printf 'FAKEVER zlib 1.2.3\n' > "$CBT_T/req/app/libklibc.so"
cbt_run() { # <root> <record> <sbom> [env...]
    local root="$1" rec="$2" sbom="$3"; shift 3
    env PATH="$CBT_T/bin:$PATH" PYTHONPATH="$CBT_FAKE" "$@" \
        python3 "$CBT_PY" --root "$root" --record "$rec" -- --sbom-output "$sbom" "$root"
}
cbt_run "$CBT_T/req" "$CBT_T/req.json" "$CBT_T/req.cdx.json" >/dev/null 2>"$CBT_T/req.err"; rc=$?
if [ "$rc" = 0 ] && [ ! -e "$CBT_T/pip-called" ]; then
    pass "a requirements.txt in the tree is not handed to pip"
else
    fail "pip3 was called for a file of the tree" "rc=$rc $(cat "$CBT_T/pip-called" "$CBT_T/req.err" 2>/dev/null)"
fi
jq -e '.findings == [{"vendor":"vendor","product":"zlib","version":"1.2.3","file":"/app/libklibc.so","member":null}] and .last_file == null' \
    "$CBT_T/req.json" >/dev/null 2>&1 \
    && pass "each finding is recorded with the file it was read from, as a path inside the tree" \
    || fail "the record does not name the scanned file" "$(cat "$CBT_T/req.json" 2>/dev/null)"
# The same tree through the unpatched fake does call pip, so the check above
# has something to catch.
rm -f "$CBT_T/pip-called"
env PATH="$CBT_T/bin:$PATH" PYTHONPATH="$CBT_FAKE" python3 -c \
    'import sys; sys.argv = ["cve-bin-tool", "--sbom-output", "/dev/null", sys.argv[1]]; from cve_bin_tool.cli import main; main()' \
    "$CBT_T/req" >/dev/null 2>&1
[ -s "$CBT_T/pip-called" ] \
    && pass "the fake runs pip without the patch (the check above can fail)" \
    || fail "the fake cve-bin-tool no longer runs pip, so the check above proves nothing"

mkdir -p "$CBT_T/raise/usr/lib"
printf 'FAKEVER openssl 3.0.1 FAKE-RAISE \377\n' > "$CBT_T/raise/usr/lib/libbad.so"
printf 'FAKEVER zlib 1.3.1\n' > "$CBT_T/raise/usr/lib/libz.so.1"
cbt_run "$CBT_T/raise" "$CBT_T/raise.json" "$CBT_T/raise.cdx.json" >/dev/null 2>&1; rc=$?
if [ "$rc" = 0 ] && jq -e '(.skipped | length) == 1 and (.skipped[0].file == "/usr/lib/libbad.so")
        and (.skipped[0].error | startswith("UnicodeDecodeError"))
        and ([.findings[].product] == ["zlib"]) and .last_file == null' "$CBT_T/raise.json" >/dev/null 2>&1 \
   && jq -e 'any(.components[]; .name == "zlib")' "$CBT_T/raise.cdx.json" >/dev/null 2>&1; then
    pass "a file a checker fails on is skipped, named in the record, and the other files are read"
else
    fail "a checker that raised stopped the run or went unrecorded" "rc=$rc $(cat "$CBT_T/raise.json" 2>/dev/null)"
fi

rm -f "$CBT_T/pip-called" "$CBT_T/moved.json"
cbt_run "$CBT_T/req" "$CBT_T/moved.json" "$CBT_T/moved.cdx.json" FAKE_CBT_MOVED=valid_files >/dev/null 2>"$CBT_T/moved.err"; rc=$?
if [ "$rc" = 3 ] && grep -q '^ERROR cve-bin-tool does not have .*valid_files' "$CBT_T/moved.err" \
   && [ ! -e "$CBT_T/moved.json" ] && [ ! -e "$CBT_T/moved.cdx.json" ] && [ ! -e "$CBT_T/pip-called" ]; then
    pass "a cve-bin-tool without the parser table stops with an error and runs nothing"
else
    fail "a missing patch point did not stop the run" "rc=$rc $(cat "$CBT_T/moved.err" 2>/dev/null)"
fi
env PYTHONPATH="$CBT_FAKE" FAKE_CBT_MOVED=valid_files python3 "$CBT_PY" --self-check >/dev/null 2>&1; rc_moved=$?
env PYTHONPATH="$CBT_FAKE" python3 "$CBT_PY" --self-check >/dev/null 2>&1; rc_ok=$?
[ "$rc_moved" = 3 ] && [ "$rc_ok" = 0 ] \
    && pass "the self-check passes on the expected shape and fails on a moved one" \
    || fail "the self-check does not tell the two apart" "moved=$rc_moved ok=$rc_ok"
for how in changed missing; do
    rc=0; env PYTHONPATH="$CBT_FAKE" FAKE_CBT_CHECKERS="$how" python3 "$CBT_PY" --self-check >/dev/null 2>"$CBT_T/self-$how.err" || rc=$?
    [ "$rc" = 3 ] && grep -q "^ERROR cve-bin-tool's .* checker patterns are not the ones compiler_marks.py copies" "$CBT_T/self-$how.err" \
        && pass "the self-check fails the image build on a $how gcc or binutils checker" \
        || fail "the self-check passed a $how checker" "rc=$rc $(cat "$CBT_T/self-$how.err")"
done
# Another cve-bin-tool release is not run: the self-check in the image build
# then fails on every bump until the wrapper is read again.
rm -f "$CBT_T/pip-called" "$CBT_T/other.json"
cbt_run "$CBT_T/req" "$CBT_T/other.json" "$CBT_T/other.cdx.json" FAKE_CBT_VERSION=3.5 >/dev/null 2>"$CBT_T/other.err"; rc=$?
env PYTHONPATH="$CBT_FAKE" FAKE_CBT_VERSION=3.5 python3 "$CBT_PY" --self-check >/dev/null 2>&1; rc_self=$?
if [ "$rc" = 3 ] && [ "$rc_self" = 3 ] && grep -q '^ERROR cve-bin-tool 3.5 is installed, and this wrapper was checked against 3.4' "$CBT_T/other.err" \
   && [ ! -e "$CBT_T/other.json" ] && [ ! -e "$CBT_T/other.cdx.json" ] && [ ! -e "$CBT_T/pip-called" ]; then
    pass "another cve-bin-tool release stops the run and fails the self-check"
else
    fail "another cve-bin-tool release was run" "rc=$rc self=$rc_self $(cat "$CBT_T/other.err" 2>/dev/null)"
fi
# A parser called at all ends the run as failed; it is not one skipped file.
rm -f "$CBT_T/pip-called"
cbt_run "$CBT_T/req" "$CBT_T/called.json" "$CBT_T/called.cdx.json" FAKE_CBT_CALLS_PARSE=1 >/dev/null 2>"$CBT_T/called.err"; rc=$?
if [ "$rc" = 4 ] && [ ! -e "$CBT_T/pip-called" ] && grep -q '^ERROR a language parser was called while reading /app/requirements.txt' "$CBT_T/called.err" \
   && jq -e '.parser_called == "/app/requirements.txt" and .skipped == []' "$CBT_T/called.json" >/dev/null 2>&1; then
    pass "a parser called during the run ends it as failed, with the file in the record"
else
    fail "a parser call was not a failure of the run" "rc=$rc $(cat "$CBT_T/called.err" "$CBT_T/called.json" 2>/dev/null)"
fi
rm -f "$CBT_T/pip-called"
cbt_run "$CBT_T/req" "$CBT_T/early.json" "$CBT_T/early.cdx.json" FAKE_CBT_EARLY=1 >/dev/null 2>"$CBT_T/early.err"; rc=$?
if [ "$rc" = 4 ] && [ ! -e "$CBT_T/pip-called" ] && jq -e '.parser_called != null' "$CBT_T/early.json" >/dev/null 2>&1; then
    pass "the entry point a module imported before the patch is replaced as well"
else
    fail "a module that imported the parsers' entry point earlier still runs them" "rc=$rc pip=$(cat "$CBT_T/pip-called" 2>/dev/null) $(cat "$CBT_T/early.err" 2>/dev/null)"
fi
env PYTHONPATH="$CBT_FAKE" FAKE_CBT_LEAK=class python3 "$CBT_PY" --self-check >/dev/null 2>"$CBT_T/leak.err"; rc=$?
[ "$rc" = 3 ] && grep -q 'can reach the parser class(es) PythonParser' "$CBT_T/leak.err" \
    && pass "a parser class the version scanner can still reach fails the self-check" \
    || fail "a parser class reachable from the version scanner went unnoticed" "rc=$rc $(cat "$CBT_T/leak.err" 2>/dev/null)"
grep -qF 'python3 /usr/local/lib/sbom/cve-bin-tool-checkers.py --self-check' "$ROOT_DIR/docker/Dockerfile" \
    && pass "the image build runs the self-check" \
    || fail "the Dockerfile no longer runs cve-bin-tool-checkers.py --self-check"
grep -qF 'python3 "$SCRIPT_DIR/cve-bin-tool-checkers.py"' "$SCRIPT" \
   && ! grep -qE '^[[:space:]]*env HOME="\$CVE_HOME" COLUMNS=1000 cve-bin-tool ' "$SCRIPT" \
    && pass "scan-firmware.sh runs cve-bin-tool only through the wrapper" \
    || fail "scan-firmware.sh runs cve-bin-tool directly"

# --------------------------------------------------------------------------
echo "== binary findings an installed package or a content rule explains =="
# Each finding is decided file by file: it is left out only when every file it
# was read from is accounted for.
S="$CBT_T/settle"
mkdir -p "$S/root/usr/lib" "$S/root/usr/sbin" "$S/root/usr/bin" "$S/root/usr/share/man/man1" "$S/root/usr/libexec"
for f in usr/lib/libz.so.1 usr/lib/libklibc.so usr/lib/libgssapi_krb5.so.2 usr/lib/libmine.so usr/bin/unowned \
         usr/sbin/pppd usr/lib/libnm-ppp-plugin.so usr/lib/libexpat.so.1 usr/bin/app; do
    printf 'x' > "$S/root/$f"
done
printf 'Firefox 60.7.2' | gzip > "$S/root/usr/share/man/man1/x.1.gz"
mkdir -p "$S/root/usr/share/info/coreutils.info.gz_extract"
printf 'x' > "$S/root/usr/share/info/coreutils.info.gz"
printf 'Firefox 60.7.2' > "$S/root/usr/share/info/coreutils.info.gz_extract/coreutils.info"
printf '/usr/share/cargo/registry/bzip2-0.4.4/src/lib.rs\0' > "$S/root/usr/bin/sq"
printf '/usr/share/cargo/registry/bzip2-0.4.4/src/lib.rs\0bzip2 version 0.4.4\0' > "$S/root/usr/bin/sq2"
printf '/home/b/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/rustls-0.23.5/src/lib.rs\0' > "$S/root/usr/bin/sq3"
printf 'libjpeg-turbo version 2.1.5\0 6b 27-Mar-1998' > "$S/root/usr/lib/libjpeg.so.62"
printf 'JPEG 6b 27-Mar-1998' > "$S/root/usr/lib/libjpeg.so.6"
printf 'go1.26.4' > "$S/root/usr/libexec/gotool"
printf 'go1.25.0' > "$S/root/usr/libexec/gotool2"
cat > "$S/bin.json" <<'JSON'
{"bomFormat":"CycloneDX","components":[
 {"name":"zlib","version":"1.3.1","evidence":{"occurrences":[{"location":"/usr/local/lib/python3/site-packages/zlib"}]}},
 {"name":"zlib","version":"1.2.3"},
 {"name":"kerberos_5","version":"1.21.3"},
 {"name":"mine","version":"2.0"},
 {"name":"partial","version":"1.0"},
 {"name":"point-to-point_protocol","version":"2.5.2"},
 {"name":"expat","version":"2.7.1"},
 {"name":"linux_kernel","version":"6.1.0"},
 {"name":"firefox","version":"60.7.2"},
 {"name":"bzip2","version":"0.4.4"},
 {"name":"nettle","version":"0.4.4"},
 {"name":"rustls","version":"0.23.5"},
 {"name":"libjpeg","version":"6b"},
 {"name":"libjpeg","version":"6b-real"},
 {"name":"go","version":"1.26.4"},
 {"name":"go","version":"1.25.0"}
]}
JSON
cat > "$S/record.json" <<'JSON'
{"findings":[
 {"product":"zlib","version":"1.3.1","file":"/usr/lib/libz.so.1","member":null},
 {"product":"zlib","version":"1.2.3","file":"/usr/lib/libklibc.so","member":null},
 {"product":"kerberos_5","version":"1.21.3","file":"/usr/lib/libgssapi_krb5.so.2","member":null},
 {"product":"mine","version":"2.0","file":"/usr/lib/libmine.so","member":null},
 {"product":"partial","version":"1.0","file":"/usr/lib/libz.so.1","member":null},
 {"product":"partial","version":"1.0","file":"/usr/bin/unowned","member":null},
 {"product":"point-to-point_protocol","version":"2.5.2","file":"/usr/sbin/pppd","member":null},
 {"product":"point-to-point_protocol","version":"2.5.2","file":"/usr/lib/libnm-ppp-plugin.so","member":null},
 {"product":"expat","version":"2.7.1","file":"/usr/lib/libexpat.so.1","member":null},
 {"product":"expat","version":"2.7.1","file":"/usr/bin/app","member":null},
 {"product":"linux_kernel","version":"6.1.0","file":"/boot/vmlinuz-6.1","member":null},
 {"product":"firefox","version":"60.7.2","file":"/usr/share/man/man1/x.1.gz","member":null},
 {"product":"firefox","version":"60.7.2","file":"/usr/share/info/coreutils.info.gz_extract/coreutils.info","member":null},
 {"product":"bzip2","version":"0.4.4","file":"/usr/bin/sq","member":null},
 {"product":"nettle","version":"0.4.4","file":"/usr/bin/sq2","member":null},
 {"product":"rustls","version":"0.23.5","file":"/usr/bin/sq3","member":null},
 {"product":"libjpeg","version":"6b","file":"/usr/lib/libjpeg.so.62","member":null},
 {"product":"libjpeg","version":"6b-real","file":"/usr/lib/libjpeg.so.6","member":null},
 {"product":"go","version":"1.26.4","file":"/usr/libexec/gotool","member":null},
 {"product":"go","version":"1.25.0","file":"/usr/libexec/gotool2","member":null}
],"skipped":[],"last_file":null,"parser_called":null}
JSON
# owners_tsv: "path package version name..." lines to owner_names' form.
owners_tsv() {
    awk '{ for (i = 4; i <= NF; i++) printf "%s\t%s\t%s\t%s\n", $1, $2, $i, $3 }'
}
# debian_context <dir>: a Debian rootfs for <dir>/owners.tsv: os-release, and
# <dir>/pkg.json with a Debian purl for each owning package (added to the
# components <dir>/pkg.json already has).
# settle <out> <script> <args...>: run a settle step; a non-zero exit is a
# failure of its own, so a check on the output cannot pass because the input
# was left as it was.
settle() {
    local out="$1" rc=0; shift
    python3 "$@" > "$out" 2>&1 || rc=$?
    [ "$rc" = 0 ] || fail "the settle step $(basename "$1") exited $rc" "$(tail -3 "$out")"
    return "$rc"
}
debian_context() {
    mkdir -p "$1/root/etc"
    printf 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\n' > "$1/root/etc/os-release"
    [ -s "$1/pkg.json" ] || echo '{"components":[]}' > "$1/pkg.json"
    cut -f2,4 "$1/owners.tsv" | sort -u \
        | jq -R -s --slurpfile p "$1/pkg.json" '{components: (($p[0].components // []) + (split("\n") | map(select(. != "") | split("\t")
              | {name: .[0], version: .[1], purl: ("pkg:deb/debian/" + .[0] + "@" + (.[1] | @uri) + "?arch=arm64&distro=debian-13")})))}' \
        > "$1/pkg.json.new" && mv "$1/pkg.json.new" "$1/pkg.json"
}
owners_tsv > "$S/owners.tsv" <<'OWN'
usr/lib/libz.so.1 zlib1g 1:1.3.1-1 zlib1g zlib
usr/lib/libklibc.so libklibc 2.1.5-1 libklibc klibc
usr/lib/libgssapi_krb5.so.2 libgssapi-krb5-2 1.21.3-5 libgssapi-krb5-2 krb5
usr/lib/libmine.so busybox 1:1.37.0-4 busybox
boot/vmlinuz-6.1 linux-image-6.1 6.1.0-1 linux-image-6.1 linux
usr/sbin/pppd ppp 2.5.2-1 ppp
usr/lib/libnm-ppp-plugin.so network-manager 1.52.0-1 network-manager
usr/lib/libexpat.so.1 libexpat1 2.7.1-2 libexpat1 expat
usr/bin/app app 1.0 app
OWN
cat > "$S/pkg.json" <<'JSON'
{"components":[{"name":"stdlib","version":"go1.26.4","properties":[{"name":"syft:location:0:path","value":"/usr/libexec/gotool"}]}]}
JSON
debian_context "$S"
cp "$S/bin.json" "$S/bin.orig.json"
settle "$S/out" "$SETTLE_PY" "$S/bin.json" "$S/record.json" "$S/owners.tsv" "$S/pkg.json" "$S/root"
kept="$(jq -c '[.components[] | .name + "@" + .version] | sort' "$S/bin.json" 2>/dev/null)"
want='["expat@2.7.1","go@1.25.0","libjpeg@6b-real","mine@2.0","nettle@0.4.4","partial@1.0","point-to-point_protocol@2.5.2","zlib@1.2.3"]'
[ "$kept" = "$want" ] \
    && pass "the package, manual, Rust crate, libjpeg-turbo and Go rules leave out only what they cover" \
    || fail "unexpected findings kept" "want $want, got $kept; $(cat "$S/out")"
comp() { jq -c --arg n "$1" '.components[] | select(.name == $n) | {p: [.properties[]? | .name + "=" + .value], e: [.evidence.occurrences[]?.location]}' "$2" 2>/dev/null; }
[ "$(comp zlib "$S/bin.json")" = '{"p":["bomlens:insidePackage=libklibc"],"e":["/usr/lib/libklibc.so"]}' ] \
    && pass "a copy built into a package of another project stays, with bomlens:insidePackage naming it" \
    || fail "the vendored copy lost its owner or its file" "$(comp zlib "$S/bin.json")"
[ "$(comp expat "$S/bin.json")" = '{"p":["bomlens:insidePackage=app"],"e":["/usr/bin/app"]}' ] \
    && pass "a finding read from its own package's file and from another package's stays, for the other one only" \
    || fail "a finding with a file of another package was left out or kept whole" "$(comp expat "$S/bin.json")"
[ "$(comp point-to-point_protocol "$S/bin.json")" = '{"p":["bomlens:insidePackage=network-manager"],"e":["/usr/lib/libnm-ppp-plugin.so"]}' ] \
    && pass "ppp read from pppd and from a plugin of another package stays, for the plugin" \
    || fail "ppp in another package's plugin was left out" "$(comp point-to-point_protocol "$S/bin.json")"
[ "$(comp partial "$S/bin.json")" = '{"p":["bomlens:insidePackage=zlib1g"],"e":["/usr/bin/unowned","/usr/lib/libz.so.1"]}' ] \
    && pass "a finding with a file no package owns is kept" \
    || fail "a finding read partly from an unowned file was dropped or mislabelled" "$(comp partial "$S/bin.json")"
jq -e '[.components[].evidence.occurrences[]?.location] | all(startswith("/usr/"))' "$S/bin.json" >/dev/null 2>&1 \
   && ! grep -q "$S" "$S/bin.json" && ! grep -q 'site-packages' "$S/bin.json" \
    && pass "every evidence path is a path inside the firmware" \
    || fail "an evidence path is a path of the scanning machine" "$(jq -c '[.components[].evidence]' "$S/bin.json")"

# Each rule on its own: with it taken out, its finding comes back.
for rule in package doc crate jpeg go; do
    case "$rule" in
        package) sedexp='s/^                    reason = "package"$/                    pass/'; back="zlib@1.3.1" ;;
        *)       sedexp="/^    \"$rule\",\$/d" ;;
    esac
    case "$rule" in doc) back="firefox@60.7.2" ;; crate) back="rustls@0.23.5" ;; jpeg) back="libjpeg@6b" ;; go) back="go@1.26.4" ;; esac
    sed "$sedexp" "$SETTLE_PY" > "$CBT_T/settle-$rule.py"
    if cmp -s "$SETTLE_PY" "$CBT_T/settle-$rule.py"; then
        fail "the $rule rule's line was not found in settle-binary-findings.py"; continue
    fi
    cp "$ROOT_DIR/docker/lib/package_lists.py" "$ROOT_DIR/docker/lib/enrich-os-context.py" "$ROOT_DIR/docker/lib/compiler_marks.py" "$CBT_T/"
    cp "$S/bin.orig.json" "$S/bin-$rule.json"
    settle "$CBT_T/settle.out" "$CBT_T/settle-$rule.py" "$S/bin-$rule.json" "$S/record.json" "$S/owners.tsv" "$S/pkg.json" "$S/root"
    jq -e --arg b "$back" 'any(.components[]; .name + "@" + .version == $b)' "$S/bin-$rule.json" >/dev/null 2>&1 \
        && pass "without the $rule rule, $back is kept (the check above depends on it)" \
        || fail "$back is left out even without the $rule rule"
done

cp "$S/bin.orig.json" "$S/bin-nodb.json"
: > "$S/empty.tsv"
echo '{"components":[]}' > "$S/nopkg.json"
settle "$CBT_T/settle.out" "$SETTLE_PY" "$S/bin-nodb.json" "$S/record.json" "$S/empty.tsv" "$S/nopkg.json" "$S/root"
jq -e '[.components[] | select(.name == "zlib" or .name == "kerberos_5" or .name == "mine")] | length == 4
        and all(.[]; (.properties // []) == [])' "$S/bin-nodb.json" >/dev/null 2>&1 \
    && pass "with no package database, no finding is left out for being owned" \
    || fail "a finding was left out with no package database" "$(jq -c '[.components[] | .name + "@" + .version]' "$S/bin-nodb.json")"

# --------------------------------------------------------------------------
echo "== the package rule compares versions and keeps different projects apart =="
V="$CBT_T/versions"
mkdir -p "$V/root/usr/lib"
v_case() { # <product> <version> <package> <package version> <names...>: one finding, one owned file
    local f="usr/lib/f$((++v_n))"
    printf 'x' > "$V/root/$f"
    printf '{"name":"%s","version":"%s"}\n' "$1" "$2" >> "$V/comps"
    printf '{"product":"%s","version":"%s","file":"/%s","member":null}\n' "$1" "$2" "$f" >> "$V/finds"
    local pkg="$3" pver="$4"; shift 4
    for n in "$@"; do printf '%s\t%s\t%s\t%s\n' "$f" "$pkg" "$n" "$pver"; done >> "$V/owners.tsv"
}
v_n=0; : > "$V/comps"; : > "$V/finds"; : > "$V/owners.tsv"
# Agree: left out.
v_case debianutils 5.23 debianutils 5.23.2 debianutils
v_case systemd 257 libsystemd0 257.13-1~deb13u1 libsystemd0 systemd
v_case openssh 10.0p2 openssh-server 1:10.0p1-7+deb13u4 openssh-server openssh
v_case berkeley_db 11.2.5.3.28 libdb5.3t64 5.3.28-9 libdb5.3t64 db5.3
v_case busybox 1.37.0 busybox 1.37.0-r6 busybox
v_case pcre 8.45 libpcre3 2:8.45-1 libpcre3 pcre3
v_case pcre2 10.42 libpcre2-8-0 10.42-4 libpcre2-8-0 pcre2
v_case libgcrypt 1.11.0 libgcrypt20 1.11.0-7 libgcrypt20
v_case libssh2 1.11.1 libssh2-1t64 1.11.1-1 libssh2-1t64 libssh2
# A deb package's repack +suffix and +really form name the same upstream release.
v_case cpio 2.15 cpio 2.15+dfsg-2 cpio
v_case berkeley_db 11.2.5.3.28 libdb5.3t64 5.3.28+dfsg2-9 libdb5.3t64 db5.3
v_case ncurses 6.5 libtinfo6 6.5+20250216-2 libtinfo6 ncurses
v_case zlib 1.3.1 zlib1g 1:1.3.dfsg+really1.3.1-1+b1 zlib1g zlib
v_case util-linux 2.41 login 1:4.16.0-2+really2.41-5 login util-linux
v_case openssh 9.9p2 openssh-client-default 9.9_p2-r0 openssh-client-default openssh
v_case openssh 10.0p2 openssh-server 10.0_p1-r7 openssh-server openssh
v_case international_components_for_unicode 76.1 libicu76 76.1-4 libicu76 icu
v_case dhcp 4.4.3 isc-dhcp-client 4.4.3-P1-8 isc-dhcp-client isc-dhcp
# Disagree, or another project: kept.
v_case zlib 1.2.3 zlib1g 1:1.2.13-1 zlib1g zlib
v_case gnutls 1.20 libgnutls30 1.37-1 libgnutls30 gnutls28
v_case luajit 2.1.1737090214 libluajit-5.1-2 2.1.0+openresty20250117-2 libluajit-5.1-2 luajit
v_case pcre 10.42 libpcre2-8-0 10.42-4 libpcre2-8-0 pcre2
v_case libssh 1.11.1 libssh2-1t64 1.11.1-1 libssh2-1t64 libssh2
v_case memcached 1.0.18 libmemcached11 1.0.18-4 libmemcached11 libmemcached
v_case libmemcached 1.6.38 memcached 1.6.38-1 memcached
v_case git 1.9.0 libgit2-1.9 1.9.0-1 libgit2-1.9 libgit2
v_case rsync 2.3.4 librsync2 2.3.4-1 librsync2 librsync
v_case libpng 1.2.3 libpng16-16 1.2.13+dfsg-1 libpng16-16 libpng1.6
v_case shadow 4.16.0 passwd 1:4.16.0-2+really2.41-5 passwd shadow
# A package version that says less than the finding does not agree.
v_case lz4 1.10.0 liblz4-1 1-1 liblz4-1 lz4
v_case nghttp2 1.64.0 libnghttp2-14 1.64+git20250101-1 libnghttp2-14 nghttp2
# Two pN suffixes that differ do not agree.
v_case openssh 9.0p1 openssh-client 1:9.0p2-1 openssh-client openssh
# Berkeley DB is read as a.b.c only from the full form 11.2.a.b.c.
v_case berkeley_db 11.2.5.3 libdb5.3 5.3.28-9 libdb5.3 db5.3
jq -s '{components: .}' "$V/comps" > "$V/bin.json"
jq -s '{findings: ., skipped: [], last_file: null, parser_called: null}' "$V/finds" > "$V/record.json"
debian_context "$V"
settle "$V/out" "$SETTLE_PY" "$V/bin.json" "$V/record.json" "$V/owners.tsv" "$V/pkg.json" "$V/root"
got="$(jq -c '[.components[] | .name + "@" + .version]' "$V/bin.json" 2>/dev/null)"
want='["zlib@1.2.3","gnutls@1.20","luajit@2.1.1737090214","pcre@10.42","libssh@1.11.1","memcached@1.0.18","libmemcached@1.6.38","git@1.9.0","rsync@2.3.4","libpng@1.2.3","shadow@4.16.0","lz4@1.10.0","nghttp2@1.64.0","openssh@9.0p1","berkeley_db@11.2.5.3"]'
[ "$got" = "$want" ] \
    && pass "a finding agrees with its package's release when its components lead the package's, without epoch or revision" \
    || fail "the version or name comparison left out or kept the wrong findings" "want $want, got $got; $(cat "$V/out")"
kept() { jq -e --arg n "$1" --arg v "$2" 'any(.components[]; .name == $n and .version == $v)' "$V/bin.json" >/dev/null 2>&1; }
kept lz4 1.10.0 && kept nghttp2 1.64.0 && ! kept debianutils 5.23 \
    && pass "a package version that says less than the finding does not agree (1 or 1.64+git for a longer finding)" \
    || fail "a shorter package version was taken to agree with the finding"
kept openssh 9.0p1 && ! kept openssh 10.0p2 \
    && pass "two different pN suffixes do not agree; OpenSSH 10.0p1 stating itself as 10.0p2 does" \
    || fail "the pN suffixes were compared wrongly"
kept berkeley_db 11.2.5.3 && ! kept berkeley_db 11.2.5.3.28 \
    && pass "Berkeley DB is read as a.b.c only from the full form 11.2.a.b.c" \
    || fail "a Berkeley DB version other than 11.2.a.b.c was read as the package's"
jq -e '[.components[] | select(.name == "pcre" or .name == "libssh" or .name == "memcached" or .name == "git")
        | .properties[]? | select(.name == "bomlens:insidePackage") | .value]
        == ["libpcre2-8-0","libssh2-1t64","libmemcached11","libgit2-1.9"]' "$V/bin.json" >/dev/null 2>&1 \
    && pass "pcre and pcre2, libssh and libssh2, memcached and libmemcached, git and libgit2 are different projects" \
    || fail "two different projects were taken for one" "$(jq -c '[.components[] | {name, properties}]' "$V/bin.json")"
sed 's/^                if any(agrees(name, version, ver, deb=is_deb(pkg, ver)) and any(same_project(name, n) for n in names)$/                if any(any(same_project(name, n) for n in names)/' \
    "$SETTLE_PY" > "$CBT_T/settle-noversion.py"
if cmp -s "$SETTLE_PY" "$CBT_T/settle-noversion.py"; then
    fail "the version test's line was not found in settle-binary-findings.py"
else
    jq -s '{components: .}' "$V/comps" > "$V/bin-noversion.json"
    settle "$CBT_T/settle.out" "$CBT_T/settle-noversion.py" "$V/bin-noversion.json" "$V/record.json" "$V/owners.tsv" "$V/pkg.json" "$V/root"
    jq -e 'any(.components[]; .name == "zlib") | not' "$V/bin-noversion.json" >/dev/null 2>&1 \
        && pass "without the version test zlib 1.2.3 is left out (the check above depends on it)" \
        || fail "zlib 1.2.3 is kept even without the version test"
fi

# A file unblob unpacked from an archive belongs to whoever owns the archive.
X="$CBT_T/extract"
mkdir -p "$X/root/usr/lib/python3/dist-packages/setuptools.whl_extract/_vendor" "$X/root/opt/app.tar_extract"
printf 'whl' > "$X/root/usr/lib/python3/dist-packages/setuptools.whl"
printf 'x' > "$X/root/usr/lib/python3/dist-packages/setuptools.whl_extract/_vendor/x.so"
printf 'x' > "$X/root/opt/app.tar_extract/libz.so"
mkdir -p "$X/root/usr/share/z.tar_extract"
printf 'tar' > "$X/root/usr/share/z.tar"
printf 'x' > "$X/root/usr/share/z.tar_extract/libz.so"
echo '{"components":[{"name":"setuptools","version":"78.1.1"},{"name":"other","version":"1.0"},{"name":"zlib","version":"1.3.1"},{"name":"zlib","version":"1.3"}]}' > "$X/bin.json"
cat > "$X/record.json" <<'JSON'
{"findings":[
 {"product":"setuptools","version":"78.1.1","file":"/usr/lib/python3/dist-packages/setuptools.whl_extract/_vendor/x.so","member":null},
 {"product":"other","version":"1.0","file":"/usr/lib/python3/dist-packages/setuptools.whl_extract/_vendor/x.so","member":null},
 {"product":"zlib","version":"1.3.1","file":"/opt/app.tar_extract/libz.so","member":null},
 {"product":"zlib","version":"1.3","file":"/usr/share/z.tar_extract/libz.so","member":null}
],"skipped":[],"last_file":null,"parser_called":null}
JSON
owners_tsv > "$X/owners.tsv" <<'OWN'
usr/lib/python3/dist-packages/setuptools.whl python3-setuptools-whl 78.1.1-1 python3-setuptools-whl setuptools
opt/app.tar zlib1g 1:1.3.1-1 zlib1g zlib
usr/share/z.tar zlib1g 1:1.3.1-1 zlib1g zlib
usr/share/z.tar_extract/libz.so libother1 1.3-1 libother1 other
OWN
debian_context "$X"
settle "$CBT_T/settle.out" "$SETTLE_PY" "$X/bin.json" "$X/record.json" "$X/owners.tsv" "$X/pkg.json" "$X/root"
[ "$(comp other "$X/bin.json")" = '{"p":["bomlens:insidePackage=python3-setuptools-whl"],"e":["/usr/lib/python3/dist-packages/setuptools.whl"]}' ] \
   && ! jq -e 'any(.components[]; .name == "setuptools")' "$X/bin.json" >/dev/null 2>&1 \
    && pass "a file inside an unpacked archive is the archive's, for the owner and for the path" \
    || fail "an _extract path was not mapped to its archive" "$(jq -c '.components' "$X/bin.json")"
[ "$(jq -c '[.components[] | select(.name == "zlib" and .version == "1.3")] | map({p: [.properties[]? | "\(.name)=\(.value)"], e: [.evidence.occurrences[]?.location]})' "$X/bin.json")" = '[{"p":["bomlens:insidePackage=libother1"],"e":["/usr/share/z.tar_extract/libz.so"]}]' ] \
    && pass "a path a package owns as it stands is used as it stands, not as its archive" \
    || fail "a path a package owns was taken for its archive's" "$(jq -c '.components' "$X/bin.json")"
[ "$(comp zlib "$X/bin.json" | head -1)" = '{"p":[],"e":["/opt/app.tar_extract/libz.so"]}' ] \
    && pass "a directory named like an unpacked archive, with no archive beside it, is an ordinary path" \
    || fail "a real _extract directory was taken for an archive" "$(comp zlib "$X/bin.json" | head -1)"

# A file unpacked from an archive no package owns (an initramfs) is the
# installed copy when its bytes equal a file a package owns, wherever it is,
# and the version test still applies.
I="$CBT_T/initrd"
U="$I/root/boot/initrd.img_extract/main.zstd_extract/zstd.uncompressed_extract"
mkdir -p "$I/root/usr/sbin" "$I/root/usr/bin" "$I/root/usr/lib" "$U/usr/sbin" "$U/usr/bin" "$U/usr/lib" "$I/outside"
printf 'cpio' > "$I/root/boot/initrd.img"
printf 'FAKEVER fsck 1.0 one' > "$I/root/usr/sbin/fsck.fat"
cp "$I/root/usr/sbin/fsck.fat" "$U/usr/sbin/fsck.fat"
printf 'FAKEVER e2fsck 1.0 installed' > "$I/root/usr/sbin/e2fsck"
printf 'FAKEVER e2fsck 1.0 an older build' > "$U/usr/sbin/e2fsck"
printf 'FAKEVER busybox 1.37 applets' > "$I/root/usr/bin/busybox"
cp "$I/root/usr/bin/busybox" "$U/usr/sbin/watchdog"
: > "$U/usr/bin/busybox"
printf 'FAKEVER tool 2.0 outside' > "$I/outside/tool"
cp "$I/outside/tool" "$U/usr/bin/tool"
ln -s "$I/outside/tool" "$I/root/usr/bin/tool"
printf 'FAKEVER kmod 34 lib' > "$I/root/usr/bin/kmod"
cp "$I/root/usr/bin/kmod" "$U/usr/bin/kmod"
# Many owned files of one size: each is hashed once, whatever the number of members.
for n in 1 2 3 4 5 6 7 8; do printf 'same-size-%s' "$n" > "$I/root/usr/lib/s$n"; done
for n in 1 2 3; do printf 'same-size-%s' "$n" > "$U/usr/lib/s$n"; done
echo '{"components":[{"name":"dosfstools","version":"4.2"},{"name":"fsck","version":"1.0"},{"name":"e2fsprogs","version":"1.47.2"},{"name":"busybox","version":"1.37.0"},{"name":"tool","version":"2.0"},{"name":"kmod","version":"33"},{"name":"same","version":"1"}]}' > "$I/bin.json"
m="/boot/initrd.img_extract/main.zstd_extract/zstd.uncompressed_extract"
cat > "$I/record.json" <<JSON
{"findings":[
 {"product":"dosfstools","version":"4.2","file":"/usr/sbin/fsck.fat","member":null},
 {"product":"dosfstools","version":"4.2","file":"$m/usr/sbin/fsck.fat","member":null},
 {"product":"fsck","version":"1.0","file":"$m/usr/sbin/fsck.fat","member":null},
 {"product":"e2fsprogs","version":"1.47.2","file":"/usr/sbin/e2fsck","member":null},
 {"product":"e2fsprogs","version":"1.47.2","file":"$m/usr/sbin/e2fsck","member":null},
 {"product":"busybox","version":"1.37.0","file":"/usr/bin/busybox","member":null},
 {"product":"busybox","version":"1.37.0","file":"$m/usr/sbin/watchdog","member":null},
 {"product":"tool","version":"2.0","file":"$m/usr/bin/tool","member":null},
 {"product":"kmod","version":"33","file":"$m/usr/bin/kmod","member":null},
 {"product":"same","version":"1","file":"$m/usr/lib/s1","member":null},
 {"product":"same","version":"1","file":"$m/usr/lib/s2","member":null},
 {"product":"same","version":"1","file":"$m/usr/lib/s3","member":null}
],"skipped":[],"last_file":null,"parser_called":null}
JSON
owners_tsv > "$I/owners.tsv" <<'OWN'
usr/sbin/fsck.fat dosfstools 4.2-1 dosfstools
usr/sbin/e2fsck e2fsprogs 1.47.2-3 e2fsprogs
usr/bin/busybox busybox 1:1.37.0-4 busybox
usr/bin/tool tool 2.0 tool
usr/bin/kmod kmod 34-1 kmod
usr/lib/s1 same 1.0 same
usr/lib/s2 same 1.0 same
usr/lib/s3 same 1.0 same
usr/lib/s4 same 1.0 same
usr/lib/s5 same 1.0 same
usr/lib/s6 same 1.0 same
usr/lib/s7 same 1.0 same
usr/lib/s8 same 1.0 same
OWN
debian_context "$I"
cp "$I/bin.json" "$I/bin.orig.json"
settle "$I/out" "$SETTLE_PY" "$I/bin.json" "$I/record.json" "$I/owners.tsv" "$I/pkg.json" "$I/root"
got="$(jq -c '[.components[].name] | sort' "$I/bin.json" 2>/dev/null)"
[ "$got" = '["e2fsprogs","fsck","kmod","tool"]' ] \
    && pass "an initramfs copy byte-identical to an owned file of the same release is left out, a hard-linked one too" \
    || fail "initramfs copies: unexpected findings kept" "got $got; $(cat "$I/out")"
case "$got" in *e2fsprogs*) pass "a member at the same path with other content is kept" ;;
    *) fail "a member whose content differs from the installed file was left out" ;; esac
case "$got" in *tool*) pass "an owned path that is a link out of the rootfs is not followed" ;;
    *) fail "a link out of the rootfs was followed to an identical file" ;; esac
case "$got" in *kmod*) pass "an identical copy of a package of another release is kept" ;;
    *) fail "an identical copy was left out although the release differs" ;; esac
grep -q 'compared unpacked archive members with the installed files' "$I/out" \
    && pass "the comparison reports what it hashed and how long it took" \
    || fail "no line about the member comparison" "$(cat "$I/out")"
# Each file is hashed at most once.
python3 -I - "$SETTLE_PY" "$I/bin.orig.json" "$I/record.json" "$I/owners.tsv" "$I/pkg.json" "$I/root" > "$I/digests" 2>&1 <<'PY'
import collections, importlib.util, os, shutil, sys, tempfile
settle = sys.argv[1]
sys.path.insert(0, os.path.dirname(settle))
spec = importlib.util.spec_from_file_location("settle", settle)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
seen = collections.Counter()
real = mod.digest
def counting(path):
    seen[os.path.realpath(path)] += 1
    return real(path)
mod.digest = counting
work = tempfile.mkdtemp()
bom = os.path.join(work, "bin.json")
shutil.copy(sys.argv[2], bom)
rc = mod.main([settle, bom] + sys.argv[3:])
print("rc:", rc or 0)
print("twice:", sorted(p for p, n in seen.items() if n > 1))
print("hashed:", len(seen))
PY
grep -q '^rc: 0$' "$I/digests" && grep -q '^hashed: [1-9]' "$I/digests" && grep -q '^twice: \[\]$' "$I/digests" \
    && pass "an owned file or a member is hashed once, however many findings and members share its size" \
    || fail "a file was hashed more than once" "$(cat "$I/digests")"
sed 's/^                own = copies.owners_of(path)$/                own = {}/' "$SETTLE_PY" > "$CBT_T/settle-copies.py"
cp "$I/bin.orig.json" "$I/bin-nocopies.json"
if cmp -s "$SETTLE_PY" "$CBT_T/settle-copies.py"; then
    fail "the installed-copy line was not found in settle-binary-findings.py"
else
    settle "$CBT_T/settle.out" "$CBT_T/settle-copies.py" "$I/bin-nocopies.json" "$I/record.json" "$I/owners.tsv" "$I/pkg.json" "$I/root"
    jq -e 'any(.components[]; .name == "dosfstools")' "$I/bin-nocopies.json" >/dev/null 2>&1 \
        && pass "without the installed-copy rule the initramfs copy is kept (the check above depends on it)" \
        || fail "the initramfs copy is left out even without the installed-copy rule"
fi

# binutils read from a kernel image whose own banner names that linker version
# is the kernel's linker; with its own package's programs it goes too. A banner
# with no linker or another version, or a linker string without a banner, keeps it.
K="$CBT_T/kernel"
mkdir -p "$K/root/boot" "$K/root/usr/bin"
banner() { printf '\0Linux version 6.1.0 (b@h) (gcc (Debian 12.2.0-14) 12.2.0%s) #1 SMP PREEMPT Debian\0' "$1"; }
banner ', GNU ld (GNU Binutils for Debian) 2.40' > "$K/root/boot/Image-2.40"
banner ', GNU ld (GNU Binutils for Debian) 2.41' > "$K/root/boot/Image-2.41"
banner ', GNU ld (GNU Binutils for Debian) 2.42' > "$K/root/boot/Image-2.42"
banner '' > "$K/root/boot/Image-nold"
printf '\0GNU ld (GNU Binutils for Debian) 2.39\0' > "$K/root/boot/vmlinuz-6.1.0"
printf 'GNU ld (GNU Binutils) 2.42' > "$K/root/usr/bin/ld"
printf 'GNU ld (GNU Binutils) 2.41' > "$K/root/usr/bin/ld.other"
echo '{"components":[{"name":"binutils","version":"2.40"},{"name":"binutils","version":"2.4"},{"name":"binutils","version":"2.41"},{"name":"binutils","version":"2.39"},{"name":"binutils","version":"2.38"},{"name":"binutils","version":"2.42"}]}' > "$K/bin.json"
cat > "$K/record.json" <<'JSON'
{"findings":[
 {"product":"binutils","version":"2.40","file":"/boot/Image-2.40","member":null},
 {"product":"binutils","version":"2.4","file":"/boot/Image-2.40","member":null},
 {"product":"binutils","version":"2.41","file":"/boot/Image-2.41","member":null},
 {"product":"binutils","version":"2.41","file":"/usr/bin/ld.other","member":null},
 {"product":"binutils","version":"2.39","file":"/boot/vmlinuz-6.1.0","member":null},
 {"product":"binutils","version":"2.38","file":"/boot/Image-nold","member":null},
 {"product":"binutils","version":"2.42","file":"/boot/Image-2.42","member":null},
 {"product":"binutils","version":"2.42","file":"/usr/bin/ld","member":null}
],"skipped":[],"last_file":null,"parser_called":null}
JSON
owners_tsv > "$K/owners.tsv" <<'OWN'
usr/bin/ld binutils 2.42-1 binutils
OWN
debian_context "$K"
cp "$K/bin.json" "$K/bin.orig.json"
rc=0; settle "$K/out" "$SETTLE_PY" "$K/bin.json" "$K/record.json" "$K/owners.tsv" "$K/pkg.json" "$K/root" || rc=$?
got="$(jq -c '[.components[] | .version + ":" + ([.evidence.occurrences[]?.location] | join(","))] | sort' "$K/bin.json" 2>/dev/null)"
[ "$rc" = 0 ] && [ "$got" = '["2.38:/boot/Image-nold","2.39:/boot/vmlinuz-6.1.0","2.41:/usr/bin/ld.other","2.4:/boot/Image-2.40"]' ] \
    && pass "binutils whose version a kernel image's banner names as its linker is left out; another version or no linker in the banner keeps it" \
    || fail "binutils in a kernel image" "rc $rc, got $got; $(cat "$K/out")"
# The compiler rule also reads the linker in a banner, so both go.
sed '/^    "kernel",$/d; /^    "compiler",$/d' "$SETTLE_PY" > "$CBT_T/settle-kernel.py"
if cmp -s "$SETTLE_PY" "$CBT_T/settle-kernel.py"; then
    fail "the kernel rule's line was not found in settle-binary-findings.py"
else
    cp "$K/bin.orig.json" "$K/bin-nokernel.json"
    cp "$ROOT_DIR/docker/lib/identify-kernel-version.py" "$ROOT_DIR/docker/lib/firmware_files.py" "$ROOT_DIR/docker/lib/compiler_marks.py" "$CBT_T/"
    settle "$CBT_T/settle.out" "$CBT_T/settle-kernel.py" "$K/bin-nokernel.json" "$K/record.json" "$K/owners.tsv" "$K/pkg.json" "$K/root"
    jq -e 'any(.components[]; .version == "2.40")' "$K/bin-nokernel.json" >/dev/null 2>&1 \
        && pass "without the kernel and compiler rules the kernel's binutils is kept (the check above depends on it)" \
        || fail "binutils is left out even without the kernel and compiler rules"
fi

# The rules that need the whole file do not apply to one longer than the
# settle step reads; the finding stays.
L="$CBT_T/read-limit"
mkdir -p "$L/root/usr/lib"
{ printf '/.cargo/registry/src/index.crates.io-0/rustls-0.23.5/src/lib.rs\0'; head -c 200 /dev/zero; printf 'rustls 0.23.5'; } > "$L/root/usr/lib/long.so"
printf '/.cargo/registry/src/index.crates.io-0/rustls-0.23.6/src/lib.rs\0' > "$L/root/usr/lib/short.so"
{ printf 'libjpeg-turbo version 3.0\0'; head -c 200 /dev/zero; } > "$L/root/usr/lib/libjpeg.so.62"
{ printf '\0GCC: (GNU) 4.4.6\0'; head -c 200 /dev/zero; } > "$L/root/usr/lib/libvendor-long.so"
printf '\0GCC: (GNU) 4.4.7\0' > "$L/root/usr/lib/libvendor-short.so"
echo '{"components":[{"name":"rustls","version":"0.23.5"},{"name":"rustls","version":"0.23.6"},{"name":"libjpeg","version":"6b"},{"name":"gcc","version":"4.4.6"},{"name":"gcc","version":"4.4.7"}]}' > "$L/bin.json"
cat > "$L/record.json" <<'JSON'
{"findings":[
 {"product":"rustls","version":"0.23.5","file":"/usr/lib/long.so","member":null},
 {"product":"rustls","version":"0.23.6","file":"/usr/lib/short.so","member":null},
 {"product":"libjpeg","version":"6b","file":"/usr/lib/libjpeg.so.62","member":null},
 {"product":"gcc","version":"4.4.6","file":"/usr/lib/libvendor-long.so","member":null},
 {"product":"gcc","version":"4.4.7","file":"/usr/lib/libvendor-short.so","member":null}
],"skipped":[],"last_file":null,"parser_called":null,"compiler_patterns_match":true}
JSON
sed 's/^READ_LIMIT = .*/READ_LIMIT = 128/' "$SETTLE_PY" > "$CBT_T/settle-limit.py"
if cmp -s "$SETTLE_PY" "$CBT_T/settle-limit.py"; then
    fail "READ_LIMIT was not found in settle-binary-findings.py"
else
    settle "$L/out" "$CBT_T/settle-limit.py" "$L/bin.json" "$L/record.json" "$S/empty.tsv" "$S/nopkg.json" "$L/root"
    got="$(jq -c '[.components[] | .name + "@" + .version
                  + ([.properties[]? | select(.name == "bomlens:evidenceGrade") | " " + .value] | join(""))] | sort' "$L/bin.json" 2>/dev/null)"
    [ "$got" = '["gcc@4.4.6","gcc@4.4.7 compiler-mark","libjpeg@6b","rustls@0.23.5"]' ] \
        && pass "a file longer than the read limit keeps its finding unmarked; the crate rule and the gcc mark still apply to a shorter one" \
        || fail "a rule applied to a file read only in part" "got $got; $(cat "$L/out")"
fi

# A kernel image cve-bin-tool unpacks itself: the wrapper reads the member for
# the linker versions its kernel banner names while it exists, and keeps the
# member's name as cve-bin-tool gives it.
KM="$CBT_T/kernel-member"
mkdir -p "$KM/root/boot" "$KM/root/usr/lib"
{ printf 'FAKE-ARCHIVE\n'; banner ', GNU ld (GNU Binutils for Debian) 2.40'; printf 'FAKEVER binutils 2.40\n'; } > "$KM/root/boot/vmlinuz-6.1.0"
{ printf 'FAKE-ARCHIVE /vmlinux \n'; banner ''; printf 'FAKEVER binutils 2.40\n'; } > "$KM/root/boot/vmlinuz-nold"
{ printf 'FAKE-ARCHIVE\n'; printf 'FAKEVER binutils 2.40\n'; } > "$KM/root/usr/lib/libbfd.a"
rc=0; cbt_run "$KM/root" "$KM/record.json" "$KM/cbt.cdx.json" >/dev/null 2>"$KM/err" || rc=$?
got="$(jq -c '[.findings[] | select(.product == "binutils") | {file, member, kernel_linkers}] | sort_by(.file)' "$KM/record.json" 2>/dev/null)"
[ "$rc" = 0 ] && [ "$got" = '[{"file":"/boot/vmlinuz-6.1.0","member":" contains /vmlinux","kernel_linkers":["2.40"]},{"file":"/boot/vmlinuz-nold","member":" contains /vmlinux ","kernel_linkers":[]},{"file":"/usr/lib/libbfd.a","member":" contains /vmlinux","kernel_linkers":[]}]' ] \
    && pass "the record gives the linker versions an unpacked member's kernel banner names, and the member's name as it is" \
    || fail "the record of binutils in unpacked members" "rc $rc, $got $(cat "$KM/err")"
echo '{"components":[{"name":"binutils","version":"2.40"},{"name":"binutils","version":"2.40-a"},{"name":"binutils","version":"2.41"},{"name":"binutils","version":"2.4"},{"name":"binutils","version":"2.42"}]}' > "$KM/bin.json"
cat > "$KM/rec2.json" <<'JSON'
{"findings":[
 {"product":"binutils","version":"2.40","file":"/boot/vmlinuz-6.1.0","member":" contains /vmlinux","kernel_linkers":["2.40"]},
 {"product":"binutils","version":"2.40-a","file":"/usr/lib/libbfd.a","member":" contains /vmlinux","kernel_linkers":[]},
 {"product":"binutils","version":"2.41","file":"/boot/vmlinuz-6.1.0","member":" contains /vmlinux","kernel_linkers":["2.40"]},
 {"product":"binutils","version":"2.4","file":"/boot/vmlinuz-6.1.0","member":" contains /vmlinux","kernel_linkers":["2.40"]},
 {"product":"binutils","version":"2.42","file":"/boot/vmlinuz-6.1.0","member":" contains /x","kernel_linkers":["2.42"]},
 {"product":"binutils","version":"2.42","file":"/boot/vmlinuz-6.1.0","member":" contains /x ","kernel_linkers":[]}
],"skipped":[],"last_file":null,"parser_called":null}
JSON
settle "$KM/out" "$SETTLE_PY" "$KM/bin.json" "$KM/rec2.json" "$S/empty.tsv" "$S/nopkg.json" "$KM/root"
got="$(jq -c '[.components[].version] | sort' "$KM/bin.json" 2>/dev/null)"
[ "$got" = '["2.4","2.40-a","2.41","2.42"]' ] \
    && pass "binutils is left out of an unpacked kernel image only for the linker version its banner names; two members never share a key" \
    || fail "binutils in an unpacked kernel image" "got $got; $(cat "$KM/out")"

# binutils read only from the linker a kernel names in its banner, also in a
# chunk of a kernel image with a banner that has no build number, is left out.
# gcc read only from its mark "GCC: (GNU) x.y" in a library's .comment is kept
# and marked bomlens:evidenceGrade=compiler-mark; a finding with another file
# too is kept without it. A file of gcc or binutils itself (by its name, its
# directory, or a package of the project owning it), one with other text the
# checker matches, or a version no mark gives, is neither.
# graded <sbom>: each component as name@version:evidence, " [compiler-mark]" added when marked.
graded() {
    jq -c '[.components[] | .name + "@" + .version + ":" + ([.evidence.occurrences[]?.location] | join(","))
            + (if any(.properties[]?; .name == "bomlens:evidenceGrade" and .value == "compiler-mark") then " [compiler-mark]" else "" end)] | sort' "$1" 2>/dev/null
}
C="$CBT_T/compiler"
CK="boot/vmlinuz-6.12_extract/gzip.uncompressed_extract"
mkdir -p "$C/root/usr/lib/gcc/aarch64-linux-gnu/12" "$C/root/usr/lib/gcc-cross/aarch64-linux-gnu/12" \
    "$C/root/usr/bin" "$C/root/$CK" "$C/root/opt"
printf '\0GCC: (GNU) 4.4.6\0' > "$C/root/opt/libvendor_x86_64.so"
printf '\0GCC: (GNU) 12.1.0\0' > "$C/root/usr/lib/libgcc_s.so.1"
printf '\0GCC: (GNU) 12.3.0\0' > "$C/root/usr/lib/libstdc++.so.6.0.30"
printf '\0GCC: (GNU) 12.3.1\0' > "$C/root/usr/lib/gcc/aarch64-linux-gnu/12/liblto_plugin.so"
printf '\0Do not predefine system-specific and GCC-specific macros.\0GCC: (GNU) 9.4.0\0' > "$C/root/usr/bin/tool"
printf '\0GCC: (GNU) 12.4.0\0' > "$C/root/usr/lib/libowned.so"
printf '\0GCC: (GNU) 4.4.6\0' > "$C/root/usr/lib/libother.so"
printf '\0GCC: (GNU) 4.3.0\0' > "$C/root/opt/libmix-a.so"
printf '\0Do not predefine system-specific and GCC-specific macros.\0GCC: (GNU) 4.3.0\0' > "$C/root/opt/mix-cc"
printf 'kernel' > "$C/root/boot/vmlinuz-6.12"
{ printf '\0Linux version 6.12.34+rpt-rpi-v8 (serge@raspberrypi.com) (aarch64-linux-gnu-gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.44) # SMP PREEMPT Debian 1:6.12.34-1+rpt1\0'
  printf '\0%%s version %%s (serge@raspberrypi.com) (aarch64-linux-gnu-gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.44) %%s\n\0'; } > "$C/root/$CK/0-15515648.unknown"
printf '\0GNU ld (GNU Binutils for Debian) 2.44) %%s\0' > "$C/root/$CK/16-200.unknown"
printf '\0GNU ld (GNU Binutils for Debian) 2.42) %%s\0(GNU Binutils for Debian) 2.42\0' > "$C/root/$CK/17-300.unknown"
printf '\0(GNU Binutils for Debian) 2.45\0can'"'"'t set BFD default target to `%%s'"'"': %%s\0' > "$C/root/usr/bin/objdump"
printf '\0GNU ld (GNU Binutils) 2.46) %%s\0' > "$C/root/usr/lib/libbfd-2.46-system.so"
printf '\0GNU ld (GNU Binutils) 2.47) %%s\0Do not copy DT_NEEDED links mentioned inside DSOs that follow\0' > "$C/root/usr/bin/linker"
# gcc's and binutils' own files with a target prefix of several parts, and
# more GCC runtime libraries: each holds only the mark, and each is kept.
own_files="gcc 12.5.0 usr/bin/x86_64-linux-gnu-gcov-12
gcc 12.5.1 usr/bin/arm-unknown-linux-gnueabi-gcov
gcc 12.7.0 usr/lib/libgnat-12.so
gcc 12.7.1 usr/lib/libgnarl-12.so
gcc 4.4.7 usr/lib/libmudflapth.so.0
gcc 4.4.8 usr/lib/libgcj.so.10
gcc 12.8.0 usr/lib/gcc-cross/aarch64-linux-gnu/12/libcc1plugin.so
binutils 2.48 usr/bin/aarch64-linux-gnu-objdump
binutils 2.49 usr/bin/x86_64-linux-gnu-ld.bfd"
comps='{"name":"gcc","version":"4.3.0"},{"name":"gcc","version":"4.4.6"},{"name":"gcc","version":"4.1.2"},{"name":"gcc","version":"12.1.0"},{"name":"gcc","version":"12.3.0"},{"name":"gcc","version":"12.3.1"},{"name":"gcc","version":"9.4.0"},{"name":"gcc","version":"12.4.0"},{"name":"binutils","version":"2.44"},{"name":"binutils","version":"2.43"},{"name":"binutils","version":"2.42"},{"name":"binutils","version":"2.45"},{"name":"binutils","version":"2.46"},{"name":"binutils","version":"2.47"},{"name":"zlib","version":"1.2.3"}'
own_findings="" own_want=""
while read -r prod ver path; do
    case "$prod" in
        gcc) printf '\0GCC: (GNU) %s\0' "$ver" > "$C/root/$path" ;;
        *)   printf '\0GNU ld (GNU Binutils) %s) %%s\0' "$ver" > "$C/root/$path" ;;
    esac
    comps="$comps,{\"name\":\"$prod\",\"version\":\"$ver\"}"
    own_findings="$own_findings {\"product\":\"$prod\",\"version\":\"$ver\",\"file\":\"/$path\",\"member\":null},"
    own_want="$own_want\"$prod@$ver:/$path\","
done <<EOF
$own_files
EOF
echo "{\"components\":[$comps]}" > "$C/bin.json"
cat > "$C/record.json" <<JSON
{"findings":[$own_findings
 {"product":"gcc","version":"4.4.6","file":"/opt/libvendor_x86_64.so","member":null},
 {"product":"gcc","version":"4.1.2","file":"/usr/lib/libother.so","member":null},
 {"product":"gcc","version":"4.3.0","file":"/opt/libmix-a.so","member":null},
 {"product":"gcc","version":"4.3.0","file":"/opt/mix-cc","member":null},
 {"product":"gcc","version":"12.1.0","file":"/usr/lib/libgcc_s.so.1","member":null},
 {"product":"gcc","version":"12.3.0","file":"/usr/lib/libstdc++.so.6.0.30","member":null},
 {"product":"gcc","version":"12.3.1","file":"/usr/lib/gcc/aarch64-linux-gnu/12/liblto_plugin.so","member":null},
 {"product":"gcc","version":"9.4.0","file":"/usr/bin/tool","member":null},
 {"product":"gcc","version":"12.4.0","file":"/usr/lib/libowned.so","member":null},
 {"product":"binutils","version":"2.44","file":"/$CK/0-15515648.unknown","member":null},
 {"product":"binutils","version":"2.44","file":"/$CK/16-200.unknown","member":null},
 {"product":"binutils","version":"2.43","file":"/$CK/0-15515648.unknown","member":null},
 {"product":"binutils","version":"2.42","file":"/$CK/17-300.unknown","member":null},
 {"product":"binutils","version":"2.45","file":"/usr/bin/objdump","member":null},
 {"product":"binutils","version":"2.46","file":"/usr/lib/libbfd-2.46-system.so","member":null},
 {"product":"binutils","version":"2.47","file":"/usr/bin/linker","member":null},
 {"product":"zlib","version":"1.2.3","file":"/opt/libvendor_x86_64.so","member":null}
],"skipped":[],"last_file":null,"parser_called":null,"compiler_patterns_match":true}
JSON
owners_tsv > "$C/owners.tsv" <<'OWN'
usr/lib/libowned.so libgcc-s1 12.2.0-14 libgcc-s1 gcc-12
OWN
debian_context "$C"
cp "$C/bin.json" "$C/bin.orig.json"
rc=0; settle "$C/out" "$SETTLE_PY" "$C/bin.json" "$C/record.json" "$C/owners.tsv" "$C/pkg.json" "$C/root" || rc=$?
got="$(graded "$C/bin.json")"
want="$(printf '[%s"gcc@4.3.0:/opt/libmix-a.so,/opt/mix-cc","gcc@4.4.6:/opt/libvendor_x86_64.so [compiler-mark]","binutils@2.42:/boot/vmlinuz-6.12","binutils@2.43:/boot/vmlinuz-6.12","binutils@2.45:/usr/bin/objdump","binutils@2.46:/usr/lib/libbfd-2.46-system.so","binutils@2.47:/usr/bin/linker","gcc@12.1.0:/usr/lib/libgcc_s.so.1","gcc@12.3.0:/usr/lib/libstdc++.so.6.0.30","gcc@12.3.1:/usr/lib/gcc/aarch64-linux-gnu/12/liblto_plugin.so","gcc@12.4.0:/usr/lib/libowned.so","gcc@4.1.2:/usr/lib/libother.so","gcc@9.4.0:/usr/bin/tool","zlib@1.2.3:/opt/libvendor_x86_64.so"]' "$own_want" | jq -c 'sort')"
[ "$rc" = 0 ] && [ "$got" = "$want" ] \
    && pass "binutils read only from the linker a kernel chunk's banner names is left out; gcc read only from a library's GCC mark is kept with bomlens:evidenceGrade=compiler-mark, a finding with another file too without it; gcc's and binutils' own files (also with a target prefix of several parts) and a version no mark gives are kept unmarked" \
    || fail "the compiler rule" "rc $rc, want $want, got $got; $(cat "$C/out")"
grep -q "the linker named in a kernel banner, outside a kernel image" "$C/out" && grep -q "kept 1 gcc finding(s) whose only evidence is the compiler mark" "$C/out" \
    && pass "the scan log says why the linker marks are left out and how many gcc findings rest on the compiler mark" \
    || fail "the scan log does not give the compiler rule" "$(cat "$C/out")"
sed '/^    "compiler",$/d' "$SETTLE_PY" > "$CBT_T/settle-compiler.py"
if cmp -s "$SETTLE_PY" "$CBT_T/settle-compiler.py"; then
    fail "the compiler rule's line was not found in settle-binary-findings.py"
else
    cp "$C/bin.orig.json" "$C/bin-nocompiler.json"
    settle "$CBT_T/settle.out" "$CBT_T/settle-compiler.py" "$C/bin-nocompiler.json" "$C/record.json" "$C/owners.tsv" "$C/pkg.json" "$C/root"
    jq -e 'any(.components[]; .name + "@" + .version == "binutils@2.44")' \
        "$C/bin-nocompiler.json" >/dev/null 2>&1 \
        && pass "without the compiler rule the kernel chunk's linker is kept (the check above depends on it)" \
        || fail "a linker mark is left out even without the compiler rule"
fi
sed 's/^                marked += 1$/                pass/' "$SETTLE_PY" > "$CBT_T/settle-gccmark.py"
if cmp -s "$SETTLE_PY" "$CBT_T/settle-gccmark.py"; then
    fail "the gcc mark's line was not found in settle-binary-findings.py"
else
    cp "$C/bin.orig.json" "$C/bin-nogccmark.json"
    settle "$CBT_T/settle.out" "$CBT_T/settle-gccmark.py" "$C/bin-nogccmark.json" "$C/record.json" "$C/owners.tsv" "$C/pkg.json" "$C/root"
    graded "$C/bin-nogccmark.json" | grep -q 'compiler-mark' \
        && fail "gcc is marked compiler-mark even without the mark's line" \
        || pass "without the gcc mark's line no finding is marked compiler-mark (the check above depends on it)"
fi
# The checkers are not the ones compiler_marks.py copies: nothing goes for a mark.
jq '.compiler_patterns_match = false' "$C/record.json" > "$C/record-differ.json"
cp "$C/bin.orig.json" "$C/bin-differ.json"
settle "$C/differ.out" "$SETTLE_PY" "$C/bin-differ.json" "$C/record-differ.json" "$C/owners.tsv" "$C/pkg.json" "$C/root"
jq -e 'any(.components[]; .name + "@" + .version == "binutils@2.44")
        and (any(.components[].properties[]?; .name == "bomlens:evidenceGrade") | not)' \
    "$C/bin-differ.json" >/dev/null 2>&1 && grep -q "WARN: cve-bin-tool's gcc or binutils checker is not the one" "$C/differ.out" \
    && pass "when the record says the checkers' patterns differ, no mark is left out or marked and the log warns" \
    || fail "a mark was left out with other checker patterns" "$(cat "$C/differ.out")"

# With FW_DROP_OWNED=false the owners file is empty; the list passed beside it
# still tells a file of gcc's own package, also an initramfs copy of one.
CD="$CBT_T/compiler-noowned"
mkdir -p "$CD/root/usr/lib" "$CD/root/boot/initrd.img_extract/usr/lib"
printf '\0GCC: (GNU) 12.4.0\0' > "$CD/root/usr/lib/libowned.so"
printf 'initrd' > "$CD/root/boot/initrd.img"
cp "$CD/root/usr/lib/libowned.so" "$CD/root/boot/initrd.img_extract/usr/lib/libcopy.so"
printf '\0GCC: (GNU) 4.4.6\0' > "$CD/root/usr/lib/libvendor_x86_64.so"
echo '{"components":[{"name":"gcc","version":"12.4.0"},{"name":"gcc","version":"4.4.6"}]}' > "$CD/bin.json"
cat > "$CD/record.json" <<'JSON'
{"findings":[
 {"product":"gcc","version":"12.4.0","file":"/usr/lib/libowned.so","member":null},
 {"product":"gcc","version":"12.4.0","file":"/boot/initrd.img_extract/usr/lib/libcopy.so","member":null},
 {"product":"gcc","version":"4.4.6","file":"/usr/lib/libvendor_x86_64.so","member":null}
],"skipped":[],"last_file":null,"parser_called":null,"compiler_patterns_match":true}
JSON
owners_tsv > "$CD/names.tsv" <<'OWN'
usr/lib/libowned.so libgcc-s1 12.2.0-14 libgcc-s1 gcc-12
OWN
cp "$CD/bin.json" "$CD/bin.orig.json"
settle "$CD/out" "$SETTLE_PY" "$CD/bin.json" "$CD/record.json" "$S/empty.tsv" "$S/nopkg.json" "$CD/root" "$CD/names.tsv"
got="$(graded "$CD/bin.json")"
[ "$got" = '["gcc@12.4.0:/boot/initrd.img,/usr/lib/libowned.so","gcc@4.4.6:/usr/lib/libvendor_x86_64.so [compiler-mark]"]' ] \
    && pass "with FW_DROP_OWNED=false a file of gcc's own package, and its initramfs copy, are not marked compiler-mark; the mark elsewhere is" \
    || fail "the compiler rule with FW_DROP_OWNED=false" "got $got; $(cat "$CD/out")"
cp "$CD/bin.orig.json" "$CD/bin-nonames.json"
settle "$CD/nonames.out" "$SETTLE_PY" "$CD/bin-nonames.json" "$CD/record.json" "$S/empty.tsv" "$S/nopkg.json" "$CD/root"
[ "$(graded "$CD/bin-nonames.json")" = '["gcc@12.4.0:/boot/initrd.img,/usr/lib/libowned.so [compiler-mark]","gcc@4.4.6:/usr/lib/libvendor_x86_64.so [compiler-mark]"]' ] \
    && pass "without the list of owners the same files are marked (the check above depends on it)" \
    || fail "the owners list made no difference" "$(graded "$CD/bin-nonames.json")"

# Native libraries inside a jar cve-bin-tool unpacks itself: the wrapper reads
# each member while it exists and records whether it was read only through the
# mark; settle-binary-findings.py also looks at the member's name.
CM="$CBT_T/compiler-member"
mkdir -p "$CM/root/usr/bin"
{ printf 'FAKE-ARCHIVE /org/sqlite/native/Linux/x86_64/libsqlitejdbc.so\n'; printf '\0GCC: (GNU) 4.9.2\0FAKEVER gcc 4.9.2\n'; } > "$CM/root/usr/bin/app.jar"
{ printf 'FAKE-ARCHIVE /tools/cc1\n'; printf '\0Do not predefine system-specific and GCC-specific macros.\0GCC: (GNU) 4.7.2\0FAKEVER gcc 4.7.2\n'; } > "$CM/root/usr/bin/tools.jar"
{ printf 'FAKE-ARCHIVE /lib/libgcc_s.so.1\n'; printf '\0GCC: (GNU) 3.4.6\0FAKEVER gcc 3.4.6\n'; } > "$CM/root/usr/bin/rt.jar"
{ printf 'FAKE-ARCHIVE /x\n'; printf '\0GNU ld (GNU Binutils for Debian) 2.44) %%s\0FAKEVER binutils 2.44\n'; } > "$CM/root/usr/bin/vmlinuz-chunk"
rc=0; cbt_run "$CM/root" "$CM/record.json" "$CM/cbt.cdx.json" >/dev/null 2>"$CM/err" || rc=$?
got="$(jq -c '[.compiler_patterns_match, ([.findings[] | {file, member, compiler_mark_only}] | sort_by(.file))]' "$CM/record.json" 2>/dev/null)"
want='[true,[{"file":"/usr/bin/app.jar","member":" contains /org/sqlite/native/Linux/x86_64/libsqlitejdbc.so","compiler_mark_only":true},{"file":"/usr/bin/rt.jar","member":" contains /lib/libgcc_s.so.1","compiler_mark_only":true},{"file":"/usr/bin/tools.jar","member":" contains /tools/cc1","compiler_mark_only":false},{"file":"/usr/bin/vmlinuz-chunk","member":" contains /x","compiler_mark_only":true}]]'
[ "$rc" = 0 ] && [ "$got" = "$want" ] \
    && pass "the record says whether an unpacked member's gcc or binutils was read only through the compiler's or linker's mark" \
    || fail "the record of compiler marks in unpacked members" "rc $rc, want $want, got $got; $(cat "$CM/err")"
echo '{"components":[{"name":"gcc","version":"4.9.2"},{"name":"gcc","version":"4.7.2"},{"name":"gcc","version":"3.4.6"},{"name":"binutils","version":"2.44"}]}' > "$CM/bin.json"
settle "$CM/out" "$SETTLE_PY" "$CM/bin.json" "$CM/record.json" "$S/empty.tsv" "$S/nopkg.json" "$CM/root"
got="$(graded "$CM/bin.json")"
[ "$got" = '["gcc@3.4.6:/usr/bin/rt.jar","gcc@4.7.2:/usr/bin/tools.jar","gcc@4.9.2:/usr/bin/app.jar [compiler-mark]"]' ] \
    && pass "gcc's mark in a jar's native library is kept and marked, binutils in an unpacked kernel chunk is left out; a member named as gcc's own file, or with the compiler's own text, is not marked" \
    || fail "the compiler rule on unpacked members" "got $got; $(cat "$CM/out")"
# Installed checkers whose patterns are not compiler_marks.py's copy.
for how in changed missing; do
    rc=0; cbt_run "$CM/root" "$CM/record-$how.json" "$CM/cbt-$how.cdx.json" FAKE_CBT_CHECKERS="$how" >/dev/null 2>"$CM/err-$how" || rc=$?
    if [ "$rc" = 0 ] && jq -e '.compiler_patterns_match == false and all(.findings[]; .compiler_mark_only == false)' "$CM/record-$how.json" >/dev/null 2>&1 \
       && grep -q "WARN cve-bin-tool's .* checker patterns are not the ones compiler_marks.py copies" "$CM/err-$how"; then
        pass "a $how checker turns the compiler rule off in the record, with a warning"
    else
        fail "a $how checker" "rc $rc, $(jq -c '.compiler_patterns_match' "$CM/record-$how.json" 2>/dev/null) $(cat "$CM/err-$how")"
    fi
done
# The wrapper reads a member whole only up to compiler_marks.py's READ_LIMIT.
mkdir -p "$CBT_T/cm-limit"
cp "$CBT_PY" "$ROOT_DIR/docker/lib/identify-kernel-version.py" "$ROOT_DIR/docker/lib/firmware_files.py" "$CBT_T/cm-limit/"
sed 's/^READ_LIMIT = .*/READ_LIMIT = 64/' "$ROOT_DIR/docker/lib/compiler_marks.py" > "$CBT_T/cm-limit/compiler_marks.py"
mkdir -p "$CM/long/usr/bin"
{ printf 'FAKE-ARCHIVE /lib/libvendor.so\n'; printf '\0GCC: (GNU) 4.9.2\0FAKEVER gcc 4.9.2\n'; head -c 100 /dev/zero; } > "$CM/long/usr/bin/long.jar"
{ printf 'FAKE-ARCHIVE /lib/libvendor.so\n'; printf '\0GCC: (GNU) 4.9.3\0FAKEVER gcc 4.9.3\n'; } > "$CM/long/usr/bin/short.jar"
rc=0; env PATH="$CBT_T/bin:$PATH" PYTHONPATH="$CBT_FAKE" python3 "$CBT_T/cm-limit/cve-bin-tool-checkers.py" \
    --root "$CM/long" --record "$CM/long.json" -- --sbom-output "$CM/long.cdx.json" "$CM/long" >/dev/null 2>"$CM/long.err" || rc=$?
got="$(jq -c '[.findings[] | .version + ":" + (.compiler_mark_only | tostring)] | sort' "$CM/long.json" 2>/dev/null)"
[ "$rc" = 0 ] && [ "$got" = '["4.9.2:false","4.9.3:true"]' ] \
    && pass "a member longer than the read limit is not taken as read only through the mark; a shorter one is" \
    || fail "the read limit of the wrapper's member read" "rc $rc, got $got; $(cat "$CM/long.err")"

# Reading a mark or a kernel banner fails: the findings of the file are kept,
# not marked and not left out, and the file is not recorded as skipped.
mkdir -p "$CBT_T/cm-fail"
cp "$CBT_PY" "$ROOT_DIR/docker/lib/firmware_files.py" "$CBT_T/cm-fail/"
sed 's/^READ_LIMIT = .*/READ_LIMIT = 64/' "$ROOT_DIR/docker/lib/compiler_marks.py" > "$CBT_T/cm-fail/compiler_marks.py"
printf '\ndef marks(data):\n    raise ValueError("injected")\n' >> "$CBT_T/cm-fail/compiler_marks.py"
printf 'def banner_linkers(path):\n    raise MemoryError("injected")\n' > "$CBT_T/cm-fail/identify-kernel-version.py"
rc=0; env PATH="$CBT_T/bin:$PATH" PYTHONPATH="$CBT_FAKE" python3 "$CBT_T/cm-fail/cve-bin-tool-checkers.py" \
    --root "$CM/root" --record "$CM/fail.json" -- --sbom-output "$CM/fail.cdx.json" "$CM/root" >/dev/null 2>"$CM/fail.err" || rc=$?
got="$(jq -c '[(.skipped | length), .mark_read_failed, ([.findings[] | .product + ":" + (.compiler_mark_only | tostring) + ":" + (.kernel_linkers | tostring)] | sort)]' "$CM/fail.json" 2>/dev/null)"
[ "$rc" = 0 ] && [ "$got" = '[0,5,["binutils:false:[]","gcc:false:null","gcc:false:null","gcc:false:null"]]' ] \
    && [ "$(grep -c '^WARN reading ' "$CM/fail.err")" = 2 ] \
    && pass "a failed read of a compiler mark or kernel banner keeps the findings unmarked, skips no file, and warns once per kind" \
    || fail "a failed mark read" "rc $rc, got $got; $(cat "$CM/fail.err")"

# The package rule only where the packages are matched against their
# distribution's own vulnerability data.
for c in debian openwrt undetermined disagree otherrelease unknownrelease endedrelease noversion; do
    D="$CBT_T/dist-$c"
    mkdir -p "$D/root/usr/lib" "$D/root/etc"
    printf 'x' > "$D/root/usr/lib/libz.so.1"; printf 'x' > "$D/root/usr/lib/libmine.so"
    echo '{"components":[{"name":"zlib","version":"1.3.1"},{"name":"mine","version":"2.0"}]}' > "$D/bin.json"
    echo '{"findings":[{"product":"zlib","version":"1.3.1","file":"/usr/lib/libz.so.1","member":null},{"product":"mine","version":"2.0","file":"/usr/lib/libmine.so","member":null}],"skipped":[],"last_file":null,"parser_called":null}' > "$D/record.json"
    printf 'usr/lib/libz.so.1\tzlib1g\tzlib\t1:1.3.1-1\nusr/lib/libmine.so\tbusybox\tbusybox\t1.37.0-4\n' > "$D/owners.tsv"
    case "$c" in
        openwrt)
            printf 'ID="openwrt"\nVERSION_ID="25.12.6"\n' > "$D/root/etc/os-release"
            printf 'usr/lib/libz.so.1\tzlib\tzlib\t1.3.1-r1\nusr/lib/libmine.so\tbusybox\tbusybox\t1.37.0-r6\n' > "$D/owners.tsv"
            echo '{"components":[{"name":"zlib","version":"1.3.1-r1","purl":"pkg:apk/openwrt/zlib@1.3.1-r1?arch=x86_64&distro=openwrt-25.12.6"},{"name":"busybox","version":"1.37.0-r6","purl":"pkg:apk/openwrt/busybox@1.37.0-r6?arch=x86_64&distro=openwrt-25.12.6"}]}' > "$D/pkg.json" ;;
        *)
            debian_context "$D"
            [ "$c" = undetermined ] && rm -f "$D/root/etc/os-release"
            [ "$c" = disagree ] && printf 'ID=ubuntu\nVERSION_ID="24.04"\n' > "$D/root/etc/os-release"
            [ "$c" = otherrelease ] && printf 'ID=debian\nVERSION_ID="12"\n' > "$D/root/etc/os-release"
            [ "$c" = noversion ] && printf 'ID=debian\n' > "$D/root/etc/os-release"
            rel=""
            [ "$c" = unknownrelease ] && rel=99
            [ "$c" = endedrelease ] && rel=10
            if [ -n "$rel" ]; then
                printf 'ID=debian\nVERSION_ID="%s"\n' "$rel" > "$D/root/etc/os-release"
                sed "s/distro=debian-13/distro=debian-$rel/g" "$D/pkg.json" > "$D/pkg.json.new" && mv "$D/pkg.json.new" "$D/pkg.json"
            fi ;;
    esac
    settle "$D/out" "$SETTLE_PY" "$D/bin.json" "$D/record.json" "$D/owners.tsv" "$D/pkg.json" "$D/root"
    got="$(jq -c '[.components[] | .name + ":" + ([.properties[]? | select(.name == "bomlens:insidePackage") | .value] | join(","))]' "$D/bin.json" 2>/dev/null)"
    case "$c" in debian) want='["mine:busybox"]' ;; *) want='["zlib:","mine:busybox"]' ;; esac
    if [ "$got" = "$want" ] && { [ "$c" = debian ] || grep -q 'no binary finding is left out for an installed package' "$D/out"; }; then
        case "$c" in
            debian) pass "on Debian, a finding its own package accounts for is left out" ;;
            openwrt) pass "on OpenWrt nothing is left out for an owner, and bomlens:insidePackage is still set" ;;
            undetermined) pass "with no os-release nothing is left out for an owner" ;;
            disagree) pass "when os-release and the package purls disagree nothing is left out for an owner" ;;
            otherrelease) pass "when os-release's VERSION_ID and the purls name different releases nothing is left out for an owner" ;;
            unknownrelease) pass "for a release with no known vulnerability data nothing is left out for an owner" ;;
            endedrelease) pass "for a release past its security support nothing is left out for an owner" ;;
            noversion) pass "with no VERSION_ID in os-release nothing is left out for an owner" ;;
        esac
    else
        fail "the distribution condition ($c)" "want $want, got $got; $(cat "$D/out")"
    fi
done

# A listed release counts to the last day of its security support.
got="$(python3 -I - "$ROOT_DIR/docker/lib/enrich-os-context.py" <<'PY'
import datetime, importlib.util, sys
spec = importlib.util.spec_from_file_location("ctx", sys.argv[1])
ctx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ctx)
last = datetime.date.fromisoformat(ctx.KNOWN_RELEASES["debian"]["12"])
print(ctx.release_is_matched("debian", "12", last),
      ctx.release_is_matched("debian", "12", last + datetime.timedelta(days=1)),
      ctx.release_is_matched("fedora", "42", last))
PY
)"
[ "$got" = "True False False" ] \
    && pass "a release counts to the last day of its security support, and Fedora is not matched" \
    || fail "the release dates were read wrongly" "got $got"

# A record that is not complete leaves the findings as they were, and the step fails.
R="$CBT_T/record"
mkdir -p "$R"
for c in truncated missing stopped parser; do
    cp "$S/bin.orig.json" "$R/bin-$c.json"
    case "$c" in
        truncated) head -c 200 "$S/record.json" > "$R/rec-$c.json" ;;
        missing)   rm -f "$R/rec-$c.json" ;;
        stopped)   jq '.last_file = "/usr/lib/libz.so.1"' "$S/record.json" > "$R/rec-$c.json" ;;
        parser)    jq '.parser_called = "/app/requirements.txt"' "$S/record.json" > "$R/rec-$c.json" ;;
    esac
    python3 "$SETTLE_PY" "$R/bin-$c.json" "$R/rec-$c.json" "$S/owners.tsv" "$S/pkg.json" "$S/root" >/dev/null 2>&1; rc=$?
    if [ "$rc" = 1 ] && cmp -s "$S/bin.orig.json" "$R/bin-$c.json"; then
        pass "a $c record fails the step and leaves the findings as they were"
    else
        fail "a $c record was settled" "rc=$rc"
    fi
done

# --------------------------------------------------------------------------
echo "== package owners carry the names the package goes by =="
body="$(awk '
    /^(owner_names|owned_files|owned_set_of)\(\) \{/ { inside = 1 }
    inside { print }
    inside && $0 == "}" { inside = 0 }
' "$ROOT_DIR/docker/lib/package-owned.sh")"
eval "$body"
# shellcheck disable=SC2034 # read by the functions taken from package-owned.sh above
PACKAGE_OWNED_DIR="$ROOT_DIR/docker/lib"
O="$CBT_T/owners"
mkdir -p "$O/root/usr/lib" "$O/root/var/lib/dpkg/info"
ln -s usr/lib "$O/root/lib"
cat > "$O/syft.json" <<'JSON'
{"artifacts":[
 {"id":"a","name":"util-linux-partx","version":"2.41","type":"apk","purl":"pkg:apk/openwrt/util-linux-partx@2.41",
  "metadata":{"originPackage":"feeds/base/utils/util-linux","files":[{"path":"/usr/sbin/partx"}]}},
 {"id":"b","name":"libdbus-1-3","version":"1.16","type":"deb","purl":"pkg:deb/debian/libdbus-1-3@1.16?upstream=dbus",
  "metadata":{"source":"dbus"}}],
 "files":[{"id":"f1","location":{"path":"/lib/libdbus-1.so.3"}}],
 "artifactRelationships":[{"parent":"b","child":"f1","type":"contains"}]}
JSON
echo '{"components":[{"name":"util-linux-partx","version":"2.41","purl":"pkg:apk/openwrt/util-linux-partx@2.41"},{"name":"libdbus-1-3","version":"1.16","purl":"pkg:deb/debian/libdbus-1-3@1.16?upstream=dbus"}]}' > "$O/cdx.json"
got="$(owner_names "$O/syft.json" "$O/root" "$O/cdx.json" | tr '\t' ' ')"
want="lib/libdbus-1.so.3 libdbus-1-3 dbus 1.16
lib/libdbus-1.so.3 libdbus-1-3 libdbus-1-3 1.16
usr/lib/libdbus-1.so.3 libdbus-1-3 dbus 1.16
usr/lib/libdbus-1.so.3 libdbus-1-3 libdbus-1-3 1.16
usr/sbin/partx util-linux-partx util-linux 2.41
usr/sbin/partx util-linux-partx util-linux-partx 2.41"
[ "$got" = "$want" ] \
    && pass "owner_names gives the package name, its dpkg source, its apk origin, its version and the /usr path" \
    || fail "owner_names gave other names" "$got"
[ "$(owned_files "$O/syft.json" "$O/root" "$O/cdx.json" | tr '\n' ' ')" = "lib/libdbus-1.so.3 usr/lib/libdbus-1.so.3 usr/sbin/partx " ] \
    && pass "owned_files still lists each owned path once" \
    || fail "owned_files changed" "$(owned_files "$O/syft.json" "$O/root" "$O/cdx.json")"
cat > "$O/rpm.json" <<'JSON'
{"artifacts":[{"id":"r","name":"openssl-libs","version":"3.0.7-27.el9","type":"rpm","purl":"pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=rocky-9.4&upstream=openssl-3.0.7-27.el9.src.rpm",
  "metadata":{"files":[{"path":"/usr/lib64/libcrypto.so.3"}]}}]}
JSON
echo '{"components":[{"name":"openssl-libs","version":"3.0.7-27.el9","purl":"pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=rocky-9.4&upstream=openssl-3.0.7-27.el9.src.rpm"}]}' > "$O/rpm.cdx.json"
got="$(owner_names "$O/rpm.json" "" "$O/rpm.cdx.json" | cut -f3 | tr '\n' ' ')"
[ "$got" = "openssl openssl-libs " ] \
    && pass "an rpm package goes by the name of its source package" \
    || fail "the rpm source package name" "$got"
mkdir -p "$O/root/usr/lib/opkg/info"
printf '/usr/bin/dropbear\n' > "$O/root/usr/lib/opkg/info/dropbear.list"
echo '{"components":[{"name":"dropbear","version":"2024","purl":"pkg:opkg/dropbear@2024"}]}' > "$O/opkg.json"
[ "$(owner_names "" "$O/root" "$O/opkg.json" | tr '\t' ' ')" = "usr/bin/dropbear dropbear dropbear 2024" ] \
    && pass "a file opkg's list names is owned by that package" \
    || fail "package_lists.py --names gave another line" "$(owner_names "" "$O/root" "$O/opkg.json")"
# A path with a tab or a line break never enters the ownership list.
T7="$CBT_T/owners-tab"
mkdir -p "$T7/root/var/lib/dpkg/info"
printf '/usr/lib/ok.so\n/usr/lib/a\tusr/lib/libz.so.1\n' > "$T7/root/var/lib/dpkg/info/libx1.list"
cat > "$T7/syft.json" <<'JSON'
{"artifacts":[
 {"id":"x","name":"libx1","version":"1.0","type":"deb","purl":"pkg:deb/debian/libx1@1.0",
  "metadata":{"files":[{"path":"/usr/lib/fine.so"},{"path":"/usr/lib/b\tusr/lib/libssl.so.3"},{"path":"/usr/lib/c\nusr/lib/libcrypto.so.3"}]}}],
 "files":[{"id":"f","location":{"path":"/usr/lib/d\nusr/lib/libm.so"}}],
 "artifactRelationships":[{"parent":"x","child":"f","type":"contains"}]}
JSON
echo '{"components":[{"name":"libx1","version":"1.0","purl":"pkg:deb/debian/libx1@1.0"}]}' > "$T7/cdx.json"
got="$(owner_names "$T7/syft.json" "$T7/root" "$T7/cdx.json" | cut -f1 | sort -u | tr '\n' ' ')"
[ "$got" = "usr/lib/fine.so usr/lib/ok.so " ] \
    && pass "a path with a tab or a line break, from syft or from a package list, is not in the ownership list" \
    || fail "a path with a tab or a line break entered the ownership list" "$got"

# --------------------------------------------------------------------------
echo "== scan-firmware.sh: binary identification, end to end =="
E="$CBT_T/e2e"
mkdir -p "$E/fw/usr/lib" "$E/fw/etc" "$E/stub"
printf 'ID=debian\nVERSION_ID="13"\n' > "$E/fw/etc/os-release"
printf 'FAKEVER zlib 1.3.1\n' > "$E/fw/usr/lib/libz.so.1"
printf 'FAKEVER zlib 1.2.3\n' > "$E/fw/usr/lib/libklibc.so"
printf '\0GCC: (GNU) 12.4.0\0FAKEVER gcc 12.4.0\n' > "$E/fw/usr/lib/libowned.so"
printf '\0GCC: (GNU) 4.4.6\0FAKEVER gcc 4.4.6\n' > "$E/fw/usr/lib/libvendor.so"
cat > "$E/stub/syft" <<'STUB'
#!/bin/sh
for a in "$@"; do
    case "$a" in syft-json=*) cat "$SYFT_STUB_DIR/syft.json" > "${a#syft-json=}" ;; esac
done
cat "$SYFT_STUB_DIR/cdx.json"
STUB
printf '#!/bin/sh\nexit 0\n' > "$E/stub/cve-bin-tool"
chmod +x "$E/stub/syft" "$E/stub/cve-bin-tool"
cat > "$E/syft.json" <<'JSON'
{"artifacts":[
 {"id":"z","name":"zlib1g","version":"1:1.3.1","type":"deb","purl":"pkg:deb/debian/zlib1g@1:1.3.1?distro=debian-13",
  "metadata":{"source":"zlib","files":[{"path":"/usr/lib/libz.so.1"}]}},
 {"id":"k","name":"libklibc","version":"2.0","type":"deb","purl":"pkg:deb/debian/libklibc@2.0?distro=debian-13",
  "metadata":{"source":"klibc","files":[{"path":"/usr/lib/libklibc.so"}]}},
 {"id":"g","name":"libgcc-s1","version":"12.2.0-14","type":"deb","purl":"pkg:deb/debian/libgcc-s1@12.2.0-14?distro=debian-13",
  "metadata":{"source":"gcc-12","files":[{"path":"/usr/lib/libowned.so"}]}}]}
JSON
echo '{"bomFormat":"CycloneDX","components":[{"type":"library","name":"zlib1g","version":"1:1.3.1","purl":"pkg:deb/debian/zlib1g@1:1.3.1?distro=debian-13"},{"type":"library","name":"libklibc","version":"2.0","purl":"pkg:deb/debian/libklibc@2.0?distro=debian-13"},{"type":"library","name":"libgcc-s1","version":"12.2.0-14","purl":"pkg:deb/debian/libgcc-s1@12.2.0-14?distro=debian-13"}]}' > "$E/cdx.json"
fw_scan() { # <out> [env...]
    local out="$1"; shift
    env PATH="$E/stub:$PATH" PYTHONPATH="$CBT_FAKE" SYFT_STUB_DIR="$E" CVE_BIN_TOOL_HOME="$E/no-home" "$@" \
        bash "$SCRIPT" "$E/fw" "$out" 1.0 > "$out.log" 2>&1 \
        || fail "scan-firmware.sh ended with an error" "$(tail -5 "$out.log")"
}
fw_scan "$E/ok.json"
if jq -e '([.components[] | select(.name == "zlib") | .version] == ["1.2.3"])
        and any(.components[]; .name == "zlib" and any(.properties[]?; .name == "bomlens:insidePackage" and .value == "libklibc"))
        and any(.metadata.tools.components[]; .name == "cve-bin-tool")
        and ([.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed")] == [])' "$E/ok.json" >/dev/null 2>&1; then
    pass "the package's own copy is left out, a copy inside another package is kept, and cve-bin-tool is listed"
else
    fail "the finished scan has other binary components" "$(jq -c '[.components[] | {name, version, properties}], .metadata' "$E/ok.json" 2>/dev/null; tail -5 "$E/ok.json.log")"
fi
fw_scan "$E/keep.json" FW_DROP_OWNED=false
[ "$(jq '[.components[] | select(.name == "zlib")] | length' "$E/keep.json" 2>/dev/null)" = 2 ] \
    && pass "FW_DROP_OWNED=false keeps the binary findings a package owns" \
    || fail "FW_DROP_OWNED=false still left out an owned finding"
for f in ok keep; do
    if [ "$(jq -c '[.components[] | select(.name == "gcc") | .version + ([.properties[]? | select(.name == "bomlens:evidenceGrade") | " " + .value] | join(""))] | sort' "$E/$f.json" 2>/dev/null)" = '["12.4.0","4.4.6 compiler-mark"]' ]; then
        pass "the scan ($f) keeps gcc's mark in another library marked compiler-mark, and in a file of gcc's own package unmarked"
    else
        fail "gcc marks in the scan ($f)" "$(jq -c '[.components[] | select(.name == "gcc")]' "$E/$f.json" 2>/dev/null)"
    fi
done
printf 'FAKE-STOP\n' > "$E/fw/usr/lib/stop.so"
fw_scan "$E/stop.json"
if grep -q 'WARN: binary identification (cve-bin-tool) did not finish.*It stopped while reading /usr/lib/stop.so' "$E/stop.json.log" \
   && jq -e '([.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed") | .value] == ["firmware-binaries"])
        and (any(.metadata.tools.components[]; .name == "cve-bin-tool") | not)
        and ([.components[] | select(.name == "zlib")] == [])' "$E/stop.json" >/dev/null 2>&1; then
    pass "a run that did not finish names the file, marks firmware-binaries failed and leaves cve-bin-tool out of the tools"
else
    fail "an unfinished run was not reported" "$(grep -i 'binary' "$E/stop.json.log"; jq -c '.metadata' "$E/stop.json" 2>/dev/null)"
fi
rm -f "$E/fw/usr/lib/stop.so"
printf 'FAKEVER openssl 3.0.1 FAKE-RAISE \377\n' > "$E/fw/usr/lib/libbad.so"
fw_scan "$E/skip.json"
if grep -q 'WARN: binary identification skipped /usr/lib/libbad.so: UnicodeDecodeError' "$E/skip.json.log" \
   && jq -e '([.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed")] == [])
        and any(.metadata.tools.components[]; .name == "cve-bin-tool")
        and any(.components[]; .name == "zlib")' "$E/skip.json" >/dev/null 2>&1; then
    pass "a file skipped by the guard is a warning only: the step is not marked and the tool stays listed"
else
    fail "a skipped file changed the step's outcome" "$(grep -i 'binary' "$E/skip.json.log"; jq -c '.metadata' "$E/skip.json" 2>/dev/null)"
fi
rm -f "$E/fw/usr/lib/libbad.so"
# A failed read of a compiler mark or kernel banner is reported once per scan.
mkdir -p "$E/lib-markfail"
cp -R "$ROOT_DIR/docker/lib/." "$E/lib-markfail/"
# Only the reads under the wrapper fail (it sets argv[0] to cve-bin-tool); the settle step uses the same modules.
cat >> "$E/lib-markfail/compiler_marks.py" <<'PY'

_real_marks = marks
def marks(data):
    import sys
    if sys.argv[0] == "cve-bin-tool":
        raise ValueError("injected")
    return _real_marks(data)
PY
cat >> "$E/lib-markfail/identify-kernel-version.py" <<'PY'

_real_banner_linkers = banner_linkers
def banner_linkers(path):
    import sys
    if sys.argv[0] == "cve-bin-tool":
        raise MemoryError("injected")
    return _real_banner_linkers(path)
PY
{ printf 'FAKE-ARCHIVE /x\n'; printf '\0GCC: (GNU) 4.9.2\0FAKEVER gcc 4.9.2\nFAKEVER binutils 2.44\n'; } > "$E/fw/usr/lib/both.jar"
env PATH="$E/stub:$PATH" PYTHONPATH="$CBT_FAKE" SYFT_STUB_DIR="$E" CVE_BIN_TOOL_HOME="$E/no-home" \
    bash "$E/lib-markfail/scan-firmware.sh" "$E/fw" "$E/markfail.json" 1.0 > "$E/markfail.json.log" 2>&1
if [ "$(grep -c '^\[firmware\] WARN: the compiler marks or kernel banners could not be read for 2 read(s)' "$E/markfail.json.log")" = 1 ] \
   && jq -e '([.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed")] == [])' "$E/markfail.json" >/dev/null 2>&1; then
    pass "a member with a gcc and a binutils finding counts one failed read per kind and the scan says so"
else
    fail "the failed mark read was not reported" "$(cat "$E/markfail.json.log")"
fi
rm -f "$E/fw/usr/lib/both.jar"
# A settle step that is killed, or a record that is not complete, keeps the
# findings as cve-bin-tool reported them and marks the step failed.
unsettled() { # <file>: the scan was reported and kept both findings
    grep -q 'WARN: .*listed as cve-bin-tool reported them' "$1.log" \
    && jq -e '([.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed") | .value] == ["firmware-binaries"])
        and any(.metadata.tools.components[]; .name == "cve-bin-tool")
        and ([.components[] | select(.name == "zlib") | .version] | sort == ["1.2.3","1.3.1"])' "$1" >/dev/null 2>&1
}
for c in killed truncated; do
    mkdir -p "$E/lib-$c"
    cp -R "$ROOT_DIR/docker/lib/." "$E/lib-$c/"
    case "$c" in
        killed)
            printf 'import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n' > "$E/lib-$c/settle-binary-findings.py" ;;
        truncated)
            mv "$E/lib-$c/cve-bin-tool-checkers.py" "$E/lib-$c/cve-bin-tool-checkers-real.py"
            cat > "$E/lib-$c/cve-bin-tool-checkers.py" <<'PY'
import os, runpy, sys
rec = sys.argv[sys.argv.index("--record") + 1]
sys.argv[0] = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cve-bin-tool-checkers-real.py")
code = 0
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
except SystemExit as exc:
    code = exc.code
with open(rec, "rb") as fh:
    data = fh.read()
with open(rec, "wb") as fh:
    fh.write(data[: len(data) // 2])
sys.exit(code)
PY
            ;;
    esac
    env PATH="$E/stub:$PATH" PYTHONPATH="$CBT_FAKE" SYFT_STUB_DIR="$E" CVE_BIN_TOOL_HOME="$E/no-home" \
        bash "$E/lib-$c/scan-firmware.sh" "$E/fw" "$E/$c.json" 1.0 > "$E/$c.json.log" 2>&1
    if unsettled "$E/$c.json"; then
        pass "a $c settle step marks firmware-binaries failed and keeps the findings unfiltered"
    else
        fail "a $c settle step went unreported or lost the findings" "$(grep -i 'binary' "$E/$c.json.log"; jq -c '[.components[] | .name + "@" + (.version // "")], .metadata' "$E/$c.json" 2>/dev/null)"
    fi
done
printf 'flask==1.0\n' > "$E/fw/usr/lib/requirements.txt"
fw_scan "$E/parser.json" FAKE_CBT_CALLS_PARSE=1
if jq -e '([.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed") | .value] == ["firmware-binaries"])
        and (any(.metadata.tools.components[]; .name == "cve-bin-tool") | not)
        and ([.components[] | select(.name == "zlib")] == [])' "$E/parser.json" >/dev/null 2>&1; then
    pass "a run in which a parser was called is a run that did not finish"
else
    fail "a parser call did not fail the step" "$(grep -i 'binary' "$E/parser.json.log"; jq -c '.metadata' "$E/parser.json" 2>/dev/null)"
fi
rm -f "$E/fw/usr/lib/requirements.txt"
# cve-bin-tool 3.4 ends a finished scan with 0 or 1 (CVEs found); any other
# exit code fails the step even when the SBOM and the record are complete.
fw_scan "$E/exit1.json" FAKE_CBT_EXIT=1
fw_scan "$E/exit2.json" FAKE_CBT_EXIT=2
if jq -e '([.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed")] == [])
        and any(.components[]; .name == "zlib")' "$E/exit1.json" >/dev/null 2>&1 \
   && jq -e '([.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed") | .value] == ["firmware-binaries"])
        and ([.components[] | select(.name == "zlib")] == [])' "$E/exit2.json" >/dev/null 2>&1 \
   && grep -q 'did not finish (exit code 2)' "$E/exit2.json.log"; then
    pass "cve-bin-tool's exit code 1 is a finished run; another code fails the step though both files are complete"
else
    fail "cve-bin-tool's exit code was not read" "$(grep -i 'binary' "$E/exit1.json.log" "$E/exit2.json.log")"
fi
# The unsquashfs fallback: a stand-in unsquashfs writes a tree with absolute
# links and then fails, as a partly read image does. The links syft is handed
# stay inside the tree.
F="$CBT_T/fallback"
mkdir -p "$F/stub" "$F/sq/bin" "$F/sq/etc"
: > "$F/sq/bin/busybox"; echo fallback > "$F/sq/etc/passwd"
ln -s /bin/busybox "$F/sq/bin/sh"; ln -s /etc/passwd "$F/sq/etc/pw"; ln -s ../../../../../../etc/hostname "$F/sq/etc/up"
printf 'hsqs fake image\n' > "$F/fw.bin"
cat > "$F/stub/unsquashfs" <<STUB
#!/bin/sh
while [ \$# -gt 0 ]; do [ "\$1" = -d ] && { shift; mkdir -p "\$1"; cp -a "$F/sq/." "\$1/"; }; shift; done
exit 1
STUB
printf '#!/bin/sh\necho "Squashfs filesystem, little endian, version 4.0"\n' > "$F/stub/file"
cat > "$F/stub/syft" <<'STUB'
#!/bin/sh
for a in "$@"; do
    case "$a" in
        dir:*) d="${a#dir:}"; { readlink "$d/bin/sh"; cat "$d/etc/pw"; if [ -L "$d/etc/up" ]; then readlink "$d/etc/up"; else echo up-removed; fi; } > "$FALLBACK_LOG" ;;
        syft-json=*) echo '{"artifacts":[]}' > "${a#syft-json=}" ;;
    esac
done
echo '{"bomFormat":"CycloneDX","components":[]}'
STUB
chmod +x "$F/stub/unsquashfs" "$F/stub/file" "$F/stub/syft"
command -v unblob >/dev/null 2>&1 && echo "  NOTE: unblob is installed here; the fallback may not run"
env PATH="$F/stub:$E/stub:$PATH" PYTHONPATH="$CBT_FAKE" FALLBACK_LOG="$F/seen" CVE_BIN_TOOL_HOME="$E/no-home" \
    bash "$SCRIPT" "$F/fw.bin" "$F/out.json" 1.0 > "$F/log" 2>&1 \
    || fail "scan-firmware.sh ended with an error on the fallback image" "$(tail -5 "$F/log")"
if [ "$(tr '\n' ' ' < "$F/seen" 2>/dev/null)" = "busybox fallback hostname " ] \
   && grep -q 'falling back to unsquashfs' "$F/log"; then
    pass "the unsquashfs fallback's tree has its links pointed inside it, even when unsquashfs fails"
else
    fail "the unsquashfs fallback's tree kept links leading out of it" "$(cat "$F/seen" 2>&1); $(grep firmware "$F/log" | head -8)"
fi
jq -e '[.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed" and .value == "firmware-links")] == []' "$F/out.json" >/dev/null 2>&1 \
    && pass "a scan whose links were all handled records no firmware-links step" \
    || fail "firmware-links was recorded for a scan whose links were handled" "$(jq -c '.metadata.properties' "$F/out.json" 2>&1)"
# The helper fails (a stand-in python3 refuses to run it): every link in the
# tree is removed and the SBOM records the step firmware-links.
REAL_PY="$(command -v python3)"
cat > "$F/stub/python3" <<STUB
#!/bin/sh
case "\$1" in */contain-links.py) exit 1 ;; esac
exec "$REAL_PY" "\$@"
STUB
chmod +x "$F/stub/python3"
env PATH="$F/stub:$E/stub:$PATH" PYTHONPATH="$CBT_FAKE" FALLBACK_LOG="$F/seen" CVE_BIN_TOOL_HOME="$E/no-home" \
    bash "$SCRIPT" "$F/fw.bin" "$F/out2.json" 1.0 > "$F/log2" 2>&1 \
    || fail "scan-firmware.sh ended with an error when the link helper failed" "$(tail -5 "$F/log2")"
if [ "$(tr '\n' ' ' < "$F/seen" 2>/dev/null)" = "up-removed " ] \
   && grep -q 'could not be pointed inside it, so they are removed' "$F/log2" \
   && jq -e '[.metadata.properties[]? | select(.name == "bomlens:pipeline-step-failed") | .value] | index("firmware-links") != null' "$F/out2.json" >/dev/null 2>&1; then
    pass "when the link helper fails, the links are removed and the SBOM records firmware-links"
else
    fail "a failed link helper was not recorded in the SBOM" "$(cat "$F/seen" 2>&1); $(jq -c '.metadata.properties' "$F/out2.json" 2>&1); $(grep -i link "$F/log2" | head -5)"
fi

rm -rf "${CBT_T:?}"

echo
echo "== summary: $PASS passed, $FAIL failed =="
[ "$FAIL" -eq 0 ]
