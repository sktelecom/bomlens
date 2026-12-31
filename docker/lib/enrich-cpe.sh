#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# enrich-cpe.sh — attach a normalized cpe:2.3 AND a confirmed SPDX license to
# whitelisted components so the NOTICE / license distribution are not blank for
# famous OSS and the CPE identifier is correct for SBOM consumers that key on it.
#
# Usage: enrich-cpe.sh <sbom.json>
#
# NOTE ON CVE MATCHING: `trivy sbom` matches components by PURL (and, for distro
# packages, by an operating-system component — see enrich-os-context.py), NOT by
# `component.cpe`. A CPE attached here is therefore not a Trivy input on its own
# and does not by itself produce findings; measurements confirmed a CPE-only
# component (e.g. openssl@1.0.1f) yields 0 Trivy findings (issue #458). Distro CVE
# matching comes from the synthesized OS component. For a firmware, rootfs or
# binary scan, match-cpe-index.sh runs after this step and matches the CPE of a
# component with no package purl against the bundled NVD index, so a CPE added
# here does produce findings there. The CPE also stays for consumers that read it.
#
# Why: firmware / image / rootfs SBOMs carry no license for famous OSS, and their
# CPEs (where present) carry distro-suffixed versions. Fixed here for WHITELISTED
# component names only (cpe-name-map.json):
#
#   (a) No cpe at all. A component with name+version but no purl/cpe carries no
#       usable identifier. We synthesize
#         cpe:2.3:a:<vendor>:<product>:<version>:*:*:*:*:*:*:*
#       so the SBOM records a correct, NVD-shaped CPE for that component.
#
#   (b) A cpe whose VERSION carries a distro package-revision suffix. syft labels
#       OpenWRT/Buildroot/Alpine packages with versions like `1.30.1-5`, `2.80-15`
#       or `1.36.1-r2` (upstream version + a distro rebuild count), and deb/rpm
#       packages carry their own package-manager revision the same way (see (d)
#       below for exactly how each format is parsed). NVD's CPE version is the
#       bare upstream version. For whitelisted names we rewrite the cpe's version
#       to the upstream prefix (revision suffix stripped) AND, when vendor/product
#       disagree with our curated map, correct them, so the recorded CPE is the
#       NVD-canonical identifier.
#
#   (c) No license. syft reads name+version from opkg/dpkg entries but not the
#       license metadata, so famous OSS (busybox, dropbear, dnsmasq, ...) arrive
#       license-null. For a whitelisted name that carries a confirmed `spdx_license`
#       AND only when the component has no license yet, we fill CycloneDX
#       licenses[] from the curated SPDX id/expression. A pre-existing license
#       (e.g. one syft did populate) is NEVER overwritten — syft is trusted.
#       A project whose license changed at a known release (libpng 1.6.36, fmt
#       7.0.0) lists the change in spdx_license_since; the version picks the
#       license, and a version that is not dotted numbers gets none. An entry
#       with purl_types applies only to those ecosystems (and to no purl).
#
#   (d) A deb/rpm/apk library's cpe VERSION still carries the distro revision even
#       when the NAME is not in the whitelist. syft's deb/apk catalogers build the
#       whole cpe as vendor=product=<package name> (self-referential -- not a real
#       vendor, left alone by this script; see below), and its rpm cataloger reads
#       the package's own Vendor header, which is a real vendor string but the
#       version is still the raw distro one either way. Stripping only the version,
#       for EVERY deb/rpm/apk library component (not just whitelisted names), is
#       safe in a way a vendor/product guess is not: it only removes characters
#       from an existing, already-correct name, so the worst outcome is still no
#       match, never a match against the wrong project. Format-specific, narrow
#       rules only (unmatched versions are left exactly as syft produced them):
#         deb: a leading "<digits>:" epoch is dropped, then a trailing
#              "-<revision>" is dropped where <revision> starts with a digit
#              (Debian policy: the debian revision is everything after the LAST
#              "-", and always starts with an upstream-supplied digit) --
#              5.2.15-2+b13 -> 5.2.15, 1:2.38.1-5+deb12u3 -> 2.38.1. A version
#              with no "-" at all (e.g. base-files' 13ubuntu10.4) has no revision
#              to remove under this rule and is left untouched.
#         rpm: the same "epoch:" and trailing "-<revision>" shape, since RPM
#              release tags (.el9, .fc41, .el9_1) sit inside that same trailing
#              segment: 3.0.7-104.el9 -> 3.0.7, 1.5.0-8.fc41 -> 1.5.0.
#         apk: the existing "-r<digits>" rule (unchanged), e.g. 1.36.1-r31 ->
#              1.36.1.
#       The vendor/product syft already set (self-referential or, for rpm, the
#       real Vendor header) are NEVER changed by this step -- only cpe-name-map.json
#       corrects those, and only for names a person has verified. A component this
#       step touches gets `bomlens:cpeSource=distro-version-strip`, distinct from
#       `name-map`, so a reader can tell "version cleaned up, identity as syft/RPM
#       gave it" apart from "identity corrected against a verified project".
#
# Accuracy first: a name->CPE guess (or a version rewrite, or a license) for an
# UNKNOWN component invents false-positives (a wrong vuln or a wrong license is
# worse than an empty result), so vendor/product are ONLY touched for whitelisted
# names, and only licenses confirmed against the upstream project are listed in
# the map. Versions that are not CPE-safe (after stripping, for (d); before, for
# the whitelist path) are left as-is, and the version field is always re-escaped
# per CPE 2.3 formatted-string binding (syft itself escapes special characters
# there -- e.g. a debian epoch colon comes out as `1\:2.38.1...` -- so a
# stripped/rebuilt version has to be re-escaped the same way, not concatenated
# raw). This step never touches `.version` or `.purl`: those are the scanner's
# own record of what was actually installed, including the distro revision, and
# Trivy's purl+OS-context matching (see the top of this file) depends on that
# revision being present verbatim.
#
# Generic by design: applies to any CycloneDX SBOM (FIRMWARE, IMAGE, ROOTFS, ...).
set -e

SBOM="$1"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ -z "$SBOM" ] || [ ! -f "$SBOM" ]; then
    echo "[cpe] SBOM file not found: $SBOM" >&2
    exit 1
fi
if ! jq empty "$SBOM" 2>/dev/null; then
    echo "[cpe] WARN: $SBOM is not valid JSON; skipping CPE enrichment" >&2
    exit 0
fi

MAP_FILE="$SCRIPT_DIR/cpe-name-map.json"
if [ ! -f "$MAP_FILE" ]; then
    echo "[cpe] WARN: cpe-name-map.json not found; skipping CPE enrichment" >&2
    exit 0
fi
# Drop the documentation key(s) so the lookup map holds only real entries.
CMAP=$(jq 'with_entries(select(.key | startswith("_") | not))' "$MAP_FILE" 2>/dev/null || echo '{}')

TMP="$(mktemp)"
# CPE-safe version guard: a ':' (cpe field separator), space, or wildcard (*/?) in
# the version would shift or break the 13-field cpe:2.3 grammar and could make
# Trivy reject the whole SBOM. Same guard as normalize-sbom.sh's vendored fix.
#
# upstream_ver: strip a SINGLE trailing distro package-revision segment so the
# CPE version matches NVD. OpenWRT/Buildroot append `-<rebuild>` and OpenWRT/Alpine
# an `-r<rebuild>` to the upstream version (1.30.1-5 -> 1.30.1, 2.80-15 -> 2.80,
# 1.36.1-r2 -> 1.36.1). We only strip `-<digits>` or `-r<digits>` at the very end
# (a conservative rule): any other non-numeric suffix (e.g. -rc1, -beta) is a real
# upstream qualifier and is kept. Applied to whitelisted names only.
# has_license: true when the component already carries any usable license entry
# (an id, a name, or an SPDX expression). We only fill a license when this is
# false, so syft-populated licenses are never overwritten.
#
# spdx_licenses(s): a confirmed SPDX expression containing " OR "/" AND " (a dual
# or multi-license) becomes a single {expression:...} entry; a bare id becomes
# {license:{id:...}}. Matches CycloneDX licenses[] shape used downstream.
if jq --argjson cmap "$CMAP" '
  def safe_ver(v): (v // "") | test("^[A-Za-z0-9][A-Za-z0-9_.+-]*$");
  def upstream_ver(v): (v // "") | sub("-r?[0-9]+$"; "");

  # A git commit id is not a release. Build tools that record a source tree by
  # commit (AOSP, some vendored trees) put one in .version; writing it into a CPE
  # version replaces a real release number (haxx:curl:8.16.0) with a string no
  # advisory range can compare. 40/64 hex digits are always a commit id; a shorter
  # run of 7 to 39 hex digits counts when it holds a letter a-f (deadbee, 1a2b3c4d).
  # A string of digits only (20240101) stays a version.
  def commit_like(v): (v // "") | test("^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
    or (test("^[0-9a-fA-F]{7,39}$") and test("[a-fA-F]"));

  # CPE 2.3 formatted-string escaping for the narrow set of characters real
  # package versions actually use (epoch colon, deb "+build" markers, the "~"
  # Debian uses for pre-release ordering) plus a literal backslash. unescape is
  # generic (drop the backslash before any escaped character) so it round-trips
  # whatever escape() produced, or whatever syft produced, without needing to
  # enumerate every WFN special character the syft escaper might use.
  def cpe_unescape: gsub("\\\\(?<c>.)"; "\(.c)");
  def cpe_escape: gsub("(?<c>[\\\\:+~])"; "\\\(.c)");

  # The purl scheme names the package format directly (pkg:deb/..., pkg:rpm/...,
  # pkg:apk/...); "" for no purl or an unrecognized scheme.
  def purl_ecosystem: (.purl // "") | (capture("^pkg:(?<t>[A-Za-z0-9.+-]+)/")? // {}) | (.t // "") | ascii_downcase;

  # See (d) above for the exact per-format rule and why it is safe to apply
  # beyond the whitelist. $v unchanged (and callers must then leave the cpe
  # alone) when it does not match the revision shape for that format.
  def strip_distro_revision($eco; $v):
    if $eco == "deb" then
      ($v | sub("^[0-9]+:"; "") | sub("-[0-9][A-Za-z0-9.+~]*$"; ""))
    elif $eco == "rpm" then
      ($v | sub("^[0-9]+:"; "") | sub("-[0-9][A-Za-z0-9._]*$"; ""))
    elif $eco == "apk" then
      ($v | sub("-r[0-9]+$"; ""))
    else $v end;

  def has_license: ((.licenses // []) | type=="array")
    and ((.licenses // []) | any(
      ((.license.id // "") != "") or
      ((.license.name // "") != "") or
      ((.expression // "") != "")));
  # Dotted-number version as a list of numbers, or null when it is not one.
  def ver_nums(v): (v // "") | if test("^[0-9]+(\\.[0-9]+)*$") then [splits("\\.") | tonumber] else null end;
  # The license for this version: spdx_license_since names the releases at
  # which it changed (the last one at or below the version wins), spdx_license
  # the one before. A version that cannot be compared gets none.
  def license_for($m; $v):
    if (($m.spdx_license_since // []) | length) == 0 then ($m.spdx_license // "")
    else ver_nums($v) as $n
      | if $n == null then ""
        else ([ $m.spdx_license_since[] | select(ver_nums(.since) as $s | $s != null and $s <= $n) | .license ] | last)
             // ($m.spdx_license // "")
        end
    end;
  def spdx_licenses($s):
    if ($s | test(" OR | AND "))
    then [ { expression: $s } ]
    else [ { license: { id: $s } } ] end;

  # A producer that identified the component can also have decided that no
  # identifier is safe for it, and says so with bomlens:cpeUnmapped. Matching on
  # the name here would overrule that from further away with less information.
  # Measured: a firmware carries uClibc 1.0.22, which is uClibc-ng, and the name
  # map turns any component called uclibc into uclibc:uclibc, which would hand it
  # the advisories of a different project.
  # (No apostrophes in this block: the whole jq program is single-quoted here.)
  def cpe_withheld: any((.properties // [])[];
                        .name == "bomlens:cpeUnmapped" and .value == "true");

  # A Linux kernel module is not a product, and the CPE syft gives it is built
  # out of the module name: 8021q.ko becomes cpe:2.3:a:8021q:8021q:1.8, and the
  # 1.8 is the modules own modinfo field rather than a release of anything. Most
  # of those names match nothing in the index, which is why this has cost nothing
  # so far, but the collisions are real. A MikroTik image carries a wireguard
  # module at 1.0.0 and wireguard:wireguard is in the index with rows at 0.5.3;
  # only the version kept them apart. This project does not attach an identifier
  # it cannot justify, and there is no reason to keep one either.
  #
  # The module itself is kept. It is a real file, its licence is real, and the
  # kernel it belongs to is reported separately with its own version. What goes
  # is the guess about its identity, marked the way a producer marks one so
  # nothing downstream puts it back.
  def kernel_module: any((.properties // [])[];
                         .name == "syft:package:type" and .value == "linux-kernel-module");

  # Every component at any depth: a components array nested in a component
  # (a received SBOM, a merge, a container or firmware layer) is walked the
  # same way. An entry that is not an object is left in place.
  def each_component(f):
    if type == "array"
    then map(if type != "object" then .
             else (f | if (.components | type) == "array" then .components |= each_component(f) else . end)
             end)
    else . end;

  (.components) |= each_component(
    (if kernel_module and ((.cpe // "") != "")
     then del(.cpe)
          | .properties = (((.properties // [])
              | map(select(.name != "bomlens:cpeUnmapped" and .name != "bomlens:cpeSource")))
              + [{name:"bomlens:cpeUnmapped", value:"true"},
                 {name:"bomlens:cpeSource", value:"withheld-kernel-module"}])
     else . end)
    | (((.name // "") | ascii_downcase)) as $n
    # The scanned file itself, kept under the product root (bomlens:scan-target,
    # stamp-metadata.sh --keep-target), is named after the file, not a project.
    # The mark is honoured only in a run that wrote it (sp_marks_target in
    # source-project.jq).
    # A project of a multi-ecosystem source tree (bomlens:source-project) is
    # first-party work, often named after the scanned folder. The mark is
    # honoured only in a source scan of this run (sp_marks_trusted in
    # source-project.jq): in a received SBOM the component is mapped.
    | (if (((.type // "") | IN("container", "firmware", "file", "device", "platform")) and any(.properties[]?; .name == "bomlens:scan-target" and .value == "true")
           and (($ENV.MODE // "") | IN("IMAGE", "BINARY", "FIRMWARE", "MERGE")))
          or (any(.properties[]?; .name == "bomlens:source-project" and .value == "true") and (($ENV.MODE // "") | . == "" or . == "SOURCE" or . == "POSTPROCESS")) then null else $cmap[$n] end) as $m
    | (purl_ecosystem) as $eco
    # An entry limited to some purl types does not apply to a package of another
    # ecosystem that shares the name.
    | (if ($m != null) and (($m.purl_types // null) != null) and ($eco != "")
          and (($m.purl_types | index($eco)) == null) then null else $m end) as $m
    # An entry without purl_types names a C/system project (openssl, zlib, bash).
    # The name alone does not say that a package of a language ecosystem is that
    # project: the Rust crate openssl is bindings to it, and pypi/npm/gem packages
    # share names such as zlib, expat, ntp or sudo. Such a package gets no entry
    # (and so no name-list CPE or license) unless the entry lists its purl type in
    # purl_types. Every other type keeps the match: system package managers (deb,
    # rpm, apk, alpm, opkg, openwrt, yocto, nix, gnu), conan and conda (their
    # zlib and openssl are the C libraries), generic, github, sourceforge, bitnami,
    # swid and no purl at all. docker and oci are blocked: an image tag is not a
    # project release, and the image license is not the project license.
    | (if ($m != null) and (($m.purl_types // null) == null) and ($eco != "")
          and ((["cargo","npm","pypi","gem","golang","maven","nuget","composer","cocoapods","swift",
                  "pub","hex","cran","hackage","cpan","julia","luarocks","bower","vscode-extension",
                  "huggingface","mlflow","docker","oci"] | index($eco)) != null)
       then null else $m end) as $m
    # (a)+(b) CPE enrichment for whitelisted names. deb/rpm/apk names use the
    # same format-specific revision strip as (d) below; anything else (firmware
    # names with no purl, e.g. OpenWRT/Buildroot) keeps the original generic
    # rule. safe_ver is checked on the STRIPPED result, not the raw version --
    # checking it before stripping would reject e.g. a debian epoch ("1:...")
    # that the strip step is about to remove anyway.
    | (if commit_like(.version) then ""
       elif ($eco == "deb" or $eco == "rpm" or $eco == "apk")
       then strip_distro_revision($eco; .version)
       else upstream_ver(.version) end) as $uv
    | (if ($m != null) and (safe_ver($uv)) and (cpe_withheld | not)
      then
        ("cpe:2.3:a:" + $m.cpe_vendor + ":" + $m.cpe_product + ":" + ($uv | cpe_escape) + ":*:*:*:*:*:*:*") as $cpe
        | (if (.cpe == $cpe) then .   # idempotent: already our cpe
           else
             . + { cpe: $cpe }
             | .properties = (((.properties // []) | map(select(.name != "bomlens:cpeSource")))
                 + [{name:"bomlens:cpeSource", value:"name-map"}])
           end)
      else . end)
    # (d) Version-only cleanup for deb/rpm/apk library components NOT in the
    # name map: vendor/product (self-referential, or the real rpm Vendor header)
    # are left exactly as syft set them. Only fires when the stripped version
    # actually differs (so a version with no matching revision shape leaves the
    # cpe untouched) and the result is still CPE-safe.
    | (if (.type == "library") and ((.cpe // "") != "") and (cpe_withheld | not)
          and (($eco == "deb") or ($eco == "rpm") or ($eco == "apk"))
          and (((.properties // []) | any(.name == "bomlens:cpeSource" and .value == "name-map")) | not)
      then
        (.cpe | [splits("(?<!\\\\):")]) as $fields
        | ($fields[5] // "" | cpe_unescape) as $rawver
        | (strip_distro_revision($eco; $rawver)) as $newver
        | (if ($newver != $rawver) and safe_ver($newver)
           then
             ($fields[0:5] + [($newver | cpe_escape)] + $fields[6:] | join(":")) as $newcpe
             | . + { cpe: $newcpe }
             | .properties = (((.properties // []) | map(select(.name != "bomlens:cpeSource")))
                 + [{name:"bomlens:cpeSource", value:"distro-version-strip"}])
           else . end)
      else . end)
    # (c) License enrichment: only a whitelisted name with a confirmed spdx_license
    # AND no existing license. Idempotent via bomlens:licenseSource=name-map.
    | (if ($m != null) then license_for($m; $uv) else "" end) as $lic
    | (if ($lic != "") and (has_license | not)
      then
        .licenses = spdx_licenses($lic)
        | .properties = (((.properties // []) | map(select(.name != "bomlens:licenseSource")))
            + [{name:"bomlens:licenseSource", value:"name-map"}])
      else . end)
  )
' "$SBOM" > "$TMP" 2>/dev/null; then
    N=$(jq '[.components[]? | objects | recurse(.components | arrays | .[] | objects) | select((.properties // []) | any(
             .name=="bomlens:cpeSource" and .value=="name-map"))] | length' "$TMP" 2>/dev/null || echo 0)
    D=$(jq '[.components[]? | objects | recurse(.components | arrays | .[] | objects) | select((.properties // []) | any(
             .name=="bomlens:cpeSource" and .value=="distro-version-strip"))] | length' "$TMP" 2>/dev/null || echo 0)
    L=$(jq '[.components[]? | objects | recurse(.components | arrays | .[] | objects) | select((.properties // []) | any(.name=="bomlens:licenseSource" and .value=="name-map"))] | length' "$TMP" 2>/dev/null || echo 0)
    K=$(jq '[.components[]? | objects | recurse(.components | arrays | .[] | objects) | select((.properties // []) | any(
             .name=="bomlens:cpeSource" and .value=="withheld-kernel-module"))] | length' "$TMP" 2>/dev/null || echo 0)
    mv "$TMP" "$SBOM"
    echo "[cpe] set/normalized a whitelisted cpe:2.3 on ${N} component(s) for CVE matching."
    if [ "${D:-0}" -gt 0 ]; then
        echo "[cpe] stripped the distro revision from ${D} more deb/rpm/apk cpe(s) (vendor/product left as-is)."
    fi
    echo "[cpe] filled a confirmed SPDX license on ${L} previously license-null whitelisted component(s)."
    if [ "${K:-0}" -gt 0 ]; then
        echo "[cpe] withheld a name-derived cpe from ${K} Linux kernel module(s); the module name is not a product and the kernel is reported separately."
    fi
else
    rm -f "$TMP"
    echo "[cpe] WARN: CPE enrichment jq failed; leaving SBOM unchanged" >&2
fi
