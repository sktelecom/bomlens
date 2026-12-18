#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# package-owned.sh: which files an installed package already accounts for, and
# what that means for the components read from single files. Sourced by
# scan-firmware.sh (a firmware image or a root filesystem without a package
# database) and by entrypoint.sh (ROOTFS and IMAGE, where syft reads the
# package database itself).
#
# Two passes report components from single files with no version: syft's kernel
# module cataloger (one component per .ko) and identify-elf-presence.py (a
# library proved present by its SONAME). On an image with a package database the
# same files belong to an installed package that carries a name and a version,
# so the file-level record says nothing the package does not: OpenWrt 25.12
# ships each kernel module in its own kmod-* apk package and musl in `libc`, and
# a Debian kernel package owns the 3,000-odd modules under its release. A
# component whose every file is owned by a package is dropped. A kernel module
# no package owns keeps its place, with the kernel version syft read from its
# vermagic as its version: an in-tree module is built from that kernel release,
# and an out-of-tree one (a vendor's driver) is still listed for review.
#
# The owned paths come from three places:
#   - syft's package records in its syft-json output (apk, dpkg, rpm, alpm and
#     the rest keep a file list);
#   - opkg's per-package `.list` files, which syft does not read;
#   - the `file` components of the CycloneDX SBOM itself: syft lists the files
#     a package owns there, by their real path. This is the only source in a
#     ROOTFS or IMAGE scan, and the one that survives a merged-/usr layout.
# A package database records the path the package installed to (/lib/modules/
# on Debian 12), while the scan reads the file where it is (/usr/lib/modules/,
# since /lib is a symbolic link to usr/lib). When the root's top-level lib, bin,
# sbin, lib32, lib64 or libx32 is such a link, the /usr form of each listed path
# is owned too.

# owned_files <syft-json> <root> [cdx]: the paths, relative to <root> and
# without a leading slash, that an installed package lists as its own. Either
# of <syft-json> and <cdx> may be empty or missing; <root> may be empty when no
# directory is at hand (an image read by reference).
owned_files() {
    local syft_json="$1" root="$2" cdx="${3:-}" d top merged=""
    if [ -n "$root" ] && [ -d "$root" ]; then
        for top in lib bin sbin lib32 lib64 libx32; do
            if [ -L "$root/$top" ]; then
                case "$(readlink "$root/$top" 2>/dev/null)" in
                    "usr/$top"|"/usr/$top"|"./usr/$top"|"usr/$top/"|"/usr/$top/") merged="$merged $top" ;;
                esac
            fi
        done
    fi
    {
        if [ -n "$syft_json" ] && [ -s "$syft_json" ]; then
            jq -r '.artifacts[]? | (.metadata.files // [])[]? | .path // empty' "$syft_json" 2>/dev/null || true
        fi
        if [ -n "$cdx" ] && [ -s "$cdx" ]; then
            jq -r '.components[]? | select(.type == "file") | .name // empty' "$cdx" 2>/dev/null || true
        fi
        if [ -n "$root" ]; then
            for d in "$root/usr/lib/opkg/info" "$root/var/lib/opkg/info" "$root/lib/opkg/info"; do
                [ -d "$d" ] || continue
                find "$d" -maxdepth 1 -type f -name '*.list' -exec cat {} + 2>/dev/null || true
            done
        fi
    } | sed -e 's#^/*##' -e 's#[[:space:]]*$##' | awk 'NF' \
      | awk -v merged="$merged" '
            BEGIN { n = split(merged, m, " "); for (i = 1; i <= n; i++) top[m[i]] = 1 }
            { print; split($0, p, "/"); if (p[1] in top) print "usr/" $0 }' \
      | sort -u
}

# owned_set <syft-json> <root> <out> [cdx]: owned_files as a JSON object,
# path -> true.
owned_set() {
    owned_files "$1" "$2" "${4:-}" | jq -R -s 'split("\n") | map(select(. != "") | {key: ., value: true}) | from_entries' > "$3" 2>/dev/null \
        || echo '{}' > "$3"
}

# settle_kernel_modules <cdx> <owned-set>: drop the kernel module components
# whose .ko file a package owns; give the rest the kernel version and a purl
# that carries it. In place; the file is left as it was if jq fails.
settle_kernel_modules() {
    local cdx="$1" owned="$2"
    [ -s "$cdx" ] || return 0
    jq --slurpfile o "$owned" '
        ($o[0] // {}) as $owned
        | def prop($n): first(.properties[]? | select(.name == $n) | .value) // null;
          def kmod: prop("syft:package:type") == "linux-kernel-module";
          def ko_path: (first(.properties[]? | select(.name | test("^syft:location:[0-9]+:path$")) | .value)
                        // prop("syft:metadata:path") // "") | ltrimstr("/");
        if (.components | type) != "array" then . else
        ([.components[] | select(kmod and (ko_path as $p | $p != "" and ($owned[$p] // false))) | .["bom-ref"] // empty]) as $gone
        | .components |= map(
            if kmod | not then .
            elif (ko_path as $p | $p != "" and ($owned[$p] // false)) then empty
            elif ((.version // "") == "") and ((prop("syft:metadata:kernelVersion") // "") | test("^[0-9]")) then
                prop("syft:metadata:kernelVersion") as $kv
                | .version = $kv
                | if ((.purl // "") | test("^pkg:generic/[^@?#]+([?#].*)?$"))
                  then .purl = ((.purl | capture("^(?<h>pkg:generic/[^@?#]+)(?<t>.*)$")) | .h + "@" + ($kv | @uri) + .t)
                  else . end
            else . end)
        | if ($gone | length) == 0 or ((.dependencies | type) != "array") then . else
            ($gone | map({key: ., value: true}) | from_entries) as $g
            | .dependencies |= map(select(($g[.ref] // false) | not)
                                   | if (.dependsOn | type) == "array" then .dependsOn |= map(select(($g[.] // false) | not)) else . end)
          end
        end' "$cdx" > "$cdx.tmp" 2>/dev/null && mv "$cdx.tmp" "$cdx" || rm -f "$cdx.tmp"
}

# drop_owned_presence <comps-json> <owned-set>: drop the presence-only
# components (an array, identify-elf-presence.py's output) every file of which a
# package owns. In place.
drop_owned_presence() {
    local comps="$1" owned="$2"
    [ -s "$comps" ] || return 0
    jq --slurpfile o "$owned" '
        ($o[0] // {}) as $owned
        | map(select(
            ([.evidence.occurrences[]? | .location // empty | ltrimstr("/")]) as $files
            | (($files | length) > 0 and all($files[]; $owned[.] // false)) | not))' \
        "$comps" > "$comps.tmp" 2>/dev/null && mv "$comps.tmp" "$comps" || rm -f "$comps.tmp"
}

# kernel_module_count <cdx>: how many kernel module components the SBOM lists.
kernel_module_count() {
    jq '[.components[]? | select(any(.properties[]?; .name == "syft:package:type" and .value == "linux-kernel-module"))] | length' "$1" 2>/dev/null || echo 0
}

# settle_scanned_modules <cdx> <root> <label>: the ROOTFS and IMAGE form of the
# firmware step above, for an SBOM syft wrote from a package database. <root>
# is the scanned directory, or empty for an image read by reference (then the
# SBOM's own file components are the only ownership record). Prints what it
# left out. FW_DROP_OWNED=false turns it off, as for a firmware scan.
settle_scanned_modules() {
    local cdx="$1" root="$2" label="$3" owned before after
    [ "${FW_DROP_OWNED:-true}" != "false" ] || return 0
    [ -s "$cdx" ] || return 0
    before=$(kernel_module_count "$cdx")
    [ "${before:-0}" -gt 0 ] || return 0
    owned="$(mktemp 2>/dev/null)" || return 0
    owned_set "" "$root" "$owned" "$cdx"
    settle_kernel_modules "$cdx" "$owned"
    rm -f "$owned"
    after=$(kernel_module_count "$cdx")
    if [ "$before" != "$after" ]; then
        echo "[$label] left out $((before - after)) kernel module(s) whose files an installed package owns; the package is listed instead."
    fi
}
