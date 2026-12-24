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
# Two records say which package owns a file:
#   - syft's syft-json output: the file list each package record carries (apk,
#     dpkg, rpm, alpm and the rest keep one), and the "contains" relationship
#     from a package to a file, which names the file by its real path;
#   - the `.list` files syft does not read: opkg's, and dpkg's for a package
#     with no `.md5sums` (package_lists.py).
# Either counts only when the package itself is in the SBOM being settled, a
# `.list` file only for a package of its own kind (an opkg list needs an opkg
# package). A file list outlives its package (a removed package leaves its
# .list behind), and dropping a component on the word of a package the SBOM
# does not list would lose the software altogether. A `file` component of the
# SBOM is not a record of ownership: syft writes one for every file it read a
# component from.
# A package database records the path the package installed to (/lib/modules/
# on Debian 12), while the scan reads the file where it is (/usr/lib/modules/,
# since /lib is a symbolic link to usr/lib). When the root's top-level lib, bin,
# sbin, lib32, lib64 or libx32 is such a link, the /usr form of each listed path
# is owned too.

PACKAGE_OWNED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# owner_names <syft-json> <root> <cdx>: one "<path>TAB<package>TAB<name>TAB<version>"
# line for each file a package listed in <cdx> owns and each name that package
# goes by: its own name, its source package (dpkg), its origin (apk, the last
# part of a path) and the upstream qualifier of its purl. The version is the
# package's own. The path is relative to <root>, without a leading
# slash. <syft-json> may be empty or missing; <root> may be empty when no
# directory is at hand (an image read by reference). Nothing is owned without
# <cdx>.
owner_names() {
    local syft_json="$1" root="$2" cdx="${3:-}" top merged=""
    [ -n "$cdx" ] && [ -s "$cdx" ] || return 0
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
            jq -r --slurpfile c "$cdx" '
                def nv: (.name // "") + "\u0000" + (.version // "");
                # A field with a tab or a line break never enters the list.
                def row: select(all(.[]; type == "string" and (test("[\t\n\r]") | not))) | join("\t");
                def set(f): map(f | select(. != null and . != "") | {key: ., value: true}) | from_entries;
                # An apk origin can be a path in the build tree (OpenWrt:
                # feeds/base/utils/util-linux); its last part names the project.
                def names: [.name, (.metadata | objects | .source, (.originPackage | strings | split("/") | last)),
                            ((.purl // "") | capture("[?&]upstream=(?<u>[^&#@]+)").u // empty
                             | gsub("%2[Ff]"; "/") | split("/") | last
                             # rpm: the source package file, <name>-<version>-<release>.src.rpm
                             | sub("-[^-]+-[^-]+\\.(no)?src\\.rpm$"; ""))]
                           | map(strings | select(. != "")) | unique;
                ([$c[0].components[]?
                  | select(.type != "file" and .type != "operating-system")
                  | select(any(.properties[]?; .name == "syft:package:type" and .value == "linux-kernel-module") | not)]) as $pkgs
                | ($pkgs | set(.purl)) as $purls
                | ($pkgs | set(nv)) as $nvs
                | ([.artifacts[]?
                    | select(.type != "linux-kernel-module")
                    | select(if (.purl // "") != "" then $purls[.purl] // false else $nvs[nv] // false end)]) as $owners
                | ($owners | map(select(.id | type == "string")
                                 | {key: .id, value: (.name as $o | (.version // "") as $v | names | map([$o, ., $v]))})
                   | from_entries) as $ids
                | ([.files[]? | select(.id != null) | {key: .id, value: (.location.path // "")}] | from_entries) as $paths
                | ($owners[] | .name as $o | (.version // "") as $v | names as $n
                   | .metadata | objects | .files | arrays | .[] | objects | .path // empty
                   | . as $p | $n[] | [$p, $o, ., $v] | row),
                  (.artifactRelationships[]? | select(.type == "contains" and ($ids[.parent] // false))
                   | ($paths[.child] // empty) as $p | select($p != "") | $ids[.parent][] | [$p] + . | row)
            ' "$syft_json" 2>/dev/null || true
        fi
        if [ -n "$root" ] && [ -d "$root" ]; then
            python3 "$PACKAGE_OWNED_DIR/package_lists.py" --names "$cdx" "$root" || true
        fi
    } | sed -e 's#^/*##' -e 's#[ \r]*$##' | awk -F'\t' 'NF == 4 && $1 != "" && $3 != ""' \
      | awk -F'\t' -v OFS='\t' -v merged="$merged" '
            BEGIN { n = split(merged, m, " "); for (i = 1; i <= n; i++) top[m[i]] = 1 }
            { print; split($1, p, "/"); if (p[1] in top) print "usr/" $1, $2, $3, $4 }' \
      | sort -u
}

# owned_files <syft-json> <root> <cdx>: the paths, relative to <root> and
# without a leading slash, that a package listed in <cdx> owns (owner_names
# without the names).
owned_files() {
    owner_names "$@" | cut -f1 | sort -u
}

# owned_set <syft-json> <root> <out> <cdx>: owned_files as a JSON object,
# path -> true.
owned_set() {
    owned_files "$1" "$2" "${4:-}" | jq -R -s 'split("\n") | map(select(. != "") | {key: ., value: true}) | from_entries' > "$3" 2>/dev/null \
        || echo '{}' > "$3"
}

# owned_set_of <owners-tsv> <out>: the same object from owner_names' output.
owned_set_of() {
    cut -f1 "$1" 2>/dev/null | jq -R -s 'split("\n") | map(select(. != "") | {key: ., value: true}) | from_entries' > "$2" 2>/dev/null \
        || echo '{}' > "$2"
}

# settle_kernel_modules <cdx> <owned-set>: drop the kernel module components
# whose .ko file a package owns at every recorded location; give the rest the
# kernel version and a purl that carries it. In place; the file is left as it
# was if jq fails.
settle_kernel_modules() {
    local cdx="$1" owned="$2"
    [ -s "$cdx" ] || return 0
    jq --slurpfile o "$owned" '
        ($o[0] // {}) as $owned
        | def prop($n): first(.properties[]? | select(.name == $n) | .value) // null;
          def kmod: prop("syft:package:type") == "linux-kernel-module";
          def ko_paths: [.properties[]? | select(.name | test("^syft:location:[0-9]+:path$")) | .value // ""]
                        | map(ltrimstr("/"));
          def is_owned: ko_paths as $p | ($p | length) > 0 and all($p[]; $owned[.] // false);
        if (.components | type) != "array" then . else
        ([.components[] | select(kmod and is_owned) | .["bom-ref"] // empty]) as $gone
        | .components |= map(
            if kmod | not then .
            elif is_owned then empty
            elif ((.version // "") | . == "" or . == "UNKNOWN") and ((prop("syft:metadata:kernelVersion") // "") | test("^[0-9]")) then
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

# drop_known_versioned <comps-json> <cdx>: drop the components read from a
# version string (identify-version-strings.py) that repeat an installed package
# of <cdx>: the same project (the package's name, its source package
# syft:metadata:source or its purl's upstream qualifier, compared without case,
# a leading "lib" or punctuation) at the same upstream release (the package
# version without its epoch is the string's version, or that followed by "-",
# "+" or "~"). glibc 2.41 repeats libc6 2.41-12, net-tools 2.10 repeats
# net-tools 2.10-1.3; glibc 2.17 in another directory is a second copy and is
# kept. In place.
drop_known_versioned() {
    local comps="$1" cdx="$2"
    [ -s "$comps" ] && [ -s "$cdx" ] || return 0
    jq --slurpfile c "$cdx" '
        def form: ascii_downcase | gsub("[^a-z0-9]"; "") | if startswith("lib") and length > 3 then .[3:] else . end;
        def release: sub("^[0-9]+:"; "");
        ([$c[0].components[]? | select(.type != "file" and .type != "operating-system")
          | select(any(.properties[]?; .name == "bomlens:identifiedBy") | not)
          | ((.version // "") | release) as $v
          | select($v != "")
          | (.name // empty,
             (.properties[]? | select(.name == "syft:metadata:source") | .value // empty),
             ((.purl // "") | capture("[?&]upstream=(?<u>[^&#@%]+)").u // empty))
          | select(. != "") | {f: form, v: $v}]) as $installed
        | map(select(
            (any(.properties[]?; .name == "bomlens:identifiedBy" and .value == "version-string")
             and (((.name // "") | form) as $n | (.version // "") as $s
                  | $s != "" and any($installed[]; .f == $n
                        and (.v == $s or (.v | startswith($s)) and (.v[($s | length):($s | length) + 1] | IN("-", "+", "~")))))) | not))' \
        "$comps" > "$comps.tmp" 2>/dev/null && mv "$comps.tmp" "$comps" || rm -f "$comps.tmp"
}

# kernel_module_count <cdx>: how many kernel module components the SBOM lists.
kernel_module_count() {
    jq '[.components[]? | select(any(.properties[]?; .name == "syft:package:type" and .value == "linux-kernel-module"))] | length' "$1" 2>/dev/null || echo 0
}

# settle_scanned_modules <cdx> <root> <label> <syft-json>: the ROOTFS and IMAGE
# form of the firmware step above, for an SBOM syft wrote from a package
# database, with the package records it wrote beside it. <root> is the scanned
# directory, or empty for an image read by reference. Prints what it left out.
# FW_DROP_OWNED=false turns it off, as for a firmware scan.
settle_scanned_modules() {
    local cdx="$1" root="$2" label="$3" syft_json="${4:-}" owned before after
    [ "${FW_DROP_OWNED:-true}" != "false" ] || return 0
    [ -s "$cdx" ] || return 0
    before=$(kernel_module_count "$cdx")
    [ "${before:-0}" -gt 0 ] || return 0
    owned="$(mktemp 2>/dev/null)" || return 0
    owned_set "$syft_json" "$root" "$owned" "$cdx"
    settle_kernel_modules "$cdx" "$owned"
    rm -f "$owned"
    after=$(kernel_module_count "$cdx")
    if [ "$before" != "$after" ]; then
        echo "[$label] left out $((before - after)) kernel module(s) whose files an installed package owns; the package is listed instead."
    fi
}
