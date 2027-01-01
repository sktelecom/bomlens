#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# stamp-metadata.sh — set a CycloneDX SBOM's root component to the caller's
# project identity.
#
# Usage: stamp-metadata.sh [--keep-target] <sbom.json> <project_name> <project_version>
#
# cdxgen fills metadata.component from the source manifest (pkg:pypi/app@latest)
# or, when it cannot resolve a name, from the scanned directory — which on the
# web UI path is the temp upload dir (/host-output/.uploads/<token>/extracted/
# <lang>), leaking an internal path and breaking reproducibility. Overwrite the
# root component name/version with the caller's --project/--version and drop the
# now-stale purl (optional in CycloneDX) since it encoded the old coordinates.
#
# Called for cdxgen-backed modes (SOURCE/POSTPROCESS) and for ROOTFS, where syft
# names the root component after the scan path (/target) — meaningless and leaking
# the mount path, the same problem described above.
#
# --keep-target is for IMAGE, BINARY and FIRMWARE. There the root the scanner
# wrote is the scanned artifact itself (an image, with the pkg:oci purl
# image-purl.sh gives it; a file named by its hash; a firmware file), and that
# identity is kept: it moves into components[] with the property
# bomlens:scan-target=true, and the new root (the caller's --project/--version,
# of the same type) depends on it. The move changes one thing: a firmware
# target is written as type file, since what was scanned is the delivered file
# (a component of type firmware would need a purl it does not have); the root
# keeps type firmware. The scan target in turn depends on what the
# old root depended on or, when that was nothing, on every component nothing
# else depends on, so the dependency tree still reaches everything it reached
# before, one level down. The new root keeps the bomlens:* properties the
# scanner stamped on the old one (the firmware analysis scope, for one), which
# readers look for on the root. A document that already holds a scan target is
# only stamped, so running this twice does not nest the root again.
#
# Also records the project's OUTBOUND license from $PROJECT_LICENSE, when set. A
# source scan cannot infer it: cdxgen leaves metadata.component.licenses empty for
# maven and gradle trees (only npm fills it, from package.json), so without a
# declaration the license-conflict check has nothing to compare dependencies
# against. Given with --license, it is the licence the product is distributed
# under: it replaces the root licence the generator read and is written with
# "acknowledgement": "concluded", as BSI TR-03183-2 gives the distribution
# licence. Read from the project manifest by entrypoint.sh
# (PROJECT_LICENSE_FROM_MANIFEST=1), it only fills an empty value, as "declared".
# license-entry.sh decides the field: an SPDX list id goes in license.id, a
# LicenseRef- in license.name and an expression in expression; free text is
# refused for --license and left out, with a warning, from a manifest.
# The modes that carry a supplier's own root component (ANALYZE/MERGE) do not
# call this file at all, so a received SBOM's declaration can never be overwritten.
set -e

KEEP_TARGET=false
if [ "${1:-}" = "--keep-target" ]; then
    KEEP_TARGET=true
    shift
fi
SBOM="${1:-}"
NAME="${2:-}"
VERSION="${3:-}"

if [ -z "$SBOM" ] || [ ! -f "$SBOM" ]; then
    echo "[stamp] SBOM file not found: $SBOM" >&2
    exit 1
fi

# jq is mandatory in the post-process image. A missing jq is a build defect, not a
# runtime condition to tolerate — failing closed keeps a mis-named SBOM (which would
# collide on the codelocation name in some SBOM import platforms) from being delivered.
if ! command -v jq >/dev/null 2>&1; then
    echo "[stamp] ERROR: jq not available; cannot stamp metadata.component. This is a build defect — rebuild the image with jq." >&2
    exit 1
fi

if ! jq empty "$SBOM" 2>/dev/null; then
    echo "[stamp] ERROR: $SBOM is not valid JSON; cannot stamp metadata.component." >&2
    exit 1
fi

# A value without the CycloneDX shape (a metadata, root component or
# components entry that is not an object, or a properties, licenses or hashes
# value that is not a list of objects) is left out first (received-shape.jq),
# so the steps below read and write objects and lists there. The log names
# each value and where it was. A well-formed SBOM is not touched.
SHAPE_DEF="$(cat "$(dirname "$0")/received-shape.jq")
"
if jq -e "$SHAPE_DEF"'. != shape_view' "$SBOM" >/dev/null 2>&1; then
    _shape_note="$(jq -r "$SHAPE_DEF"'shape_note' "$SBOM" 2>/dev/null)" || _shape_note=""
    if jq "$SHAPE_DEF"'shape_view' "$SBOM" > "$SBOM.shape.tmp" 2>/dev/null; then
        mv "$SBOM.shape.tmp" "$SBOM"
        echo "[stamp] WARN: $_shape_note" >&2
    else
        rm -f "$SBOM.shape.tmp"
    fi
fi

# The licence entry, in the CycloneDX field its form takes (license-entry.sh).
# A --license that fits none is refused, which stops the run before an SBOM
# with an invalid licence is written; a licence read from the manifest that
# fits none is left out with a warning, since nobody typed it.
# Not with --keep-target: an image, binary or firmware scan does not record the
# outbound licence (the scans that do are listed under --license in the CLI
# reference), so its value is neither checked nor written there.
LIC_JSON="null"
if [ -n "${PROJECT_LICENSE:-}" ] && [ "$KEEP_TARGET" != true ]; then
    if [ "${PROJECT_LICENSE_FROM_MANIFEST:-}" = "1" ]; then
        if _entry="$(LICENSE_ENTRY_QUIET=1 bash "$(dirname "$0")/license-entry.sh" "$PROJECT_LICENSE" declared)"; then
            [ -z "$_entry" ] || LIC_JSON="$_entry"
        else
            echo "[stamp] WARN: the licence read from the project manifest ($PROJECT_LICENSE) is not an SPDX license id, a LicenseRef- name or a licence expression, so it is not recorded; pass --license to give the outbound licence." >&2
        fi
    elif _entry="$(bash "$(dirname "$0")/license-entry.sh" "$PROJECT_LICENSE" concluded)"; then
        [ -z "$_entry" ] || LIC_JSON="$_entry"
    else
        exit 1
    fi
fi

# --keep-target: move the scanner's root into components[] before the stamp
# below renames the root (see the header).
if [ "$KEEP_TARGET" = true ]; then
    TMP="$(mktemp)"
    if jq --arg n "$NAME" --arg v "$VERSION" '
        def is_target: type == "object" and ((.type // "") | IN("container", "firmware", "file", "device", "platform"))
                       and any(.properties[]?; .name == "bomlens:scan-target" and .value == "true");
        # Lookups are objects keyed by bom-ref, so the transform stays linear in
        # the size of the SBOM (an array index() per component is quadratic).
        def keyset: map(select(type == "string") | {key: ., value: true}) | from_entries;
        # $base, or the first of $base#<sfx>, $base#<sfx>-2, ... that is not in use.
        def free($base; $sfx; $used):
          if ($used[$base] | not) then $base
          else first(range(1; 100000)
                     | ($base + "#" + $sfx + (if . == 1 then "" else "-" + tostring end))
                     | select($used[.] | not)) end;
        if any(.components[]?; is_target) then
          # Stamped before: the root keeps its place. A new --project/--version
          # renames the root bom-ref this transform wrote, and the edges with it.
          (.metadata.component["bom-ref"] // "") as $cur
          | ("bomlens-root:" + $n + "@" + $v) as $want
          | ([ .components[]? | objects | .["bom-ref"] // empty ] + [ .dependencies[]? | objects | .ref // empty ] | keyset) as $usedset
          | (if ($cur | type) == "string" and ($cur | startswith("bomlens-root:"))
                and $cur != $want and (($cur | startswith($want + "#root")) | not)
             then free($want; "root"; $usedset) as $new
                  | .metadata.component["bom-ref"] = $new
                  | (if (.dependencies | type) == "array"
                     then .dependencies |= map(if type == "object" then
                                                 (if .ref == $cur then .ref = $new else . end)
                                                 | (if (.dependsOn | type) == "array" then .dependsOn |= map(if . == $cur then $new else . end) else . end)
                                               else . end)
                     else . end)
             else . end)
        elif ((.metadata.component | type) != "object") then .
        else
          .metadata.component as $t
          | ([ .components[]? | objects | .["bom-ref"] // empty ]
             + [ .dependencies[]? | objects | .ref // empty ] | keyset) as $used
          # The scan target keeps its bom-ref, so every edge that named it still does.
          | (($t["bom-ref"] // "") | tostring) as $old
          | (if $old != "" then $old
             else ("scan-target:" + (($t.name // "target") | tostring)) as $b
                  | free($b; "target"; $used) end) as $tref
          | ("bomlens-root:" + $n + "@" + $v) as $rb
          | free($rb; "root"; ($used + {($tref): true})) as $rref
          | ([ .dependencies[]? | objects | select(.ref == $tref) | .dependsOn[]? | strings ] | unique) as $olddeps
          | ([ .dependencies[]? | objects | .dependsOn[]? ] | keyset) as $dependedOn
          | (if ($olddeps | length) > 0 then $olddeps
             else [ .components[]? | objects | .["bom-ref"] // empty | strings
                    | select(. != $tref and . != $rref)
                    | select($dependedOn[.] | not) ] | unique end) as $tdeps
          | .components = ([ $t + {"bom-ref": $tref}
                               + (if $t.type == "firmware" then {type: "file"} else {} end)
                               + {
                                   properties: ([ $t.properties[]? | select(.name? != "bomlens:scan-target") ]
                                                + [{name: "bomlens:scan-target", value: "true"}])} ]
                           + (.components // []))
          | .metadata.component = ({type: ($t.type // "application"), "bom-ref": $rref}
              + (([ $t.properties[]? | objects | select(((.name // "") | tostring) | startswith("bomlens:")) ]) as $p
                 | if ($p | length) > 0 then {properties: $p} else {} end))
          | .dependencies = ([ {ref: $rref, dependsOn: [$tref]}, {ref: $tref, dependsOn: $tdeps} ]
                             + [ .dependencies[]? | select((type == "object" and (.ref == $tref or .ref == $rref)) | not) ])
        end' "$SBOM" > "$TMP" 2>/dev/null; then
        mv "$TMP" "$SBOM"
        echo "[stamp] the scanned artifact $(jq -r '[.components[]? | select(any(.properties[]?; .name == "bomlens:scan-target" and .value == "true"))][0] | ((.name // "") + "@" + ((.version // "") | tostring))' "$SBOM" 2>/dev/null) is kept as a component the root depends on"
    else
        rm -f "$TMP"
        echo "[stamp] ERROR: could not keep the scanned artifact as a component (jq transform failed): $SBOM" >&2
        exit 1
    fi
fi

# A source tree that holds projects of more than one ecosystem (a folder with an
# npm project and a Python project side by side): cdxgen makes the root of one
# of them the document's root and nests the others in it as applications the
# root depends on. Renamed as it is, that root would give the product the
# identity of one project, and the other projects would be reached only
# through a reference components[] does not hold. Here the product gets its own root
# (bomlens-root:<project>@<version>, as merge-sbom.sh and --keep-target write
# it), and each project root moves into components[] as it was written (bom-ref,
# purl, licences and what is nested in it), marked bomlens:source-project=true.
# The product root depends on each project, and each project keeps its own
# edges, so a project's direct dependencies stay one level below it. The
# edges from the old root to the projects nested in it are dropped: the
# projects sit side by side under the product, and one does not depend on the
# other. A project root the document already holds as a component, at any
# level, is not added again: that entry is marked and takes what the project
# root had. Nested components of the root's own ecosystem alone (the modules
# of a Maven or Gradle build) are left as cdxgen wrote them, and when a tree
# holds both, those modules stay nested in their own project root.
# The product root takes the projects' licences when every project declares
# the same ones; otherwise it has none, and a licence read from a manifest is
# not used either, since it is one project's (a warning asks for --license).
# A stamp of the result with another --project/--version renames the product
# root, and its edges with it, as --keep-target does.
if [ "$KEEP_TARGET" != true ]; then
    TMP="$(mktemp)"
    if jq --arg n "$NAME" --arg v "$VERSION" '
        def ptype: if type == "string" and startswith("pkg:")
                   then ltrimstr("pkg:") | split("/")[0] | split("@")[0] | ascii_downcase else "" end;
        def cref: (.purl // .["bom-ref"] // "") | ptype;
        def keyset: map(select(type == "string") | {key: ., value: true}) | from_entries;
        def free($base; $used):
          if ($used[$base] | not) then $base
          else first(range(1; 100000)
                     | ($base + "#root" + (if . == 1 then "" else "-" + tostring end))
                     | select($used[.] | not)) end;
        def refstr: (.["bom-ref"] // "") | if type == "string" then . else "" end;
        def is_project: type == "object" and any(.properties[]?; .name == "bomlens:source-project" and .value == "true");
        def mark: .properties = ([ .properties[]? | select(.name? != "bomlens:source-project") ]
                                 + [{name: "bomlens:source-project", value: "true"}]);
        def licset: [ .licenses[]? | objects | (.license.id // .license.name // .expression // empty) | tostring ] | unique;
        # A project root the document already holds: that entry stays, takes
        # what only the project root had, and is marked.
        def joined($p): (. + ($p | del(.components, .properties)) + .)
          | .components = ([ .components[]?, ($p.components[]?) ] | if length == 0 then null else unique_by(.["bom-ref"] // tojson) end)
          | (if .components == null then del(.components) else . end)
          | .properties = ([ .properties[]?, ($p.properties[]?) ] | unique_by(tojson))
          | mark;
        if (.metadata.component | type) != "object" then .
        elif ((.metadata.component | refstr) | startswith("bomlens-root:")) and any(.components[]? | .. ; is_project) then
          # Stamped before: a new --project/--version renames the product root.
          (.metadata.component | refstr) as $cur
          | ("bomlens-root:" + $n + "@" + $v) as $want
          | if $cur == $want or ($cur | startswith($want + "#root")) then .
            else
              ([ .components[]? | .. | objects | .["bom-ref"]? | strings ]
               + [ .dependencies[]? | objects | .ref // empty ] | keyset) as $used
              | free($want; $used) as $new
              | .metadata.component["bom-ref"] = $new
              | (if (.dependencies | type) == "array"
                 then .dependencies |= map(if type == "object" then
                                             (if .ref == $cur then .ref = $new else . end)
                                             | (if (.dependsOn | type) == "array" then .dependsOn |= map(if . == $cur then $new else . end) else . end)
                                           else . end)
                 else . end)
            end
        else
          .metadata.component as $root
          | ($root | cref) as $rtype
          | ($root | refstr) as $rref
          | if $rref == "" or $rtype == "" then .
            else
              # pkg:generic counts as an ecosystem of its own here: cdxgen
              # writes it for a project it could not place in a package
              # ecosystem, which is still a project beside the root.
              ([ $root.components[]? | objects | select((.type // "") == "application")
                 | select(refstr != "" and refstr != $rref)
                 | select((cref) as $t | $t != "" and $t != $rtype) ]
               | reduce .[] as $c ([]; if any(.[]; refstr == ($c | refstr)) then . else . + [$c] end)) as $lift
              | if ($lift | length) == 0 then .
                else
                  ([ $lift[] | refstr ] | keyset) as $islifted
                  | ($root | .components = [ .components[]? | select((objects | refstr | $islifted[.]) | not) ]
                     | if (.components | length) == 0 then del(.components) else . end) as $oldroot
                  | ([ $oldroot ] + $lift) as $projects
                  | ([ $projects[] | refstr ] | keyset) as $isproject
                  | ([ .. | objects | .["bom-ref"]? | strings ]
                     + [ .dependencies[]? | objects | .ref // empty ] | keyset) as $used
                  | free("bomlens-root:" + $n + "@" + $v; $used) as $new
                  # A project root held anywhere already, in components[] or
                  # inside another project, is not added again.
                  | ([ (.components[]?, ($projects[] | .components[]?)) | .. | objects | refstr | select($isproject[.]) ]
                     | keyset) as $present
                  | ($projects | map({key: refstr, value: .}) | from_entries) as $byref
                  | ([ $projects[] | licset ] | unique) as $licsets
                  | def joinall: map(if type == "object" then
                                        (if $isproject[refstr] then joined($byref[refstr]) else . end)
                                        | (if (.components | type) == "array" then .components |= joinall else . end)
                                      else . end);
                    # The first copy of a project root stays; a later one, at
                    # any level, goes, so no bom-ref is written twice.
                    def dedupe: reduce .list[] as $c ({list: [], seen: .seen};
                        ($c | if type == "object" then refstr else "" end) as $r
                        | if $isproject[$r] and .seen[$r] then .
                          else (if $isproject[$r] then .seen[$r] = true else . end)
                               | if ($c | type) == "object" and ($c.components | type) == "array"
                                 then ({list: $c.components, seen: .seen} | dedupe) as $in
                                      | .seen = $in.seen
                                      | .list += [ $c | .components = $in.list | if (.components | length) == 0 then del(.components) else . end ]
                                 else .list += [$c] end
                          end);
                    .components = ({list: (((.components // []) + [ $projects[] | select($present[refstr] | not) ]) | joinall),
                                    seen: {}} | dedupe | .list)
                  | .metadata.component = ({type: "application", "bom-ref": $new}
                      + (if ($licsets | length) == 1 and ($licsets[0] | length) > 0
                         then {licenses: $oldroot.licenses} else {} end)
                      + (([ $root.properties[]? | objects | select(((.name // "") | tostring) | startswith("bomlens:")) ]) as $p
                         | if ($p | length) > 0 then {properties: $p} else {} end))
                  | .dependencies = ([ {ref: $new, dependsOn: [ $projects[] | refstr ]} ]
                      + [ .dependencies[]?
                          | if type == "object" and .ref == $rref and (.dependsOn | type) == "array"
                            then .dependsOn = [ .dependsOn[] | select($islifted[.] | not) ]
                            else . end ])
                end
            end
        end' "$SBOM" > "$TMP" 2>/dev/null; then
        _src_projects='[.components[]? | .. | objects | select(any(.properties[]?; .name == "bomlens:source-project" and .value == "true"))]'
        if jq -e "$_src_projects | length > 0" "$TMP" >/dev/null 2>&1; then
            if ! jq -e "$_src_projects | length > 0" "$SBOM" >/dev/null 2>&1; then
                echo "[stamp] the tree holds projects of more than one ecosystem: $(jq -r "$_src_projects | map(.name // \"?\") | join(\", \")" "$TMP") are kept as components the root depends on"
            fi
            # Unless every project declares the same licences, the product has
            # none from them, and a licence read from a manifest is one
            # project's, not the product's: it is not used, on a first stamp
            # or a later one. A --license given by the user still applies.
            _lic_sets="$(jq -r "$_src_projects | map([ .licenses[]? | objects | (.license.id // .license.name // .expression // empty) | tostring ] | unique) | unique
                         | if length == 1 and (.[0] | length) > 0 then \"\" else map(if length == 0 then \"none\" else join(\" + \") end) | join(\", \") end" "$TMP" 2>/dev/null)"
            if [ -n "$_lic_sets" ] && { [ -z "${PROJECT_LICENSE:-}" ] || [ "${PROJECT_LICENSE_FROM_MANIFEST:-}" = "1" ]; }; then
                LIC_JSON="null"
                if jq -e '((.metadata.component.licenses // []) | length) == 0' "$TMP" >/dev/null 2>&1; then
                    case "$_lic_sets" in
                        none) _lic_what="declare no licence" ;;
                        *)    _lic_what="declare different licences ($_lic_sets)" ;;
                    esac
                    _lic_manifest=""
                    if [ "${PROJECT_LICENSE_FROM_MANIFEST:-}" = "1" ]; then
                        _lic_manifest=" (${PROJECT_LICENSE:-the licence} read from a manifest describes one project, so it is not used)"
                    fi
                    echo "[stamp] WARN: the projects in this tree ${_lic_what}, so the product root records none${_lic_manifest}; pass --license to give the licence the product is distributed under." >&2
                fi
            fi
        fi
        mv "$TMP" "$SBOM"
    else
        rm -f "$TMP"
        echo "[stamp] ERROR: could not put the projects of the scanned tree under one root (jq transform failed): $SBOM" >&2
        exit 1
    fi
fi

# --purl, --first-party and --first-party-hash (PROJECT_PURL, PROJECT_FIRST_PARTY,
# PROJECT_FIRST_PARTY_SHA512). bomlens.sh checks them before the scan; they are
# checked again here, since this is the script that writes them. The purl keeps
# the syntax the conformance check applies (validate-sbom.sh PURL_SYNTAX_REGEX)
# and, when it names a version, the --version of this run.
ROOT_PURL="${PROJECT_PURL:-}"
ROOT_FIRST_PARTY="${PROJECT_FIRST_PARTY:-}"
ROOT_SHA512="${PROJECT_FIRST_PARTY_SHA512:-}"
if [ -n "$ROOT_PURL" ]; then
    case "$ROOT_PURL" in
        *[[:cntrl:]]*) echo "[stamp] ERROR: --purl holds a control character; it is not a valid package URL." >&2; exit 1 ;;
    esac
    if ! printf '%s' "$ROOT_PURL" | grep -Eq '^pkg:[a-z][a-z0-9.+-]*(/[A-Za-z0-9._%~@+-]+)+(@[A-Za-z0-9._%~+:-]+)?(\?[A-Za-z0-9._%~+=&:,/-]+)?(#[A-Za-z0-9._%~+/-]+)?$'; then
        echo "[stamp] ERROR: --purl '$ROOT_PURL' is not a valid package URL." >&2
        exit 1
    fi
    _pt="${ROOT_PURL%%#*}"; _pt="${_pt%%\?*}"; _pt="${_pt##*/}"
    case "$_pt" in
        *@*)
            _pv="$(_x="${_pt##*@}"; printf '%b' "${_x//%/\\x}")"
            if [ "$_pv" != "$VERSION" ]; then
                echo "[stamp] ERROR: --purl has version '$_pv' but --version is '$VERSION'." >&2
                exit 1
            fi ;;
    esac
fi
if [ -n "$ROOT_SHA512" ] && ! printf '%s' "$ROOT_SHA512" | grep -Eq '^[0-9a-f]{128}$'; then
    echo "[stamp] ERROR: PROJECT_FIRST_PARTY_SHA512 is not a lowercase SHA-512 hex value." >&2
    exit 1
fi

TMP="$(mktemp)"
if jq --arg n "$NAME" --arg v "$VERSION" --argjson licentry "$LIC_JSON" --arg manifest "${PROJECT_LICENSE_FROM_MANIFEST:-}" \
    --arg purl "$ROOT_PURL" --arg fp "$ROOT_FIRST_PARTY" --arg sha "$ROOT_SHA512" \
    '.metadata.component.name = $n
     | .metadata.component.version = $v
     | (.metadata.component) |= del(.purl)
     # --purl: the purl the caller states for the product, the only one the root keeps.
     | (if $purl != "" then .metadata.component.purl = $purl else . end)
     # --first-party: the caller says the product is its own software; --first-party-hash
     # adds the SHA-512 of the delivered file, beside any other hash the root has.
     | (if $fp == "true"
        then .metadata.component.properties = ([ .metadata.component.properties[]? | select((.name? // "") != "bomlens:origin") ]
                                               + [{name: "bomlens:origin", value: "first-party"}])
        else . end)
     | (if $sha != ""
        then .metadata.component.hashes = ([ .metadata.component.hashes[]? | select((.alg? // "") != "SHA-512") ]
                                           + [{alg: "SHA-512", content: $sha}])
        else . end)
     # CycloneDX requires a component type. cdxgen writes no metadata.component
     # at all for a tree with no dependencies, so the root built above would
     # otherwise carry only a name and version and fail schema validation.
     | (if ((.metadata.component.type // "") == "") then .metadata.component.type = "application" else . end)
     # Given with --license, it is the licence the user states the product
     # is distributed under: it replaces what the generator read and is
     # marked concluded. Read from the manifest instead (entrypoint.sh sets
     # PROJECT_LICENSE_FROM_MANIFEST=1), it only fills an empty value and is
     # what the project declares.
     | (if $licentry == null then .
        elif $manifest != "1" then .metadata.component.licenses = [$licentry]
        elif (((.metadata.component.licenses // []) | length) == 0)
        then .metadata.component.licenses = [$licentry]
        else . end)' \
    "$SBOM" > "$TMP" 2>/dev/null; then
    mv "$TMP" "$SBOM"
    echo "[stamp] metadata.component set to ${NAME}@${VERSION}: $SBOM"
    if [ "$LIC_JSON" != null ]; then
        if jq -e --argjson e "$LIC_JSON" '((.metadata.component.licenses // [])[0]) == $e' "$SBOM" >/dev/null 2>&1; then
            echo "[stamp] outbound license declared: ${PROJECT_LICENSE} (drives the license-conflict check)"
        else
            echo "[stamp] outbound license read from the manifest (${PROJECT_LICENSE}) not applied: the SBOM already names one; pass --license to replace it"
        fi
    fi
else
    rm -f "$TMP"
    echo "[stamp] ERROR: could not stamp metadata.component (jq transform failed): $SBOM" >&2
    exit 1
fi

# Final net (engine-agnostic): confirm the root component now carries the caller's
# project name and is not a generic placeholder. cdxgen/syft default the root name
# to the scan path (src/app/target) when they cannot resolve one; such a name
# becomes a non-unique codelocation in some SBOM import platforms and blocks unrelated imports. We
# reach here only after a successful stamp, so a mismatch means the write silently
# did not take — and src/app means the caller itself passed a colliding name.
# The collision happens on upload only: with UPLOAD_ENABLED=false (an execution
# plan's caller keeps the SBOM for itself, and may well call a project "app")
# the name is used as given, with a warning.
ACTUAL="$(jq -r '.metadata.component.name // ""' "$SBOM" 2>/dev/null)"
if [ "$ACTUAL" != "$NAME" ]; then
    echo "[stamp] ERROR: metadata.component.name is '${ACTUAL}', expected '${NAME}' — stamp did not take." >&2
    exit 1
fi
case "$ACTUAL" in
    src|app)
        # An image, binary or firmware scan (--keep-target) took its root name
        # from the scanned artifact before the product root was added, and was
        # never stopped by this check; it keeps running with a warning.
        if [ "${UPLOAD_ENABLED:-true}" = "false" ] || [ "$KEEP_TARGET" = true ]; then
            echo "[stamp] WARN: the project name '${ACTUAL}' is also the name scanners give a project they cannot name; an SBOM import platform may confuse it with others. Kept$( [ "${UPLOAD_ENABLED:-true}" = "false" ] && printf ', since nothing is uploaded'); pass a distinct --project to avoid it." >&2
        else
            echo "[stamp] ERROR: metadata.component.name is the generic placeholder '${ACTUAL}', which collides across submissions. Pass a distinct --project name." >&2
            exit 1
        fi
        ;;
esac
