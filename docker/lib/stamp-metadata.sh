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
# bom-ref, description and licences of one subproject, and the other
# subprojects' direct dependencies would sit one level down, behind a reference
# no consumer of components[] can resolve. Here the root is replaced with a
# product root (bomlens-root:<project>@<version>, as merge-sbom.sh and
# --keep-target write it) that depends on the direct dependencies of every
# subproject. The subprojects themselves leave the document: their names are
# often the scanned folder's (pkg:pypi/app@latest), and a reference to one is
# replaced with what it depends on. Nested components of the root's own
# ecosystem alone (the modules of a Gradle build) are left as cdxgen wrote them.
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
        if (.metadata.component | type) != "object" then .
        else
          .metadata.component as $root
          | ($root | cref) as $rtype
          | ([ $root.components[]? | objects | select((.type // "") == "application")
               | select(((.["bom-ref"] // "") | type) == "string" and (.["bom-ref"] // "") != "") ]) as $nested
          | if ((($root["bom-ref"] // "") | type) != "string") or ($root["bom-ref"] // "") == "" or $rtype == ""
               or (any($nested[]; (cref) as $t | $t != "" and $t != $rtype) | not)
            then .
            else
              ([ $root["bom-ref"] ] + [ $nested[] | .["bom-ref"] ] | unique) as $subs
              | ($subs | keyset) as $issub
              | ([ .dependencies[]? | objects | select((.ref | type) == "string")
                   | {key: .ref, value: [ .dependsOn[]? | strings ]} ]
                 | group_by(.key) | map({key: .[0].key, value: (map(.value) | add)}) | from_entries) as $down
              # A reference to a subproject is replaced with what it depends on,
              # through subprojects that depend on one another.
              | def expand($r; $seen):
                  if $issub[$r] then
                    if $seen[$r] then empty
                    else ($down[$r] // [])[] as $d | expand($d; $seen + {($r): true}) end
                  else $r end;
                ([ .components[]? | objects | .["bom-ref"] // empty ]
                 + [ .dependencies[]? | objects | .ref // empty ] | keyset) as $used
              | free("bomlens-root:" + $n + "@" + $v; $used) as $new
              | ([ $subs[] | expand(.; {}) ] | unique) as $rootdeps
              | .metadata.component = ({type: "application", "bom-ref": $new}
                  + (([ $root.properties[]? | objects | select(((.name // "") | tostring) | startswith("bomlens:")) ]) as $p
                     | if ($p | length) > 0 then {properties: $p} else {} end))
              | .dependencies = ([ {ref: $new, dependsOn: $rootdeps} ]
                  + [ .dependencies[]? | select((type == "object" and $issub[.ref // ""]) | not)
                      | if type == "object" and (.dependsOn | type) == "array" and any(.dependsOn[]; $issub[.])
                        then .dependsOn = ([ .dependsOn[] | expand(.; {}) ] | unique)
                        else . end ])
              # Annotations and compositions that named a subproject now name the product.
              | def toroot: if type == "string" and $issub[.] then $new else . end;
                (if (.annotations | type) == "array"
                 then .annotations |= map(if type == "object" and (.subjects | type) == "array"
                                          then .subjects = ([ .subjects[] | toroot ] | unique) else . end)
                 else . end)
              | (if (.compositions | type) == "array"
                 then .compositions |= map(if type == "object" then
                        (if (.assemblies | type) == "array" then .assemblies = ([ .assemblies[] | toroot ] | unique) else . end)
                        | (if (.dependencies | type) == "array" then .dependencies = ([ .dependencies[] | toroot ] | unique) else . end)
                      else . end)
                 else . end)
            end
        end' "$SBOM" > "$TMP" 2>/dev/null; then
        if ! jq -e --arg r "$(jq -r '.metadata.component["bom-ref"] // ""' "$SBOM")" '(.metadata.component["bom-ref"] // "") == $r' "$TMP" >/dev/null 2>&1; then
            echo "[stamp] the tree holds projects of more than one ecosystem: the root is the product, and it depends on the direct dependencies of each project"
        fi
        mv "$TMP" "$SBOM"
    else
        rm -f "$TMP"
        echo "[stamp] ERROR: could not join the projects of the scanned tree under one root (jq transform failed): $SBOM" >&2
        exit 1
    fi
fi

TMP="$(mktemp)"
if jq --arg n "$NAME" --arg v "$VERSION" --argjson licentry "$LIC_JSON" --arg manifest "${PROJECT_LICENSE_FROM_MANIFEST:-}" \
    '.metadata.component.name = $n
     | .metadata.component.version = $v
     | (.metadata.component) |= del(.purl)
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
