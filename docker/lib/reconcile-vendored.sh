#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# reconcile-vendored.sh — settle vendored matches against the package-manager scan.
#
# Usage: reconcile-vendored.sh <base_sbom> <vendored_sbom>
#   Rewrites <vendored_sbom> in place (and <base_sbom> when it fills an entry, see
#   below). Prints the number of matches dropped; the number filled is logged on
#   stderr.
#
# Why: when --identify-vendored runs on a normal package-managed project, SCANOSS
# may file-match a declared dependency (e.g. node_modules/lodash). That would land
# as a duplicate pkg:github component with a possibly-wrong CPE — over-detection
# and false CVEs. The authoritative package-manager identity wins; a match whose
# name (case-insensitive) a base component already carries is dropped. The generic
# merge-sbom.sh dedup cannot do this (different PURL ecosystems never match) and
# must stay unchanged — layered server SBOMs legitimately repeat names across layers.
#
# A base component that only names the library is not authoritative: cdxgen lists
# a name it read from a CMake file as pkg:generic/<name> with no version and no
# CPE (it may carry a licence the scan read from the tree). Unresolved means: no version, no CPE, a purl that is absent or
# pkg:generic/<name> (no version or qualifiers; a #subpath is allowed), and not
# declared or first party (bomlens:declared, bomlens:origin, bomlens:source-project).
# A match of the same name fills that entry in place and leaves the vendored SBOM:
# the entry keeps its bom-ref, type, scope, evidence, nested components and
# properties, so no reference anywhere changes. From the match it takes the
# version, purl, CPE and the name as the match spells it; the licences, external
# references, supplier and hashes only when the entry has none (a licence the scan
# read from the tree stays); and the properties whose names the entry lacks, plus
# bomlens:layer=vendored. A match that only lists version candidates fills too,
# without a version. The property bomlens:filledFrom records, for snippet-review.py
# to restore the entry when a person later decides the match is a coincidence, the
# name and purl the entry had, and the names (never values) of the fields and
# properties added; it holds no URL or contact, so no credential filter can cut it.
#
# The entry is left alone, and the match dropped as before, when a versioned
# cdx:vendored component is the same library (the same folder as one of the entry's
# cdx:cmake:subprojectDir, cdx:vendored:path or purl subpath of the entry as any of
# the component's cdx:vendored:path values, or the same name once a trailing -<version> is removed), so vendored-upstream.py
# can fold the match into it. Only entries of components[] are filled; with several
# unresolved entries of one name the first is filled (one marked cdx:vendored before
# one that is not, so vendored-upstream.py folds the folder's entries into one) and
# the rest stay as they are,
# and a second match of a name already filled stays in the vendored SBOM.
#
# Best-effort: any error (unreadable or malformed input, no room to write) leaves
# both SBOMs untouched, prints 0 and exits 0. Each result is written beside its
# target first, then moved into place; mode and owner are copied when they can be.
# When only the base SBOM cannot be written, the matches the package manager
# already covers are still dropped from the vendored SBOM, the matches that would
# have filled an entry stay in it (so their version is kept, as a component beside
# the name-only entry), and a [WARN] says so.
set -e

BASE="$1"
VEND="$2"

if [ -z "$BASE" ] || [ -z "$VEND" ] || [ ! -f "$BASE" ] || [ ! -f "$VEND" ]; then
    echo 0; exit 0
fi
if ! command -v jq >/dev/null 2>&1; then
    echo 0; exit 0
fi

jq -e 'type == "object"' "$VEND" >/dev/null 2>&1 || { echo 0; exit 0; }
OUT_DROPPED=0

WORKD="$(mktemp -d 2>/dev/null)" || { echo 0; exit 0; }
NB="" NV=""
cleanup() { rm -rf "$WORKD"; [ -z "$NB" ] || rm -f "$NB"; [ -z "$NV" ] || rm -f "$NV"; }
trap cleanup EXIT

# shellcheck disable=SC2016
JQ_PROGRAM='
def lc: ((.name // "") | ascii_downcase);
def props($n): [.properties[]? | select(type == "object" and .name == $n) | .value | select(type == "string" and . != "")];
def prop($n): (props($n)[0] // "");
def protected: any(.properties[]?; type == "object" and (.name == "bomlens:declared" or .name == "bomlens:origin" or .name == "bomlens:source-project"));
def unresolved:
    type == "object" and ((.name // "") | type) == "string" and (.name // "") != ""
    and ((.version // "") == "")
    and (((.cpe // "") | type) == "string" and (.cpe // "") == "")
    and (((.purl // "") | type) == "string" and ((.purl // "") == "" or ((.purl // "") | test("^pkg:generic/[^@?#]*(#[^@?]*)?$"))))
    and (protected | not);
def dirkey: (tostring | sub("/+$"; "") | sub("^\\./"; ""));
def stripped($v): (ascii_downcase) as $n | ($v | ascii_downcase) as $w
    | if $w != "" and ($n | endswith("-" + $w)) then $n[: ($n | length) - ($w | length) - 1]
      elif $w != "" and ($n | endswith("_" + $w)) then $n[: ($n | length) - ($w | length) - 1]
      else $n end;
def has($k): ((.[$k] // null) | if type == "array" or type == "object" then length > 0 else . != null and . != "" end);
def fill($m):
    . as $e
    | (.properties // []) as $have
    | ([$have[] | select(type == "object") | .name]) as $names
    | ([$m.properties[]? | select(type == "object" and (.name | type) == "string" and .name != "bomlens:layer" and .name != "" and ((.name as $x | $names | index($x)) | not))]) as $addp
    | (any($have[]?; type == "object" and .name == "bomlens:layer" and .value == "vendored") | not) as $addlayer
    | ($addp + (if $addlayer then [{name: "bomlens:layer", value: "vendored"}] else [] end)) as $add
    | ([("licenses","externalReferences","supplier","hashes") as $k | select(($e | has($k) | not) and ($m | has($k))) | $k]) as $fields
    | ({n: (.name | @uri), p: ((.purl // "") | @uri), f: $fields,
        a: [$add[] | .name],
        k: [$names[] | select(type == "string" and test("^bomlens:(licenseClass|licenseSource|eol|currency|cpeSource|cpeAlternates|cpeUnmapped|scanoss:)"))]} | tojson) as $rec
    | (if ($m.name | type) == "string" and $m.name != "" then .name = $m.name else . end)
    | (if (($m.version // "") | type) == "string" and ($m.version // "") != "" then .version = $m.version else . end)
    | (if (($m.purl // "") | type) == "string" and ($m.purl // "") != "" then .purl = $m.purl else . end)
    | (if (($m.cpe // "") | type) == "string" and ($m.cpe // "") != "" then .cpe = $m.cpe else . end)
    | reduce $fields[] as $k (.; .[$k] = $m[$k])
    | .properties = ($have + $add + [{name: "bomlens:filledFrom", value: $rec}]);

($b[0].components // []) as $B
| ($v[0].components // []) as $V
| ([$B[] | select(type == "object" and ((.name // "") | type) == "string" and (unresolved | not)) | {key: lc, value: true}] | from_entries) as $auth
| ([$B[] | select(type == "object" and ((.version // "") != "") and (prop("cdx:vendored") == "true"))
      | ((props("cdx:vendored:path")[] | ("dir:" + dirkey)),
         ("name:" + lc), ("name:" + (. as $c | ($c.name | stripped($c.version // ""))))) as $k | {key: $k, value: true}] | from_entries) as $blockers
| ((reduce range(0; $B | length) as $i ({}; ($B[$i]) as $c
      # the first entry of a name is filled, one marked cdx:vendored before one that is not
      | if ($c | unresolved) and ((.[$c | lc] == null)
                                   or (($c | prop("cdx:vendored")) == "true" and (($B[.[$c | lc]] | prop("cdx:vendored")) != "true")))
        then .[$c | lc] = $i else . end))) as $first
| (reduce $V[] as $m ({keep: [], keepfill: [], dropped: 0, fills: {}};
      ($m | if type == "object" then lc else "" end) as $n
      | if ($m | type) != "object" then .keep += [$m] | .keepfill += [$m]
        elif $auth[$n] != null then .dropped += 1
        elif $first[$n] != null then
            ($B[$first[$n]]) as $e
            | ([$e | (props("cdx:cmake:subprojectDir")[], props("cdx:vendored:path")[],
                       ((.purl // "") | split("#")[1:] | .[0] // empty | select(. != "")))
                  | $blockers["dir:" + dirkey] != null] | any) as $bd
            | if $bd or $blockers["name:" + ($e | lc)] != null then .dropped += 1
              elif .fills[$first[$n] | tostring] != null then .keep += [$m] | .keepfill += [$m]
              else .fills[$first[$n] | tostring] = $m | .keepfill += [$m] end
        else .keep += [$m] | .keepfill += [$m] end)) as $r
| {
    dropped: $r.dropped,
    filled: ($r.fills | length),
    filledVersion: ([$r.fills[] | select((.version // "") != "")] | length),
    base: (if ($r.fills | length) == 0 then null
           else ($b[0] | .components = [$B | to_entries[] | (.key | tostring) as $i | .value
                   | if $r.fills[$i] != null then fill($r.fills[$i]) else . end]) end),
    vend: ($v[0] | .components = $r.keep),
    vendKeepFilled: ($v[0] | .components = $r.keepfill)
  }'

# A result is written beside its target, with the target's mode and owner when they can be
# copied (as root without CHOWN, or on a root-squashed folder, the owner cannot).
STAGED=""
stage_file() {
    local target="$1" query="$2" tmp mode owner
    STAGED=""
    tmp="$(mktemp "$target.XXXXXX" 2>/dev/null)" || return 1
    if jq "$query" "$WORKD/result.json" > "$tmp" 2>/dev/null && jq -e 'type == "object"' "$tmp" >/dev/null 2>&1; then
        mode="$(stat -c %a "$target" 2>/dev/null || stat -f %Lp "$target" 2>/dev/null)" || mode=""
        owner="$(stat -c %u:%g "$target" 2>/dev/null || stat -f %u:%g "$target" 2>/dev/null)" || owner=""
        [ -z "$mode" ] || chmod "$mode" "$tmp" 2>/dev/null || true
        [ -z "$owner" ] || chown "$owner" "$tmp" 2>/dev/null || true
        STAGED="$tmp"
        return 0
    fi
    rm -f "$tmp"
    return 1
}

if jq -n --slurpfile b "$BASE" --slurpfile v "$VEND" "$JQ_PROGRAM" > "$WORKD/result.json" 2>/dev/null \
   && jq -e '.vend | type == "object"' "$WORKD/result.json" >/dev/null 2>&1; then
    dropped_n=$(jq -r '.dropped' "$WORKD/result.json") || dropped_n=0
    filled_n=$(jq -r '.filled' "$WORKD/result.json") || filled_n=0
    filled_v=$(jq -r '.filledVersion' "$WORKD/result.json") || filled_v=0
    base_ok=1
    if [ "${filled_n:-0}" -gt 0 ]; then
        if stage_file "$BASE" '.base'; then NB="$STAGED"; else base_ok=0; fi
    fi
    if [ "$base_ok" = 1 ]; then vend_q='.vend'; else vend_q='.vendKeepFilled'; fi
    if stage_file "$VEND" "$vend_q"; then
        NV="$STAGED"
        done_ok=0
        if [ -n "$NB" ]; then
            if mv "$NB" "$BASE" 2>/dev/null; then NB=""; done_ok=1; else base_ok=0; rm -f "$NV"; NV=""; fi
        else
            done_ok=1
        fi
        if [ "$done_ok" = 0 ] && stage_file "$VEND" '.vendKeepFilled'; then NV="$STAGED"; done_ok=1; fi
        if [ "$done_ok" = 1 ] && mv "$NV" "$VEND" 2>/dev/null; then
            NV=""
            if [ "$base_ok" = 1 ]; then
                filled_c=$(( filled_n - filled_v ))
                if [ "$filled_v" -gt 0 ]; then
                    echo "[INFO] vendored: filled in the version of ${filled_v} component(s) the scan had listed by name only." >&2
                fi
                if [ "$filled_c" -gt 0 ]; then
                    echo "[INFO] vendored: filled in the version candidates of ${filled_c} component(s) the scan had listed by name only (no single version fits)." >&2
                fi
            else
                echo "[WARN] vendored: the scan's SBOM could not be written, so ${filled_n} match(es) for components listed by name only were not filled in; they stay in the vendored set and are merged as components of their own." >&2
            fi
            OUT_DROPPED="$dropped_n"
        fi
    fi
fi

echo "${OUT_DROPPED:-0}"
