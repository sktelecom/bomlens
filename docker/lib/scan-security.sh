#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# scan-security.sh — run Trivy against a CycloneDX SBOM and render a security report.
#
# Usage: scan-security.sh <sbom.json> <out_prefix> <project_name>
#   produces  <out_prefix>_security.json   (raw Trivy JSON)
#             <out_prefix>_security.md      (human summary)
#             <out_prefix>_security.html    (visual summary)
#
# Engine: Trivy (pinned in Dockerfile). DB: NVD + OSV + GHSA. Go modules are
# also matched against the Go vulnerability database (scan-go-vulndb.py).
set -e

SBOM="$1"
OUT_PREFIX="$2"
PROJECT="${3:-project}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# Shared look of the HTML reports (design tokens, print rules, time format).
if [ ! -f "$SCRIPT_DIR/report-common.sh" ]; then
    echo "[security] report-common.sh not found next to $0; the image is incomplete. Fix: rebuild the scanner image." >&2
    exit 1
fi
# shellcheck source=report-common.sh
. "$SCRIPT_DIR/report-common.sh"

if [ -z "$SBOM" ] || [ ! -f "$SBOM" ]; then
    echo "[security] SBOM file not found: $SBOM" >&2
    exit 1
fi

if ! command -v trivy >/dev/null 2>&1; then
    echo "[security] WARN: trivy not installed in this image; skipping security report" >&2
    exit 0
fi

# A value of a received document without the CycloneDX shape (a metadata,
# root component or components entry that is not an object, or a properties,
# licenses or hashes value that is not a list of objects) is read as missing
# (received-shape.jq): every step below reads objects and lists there. The
# delivered SBOM is not changed.
SHAPE_FREE=""
SHAPE_DEF="$(cat "$SCRIPT_DIR/received-shape.jq")
"
if jq -e "$SHAPE_DEF"'. != shape_view' "$SBOM" >/dev/null 2>&1; then
    SHAPE_FREE="$(mktemp)"
    trap 'rm -f "${SHAPE_FREE:-}"' EXIT
    if jq "$SHAPE_DEF"'shape_view' "$SBOM" > "$SHAPE_FREE" 2>/dev/null; then
        echo "[security] WARN: $(jq -r "$SHAPE_DEF"'shape_note' "$SBOM" 2>/dev/null)" >&2
        SBOM="$SHAPE_FREE"
    else
        rm -f "$SHAPE_FREE"; SHAPE_FREE=""
    fi
fi

JSON="${OUT_PREFIX}_security.json"
# Trivy's own result, kept apart below only when another engine is merged in.
# A copy left by an earlier run in the same folder is not this run's.
TRIVY_ONLY="${OUT_PREFIX}_security_trivy.json"
rm -f "$TRIVY_ONLY"
MD="${OUT_PREFIX}_security.md"
HTML="${OUT_PREFIX}_security.html"
GEN_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

echo "[security] running Trivy SBOM scan..."
# Trivy's stderr goes to a file of this run's own: a shared /tmp/trivy.err let
# two scans at once read each other's errors and pick the wrong retry.
TRIVY_ERR=$(mktemp)
# The SBOM the matchers read: libraries found from class fingerprints only
# (javafp.py) are candidates and are matched against nothing, wherever they sit
# in the document. The parsed document decides, and each matcher's input is
# checked again right before it runs: a matcher whose input still holds one, or
# cannot be read, is not run.
SBOM_MATCH="$SBOM"
MATCH_BLOCKED=""
no_candidates() {
    jq -es "$(cat "$SCRIPT_DIR/vuln-coverage.jq")"'
        [ .[] | .. | objects | select(vc_class_fingerprint) ] | length == 0' "$1" >/dev/null 2>&1
}
match_allowed() {
    [ -z "$MATCH_BLOCKED" ] || return 1
    no_candidates "$1" && return 0
    MATCH_BLOCKED="the class fingerprint candidates could not be taken out of the SBOM"
    echo "[security] WARN: ${MATCH_BLOCKED}; no vulnerability matcher is run on it." >&2
    return 1
}
if ! no_candidates "$SBOM"; then
    SBOM_MATCH="$(mktemp)"
    if ! jq "$(cat "$SCRIPT_DIR/vuln-coverage.jq")"'
            def strip:
              walk(if type == "array"
                   then map(select((type == "object" and vc_class_fingerprint) | not)) else . end)
              | if (.metadata.component? | type) == "object" and (.metadata.component | vc_class_fingerprint)
                then del(.metadata.component) else . end;
            strip
         ' "$SBOM" > "$SBOM_MATCH" 2>/dev/null; then
        echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "$SBOM_MATCH"
        MATCH_BLOCKED="the class fingerprint candidates could not be taken out of the SBOM"
        echo "[security] WARN: ${MATCH_BLOCKED}; no vulnerability matcher is run." >&2
    fi
fi
SBOM_TRIVY="$SBOM_MATCH"
purls_renamed='[]'
trap 'rm -f "$TRIVY_ERR" "${SHAPE_FREE:-}"; [ "$SBOM_TRIVY" = "$SBOM_MATCH" ] || rm -f "$SBOM_TRIVY"; [ "$SBOM_MATCH" = "$SBOM" ] || rm -f "$SBOM_MATCH"' EXIT
# The projects of a multi-ecosystem source tree (bomlens:source-project,
# stamp-metadata.sh) are the user's own, often named after the scanned folder
# (pkg:pypi/app@latest), and not the registry packages that share the name.
# Trivy's copy goes without them or their modules (the applications nested in
# a project): what is nested in them moves to the top level, and an edge to one
# names what it depends on. The mark is honoured only in this run's own source
# scan (sp_marks_trusted): a received SBOM is given to Trivy as it is.
if command -v jq >/dev/null 2>&1 \
   && jq -e 'any(.components[]? | recurse(.components[]?); type == "object" and any(.properties[]?; .name == "bomlens:source-project" and .value == "true")) and (($ENV.MODE // "") | . == "" or . == "SOURCE" or . == "POSTPROCESS")' "$SBOM_TRIVY" >/dev/null 2>&1; then
    trivy_view_p="$(mktemp)"
    # The newline keeps the call apart from a comment on the file's last line.
    if [ -f "$SCRIPT_DIR/source-project.jq" ] && jq "$(cat "$SCRIPT_DIR/source-project.jq")"'
sp_view' "$SBOM_TRIVY" > "$trivy_view_p" 2>/dev/null; then
        [ "$SBOM_TRIVY" = "$SBOM_MATCH" ] || rm -f "$SBOM_TRIVY"
        SBOM_TRIVY="$trivy_view_p"
        echo "[security] left the projects of the scanned tree out of what Trivy reads (delivered SBOM unchanged)."
    else
        rm -f "$trivy_view_p"
        echo "[security] WARN: could not leave the projects of the scanned tree out of what Trivy reads; a project named like a registry package can be matched as one" >&2
    fi
fi
# Trivy reads the top level of components[] only: a component nested in
# another one's components is not matched. Trivy's copy lists every nested
# component at the top level, right after the one it was nested in, at any
# depth. A nested copy whose bom-ref is already listed is not listed again, so
# every bom-ref names one entry; if its purl differs from the ones listed under
# that bom-ref, it is listed without the bom-ref, so that purl is still matched
# and its finding is named by the purl. The bom-refs are kept, so the dependencies
# still resolve and Trivy names a finding by the delivered component's
# bom-ref; a nested component without one is given to Trivy as a top-level
# one without one is, and its finding is named by its purl. Done after the
# projects are left out (they are told apart by what is nested in them) and
# before the rewrites below, which then reach the nested components too.
# The scan targets at the top level before this, as they read after it: only
# those can be put back as the root below (null: nothing was moved).
top_targets='null'
if command -v jq >/dev/null 2>&1 \
   && jq -e 'any(.components[]?; type == "object" and ((.components | arrays | length) > 0))' "$SBOM_TRIVY" >/dev/null 2>&1; then
    trivy_view_f="$(mktemp)"
    top_targets="$(jq -c '[ .components[] | objects
        | select(any(.properties[]?; .name == "bomlens:scan-target" and .value == "true")) | del(.components) ]' "$SBOM_TRIVY" 2>/dev/null)" \
        || top_targets='[]'
    if jq '
        def refkey: .["bom-ref"] | if type == "string" and . != "" then . else null end;
        def purlkey: .purl | if type == "string" and . != "" then . else null end;
        def nested: objects | del(.components), ((.components | arrays | .[]) | nested);
        def entry($top): {c: ., top: $top, r: refkey, p: purlkey, pk: (purlkey // "")};
        # bom-ref -> the purls listed under it, from the top level first.
        (reduce (.components[] | objects | select(refkey != null) | [refkey, (purlkey // "")]) as $k ({};
            .[$k[0]][$k[1]] = true)) as $top
        # Appended by index (.out[.n]), which stays linear on a large list. The
        # loop body builds no object and uses no //: either makes jq copy the
        # whole state on every step.
        | .components = (reduce (.components[]
                                 | if type == "object"
                                   then (del(.components) | entry(true)), ((.components | arrays | .[]) | nested | entry(false))
                                   else {c: ., top: true} end) as $e
              ({seen: $top, out: [], n: 0};
               if $e.top or $e.r == null then .out[.n] = $e.c | .n += 1
               elif .seen[$e.r] == null then .seen[$e.r][$e.pk] = true | .out[.n] = $e.c | .n += 1
               # The bom-ref is taken: a copy with a purl not yet listed under
               # it goes without the bom-ref, so its purl is still matched; any
               # other copy is not listed again.
               elif $e.p == null or .seen[$e.r][$e.p] then .
               else .seen[$e.r][$e.p] = true | .out[.n] = ($e.c | del(.["bom-ref"])) | .n += 1 end)
            | .out)
       ' "$SBOM_TRIVY" > "$trivy_view_f" 2>/dev/null; then
        [ "$SBOM_TRIVY" = "$SBOM_MATCH" ] || rm -f "$SBOM_TRIVY"
        SBOM_TRIVY="$trivy_view_f"
        echo "[security] listed the nested components at the top level of what Trivy reads (delivered SBOM unchanged)."
    else
        rm -f "$trivy_view_f"
        top_targets='null'
        echo "[security] WARN: could not list the nested components at the top level of what Trivy reads; Trivy does not match a nested component" >&2
    fi
fi
# Trivy's view of the SBOM. Syft names some operating systems and their rpm purls
# differently from Trivy, which then matches no OS package at all: Red Hat is
# `rhel` (the OS name only), SUSE Linux Enterprise `sles` (the purls only), and
# Oracle Linux, AlmaLinux and Amazon Linux `ol`, `almalinux` and `amzn` (both).
# Trivy's input copy uses its names; the delivered SBOM keeps syft's, and the
# purls in Trivy's result are written back below so that they match the SBOM.
OS_NAMES='{"rhel":"redhat","ol":"oracle","almalinux":"alma","amzn":"amazon"}'
PURL_NAMES='{"sles":"suse","ol":"oracle","almalinux":"alma","amzn":"amazon"}'
if command -v jq >/dev/null 2>&1 \
   && jq -e --argjson os "$OS_NAMES" --argjson ns "$PURL_NAMES" '
        any(.components[]?;
            (.type == "operating-system" and ($os[(.name // "") | ascii_downcase] != null))
            or (((.purl // "") | capture("^pkg:rpm/(?<n>[^/]+)/") | $ns[.n]) != null))' "$SBOM_TRIVY" >/dev/null 2>&1; then
    trivy_view="$(mktemp)"
    # A namespace is renamed only when the SBOM does not already use Trivy's
    # name, so that writing the result back cannot rename a purl of the SBOM's own.
    renamed="$(jq -c --argjson ns "$PURL_NAMES" '
        [.components[]?.purl // "" | capture("^pkg:rpm/(?<n>[^/]+)/").n] as $used
        | [$ns | to_entries[] | select((.key as $k | $used | index($k)) and (.value as $v | $used | index($v) | not))]' "$SBOM_TRIVY" 2>/dev/null)" || renamed='[]'
    if jq --argjson os "$OS_NAMES" --argjson renamed "${renamed:-[]}" '
        .components |= map(
            if .type == "operating-system" and ($os[(.name // "") | ascii_downcase] != null)
            then .name = $os[.name | ascii_downcase]
            elif .purl then reduce $renamed[] as $r (.; .purl |= sub("^pkg:rpm/" + $r.key + "/"; "pkg:rpm/" + $r.value + "/"))
            else . end)
       ' "$SBOM_TRIVY" > "$trivy_view" 2>/dev/null; then
        [ "$SBOM_TRIVY" = "$SBOM_MATCH" ] || rm -f "$SBOM_TRIVY"
        SBOM_TRIVY="$trivy_view"
        purls_renamed="${renamed:-[]}"
        echo "[security] gave Trivy the distribution names it reads for the OS packages (delivered SBOM unchanged)."
    else
        rm -f "$trivy_view"
    fi
fi
# Two more differences between the delivered SBOM and what Trivy reads, handled
# the same way (Trivy's copy only, purls written back below):
#   - An image, binary or firmware scan keeps the scanned artifact as a component
#     marked bomlens:scan-target, under a root named after the product
#     (stamp-metadata.sh --keep-target). Trivy is given the artifact as the root
#     again, as the scanner wrote it, so it reads the document as it always has.
#     Only in a run that wrote the mark (sp_marks_target in source-project.jq):
#     elsewhere the marked component is read as any component.
#   - The Go standard library is written as pkg:github/golang/go@go1.25.5
#     (go-components.py). Trivy matches it only as pkg:golang/stdlib@v1.25.5,
#     and compares a pre-release correctly only in semver form: go1.21rc2 is
#     given as v1.21.0-rc.2 (v1.21rc2 reads as the 1.21.0 release).
stdlib_purls='[]'
if command -v jq >/dev/null 2>&1 \
   && jq -e 'any(.components[]?; type == "object"
                 and ((any(.properties[]?; .name == "bomlens:scan-target" and .value == "true")
                       and (($ENV.MODE // "") | IN("IMAGE", "BINARY", "FIRMWARE", "MERGE")))
                      or ((.purl // "") | test("^pkg:github/golang/go@go[0-9]"))))' "$SBOM_TRIVY" >/dev/null 2>&1; then
    stdlib_purls="$(jq -c '
        def semver: (capture("^go(?<maj>[0-9]+)\\.(?<min>[0-9]+)(\\.(?<pat>[0-9]+))?(?<pre>(alpha|beta|rc))?(?<n>[0-9]+)?$") // null) as $m
          | if $m == null then sub("^go"; "")
            else "\($m.maj).\($m.min).\($m.pat // "0")" + (if $m.pre then "-\($m.pre).\($m.n // "0")" else "" end) end;
        [ .components[]? | recurse(.components[]?) | objects
          | select((.purl // "") | strings | test("^pkg:github/golang/go@go[0-9]"))
          | {own: .purl, ref: (.["bom-ref"] // ""),
             trivy: ("pkg:golang/stdlib@v" + (.purl | sub("^pkg:github/golang/go@"; "") | split("?")[0] | split("#")[0] | semver))} ]
        | unique' "$SBOM_TRIVY" 2>/dev/null)" || stdlib_purls='[]'
    trivy_view2="$(mktemp)"
    if jq --argjson std "${stdlib_purls:-[]}" --argjson toptargets "${top_targets:-null}" '
        def is_target: type == "object" and ((.type // "") | IN("container", "firmware", "file", "device", "platform"))
                       and any(.properties[]?; .name == "bomlens:scan-target" and .value == "true")
                       and (($ENV.MODE // "") | IN("IMAGE", "BINARY", "FIRMWARE", "MERGE"));
        # Only the single scan target the root depends on alone is put back as
        # the root: a merge of several scans carries one target per input and
        # is given to Trivy as it is. A target listed at the top level only for
        # Trivy (nested in the SBOM) is not counted.
        ([ .components[]? | select(is_target)
           | select($toptargets == null or (. as $c | any($toptargets[]; . == $c))) ]) as $ts
        | (.metadata.component["bom-ref"] // "") as $r0
        | (if ($ts | length) == 1
              and ([ .dependencies[]? | objects | select(.ref == $r0) | .dependsOn ] | first) == [ $ts[0]["bom-ref"] ]
           then $ts[0] else null end) as $t
        | (if $t == null then .
           else (.metadata.component["bom-ref"] // "") as $root
                # The root kept the type the scanner wrote (a firmware target is
                # stored as type file), so the type comes from the root.
                | (.metadata.component.type // $t.type) as $rtype
                | .metadata.component = ($t | .properties = [ .properties[]? | select(.name? != "bomlens:scan-target") ]
                                           | if (.properties | length) == 0 then del(.properties) else . end
                                           | if $rtype != null then .type = $rtype else . end)
                | .components = [ .components[] | select(. != $t) ]
                | (if (.dependencies | type) == "array"
                   then .dependencies = [ .dependencies[] | select((type == "object" and .ref == $root) | not) ]
                   else . end) end)
        | ($std | map({key: .own, value: .trivy}) | from_entries) as $m
        | (.. | objects | select(has("purl") and ((.purl | type) == "string") and ($m[.purl] != null))) |= (.purl = $m[.purl])
       ' "$SBOM_TRIVY" > "$trivy_view2" 2>/dev/null; then
        [ "$SBOM_TRIVY" = "$SBOM_MATCH" ] || rm -f "$SBOM_TRIVY"
        SBOM_TRIVY="$trivy_view2"
        echo "[security] gave Trivy the scanned artifact as the root and the Go standard library as pkg:golang/stdlib where present (delivered SBOM unchanged)."
    else
        rm -f "$trivy_view2"
        stdlib_purls='[]'
    fi
fi
# Packages inside a snap (snap-distro.py) belong to the snap's own base system,
# not to the operating system of the scanned root. Trivy's SBOM decoder puts every
# OS package on the one operating-system component and ignores the purl's distro
# qualifier, so the main pass reads the SBOM without them, and each distro they
# name gets a pass of its own below (its packages and an operating-system
# component for that distro). Snap packages with no known distro are not matched.
trap 'rm -f "$TRIVY_ERR" "${SHAPE_FREE:-}"; [ "$SBOM_TRIVY" = "$SBOM_MATCH" ] || rm -f "$SBOM_TRIVY"; [ -z "${SNAP_FULL:-}" ] || [ "$SNAP_FULL" = "$SBOM_MATCH" ] || rm -f "$SNAP_FULL"; [ "$SBOM_MATCH" = "$SBOM" ] || rm -f "$SBOM_MATCH"' EXIT
SNAP_PASS_GROUPS=""; SNAP_FAILED=""; SNAP_UNCHECKED_LIST='[]'; SNAP_FULL=""
SNAP_SEL='(((.purl // "") | test("^pkg:(rpm|deb|apk)/")) and any((.properties // [])[]?; .name == "bomlens:snap"))'
if command -v jq >/dev/null 2>&1 && jq -e "any(.components[]?; $SNAP_SEL)" "$SBOM_TRIVY" >/dev/null 2>&1; then
    SNAP_FULL="$SBOM_TRIVY"
    SNAP_PASS_GROUPS="$(jq -r "[.components[]? | select($SNAP_SEL)
        | ((.properties // [])[] | select(.name == \"bomlens:snap-base-distro\") | .value)] | unique | .[]" "$SNAP_FULL" 2>/dev/null)"
    trivy_nosnap="$(mktemp)"
    if jq ".components |= map(select($SNAP_SEL | not))" "$SNAP_FULL" > "$trivy_nosnap" 2>/dev/null; then
        SBOM_TRIVY="$trivy_nosnap"
        echo "[security] left the packages inside snaps out of the pass against the root's distro; each snap base distro is matched on its own (delivered SBOM unchanged)."
    else
        rm -f "$trivy_nosnap"; SNAP_FULL=""
    fi
fi
# --exit-code 0: report-only (never fail the scan pipeline on findings).
trivy_ok=""
trivy_in="$SBOM_TRIVY"
trivy_in_tmp=""
for _attempt in 1 2; do
    match_allowed "$trivy_in" || { echo "$MATCH_BLOCKED" > "$TRIVY_ERR"; break; }
    if trivy sbom --quiet --format json --output "$JSON" --exit-code 0 "$trivy_in" 2>"$TRIVY_ERR"; then
        trivy_ok=1
        break
    fi
    command -v jq >/dev/null 2>&1 || break
    next="$(mktemp)"
    if grep -qi "invalid specification version" "$TRIVY_ERR" \
       && jq '
           (.specVersion // "") as $s
           # A supplier-submitted SBOM can carry a malformed specVersion (observed:
           # syft2 1.46.0 writing "1.70" instead of "1.7") that Trivy refuses outright.
           # Strip a spurious trailing zero when the shape matches; otherwise fall back
           # to the newest version Trivy is known to accept.
           | .specVersion = (if ($s | test("^[0-9]+\\.[0-9]0$")) then ($s | sub("0$"; ""))
                              else "1.6" end)
         ' "$trivy_in" > "$next" 2>/dev/null; then
        echo "[security] Trivy rejected the SBOM's specVersion (\"$(jq -r '.specVersion' "$trivy_in")\"); re-ran with it normalized for Trivy input (delivered SBOM unchanged)."
    elif grep -qi "unmarshal component type\|unsupported type" "$TRIVY_ERR" \
       && jq '.metadata.component.type = "application"' "$trivy_in" > "$next" 2>/dev/null; then
        # Trivy 0.70's CycloneDX decoder rejects some valid-but-newer ROOT component
        # types ("firmware" from a firmware scan is CycloneDX 1.4+), failing the whole
        # decode with "unsupported type". Retry with the root coerced to a type Trivy
        # accepts; the delivered SBOM keeps its accurate type — only Trivy's input copy
        # is remapped, and component types are left untouched, so vulnerability
        # matching is unaffected.
        echo "[security] Trivy could not decode the SBOM's root component type; re-ran with it coerced to 'application' for Trivy input (delivered SBOM unchanged)."
    else
        rm -f "$next"
        break
    fi
    [ -n "$trivy_in_tmp" ] && rm -f "$trivy_in_tmp"
    trivy_in="$next"
    trivy_in_tmp="$next"
done

if [ -z "$trivy_ok" ] && grep -qi "multiple types of OS packages" "$TRIVY_ERR" && command -v jq >/dev/null 2>&1; then
    # Trivy's SBOM decoder refuses a CycloneDX document whose OS packages span more
    # than one package-manager family (e.g. an rpm base merged with a deb or apk
    # layer) — it can't tell which single OS the packages belong to. merge-sbom.sh
    # produces exactly this shape for layered images that mix bases, so the whole
    # scan (every purl type, not just the OS packages) would otherwise fail. Work
    # around it by scanning once per OS family present — each pass keeps every
    # non-OS-package component plus only that family's OS packages — and unioning
    # the results; the delivered SBOM is untouched, only Trivy's input copies split.
    os_types=$(jq -r '
        [ .components[]? | (.purl // "")
          | select(test("^pkg:(rpm|deb|apk)/"))
          | capture("^pkg:(?<t>rpm|deb|apk)/").t ]
        | unique | .[]' "$SBOM_TRIVY" 2>/dev/null)
    if [ -n "$os_types" ]; then
        split_outs=()
        for t in $os_types; do
            split_in="$(mktemp)"; split_out="$(mktemp)"
            jq --arg t "$t" '
                .components = [ .components[]
                    | select((((.purl // "") | test("^pkg:(rpm|deb|apk)/")) | not)
                              or ((.purl // "") | test("^pkg:" + $t + "/"))) ]
            ' "$SBOM_TRIVY" > "$split_in" 2>/dev/null
            if trivy sbom --quiet --format json --output "$split_out" --exit-code 0 "$split_in" 2>>"$TRIVY_ERR"; then
                split_outs+=("$split_out")
            else
                rm -f "$split_out"
            fi
            rm -f "$split_in"
        done
        if [ "${#split_outs[@]}" -gt 0 ]; then
            # Every split keeps the full non-OS component set, so a non-OS finding
            # (e.g. a maven CVE) is independently redetected in each split and would
            # appear once per OS family without this — dedup by (Target,
            # purl-or-pkg, CVE) while keeping each Target's findings grouped.
            jq -s '
                [ .[].Results[]? ]
                | group_by(.Target)
                | map({
                    Target: .[0].Target,
                    Class: .[0].Class,
                    Vulnerabilities: ([ .[].Vulnerabilities[]? ]
                        | group_by(((.PkgIdentifier // {}).PURL // .PkgName // "") + "|" + (.VulnerabilityID // ""))
                        | map(.[0]))
                  })
                | { Results: . }
            ' "${split_outs[@]}" > "$JSON" 2>/dev/null \
                && trivy_ok=1
            echo "[security] Trivy rejected the SBOM's mixed OS package families ($(echo "$os_types" | tr '\n' ' ')); re-ran once per family and merged the results (delivered SBOM unchanged)."
        fi
        rm -f "${split_outs[@]}"
    fi
fi

# Trivy fails the whole scan, every purl type included, when it cannot match the
# OS packages: for Red Hat, a release or content set its database has no CPE
# entry for ("unable to find CPE indices", aquasecurity/trivy-db#435). Scan again
# without the OS packages and the operating-system component, so the other
# components still get a result, and record in ScanError (Scope "os-packages")
# that the OS packages were not checked. A finding list from this pass is never
# a clean result: every consumer of ScanError treats it as incomplete.
OS_SKIPPED_N=0
if [ -z "$trivy_ok" ] && command -v jq >/dev/null 2>&1 \
   && grep -qi "unable to scan OS packages\|failed vulnerability detection of OS packages\|unable to find CPE indices" "$TRIVY_ERR"; then
    os_err=$(tr -d '\000\r' < "$TRIVY_ERR" | grep -v '^[[:space:]]*$' | tail -n 1 \
        | sed 's/^.*failed detection: //' | cut -c1-300)
    no_os_in="$(mktemp)"
    if jq '
        def ospkg: ((.purl // "") | test("^pkg:(rpm|deb|apk)/")) or (.type == "operating-system");
        def strip: if (.components | type) == "array"
                   then .components = [ .components[] | select(ospkg | not) | strip ] else . end;
        strip' "$trivy_in" > "$no_os_in" 2>/dev/null; then
        OS_SKIPPED_N=$(jq '[ .components[]? | recurse(.components[]?) | select((.purl // "") | test("^pkg:(rpm|deb|apk)/")) ] | length' "$trivy_in" 2>/dev/null || echo 0)
        if trivy sbom --quiet --format json --output "$JSON" --exit-code 0 "$no_os_in" 2>>"$TRIVY_ERR"; then
            tmp_os="$(mktemp)"
            if jq --arg msg "$os_err" --argjson n "${OS_SKIPPED_N:-0}" '
                    . + {ScanError: {Engine: "Trivy", Scope: "os-packages", NotChecked: $n,
                         Message: ("Operating-system packages (" + ($n | tostring) + ") were not checked for vulnerabilities; the other components were. Trivy: " + $msg)}}' \
                    "$JSON" > "$tmp_os" 2>/dev/null; then
                mv "$tmp_os" "$JSON"
                trivy_ok=1
                echo "[security] WARN: Trivy could not match the operating-system packages; re-ran without them. ${OS_SKIPPED_N} OS package(s) were NOT checked for vulnerabilities (delivered SBOM unchanged)." >&2
            else
                rm -f "$tmp_os"
            fi
        fi
    fi
    rm -f "$no_os_in"
fi
[ -n "$trivy_in_tmp" ] && rm -f "$trivy_in_tmp"
if [ -z "$trivy_ok" ]; then
    echo "[security] WARN: Trivy scan failed:" >&2
    cat "$TRIVY_ERR" >&2
    # Emit an empty-but-valid report so downstream steps don't break, but record
    # the failure in the report itself (ScanError): an empty Results array is
    # otherwise indistinguishable from a clean "0 vulnerabilities" result, and
    # consumers have misread failed scans (DB download failure, undecodable
    # SBOM) as a pass. Trivy prints its fatal reason as the last stderr line.
    ERR_MSG=$(tr -d '\000\r' < "$TRIVY_ERR" | grep -v '^[[:space:]]*$' | tail -n 1 | cut -c1-400)
    jq -n --arg msg "${ERR_MSG:-trivy sbom exited with an error}" \
        '{Results: [], ScanError: {Engine: "Trivy", Message: $msg}}' > "$JSON"
fi

# One pass per snap base distro (see above): the packages of those snaps and an
# operating-system component for that distro, appended to the result. Findings
# keep their package purl, which names the snap's package in the SBOM.
if [ -n "$trivy_ok" ] && [ -n "$SNAP_FULL" ]; then
    snap_outs=()
    for g in $SNAP_PASS_GROUPS; do
        snap_in="$(mktemp)"; snap_out="$(mktemp)"
        if jq --arg g "$g" "
            ((\$g | capture(\"^(?<id>.+)-(?<v>[0-9][^-]*)\$\")) ) as \$d
            | .components = ([.components[]? | select($SNAP_SEL
                and any((.properties // [])[]?; .name == \"bomlens:snap-base-distro\" and .value == \$g))]
              + [{type: \"operating-system\", \"bom-ref\": (\"os:\" + \$d.id + \"@\" + \$d.v), name: \$d.id, version: \$d.v}])
            | .dependencies = []
        " "$SNAP_FULL" > "$snap_in" 2>/dev/null \
           && match_allowed "$snap_in" \
           && trivy sbom --quiet --format json --output "$snap_out" --exit-code 0 "$snap_in" 2>>"$TRIVY_ERR"; then
            snap_outs+=("$snap_out")
        else
            SNAP_FAILED="$SNAP_FAILED $g"
            rm -f "$snap_out"
            echo "[security] WARN: Trivy could not match the snap packages of $g; they are listed as not checked." >&2
        fi
        rm -f "$snap_in"
    done
    if [ "${#snap_outs[@]}" -gt 0 ]; then
        tmp_sn="$(mktemp)"
        if jq -s '.[0] as $m | $m + {Results: ((($m.Results // []) + ([.[1:][] | .Results[]?])))}' "$JSON" "${snap_outs[@]}" > "$tmp_sn" 2>/dev/null; then
            mv "$tmp_sn" "$JSON"
        else
            rm -f "$tmp_sn"
            echo "[security] WARN: could not add the snap pass results." >&2
        fi
        rm -f "${snap_outs[@]}"
    fi
    # The snap packages no pass matched: no known base distro, or a pass that
    # failed. They are listed as unchecked components below, like any component
    # no check could reach; the scan itself did not fail.
    SNAP_UNCHECKED_LIST="$(jq -c --arg failed "$SNAP_FAILED" "
        (\$failed | split(\" \") | map(select(. != \"\"))) as \$f
        | [.components[]? | select($SNAP_SEL)
            | ([(.properties // [])[]? | select(.name == \"bomlens:snap-base-distro\") | .value] | first) as \$d
            | select(\$d == null or (\$d | IN(\$f[])))
            | {Name: .name, Version: (.version // \"\"), PURL: (.purl // \"\"), Reason: \"snap-distro\"}]" "$SNAP_FULL" 2>/dev/null)" || SNAP_UNCHECKED_LIST='[]'
    [ -n "$SNAP_UNCHECKED_LIST" ] || SNAP_UNCHECKED_LIST='[]'
    [ "$SNAP_FULL" = "$SBOM_MATCH" ] || [ "$SNAP_FULL" = "$SBOM_TRIVY" ] || rm -f "$SNAP_FULL"
fi

# Ensure .Results exists even when Trivy omits it (e.g. SBOM with no components).
if ! jq -e 'has("Results")' "$JSON" >/dev/null 2>&1; then
    tmp_r="$(mktemp)"
    if jq '. + {Results: []}' "$JSON" > "$tmp_r" 2>/dev/null; then mv "$tmp_r" "$JSON"; else echo '{"Results":[]}' > "$JSON"; rm -f "$tmp_r"; fi
fi

# The renamed purls Trivy reports are the ones it was given; write back the SBOM's own.
if [ "$purls_renamed" != '[]' ]; then
    tmp_s="$(mktemp)"
    if jq --argjson renamed "$purls_renamed" '
           def own: reduce $renamed[] as $r (.; sub("^pkg:rpm/" + $r.value + "/"; "pkg:rpm/" + $r.key + "/"));
           (.Results[]?.Vulnerabilities[]?.PkgIdentifier.PURL | strings) |= own
           | (.Results[]?.Packages[]?.Identifier.PURL | strings) |= own' "$JSON" > "$tmp_s" 2>/dev/null; then
        mv "$tmp_s" "$JSON"
    else
        rm -f "$tmp_s"
    fi
fi

# The same for the Go standard library: Trivy reports the pkg:golang/stdlib
# purl it was given; write back the SBOM's pkg:github/golang/go. Trivy names
# the component it matched by its bom-ref (BOMRef), which keeps apart two
# components whose own purls differ only in qualifiers; the purl is the fallback.
if [ "$stdlib_purls" != '[]' ]; then
    tmp_g="$(mktemp)"
    if jq --argjson std "$stdlib_purls" '
           ($std | map({key: .trivy, value: .own}) | from_entries) as $m
           | ($std | map(select(.ref != "") | {key: .ref, value: .own}) | from_entries) as $byref
           | def own($id): if (($id.BOMRef // "") | type) == "string" and $byref[$id.BOMRef // ""] != null then $byref[$id.BOMRef]
                           elif $m[$id.PURL] != null then $m[$id.PURL] else $id.PURL end;
           (.Results[]?.Vulnerabilities[]?.PkgIdentifier | objects | select((.PURL | type) == "string")) |= (.PURL = own(.))
           | (.Results[]?.Packages[]?.Identifier | objects | select((.PURL | type) == "string")) |= (.PURL = own(.))' "$JSON" > "$tmp_g" 2>/dev/null; then
        mv "$tmp_g" "$JSON"
    else
        rm -f "$tmp_g"
    fi
fi

# Distribution advisory numbers (DLA-..., SUSE-SU-...) are not vulnerability
# ids: report them under the CVE the advisory names, or, when it names none,
# move them to the top-level Advisories list, out of the counts. Done on
# Trivy's result before the other engines' results are merged in, so the merge
# below drops a CVE another engine reports for the same package. Rewrites
# _security.json in place so the web layer, the risk report and the gate read
# the same list. When that changes anything, Trivy's own result is kept apart
# first, the same way the sidecar merge keeps it.
if [ -f "$SCRIPT_DIR/security-advisory-ids.jq" ]; then
    tmp_a="$(mktemp)"
    if jq -f "$SCRIPT_DIR/security-advisory-ids.jq" "$JSON" > "$tmp_a" 2>/dev/null; then
        if jq -n -e --slurpfile a "$JSON" --slurpfile b "$tmp_a" '$a[0] == $b[0]' >/dev/null 2>&1; then
            rm -f "$tmp_a"
        else
            [ -f "$TRIVY_ONLY" ] || cp "$JSON" "$TRIVY_ONLY"
            mv "$tmp_a" "$JSON"
        fi
    else
        rm -f "$tmp_a"
        echo "[security] WARN: could not separate distribution advisory numbers from CVE ids; reporting them as findings." >&2
    fi
fi

# Deep-CVE (opt-in image): run grype's CPE matcher for the NVD-only maven CVEs
# Trivy misses (older Apache libs whose CVEs live in NVD keyed by CPE, absent from
# the GitHub Security Advisory data Trivy uses for maven). scan-nvd-cpe.py drops a
# ${OUT_PREFIX}_security_grype.json sidecar in the same .Results[].Vulnerabilities[]
# shape. grype is only in the deep-cve image, so this is a no-op elsewhere; the
# script also self-skips when grype is absent. Disable with DEEP_CVE=false.
if command -v grype >/dev/null 2>&1 && [ "${DEEP_CVE:-true}" != "false" ] && match_allowed "$SBOM_MATCH"; then
    python3 "$SCRIPT_DIR/scan-nvd-cpe.py" "$SBOM_MATCH" "$OUT_PREFIX" \
        || echo "[security] WARN: grype CPE (deep-cve) scan failed; reporting Trivy results only." >&2
fi

# Go vulnerability database (default on): in the Trivy database measured for
# #977, every Go finding had DataSource.ID "ghsa", and Go advisories that exist
# only in vuln.go.dev (GO- ids), or that the GitHub Advisory Database files
# under another module or a package path, were not reported. scan-go-vulndb.py
# matches each pkg:golang component against the database snapshot bundled in
# the image (or BOMLENS_GO_VULNDB_PATH: vulndb.zip from vuln.go.dev, or a
# folder holding it unpacked) and writes the findings no report above already
# lists, by CVE, GHSA or GO id, as _security_govulndb.json. A bundled snapshot
# older than BOMLENS_GO_VULNDB_MAX_AGE_DAYS is replaced for this scan by a
# download (BOMLENS_GO_VULNDB_URL) unless the scan is offline; see the script.
# BOMLENS_GO_VULNDB=false turns it off. entrypoint.sh records the step
# (go-vulndb) from BOMLENS_GO_VULNDB_STATUS_FILE and this file.
GOVULNDB_SIDECAR="${OUT_PREFIX}_security_govulndb.json"
rm -f "$GOVULNDB_SIDECAR"
GOVULNDB_DB="${BOMLENS_GO_VULNDB_PATH:-$SCRIPT_DIR/go-vulndb.zip}"
_gv_flags=()
[ -n "${BOMLENS_GO_VULNDB_PATH:-}" ] || _gv_flags=(--bundled)
if [ "${BOMLENS_GO_VULNDB:-true}" != "false" ] && [ -e "$GOVULNDB_DB" ] && [ -f "$SCRIPT_DIR/scan-go-vulndb.py" ] && match_allowed "$SBOM_MATCH"; then
    _gv_reports=("$JSON")
    for _gv_engine in cvebintool grype; do
        [ -f "${OUT_PREFIX}_security_${_gv_engine}.json" ] && _gv_reports+=("${OUT_PREFIX}_security_${_gv_engine}.json")
    done
    _gv_rc=0
    python3 "$SCRIPT_DIR/scan-go-vulndb.py" "${_gv_flags[@]}" "$SBOM_MATCH" "$OUT_PREFIX" "$GOVULNDB_DB" "${_gv_reports[@]}" || _gv_rc=$?
    case "$_gv_rc" in
        0|11) ;;
        *) rm -f "$GOVULNDB_SIDECAR"
           echo "[security] WARN: the Go vulnerability database check failed (exit $_gv_rc); reporting the other engines' results only." >&2 ;;
    esac
fi

# Merge Trivy-shaped CVE sidecars from other engines, if present:
#   _security_cvebintool.json: components with no package purl, matched by CPE
#                                against the bundled NVD index (match-cpe-index.sh)
#   _security_grype.json       — deep-cve maven NVD-CPE findings (grype)
# Each already carries the .Results[].Vulnerabilities[] contract, so we append its
# Results to Trivy's; the FINDINGS dedup above collapses any (purl, cve) overlap so
# the report and its counts read one unified, non-double-counted file.
#   _security_yocto.json       — the CVEs a Yocto build left unresolved: VEX
#                                statements from an SPDX 3.0 document
#                                (parse-yocto-spdx.py), or cve-check's Unpatched
#                                entries when the build published no SPDX
#                                (parse-yocto-manifests.py). The ones the build
#                                patched or judged not applicable are counted in
#                                _yocto_vex.json instead of listed here.
#   _security_govulndb.json    : Go modules matched against the Go
#                                vulnerability database, less what the
#                                reports above already list (by alias)
for engine in cvebintool grype yocto govulndb; do
    SIDECAR="${OUT_PREFIX}_security_${engine}.json"
    [ -f "$SIDECAR" ] && jq -e '.Results' "$SIDECAR" >/dev/null 2>&1 || continue
    SIDE_N=$(jq '[.Results[].Vulnerabilities[]?] | length' "$SIDECAR" 2>/dev/null || echo 0)
    [ "${SIDE_N:-0}" -gt 0 ] || continue
    # Keep Trivy's own output apart before the first merge: a program that runs
    # this image as its scan engine reads one engine's results (the
    # vulnerabilities.trivy output in bomlens-result.json). Without a sidecar
    # there is no copy, and _security.json itself is Trivy's output.
    [ -f "$TRIVY_ONLY" ] || cp "$JSON" "$TRIVY_ONLY"
    tmp_m="$(mktemp)"
    # Append the sidecar's Results but drop any (purl-or-name, cve) already present
    # in the accumulated report, so the raw _security.json is de-duplicated at the
    # source — the web layer reads it directly and must not double-count grype/Trivy
    # overlap. (The FINDINGS dedup above independently protects the rendered report.)
    if jq -s '
        def key: (((.PkgIdentifier // {}).PURL // .PkgName) // "") + "|" + (.VulnerabilityID // "");
        (.[0].Results // []) as $base
        | ([ $base[].Vulnerabilities[]? | key ] | unique) as $seen
        | { Results: ($base + [ .[1].Results[]
              | .Vulnerabilities = [ (.Vulnerabilities // [])[] | select((. | key) as $k | ($seen | index($k)) | not) ] ]) }
          + (.[0] | del(.Results))' "$JSON" "$SIDECAR" > "$tmp_m" 2>/dev/null; then
        KEPT_N=$(jq '[.Results[].Vulnerabilities[]?] | length' "$tmp_m" 2>/dev/null || echo 0)
        PREV_N=$(jq '[.Results[].Vulnerabilities[]?] | length' "$JSON" 2>/dev/null || echo 0)
        mv "$tmp_m" "$JSON"
        echo "[security] merged $((KEPT_N - PREV_N)) new ${engine} CVE(s) (of ${SIDE_N}; overlap deduped) from $(basename "$SIDECAR")."
    else
        rm -f "$tmp_m"
        echo "[security] WARN: failed to merge ${engine} sidecar; reporting prior results only." >&2
    fi
done

# --- Advisories for another language's implementation ---------------------------
#
# NVD files some libraries under one product for all their language
# implementations (apache:thrift for every Thrift binding), so a CPE match on the
# Java library also returns CVEs that the GitHub Advisory Database places in the
# Go, npm, PyPI or Rust package only. other-language-cves.json lists those, by
# package purl and CVE, with the advisory and its ecosystems. Each finding it
# names carries "bomlens:otherLanguage" in _security.json and a mark in the
# reports. Nothing is removed, and severities and counts stay as they are.
OTHER_LANG_MAP="$SCRIPT_DIR/other-language-cves.json"
if [ -f "$OTHER_LANG_MAP" ] && jq -e '.Results' "$JSON" >/dev/null 2>&1; then
    tmp_ol="$(mktemp)"
    if jq --slurpfile ol "$OTHER_LANG_MAP" '
        ($ol[0].components // {}) as $map
        | ($ol[0].checked // "") as $checked
        | def base: (. // "") | tostring | sub("[?#].*$"; "") | sub("@[^@/]*$"; "");
        .Results = [ (.Results // [])[]
          | if (.Vulnerabilities | type) == "array" then
              .Vulnerabilities = [ .Vulnerabilities[]
                | ($map[((.PkgIdentifier // {}).PURL | base)] // {})[.VulnerabilityID // ""] as $e
                | if $e then . + {"bomlens:otherLanguage": {advisory: $e.advisory, ecosystems: $e.ecosystems,
                      source: "GitHub Advisory Database", checked: $checked}} else . end ]
            else . end ]' "$JSON" > "$tmp_ol" 2>/dev/null; then
        mv "$tmp_ol" "$JSON"
        OL_N=$(jq '[.Results[]?.Vulnerabilities[]? | select(has("bomlens:otherLanguage"))] | length' "$JSON" 2>/dev/null || echo 0)
        [ "${OL_N:-0}" -gt 0 ] && echo "[security] marked ${OL_N} finding(s) whose GitHub advisory names only another language's package (other-language-cves.json)."
    else
        rm -f "$tmp_ol"
        echo "[security] WARN: could not read other-language-cves.json; no finding is marked." >&2
    fi
fi

# --- Go reachability (--reachability) ------------------------------------------
#
# The step before this one (reachability.sh) wrote govulncheck's judgements as a
# CycloneDX VEX. Each finding it covers, matched on the advisory id (the CVE or
# one of its references) and the component (purl, else module path and
# version; the path keeps its case, as Go module paths are case-sensitive),
# carries the judgement as "bomlens:reachability" in _security.json,
# and the document has a Reachability summary. A finding judged not_affected
# (code_not_present or code_not_reachable) is listed on its own below and left
# out of the totals, as the kernel's advisories are: it is shown, not dropped. A
# finding with no judgement (not a Go advisory, or one govulncheck does not
# know) is unchanged.
REACH_DOC="${REACHABILITY_DOC:-}"
if [ -n "$REACH_DOC" ] && [ -f "$REACH_DOC" ] && jq -e '.vulnerabilities | type == "array"' "$REACH_DOC" >/dev/null 2>&1; then
    tmp_r="$(mktemp)"
    if jq --slurpfile vex "$REACH_DOC" --arg doc "$(basename "$REACH_DOC")" '
        def np: (. // "") | tostring | sub("[?#].*$"; "") | sub("^pkg:golang/"; "pkg:golang/"; "i");
        def nv: (. // "") | sub("^(go|v)(?=[0-9])"; "");
        def modkey: np | sub("^pkg:golang/"; "") | (split("@") | (.[0:-1] | join("@")) + "@" + (.[-1] | nv));
        ($vex[0]) as $v
        | ([ $v.components[]? | {key: (.["bom-ref"] // .purl // ""), value: (.purl // "")} ] | from_entries) as $purls
        | ([ $v.vulnerabilities[]? as $x
             | ([$x.id] + [$x.references[]?.id]) as $ids
             | $x.affects[]? | ($purls[.ref] // "") as $p | select($p != "")
             | $ids[] as $id
             | ({key: (($p | np) + "|" + $id), value: $x},
                {key: (($p | modkey) + "|" + $id), value: $x}) ]
           # One key can carry more than one statement (two Go advisories with
           # the same CVE): a reached one wins over one that is not.
           | group_by(.key)
           | map({key: .[0].key,
                  value: ((map(.value) | map(select(.analysis.state == "exploitable"))) + map(.value) | .[0])})
           | from_entries) as $map
        | ($v.metadata.properties // [] | map(select(.name == "bomlens:reachability:mode")) | .[0].value // "") as $mode
        | .Results = [ (.Results // [])[] | .Vulnerabilities = [ (.Vulnerabilities // [])[]
            | ((.PkgIdentifier // {}).PURL // "") as $tp
            | (.VulnerabilityID // "") as $id
            | ($map[($tp | np) + "|" + $id]
               // $map[(.PkgName // "") + "@" + (.InstalledVersion | nv) + "|" + $id]) as $x
            | if $x then . + {"bomlens:reachability": ({state: $x.analysis.state}
                  + (if $x.analysis.justification then {justification: $x.analysis.justification} else {} end)
                  + {detail: ($x.analysis.detail // ""),
                     level: ([$x.properties[]? | select(.name == "bomlens:reachability:level") | .value][0] // null),
                     engine: "govulncheck", mode: $mode})}
              else . end ] ]
        | .Reachability = {Engine: "govulncheck", Mode: $mode, Document: $doc}
      ' "$JSON" > "$tmp_r" 2>/dev/null; then
        mv "$tmp_r" "$JSON"
    else
        rm -f "$tmp_r"
        echo "[security] WARN: could not apply the reachability judgements; the report lists every finding as reported." >&2
    fi
fi

# --- Which direct dependency brings each finding in ----------------------------
#
# A vulnerable library is rarely something a developer chose; it arrives through
# one of the few dependencies they did. The SBOM's dependency graph says which:
# walk it from each vulnerable component toward the root and keep the direct
# dependencies met on the way (introduced-by.jq, at most three, nearest first).
# They are written onto each Vulnerabilities entry of _security.json as
# `introducedBy`, and IntroducedBy.State records why the field is empty when it
# is: "no-graph" (the SBOM has no dependency edges, as an SBOM from a fallback
# that reads direct dependencies only has none) or "too-large".
INTRO_STATE="ok"
if [ -f "$SCRIPT_DIR/introduced-by.jq" ] && command -v jq >/dev/null 2>&1; then
    INTRO_PURLS=$(jq -c '[ .Results[]?.Vulnerabilities[]? | ((.PkgIdentifier // {}).PURL // "") | select(. != "") ] | unique' "$JSON" 2>/dev/null || echo '[]')
    [ -n "$INTRO_PURLS" ] || INTRO_PURLS='[]'
    if [ "$INTRO_PURLS" != "[]" ]; then
        INTRO_DOC=$(jq -c --argjson purls "$INTRO_PURLS" --argjson max 3 -f "$SCRIPT_DIR/introduced-by.jq" "$SBOM" 2>/dev/null || true)
        if [ -n "$INTRO_DOC" ] && echo "$INTRO_DOC" | jq -e '.map' >/dev/null 2>&1; then
            INTRO_STATE=$(echo "$INTRO_DOC" | jq -r 'if .graph | not then "no-graph" elif .skipped != "" then .skipped else "ok" end')
            tmp_i="$(mktemp)"; tmp_m="$(mktemp)"
            echo "$INTRO_DOC" | jq -c '.map' > "$tmp_m"
            if jq --slurpfile d "$tmp_m" --arg st "$INTRO_STATE" '
                    ($d[0]) as $m
                    | .Results = [ (.Results // [])[]
                        | if has("Vulnerabilities") and (.Vulnerabilities | type == "array")
                          then .Vulnerabilities = [ .Vulnerabilities[]
                                 | . + {introducedBy: ($m[((.PkgIdentifier // {}).PURL // "")] // [])} ]
                          else . end ]
                    | .IntroducedBy = {State: $st, Max: 3}' "$JSON" > "$tmp_i" 2>/dev/null; then
                mv "$tmp_i" "$JSON"; rm -f "$tmp_m"
            else
                rm -f "$tmp_i" "$tmp_m"
                INTRO_STATE="error"
                echo "[security] WARN: could not record which direct dependency introduces each finding; the column is left out." >&2
            fi
        else
            INTRO_STATE="error"
        fi
    fi
fi

# The Go vulnerability database is named beside Trivy when it was read for
# this report, with the date of the snapshot.
GOVULNDB_ENGINE=""
if [ -f "$GOVULNDB_SIDECAR" ]; then
    GOVULNDB_ENGINE="$(jq -r '"Go vulnerability database" + (if (.GoVulnDB.Modified // "") != "" then " (snapshot " + (.GoVulnDB.Modified | .[0:10]) + ")" else "" end)' "$GOVULNDB_SIDECAR" 2>/dev/null)" || GOVULNDB_ENGINE=""
fi

ADVISORIES=$(jq -c '[ (.Advisories // [])[] | {
      id: .VulnerabilityID,
      pkg: (.PkgName // ""),
      purl: ((.PkgIdentifier // {}).PURL // ""),
      version: (.InstalledVersion // ""),
      severity: (.Severity // "UNKNOWN"),
      fixed: (.FixedVersion // ""),
      title: (.Title // .Description // "" | .[0:120]),
      title_full: (.Title // .Description // "" | .[0:1000])
    } ]' "$JSON" 2>/dev/null || echo '[]')
[ -n "$ADVISORIES" ] || ADVISORIES='[]'
ADVISORY_N=$(echo "$ADVISORIES" | jq 'length')

# Flatten findings: id, pkg, version, severity, fixed, cvss, title.
# cvss = highest V3 (fallback V2) score across Trivy's CVSS sources.
FINDINGS=$(jq -r '
  [ .Results[]?.Vulnerabilities[]? | {
      id: .VulnerabilityID,
      pkg: .PkgName,
      purl: ((.PkgIdentifier // {}).PURL // ""),
      version: .InstalledVersion,
      severity: (.Severity // "UNKNOWN"),
      fixed: (.FixedVersion // ""),
      cvss: ([ (.CVSS // {}) | to_entries[] | .value | (.V3Score // .V2Score) ]
              | map(select(. != null)) | (max // null)),
      title: (.Title // .Description // "" | .[0:120]),
      title_full: (.Title // .Description // "" | .[0:1000]),
      # deep-cve: a grype CPE match whose NVD version range was not verified
      # (SECURITY_NVD_VERIFY off / NVD unreachable). Surfaced so the reader sees
      # which findings may be loose-version false positives.
      unverified: (.["bomlens:cpeVersionUnverified"] // false),
      # other-language-cves.json: the GitHub advisory names only a package of
      # another language ({advisory, ecosystems}, null when not listed).
      other_lang: (.["bomlens:otherLanguage"] // null),
      # --reachability: govulncheck judgement (null when there is none).
      reach: ((.["bomlens:reachability"] // {}).state // null),
      reach_detail: ((.["bomlens:reachability"] // {}).detail // ""),
      # The direct dependencies that bring this component in (introduced-by.jq).
      introducedBy: (.introducedBy // [])
    } ]
  # Dedup by (purl-or-name, CVE): when the deep-CVE grype pass and Trivy both
  # report the same finding they must count once. purl is the stable key across
  # engines; fall back to the package name when a finding carries no purl.
  | unique_by([ (if .purl != "" then .purl else .pkg end), .id ])
' "$JSON" 2>/dev/null || echo '[]')

# --- The kernel is counted separately -----------------------------------------
#
# A rootfs carries one kernel, and an old one carries thousands of advisories:
# measured on two consumer router images, 5,262 and 5,032 CVEs against a single
# component. Nearly all of them are for subsystems that image never compiled in,
# and there is no way to tell which from the SBOM. Left in the table they bury
# every finding a reader can act on, and left in the severity totals they make a
# device with two real criticals read the same as one with two thousand.
#
# So they are reported, but on their own: a count in the summary and a list of
# their own, out of the table and out of the totals. The names are a closed list,
# matched exactly — the kernel arrives under different names depending on which
# pass found it: `linux_kernel` from a signature checker, `kernel` from an opkg or
# rpm database, and `linux-kernel` or `linux` from an advisory feed.
KERNEL_FINDINGS=$(echo "$FINDINGS" | jq '
  [ .[] | select((.pkg // "" | ascii_downcase)
                 | IN("linux_kernel", "linux-kernel", "kernel", "linux")) ]')
FINDINGS=$(echo "$FINDINGS" | jq '
  [ .[] | select(((.pkg // "" | ascii_downcase)
                  | IN("linux_kernel", "linux-kernel", "kernel", "linux")) | not) ]')
KERNEL_TOTAL=$(echo "$KERNEL_FINDINGS" | jq 'length')

# --- Priority enrichment (best-effort, network) -------------------------------
# EPSS = probability the CVE is exploited in the wild (FIRST.org, 0..1).
# KEV  = the CVE is on CISA's Known Exploited Vulnerabilities list (actively
# exploited, top priority). Both are looked up online; set SECURITY_ENRICH=false
# to skip (offline / air-gapped) — the report then omits the EPSS/KEV columns.
SECURITY_ENRICH="${SECURITY_ENRICH:-true}"
KEV_URL="${KEV_URL:-https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json}"
EPSS_API="${EPSS_API:-https://api.first.org/data/v1/epss}"
ENRICHED="false"; EPSS_MAP="{}"; KEV_LIST="[]"
CVE_LIST=$(echo "$FINDINGS" | jq -r '[.[].id | select(test("^CVE-"))] | unique | join(",")')
if [ "$SECURITY_ENRICH" != "false" ] && [ -n "$CVE_LIST" ]; then
    echo "[security] enriching with EPSS + CISA KEV..."
    EPSS_MAP=$(curl -sSfL --max-time 20 "$EPSS_API?cve=$CVE_LIST" 2>/dev/null \
        | jq '[.data[]? | {key: .cve, value: (.epss | tonumber)}] | from_entries' 2>/dev/null || echo "{}")
    KEV_LIST=$(curl -sSfL --max-time 25 "$KEV_URL" 2>/dev/null \
        | jq '[.vulnerabilities[]?.cveID]' 2>/dev/null || echo "[]")
    [ -n "$EPSS_MAP" ] || EPSS_MAP="{}"
    [ -n "$KEV_LIST" ] || KEV_LIST="[]"
    ENRICHED="true"
fi

# Merge epss/kev, then sort: KEV first, then severity, then EPSS desc.
FINDINGS=$(echo "$FINDINGS" | jq --argjson epss "$EPSS_MAP" --argjson kev "$KEV_LIST" '
  map(.id as $cid | . + { epss: ($epss[$cid] // null), kev: (($kev | index($cid)) != null) })
  | sort_by([ (if .kev then 0 else 1 end),
              ({CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,UNKNOWN:4}[.severity] // 5),
              (- (.epss // 0)) ])
')

# Persist the EPSS/KEV enrichment as a sidecar map (keyed by CVE id) so the web
# UI can surface it — the raw _security.json from Trivy carries neither. Always
# written (null epss / false kev when offline), so the reader has a stable shape.
echo "$FINDINGS" | jq 'map({key: .id, value: {epss: .epss, kev: .kev}}) | from_entries' \
    > "${OUT_PREFIX}_security_epss.json" 2>/dev/null || echo "{}" > "${OUT_PREFIX}_security_epss.json"

# Findings govulncheck judged not reachable: listed apart, out of the totals
# (see the reachability block above). Split after the EPSS lookup so the
# sidecar covers them too.
UNREACHED_FINDINGS=$(echo "$FINDINGS" | jq '[ .[] | select(.reach == "not_affected") ]')
FINDINGS=$(echo "$FINDINGS" | jq '[ .[] | select(.reach != "not_affected") ]')
UNREACHED_N=$(echo "$UNREACHED_FINDINGS" | jq 'length')
REACHED_N=$(echo "$FINDINGS" | jq '[ .[] | select(.reach == "exploitable") ] | length')
if jq -e 'has("Reachability")' "$JSON" >/dev/null 2>&1; then
    tmp_rs="$(mktemp)"
    if jq --argjson na "$UNREACHED_N" --argjson ex "$REACHED_N" \
        '.Reachability += {NotAffected: $na, Exploitable: $ex}' "$JSON" > "$tmp_rs" 2>/dev/null; then
        mv "$tmp_rs" "$JSON"
    else
        rm -f "$tmp_rs"
    fi
fi

# Failure marker written above (survives the sidecar merge, which keeps every
# non-Results key). Non-empty => the Trivy findings are missing, not zero.
SCAN_ERR=$(jq -r '.ScanError.Message // empty' "$JSON" 2>/dev/null)
# "os-packages": only the OS packages were left unchecked (see the fallback
# above); the other components have a result.
SCAN_SCOPE=$(jq -r '.ScanError.Scope // empty' "$JSON" 2>/dev/null)

# --- Components no check could reach -------------------------------------------
#
# Trivy reads a package purl; the CPE index (match-cpe-index.sh, run before this
# for firmware, rootfs and binary scans and a Yocto SPDX 2.2 archive,
# BOMLENS_CPE_INDEX_MATCHED=true) reads a
# CPE. A component with neither that a check used, or with no version at all,
# was never asked about, so an empty table says nothing about it. They are
# named in the report and kept in _security.json as UncheckedComponents for the
# web layer and the risk report. A component that has a finding was checked by
# definition (a grype CPE match, for one), matched on purl or on name and
# version. A Yocto build's recipes were checked by the build's own cve-check
# when _yocto_vex.json holds its judgements (an --analyze of a Yocto SBOM or
# build directory), so they are not listed. The classifier is vuln-coverage.jq,
# shared with match-cpe-index.sh. Not computed when the scan itself failed: the
# failure note already says nothing was checked.
UNCHECKED='[]'
if { [ -z "$SCAN_ERR" ] || [ "$SCAN_SCOPE" = "os-packages" ]; } && [ -f "$SCRIPT_DIR/vuln-coverage.jq" ]; then
    _cpe_matched=false
    if [ "${BOMLENS_CPE_INDEX_MATCHED:-false}" = "true" ]; then
        _cpe_matched=true
        # A received SBOM matched only for its upstream-table components.
        [ "${BOMLENS_CPE_INDEX_SCOPE:-}" != "upstream-map" ] || _cpe_matched='"upstream-map"'
    fi
    _yocto_checked=false
    if [ -f "${OUT_PREFIX}_yocto_vex.json" ] \
       && jq -e '([(.judgements // {})[]? | numbers] | add // 0) + (.unresolved // 0) > 0' \
            "${OUT_PREFIX}_yocto_vex.json" >/dev/null 2>&1; then
        _yocto_checked=true
    fi
    # Through a file: an old kernel's advisories make this list larger than one
    # command-line argument may be.
    _found="$(mktemp)"
    { echo "$FINDINGS"; echo "$KERNEL_FINDINGS"; echo "$UNREACHED_FINDINGS"; echo "$ADVISORIES"; } | jq -cs \
        '[add[] | (.purl // ""), (((.pkg // "") + "|" + (.version // "")) | ascii_downcase)]
         | map(select(. != "" and . != "|")) | unique' > "$_found" 2>/dev/null || echo '[]' > "$_found"
    UNCHECKED=$(jq -c --argjson cm "$_cpe_matched" --argjson yc "$_yocto_checked" --slurpfile foundf "$_found" \
        "$(cat "$SCRIPT_DIR/vuln-coverage.jq")"' ($foundf[0] // []) as $found
        | [ (.components // [])[] | recurse(.components[]?)
          | select(vc_in_scope)
          | (.purl // "") as $p | (((.name // "") + "|" + vc_version) | ascii_downcase) as $n
          # a candidate from class fingerprints was given to no matcher, so a
          # finding with its name and version is another package
          | select(vc_class_fingerprint or ((($p != "" and ($p | IN($found[]))) or ($n | IN($found[]))) | not))
          | . as $c | (vc_unchecked_reason($cm; $yc)) as $r
          | {Name: $c.name, Version: ($c.version // ""), PURL: ($c.purl // ""), Reason: $r} ]
        | unique_by([.Name, .Version, .Reason, (if .Reason == "class-fingerprint" then .PURL else "" end)])' "$SBOM" 2>/dev/null || echo '[]')
    rm -f "$_found"
    [ -n "$UNCHECKED" ] || UNCHECKED='[]'
    # Snap packages no pass matched (see the snap passes above).
    if [ "$SNAP_UNCHECKED_LIST" != '[]' ]; then
        UNCHECKED="$(echo "$UNCHECKED" | jq -c --argjson s "$SNAP_UNCHECKED_LIST" '. + $s | unique_by([.Name, .Version, .Reason, .PURL])' 2>/dev/null)" || UNCHECKED='[]'
    fi
    tmp_u="$(mktemp)"
    if echo "$UNCHECKED" | jq --slurpfile j "$JSON" \
        '. as $u | $j[0] + {UncheckedComponents: {Count: ($u | length), Components: $u}}' \
        > "$tmp_u" 2>/dev/null; then mv "$tmp_u" "$JSON"; else rm -f "$tmp_u"; fi
fi
UNCHECKED_N=$(echo "$UNCHECKED" | jq 'length')
# Said once a received SBOM (--analyze) has components only the CPE index could
# have reached: the step does not run in that mode, so it is a limit of the
# check and not a statement about the SBOM.
if [ "${BOMLENS_CPE_INDEX_SKIPPED:-}" = "analyze-upstream-map-only" ]; then
    UNCHECKED_NOTE="This report was made from a received SBOM (--analyze) with --analyze-cpe-index${BOMLENS_VERSION:+ (BomLens $BOMLENS_VERSION)}. Only components that carry bomlens:purlSource=upstream-map, written by BomLens when it generated the SBOM, were matched against the CPE index, by name and version through its upstream table. Other components identified only by a repository purl or a CPE were not looked up. This is a limit of this check, not a finding about the SBOM."
else
    UNCHECKED_NOTE="This report was made from a received SBOM (--analyze). BomLens does not match a received SBOM against its CPE index unless --analyze-cpe-index is given, so components identified only by a repository purl or a CPE were not looked up. This is a limit of this check, not a finding about the SBOM. Where a package-ecosystem purl exists (pkg:maven, pkg:npm and so on), adding it lets Trivy check the component."
fi
# The report lists at most this many; the rest are in _security.json.
UNCHECKED_MAX=200

# Whether the result can be read as complete (assess-completeness.sh): an empty
# or partial SBOM must not come out of this report as "no known vulnerabilities".
# A failed Trivy run is one of the reasons. This script leaves the SBOM as it
# is, so the fact goes to the assessment here, in the same words entrypoint.sh
# stamps on the SBOM afterwards (mark_vulnerability_check) for the later reports.
if [ -n "$SCAN_ERR" ]; then
    BOMLENS_VULNERABILITY_CHECK_FAILED="Trivy: $SCAN_ERR"
    export BOMLENS_VULNERABILITY_CHECK_FAILED
fi
report_completeness_load "$SBOM" "$OUT_PREFIX"
INCOMPLETE=false
if report_completeness_incomplete; then INCOMPLETE=true; fi

count() { echo "$FINDINGS" | jq "[.[] | select(.severity==\"$1\")] | length"; }
C=$(count CRITICAL); H=$(count HIGH); M=$(count MEDIUM); L=$(count LOW); U=$(count UNKNOWN)
TOTAL=$(echo "$FINDINGS" | jq 'length')
KEV_COUNT=$(echo "$FINDINGS" | jq '[.[] | select(.kev)] | length')
# Whether any finding names the direct dependency behind it (the extra column).
INTRO_ANY=$(echo "$FINDINGS" | jq 'any(.[]; (.introducedBy | length) > 0)')
# Components marked as build tooling (normalize-sbom.sh: the gems of an iOS
# project) are tagged on their findings, so they read apart from the app's own
# dependencies.
BUILD_TOOL_PURLS=$(jq -c '[ (.components // [])[] | select(any(.properties[]?; .name == "bomlens:dependency-role" and .value == "build-tool")) | (.purl // empty) ]' "$SBOM" 2>/dev/null || echo '[]')
[ -n "$BUILD_TOOL_PURLS" ] || BUILD_TOOL_PURLS='[]'
FINDINGS=$(echo "$FINDINGS" | jq --argjson bt "$BUILD_TOOL_PURLS" 'map(. + {buildTool: (.purl as $p | ($bt | index($p)) != null)})')
BUILD_TOOL_ANY=$(echo "$FINDINGS" | jq 'any(.[]; .buildTool)')
# Findings in operating-system packages of a scanned image: when they are most of
# the list, the fix is the base image, not a dependency of the application.
OS_FINDINGS=$(echo "$FINDINGS" | jq '[ .[] | select(.purl | test("^pkg:(deb|rpm|apk)/")) ] | length')
BASE_IMAGE_HINT=false
if [ "${MODE:-}" = "IMAGE" ] && [ "$OS_FINDINGS" -ge 10 ] && [ $((OS_FINDINGS * 2)) -ge "$TOTAL" ]; then
    BASE_IMAGE_HINT=true
fi
# What a source scan leaves out by default (the same list the scan uses).
SCOPE_DIRS=""
if [ "${MODE:-}" = "SOURCE" ]; then
    case "${BOMLENS_INCLUDE_NON_SHIPPED:-}" in
        1|true) ;;
        *) SCOPE_DIRS=$(sed -n 's/^NON_SHIPPED_DIRS="\(.*\)"$/\1/p' "$SCRIPT_DIR/source-detect.sh" 2>/dev/null | head -n 1 | tr ' ' ',' | sed 's/,/, /g') ;;
    esac
fi

# ---------- Markdown ----------
{
    echo "# Security Report — ${PROJECT}"
    echo ""
    echo "- Generated: ${GEN_AT}"
    echo "- Engine: Trivy (SBOM scan)${GOVULNDB_ENGINE:+, $GOVULNDB_ENGINE}"
    echo ""
    echo "## Summary"
    echo ""
    echo "| Critical | High | Medium | Low | Unknown | Total |"
    echo "|---:|---:|---:|---:|---:|---:|"
    echo "| ${C} | ${H} | ${M} | ${L} | ${U} | ${TOTAL} |"
    echo ""
    if [ "$SCAN_SCOPE" = "os-packages" ]; then
        echo "> **Operating-system packages were not checked.** Trivy could not match the ${OS_SKIPPED_N} OS package(s) of this SBOM against its database, so they were left out and the other components were checked without them. The findings below do not cover the OS packages, so this report does not reflect the target's actual exposure."
        echo ">"
        echo "> Error: \`${SCAN_ERR}\`"
        echo ""
    elif [ -n "$SCAN_ERR" ]; then
        echo "> The vulnerability scan did not complete, so this report does not reflect the target's actual exposure."
        echo ">"
        echo "> Error: \`${SCAN_ERR}\`"
        echo ""
    fi
    if [ "$INCOMPLETE" = "true" ]; then
        # The Markdown stays English, as the rest of it does.
        REPORT_LANG=en report_completeness_md
        echo ""
    fi
    if [ "$ENRICHED" = "true" ]; then
        echo "- Actively exploited (CISA KEV): **${KEV_COUNT}**"
        echo "- Priority order: KEV first, then severity, then EPSS (exploit probability)."
        echo ""
    fi
    if [ "$BASE_IMAGE_HINT" = "true" ]; then
        echo "- Base image: **${OS_FINDINGS}** of the ${TOTAL} findings are in operating-system packages."
        echo "  Update or replace the base image rather than patching packages one by one."
        echo ""
    fi
    if [ "${UNCHECKED_N:-0}" -gt 0 ]; then
        echo "- Could not be checked: **${UNCHECKED_N}** component(s), listed below. No vulnerability"
        echo "  database was asked about them, so the counts above do not cover them."
        echo ""
    fi
    if [ "${UNREACHED_N:-0}" -gt 0 ]; then
        echo "- Not reachable: **${UNREACHED_N}** finding(s), listed separately below and not"
        echo "  included in the counts above. govulncheck found that the affected Go package is"
        echo "  not in the build (\`code_not_present\`), or that no affected function in it is"
        echo "  called (source) or in the executable (binary) (\`code_not_reachable\`); each is"
        echo "  recorded as \`not_affected\` in \`$(basename "${REACH_DOC:-reachability.cdx.json}")\`."
        echo ""
    fi
    if [ "${ADVISORY_N:-0}" -gt 0 ]; then
        echo "- Advisories with no CVE: **${ADVISORY_N}**, listed separately below and not"
        echo "  included in the counts above. Each is a distribution advisory number for"
        echo "  which the vulnerability database names no CVE."
        echo ""
    fi
    if [ "${KERNEL_TOTAL:-0}" -gt 0 ]; then
        echo "- Kernel advisories: **${KERNEL_TOTAL}**, listed separately below and not"
        echo "  included in the counts above. Most advisories against a kernel are for"
        echo "  subsystems a given device never compiled in, and the SBOM cannot tell which,"
        echo "  so counting them here would bury the findings this report exists to show."
        echo ""
    fi
    if [ "$TOTAL" -gt 0 ]; then
        echo "## Findings"
        echo ""
        if [ "$INTRO_ANY" = "true" ]; then
            echo "| Severity | KEV | CVSS | EPSS | CVE | Package | Installed | Fixed | Introduced by |"
            echo "|----------|-----|-----:|-----:|-----|---------|-----------|-------|---------------|"
        else
            echo "| Severity | KEV | CVSS | EPSS | CVE | Package | Installed | Fixed |"
            echo "|----------|-----|-----:|-----:|-----|---------|-----------|-------|"
        fi
        echo "$FINDINGS" | jq -r --argjson intro "$INTRO_ANY" 'def cell: tostring | gsub("[|\n]"; " ");
            .[] |
            "| \(.severity)" +
            " | \(if .kev then "⚠️ KEV" else "" end)" +
            " | \(.cvss // "")" +
            " | \(if .epss then ((.epss*1000|floor)/1000|tostring) else "" end)" +
            " | \(.id)\(if .unverified then " †" else "" end)\(if .reach == "exploitable" then " ‡" else "" end)\(if .other_lang then " §" else "" end) | \(.pkg)\(if .buildTool then " (build tool)" else "" end) | \(.version) | \(.fixed) |" +
            (if $intro then " \(.introducedBy | map((.name + (if .version != "" then " " + .version else "" end) + (if .direct then " (direct)" else "" end)) | cell) | join(", ")) |" else "" end)'
        # Footnote only when at least one finding is version-unverified.
        if echo "$FINDINGS" | jq -e 'any(.[]; .unverified)' >/dev/null 2>&1; then
            echo ""
            echo "† CPE-matched against NVD but the version range was not verified (deep-cve; set \`SECURITY_NVD_VERIFY=true\` with network + \`NVD_API_KEY\` to drop loose-version false positives)."
        fi
        if [ "${REACHED_N:-0}" -gt 0 ]; then
            echo ""
            echo "‡ Reached: govulncheck found a call path to the affected Go code (source) or the affected symbol in the executable (binary)."
        fi
        if echo "$FINDINGS" | jq -e 'any(.[]; .other_lang)' >/dev/null 2>&1; then
            echo ""
            echo "§ Another language's implementation: NVD files this CVE under a product shared by all of the library's language implementations, and the GitHub advisory names only the package of another language. It is listed and counted as reported: $(echo "$FINDINGS" | jq -r '[ .[] | select(.other_lang) | "\(.id) (\(.other_lang.advisory), \(.other_lang.ecosystems | join(", ")))" ] | unique | join("; ")')."
        fi
    elif [ "$SCAN_SCOPE" = "os-packages" ]; then
        echo "_No vulnerability was found in the components other than the operating-system packages. The OS packages were not checked._"
    elif [ -n "$SCAN_ERR" ]; then
        echo "_Scan failed — no results were produced._"
    elif [ "${UNCHECKED_N:-0}" -gt 0 ]; then
        echo "_No vulnerability was found in the components that were checked. ${UNCHECKED_N} component(s) could not be checked; they are listed below._"
    elif [ "$INCOMPLETE" = "true" ]; then
        echo "_$(REPORT_LANG=en report_completeness_no_claim)_"
    elif [ "${UNREACHED_N:-0}" -gt 0 ]; then
        echo "_No reachable vulnerability was found. ${UNREACHED_N} finding(s) are not reachable; they are listed below._"
    else
        echo "_No known vulnerabilities found._"
    fi
    if [ "${UNREACHED_N:-0}" -gt 0 ]; then
        echo ""
        echo "## Not reachable"
        echo ""
        echo "govulncheck judged that the code these advisories name is not reached. They are"
        echo "recorded as \`not_affected\` with \`code_not_present\` or \`code_not_reachable\` in"
        echo "\`$(basename "${REACH_DOC:-reachability.cdx.json}")\`, and are not in the counts above."
        echo ""
        echo "| Severity | CVSS | CVE | Package | Installed | Fixed | Why |"
        echo "|----------|-----:|-----|---------|-----------|-------|-----|"
        echo "$UNREACHED_FINDINGS" | jq -r 'def cell: tostring | gsub("[|\n]"; " ");
            sort_by({CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,UNKNOWN:4}[.severity] // 5)[] |
            "| \(.severity) | \(.cvss // "") | \(.id) | \(.pkg) | \(.version) | \(.fixed) | \(.reach_detail | cell) |"'
    fi
    if [ "${UNCHECKED_N:-0}" -gt 0 ]; then
        echo ""
        echo "## Components that could not be checked"
        echo ""
        echo "${UNCHECKED_N} component(s) could not be checked against a vulnerability database:"
        echo "they have no version, or no package purl that Trivy can query and no CPE that was"
        echo "matched, or they come from a package ecosystem no vulnerability data source covers"
        echo "(pkg:cocoapods), or they are packages in a snap whose base distro is unknown or could"
        echo "not be matched. A clean result does not cover them."
        if [ -n "${BOMLENS_CPE_INDEX_SKIPPED:-}" ] && echo "$UNCHECKED" | jq -e 'any(.[]; .Reason != "no-version")' >/dev/null 2>&1; then
            echo ""
            echo "$UNCHECKED_NOTE"
        fi
        echo ""
        echo "| Component | Version | PURL | Reason |"
        echo "|-----------|---------|------|--------|"
        echo "$UNCHECKED" | jq -r --argjson max "$UNCHECKED_MAX" 'def cell: tostring | gsub("[|\n]"; " ");
            .[0:$max][] |
            "| \(.Name | cell) | \(.Version | cell) | \(.PURL | cell) | \({"no-version": "no version", "no-identifier": "no package purl and no matched CPE", "repository-purl": "repository purl (pkg:github, ...), which Trivy does not query", "unsupported-ecosystem": "package ecosystem with no vulnerability data source (pkg:cocoapods)", "class-fingerprint": "found from class fingerprints only; versions are candidates", "snap-distro": "package in a snap whose base distro is unknown, or could not be matched"}[.Reason] // .Reason) |"'
        if [ "$UNCHECKED_N" -gt "$UNCHECKED_MAX" ]; then
            echo ""
            echo "… and $((UNCHECKED_N - UNCHECKED_MAX)) more, listed in \`UncheckedComponents\` in \`$(basename "$JSON")\`."
        fi
    fi
    if [ "${ADVISORY_N:-0}" -gt 0 ]; then
        echo ""
        echo "## Advisories with no CVE"
        echo ""
        echo "The vulnerability database reported these under an advisory number and names"
        echo "no CVE for them, so they are kept out of the findings and the counts above."
        echo ""
        echo "| Severity | Advisory | Package | Installed | Fixed | Title |"
        echo "|----------|----------|---------|-----------|-------|-------|"
        echo "$ADVISORIES" | jq -r 'def cell: tostring | gsub("[|\n]"; " ");
            .[] | "| \(.severity | cell) | \(.id | cell) | \(.pkg | cell) | \(.version | cell) | \(.fixed | cell) | \(.title | cell) |"'
    fi
    if [ "${KERNEL_TOTAL:-0}" -gt 0 ]; then
        echo ""
        echo "## Kernel advisories"
        echo ""
        echo "These are the advisories filed against the kernel this image carries. They"
        echo "are here rather than in the table above because a kernel accumulates"
        echo "thousands of them and most concern subsystems a given device never built."
        echo "Read them against the kernel configuration, not as a list to work through."
        echo ""
        echo "| Severity | CVSS | CVE | Package | Installed | Fixed |"
        echo "|----------|-----:|-----|---------|-----------|-------|"
        echo "$KERNEL_FINDINGS" | jq -r 'sort_by(
            {CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,UNKNOWN:4}[.severity] // 5)[] |
            "| \(.severity) | \(.cvss // "") | \(.id) | \(.pkg) | \(.version) | \(.fixed) |"'
    fi
    echo ""
    echo "## Reading this report"
    echo ""
    echo "- A finding is a match between a component's name and version and a vulnerability database. Whether the vulnerable code is used by this product is not checked (except where a reachability result is shown), so some findings may not apply."
    if [ "$INTRO_ANY" = "true" ]; then
        echo "- Introduced by: the direct dependencies the vulnerable component is reached through (at most three, nearest first). Raising or replacing those is the fix; \"(direct)\" means the component itself is a direct dependency."
    elif [ "$TOTAL" -gt 0 ] && [ "$INTRO_STATE" = "no-graph" ]; then
        echo "- The SBOM has no dependency graph, so the findings cannot be traced to the direct dependency behind them."
    elif [ "$TOTAL" -gt 0 ] && [ "$INTRO_STATE" = "too-large" ]; then
        echo "- The SBOM is too large to trace each finding to the direct dependency behind it."
    fi
    if [ "$BUILD_TOOL_ANY" = "true" ]; then
        echo "- (build tool): a Ruby gem listed by the project's Gemfile.lock. In an iOS project these are the build tooling (fastlane, CocoaPods) and do not ship in the app."
    fi
    if [ -n "$SCOPE_DIRS" ]; then
        echo "- A source scan leaves out folders that do not ship with the product (${SCOPE_DIRS}), so nothing found there is listed. Set \`BOMLENS_INCLUDE_NON_SHIPPED=1\` to include them."
    fi
} > "$MD"

# ---------- HTML ----------
esc() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }
PROJECT_ESC="$(esc "$PROJECT")"
# Localization (REPORT_LANG=ko) of the HTML report only; the Markdown and the
# JSON stay English. sec_s KEY ENGLISH [ARGS]: the Korean string for
# security.KEY from the catalog, or the English one, filled with printf.
REPORT_LANG="${REPORT_LANG:-en}"; [ "$REPORT_LANG" = "ko" ] || REPORT_LANG="en"
KO_CAT="$SCRIPT_DIR/i18n/report-strings.ko.json"
[ -f "$KO_CAT" ] || REPORT_LANG="en"
sec_s() {
    local k="$1" f="$2"
    shift 2
    if [ "$REPORT_LANG" = "ko" ]; then
        local t
        t="$(jq -r --arg k "security.$k" '.[$k] // empty' "$KO_CAT" 2>/dev/null)"
        [ -n "$t" ] && f="$t"
    fi
    # shellcheck disable=SC2059  # the format is a trusted built-in or catalog string
    printf -- "$f" "$@"
}
report_bom_facts "$SBOM"
SEC_VERSION="$(report_version "$PROJECT" "$OUT_PREFIX")"
SEC_COMP=""; [ -n "$RB_NCOMP" ] && SEC_COMP="$(report_str components "$(report_num "$RB_NCOMP")")"
REACH_FILE_HTML="$(esc "$(basename "${REACH_DOC:-reachability.cdx.json}")")"
JSON_FILE_HTML="$(esc "$(basename "$JSON")")"
ENGINE_HTML="$(sec_s engine 'Engine: %s' "Trivy")"
if [ -n "$GOVULNDB_ENGINE" ]; then
    GV_DATE="$(printf '%s' "$GOVULNDB_ENGINE" | sed -n 's/.*(snapshot \([0-9-]*\)).*/\1/p')"
    if [ -n "$GV_DATE" ]; then
        ENGINE_HTML="${ENGINE_HTML}, $(sec_s govulndb_dated 'Go vulnerability database (snapshot %s)' "$(esc "$GV_DATE")")"
    else
        ENGINE_HTML="${ENGINE_HTML}, $(sec_s govulndb 'Go vulnerability database')"
    fi
fi
H_TITLE="$(sec_s title 'Security report')"
TH_SEV="$(sec_s th_severity 'Severity')"; TH_CVSS="CVSS"; TH_EPSS="EPSS"; TH_KEV="KEV"
TH_CVE="$(sec_s th_cve 'CVE')"; TH_PKGI="$(sec_s th_package_installed 'Package (installed)')"
TH_FIXED="$(sec_s th_fixed 'Fixed')"; TH_TITLE="$(sec_s th_title 'Title')"; TH_WHY="$(sec_s th_why 'Why')"
TH_ADV="$(sec_s th_advisory 'Advisory')"; TH_COMP="$(sec_s th_component 'Component')"
TH_VER="$(sec_s th_version 'Version')"; TH_PURL="PURL"; TH_REASON="$(sec_s th_reason 'Reason')"
NO_FIX="$(report_str no_fix)"
R_NOVER="$(sec_s reason_no_version 'no version')"
R_NOID="$(sec_s reason_no_identifier 'no package purl and no matched CPE')"
R_REPO="$(sec_s reason_repository_purl 'repository purl (pkg:github, ...), which Trivy does not query')"
TH_INTRO="$(sec_s th_introduced 'Introduced by')"
R_UNSUP="$(sec_s reason_unsupported_ecosystem 'package ecosystem with no vulnerability data source (pkg:cocoapods)')"
R_FINGERPRINT="$(sec_s reason_class_fingerprint 'found from class fingerprints only; versions are candidates')"
R_SNAP="$(sec_s reason_snap_distro 'package in a snap whose base distro is unknown, or could not be matched')"
{
    cat <<HTMLHEAD
<!DOCTYPE html>
<html lang="${REPORT_LANG}"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>${H_TITLE} — ${PROJECT_ESC}</title>
HTMLHEAD
    report_style
    echo "</head><body>"
    report_page_head "$H_TITLE" "$PROJECT_ESC" "$SEC_VERSION" "" \
        "$(esc "$(report_type_label "${MODE:-}")")" "$(report_time_html "$GEN_AT")" "$SEC_COMP" "$ENGINE_HTML"
    # Everything the counts below leave out, in one notice above them.
    NOTES=""
    if [ "$SCAN_SCOPE" = "os-packages" ]; then
        ERR_HTML=$(printf '%s' "$SCAN_ERR" | jq -Rr '@html')
        NOTES="${NOTES}<p>$(sec_s os_unchecked '<b>Operating-system packages were not checked.</b> Trivy could not match the %s OS package(s) of this SBOM against its database, so they were left out and the other components were checked without them. The findings below do not cover the OS packages, so this report does not reflect the target'"'"'s actual exposure.' "$(report_num "$OS_SKIPPED_N")")<br><code>${ERR_HTML}</code></p>"
    elif [ -n "$SCAN_ERR" ]; then
        ERR_HTML=$(printf '%s' "$SCAN_ERR" | jq -Rr '@html')
        NOTES="${NOTES}<p>$(sec_s scan_failed '<b>Scan failed.</b> The vulnerability scan did not complete, so this report does not reflect the target'"'"'s actual exposure.')<br><code>${ERR_HTML}</code></p>"
    fi
    if [ "${UNCHECKED_N:-0}" -gt 0 ]; then
        NOTES="${NOTES}<p>$(sec_s unchecked_note '<b>%s component(s) could not be checked</b> and are listed below. No vulnerability database was asked about them, so the counts below do not cover them.' "$(report_num "$UNCHECKED_N")")</p>"
    fi
    if [ "${UNREACHED_N:-0}" -gt 0 ]; then
        NOTES="${NOTES}<p>$(sec_s unreached_note '<b>%s finding(s) are not reachable</b> and are listed at the end of this report, not in the counts below. govulncheck found that the affected Go package is not in the build (<code>code_not_present</code>), or that no affected function in it is called (source) or in the executable (binary) (<code>code_not_reachable</code>); each is recorded as <code>not_affected</code> in <code>%s</code>.' "$(report_num "$UNREACHED_N")" "$REACH_FILE_HTML")</p>"
    fi
    if [ "${ADVISORY_N:-0}" -gt 0 ]; then
        NOTES="${NOTES}<p>$(sec_s advisory_note '<b>%s advisories with no CVE</b> are listed below and are not included in the counts below. Each is a distribution advisory number for which the vulnerability database names no CVE.' "$(report_num "$ADVISORY_N")")</p>"
    fi
    if [ "${KERNEL_TOTAL:-0}" -gt 0 ]; then
        NOTES="${NOTES}<p>$(sec_s kernel_note '<b>%s kernel advisories</b> are listed at the end of this report and are not included in the counts below. Most advisories against a kernel are for subsystems a given device never compiled in, and the SBOM cannot tell which, so counting them here would bury the findings this report exists to show.' "$(report_num "$KERNEL_TOTAL")")</p>"
    fi
    if [ "$BASE_IMAGE_HINT" = "true" ]; then
        NOTES="${NOTES}<p>$(sec_s base_image_note '<b>%s of the %s findings are in operating-system packages.</b> Update or replace the base image rather than patching packages one by one.' "$(report_num "$OS_FINDINGS")" "$(report_num "$TOTAL")")</p>"
    fi
    if [ "$INCOMPLETE" = "true" ]; then
        # Its own banner, above the others: it bounds everything they say.
        report_completeness_html
    fi
    if [ -n "$NOTES" ]; then
        if [ -n "$SCAN_ERR" ]; then echo "<div class=\"banner banner-danger\">${NOTES}</div>"; else echo "<div class=\"banner\">${NOTES}</div>"; fi
    fi
    if [ "$TOTAL" -gt 0 ]; then
        report_next_id
        echo "<div class=\"box\"><div class=\"box-head\"><h2 id=\"${REPORT_BOX_ID}\">$(sec_s findings 'Findings')</h2><span class=\"counter\">$(report_num "$TOTAL")</span><span class=\"end\">"
        report_sev_labels "$C" "$H" "$M" "$L" "$U"
        [ "$ENRICHED" = "true" ] && { report_lbl "lbl-danger" "$KEV_COUNT" "KEV"; echo; }
        echo "</span></div>"
        # What KEV and EPSS mean and how the rows are ordered: a legend under the
        # head instead of a line of abbreviations above the table.
        [ "$ENRICHED" = "true" ] && echo "<p class=\"legend\"><span><b>KEV</b> $(sec_s legend_kev 'CISA known-exploited')</span><span><b>EPSS</b> $(sec_s legend_epss 'exploit probability (FIRST.org)')</span><span><b>$(sec_s legend_order_h 'Order')</b> $(sec_s legend_order 'KEV first, then severity, then EPSS')</span></p>"
        echo "<div class=\"table-scroll\"><table aria-labelledby=\"${REPORT_BOX_ID}\"><thead><tr><th>${TH_SEV}</th><th>${TH_KEV}</th><th class=\"num\">${TH_CVSS}</th><th class=\"num\">${TH_EPSS}</th><th>${TH_CVE}</th><th>${TH_PKGI}</th><th>${TH_FIXED}</th>$([ "$INTRO_ANY" = "true" ] && printf '<th>%s</th>' "$TH_INTRO")<th>${TH_TITLE}</th></tr></thead><tbody>"
        echo "$FINDINGS" | jq -r --argjson intro "$INTRO_ANY" --arg btlabel "$(sec_s build_tool_label 'build tool')" --arg dlabel "$(sec_s direct_label 'direct')" --arg nofix "$NO_FIX" --arg cpeu "$(sec_s cpe_unverified_title 'CPE-matched; NVD version range not verified')" --arg olt "$(sec_s other_language_title 'Another language'"'"'s implementation, per GitHub advisory')" "$(report_jq_defs)"'.[] |
            "<tr><td class=\"sev\">" + (.severity|sevlbl) + "</td>" +
            "<td>" + (if .kev then "<span class=\"kevbadge\">KEV</span>" else "" end) + "</td>" +
            "<td class=\"num\">" + ((.cvss // "" )|tostring|@html) + "</td>" +
            "<td class=\"num\">" + (if .epss then ((.epss*1000|floor)/1000|tostring) else "" end) + "</td>" +
            "<td class=\"id\">" + (.id|strv|@html) + (if .unverified then " <span title=\"" + ($cpeu|@html) + "\">&dagger;</span>" else "" end) + (if .reach == "exploitable" then " <span title=\"" + (.reach_detail|@html) + "\">&Dagger;</span>" else "" end) + (if .other_lang then " <span title=\"" + (($olt + " " + .other_lang.advisory + " (" + (.other_lang.ecosystems | join(", ")) + ")")|@html) + "\">&sect;</span>" else "" end) + "</td>" +
            "<td class=\"pkgc\">" + (.version as $v | .purl as $u | .pkg | pkgcoordp($v; $u)) + (if .buildTool then " <span class=\"legend\">(" + ($btlabel | @html) + ")</span>" else "" end) + "</td>" +
            "<td class=\"fix\">" + (.fixed|fixlist($nofix)) + "</td>" +
            (if $intro then "<td class=\"grow\">" + (.introducedBy | map(((.name + (if .version != "" then " " + .version else "" end)) | strv | @html) + (if .direct then " <span class=\"legend\">(" + ($dlabel | @html) + ")</span>" else "" end)) | join(", ")) + "</td>" else "" end) +
            "<td class=\"grow\">" + (.title_full // .title | cut(120)) + "</td></tr>"'
        echo "</tbody></table></div>"
        FOOT=""
        if echo "$FINDINGS" | jq -e 'any(.[]; .unverified)' >/dev/null 2>&1; then
            FOOT="${FOOT}<span>&dagger; $(sec_s foot_unverified 'CPE-matched against NVD but the version range was not verified (deep-cve; set <code>SECURITY_NVD_VERIFY=true</code> with network + <code>NVD_API_KEY</code> to drop loose-version false positives).')</span>"
        fi
        if [ "${REACHED_N:-0}" -gt 0 ]; then
            FOOT="${FOOT}<span>&Dagger; $(sec_s foot_reached 'Reached: govulncheck found a call path to the affected Go code (source) or the affected symbol in the executable (binary).')</span>"
        fi
        if echo "$FINDINGS" | jq -e 'any(.[]; .other_lang)' >/dev/null 2>&1; then
            FOOT="${FOOT}<span>&sect; $(sec_s foot_other_language 'Another language'"'"'s implementation: NVD files this CVE under a product shared by all of the library'"'"'s language implementations, and the GitHub advisory lists only the package of another language. It is listed and counted as reported.') $(echo "$FINDINGS" | jq -r '[ .[] | select(.other_lang) | "\(.id) (\(.other_lang.advisory), \(.other_lang.ecosystems | join(", ")))" ] | unique | join("; ") | @html')</span>"
        fi
        [ -n "$FOOT" ] && echo "<p class=\"legend\">${FOOT}</p>"
        echo "</div>"
    else
        echo "<div class=\"summary\">"
        report_sev_labels "$C" "$H" "$M" "$L" "$U"
        [ "$ENRICHED" = "true" ] && { report_lbl "lbl-danger" "$KEV_COUNT" "KEV"; echo; }
        echo "</div>"
        if [ "$SCAN_SCOPE" = "os-packages" ]; then
            echo "<p>$(sec_s none_os_unchecked 'No vulnerability was found in the components other than the operating-system packages. The OS packages were not checked.')</p>"
        elif [ -n "$SCAN_ERR" ]; then
            echo "<p>$(sec_s none_failed 'Scan failed &mdash; no results were produced.')</p>"
        elif [ "${UNCHECKED_N:-0}" -gt 0 ]; then
            echo "<p>$(sec_s none_unchecked 'No vulnerability was found in the components that were checked. %s component(s) could not be checked; they are listed below.' "$(report_num "$UNCHECKED_N")")</p>"
        elif [ "$INCOMPLETE" = "true" ]; then
            echo "<p>$(report_completeness_no_claim | jq -Rr '@html')</p>"
        elif [ "${UNREACHED_N:-0}" -gt 0 ]; then
            echo "<p>$(sec_s none_unreached 'No reachable vulnerability was found. %s finding(s) are not reachable; they are listed below.' "$(report_num "$UNREACHED_N")")</p>"
        else
            echo "<p>$(sec_s none 'No known vulnerabilities found.')</p>"
        fi
    fi
    if [ "${UNCHECKED_N:-0}" -gt 0 ]; then
        report_next_id
        echo "<div class=\"box\"><div class=\"box-head\"><h2 id=\"${REPORT_BOX_ID}\">$(sec_s h2_unchecked 'Components that could not be checked')</h2><span class=\"counter\">$(report_num "$UNCHECKED_N")</span>"
        echo "<p class=\"meta\">$(sec_s unchecked_intro 'They have no version, or no package purl that Trivy can query and no CPE that was matched, or they come from a package ecosystem no vulnerability data source covers (pkg:cocoapods), or they are packages in a snap whose base distro is unknown or could not be matched, so no vulnerability database was asked about them. A clean result does not cover them.')</p>"
        if [ -n "${BOMLENS_CPE_INDEX_SKIPPED:-}" ] && echo "$UNCHECKED" | jq -e 'any(.[]; .Reason != "no-version")' >/dev/null 2>&1; then
            # English is UNCHECKED_NOTE as it is, passed as text and never as a
            # printf format; Korean comes from the catalog, with the BomLens
            # version where the English names it.
            if [ "$REPORT_LANG" != "ko" ]; then
                NOTE_HTML="$(esc "$UNCHECKED_NOTE")"
            elif [ "${BOMLENS_CPE_INDEX_SKIPPED:-}" = "analyze-upstream-map-only" ]; then
                NOTE_HTML="$(sec_s unchecked_note_upstream '%s' "${BOMLENS_VERSION:+ (BomLens $(esc "$BOMLENS_VERSION"))}")"
            else
                NOTE_HTML="$(sec_s unchecked_note_analyze '%s' "$(esc "$UNCHECKED_NOTE")")"
            fi
            printf '<p class="meta">%s</p>\n' "$NOTE_HTML"
        fi
        echo "</div>"
        echo "<div class=\"table-scroll\"><table aria-labelledby=\"${REPORT_BOX_ID}\"><thead><tr><th>${TH_COMP}</th><th>${TH_VER}</th><th>${TH_PURL}</th><th>${TH_REASON}</th></tr></thead><tbody>"
        echo "$UNCHECKED" | jq -r --argjson max "$UNCHECKED_MAX" --arg nv "$R_NOVER" --arg ni "$R_NOID" --arg rp "$R_REPO" --arg us "$R_UNSUP" --arg cf "$R_FINGERPRINT" --arg sn "$R_SNAP" '.[0:$max][] |
            "<tr><td class=\"grow\">" + (.Name|tostring|@html) + "</td><td class=\"ver\">" + (.Version|tostring|@html) + "</td>" +
            "<td class=\"purl\">" + (.PURL|tostring|@html) + "</td>" +
            "<td>" + ({"no-version": $nv, "no-identifier": $ni, "repository-purl": $rp, "unsupported-ecosystem": $us, "class-fingerprint": $cf, "snap-distro": $sn}[.Reason] // .Reason | @html) + "</td></tr>"'
        echo "</tbody></table></div>"
        if [ "$UNCHECKED_N" -gt "$UNCHECKED_MAX" ]; then
            echo "<p class=\"legend\">$(sec_s unchecked_more '&hellip; and %s more, listed in <code>UncheckedComponents</code> in <code>%s</code>.' "$(report_num "$((UNCHECKED_N - UNCHECKED_MAX))")" "$JSON_FILE_HTML")</p>"
        fi
        echo "</div>"
    fi
    if [ "${UNREACHED_N:-0}" -gt 0 ]; then
        report_next_id
        echo "<div class=\"box\"><div class=\"box-head\"><h2 id=\"${REPORT_BOX_ID}\">$(sec_s h2_unreached 'Not reachable')</h2><span class=\"counter\">$(report_num "$UNREACHED_N")</span>"
        echo "<p class=\"meta\">$(sec_s unreached_intro 'govulncheck judged that the code these advisories name is not reached. They are recorded as <code>not_affected</code> with <code>code_not_present</code> or <code>code_not_reachable</code> in <code>%s</code>, and are not in the counts above.' "$REACH_FILE_HTML")</p></div>"
        echo "<div class=\"table-scroll\"><table aria-labelledby=\"${REPORT_BOX_ID}\"><thead><tr><th>${TH_SEV}</th><th class=\"num\">${TH_CVSS}</th><th>${TH_CVE}</th><th>${TH_PKGI}</th><th>${TH_FIXED}</th><th>${TH_WHY}</th></tr></thead><tbody>"
        echo "$UNREACHED_FINDINGS" | jq -r --arg nofix "$NO_FIX" "$(report_jq_defs)"'
            sort_by({CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,UNKNOWN:4}[.severity] // 5)[] |
            "<tr><td class=\"sev\">" + (.severity|sevlbl) + "</td>" +
            "<td class=\"num\">" + ((.cvss // "")|tostring|@html) + "</td>" +
            "<td class=\"id\">" + (.id|strv|@html) + "</td>" +
            "<td class=\"pkgc\">" + (.version as $v | .purl as $u | .pkg | pkgcoordp($v; $u)) + "</td>" +
            "<td class=\"fix\">" + (.fixed|fixlist($nofix)) + "</td>" +
            "<td class=\"grow\">" + (.reach_detail|strv|@html) + "</td></tr>"'
        echo "</tbody></table></div></div>"
    fi
    if [ "${ADVISORY_N:-0}" -gt 0 ]; then
        report_next_id
        echo "<div class=\"box\"><div class=\"box-head\"><h2 id=\"${REPORT_BOX_ID}\">$(sec_s h2_advisories 'Advisories with no CVE')</h2><span class=\"counter\">$(report_num "$ADVISORY_N")</span>"
        echo "<p class=\"meta\">$(sec_s advisories_intro 'The vulnerability database reported these under an advisory number and names no CVE for them, so they are kept out of the findings and the counts above.')</p></div>"
        echo "<div class=\"table-scroll\"><table aria-labelledby=\"${REPORT_BOX_ID}\"><thead><tr><th>${TH_SEV}</th><th>${TH_ADV}</th><th>${TH_PKGI}</th><th>${TH_FIXED}</th><th>${TH_TITLE}</th></tr></thead><tbody>"
        echo "$ADVISORIES" | jq -r --arg nofix "$NO_FIX" "$(report_jq_defs)"'.[] |
            "<tr><td class=\"sev\">" + (.severity|sevlbl) + "</td>" +
            "<td class=\"id\">" + (.id|strv|@html) + "</td>" +
            "<td class=\"pkgc\">" + (.version as $v | .purl as $u | .pkg | pkgcoordp($v; $u)) + "</td>" +
            "<td class=\"fix\">" + (.fixed|fixlist($nofix)) + "</td>" +
            "<td class=\"grow\">" + (.title_full // .title | cut(120)) + "</td></tr>"'
        echo "</tbody></table></div></div>"
    fi
    if [ "${KERNEL_TOTAL:-0}" -gt 0 ]; then
        report_next_id
        echo "<div class=\"box\"><div class=\"box-head\"><h2 id=\"${REPORT_BOX_ID}\">$(sec_s h2_kernel 'Kernel advisories')</h2><span class=\"counter\">$(report_num "$KERNEL_TOTAL")</span>"
        echo "<p class=\"meta\">$(sec_s kernel_intro 'Advisories filed against the kernel this image carries. Read them against the kernel configuration, not as a list to work through: a kernel accumulates thousands and most concern subsystems a given device never built.')</p></div>"
        echo "<div class=\"table-scroll\"><table aria-labelledby=\"${REPORT_BOX_ID}\"><thead><tr><th>${TH_SEV}</th><th class=\"num\">${TH_CVSS}</th><th>${TH_CVE}</th><th>${TH_PKGI}</th><th>${TH_FIXED}</th></tr></thead><tbody>"
        echo "$KERNEL_FINDINGS" | jq -r --arg nofix "$NO_FIX" "$(report_jq_defs)"'sort_by(
            {CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,UNKNOWN:4}[.severity] // 5)[] |
            "<tr><td class=\"sev\">" + (.severity|sevlbl) + "</td>" +
            "<td class=\"num\">" + ((.cvss // "")|tostring|@html) + "</td>" +
            "<td class=\"id\">" + (.id|strv|@html) + "</td>" +
            "<td class=\"grow\">" + (.version as $v | .purl as $u | .pkg | pkgcoordp($v; $u)) + "</td>" +
            "<td class=\"fix\">" + (.fixed|fixlist($nofix)) + "</td></tr>"'
        echo "</tbody></table></div></div>"
    fi
    RNOTES="<span>$(sec_s note_fp 'A finding is a match between a component'"'"'s name and version and a vulnerability database. Whether the vulnerable code is used by this product is not checked (except where a reachability result is shown), so some findings may not apply.')</span>"
    if [ "$INTRO_ANY" = "true" ]; then
        RNOTES="${RNOTES}<span>$(sec_s note_introduced 'Introduced by: the direct dependencies the vulnerable component is reached through (at most three, nearest first). Raising or replacing those is the fix; "direct" means the component itself is a direct dependency.')</span>"
    elif [ "$TOTAL" -gt 0 ] && [ "$INTRO_STATE" = "no-graph" ]; then
        RNOTES="${RNOTES}<span>$(sec_s note_no_graph 'The SBOM has no dependency graph, so the findings cannot be traced to the direct dependency behind them.')</span>"
    elif [ "$TOTAL" -gt 0 ] && [ "$INTRO_STATE" = "too-large" ]; then
        RNOTES="${RNOTES}<span>$(sec_s note_too_large 'The SBOM is too large to trace each finding to the direct dependency behind it.')</span>"
    fi
    if [ "$BUILD_TOOL_ANY" = "true" ]; then
        RNOTES="${RNOTES}<span>$(sec_s note_build_tool '(build tool): a Ruby gem listed by the project'"'"'s Gemfile.lock. In an iOS project these are the build tooling (fastlane, CocoaPods) and do not ship in the app.')</span>"
    fi
    if [ -n "$SCOPE_DIRS" ]; then
        RNOTES="${RNOTES}<span>$(sec_s note_scope 'A source scan leaves out folders that do not ship with the product (%s), so nothing found there is listed. Set <code>BOMLENS_INCLUDE_NON_SHIPPED=1</code> to include them.' "$(esc "$SCOPE_DIRS")")</span>"
    fi
    echo "<p class=\"legend\">${RNOTES}</p>"
    echo "</body></html>"
} > "$HTML"

if [ -n "$SCAN_ERR" ]; then
    echo "[security] generated: $JSON, $MD, $HTML (SCAN FAILED — results incomplete: ${SCAN_ERR})"
else
    echo "[security] generated: $JSON, $MD, $HTML (total=${TOTAL}, critical=${C}, high=${H}, kev=${KEV_COUNT}, unchecked=${UNCHECKED_N:-0}, advisories=${ADVISORY_N:-0}${REACH_DOC:+, not-reachable=${UNREACHED_N:-0}})"
fi
