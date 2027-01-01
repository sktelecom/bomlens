#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# generate-risk-report.sh — assemble a supplier-facing risk report by RE-AGGREGATING
# artifacts already produced by the pipeline (no new scan is run).
#
# Usage: generate-risk-report.sh <out_prefix> <project_name> [scan_mode]
#   reads  <out_prefix>_conformance.json   (validate-sbom.sh)
#          <out_prefix>_security.json       (scan-security.sh / Trivy)
#          <out_prefix>_NOTICE.txt          (generate-notice.sh)
#   writes <out_prefix>_risk-report.md  and  <out_prefix>_risk-report.html
#
# Aggregates a supply-chain risk view: conformance verdict + vulnerability triage
# with recommended Critical-7-day / High-30-day remediation deadlines. Missing
# inputs are skipped gracefully. See docs/supplier-sbom-analysis.md §6.
#
# scan_mode selects the report kind (see the "Report kind" block below); pass
# the caller's $SCAN_MODE. Omitting it is treated as a self-generated scan.
set -e

OUT_PREFIX="$1"
PROJECT="${2:-project}"
SCAN_MODE="${3:-}"

if [ -z "$OUT_PREFIX" ]; then
    echo "[risk] out_prefix required (usage: generate-risk-report.sh <out_prefix> <project_name>)" >&2
    exit 1
fi

CONF="${OUT_PREFIX}_conformance.json"
SEC="${OUT_PREFIX}_security.json"
NOTICE="${OUT_PREFIX}_NOTICE.txt"
MD="${OUT_PREFIX}_risk-report.md"
HTML="${OUT_PREFIX}_risk-report.html"
GEN_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

BOM="${OUT_PREFIX}_bom.json"
LIB_DIR="$(cd "$(dirname "$0")" && pwd)"
# A value of a received document without the CycloneDX shape (a properties,
# licenses, hashes or externalReferences value that is not a list of objects, an
# entry of components[] that is not an object, and so on) is read as missing
# (received-shape.jq), so one malformed component does not fail a count. The
# SBOM itself is not changed; normalize-sbom.sh has already cleaned it in a
# scan, and this copy covers a run where that step did not finish.
SHAPE_FREE=""
SHAPE_DEF="$(cat "$LIB_DIR/received-shape.jq" 2>/dev/null)
"
if [ -f "$BOM" ] && [ -f "$LIB_DIR/received-shape.jq" ] && jq -e "$SHAPE_DEF"'. != shape_view' "$BOM" >/dev/null 2>&1; then
    SHAPE_FREE="$(mktemp)"
    trap 'rm -f "${SHAPE_FREE:-}"' EXIT
    if jq "$SHAPE_DEF"'shape_view' "$BOM" > "$SHAPE_FREE" 2>/dev/null; then
        echo "[risk] WARN: $(jq -r "$SHAPE_DEF"'shape_note' "$BOM" 2>/dev/null)" >&2
        BOMLENS_SBOM_NAME="$BOM"; export BOMLENS_SBOM_NAME
        BOM="$SHAPE_FREE"
    else
        rm -f "$SHAPE_FREE"; SHAPE_FREE=""
    fi
fi

# Recommended remediation deadlines (Critical / High).
CRIT_DAYS=7
HIGH_DAYS=30

# --------------------------------------------------------
# Conformance summary
# --------------------------------------------------------
CONF_RESULT="N/A"; CONF_FORMAT="N/A"
CONF_FAILS='[]'
if [ -f "$CONF" ] && jq empty "$CONF" >/dev/null 2>&1; then
    CONF_RESULT=$(jq -r '.result // "N/A"' "$CONF")
    CONF_FORMAT=$(jq -r '.format // "N/A"' "$CONF")
    CONF_FAILS=$(jq -c '[.checks[]? | select(.required and .status=="fail") | .label]' "$CONF")
fi

# --------------------------------------------------------
# Vulnerability aggregation (Trivy JSON)
# --------------------------------------------------------
FINDINGS='[]'; UNREACHED_N=0
if [ -f "$SEC" ] && jq empty "$SEC" >/dev/null 2>&1; then
    # A finding govulncheck judged not reachable (--reachability) is counted
    # apart, as the security report does.
    UNREACHED_N=$(jq '[ .Results[]?.Vulnerabilities[]?
        | select(((.["bomlens:reachability"] // {}).state // "") == "not_affected") ] | length' "$SEC" 2>/dev/null || echo 0)
    FINDINGS=$(jq -c '
      [ .Results[]?.Vulnerabilities[]?
        | select(((.["bomlens:reachability"] // {}).state // "") != "not_affected") | {
          id: .VulnerabilityID,
          pkg: .PkgName,
          version: .InstalledVersion,
          severity: (.Severity // "UNKNOWN"),
          fixed: (.FixedVersion // ""),
          purl: ((.PkgIdentifier // {}).PURL // ""),
          introducedBy: (.introducedBy // [])
        } ]
      | sort_by({CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,UNKNOWN:4}[.severity] // 5)
    ' "$SEC" 2>/dev/null || echo '[]')
fi
sev_count() { echo "$FINDINGS" | jq "[.[] | select(.severity==\"$1\")] | length"; }

# Components no vulnerability check could reach (scan-security.sh writes them to
# _security.json as UncheckedComponents): no version, or no package purl and no
# CPE that was matched. A clean table must not read as covering them.
UNCHECKED_N=0; UNCHECKED_TOP='[]'; UNCHECKED_LIST_MAX=20
if [ -f "$SEC" ] && jq empty "$SEC" >/dev/null 2>&1; then
    UNCHECKED_N=$(jq '.UncheckedComponents.Count // 0 | if type == "number" then . else 0 end' "$SEC" 2>/dev/null || echo 0)
    UNCHECKED_TOP=$(jq -c --argjson max "$UNCHECKED_LIST_MAX" \
        '[(.UncheckedComponents.Components // [])[0:$max][]
          | {name: (.Name // "" | tostring), version: (.Version // "" | tostring), reason: (.Reason // "" | tostring)}]' \
        "$SEC" 2>/dev/null || echo '[]')
fi
C=$(sev_count CRITICAL); H=$(sev_count HIGH); M=$(sev_count MEDIUM); L=$(sev_count LOW); U=$(sev_count UNKNOWN)
TOTAL=$(echo "$FINDINGS" | jq 'length')

# Where to act first. A vulnerable library is reached through a direct dependency
# (scan-security.sh records them as introducedBy): the ones that bring in the most
# findings are what to raise or replace. When an image's findings are mostly in
# operating-system packages, the fix is the base image instead.
FIX_POINTS=$(echo "$FINDINGS" | jq -c '
    [ .[] | .introducedBy[]? | {key: (.name + (if .version != "" then " " + .version else "" end))} ]
    | group_by(.key) | map({name: .[0].key, count: length})
    | sort_by(-.count, .name) | .[0:3]')
[ -n "$FIX_POINTS" ] || FIX_POINTS='[]'
OS_FINDINGS=$(echo "$FINDINGS" | jq '[ .[] | select(.purl | test("^pkg:(deb|rpm|apk)/")) ] | length')
BASE_IMAGE_HINT=false
if [ "$SCAN_MODE" = "IMAGE" ] && [ "$OS_FINDINGS" -ge 10 ] && [ $((OS_FINDINGS * 2)) -ge "$TOTAL" ]; then
    BASE_IMAGE_HINT=true
fi

# Components proved present with no version recovered (bomlens:evidenceGrade).
# They carry no version, purl or CPE, so no vulnerability database can be asked
# about them. Printing the severity table without saying so lets "0 vulnerabilities"
# read as covering the whole SBOM when part of it was never eligible to be checked.
# The source stated version ranges and shipped no lock file (detect-version-pinning.sh),
# so the SBOM lists what a fresh install resolves at scan time. The severity table is
# then a statement about those versions, which may not be the ones that were run.
# Not when build-prep.sh read the versions from what is installed: an installed
# Python environment (bomlens:python-environment) or the lock file npm or pnpm
# wrote at install at the scan root (bomlens:node-lock-source).
UNPINNED=0
if [ -f "$BOM" ] && jq -e '([(.metadata | objects | .component | objects | .properties[]?)
        | select(.name == "bomlens:source:versionPinning" and .value == "unpinned")] | length > 0)
        and ([(.metadata | objects | .properties[]?) | select(.name == "bomlens:python-environment"
              or (.name == "bomlens:node-lock-source"
                  and (.value == "node_modules/.package-lock.json" or .value == "node_modules/.pnpm/lock.yaml")))]
             | length == 0)' \
        "$BOM" >/dev/null 2>&1; then
    UNPINNED=1
fi
PRESENCE_ONLY=0
if [ -f "$BOM" ] && jq empty "$BOM" >/dev/null 2>&1; then
    PRESENCE_ONLY=$(jq '[.components[]? | objects | select(any(.properties[]?;
        .name == "bomlens:evidenceGrade" and .value == "presence-only"))] | length' \
        "$BOM" 2>/dev/null || echo 0)
fi

# Firmware analysis scope (scan-firmware.sh stamps bomlens:firmware:* from the
# unpacker's own report). Regions the unpacker could not identify or open hold
# components this SBOM does not list, so a clean vulnerability table describes
# only what was opened. Read for a FIRMWARE scan only: an SBOM handed in for
# review (ANALYZE) is data from someone else, and its properties are not this
# scan's statement about its own coverage. Absent when the report was unavailable:
# no section rather than a reassuring blank.
FW_SCOPE=false; FW_UNKNOWN_PCT=0; FW_UNKNOWN_BYTES=0
FW_FAILED=0; FW_FAILED_FORMATS=""; FW_MISSING=""; FW_ENCRYPTED=0
if [ "$SCAN_MODE" = "FIRMWARE" ] && [ -f "$BOM" ] \
   && jq empty "$BOM" >/dev/null 2>&1; then
    fw_prop() { jq -r --arg n "bomlens:firmware:$1" \
        '[(.metadata | objects | .component | objects | .properties[]?) | select(.name == $n) | .value][0] // ""' \
        "$BOM" 2>/dev/null; }
    # Values are interpolated into Markdown and HTML, so keep only the characters
    # a number, a handler name or a tool name can contain: a number that is not
    # plainly one is dropped, not repaired into a plausible one.
    fw_num() { fw_prop "$1" | grep -E '^[0-9]+(\.[0-9]+)?$' | cut -c1-12; }
    fw_list() { fw_prop "$1" | tr -cd 'A-Za-z0-9_.,+-' | cut -c1-200; }
    if [ -n "$(fw_prop input-bytes)" ]; then
        FW_UNKNOWN_PCT=$(fw_num unknown-top-level-percent); FW_UNKNOWN_PCT="${FW_UNKNOWN_PCT:-0}"
        FW_UNKNOWN_BYTES=$(fw_num unknown-bytes); FW_UNKNOWN_BYTES="${FW_UNKNOWN_BYTES:-0}"
        FW_FAILED=$(fw_num extraction-failed); FW_FAILED="${FW_FAILED:-0}"
        FW_ENCRYPTED=$(fw_num encrypted-regions); FW_ENCRYPTED="${FW_ENCRYPTED:-0}"
        FW_FAILED_FORMATS=$(fw_list extraction-failed-formats)
        FW_MISSING=$(fw_list missing-extractors)
        case "$FW_UNKNOWN_BYTES$FW_FAILED$FW_ENCRYPTED" in *[!0-9]*) ;; *)
            if [ "$FW_UNKNOWN_BYTES" -gt 0 ] || [ "$FW_FAILED" -gt 0 ] \
               || [ "$FW_ENCRYPTED" -gt 0 ] || [ -n "$FW_MISSING" ]; then
                FW_SCOPE=true
            fi ;;
        esac
    fi
fi

# --------------------------------------------------------
# Report kind: on the ANALYZE path this is a SUPPLIER SBOM review (validate an
# externally-submitted SBOM format); otherwise it is a SELF-GENERATED
# open-source risk analysis report (source/firmware/image/binary/rootfs/AI
# scan), even though a conformance artifact now exists there too (every
# generation mode self-checks against the same criteria). The format-
# validation section only applies to the supplier case: a self-generated SBOM
# grading its own format is not a meaningful pass/fail signal for most checks.
# Section numbering is assigned once here; the titles and every other
# user-facing string are set in the localization block below.
# --------------------------------------------------------
if [ "$SCAN_MODE" = "ANALYZE" ] && [ "$CONF_RESULT" != "N/A" ]; then
    HAS_CONF=true
    S_CONF=1; S_VULN=2; S_LIC=3; S_NEXT=4
else
    HAS_CONF=false
    # Self mode: no conformance check section, so numbering starts at vulnerabilities.
    S_CONF=""; S_VULN=1; S_LIC=2; S_NEXT=3
fi

# --------------------------------------------------------
# License summary (from NOTICE text, best-effort)
# --------------------------------------------------------
LIC_COUNT="N/A"
if [ -f "$NOTICE" ]; then
    # grep -c prints 0 itself when nothing matches (and exits 1), so a second
    # "echo 0" would put two lines in the report.
    LIC_COUNT=$(grep -c '^License: ' "$NOTICE" 2>/dev/null || true)
    LIC_COUNT="${LIC_COUNT:-0}"
fi

# --------------------------------------------------------
# License classification (copyleft strength) from the finished SBOM. Uses the
# SAME classifier as normalize-sbom.sh and the web UI (the shared
# license-flags.jq, which mirrors licenses.ts), so the report's counts always
# agree with the bomlens:licenseClass properties and the UI badges — even for
# an SBOM that predates the property. Skipped when no BOM artifact exists.
# --------------------------------------------------------
# Shared look of the HTML reports (design tokens, print rules, time format).
if [ ! -f "$LIB_DIR/report-common.sh" ]; then
    echo "[risk] report-common.sh not found next to $0; the image is incomplete. Fix: rebuild the scanner image." >&2
    exit 1
fi
# shellcheck source=report-common.sh
. "$LIB_DIR/report-common.sh"
# Whether the result can be read as complete (assess-completeness.sh). An empty
# or partial result must not read as "no known vulnerabilities" or as a plan to
# prepare, so the sections below say what is missing instead.
report_completeness_load "$BOM" "$OUT_PREFIX"
INCOMPLETE=false
if report_completeness_incomplete; then INCOMPLETE=true; fi
# The components whose licenses this report counts. For a source or image scan
# the root component is the scanned project itself, whose own license is not a
# third-party obligation, so it is left out (as the NOTICE file leaves it out).
# For an AI model or dataset scan the root is the model or dataset under
# review, and its license is the one that matters most: a model with no
# dependent datasets has no other component at all, and read as 0 licenses.
# The scanned image, file or firmware an image, binary or firmware scan keeps
# under the product root (bomlens:scan-target, in a run that wrote the mark:
# sp_marks_target) is that project too, and so are
# the projects of a multi-ecosystem source tree (bomlens:source-project, in this
# run's own source scan: sp_marks_trusted). The
# root a merge keeps for each SBOM it combined (bomlens:layerRoot) is
# classified as any other component.
# What is nested in a project or one of its modules is classified where the
# part was, and what is nested in an input root or a scan target beside it
# (sp_listed, source-project.jq), as the conformance check reads it.
SP_DEF='def sp_listed: [ (.components | arrays | .[]) | objects ]; def sp_every_package: .components[]? | objects | recurse(.components | arrays | .[] | objects); def sp_every_with_root: ([.metadata | objects | .component | objects] + [.components[]? | objects]) as $r | ($r[], ($r[] | (.components | arrays | .[] | objects) | recurse(.components | arrays | .[] | objects)));'
if [ -f "$LIB_DIR/source-project.jq" ]; then
    SP_DEF="$(cat "$LIB_DIR/source-project.jq")"
else
    echo "[risk] WARN: source-project.jq is missing beside generate-risk-report.sh; what is nested in a project of the scanned tree is not classified" >&2
fi
# The newline keeps the expression apart from a comment on the file's last line.
# shellcheck disable=SC2016
LIC_SUBJECTS="$SP_DEF
"'((if (((.metadata | objects | .component | objects | .type) // "") | IN("machine-learning-model", "data"))
                then [.metadata.component] else [] end)
               + [ sp_listed[]? | select((any(.properties[]?; .name == "bomlens:ai:usage")
                                         or (any(.properties[]?; .name == "bomlens:source-project" and .value == "true")
                                             and (($ENV.MODE // "") | . == "" or . == "SOURCE" or . == "POSTPROCESS"))
                                         or (((.type // "") | IN("container", "firmware", "file", "device", "platform"))
                                             and any(.properties[]?; .name == "bomlens:scan-target" and .value == "true")
                                             and (($ENV.MODE // "") | IN("IMAGE", "BINARY", "FIRMWARE", "MERGE")))) | not) ])'
LIC_CLASS='null'
if [ -f "$BOM" ] && jq empty "$BOM" >/dev/null 2>&1 \
   && jq -e '((.metadata | objects | .component | objects | .type) // "") | IN("machine-learning-model", "data")' "$BOM" >/dev/null 2>&1; then
    LIC_COUNT=$(jq -r "$LIC_SUBJECTS"'
      | [ .[] | (.licenses // [])[] | (.license.id // .license.name // .expression // empty) ]
      | unique | length' "$BOM" 2>/dev/null || echo "$LIC_COUNT")
fi
if [ -f "$BOM" ] && [ -f "$LIB_DIR/license-flags.jq" ] && jq empty "$BOM" >/dev/null 2>&1; then
    LIC_CLASS=$(jq -c "$(cat "$LIB_DIR/license-flags.jq")$LIC_SUBJECTS"'
      | [ .[] | { class: component_license_class,
                           label: ((.name // "?") + "@" + (.version // "?")) } ] as $rows
      | { nc: ([$rows[] | select(.class=="network-copyleft") | .label]),
          sc: ([$rows[] | select(.class=="strong-copyleft")  | .label]),
          wk: ([$rows[] | select(.class=="weak-copyleft")]   | length),
          pm: ([$rows[] | select(.class=="permissive")]      | length),
          un: ([$rows[] | select(.class=="uncategorized")]   | length) }
    ' "$BOM" 2>/dev/null || echo 'null')
fi
# Outbound-license conflict rollup. normalize-sbom.sh stamps a per-component
# bomlens:licenseConflict verdict, but ONLY when the SBOM's root component
# declares an outbound license (see --license / PROJECT_LICENSE). With no
# declaration no property exists and this whole block stays absent from the
# report — an omitted section means "not assessed", never "no conflicts".
# Components nested in another one are counted and listed too, at any depth, as
# normalize-sbom.sh stamps them and evaluate-gate.sh counts them, once by
# bom-ref, over the packages (sp_every_package, source-project.jq).
OUTBOUND_LIC=""; LC_INCOMPAT=0; LC_COND=0; LC_UNKNOWN=0; LC_TOP='[]'; LC_ROWS='[]'
if [ -f "$BOM" ] && jq empty "$BOM" >/dev/null 2>&1; then
    OUTBOUND_LIC=$(jq -r '[ ((.metadata | objects | .component | objects | .licenses) // [])[]
        | (.license.id // .license.name // .expression // "") | select(. != "") ] | first // ""' "$BOM" 2>/dev/null || echo "")
    if [ -n "$OUTBOUND_LIC" ]; then
        LC_COUNTS=$(jq -c "$SP_DEF
"'[ sp_every_package
            | { v: (((.properties // [])[] | select(.name=="bomlens:licenseConflict") | .value) // ""),
                label: ((.name // "?") + "@" + (.version // "?")) } | select(.v != "") ] as $rows
          | { i: ([$rows[] | select(.v=="incompatible")] | length),
              c: ([$rows[] | select(.v=="conditional")]  | length),
              u: ([$rows[] | select(.v=="unknown")]      | length),
              top: ([$rows[] | select(.v=="incompatible") | .label] | .[0:10]),
              all: ([$rows[] | select(.v=="incompatible")] + [$rows[] | select(.v=="conditional")]
                    + [$rows[] | select(.v=="unknown")] | .[0:30]) }' "$BOM" 2>/dev/null || echo '{}')
        LC_INCOMPAT=$(echo "$LC_COUNTS" | jq '.i // 0')
        LC_COND=$(echo "$LC_COUNTS" | jq '.c // 0')
        LC_UNKNOWN=$(echo "$LC_COUNTS" | jq '.u // 0')
        LC_TOP=$(echo "$LC_COUNTS" | jq -c '.top // []')
        LC_ROWS=$(echo "$LC_COUNTS" | jq -c '.all // []')
    fi
fi

# Known-malicious packages (enrich-malicious.sh, bundled OSV snapshot). Kept
# apart from the vulnerability counts on purpose: a CVE is a flaw to patch,
# whereas a malicious package has to be removed and any credential the build
# could reach rotated. Absent from the report entirely when the snapshot was not
# bundled — no section rather than a reassuring zero.
MAL_COUNT=0; MAL_SNAP=""; MAL_TOP='[]'
if [ -f "$BOM" ] && jq empty "$BOM" >/dev/null 2>&1; then
    MAL_ROWS=$(jq -c "$SP_DEF
"'[ sp_every_package
        | select((.properties // []) | any(.name=="bomlens:malicious" and .value=="true"))
        | { label: ((.name // "?") + "@" + (.version // "?")),
            id: (((.properties // [])[] | select(.name=="bomlens:malicious:id") | .value) // ""),
            src: (((.properties // [])[] | select(.name=="bomlens:malicious:source") | .value) // "") } ]' \
        "$BOM" 2>/dev/null || echo '[]')
    MAL_COUNT=$(echo "$MAL_ROWS" | jq 'length')
    MAL_SNAP=$(echo "$MAL_ROWS" | jq -r '.[0].src // ""')
    MAL_TOP=$(echo "$MAL_ROWS" | jq -c '.[0:20]')
fi

# AI model risk assessment rollup (AIBOM/ANALYZE): re-aggregate the
# bomlens:assessment:* verdicts assess-ai-risk.sh stamped; absent for a plain
# software SBOM, in which case the section is skipped entirely.
AS_MODELS=0; AS_OK=0; AS_COND=0; AS_CAU=0; AS_REV=0
if [ -f "$BOM" ] && jq empty "$BOM" >/dev/null 2>&1; then
    # Models nested inside other components count too, once by bom-ref, the
    # document's own component first (sp_every_with_root, source-project.jq),
    # as the web UI lists them and generate-ai-profile.sh counts them.
    AS_COUNTS=$(jq -c "$SP_DEF
"'def objs: if type == "array" then map(select(type == "object")) else [] end;
        def sstr: if type == "string" then . else null end;
        def props_view: objs | map(select((.name | type) == "string")
                                   | .value |= (if type == "null" or type == "string" then . else tojson end));
        def view:
          (.properties |= props_view)
          | (.licenses |= (objs | map({license: (if (.license | type) == "object"
                                                 then {id: (.license.id | sstr), name: (.license.name | sstr)}
                                                 else null end),
                                       expression: (.expression | sstr)})))
          | (.name |= sstr) | (.version |= sstr) | (.["bom-ref"] |= sstr);
        [ sp_every_with_root | view
        | select(.type=="machine-learning-model")
        | ((.properties // [])[] | select(.name=="bomlens:assessment:overall") | .value)
        | select(. == "ok" or . == "conditional" or . == "caution" or . == "review") ]
        | { n: length, ok: (map(select(.=="ok"))|length), c: (map(select(.=="conditional"))|length),
            w: (map(select(.=="caution"))|length), r: (map(select(.=="review"))|length) }' "$BOM" 2>/dev/null || echo '{"n":0}')
    AS_MODELS=$(echo "$AS_COUNTS" | jq '.n // 0')
    AS_OK=$(echo "$AS_COUNTS" | jq '.ok // 0'); AS_COND=$(echo "$AS_COUNTS" | jq '.c // 0')
    AS_CAU=$(echo "$AS_COUNTS" | jq '.w // 0'); AS_REV=$(echo "$AS_COUNTS" | jq '.r // 0')
fi

HAS_LIC_CLASS=false
NC=0; SC=0; WK=0; PM=0; UN=0; COPYLEFT_TOTAL=0
COPYLEFT_TOP='[]'
if [ "$LIC_CLASS" != "null" ]; then
    HAS_LIC_CLASS=true
    NC=$(echo "$LIC_CLASS" | jq '.nc | length')
    SC=$(echo "$LIC_CLASS" | jq '.sc | length')
    WK=$(echo "$LIC_CLASS" | jq '.wk')
    PM=$(echo "$LIC_CLASS" | jq '.pm')
    UN=$(echo "$LIC_CLASS" | jq '.un')
    COPYLEFT_TOTAL=$((NC + SC))
    # Up to 10 drivers of the copyleft exposure: network-copyleft first, then
    # strong; each keeps the SBOM's (sorted) component order, so the list is
    # deterministic.
    COPYLEFT_TOP=$(echo "$LIC_CLASS" | jq -c '
      ([.nc[] | {label: ., class: "network-copyleft"}]
       + [.sc[] | {label: ., class: "strong-copyleft"}]) | .[0:10]')
fi

# --------------------------------------------------------
# Localization (REPORT_LANG=ko). English is the default; only the Markdown/HTML
# below are localized. Data and identifiers (CVE ids, package names, severities,
# license-class names, counts, dates, URLs, bomlens:* property names) are never
# translated. Korean swaps chrome strings from
# docker/lib/i18n/report-strings.ko.json. The AI-verdict labels and disclaimer
# reuse the aiprofile.* keys so this report and the AI profile never disagree.
# --------------------------------------------------------
REPORT_LANG="${REPORT_LANG:-en}"; [ "$REPORT_LANG" = "ko" ] || REPORT_LANG="en"
KO_CAT="$(dirname "$0")/i18n/report-strings.ko.json"
if [ "$REPORT_LANG" = "ko" ] && [ ! -f "$KO_CAT" ]; then
    echo "[risk] WARN: ko report catalog not found ($KO_CAT); using English." >&2
    REPORT_LANG="en"
fi
kstr() { jq -r --arg k "$1" '.[$k] // $k' "$KO_CAT"; }
# shellcheck disable=SC2059  # the format is a trusted catalog template, not user input
tfmt() { local f; f="$(kstr "$1")"; shift; printf -- "$f" "$@"; }

CONF_UP=$(echo "$CONF_RESULT" | tr '[:lower:]' '[:upper:]')

if [ "$REPORT_LANG" = "ko" ]; then
    P_TITLE=$(tfmt risk.md_title "$PROJECT"); P_H1=$(kstr risk.h1)
    P_SUBTITLE=""
    if [ "$HAS_CONF" = "true" ]; then P_SUBTITLE=$(kstr risk.subtitle_supplier); fi
    P_MD_GEN=$(tfmt risk.md_generated "$GEN_AT")
    P_MD_INTRO=$(kstr risk.md_intro)
    P_H2_CONF=$(kstr risk.h2_conf)
    P_MD_CONF_FMT=$(tfmt risk.md_conf_format "$CONF_FORMAT")
    P_MD_CONF_RESULT=$(tfmt risk.md_conf_result "$CONF_UP")
    P_MD_CONF_FAIL=$(kstr risk.md_conf_fail)
    P_CONF_RESULT_LBL=$(kstr risk.conf_result_label)
    P_CONF_FAIL_B=$(kstr risk.conf_fail_b)
    P_CONF_FAIL_TXT=$(kstr risk.conf_fail_txt)
    P_H2_VULN=$(kstr risk.h2_vuln)
    P_DL_LEAD=$(kstr risk.deadline_note_lead); P_DL_TAIL=$(kstr risk.deadline_note_tail)
    P_DL_BOLD_CRIT=$(tfmt risk.deadline_bold_crit "$CRIT_DAYS")
    P_DL_BOLD_HIGH=$(tfmt risk.deadline_bold_high "$HIGH_DAYS")
    P_DL_CRIT=$(tfmt risk.deadline_crit "$CRIT_DAYS")
    P_DL_HIGH=$(tfmt risk.deadline_high "$HIGH_DAYS")
    P_DL_POLICY=$(kstr risk.deadline_policy)
    P_TH_DEADLINE=$(kstr risk.th_deadline)
    P_VULN_NONE_MD=$(kstr risk.vuln_none_md); P_VULN_NONE_HTML=$(kstr risk.vuln_none_html)
    P_PRESENCE_MD=$(tfmt risk.presence_only_md "$PRESENCE_ONLY" "$PRESENCE_ONLY")
    P_PRESENCE_HTML=$(tfmt risk.presence_only_html "$(report_num "$PRESENCE_ONLY")" "$(report_num "$PRESENCE_ONLY")")
    P_UNPINNED_MD=$(kstr risk.unpinned_md); P_UNPINNED_HTML=$(kstr risk.unpinned_html)
    P_UNCHECKED_MD=$(tfmt risk.unchecked_md "$UNCHECKED_N")
    P_UNREACHED_MD=$(tfmt risk.unreached_md "$UNREACHED_N")
    P_UNREACHED_HTML=$(tfmt risk.unreached_html "$(report_num "$UNREACHED_N")")
    P_UNCHECKED_HTML=$(tfmt risk.unchecked_html "$(report_num "$UNCHECKED_N")")
    P_UNCHECKED_MORE=$(tfmt risk.unchecked_more "$((UNCHECKED_N - UNCHECKED_LIST_MAX))")
    P_REASON_NO_VERSION=$(kstr risk.unchecked_no_version)
    P_REASON_NO_ID=$(kstr risk.unchecked_no_identifier)
    P_REASON_REPO_PURL=$(kstr risk.unchecked_repository_purl)
    P_REASON_UNSUP=$(kstr risk.unchecked_unsupported_ecosystem)
    P_REASON_FINGERPRINT=$(kstr risk.unchecked_class_fingerprint)
    P_REASON_SNAP=$(kstr risk.unchecked_snap_distro)
    P_VULN_NONE_CHECKED_MD=$(kstr risk.vuln_none_checked_md); P_VULN_NONE_CHECKED_HTML=$(kstr risk.vuln_none_checked_html)
    P_FW_SCOPE_H=$(kstr risk.fw_scope_h)
    P_FW_LABEL=$(kstr risk.fw_scope_label)
    P_FW_UNKNOWN=$(tfmt risk.fw_scope_unknown "$FW_UNKNOWN_PCT" "$FW_UNKNOWN_BYTES")
    P_FW_UNKNOWN_HTML=$(tfmt risk.fw_scope_unknown "$FW_UNKNOWN_PCT" "$(report_num "$FW_UNKNOWN_BYTES")")
    P_FW_FAILED=$(tfmt risk.fw_scope_failed "$FW_FAILED")
    P_FW_ENCRYPTED=$(tfmt risk.fw_scope_encrypted "$FW_ENCRYPTED")
    P_FW_TAIL=$(kstr risk.fw_scope_tail)
    P_FW_TAIL_HTML=$(kstr risk.fw_scope_tail_html)
    P_FW_FORMATS=$(tfmt risk.fw_scope_formats "$FW_FAILED_FORMATS")
    P_FW_MISSING=$(tfmt risk.fw_scope_missing "$FW_MISSING")
    P_H2_LIC=$(kstr risk.h2_lic)
    P_LIC_NO_NOTICE_MD=$(kstr risk.lic_no_notice_md); P_LIC_NO_NOTICE_HTML=$(kstr risk.lic_no_notice_html)
    P_MD_LIC_COUNT=$(tfmt risk.md_lic_count "$LIC_COUNT" "$OUT_PREFIX")
    P_LIC_HTML_PRE=$(kstr risk.lic_html_pre); P_LIC_HTML_POST=$(kstr risk.lic_html_post)
    P_H3_LICCLASS=$(kstr risk.h3_licclass)
    P_LICCLASS_INTRO_MD=$(kstr risk.licclass_intro_md)
    P_LICCLASS_INTRO_A=$(kstr risk.licclass_intro_html_a); P_LICCLASS_INTRO_B=$(kstr risk.licclass_intro_html_b)
    P_COPYLEFT_DRIVERS=$(kstr risk.copyleft_drivers)
    P_H3_LICCONFLICT=$(kstr risk.h3_licconflict)
    P_LICCONFLICT_INTRO=$(kstr risk.licconflict_intro)
    P_TH_LC=$(kstr risk.th_licconflict)
    P_LICCONFLICT_DRIVERS=$(kstr risk.licconflict_drivers)
    P_H3_MALICIOUS=$(kstr risk.h3_malicious)
    P_MALICIOUS_INTRO=$(kstr risk.malicious_intro)
    P_MALICIOUS_LIST=$(kstr risk.malicious_list)
    P_COPYLEFT_MORE_MD=$(tfmt risk.copyleft_more_md "$((COPYLEFT_TOTAL - 10))")
    P_CL_MORE_PRE=$(kstr risk.copyleft_more_pre); P_CL_MORE_MID=$(kstr risk.copyleft_more_mid); P_CL_MORE_END=$(kstr risk.copyleft_more_end)
    P_H3_AI=$(kstr risk.h3_ai)
    P_AI_SEE_MD=$(tfmt risk.ai_see_md "$OUT_PREFIX")
    P_AI_SEE_HTML=$(kstr risk.ai_see_html)
    P_AI_DISC=$(kstr risk.ai_disclaimer)
    L_OK=$(kstr aiprofile.v_ok); L_COND=$(kstr aiprofile.v_conditional)
    L_CAU=$(kstr aiprofile.v_caution); L_REV=$(kstr aiprofile.v_review)
    P_H2_NEXT=$(kstr risk.h2_next)
    P_NEXT1_PRE=$(kstr risk.next1_pre); P_NEXT1_BOLD=$(kstr risk.next1_bold); P_NEXT1_POST=$(kstr risk.next1_post)
    P_NEXT2_CONF=$(kstr risk.next2_conf)
    P_NEXT_FIX_PRE=$(kstr risk.next_fix_pre); P_NEXT_FIX_UNIT=$(kstr risk.next_fix_unit)
    P_NEXT_BASE=$(kstr risk.next_base_image)
    P_NOTE_FP=$(kstr risk.note_fp); P_NOTE_LIC=$(kstr risk.note_lic)
    P_NEXT2_SELF_MD=$(tfmt risk.next2_self_md "$OUT_PREFIX" "$OUT_PREFIX")
    P_NEXT2_SELF_HTML=$(kstr risk.next2_self_html)
    P_META_FORMAT=$(kstr risk.meta_format)
    P_TH_SEV=$(kstr risk.th_severity); P_TH_CVE=$(kstr risk.th_cve); P_TH_PKG=$(kstr risk.th_package)
    P_TH_INST=$(kstr risk.th_installed); P_TH_FIXED=$(kstr risk.th_fixed)
    P_LC_INC=$(kstr risk.lc_incompatible); P_LC_CON=$(kstr risk.lc_conditional); P_LC_UNK=$(kstr risk.lc_unknown)
    P_LC_BOX=$(tfmt risk.lc_box "$(printf '%s' "$OUTBOUND_LIC" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')")
else
    P_TITLE="Open-source risk report — ${PROJECT}"; P_H1="Open-source risk report"
    P_SUBTITLE=""
    if [ "$HAS_CONF" = "true" ]; then P_SUBTITLE="Supplier SBOM under review"; fi
    P_MD_GEN="- Generated: ${GEN_AT}"
    P_MD_INTRO="- This report re-aggregates the vulnerability and license artifacts already produced, without running a new scan."
    P_H2_CONF="Requirements met (conformance check)"
    P_MD_CONF_FMT="- Input format: ${CONF_FORMAT}"
    P_MD_CONF_RESULT="- Check result: **${CONF_UP}**"
    P_MD_CONF_FAIL="> ⚠️ **Unmet conformance check items** — the required items below are missing. We recommend fixing them and checking again."
    P_CONF_RESULT_LBL="Check result:"
    P_CONF_FAIL_B="Unmet conformance check items"
    P_CONF_FAIL_TXT=" — the required items below are missing. We recommend fixing them and checking again."
    P_H2_VULN="Vulnerability analysis and remediation deadlines"
    P_DL_LEAD="Recommended remediation deadlines: "
    P_DL_TAIL=". We recommend preparing a remediation plan or risk justification."
    P_DL_BOLD_CRIT="Critical → within ${CRIT_DAYS} days"
    P_DL_BOLD_HIGH="High → within ${HIGH_DAYS} days"
    P_DL_CRIT="within ${CRIT_DAYS} days"
    P_DL_HIGH="within ${HIGH_DAYS} days"
    P_DL_POLICY="Per policy"
    P_TH_DEADLINE="Deadline"
    P_VULN_NONE_MD="_No known vulnerabilities, or no security artifact was produced._"
    P_VULN_NONE_HTML="No known vulnerabilities, or no security artifact was produced."
    P_PRESENCE_MD="> ${PRESENCE_ONLY} component(s) were proved present but no version could be recovered. With no version there is nothing to ask a vulnerability database about, so the counts above do not cover them. The licence obligations still apply."
    P_PRESENCE_HTML="<b>$(report_num "$PRESENCE_ONLY") component(s)</b> were proved present but no version could be recovered. With no version there is nothing to ask a vulnerability database about, so the counts below do not cover them. The licence obligations still apply."
    P_UNPINNED_MD="> The source states version ranges and ships no lock file, so the versions in this SBOM are what a fresh install resolves at scan time, not necessarily the versions that were used. The counts above were measured against these versions. To judge a specific environment, scan a manifest that pins exact versions."
    P_UNPINNED_HTML="The source states version ranges and ships no lock file, so the versions in this SBOM are what a fresh install resolves at scan time, not necessarily the versions that were used. The counts below were measured against these versions. To judge a specific environment, scan a manifest that pins exact versions."
    P_UNREACHED_MD="> ${UNREACHED_N} finding(s) are not reachable: govulncheck found that the affected Go code is not called or not in the executable (--reachability). They are not in the counts above; the security report lists them."
    P_UNREACHED_HTML="<b>$(report_num "$UNREACHED_N") finding(s) are not reachable</b>: govulncheck found that the affected Go code is not called or not in the executable (--reachability). They are not in the counts below; the security report lists them."
    P_UNCHECKED_MD="> ${UNCHECKED_N} component(s) could not be checked: they have no version, or no package purl that Trivy can query and no CPE that was matched, or they come from a package ecosystem no vulnerability data source covers, or they are packages in a snap whose base distro is unknown or could not be matched, so no vulnerability database was asked about them. The counts above do not cover them."
    P_UNCHECKED_HTML="<b>$(report_num "$UNCHECKED_N") component(s) could not be checked</b>: they have no version, or no package purl that Trivy can query and no CPE that was matched, or they come from a package ecosystem no vulnerability data source covers, or they are packages in a snap whose base distro is unknown or could not be matched, so no vulnerability database was asked about them. The counts below do not cover them."
    P_UNCHECKED_MORE="… and $((UNCHECKED_N - UNCHECKED_LIST_MAX)) more (the security report lists them all)"
    P_REASON_NO_VERSION="no version"
    P_REASON_NO_ID="no package purl and no matched CPE"
    P_REASON_REPO_PURL="repository purl (pkg:github, ...), which Trivy does not query"
    P_REASON_UNSUP="package ecosystem with no vulnerability data source (pkg:cocoapods)"
    P_REASON_FINGERPRINT="found from class fingerprints only; versions are candidates"
    P_REASON_SNAP="package in a snap whose base distro is unknown, or could not be matched"
    P_VULN_NONE_CHECKED_MD="_No vulnerability was found in the components that were checked. The components that could not be checked are listed above._"
    P_VULN_NONE_CHECKED_HTML="No vulnerability was found in the components that were checked. The components that could not be checked are listed above."
    P_FW_SCOPE_H="Firmware analysis scope"
    P_FW_LABEL="Analysis scope:"
    P_FW_UNKNOWN="${FW_UNKNOWN_PCT}% of the image (${FW_UNKNOWN_BYTES} bytes) was not recognized as a known format."
    P_FW_UNKNOWN_HTML="${FW_UNKNOWN_PCT}% of the image ($(report_num "$FW_UNKNOWN_BYTES") bytes) was not recognized as a known format."
    P_FW_FAILED="${FW_FAILED} extraction step(s) did not complete."
    P_FW_ENCRYPTED="${FW_ENCRYPTED} region(s) are encrypted."
    P_FW_TAIL="Components in any part of the image that was not opened are not listed in this SBOM, so the vulnerability counts above describe only what could be opened."
    P_FW_TAIL_HTML="Components in any part of the image that was not opened are not listed in this SBOM, so the vulnerability counts below describe only what could be opened."
    P_FW_FORMATS="Formats whose extraction did not complete: ${FW_FAILED_FORMATS}."
    P_FW_MISSING="Extraction tools the scanner image does not include: ${FW_MISSING}."
    P_H2_LIC="License summary"
    P_LIC_NO_NOTICE_MD="_Skipped: no NOTICE artifact was produced._"
    P_LIC_NO_NOTICE_HTML="Skipped: no NOTICE artifact was produced."
    P_MD_LIC_COUNT="- Distinct licenses identified: ${LIC_COUNT} (see \`${OUT_PREFIX}_NOTICE.{txt,html}\` for details)"
    P_LIC_HTML_PRE="Distinct licenses identified:"
    P_LIC_HTML_POST=" (see the NOTICE artifact for details)."
    P_H3_LICCLASS="License classification (copyleft strength)"
    P_LICCLASS_INTRO_MD="Each component is also recorded in the SBOM with a \`bomlens:licenseClass\` property. An unrecognized license is left uncategorized rather than assumed permissive. These counts cover the product's own components: in a run that wrote those marks, project roots and scan targets are left out, and so are the files a component delivers."
    P_LICCLASS_INTRO_A="Each component is also recorded in the SBOM with a "
    P_LICCLASS_INTRO_B=" property. An unrecognized license is left uncategorized rather than assumed permissive. These counts cover the product's own components: in a run that wrote those marks, project roots and scan targets are left out, and so are the files a component delivers."
    P_COPYLEFT_DRIVERS="Components that create copyleft exposure (network/strong, up to 10):"
    P_H3_LICCONFLICT="Outbound-license conflicts"
    P_LICCONFLICT_INTRO="Dependencies checked against the declared outbound license. Advisory only — it surfaces combinations that need a person to look, and makes no legal determination. These counts cover every package at any depth, once by bom-ref, including the files a component delivers, as the gate and the web UI count them, so they can include files the copyleft summary above leaves out. In a run that wrote those marks, project roots and the scanned artifact are not counted; AI usage items never are."
    P_TH_LC="| Outbound license | Incompatible | Conditional | Unknown |"
    P_LICCONFLICT_DRIVERS="Dependencies whose terms clash with the outbound license (up to 10):"
    P_H3_MALICIOUS="Known-malicious packages"
    P_MALICIOUS_INTRO="These are not vulnerabilities to patch. A package published to attack whoever installs it has to be removed, and any credential the build could reach should be rotated."
    P_MALICIOUS_LIST="Packages matched against the bundled OSV snapshot:"
    P_COPYLEFT_MORE_MD="- … and $((COPYLEFT_TOTAL - 10)) more (see the SBOM \`bomlens:licenseClass\` property for all)"
    P_CL_MORE_PRE="… and "
    P_CL_MORE_MID=" more (see the SBOM "
    P_CL_MORE_END=" property for all)"
    P_H3_AI="AI model risk assessment"
    P_AI_SEE_MD="Per-model rationale and conditions are in \`${OUT_PREFIX}_ai-profile.md\`."
    P_AI_SEE_HTML="Per-model rationale and conditions are in the AI compliance profile artifact."
    P_AI_DISC="This assessment is guidance, not legal advice."
    L_OK="No restriction signals"; L_COND="Conditional use"; L_CAU="Caution"; L_REV="Needs review"
    P_H2_NEXT="Next steps"
    P_NEXT1_PRE="Prepare a "
    P_NEXT1_BOLD="remediation plan or risk justification"
    P_NEXT1_POST=" within the recommended deadlines above."
    P_NEXT2_CONF="If the conformance check failed, fill the missing items and regenerate the SBOM."
    P_NEXT_FIX_PRE="Raise or replace the direct dependencies that bring in the most findings: "
    P_NEXT_FIX_UNIT="%s finding(s)"
    P_NEXT_BASE="Most findings are in the image's operating-system packages: update or replace the base image rather than patching packages one by one."
    P_NOTE_FP="A finding is a match between a component's name and version and a vulnerability database; whether this product uses the vulnerable code is not checked, so some findings may not apply. A source scan also leaves out test, example and sample folders by default."
    P_NOTE_LIC="Licenses are what each package declares. A declaration can be missing or wrong, and this is not a legal determination."
    P_NEXT2_SELF_MD="Keep and distribute the notice (\`${OUT_PREFIX}_NOTICE.{txt,html}\`) together with the SBOM (\`${OUT_PREFIX}_bom.json\`)."
    P_NEXT2_SELF_HTML="Keep and distribute the notice (NOTICE) together with the SBOM."
    P_META_FORMAT="Input format:"
    P_TH_SEV="Severity"; P_TH_CVE="CVE"; P_TH_PKG="Package"; P_TH_INST="Installed"; P_TH_FIXED="Fixed"
    P_LC_INC="Incompatible"; P_LC_CON="Conditional"; P_LC_UNK="Unknown"
    P_LC_BOX="Conflicts with the outbound license ($(printf '%s' "$OUTBOUND_LIC" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'))"
fi

# Only the parts that apply are said, so a scan that lost nothing but one tool
# does not read "0% ... 0 steps ... 0 regions".
FW_SCOPE_TEXT=""; FW_SCOPE_TEXT_HTML=""
if [ "$FW_SCOPE" = "true" ]; then
    [ "${FW_UNKNOWN_BYTES:-0}" -gt 0 ] && FW_SCOPE_TEXT="${FW_SCOPE_TEXT:+$FW_SCOPE_TEXT }${P_FW_UNKNOWN}"
    [ "${FW_FAILED:-0}" -gt 0 ] && FW_SCOPE_TEXT="${FW_SCOPE_TEXT:+$FW_SCOPE_TEXT }${P_FW_FAILED}"
    [ "${FW_ENCRYPTED:-0}" -gt 0 ] && FW_SCOPE_TEXT="${FW_SCOPE_TEXT:+$FW_SCOPE_TEXT }${P_FW_ENCRYPTED}"
    FW_SCOPE_TEXT="${FW_SCOPE_TEXT:+$FW_SCOPE_TEXT }${P_FW_TAIL}"
    # The HTML notice groups the byte count's digits and, as it comes before
    # the counts, says "below".
    if [ "${FW_UNKNOWN_BYTES:-0}" -gt 0 ]; then FW_SCOPE_TEXT_HTML="${P_FW_UNKNOWN_HTML}"; fi
    if [ "${FW_FAILED:-0}" -gt 0 ]; then FW_SCOPE_TEXT_HTML="${FW_SCOPE_TEXT_HTML:+$FW_SCOPE_TEXT_HTML }${P_FW_FAILED}"; fi
    if [ "${FW_ENCRYPTED:-0}" -gt 0 ]; then FW_SCOPE_TEXT_HTML="${FW_SCOPE_TEXT_HTML:+$FW_SCOPE_TEXT_HTML }${P_FW_ENCRYPTED}"; fi
    FW_SCOPE_TEXT_HTML="${FW_SCOPE_TEXT_HTML:+$FW_SCOPE_TEXT_HTML }${P_FW_TAIL_HTML}"
fi

# The supplier review is a subtitle, not a second report name: the report is the
# open-source risk report either way (docker/web/frontend/src/locales/GLOSSARY.md).
SUBTITLE_MD=""; SUBTITLE_HTML=""
if [ -n "$P_SUBTITLE" ]; then
    SUBTITLE_MD="_${P_SUBTITLE}_"
    SUBTITLE_HTML="<p class=\"subtitle\">${P_SUBTITLE}</p>
"
fi

# Shared composites (built from the localized pieces above; identical structure
# in both languages, so the deadline note stays one place).
P_VULN_NOTE_MD="> ${P_DL_LEAD}**${P_DL_BOLD_CRIT}, ${P_DL_BOLD_HIGH}**${P_DL_TAIL}"
# HTML: the deadlines as a definition list (severity label, then its deadline)
# under a titled box, and the recommendation as the box's closing line.
P_DL_TITLE="${P_DL_LEAD%: }"; P_DL_TITLE="${P_DL_TITLE%:}"
P_DL_ADVICE="${P_DL_TAIL#. }"; P_DL_ADVICE="${P_DL_ADVICE# }"
P_VULN_NOTE_HTML="<div class=\"box\"><div class=\"box-head\"><p class=\"box-title\">${P_DL_TITLE}</p></div>
<dl class=\"deadlines\">
 <div><dt><span class=\"lbl sev-CRITICAL\"><span class=\"mk\" aria-hidden=\"true\">&#9670;</span>Critical</span></dt><dd>${P_DL_CRIT}</dd></div>
 <div><dt><span class=\"lbl sev-HIGH\"><span class=\"mk\" aria-hidden=\"true\">&#9650;</span>High</span></dt><dd>${P_DL_HIGH}</dd></div>
</dl>
<p class=\"legend\">${P_DL_ADVICE}</p></div>"

# --------------------------------------------------------
# Markdown
# --------------------------------------------------------
{
    echo "# ${P_TITLE}"
    echo ""
    if [ -n "$SUBTITLE_MD" ]; then echo "${SUBTITLE_MD}"; echo ""; fi
    echo "${P_MD_GEN}"
    echo "${P_MD_INTRO}"
    echo ""
    if [ "$HAS_CONF" = "true" ]; then
        echo "## ${S_CONF}. ${P_H2_CONF}"
        echo ""
        echo "${P_MD_CONF_FMT}"
        echo "${P_MD_CONF_RESULT}"
        if [ "$CONF_RESULT" = "fail" ]; then
            echo ""
            echo "${P_MD_CONF_FAIL}"
            echo ""
            echo "$CONF_FAILS" | jq -r '.[] | "- " + .'
        fi
        echo ""
    fi
    echo "## ${S_VULN}. ${P_H2_VULN}"
    echo ""
    if [ "$INCOMPLETE" = "true" ]; then
        report_completeness_md
        echo ""
    fi
    # The deadlines are advice on findings; with none and an incomplete result
    # there is nothing to plan for yet.
    if [ "$INCOMPLETE" != "true" ] || [ "$TOTAL" -gt 0 ]; then
        echo "${P_VULN_NOTE_MD}"
        echo ""
    fi
    if [ "$TOTAL" -gt 0 ]; then
        echo "${P_NOTE_FP}"
        echo ""
    fi
    echo "| Critical | High | Medium | Low | Unknown | Total |"
    echo "|---:|---:|---:|---:|---:|---:|"
    echo "| ${C} | ${H} | ${M} | ${L} | ${U} | ${TOTAL} |"
    echo ""
    if [ "${UNREACHED_N:-0}" -gt 0 ]; then
        echo "${P_UNREACHED_MD}"
        echo ""
    fi
    if [ "${UNCHECKED_N:-0}" -gt 0 ]; then
        # The list names the presence-only components too (no version), so
        # their separate note is not repeated.
        echo "${P_UNCHECKED_MD}"
        echo ""
        # shellcheck disable=SC2016
        echo "$UNCHECKED_TOP" | jq -r --arg nv "$P_REASON_NO_VERSION" --arg ni "$P_REASON_NO_ID" --arg rp "$P_REASON_REPO_PURL" --arg us "$P_REASON_UNSUP" --arg cf "$P_REASON_FINGERPRINT" --arg sn "$P_REASON_SNAP" '.[] |
            "- `" + (.name | gsub("`"; "")) + "`" + (if .version != "" then " " + .version else "" end)
            + " (" + (if .reason == "no-version" then $nv elif .reason == "no-identifier" then $ni elif .reason == "repository-purl" then $rp elif .reason == "unsupported-ecosystem" then $us elif .reason == "class-fingerprint" then $cf elif .reason == "snap-distro" then $sn else .reason end) + ")"'
        if [ "$UNCHECKED_N" -gt "$UNCHECKED_LIST_MAX" ]; then echo "- ${P_UNCHECKED_MORE}"; fi
        echo ""
    elif [ "${PRESENCE_ONLY:-0}" -gt 0 ]; then
        echo "${P_PRESENCE_MD}"
        echo ""
    fi
    if [ "${UNPINNED:-0}" -eq 1 ]; then
        echo "${P_UNPINNED_MD}"
        echo ""
    fi
    if [ "$FW_SCOPE" = "true" ]; then
        echo "### ${P_FW_SCOPE_H}"
        echo ""
        echo "> ${FW_SCOPE_TEXT}"
        if [ -n "$FW_FAILED_FORMATS" ]; then echo ">"; echo "> ${P_FW_FORMATS}"; fi
        if [ -n "$FW_MISSING" ]; then echo ">"; echo "> ${P_FW_MISSING}"; fi
        echo ""
    fi
    if [ "$TOTAL" -gt 0 ]; then
        echo "| Severity | CVE | Package | Installed | Fixed | ${P_TH_DEADLINE} |"
        echo "|----------|-----|---------|-----------|-------|-----------|"
        # shellcheck disable=SC2016
        echo "$FINDINGS" | jq -r --arg cd "$P_DL_CRIT" --arg hd "$P_DL_HIGH" --arg pol "$P_DL_POLICY" '.[] |
            "| \(.severity) | \(.id) | \(.pkg) | \(.version) | \(.fixed) | \(
              if .severity=="CRITICAL" then $cd elif .severity=="HIGH" then $hd else $pol end
            ) |"'
    elif [ "$INCOMPLETE" = "true" ]; then
        echo "_$(report_completeness_no_claim)_"
        if [ "${UNCHECKED_N:-0}" -gt 0 ]; then echo ""; echo "${P_VULN_NONE_CHECKED_MD}"; fi
    elif [ "${UNCHECKED_N:-0}" -gt 0 ]; then
        echo "${P_VULN_NONE_CHECKED_MD}"
    else
        echo "${P_VULN_NONE_MD}"
    fi
    echo ""
    echo "## ${S_LIC}. ${P_H2_LIC}"
    echo ""
    if [ "$LIC_COUNT" = "N/A" ]; then
        echo "${P_LIC_NO_NOTICE_MD}"
    else
        echo "${P_MD_LIC_COUNT}"
    fi
    if [ "$LIC_COUNT" != "N/A" ]; then
        echo ""
        echo "${P_NOTE_LIC}"
    fi
    if [ "$HAS_LIC_CLASS" = "true" ]; then
        echo ""
        echo "### ${P_H3_LICCLASS}"
        echo ""
        echo "${P_LICCLASS_INTRO_MD}"
        echo ""
        echo "| Network copyleft | Strong copyleft | Weak copyleft | Permissive | Uncategorized |"
        echo "|---:|---:|---:|---:|---:|"
        echo "| ${NC} | ${SC} | ${WK} | ${PM} | ${UN} |"
        if [ "$COPYLEFT_TOTAL" -gt 0 ]; then
            echo ""
            echo "${P_COPYLEFT_DRIVERS}"
            echo ""
            echo "$COPYLEFT_TOP" | jq -r '.[] | "- `" + .label + "` (" + .class + ")"'
            if [ "$COPYLEFT_TOTAL" -gt 10 ]; then
                echo "${P_COPYLEFT_MORE_MD}"
            fi
        fi
    fi
    if [ -n "$OUTBOUND_LIC" ]; then
        echo ""
        echo "### ${P_H3_LICCONFLICT}"
        echo ""
        echo "${P_LICCONFLICT_INTRO}"
        echo ""
        echo "${P_TH_LC}"
        echo "|---|---:|---:|---:|"
        echo "| \`${OUTBOUND_LIC}\` | ${LC_INCOMPAT} | ${LC_COND} | ${LC_UNKNOWN} |"
        if [ "$LC_INCOMPAT" -gt 0 ]; then
            echo ""
            echo "${P_LICCONFLICT_DRIVERS}"
            echo ""
            echo "$LC_TOP" | jq -r '.[] | "- `" + . + "`"'
        fi
    fi
    if [ "$MAL_COUNT" -gt 0 ]; then
        echo ""
        echo "### ${P_H3_MALICIOUS}"
        echo ""
        echo "${P_MALICIOUS_INTRO}"
        echo ""
        echo "${P_MALICIOUS_LIST}"
        echo ""
        echo "$MAL_TOP" | jq -r '.[] | "- `" + .label + "` (" + .id + ")"'
        echo ""
        echo "_${MAL_SNAP}_"
    fi
    if [ "$AS_MODELS" -gt 0 ]; then
        echo ""
        echo "### ${P_H3_AI}"
        echo ""
        echo "${P_AI_SEE_MD} ${P_AI_DISC}"
        echo ""
        echo "| ${L_OK} | ${L_COND} | ${L_CAU} | ${L_REV} |"
        echo "|---:|---:|---:|---:|"
        echo "| ${AS_OK} | ${AS_COND} | ${AS_CAU} | ${AS_REV} |"
    fi
    echo ""
    echo "## ${S_NEXT}. ${P_H2_NEXT}"
    echo ""
    NEXT_N=0
    if [ "$INCOMPLETE" = "true" ]; then
        NEXT_N=$((NEXT_N + 1)); echo "${NEXT_N}. $(report_completeness_text .nextStep)"
    fi
    if [ "$INCOMPLETE" != "true" ] || [ "$TOTAL" -gt 0 ]; then
        NEXT_N=$((NEXT_N + 1)); echo "${NEXT_N}. ${P_NEXT1_PRE}**${P_NEXT1_BOLD}**${P_NEXT1_POST}"
    fi
    if [ "$BASE_IMAGE_HINT" = "true" ]; then
        NEXT_N=$((NEXT_N + 1)); echo "${NEXT_N}. ${P_NEXT_BASE}"
    elif [ "$FIX_POINTS" != "[]" ]; then
        NEXT_N=$((NEXT_N + 1)); echo "${NEXT_N}. ${P_NEXT_FIX_PRE}$(echo "$FIX_POINTS" | jq -r --arg unit "$P_NEXT_FIX_UNIT" 'map(. as $f | "`" + ($f.name | gsub("`"; "")) + "` (" + ($unit | sub("%s"; ($f.count | tostring))) + ")") | join(", ")')."
    fi
    if [ "$HAS_CONF" = "true" ]; then
        NEXT_N=$((NEXT_N + 1)); echo "${NEXT_N}. ${P_NEXT2_CONF}"
    elif [ "$COMPLETENESS_GRADE" != "unreliable" ]; then
        # An unreliable result is not handed on with the notice as if it were whole.
        NEXT_N=$((NEXT_N + 1)); echo "${NEXT_N}. ${P_NEXT2_SELF_MD}"
    fi
} > "$MD"

# --------------------------------------------------------
# HTML (page head, labels, boxes and tables from report-common.sh)
# --------------------------------------------------------
esc() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }
conf_class="lbl-attention"; [ "$CONF_RESULT" = "pass" ] && conf_class="lbl-success"; [ "$CONF_RESULT" = "fail" ] && conf_class="lbl-danger"
# Page head: the report name, then one line with the project and version, what
# was scanned, when, how many components and, for a supplier review, the input
# format.
report_bom_facts "$BOM"
RR_VERSION="$(report_version "$PROJECT" "$OUT_PREFIX")"
RR_COMP=""; [ -n "$RB_NCOMP" ] && RR_COMP="$(report_str components "$(report_num "$RB_NCOMP")")"
META_FORMAT=""; [ "$HAS_CONF" = "true" ] && META_FORMAT="${P_META_FORMAT} $(esc "$CONF_FORMAT")"
P_FINDINGS="$(report_str findings)"
P_NO_FIX="$(report_str no_fix)"
{
    cat <<HTMLHEAD
<!DOCTYPE html>
<html lang="${REPORT_LANG}"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>${P_H1} — $(esc "$PROJECT")</title>
HTMLHEAD
    report_style
    echo "</head><body>"
    report_page_head "${P_H1}" "$(esc "$PROJECT")" "$RR_VERSION" "${SUBTITLE_HTML%
}" \
        "$(esc "$(report_type_label "$SCAN_MODE")")" "$(report_time_html "$GEN_AT")" "$RR_COMP" "$META_FORMAT"

    if [ "$HAS_CONF" = "true" ]; then
        echo "<h2>${S_CONF}. ${P_H2_CONF}</h2>"
        echo "<div class=\"summary\"><span class=\"lbl ${conf_class}\">${P_CONF_RESULT_LBL} ${CONF_UP}</span></div>"
        if [ "$CONF_RESULT" = "fail" ]; then
            echo "<div class=\"banner banner-danger\"><p><b>${P_CONF_FAIL_B}</b>${P_CONF_FAIL_TXT}</p>"
            echo "<ul>"
            echo "$CONF_FAILS" | jq -r '.[] | "<li>" + (.|@html) + "</li>"'
            echo "</ul></div>"
        fi
    fi

    echo "<h2>${S_VULN}. ${P_H2_VULN}</h2>"
    # What the counts below do not cover, in one notice above them. The limit
    # of a firmware analysis comes first: it bounds everything else.
    if [ "$INCOMPLETE" = "true" ]; then
        report_completeness_html
    fi
    NOTES=""
    if [ "$FW_SCOPE" = "true" ]; then
        NOTES="${NOTES}<p><b>${P_FW_LABEL}</b> ${FW_SCOPE_TEXT_HTML}"
        if [ -n "$FW_FAILED_FORMATS" ]; then NOTES="${NOTES}<br>${P_FW_FORMATS}"; fi
        if [ -n "$FW_MISSING" ]; then NOTES="${NOTES}<br>${P_FW_MISSING}"; fi
        NOTES="${NOTES}</p>"
    fi
    if [ "${UNREACHED_N:-0}" -gt 0 ]; then
        NOTES="${NOTES}<p>${P_UNREACHED_HTML}</p>"
    fi
    if [ "${UNCHECKED_N:-0}" -gt 0 ]; then
        # shellcheck disable=SC2016
        UNCHECKED_LI=$(echo "$UNCHECKED_TOP" | jq -r --arg nv "$P_REASON_NO_VERSION" --arg ni "$P_REASON_NO_ID" --arg rp "$P_REASON_REPO_PURL" --arg us "$P_REASON_UNSUP" --arg cf "$P_REASON_FINGERPRINT" --arg sn "$P_REASON_SNAP" '.[] |
            "<li><code>" + (.name | @html) + "</code>" + (if .version != "" then " " + (.version | @html) else "" end)
            + " (" + ((if .reason == "no-version" then $nv elif .reason == "no-identifier" then $ni elif .reason == "repository-purl" then $rp elif .reason == "unsupported-ecosystem" then $us elif .reason == "class-fingerprint" then $cf elif .reason == "snap-distro" then $sn else .reason end) | @html) + ")</li>"')
        if [ "$UNCHECKED_N" -gt "$UNCHECKED_LIST_MAX" ]; then UNCHECKED_LI="${UNCHECKED_LI}
<li>$(esc "$P_UNCHECKED_MORE")</li>"; fi
        NOTES="${NOTES}<p>${P_UNCHECKED_HTML}</p><ul>
${UNCHECKED_LI}
</ul>"
    elif [ "${PRESENCE_ONLY:-0}" -gt 0 ]; then
        NOTES="${NOTES}<p>${P_PRESENCE_HTML}</p>"
    fi
    if [ "${UNPINNED:-0}" -eq 1 ]; then
        NOTES="${NOTES}<p>${P_UNPINNED_HTML}</p>"
    fi
    if [ -n "$NOTES" ]; then
        printf '<div class="banner">%s</div>\n' "$NOTES"
    fi
    if [ "$INCOMPLETE" != "true" ] || [ "$TOTAL" -gt 0 ]; then
        echo "${P_VULN_NOTE_HTML}"
    fi
    if [ "$TOTAL" -gt 0 ]; then
        echo "<p class=\"legend\">$(esc "$P_NOTE_FP")</p>"
    fi

    if [ "$TOTAL" -gt 0 ]; then
        # The severity labels sit in the head of the table they count.
        report_next_id
        echo "<div class=\"box\"><div class=\"box-head\"><span class=\"box-title\" id=\"${REPORT_BOX_ID}\">${P_FINDINGS}</span><span class=\"counter\">$(report_num "$TOTAL")</span><span class=\"end\">"
        report_sev_labels "$C" "$H" "$M" "$L" "$U"
        echo "</span></div>"
        echo "<div class=\"table-scroll\"><table aria-labelledby=\"${REPORT_BOX_ID}\"><thead><tr><th>${P_TH_SEV}</th><th>${P_TH_CVE}</th><th>${P_TH_PKG}</th><th>${P_TH_INST}</th><th>${P_TH_FIXED}</th><th>${P_TH_DEADLINE}</th></tr></thead><tbody>"
        # shellcheck disable=SC2016
        echo "$FINDINGS" | jq -r --arg cd "$P_DL_CRIT" --arg hd "$P_DL_HIGH" --arg pol "$P_DL_POLICY" --arg nofix "$P_NO_FIX" "$(report_jq_defs)"'.[] |
            "<tr><td class=\"sev\">" + (.severity|sevlbl) + "</td>" +
            "<td class=\"id\">" + (.id|strv|@html) + "</td><td class=\"grow pkgc\">" + (.purl as $u | .pkg | pkgcoordp(""; $u)) + "</td>" +
            "<td class=\"ver\">" + (.version|strv|@html) + "</td><td class=\"fix\">" + (.fixed|fixlist($nofix)) + "</td>" +
            "<td class=\"dl\">" + ((if .severity=="CRITICAL" then $cd elif .severity=="HIGH" then $hd else $pol end)|@html) + "</td></tr>"'
        echo "</tbody></table></div></div>"
    else
        echo "<div class=\"summary\">"
        report_sev_labels "$C" "$H" "$M" "$L" "$U"
        echo "</div>"
        if [ "$INCOMPLETE" = "true" ]; then
            echo "<p>$(report_completeness_no_claim | jq -Rr '@html')</p>"
            if [ "${UNCHECKED_N:-0}" -gt 0 ]; then echo "<p>${P_VULN_NONE_CHECKED_HTML}</p>"; fi
        elif [ "${UNCHECKED_N:-0}" -gt 0 ]; then
            echo "<p>${P_VULN_NONE_CHECKED_HTML}</p>"
        else
            echo "<p>${P_VULN_NONE_HTML}</p>"
        fi
    fi

    echo "<h2>${S_LIC}. ${P_H2_LIC}</h2>"
    if [ "$LIC_COUNT" = "N/A" ]; then
        echo "<p><em>${P_LIC_NO_NOTICE_HTML}</em></p>"
    else
        echo "<p>${P_LIC_HTML_PRE} <b>$(report_num "$LIC_COUNT")</b>${P_LIC_HTML_POST}</p>"
    fi
    if [ "$LIC_COUNT" != "N/A" ]; then
        echo "<p class=\"legend\">$(esc "$P_NOTE_LIC")</p>"
    fi
    if [ "$HAS_LIC_CLASS" = "true" ]; then
        echo "<h3>${P_H3_LICCLASS}</h3>"
        echo "<p>${P_LICCLASS_INTRO_A}<code>bomlens:licenseClass</code>${P_LICCLASS_INTRO_B}</p>"
        echo "<div class=\"summary\">"
        report_lbl "lbl-cat-network" "$NC" "Network copyleft"; echo
        report_lbl "lbl-cat-strong" "$SC" "Strong copyleft"; echo
        report_lbl "lbl-cat-weak" "$WK" "Weak copyleft"; echo
        report_lbl "lbl-cat-permissive" "$PM" "Permissive" "&#9675;"; echo
        report_lbl "" "$UN" "Uncategorized" "&#8211;"; echo
        echo "</div>"
        if [ "$COPYLEFT_TOTAL" -gt 0 ]; then
            echo "<div class=\"box\"><div class=\"box-head\"><p class=\"box-title\">${P_COPYLEFT_DRIVERS%:}</p><span class=\"counter\">$(report_num "$COPYLEFT_TOTAL")</span></div>"
            echo "<ul class=\"rows mono\">"
            echo "$COPYLEFT_TOP" | jq -r '.[] | "<li>" + (.label|@html) + " (" + .class + ")</li>"'
            if [ "$COPYLEFT_TOTAL" -gt 10 ]; then
                echo "<li>${P_CL_MORE_PRE}$((COPYLEFT_TOTAL - 10))${P_CL_MORE_MID}<code>bomlens:licenseClass</code>${P_CL_MORE_END}</li>"
            fi
            echo "</ul></div>"
        fi
    fi
    if [ -n "$OUTBOUND_LIC" ]; then
        # The box counts every dependency a person has to look at (incompatible,
        # conditional and unknown) and lists them, incompatible first.
        LC_TOTAL=$((LC_INCOMPAT + LC_COND + LC_UNKNOWN))
        echo "<h3>${P_H3_LICCONFLICT}</h3>"
        echo "<p>${P_LICCONFLICT_INTRO}</p>"
        if [ "$LC_TOTAL" -gt 0 ]; then
            echo "<div class=\"box lc\"><div class=\"box-head\"><p class=\"box-title\">${P_LC_BOX}</p><span class=\"counter\">$(report_num "$LC_TOTAL")</span><span class=\"end\">"
        else
            echo "<div class=\"summary\"><span class=\"box-title\">${P_LC_BOX}</span>"
        fi
        report_lbl "lbl-danger" "$LC_INCOMPAT" "$P_LC_INC"; echo
        report_lbl "lbl-attention" "$LC_COND" "$P_LC_CON"; echo
        report_lbl "" "$LC_UNKNOWN" "$P_LC_UNK"; echo
        if [ "$LC_TOTAL" -gt 0 ]; then
            echo "</span></div>"
            echo "<ul class=\"rows mono\">"
            echo "$LC_ROWS" | jq -r --arg inc "$P_LC_INC" --arg con "$P_LC_CON" --arg unk "$P_LC_UNK" '.[] | "<li>" + (.label|@html) + " <span class=\"lbl"
                + (if .v == "incompatible" then " lbl-danger" elif .v == "conditional" then " lbl-attention" else "" end)
                + "\">" + ({"incompatible":$inc,"conditional":$con,"unknown":$unk}[.v] // .v | @html) + "</span></li>"'
            if [ "$LC_TOTAL" -gt 30 ]; then
                echo "<li>$(report_str and_more "$(report_num "$((LC_TOTAL - 30))")")</li>"
            fi
            echo "</ul></div>"
        else
            echo "</div>"
        fi
    fi

    if [ "$MAL_COUNT" -gt 0 ]; then
        echo "<h3>${P_H3_MALICIOUS}</h3>"
        echo "<p>${P_MALICIOUS_INTRO}</p>"
        echo "<div class=\"box\"><div class=\"box-head\"><p class=\"box-title\">${P_MALICIOUS_LIST%:}</p><span class=\"counter\">$(report_num "$MAL_COUNT")</span><span class=\"end\">"
        report_lbl "lbl-danger" "$MAL_COUNT" "${P_H3_MALICIOUS}"; echo
        echo "</span></div>"
        echo "<ul class=\"rows mono\">"
        echo "$MAL_TOP" | jq -r '.[] | "<li>" + (.label|@html) + " (" + (.id|@html) + ")</li>"'
        echo "</ul>"
        echo "<p class=\"legend\">$(printf '%s' "$MAL_SNAP" | sed 's/&/\&amp;/g; s/</\&lt;/g')</p></div>"
    fi
    if [ "$AS_MODELS" -gt 0 ]; then
        echo "<h3>${P_H3_AI}</h3>"
        echo "<p>${P_AI_SEE_HTML} ${P_AI_DISC}</p>"
        echo "<div class=\"summary\">"
        report_lbl "lbl-success" "$AS_OK" "${L_OK}"; echo
        report_lbl "lbl-attention" "$AS_COND" "${L_COND}"; echo
        report_lbl "lbl-severe" "$AS_CAU" "${L_CAU}"; echo
        report_lbl "" "$AS_REV" "${L_REV}"; echo
        echo "</div>"
    fi

    echo "<h2>${S_NEXT}. ${P_H2_NEXT}</h2>"
    echo "<ol>"
    if [ "$INCOMPLETE" = "true" ]; then
        echo " <li>$(report_completeness_text .nextStep | jq -Rr '@html')</li>"
    fi
    if [ "$INCOMPLETE" != "true" ] || [ "$TOTAL" -gt 0 ]; then
        echo " <li>${P_NEXT1_PRE}<b>${P_NEXT1_BOLD}</b>${P_NEXT1_POST}</li>"
    fi
    if [ "$BASE_IMAGE_HINT" = "true" ]; then
        echo " <li>$(esc "$P_NEXT_BASE")</li>"
    elif [ "$FIX_POINTS" != "[]" ]; then
        echo " <li>$(esc "$P_NEXT_FIX_PRE")$(echo "$FIX_POINTS" | jq -r --arg unit "$P_NEXT_FIX_UNIT" 'map(. as $f | "<code>" + ($f.name | @html) + "</code> (" + ($unit | sub("%s"; ($f.count | tostring)) | @html) + ")") | join(", ")').</li>"
    fi
    if [ "$HAS_CONF" = "true" ]; then
        echo " <li>${P_NEXT2_CONF}</li>"
    elif [ "$COMPLETENESS_GRADE" != "unreliable" ]; then
        echo " <li>${P_NEXT2_SELF_HTML}</li>"
    fi
    echo "</ol>"
    echo "</body></html>"
} > "$HTML"

echo "[risk] generated: $MD, $HTML (conformance=${CONF_RESULT}, vulns total=${TOTAL}, crit=${C}, high=${H}, copyleft=${COPYLEFT_TOTAL} strong/network + ${WK} weak${OUTBOUND_LIC:+, license-conflict incompatible=${LC_INCOMPAT}}, malicious=${MAL_COUNT})"
