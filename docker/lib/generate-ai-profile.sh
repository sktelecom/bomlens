#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# generate-ai-profile.sh — assemble an AI compliance profile by RE-AGGREGATING
# artifacts already produced by the pipeline (no new scan is run). One
# governance-facing page for an AI SBOM that ties together what today lives in
# separate reports: the G7 minimum-element status (headline + per cluster), the
# regulatory crosswalk, the licenses flagged for human review, and the elements a
# person still has to fill in.
#
# Usage: generate-ai-profile.sh <out_prefix> <project_name>
#   reads  <out_prefix>_conformance.json   (validate-sbom.sh; must carry G7 checks)
#          <out_prefix>_bom.json            (the finished CycloneDX SBOM)
#   writes <out_prefix>_ai-profile.json  and  _ai-profile.md
#
# AI-only and best-effort: if the conformance report carries no G7 checks (i.e.
# this is not an AI SBOM), it exits 0 without writing anything. It never runs a
# scan and never aborts the pipeline. It makes no compliance determination — it
# re-groups findings the pipeline already produced.
set -e

OUT_PREFIX="$1"
PROJECT="${2:-project}"
if [ -z "$OUT_PREFIX" ]; then
    echo "[ai-profile] out_prefix required (usage: generate-ai-profile.sh <out_prefix> <project_name>)" >&2
    exit 1
fi

CONF="${OUT_PREFIX}_conformance.json"
BOM="${OUT_PREFIX}_bom.json"
JSON="${OUT_PREFIX}_ai-profile.json"
MD="${OUT_PREFIX}_ai-profile.md"
GEN_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
CAP=100   # cap license-review rows shown in the MD/HTML (JSON keeps them all)

# Gate: need a conformance report that actually carries G7 checks. Anything else
# (a plain dependency SBOM, or no conformance report) is not an AI SBOM.
if [ ! -f "$CONF" ] || ! jq -e '[.checks[]? | select(.id|startswith("g7-"))] | length > 0' "$CONF" >/dev/null 2>&1; then
    echo "[ai-profile] no G7 conformance checks found; skipping (not an AI SBOM)."
    exit 0
fi

# --------------------------------------------------------
# G7 status: headline counts, per-cluster rollup, review list — all from the
# conformance checks. present = pass; gap = advisory warn with an automated
# source; review = elements with no automated source (source "na").
# --------------------------------------------------------
G7=$(jq -c '
  [ .checks[]? | select(.id|startswith("g7-")) ] as $g
  | { total:   ($g|length),
      auto:    ($g | map(select((.source//"")!="na" and ((.naKind//"")!="not-applicable"))) | length),
      present: ($g | map(select(.status=="pass")) | length),
      gap:     ($g | map(select(.status=="warn" and ((.source//"")!="na") and ((.naKind//"")!="not-applicable"))) | length),
      review:  ($g | map(select((.source//"")=="na" and ((.naKind//"")!="not-applicable"))) | length),
      notApplicable: ($g | map(select((.naKind//"")=="not-applicable")) | length),
      clusters: ( $g | group_by(.cluster) | map({
                    cluster: (.[0].cluster // "other"),
                    total:   length,
                    present: (map(select(.status=="pass"))|length),
                    gap:     (map(select(.status=="warn" and ((.source//"")!="na") and ((.naKind//"")!="not-applicable")))|length),
                    review:  (map(select((.source//"")=="na" and ((.naKind//"")!="not-applicable")))|length),
                    notApplicable: (map(select((.naKind//"")=="not-applicable"))|length) }) ),
      reviewItems: ( $g | map(select((.source//"")=="na" and ((.naKind//"")!="not-applicable"))) | map({id, label, cluster}) ),
      # Advisory elements that ARE automatable but absent — the closable set. The
      # conformance report carries the CycloneDX fragment for each; here we keep
      # the roll-up plus the reference link so the two artifacts do not duplicate.
      gapItems: ( $g | map(select(.status=="warn" and ((.source//"")!="na")))
                     | map({id, label, cluster, docUrl: (.guidance.docUrl // "")}) )
    }' "$CONF")

XW=$(jq -c '.regulatoryCrosswalk // {frameworks:[],disclaimer:""}' "$CONF")
CONF_RESULT=$(jq -r '.result // "N/A"' "$CONF")

# The components as the NOTICE reads them (sp_listed, source-project.jq), the same
# way generate-notice.sh loads it.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$SCRIPT_DIR/source-project.jq" ]; then
    SP_DEF="$(cat "$SCRIPT_DIR/source-project.jq")
"
else
    echo "[ai-profile] WARN: source-project.jq is missing beside generate-ai-profile.sh; what is nested in a project of the scanned tree is not listed" >&2
    SP_DEF='def sp_listed: [ (.components | arrays | .[]) | objects ]; def sp_every_with_root: ([.metadata | objects | .component | objects] + [.components[]? | objects]) as $r | ($r[], ($r[] | (.components | arrays | .[] | objects) | recurse(.components | arrays | .[] | objects)));'
fi
# The license normalizer the NOTICE applies before classifying (spdx-normalize.jq).
NORMALIZE_DEF=""
if [ -f "$SCRIPT_DIR/spdx-normalize.jq" ]; then
    NORMALIZE_DEF="$(cat "$SCRIPT_DIR/spdx-normalize.jq")
"
else
    echo "[ai-profile] WARN: spdx-normalize.jq is missing beside generate-ai-profile.sh; license names are classified as written" >&2
    NORMALIZE_DEF='def normalize($s): $s;'
fi
# The restrictive-license classifier the NOTICE uses (license_flag), for the
# scanned dataset of a DATASET scan, which normalize-sbom.sh never stamps.
LICENSE_FLAGS_DEF=""
if [ -f "$SCRIPT_DIR/license-flags.jq" ]; then
    LICENSE_FLAGS_DEF="$(cat "$SCRIPT_DIR/license-flags.jq")
"
else
    echo "[ai-profile] WARN: license-flags.jq is missing beside generate-ai-profile.sh; the scanned dataset of a DATASET scan is not classified" >&2
    LICENSE_FLAGS_DEF='def license_flag($s): "";'
fi
# First-party components, as the NOTICE leaves them out of its license review.
FIRST_PARTY_DEF='def first_party: any(.properties[]?; (.name == "bomlens:origin" and .value == "first-party") or .name == "bomlens:ai:usage") or (any(.properties[]?; .name == "bomlens:source-project" and .value == "true") and (($ENV.MODE // "") | . == "" or . == "SOURCE" or . == "POSTPROCESS")) or (((.type // "") | IN("container", "firmware", "file", "device", "platform")) and any(.properties[]?; .name == "bomlens:scan-target" and .value == "true") and (($ENV.MODE // "") | IN("IMAGE", "BINARY", "FIRMWARE", "MERGE")));'

# --------------------------------------------------------
# License review flags from the finished SBOM. normalize-sbom.sh tags components
# whose declared license is an AI behavioral-use, non-commercial,
# no-derivatives or proprietary license with a
# bomlens:licenseReview property (same classifier as the NOTICE's review section).
# --------------------------------------------------------
LIC='{"total":0,"behavioral":0,"nonCommercial":0,"noDerivatives":0,"proprietary":0,"items":[]}'
if [ -f "$BOM" ]; then
    # The components as the NOTICE reads them (sp_listed, source-project.jq):
    # what is nested in a scanned project, a layer root or a scan target is listed,
    # and first-party components stay out, as in the NOTICE's license review.
    LIC=$(jq -c "$SP_DEF$FIRST_PARTY_DEF$NORMALIZE_DEF$LICENSE_FLAGS_DEF"'
      # A malformed property list (a string entry, a non-array value) is dropped
      # up front, so sp_listed and first_party do not fail on it and the other
      # components still count.
      def clean: if type == "object"
        then (if has("properties") then .properties |= (if type == "array" then map(select(type == "object")) else [] end) else . end)
             | (if (.components | type) == "array" then .components |= map(clean) else . end)
        else . end;
      # The scanned dataset of a DATASET scan (collected_root, as in the NOTICE):
      # classified by its license strings, since it carries no review property.
      def collected_root:
        [ .metadata | objects | .component | objects ]
        | map(select((.type // "") == "data"
                     and ((.properties | arrays | any(.[]; type == "object" and .name == "bomlens:dataset:collectedBy")))));
      def lic_names: [ (.licenses | arrays | .[] | objects) | ((.license | objects | (.id // .name)) // .expression) ]
                     | map(select(type == "string" and . != ""));
      (if (.components | type) == "array" then .components |= map(clean) else . end)
      | [ ( collected_root[]
            | (lic_names | map(normalize(.) | license_flag(.)) | map(select(. != "")) | .[0]) as $flag
            | select($flag != null) | [., $flag] ),
          ( sp_listed[]? | select(first_party | not)
            | (.properties | arrays | .[] | objects | select(.name=="bomlens:licenseReview") | .value) as $flag
            | select($flag != null) | [., $flag] ) ]
      | map(.[0] as $c | .[1] as $flag
            | { name: ($c.name // "(unnamed)"),
                version: ($c.version // ""),
                license: ($c | lic_names | (.[0] // "")),
                flag: $flag } )
      | { total: length,
          behavioral:    (map(select(.flag=="behavioral-use"))|length),
          nonCommercial: (map(select(.flag=="non-commercial"))|length),
          noDerivatives: (map(select(.flag=="no-derivatives"))|length),
          proprietary:   (map(select(.flag=="proprietary"))|length),
          items: . }' "$BOM" 2>/dev/null || echo '{"total":0,"behavioral":0,"nonCommercial":0,"noDerivatives":0,"proprietary":0,"items":[]}')
fi

# --------------------------------------------------------
# Model risk assessment from the finished SBOM. assess-ai-risk.sh stamps every
# model component with bomlens:assessment:* verdicts; here they are joined back
# to the license-terms registry (ai-risk-knowledge.json) for the human-readable
# summaries, condition labels and source links. Re-aggregation only — and the
# registry's disclaimer (guidance, not legal advice) rides along so every
# rendering of the verdicts can print it.
# --------------------------------------------------------
KBJ="$(dirname "$0")/ai-risk-knowledge.json"
ASSESS='{"disclaimer":"","disclaimer_ko":"","counts":{"ok":0,"conditional":0,"caution":0,"review":0},"models":[]}'
if [ -f "$BOM" ] && [ -f "$KBJ" ]; then
    ASSESS=$(jq -c --slurpfile kb "$KBJ" "$SP_DEF"'
      ($kb[0]) as $K
      # Models nested inside other components, at any depth, were assessed by
      # assess-ai-risk.sh too; they are listed once by bom-ref, the document'"'"'s
      # own component first (sp_every_with_root, source-project.jq), as the
      # web UI lists them.
      | def objs: if type == "array" then map(select(type == "object")) else [] end;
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
      def candidates: sp_every_with_root | view;
      [ candidates
          | select(.type == "machine-learning-model")
          | (.properties // []) as $p
          | ($p | map(select(.name == "bomlens:assessment:overall")) | (.[0].value // null)) as $ov
          | select($ov == "ok" or $ov == "conditional" or $ov == "caution" or $ov == "review")
          | { name: (.name // "(unnamed)"),
              version: (.version // ""),
              license: ([ (.licenses | arrays | .[] | objects) | ((.license | objects | (.id // .name)) // .expression) ]
                         | map(select(. != null and . != "")) | (.[0] // "")),
              axes: { license:  ($p | map(select(.name == "bomlens:assessment:license"))  | (.[0].value // "")),
                      security: ($p | map(select(.name == "bomlens:assessment:security")) | (.[0].value // "")),
                      datasets: ($p | map(select(.name == "bomlens:assessment:datasets")) | (.[0].value // "")) },
              overall: $ov,
              keys: (($p | map(select(.name == "bomlens:assessment:license:keys")) | (.[0].value // ""))
                      | split(",") | map(select(. != ""))),
              usageContext: ($p | map(select(.name == "bomlens:assessment:usageContext")) | (.[0].value // "")),
              reasons: (($p | map(select(.name == "bomlens:assessment:reasons")) | (.[0].value // ""))
                      | split("; ") | map(select(. != ""))) }
          | . + { terms: [ .keys[] as $k | ($K.licenseTerms[] | select(.key == $k)) ] }
          # With a usage scenario, only the conditions that bind it are listed;
          # the verdict was computed the same way, so the two stay consistent.
          | .usageContext as $uc
          | . + { summary:    ([ .terms[].summary ]    | join(" ")),
                  summary_ko: ([ .terms[].summary_ko ] | join(" ")),
                  conditions: ([ .terms[].conditions[]?
                                 | select($uc == "" or ((.appliesTo // []) | index($uc)))
                                 | .id ] | unique
                               | map({ id: ., label: ($K.conditionLabels[.].en // .),
                                       label_ko: ($K.conditionLabels[.].ko // .) })),
                  sourceUrls: ([ .terms[].sourceUrl ] | unique) }
          | del(.terms)
        ] as $models
      | { usageContext: ([ $models[].usageContext ] | map(select(. != "")) | (.[0] // "")),
          disclaimer: $K.disclaimer.en, disclaimer_ko: $K.disclaimer.ko,
          counts: { ok:          ($models | map(select(.overall == "ok"))          | length),
                    conditional: ($models | map(select(.overall == "conditional")) | length),
                    caution:     ($models | map(select(.overall == "caution"))     | length),
                    review:      ($models | map(select(.overall == "review"))      | length) },
          models: $models }' "$BOM" 2>/dev/null) \
        || { echo "[ai-profile] WARN: could not read the model assessments from the SBOM; the risk assessment section is left empty." >&2
             ASSESS='{"disclaimer":"","disclaimer_ko":"","counts":{"ok":0,"conditional":0,"caution":0,"review":0},"models":[]}'; }
fi

# --------------------------------------------------------
# JSON profile
# --------------------------------------------------------
jq -n --arg project "$PROJECT" --arg ts "$GEN_AT" --arg confResult "$CONF_RESULT" \
   --argjson g7 "$G7" --argjson xwalk "$XW" --argjson lic "$LIC" --argjson assess "$ASSESS" '
{ project: $project, generatedAt: $ts, conformanceResult: $confResult,
  g7: $g7, regulatoryCrosswalk: $xwalk, licenseReview: $lic, riskAssessment: $assess }' > "$JSON"

# --------------------------------------------------------
# Localization (REPORT_LANG=ko). The JSON above stays English (a contract). Only
# the Markdown/HTML below are localized. English (default) renders the exact
# inline literals it always did (every render var = the English data, every
# chrome var = its English literal), so its output is byte-identical. Korean
# swaps chrome strings from docker/lib/i18n/report-strings.ko.json, element
# labels + cluster names from g7-registry.json (label_ko / name_ko), and the
# license-flag labels.
# --------------------------------------------------------
REPORT_LANG="${REPORT_LANG:-en}"; [ "$REPORT_LANG" = "ko" ] || REPORT_LANG="en"
KO_CAT="$(dirname "$0")/i18n/report-strings.ko.json"
if [ "$REPORT_LANG" = "ko" ] && [ ! -f "$KO_CAT" ]; then
    echo "[ai-profile] WARN: ko report catalog not found ($KO_CAT); using English." >&2
    REPORT_LANG="en"
fi
kstr() { jq -r --arg k "$1" '.[$k] // $k' "$KO_CAT"; }
# shellcheck disable=SC2059  # the format is a trusted catalog template, not user input
tfmt() { local f; f="$(kstr "$1")"; shift; printf -- "$f" "$@"; }
# HTML-escape helper (defined here so the chrome block below can build the meta line).
esc() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }

G7R="$G7"        # render copy of the G7 rollup (cluster names + item labels)
FLAG_B="Behavioral-use restriction"
FLAG_N="Non-commercial"
FLAG_D="No derivatives"
FLAG_P="Proprietary or commercial"
if [ "$REPORT_LANG" = "ko" ]; then
    FLAG_B=$(kstr aiprofile.flag_behavioral); FLAG_N=$(kstr aiprofile.flag_noncommercial)
    FLAG_D=$(kstr aiprofile.flag_noderivatives); FLAG_P=$(kstr aiprofile.flag_proprietary)
    REG="${G7_REGISTRY:-$(dirname "$0")/g7-registry.json}"
    # Localize element labels (by id) and cluster display names (by cluster id).
    G7R=$(printf '%s' "$G7" | jq -c --slurpfile reg "$REG" '
      ([ $reg[0].clusters[].elements[] | {(.id): .label_ko} ] | add) as $RK
      | ([ $reg[0].clusters[] | {(.id): .name_ko} ] | add) as $CK
      | .clusters   |= map(.cluster = ($CK[.cluster] // .cluster))
      | .reviewItems |= map(.label = ($RK[.id] // .label) | .cluster = ($CK[.cluster] // .cluster))
      | .gapItems    |= map(.label = ($RK[.id] // .label) | .cluster = ($CK[.cluster] // .cluster))') || G7R="$G7"
fi

# Human-readable label for a license-review flag.
flag_label() {
    case "$1" in
        behavioral-use) echo "$FLAG_B" ;;
        non-commercial) echo "$FLAG_N" ;;
        no-derivatives) echo "$FLAG_D" ;;
        proprietary)    echo "$FLAG_P" ;;
        *)              echo "$1" ;;
    esac
}

# Headline counts (shared by the summary sentences, the pills and the section
# guards below).
A=$(echo "$G7" | jq -r '.auto'); P=$(echo "$G7" | jq -r '.present')
Gp=$(echo "$G7" | jq -r '.gap'); Rv=$(echo "$G7" | jq -r '.review')
LT=$(echo "$LIC" | jq -r '.total'); LB=$(echo "$LIC" | jq -r '.behavioral'); LN=$(echo "$LIC" | jq -r '.nonCommercial')
LD=$(echo "$LIC" | jq -r '.noDerivatives // 0'); LPR=$(echo "$LIC" | jq -r '.proprietary // 0')
CONF_UP=$(echo "$CONF_RESULT" | tr '[:lower:]' '[:upper:]')
AT=$(echo "$ASSESS" | jq -r '.models | length')
AOK=$(echo "$ASSESS" | jq -r '.counts.ok'); ACOND=$(echo "$ASSESS" | jq -r '.counts.conditional')
ACAU=$(echo "$ASSESS" | jq -r '.counts.caution'); AREV=$(echo "$ASSESS" | jq -r '.counts.review')

# Chrome strings: English literals by default (byte-identical), catalog for ko.
if [ "$REPORT_LANG" = "ko" ]; then
    P_MD_TITLE=$(tfmt aiprofile.md_title "$PROJECT")
    P_MD_GEN=$(tfmt aiprofile.md_generated "$GEN_AT")
    P_MD_INTRO=$(kstr aiprofile.md_intro)
    P_H2_SUMMARY=$(kstr aiprofile.h2_summary)
    P_SUM_G7=$(tfmt aiprofile.sum_g7 "$P" "$A" "$Gp" "$Rv")
    P_SUM_LIC=$(tfmt aiprofile.sum_lic "$LT" "$LB" "$LN" "$LD" "$LPR")
    P_SUM_BASE=$(tfmt aiprofile.sum_base "$CONF_UP")
    P_H2_LIC=$(kstr aiprofile.h2_lic)
    P_TH_COMP=$(kstr aiprofile.th_component); P_TH_VER=$(kstr aiprofile.th_version)
    P_TH_LIC=$(kstr aiprofile.th_license); P_TH_FLAG=$(kstr aiprofile.th_flag)
    P_LIC_NONE=$(kstr aiprofile.lic_none)
    P_H2_CLUSTERS=$(kstr aiprofile.h2_clusters)
    P_TH_CLUSTER=$(kstr aiprofile.th_cluster); P_TH_PRESENT=$(kstr aiprofile.th_present)
    P_TH_GAP=$(kstr aiprofile.th_gap); P_TH_REVIEW=$(kstr aiprofile.th_review); P_TH_TOTAL=$(kstr aiprofile.th_total)
    P_H2_XWALK=$(kstr aiprofile.h2_crosswalk)
    P_TH_FRAMEWORK=$(kstr aiprofile.th_framework); P_TH_MAPPED=$(kstr aiprofile.th_mapped)
    P_XWALK_FULL=$(tfmt aiprofile.crosswalk_full "$OUT_PREFIX")
    P_H2_CLOSE=$(kstr aiprofile.h2_close); P_CLOSE_INTRO=$(tfmt aiprofile.close_intro "$OUT_PREFIX")
    P_H2_REVIEW=$(kstr aiprofile.h2_review); P_REVIEW_INTRO=$(kstr aiprofile.review_intro)
    P_H2_ASSESS=$(kstr aiprofile.h2_assessment)
    P_SUM_ASSESS=$(tfmt aiprofile.sum_assess "$AOK" "$ACOND" "$ACAU" "$AREV")
    P_ASSESS_DISC=$(echo "$ASSESS" | jq -r '.disclaimer_ko // .disclaimer')
    AUC=$(echo "$ASSESS" | jq -r '.usageContext // ""')
    P_ASSESS_USAGE=""
    if [ -n "$AUC" ]; then
        P_ASSESS_USAGE=$(tfmt aiprofile.assess_usage "$(kstr "aiprofile.usage_${AUC}")")
    fi
    P_TH_LICV=$(kstr aiprofile.th_lic_verdict); P_TH_SEC=$(kstr aiprofile.th_security)
    P_TH_DS=$(kstr aiprofile.th_datasets); P_TH_OVERALL=$(kstr aiprofile.th_overall)
    P_ASSESS_COND=$(kstr aiprofile.assess_conditions); P_ASSESS_SRC=$(kstr aiprofile.assess_source)
    L_OK=$(kstr aiprofile.v_ok); L_COND=$(kstr aiprofile.v_conditional)
    L_CAU=$(kstr aiprofile.v_caution); L_REV=$(kstr aiprofile.v_review)
else
    P_MD_TITLE="AI compliance profile — ${PROJECT}"
    P_MD_GEN="- Generated: ${GEN_AT}"
    P_MD_INTRO="- This profile re-aggregates the conformance and SBOM artifacts already produced."
    P_H2_SUMMARY="Summary"
    P_SUM_G7="- G7 minimum elements: **${P} / ${A} present** (of the automatically checkable), ${Gp} gap, ${Rv} need human review."
    P_SUM_LIC="- Licenses flagged for review: **${LT}** (${LB} behavioral-use, ${LN} non-commercial, ${LD} no-derivatives, ${LPR} proprietary)."
    P_SUM_BASE="- Base conformance result: **${CONF_UP}** (the overall pass/fail comes from the required format checks, not from G7)."
    P_H2_LIC="Licenses flagged for review"
    P_TH_COMP="Component"; P_TH_VER="Version"; P_TH_LIC="License"; P_TH_FLAG="Flag"
    P_LIC_NONE="_No components carry an AI behavioral-use, non-commercial, no-derivatives or proprietary license flag._"
    P_H2_CLUSTERS="G7 minimum elements by cluster"
    P_TH_CLUSTER="Cluster"; P_TH_PRESENT="Present"; P_TH_GAP="Gap"; P_TH_REVIEW="Review"; P_TH_TOTAL="Total"
    P_H2_XWALK="Regulatory crosswalk"
    P_TH_FRAMEWORK="Framework"; P_TH_MAPPED="Mapped"
    P_XWALK_FULL="The full element-by-element mapping is in the conformance check report (\`${OUT_PREFIX}_conformance.*\`)."
    P_H2_CLOSE="How to close the gaps"
    P_CLOSE_INTRO="These G7 elements have an automated source but are absent from the SBOM. The conformance check report (\`${OUT_PREFIX}_conformance.md\`) carries the CycloneDX fragment that would satisfy each one."
    P_H2_REVIEW="Elements a person still has to fill in"
    P_REVIEW_INTRO="These G7 elements have no automated source; they are surfaced for human review, not guessed."
    P_H2_ASSESS="Model risk assessment"
    P_SUM_ASSESS="- Model risk assessment: no restriction signals ${AOK}, conditional use ${ACOND}, caution ${ACAU}, needs review ${AREV}."
    P_ASSESS_DISC=$(echo "$ASSESS" | jq -r '.disclaimer')
    AUC=$(echo "$ASSESS" | jq -r '.usageContext // ""')
    P_ASSESS_USAGE=""
    [ -n "$AUC" ] && P_ASSESS_USAGE="Assessed for the ${AUC} usage scenario; conditions that do not bind it are omitted."
    P_TH_LICV="License verdict"; P_TH_SEC="File security"; P_TH_DS="Datasets"; P_TH_OVERALL="Overall"
    P_ASSESS_COND="conditions"; P_ASSESS_SRC="source"
    # Descriptive labels matching the web UI (gradeOk = "No restriction
    # signals"), so an English reader never sees a bare "ok" that reads as
    # "approved/safe" — the exact misread the disclaimer guards against.
    L_OK="No restriction signals"; L_COND="Conditional use"; L_CAU="Caution"; L_REV="Needs review"
fi

# --------------------------------------------------------
# Markdown
# --------------------------------------------------------
{
    echo "# ${P_MD_TITLE}"
    echo ""
    echo "${P_MD_GEN}"
    echo "${P_MD_INTRO}"
    echo ""

    echo "## ${P_H2_SUMMARY}"
    echo ""
    echo "${P_SUM_G7}"
    echo "${P_SUM_LIC}"
    echo "${P_SUM_BASE}"
    [ "$AT" -gt 0 ] && echo "${P_SUM_ASSESS}"
    echo ""

    # Model risk assessment: one verdict row per model, then the terms behind
    # every non-ok verdict. Axes that no pipeline stage evaluated render "—",
    # never a guessed verdict, and the registry disclaimer opens the section.
    if [ "$AT" -gt 0 ]; then
        echo "## ${P_H2_ASSESS}"
        echo ""
        echo "_${P_ASSESS_DISC}_"
        echo ""
        if [ -n "$P_ASSESS_USAGE" ]; then
            echo "${P_ASSESS_USAGE}"
            echo ""
        fi
        echo "| ${P_TH_COMP} | ${P_TH_VER} | ${P_TH_LIC} | ${P_TH_LICV} | ${P_TH_SEC} | ${P_TH_DS} | ${P_TH_OVERALL} |"
        echo "|-----------|---------|---------|------|------|------|------|"
        echo "$ASSESS" | jq -r --arg lok "$L_OK" --arg lcond "$L_COND" --arg lcau "$L_CAU" --arg lrev "$L_REV" '
            def vl($v): if $v == "ok" then $lok elif $v == "conditional" then $lcond
                        elif $v == "caution" then $lcau elif $v == "review" then $lrev
                        elif $v == "" then "—" else $v end;
            .models[] |
            "| \(.name|gsub("[|\n]";" ")) | \(.version|gsub("[|\n]";" ")) | \(.license|gsub("[|\n]";" ")) | \(vl(.axes.license)) | \(vl(.axes.security)) | \(vl(.axes.datasets)) | \(vl(.overall)) |"'
        echo ""
        echo "$ASSESS" | jq -r --arg lang "$REPORT_LANG" --arg condlbl "$P_ASSESS_COND" --arg srclbl "$P_ASSESS_SRC" '
            # Collapse newlines/pipes the same way the table cells do: $body
            # embeds a component-supplied license string from an untrusted SBOM,
            # so leaving newlines in would let it inject markdown structure
            # (headings, list items, links) into this report.
            def flat: gsub("[|\n]"; " ");
            .models[] | select(.overall != "ok")
            | (if $lang == "ko" and ((.summary_ko // "") != "") then .summary_ko
               elif (.summary // "") != "" then .summary
               else (.reasons | join("; ")) end | flat) as $body
            | ((if $lang == "ko" then [ .conditions[]?.label_ko ] else [ .conditions[]?.label ] end)
               | join("; ") | flat) as $conds
            | "- **\(.name|flat)** — \($body)"
              + (if $conds != "" then " (\($condlbl): \($conds))" else "" end)
              + (if (.sourceUrls | length) > 0 then " — \($srclbl): \([ .sourceUrls[] | flat ] | join(", "))" else "" end)'
        echo ""
    fi

    echo "## ${P_H2_LIC}"
    echo ""
    if [ "$LT" -gt 0 ]; then
        echo "| ${P_TH_COMP} | ${P_TH_VER} | ${P_TH_LIC} | ${P_TH_FLAG} |"
        echo "|-----------|---------|---------|------|"
        echo "$LIC" | jq -r --argjson cap "$CAP" --arg fb "$FLAG_B" --arg fn "$FLAG_N" --arg fd "$FLAG_D" --arg fp "$FLAG_P" '.items[0:$cap][] |
            "| \(.name|gsub("[|\n]";" ")) | \(.version|gsub("[|\n]";" ")) | \(.license|gsub("[|\n]";" ")) | \(
              if .flag=="behavioral-use" then $fb
              elif .flag=="non-commercial" then $fn
              elif .flag=="no-derivatives" then $fd
              elif .flag=="proprietary" then $fp else .flag end) |"'
        if [ "$LT" -gt "$CAP" ]; then
            echo ""
            if [ "$REPORT_LANG" = "ko" ]; then tfmt aiprofile.lic_more_md "$((LT - CAP))"; echo ""; else echo "_… and $((LT - CAP)) more (see the JSON profile)._"; fi
        fi
    else
        echo "${P_LIC_NONE}"
    fi
    echo ""

    echo "## ${P_H2_CLUSTERS}"
    echo ""
    echo "| ${P_TH_CLUSTER} | ${P_TH_PRESENT} | ${P_TH_GAP} | ${P_TH_REVIEW} | ${P_TH_TOTAL} |"
    echo "|---------|--------:|----:|-------:|------:|"
    echo "$G7R" | jq -r '.clusters[] | "| \(.cluster) | \(.present) | \(.gap) | \(.review) | \(.total) |"'
    echo ""

    if [ "$(echo "$XW" | jq -r '.frameworks | length')" -gt 0 ]; then
        echo "## ${P_H2_XWALK}"
        echo ""
        echo "$XW" | jq -r '.disclaimer'
        echo ""
        echo "| ${P_TH_FRAMEWORK} | ${P_TH_PRESENT} | ${P_TH_GAP} | ${P_TH_REVIEW} | ${P_TH_MAPPED} |"
        echo "|-----------|--------:|----:|-------:|-------:|"
        echo "$XW" | jq -r '.frameworks[] | "| \(.title|gsub("[|\n]";" ")) | \(.present) | \(.gap) | \(.review) | \(.total) |"'
        echo ""
        echo "${P_XWALK_FULL}"
        echo ""
    fi

    if [ "$Gp" -gt 0 ]; then
        echo "## ${P_H2_CLOSE}"
        echo ""
        echo "${P_CLOSE_INTRO}"
        echo ""
        echo "$G7R" | jq -r '.gapItems[] | "- \(.label) (\(.cluster))" + (if (.docUrl // "") != "" then " — \(.docUrl)" else "" end)'
        echo ""
    fi

    if [ "$Rv" -gt 0 ]; then
        echo "## ${P_H2_REVIEW}"
        echo ""
        echo "${P_REVIEW_INTRO}"
        echo ""
        echo "$G7R" | jq -r '.reviewItems[] | "- \(.label) (\(.cluster))"'
        echo ""
    fi
} > "$MD"

# --------------------------------------------------------
# No HTML here any more. The conformance report renders the same rollup — per-
# cluster coverage and the licenses flagged for review — above its per-check
# tables, so a second page repeated it one file away. The JSON stays (the web UI
# and CI read it) and so does the Markdown digest.
# --------------------------------------------------------

echo "[ai-profile] generated: $JSON, $MD (G7 present=${P}/${A}, license flags=${LT}, models assessed=${AT})"
