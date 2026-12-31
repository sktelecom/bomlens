#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# pipeline-step.sh — observability helpers for best-effort post-process steps.
#
# Several post-process steps (normalize, CPE/AIBOM enrichment, conformance,
# vendored-OSS suggestion) must never abort a scan — a valid SBOM is always
# emitted — which is why they used to end in `... || true`. But a bare `|| true`
# hid real failures: a broken step silently produced a slightly wrong SBOM with
# no trace. run_optional_step keeps the "never abort" guarantee while logging the
# failure and recording it on the SBOM, so the failure is observable.
#
# Sourced by docker/entrypoint.sh and, for mark_document_status specifically,
# by enrich-eol.sh / enrich-malicious.sh directly (they run as their own `bash
# script.sh` process, not sourced into entrypoint.sh's shell, so each sources
# this file itself). Unit-tested by tests/test-postprocess.sh.

# Where this file is, for the jq definitions beside it (source-project.jq).
_PIPELINE_STEP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"

# sbom_swap_in <new> <file>: replace <file> with <new>, the output of a jq
# rewrite of it, only when <new> is not empty and is valid JSON. jq 1.8 exits 0
# after writing its "<skipped: too deep>" marker as bare text where it could not
# print nested values, which is not valid JSON, so reading <new> back is what
# catches a damaged rewrite (a string value that merely equals that text is
# valid and passes). Otherwise <new> is dropped and <file> stays as it was.
# Returns 1 when it kept the file.
sbom_swap_in() {
    local new="$1" file="$2"
    if [ -s "$new" ] && jq empty "$new" >/dev/null 2>&1; then
        mv "$new" "$file"
        return 0
    fi
    rm -f "$new"
    return 1
}

# Stamp a single-valued document-level status property, replacing any existing
# entry of the same name rather than appending — so re-running the same check,
# or re-scanning an SBOM that already carries this scanner's own stamp (a
# supplier-submitted BomLens SBOM re-processed with --analyze), does not
# accumulate duplicates. Distinct from mark_pipeline_warning below, whose
# entries intentionally form a list (one failed step co-exists with another).
# A metadata that is not an object (a received document) is read as missing,
# here and in mark_pipeline_warning: the stamp is written into a new one.
mark_document_status() {
    local file="$1" name="$2" value="$3" tmp
    [ -n "$file" ] && [ -f "$file" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    tmp="${file}.docstatus.tmp"
    if jq --arg n "$name" --arg v "$value" \
        '(if (.metadata | type) == "object" then . else .metadata = {} end)
         | (.metadata.properties) = (((.metadata.properties // [])
            | map(select(.name != $n))) + [{name:$n, value:$v}])' \
        "$file" > "$tmp" 2>/dev/null; then
        sbom_swap_in "$tmp" "$file" || true
    else
        rm -f "$tmp"
    fi
}

# Remove a document-level status property (every entry of that name). The
# counterpart of mark_document_status, for a fact that describes this run and
# must not be read from an SBOM an earlier run stamped.
clear_document_status() {
    local file="$1" name="$2" tmp
    [ -n "$file" ] && [ -f "$file" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    jq -e --arg n "$name" 'any(((.metadata | objects | .properties) // [])[]?; .name? == $n)' "$file" >/dev/null 2>&1 || return 0
    tmp="${file}.docstatus.tmp"
    if jq --arg n "$name" '.metadata.properties = [(.metadata.properties // [])[] | select(.name? != $n)]' \
        "$file" > "$tmp" 2>/dev/null; then
        sbom_swap_in "$tmp" "$file" || true
    else
        rm -f "$tmp"
    fi
}

# mark_vulnerability_check <sbom> <out_prefix> [reason] [step status]: after a
# security scan that was asked for, stamp bomlens:vulnerability-check-failed on
# the SBOM when it gave no result, so the completeness verdict
# (assess-completeness.sh) of every report written afterwards says so. The
# reason is the one given (the scan could not start), else the error Trivy
# wrote into the security report (ScanError, as "Trivy: <message>", the same
# text scan-security.sh passes for its own report), else that the step failed
# (step status "failed", from run_optional_step) or wrote no report. A report
# that holds a result stamps nothing. Prints the reason it stamped.
mark_vulnerability_check() {
    local file="$1" prefix="$2" reason="${3:-}" status="${4:-}" err=""
    [ -n "$file" ] && [ -f "$file" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    if [ -z "$reason" ] && [ -f "${prefix}_security.json" ]; then
        err="$(jq -r '.ScanError.Message // empty' "${prefix}_security.json" 2>/dev/null)" || err=""
        [ -z "$err" ] || reason="Trivy: $err"
    fi
    if [ -z "$reason" ] && [ "$status" = "failed" ]; then
        reason="the security scan step failed"
    elif [ -z "$reason" ] && [ ! -f "${prefix}_security.json" ]; then
        reason="the security scan wrote no report"
    fi
    [ -n "$reason" ] || return 0
    mark_document_status "$file" "bomlens:vulnerability-check-failed" "$reason"
    printf '%s\n' "$reason"
}

# Record that a best-effort post-process step failed. Distinct from the
# bomlens:sbom-tool-degraded signal (a shallow syft *generation* fallback); this
# marks that an enrichment/normalize/conformance *step* did not complete, so a
# reader knows the SBOM is valid but that step's output may be missing.
mark_pipeline_warning() {
    local file="$1" step="$2" tmp
    [ -n "$file" ] && [ -f "$file" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    tmp="${file}.pipewarn.tmp"
    if jq --arg s "$step" \
        '(if (.metadata | type) == "object" then . else .metadata = {} end)
         | (.metadata.properties) = ((.metadata.properties // []) + [{name:"bomlens:pipeline-step-failed", value:$s}])' \
        "$file" > "$tmp" 2>/dev/null; then
        sbom_swap_in "$tmp" "$file" || true
    else
        rm -f "$tmp"
    fi
}

# Run a best-effort post-process step. On failure, log a WARN and stamp the
# SBOM ($OUTPUT_FILE, set by the caller) so the failure is observable, then
# return 0 so the run continues with a valid SBOM.
# When the run keeps a result manifest (engine-result.sh), the step's outcome
# and time span are recorded there too.
# OPTIONAL_STEP_STATUS holds the outcome of the last call (ok or failed), for
# a caller that reads more of it afterwards. OPTIONAL_STEP_DETAIL, when the
# caller sets it, is the step's detail in the manifest; each call clears it.
OPTIONAL_STEP_STATUS=""
OPTIONAL_STEP_DETAIL=""
run_optional_step() {
    local label="$1"; shift
    local _started="" _detail="${OPTIONAL_STEP_DETAIL:-}"
    OPTIONAL_STEP_DETAIL=""
    declare -F er_record >/dev/null && _started="$(er_now)"
    declare -F er_event >/dev/null && er_event step.start "$label"
    if "$@"; then
        # shellcheck disable=SC2034  # read by the script that sources this file
        OPTIONAL_STEP_STATUS=ok
        [ -n "$_started" ] && er_record "$label" ok "" "$_detail" "$_started"
        return 0
    fi
    # shellcheck disable=SC2034  # read by the script that sources this file
    OPTIONAL_STEP_STATUS=failed
    echo "[WARN] post-process step '$label' failed; continuing with a valid SBOM, but this step's output may be missing or incomplete." >&2
    mark_pipeline_warning "${OUTPUT_FILE:-}" "$label"
    [ -n "$_started" ] && er_record "$label" failed failed "$_detail" "$_started"
    return 0
}

# refresh_summary_failed_steps <sbom> <summary.result>: rewrite the failedSteps
# line of the CLI's closing-summary sidecar from the SBOM as it is now.
# validate-sbom.sh writes the sidecar during the conformance step, so a
# post-process step that fails after it (generate-notice, the security scan,
# the risk report) was missing from the list. Same reading and caps as
# validate-sbom.sh: each label once in order, at most 100 characters, 20 shown
# and the rest counted, control characters replaced. A document jq cannot read
# leaves the sidecar as it is.
refresh_summary_failed_steps() {
    local sbom="$1" summary="$2" line tmp
    [ -n "$sbom" ] && [ -f "$sbom" ] && [ -n "$summary" ] && [ -f "$summary" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    line=$(jq -r '
      ([ ((.metadata | objects | .properties) // [])[]?
         | select(type=="object" and .name=="bomlens:pipeline-step-failed")
         | .value
         | select(type=="string" and length>0)
       ] | .[0:2000]) as $raw
      | (reduce $raw[] as $v ({seen:{}, out:[]};
           if .seen[$v] then . else {seen: (.seen + {($v): true}), out: (.out + [$v])} end)).out
      | map(.[0:100]) as $steps
      | ([($steps | length) - 20, 0] | max) as $more
      | if ($steps | length) > 0
        then "failedSteps\t\($steps[0:20] | map(gsub("\\p{Cc}"; " ")) | join(", "))\(if $more > 0 then " (and \($more) more)" else "" end)"
        else empty end' "$sbom" 2>/dev/null) || return 0
    tmp="${summary}.steps.tmp"
    # In place of the old line (appended when there was none), so the other
    # lines keep their order. The line goes through the environment, not
    # awk -v, which would read backslashes in a label as escapes.
    if _RSFS_LINE="$line" awk 'BEGIN { l = ENVIRON["_RSFS_LINE"]; seen = 0 }
            /^failedSteps\t/ { if (!seen && l != "") print l; seen = 1; next }
            { print }
            END { if (!seen && l != "") print l }' "$summary" > "$tmp" 2>/dev/null; then
        cat "$tmp" > "$summary"
    fi
    rm -f "$tmp"
    return 0
}

# refresh_summary_counts <sbom> <summary.result>: rewrite the component count,
# license and purl shares and the count basis of the CLI's closing-summary
# sidecar from the SBOM that is delivered. validate-sbom.sh writes them while it
# judges the document it was given, and under --analyze that is the supplier's
# own file before conversion: an SPDX document of 853 packages came out as a
# CycloneDX one of 425 libraries and 8586 files, and the summary still said 852.
# Same rules as validate-sbom.sh for a CycloneDX document (operating-system and
# file entries are not components; the purl share leaves out data too). Anything
# that is not a readable CycloneDX document leaves the sidecar as it is.
refresh_summary_counts() {
    local sbom="$1" summary="$2" lines tmp
    [ -n "$sbom" ] && [ -f "$sbom" ] && [ -n "$summary" ] && [ -f "$summary" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    grep -q '^components	' "$summary" 2>/dev/null || return 0
    if [ ! -f "$_PIPELINE_STEP_DIR/source-project.jq" ]; then
        echo "[summary] WARN: source-project.jq is missing beside pipeline-step.sh; the closing summary keeps the counts the conformance step measured" >&2
        return 0
    fi
    # The program starts on a new line, apart from a comment on the file's last line.
    lines=$(jq -r "$(cat "$_PIPELINE_STEP_DIR/source-project.jq")"'
      if ((.bomFormat // "") != "CycloneDX") or ((.components // []) | type) != "array" then empty else
      def kind: if .type == "file" then "file"
                elif .type == "operating-system" then "osrel"
                elif ((.purl // "") | test("^pkg:(deb|rpm|apk|alpm)/")) then "os"
                else "lib" end;
      # The projects of a multi-ecosystem source tree (bomlens:source-project)
      # and their modules (the applications nested in them) are set aside as
      # validate-sbom.sh sets them aside, and what is nested in them is counted
      # instead (sp_listed, source-project.jq). The scanned image, binary or
      # firmware a scan keeps under the product root, and the root a merge
      # keeps for each input, stand for what was scanned and are not counted,
      # as the conformance count leaves them out; what is nested in them is.
      # The licence share and whether the result is empty are over what the
      # conformance check measures for them: the roots of a merge are in it,
      # the scan target is not.
      # A received SBOM in the shape of an image or firmware scan has its scanned
      # artifact left out of the count only (sp_structure_target_refs): it is
      # still in the licence share, the purl share and the basis line, as the
      # conformance check measures it.
      sp_structure_target_refs as $st
      | ([ sp_listed | .[] | select(type == "object") | select(sp_is_scan_target | not) ]) as $m
      | ([ $m[] | select(sp_is_layer_root | not) ]) as $l
      | ([ $l[] | select(sp_is_structure_target($st) | not) ]) as $c
      | ([ $c[] | select(.type != "operating-system" and .type != "file") ] | length) as $n
      | ([ $m[] | select(.type != "operating-system" and .type != "file") ]) as $s
      | ($s | length) as $t
      | ([ $s[] | select([ (.licenses // [])[] | objects
                            | (.license.id // .license.name // .expression // "")
                            | select(type == "string" and . != "" and (ascii_upcase != "NOASSERTION") and (ascii_upcase != "NONE")) ]
                          | length > 0) ] | length) as $d
      | ([ $l[] | select(.type != "operating-system" and .type != "file" and .type != "data") ]) as $p
      | ([ $l[] | kind ]) as $k
      | ([ $k[] | select(. == "os") ] | length) as $os
      | ([ $k[] | select(. == "osrel") ] | length) as $r
      | ([ $k[] | select(. == "file") ] | length) as $f
      | ("components\t\($n)",
        "licensed\t\($d)",
        "licenseTotal\t\($t)",
        "licensePercent\t\(if $t == 0 then "-" else (($d * 100 / $t) | floor | tostring) end)",
        "empty\t\($t == 0)",
        "purlPercent\t\(if ($p | length) == 0 then "-" else (([ $p[] | select(.purl != null) ] | length) * 100 / ($p | length) | floor | tostring) end)",
        (if $os + $r + $f == 0 then "basis\t"
         else "basis\t\($k | length - $os - $r - $f) libraries, \($os) OS packages\(if $r > 0 then ", \($r) operating system" else "" end), \($f) files; \($k | length) entries in all, \($k | length - $r - $f) of them identified components" end))
      end' "$sbom" 2>/dev/null) || {
        echo "[summary] WARN: could not recount the components of $(basename "$sbom"); the closing summary keeps the counts the conformance step measured" >&2
        return 0
    }
    [ -n "$lines" ] || return 0
    tmp="${summary}.counts.tmp"
    # An empty basis removes the old line (a plain list has nothing to split).
    if _RSFC_LINES="$lines" awk 'BEGIN { n = split(ENVIRON["_RSFC_LINES"], L, "\n")
                for (i = 1; i <= n; i++) { k = L[i]; sub(/\t.*/, "", k); new[k] = L[i]; order[++m] = k } }
            { k = $0; sub(/\t.*/, "", k)
              if (k in new) { if (!(k in done)) { done[k] = 1; if (new[k] !~ /\t$/) print new[k] } next }
              print }
            END { for (i = 1; i <= m; i++) { k = order[i]; if (!(k in done) && new[k] !~ /\t$/) print new[k] } }' \
            "$summary" > "$tmp" 2>/dev/null; then
        cat "$tmp" > "$summary"
    fi
    rm -f "$tmp"
    return 0
}

# Print the host's architecture and return 0 when this container is an amd64
# image run under user-mode emulation on an ARM host (uname says x86_64, but the
# kernel's /proc/cpuinfo describes ARM cores); return 1 otherwise. A core of
# architecture 8 or later is "arm64", for which a native linux/arm64 image
# exists; an older one (armv7) is "arm", which has none. Go programs such as
# syft can crash at random under this emulation, in the garbage collector.
# BOMLENS_UNAME_M and BOMLENS_CPUINFO_FILE stand in for uname and /proc/cpuinfo
# in tests.
emulated_host_arch() {
    local m arch cpuinfo="${BOMLENS_CPUINFO_FILE:-/proc/cpuinfo}"
    m="${BOMLENS_UNAME_M:-$(uname -m 2>/dev/null)}"
    case "$m" in x86_64|amd64|i?86) ;; *) return 1 ;; esac
    [ -r "$cpuinfo" ] || return 1
    grep -q '^CPU implementer' "$cpuinfo" 2>/dev/null || return 1
    arch="$(sed -n 's/^CPU architecture[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$cpuinfo" 2>/dev/null | head -1)"
    if [ -n "$arch" ] && [ "$arch" -ge 8 ] 2>/dev/null; then
        echo arm64
    else
        echo arm
    fi
    return 0
}

# Stop the run when a received SBOM is nested deeper than jq can read and
# write (see check-sbom-depth.py: jq 1.7 fails to parse it, jq 1.8 writes
# "<skipped: too deep>" in place of the deep part and exits 0, so a step that
# rewrote the document would damage it without an error). The reason, with the
# file, the depth and the limit, is printed by the checker. Needs python3;
# without it the check is skipped and the output checks below still apply.
# <file> [label]: label names the file the user gave when <file> is a copy.
reject_too_deep() {
    local file="$1" label="${2:-}" rc=0
    command -v python3 >/dev/null 2>&1 || return 0
    python3 -I "${LIBDIR:-/usr/local/lib/sbom}/check-sbom-depth.py" "$file" ${label:+"$label"} || rc=$?
    [ "$rc" -eq 1 ] || return 0
    exit 1
}
