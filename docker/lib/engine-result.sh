#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# engine-result.sh - the run's result manifest (bomlens-result.json).
#
# A program that runs this image as its scan engine needs to know, without
# reading the human log, which steps ran, which were turned off or could not
# run, which failed, and where each output is. entrypoint.sh records every step
# here as it goes (er_record, also called by run_optional_step) and writes the
# manifest from an EXIT trap, so a run that stops early still leaves one. The
# format is the engine contract in docs/reference/engine-contract.md, checked
# against schemas/engine-result-1.json by tests/test-engine-contract.sh.
#
# Recording rule: a step that applies to this mode is always recorded, as ok,
# degraded, failed, skipped (it could not run: no input, tool not installed) or
# disabled (a setting turned it off). A step that does not apply to the mode at
# all (CPE enrichment of an AI model) is not recorded.

# owner_handback_wanted (er_finish's chown), for entrypoint.sh too.
# shellcheck source=docker/lib/owner-handback.sh
. "$(dirname "${BASH_SOURCE[0]}")/owner-handback.sh"
ENGINE_CONTRACT_VERSION="1.7.0"
# The decisions file of the source match or of a review, set by entrypoint.sh
# or match-review.sh for this run only: a value from the environment is never
# taken.
ER_MATCH_DECISIONS=""
ENGINE_RESULT_NAME="bomlens-result.json"

# Every step entrypoint.sh records after generation (run_optional_step,
# er_record, er_phase). Such a step records its own outcome, so its label in the
# SBOM's bomlens:pipeline-step-failed never says generation came out short,
# even when this run did not run it: an SBOM an earlier run left (a reused
# stage 1) carries that run's post-process labels. tests/test-engine-contract.sh
# checks this list against entrypoint.sh.
ER_POSTPROCESS_STEPS="assess-ai-risk cocoapods cocoapods-licenses component-versions conformance
declared-components declared-links declared-service declared-sources deep-cve deep-license
delivered-files describe-input docmeta
enrich-aibom enrich-cpe enrich-distro-supplier enrich-eol enrich-github-cpe
enrich-interpreter-cpe enrich-malicious enrich-maven-cpe enrich-os-context
enrich-staleness generate-notice generate-risk-report java-fingerprint go-vulndb license-registry
match-cpe model-security normalize os-licenses reachability resolve-models resolve-purl scan-security sign
source-file-tree source-snapshot stamp-metadata suggest-vendored upstream-purl
vendored vendored-subprojects vendored-upstream verify-weights"

# jq filter: whether a pipeline-step-failed label is a post-process step's ($pp
# is ER_POSTPROCESS_STEPS).
ER_JQ_POSTPROCESS='def er_postprocess: . as $l | ($pp | split("\\s+"; null) | index($l)) != null;'

er_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# The record of the settings files the caller mounted into stage 1
# (build-prep.sh, or the engine runner for a stage 1 that never started):
# bomlens-stage1-config.json in the output folder. caller_config_read reads it
# into ER_CALLER_CONFIG for the manifest's caller_config, keeping only the
# fields and values the contract names, and removes the file. Read only for a
# stage 1 this run was told about (BOMLENS_STAGE1_EXIT) and that was not
# reused; otherwise the file is not this run's and is removed unread.
ER_CALLER_CONFIG_NAME="bomlens-stage1-config.json"
ER_CALLER_CONFIG=""
# caller_config_read [file this-run]: a SOURCE run passes the record its own
# cdxgen sibling wrote, which is this run's whatever the variables say.
# ER_CALLER_CONFIG_STATE says what was found: none (no file), ok, or invalid
# (a file this run could not use).
ER_CALLER_CONFIG_STATE=none
caller_config_read() {
    ER_CALLER_CONFIG=""; ER_CALLER_CONFIG_STATE=none
    local f="${1:-${HOST_OUTPUT_DIR:-.}/$ER_CALLER_CONFIG_NAME}" ours="${2:-}"
    [ -e "$f" ] || [ -L "$f" ] || return 0
    ER_CALLER_CONFIG_STATE=invalid
    if [ -z "$ours" ]; then
        [ -n "${BOMLENS_STAGE1_EXIT:-}" ] && case "${BOMLENS_STAGE1_REUSED:-}" in 1|true) false ;; *) true ;; esac \
            && ours=1
    fi
    if [ -n "$ours" ] && [ ! -L "$f" ] && [ -f "$f" ] \
       && [ "$(wc -c < "$f" | tr -d '[:space:]')" -le 1048576 ] && command -v jq >/dev/null 2>&1; then
        ER_CALLER_CONFIG="$(jq -c '
            def tok: if type == "string" and test("^[a-z0-9][a-z0-9_-]{0,63}$") then . else null end;
            select(type == "object" and .version == 1 and (.entries | type) == "array")
            | {required: (.required == true),
               entries: [.entries[:256][] | objects
                 | select((.role | tok) != null
                          and (.status as $s | ["applied", "not_used", "not_found", "unreadable", "ignored", "refused", "not_mounted"] | index($s)) != null)
                 | {role, status, reason: (.reason | tok)}
                   + (if (.path | type) == "string" and .path != ""
                      then {path: (.path | gsub("[\u0000-\u001f]"; "?") | .[0:256])} else {} end)]}' "$f" 2>/dev/null)" \
            || ER_CALLER_CONFIG=""
    fi
    [ -z "$ER_CALLER_CONFIG" ] || ER_CALLER_CONFIG_STATE=ok
    rm -f "$f" 2>/dev/null
    return 0
}

# caller_config_check: with required set, puts what was not applied in
# ER_CALLER_CONFIG_FAILED and returns 1 when the run must fail. Required comes
# from BOMLENS_REQUIRE_CALLER_CONFIG, which the caller gives stage 2 as well as
# stage 1, or from the record. The record is stage 1's own report, written in
# a folder the build also writes to, so with required set the run fails when
# it is missing or invalid, says required=false, or leaves out a role named
# in BOMLENS_CALLER_CONFIG_ROLES; a record that says required=false is then
# dropped from the manifest. Returns 0 when required is not set.
ER_CALLER_CONFIG_FAILED=""
caller_config_check() {
    local env_req=false rec_req=false
    ER_CALLER_CONFIG_FAILED=""
    case "${BOMLENS_REQUIRE_CALLER_CONFIG:-}" in 1|true) env_req=true ;; esac
    [ -n "$ER_CALLER_CONFIG" ] && [ "$(jq -r '.required' <<<"$ER_CALLER_CONFIG" 2>/dev/null)" = true ] && rec_req=true
    [ "$env_req" = true ] || [ "$rec_req" = true ] || return 0
    # No settings role named and no record: nothing was mounted to check.
    if [ "$rec_req" != true ] && [ "$ER_CALLER_CONFIG_STATE" = none ] \
       && [ -z "$(printf '%s' "${BOMLENS_CALLER_CONFIG_ROLES:-}" | tr -d '[:space:]')" ]; then
        return 0
    fi
    # A stage 1 that did not run here left no record this run can trust.
    case "${BOMLENS_STAGE1_REUSED:-}" in 1|true)
        ER_CALLER_CONFIG=""
        ER_CALLER_CONFIG_FAILED="the record of a reused stage 1 cannot be checked"; return 1 ;;
    esac
    if [ -z "${BOMLENS_STAGE1_EXIT:-}" ] || [ "${BOMLENS_DETECTION:-}" = static ]; then
        ER_CALLER_CONFIG=""
        ER_CALLER_CONFIG_FAILED="stage 1 did not run"; return 1
    fi
    if [ "$ER_CALLER_CONFIG_STATE" = none ]; then
        ER_CALLER_CONFIG_FAILED="stage 1 wrote no record"; return 1
    fi
    if [ -z "$ER_CALLER_CONFIG" ]; then
        ER_CALLER_CONFIG_FAILED="the stage 1 record is not valid"; return 1
    fi
    if [ "$rec_req" != true ]; then
        ER_CALLER_CONFIG=""
        ER_CALLER_CONFIG_FAILED="the stage 1 record does not say required"; return 1
    fi
    ER_CALLER_CONFIG_FAILED="$(jq -r --arg roles "${BOMLENS_CALLER_CONFIG_ROLES:-}" '
        ([.entries[].role]) as $seen
        | [(.entries[] | select(.status != "applied" and .status != "not_used")
            | "\(.role)\(if .path then " (\(.path))" else "" end): \(.status)\(if .reason then " (\(.reason))" else "" end)"),
           ($roles | split(" ") | map(select(test("^[a-z0-9][a-z0-9_-]{0,63}$")))[:64][]
            | select(. as $r | $seen | index($r) | not) | "\(.): not reported")]
        | join(", ")' <<<"$ER_CALLER_CONFIG" 2>/dev/null)" || ER_CALLER_CONFIG_FAILED="the stage 1 record is not valid"
    [ -z "$ER_CALLER_CONFIG_FAILED" ]
}

# Progress events (BOMLENS_EVENTS=file or stderr): one JSON object per line as
# the run goes, for a caller that shows progress while it runs. "file" writes
# bomlens-events.jsonl in the output folder, "stderr" writes to stderr. Types: run.start, step.start, step.end, run.end;
# seq rises by one per event so a reader can tell a lost line. The result
# manifest is the final record; where the two differ, the manifest wins.
# ER_SEQ lives in this shell: an event emitted from a subshell or a child
# process would repeat a number, which is why only entrypoint.sh's own shell
# emits them (the scripts that source pipeline-step.sh do not have er_event).
# In stderr mode the events share stderr with warnings and tool output; a
# reader takes only the lines that start with {"v":1.
ER_SEQ=0
ER_EVENTS_FILE=""
_er_events_on() {
    case "${BOMLENS_EVENTS:-}" in file|stderr) return 0 ;; esac
    return 1
}
# er_event <type> [step] [status] [reason] [detail]
er_event() {
    _er_events_on || return 0
    command -v jq >/dev/null 2>&1 || return 0
    ER_SEQ=$((ER_SEQ + 1))
    local line stage=2
    case "${2:-}" in generate|caller-config) [ "${SCAN_MODE:-}" = "POSTPROCESS" ] && stage=1 ;; esac
    line="$(jq -nc --argjson seq "$ER_SEQ" --arg ts "$(er_now)" --arg type "$1" \
        --arg step "${2:-}" --argjson stage "$stage" --arg st "${3:-}" --arg re "${4:-}" --arg de "${5:-}" '
        def nn: if . == "" then null else . end;
        {v: 1, seq: $seq, ts: $ts, type: $type}
        + (if $step != "" then {step: $step, stage: $stage} else {} end)
        + (if $st != "" then {status: $st} else {} end)
        + (if $type == "step.end" then {reason: ($re | nn)} else {} end)
        + (if $de != "" then {detail: ($de | gsub("[\u0000-\u001f]"; " ") | .[0:500])} else {} end)' 2>/dev/null)" || return 0
    if [ "${BOMLENS_EVENTS}" = "stderr" ]; then
        printf '%s\n' "$line" >&2
    elif [ -n "$ER_EVENTS_FILE" ]; then
        printf '%s\n' "$line" >> "$ER_EVENTS_FILE" 2>/dev/null || true
    fi
    return 0
}

# Start the run record. Safe to call once; later calls keep the first.
er_init() {
    [ -n "${ER_STEPS:-}" ] && return 0
    ER_STEPS="$(mktemp "${TMPDIR:-/tmp}/bomlens-steps.XXXXXX" 2>/dev/null)" || ER_STEPS=""
    ER_STARTED="$(er_now)"
    # A manifest left from an earlier run in the same folder must not be read as
    # this run's: remove it now, so a run killed before its trap leaves none.
    [ -n "${HOST_OUTPUT_DIR:-}" ] && rm -f "$HOST_OUTPUT_DIR/$ENGINE_RESULT_NAME" 2>/dev/null
    # An events file from an earlier run in this folder is not this run's,
    # whether or not this run writes one.
    [ -n "${HOST_OUTPUT_DIR:-}" ] && rm -f "$HOST_OUTPUT_DIR/bomlens-events.jsonl" 2>/dev/null
    if [ "${BOMLENS_EVENTS:-}" = "file" ]; then
        ER_EVENTS_FILE="${HOST_OUTPUT_DIR:-.}/bomlens-events.jsonl"
        [ -d "$(dirname "$ER_EVENTS_FILE")" ] && : > "$ER_EVENTS_FILE" 2>/dev/null || ER_EVENTS_FILE=""
    fi
    er_event run.start
    return 0
}

# Mark the step now running outside run_optional_step, so an exit inside it is
# recorded as its failure. er_phase_end clears it once the step has finished.
er_phase() { ER_PHASE="$1"; ER_PHASE_STARTED="$(er_now)"; er_event step.start "$1"; }
er_phase_end() { ER_PHASE=""; ER_PHASE_STARTED=""; }

# er_record <id> <status> [reason] [detail] [started] [ended] [counts-json]
er_record() {
    [ -n "${ER_STEPS:-}" ] && [ -f "$ER_STEPS" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    local now; now="$(er_now)"
    jq -nc --arg id "$1" --arg st "$2" --arg re "${3:-}" --arg de "${4:-}" \
        --arg s "${5:-$now}" --arg e "${6:-$now}" --arg c "${7:-}" \
        '{id:$id, status:$st,
          reason:(if $re == "" then null else $re end),
          detail:(if $de == "" then null else ($de | gsub("[\u0000-\u001f]"; " ") | .[0:500]) end),
          started_at:$s, ended_at:$e}
         + (if $c == "" then {} else {counts:($c | fromjson? // {})} end)' \
        >> "$ER_STEPS" 2>/dev/null || true
    er_event step.end "$1" "$2" "${3:-}" "${4:-}"
}

# The output role a file plays, from its suffix. Unknown suffixes are "other".
_er_role() {
    case "$1" in
        *_bom.json) echo "sbom.cyclonedx" ;;
        *_bom.spdx.json) echo "sbom.spdx" ;;
        *_bom.spdx3.json) echo "sbom.spdx3" ;;
        *_security_trivy.json) echo "vulnerabilities.trivy" ;;
        *_security.json) echo "vulnerabilities.all" ;;
        *_security_grype.json|*_security_cvebintool.json|*_security_yocto.json|*_security_govulndb.json) echo "vulnerabilities.other" ;;
        *_scancode.json) echo "license-scan.scancode" ;;
        *_vendored.cdx.json) echo "vendored.cyclonedx" ;;
        *_reachability.cdx.json) echo "vex.reachability" ;;
        *_vendored_raw.json) echo "vendored.raw" ;;
        *_vendored_review.json) echo "match-review.queue" ;;
        *_vendored_review.html|*_vendored_review.ko.html) echo "match-review.page" ;;
        *_vendored_texts.json) echo "match-review.texts" ;;
        *_match_originals.json) echo "match-review.originals" ;;
        *_match_counts.json) echo "match-review.counts" ;;
        *_match_state.json) echo "match-review.state" ;;
        *_match_validation.json) echo "match-review.validation" ;;
        *_match_carry.json) echo "match-review.carry" ;;
        *_bom.reviewed.json) echo "sbom.cyclonedx.reviewed" ;;
        *_conformance.json) echo "conformance" ;;
        *_input.json) echo "input-description" ;;
        bomlens-plan.json) echo "plan" ;;
        bomlens-events.jsonl) echo "events" ;;
        *) echo "other" ;;
    esac
}

# Roles whose files quote the scanned sources, an open source original or what a
# person wrote. A caller keeps them out of a bundle it hands on; docker/web/server.py
# REVIEW_PRIVATE_FILES names the same files (scripts/check-artifact-registry-sync.sh
# compares the two).
_er_sensitive() {
    case "$1" in
        vendored.raw|match-review.queue|match-review.texts|match-review.originals|match-review.state|match-review.carry|match-review.page) return 0 ;;
    esac
    return 1
}

_er_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

_er_input_kind() {
    case "$1" in
        SOURCE|POSTPROCESS|PLAN) echo source ;;
        IMAGE) echo image ;;
        ANALYZE|MERGE|REVIEW) echo sbom ;;
        BINARY) echo binary ;;
        ROOTFS) echo rootfs ;;
        FIRMWARE) echo firmware ;;
        AIBOM|MODELFILE|AIDECLARE) echo ai-model ;;
        DATASET) echo dataset ;;
        *) echo unknown ;;
    esac
}

# The EXIT trap: write the manifest, then exit again with the run's own code,
# so nothing er_finish does can change it.
er_exit_trap() {
    local rc=$?
    set +e
    # A second Ctrl+C or TERM must not cut the manifest short: finishing it
    # takes a moment, and the run's own code is already decided.
    trap '' INT TERM
    er_finish "$rc"
    exit "$rc"
}

# Write the manifest. Called from the EXIT trap with the script's exit code.
# Never fails and never changes the exit code.
er_finish() {
    # Errexit off for this function only: a failing jq here must not end the
    # script with its own status instead of the run's.
    local -
    set +e
    local rc="${1:-0}"
    [ -n "${ER_STEPS:-}" ] && [ -f "$ER_STEPS" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    local outdir="${HOST_OUTPUT_DIR:-}"
    [ -n "$outdir" ] && [ -d "$outdir" ] || outdir="."
    local bom="${OUTPUT_FILE:-}" sec="${OUT_PREFIX:-}_security.json"
    [ -f "$outdir/$(basename "$bom")" ] && bom="$outdir/$(basename "$bom")"
    [ -f "$outdir/$(basename "$sec")" ] && sec="$outdir/$(basename "$sec")"

    # Outcomes only visible after the fact, read from what the steps left behind.
    local props=""
    [ -n "$bom" ] && [ -f "$bom" ] && props="$(jq -c '[(.metadata | objects | .properties[]?) | .name]' "$bom" 2>/dev/null)"
    [ -n "$props" ] || props="[]"
    # Steps that failed while the SBOM was generated (a firmware syft pass, a
    # resolver in build-prep.sh) are recorded only in the SBOM, as
    # bomlens:pipeline-step-failed, beside the labels of post-process steps,
    # which are left out here; so is the generator's own fallback
    # (bomlens:sbom-tool-degraded). A supplier's SBOM (ANALYZE, MERGE) carries
    # the record of its own run, not of this one, and is not read for them.
    local gen_failed="[]" gen_tool="" emulated=""
    case "${SCAN_MODE:-}" in ANALYZE|MERGE) ;; *)
        if [ -n "$bom" ] && [ -f "$bom" ]; then
            gen_failed="$(jq -c --arg pp "$ER_POSTPROCESS_STEPS" "$ER_JQ_POSTPROCESS"'
                [(.metadata | objects | .properties[]?) | select(.name == "bomlens:pipeline-step-failed") | .value | strings
                 | select(er_postprocess | not)] | unique' "$bom" 2>/dev/null)"
            gen_tool="$(jq -r '[(.metadata | objects | .properties[]?) | select(.name == "bomlens:sbom-tool-degraded") | .value | strings] | first // empty' "$bom" 2>/dev/null)"
        fi ;;
    esac
    [ -n "$gen_failed" ] || gen_failed="[]"
    if [ "$gen_failed" != "[]" ] && declare -F emulated_host_arch >/dev/null; then
        emulated="$(emulated_host_arch 2>/dev/null)" || emulated=""
    fi
    # A security report counts only when scan-security ran in this run: a file
    # left in the folder by an earlier run says nothing about this one.
    local scan_error="" sec_present=false sec_ran=false
    grep -q '"id":"scan-security","status":"ok"' "$ER_STEPS" 2>/dev/null && sec_ran=true
    if [ "$sec_ran" = true ] && [ -f "$sec" ]; then
        sec_present=true
        scan_error="$(jq -r '.ScanError.Message // empty' "$sec" 2>/dev/null)"
    fi

    # Output files: every artifact this run listed, found in the output folder.
    # When the caller asked for the stale-artifact cleanup, every file under
    # this run's prefix with a known suffix is also this run's own, including
    # reports a mode writes without listing them (conformance for a scan).
    local outputs="[]" f base path role sens
    local -a seen=() extra=()
    if [ -n "${BOMLENS_RUN_INPUT:-}" ] || [ "${BOMLENS_ARTIFACT_CLEANUP:-}" = "1" ]; then
        for f in "${KNOWN_ARTIFACT_SUFFIXES[@]:-}"; do
            [ -n "$f" ] && extra+=("${OUT_PREFIX:-}$f")
        done
    fi
    [ "$sec_ran" = true ] && extra+=("${OUT_PREFIX:-}_security_trivy.json")
    for f in "${ARTIFACTS[@]:-}" "${extra[@]:-}"; do
        [ -n "$f" ] || continue
        base="$(basename "$f")"
        case " ${seen[*]:-} " in *" $base "*) continue ;; esac
        path=""
        if [ -f "$outdir/$base" ]; then path="$outdir/$base"; elif [ -f "$f" ]; then path="$f"; fi
        [ -n "$path" ] || continue
        seen+=("$base")
        role="$(_er_role "$base")"
        sens=false; _er_sensitive "$role" && sens=true
        outputs="$(jq -c --arg role "$role" --arg p "$base" \
            --arg h "$(_er_sha256 "$path")" --argjson b "$(wc -c < "$path" | tr -d '[:space:]')" --argjson s "$sens" \
            '. + [{role:$role, path:$p, sha256:$h, bytes:$b} + (if $s then {sensitive:true} else {} end)]' <<<"$outputs")"
    done
    # With no other engine merged in, the full report is Trivy's own output.
    if ! jq -e 'any(.[]; .role == "vulnerabilities.trivy")' <<<"$outputs" >/dev/null; then
        outputs="$(jq -c '. + [.[] | select(.role == "vulnerabilities.all") | .role = "vulnerabilities.trivy"]' <<<"$outputs")"
    fi

    # Vulnerability engines that actually produced results for this run, and
    # the date of the Go vulnerability database when it was read.
    local engines="[]" e go_vulndb="null" gvf=""
    if [ "$sec_present" = true ]; then
        engines='["trivy"]'
        for e in grype cvebintool yocto; do
            if [ -f "$outdir/${OUT_PREFIX}_security_${e}.json" ] || [ -f "${OUT_PREFIX}_security_${e}.json" ]; then
                [ "$e" = cvebintool ] && e="cve-bin-tool"
                engines="$(jq -c --arg e "$e" '. + [$e]' <<<"$engines")"
            fi
        done
        # The Go vulnerability database counts only when it matched a
        # component: its sidecar is also written for an SBOM whose Go modules
        # had no version it could read, and the step is skipped then.
        if [ -f "$outdir/${OUT_PREFIX}_security_govulndb.json" ]; then gvf="$outdir/${OUT_PREFIX}_security_govulndb.json"
        elif [ -f "${OUT_PREFIX}_security_govulndb.json" ]; then gvf="${OUT_PREFIX}_security_govulndb.json"; fi
        if [ -n "$gvf" ] && jq -e '(.GoVulnDB.Components // 0) > 0' "$gvf" >/dev/null 2>&1; then
            engines="$(jq -c '. + ["go-vulndb"]' <<<"$engines")"
            go_vulndb="$(jq -c '{updated_at: ((.GoVulnDB.Modified // "") | if . == "" then null else . end)}' "$gvf" 2>/dev/null || echo null)"
            [ -n "$go_vulndb" ] || go_vulndb="null"
        fi
    fi

    # Tool versions: the generator recorded in the SBOM, then the bundled tools.
    local tools="{}"
    [ -n "$bom" ] && [ -f "$bom" ] && tools="$(jq -c '[((.metadata | objects | .tools) // [] | if type == "object" then .components[]? else .[]? end)
        | objects | select(.name and .version and .name != "BomLens") | {key:.name, value:(.version|tostring)}] | from_entries' "$bom" 2>/dev/null)"
    [ -n "$tools" ] || tools="{}"
    [ -n "${BOMLENS_SYFT_VERSION:-}" ] && tools="$(jq -c --arg v "${BOMLENS_SYFT_VERSION#v}" '. + {syft:$v}' <<<"$tools")"
    local trivy_db="null" trivy_used="$sec_present"
    # Trivy also read the licenses of Debian packages (os-licenses).
    grep -qE '"id":"os-licenses","status":"(ok|degraded)"' "$ER_STEPS" 2>/dev/null && trivy_used=true
    if [ "$trivy_used" = true ] && command -v trivy >/dev/null 2>&1; then
        local tv; tv="$(trivy version --format json 2>/dev/null)"
        if [ -n "$tv" ]; then
            tools="$(jq -c --argjson t "$tv" '. + (if $t.Version then {trivy:$t.Version} else {} end)' <<<"$tools" 2>/dev/null || echo "$tools")"
            [ "$sec_present" = true ] && trivy_db="$(jq -c '.VulnerabilityDB // null | if . then {schema_version:.Version, updated_at:.UpdatedAt, downloaded_at:.DownloadedAt} else null end' <<<"$tv" 2>/dev/null || echo null)"
        fi
    fi

    # A non-zero exit inside a step that is not wrapped by run_optional_step
    # (generation, the fail-closed metadata stamp) is that step's failure.
    if [ "$rc" != "0" ] && [ -n "${ER_PHASE:-}" ]; then
        er_record "$ER_PHASE" failed failed "exit code $rc" "${ER_PHASE_STARTED:-}"
    fi

    local ended; ended="$(er_now)"
    local target=""
    [ "${SCAN_MODE:-}" = "IMAGE" ] && target="${TARGET_IMAGE:-}"
    if [ -n "$ER_EVENTS_FILE" ] && [ -f "$ER_EVENTS_FILE" ]; then
        outputs="$(jq -c --arg p "$(basename "$ER_EVENTS_FILE")" '. + [{role: "events", path: $p, sha256: "", bytes: 0}]' <<<"$outputs")"
    fi
    # The input fingerprint of stage 1 (input-fingerprint.sh, set by
    # entrypoint.sh for POSTPROCESS as {fingerprint, plan_mismatch}) goes on
    # the generate step, with whether the caller used an earlier stage 1's SBOM
    # instead of running it.
    local fp="null" mismatch="null" reused=false
    if [ -n "${ER_INPUT_FINGERPRINT:-}" ] && jq -e '(.fingerprint | type) == "object"' <<<"$ER_INPUT_FINGERPRINT" >/dev/null 2>&1; then
        fp="$(jq -c .fingerprint <<<"$ER_INPUT_FINGERPRINT")"
        mismatch="$(jq -c 'if .plan_mismatch == true then true elif .plan_mismatch == false then false else null end' <<<"$ER_INPUT_FINGERPRINT")"
    fi
    case "${BOMLENS_STAGE1_REUSED:-}" in 1|true) reused=true ;; esac
    # The decisions file the source match was given (entrypoint.sh), on the
    # vendored step, or the one a review read (match-review.sh), on its
    # match-* step: its sha256 and size, and whether it was applied.
    local md="null"
    if [ -n "${ER_MATCH_DECISIONS:-}" ] && jq -e '(.sha256 | type) == "string" and (.sha256 | test("^[0-9a-f]{64}$"))
            and (.bytes | type) == "number" and .bytes >= 0 and (.applied | type) == "boolean"' \
            <<<"$ER_MATCH_DECISIONS" >/dev/null 2>&1; then
        md="$(jq -c '{sha256, bytes, applied}' <<<"$ER_MATCH_DECISIONS")"
    fi
    local s1deg=false
    [ "${ER_STAGE1_DEGRADED:-}" = "true" ] && s1deg=true
    # The image an IMAGE run read (image-digest.sh, set by entrypoint.sh once
    # syft has read it): the reference, the digest the later reads were pinned
    # to (null when it could not be resolved, or for an archive), the platform.
    # A run that stopped before syft read the image has the reference only,
    # and, when syft could not read it, why (read_error, set by entrypoint.sh).
    local image="null" read_error=""
    case "${ER_IMAGE_READ_ERROR:-}" in
        registry-auth-denied|registry-tls|registry-unreachable|image-not-found|archive-unreadable|read-failed)
            read_error="$ER_IMAGE_READ_ERROR" ;;
    esac
    if [ "${SCAN_MODE:-}" = "IMAGE" ]; then
        image="$(jq -c --arg ref "${TARGET_IMAGE:-}" --arg re "$read_error" '
            def dig: if type == "string" and test("^sha256:[0-9a-f]{64}$") then . else null end;
            (if type == "object" then . else {} end) as $i
            | {reference: (if $ref == "" then null else $ref end),
               source: ($i.source // null),
               digest: ($i.digest | dig),
               platform: (if ($i.platform | type) == "string" then $i.platform else null end)}
              + (if ($i.index_digest | dig) != null then {index_digest: ($i.index_digest | dig)} else {} end)
              + (if $re != "" then {read_error: $re} else {} end)' \
            <<<"${ER_INPUT_IMAGE:-"{}"}" 2>/dev/null)" || image=""
        [ -n "$image" ] || image="$(jq -nc --arg ref "${TARGET_IMAGE:-}" --arg re "$read_error" '{reference: (if $ref == "" then null else $ref end), source: null, digest: null, platform: null} + (if $re != "" then {read_error: $re} else {} end)')"
    fi
    # The settings files the caller mounted into stage 1 (caller_config_read),
    # or the registry credentials of an image scan (entrypoint.sh).
    local cc="null"
    if [ -n "${ER_CALLER_CONFIG:-}" ] && jq -e 'type == "object"' <<<"$ER_CALLER_CONFIG" >/dev/null 2>&1; then
        cc="$ER_CALLER_CONFIG"
    fi
    local tmp="$outdir/.${ENGINE_RESULT_NAME}.tmp.$$"
    jq -s \
        --arg cv "$ENGINE_CONTRACT_VERSION" --arg ev "${BOMLENS_VERSION:-}" \
        --arg img "${BOMLENS_IMAGE_REF:-}" --arg dig "${BOMLENS_IMAGE_DIGEST:-}" \
        --arg kind "$(_er_input_kind "${SCAN_MODE:-}")" --arg mode "${SCAN_MODE:-}" \
        --arg target "$target" --arg started "${ER_STARTED:-$ended}" --arg ended "$ended" \
        --argjson rc "$rc" --argjson props "$props" --arg scanerr "$scan_error" \
        --argjson secpresent "$sec_present" --argjson outputs "$outputs" \
        --argjson engines "$engines" --argjson tools "$tools" --argjson tdb "$trivy_db" --argjson gvdb "$go_vulndb" \
        --argjson fp "$fp" --argjson mismatch "$mismatch" --argjson reused "$reused" --argjson s1deg "$s1deg" \
        --argjson image "$image" --argjson genfailed "$gen_failed" --arg gentool "$gen_tool" \
        --arg emulated "$emulated" --argjson cc "$cc" --argjson md "$md" '
        def rank: {"failed":4, "degraded":3, "skipped":2, "disabled":1, "ok":0}[.] // 0;
        # One entry per step id, in first-seen order: the worst status wins, the
        # time span covers every call (conformance can run twice in one scan).
        (reduce .[] as $s ({order: [], by: {}};
            if .by[$s.id] then
                .by[$s.id] |= (if ($s.status | rank) > (.status | rank)
                               then . + {status:$s.status, reason:$s.reason, detail:$s.detail} else . end
                               | .ended_at = $s.ended_at
                               | .counts = ((.counts // {}) + ($s.counts // {}))
                               | if .counts == {} then del(.counts) else . end)
            else .order += [$s.id] | .by[$s.id] = $s end)) as $acc
        | [ $acc.order[] as $id | $acc.by[$id] ] as $steps
        # A failed label that is not a step of its own (post-process steps
        # record themselves) failed during generation, and generate is short.
        | ([$steps[].id] as $ids | $genfailed | map(select(. as $l | $ids | index($l) | not))) as $genfailed
        # The emulation notice concerns the firmware syft passes only.
        | ($genfailed | any(. == "firmware-packages" or . == "firmware-extra-roots")) as $fwfailed
        # Facts only visible afterwards: a Trivy run that wrote ScanError failed
        # even though its script returned 0, and a check whose data was missing
        # stamped the SBOM instead of failing.
        | ($steps | map(
            if .id == "scan-security" and .status == "ok" and $scanerr != "" then
                .status = "failed" | .reason = "failed" | .detail = ($scanerr | .[0:500])
            elif .id == "scan-security" and .status == "ok" and ($secpresent | not) then
                .status = "skipped" | .reason = "not_installed"
            elif .id == "enrich-eol" and .status == "ok" and ($props | index("bomlens:eol-check-unavailable")) then
                .status = "degraded" | .reason = "unavailable"
            elif .id == "enrich-malicious" and .status == "ok" and ($props | index("bomlens:malicious-check-unavailable")) then
                .status = "degraded" | .reason = "unavailable"
            elif .id == "generate" and .status == "ok" and $gentool != "" then
                .status = "degraded" | .reason = "fallback" | .detail = $gentool
            elif .id == "generate" and .status == "ok" and ($genfailed | length) > 0 then
                .status = "degraded" | .reason = "failed"
                | .detail = ("steps that failed: \($genfailed | join(", "))"
                    + (if $emulated != "" and $fwfailed then "; this amd64 image ran under emulation on an \($emulated) host"
                       + (if $emulated == "arm64" then ", use the linux/arm64 image instead" else "" end) else "" end)
                    + (if .detail then "; \(.detail)" else "" end) | .[0:500])
            else . end
            | if (.id == "vendored" or .id == "match-apply" or .id == "match-state" or .id == "match-validate"
                  or .id == "match-carry") and $md != null then . + {match_decisions: $md} else . end
            # The SBOM a POSTPROCESS run reads was generated by the stage-1
            # language image before this container started.
            # caller-config reports what stage 1 did with the caller'"'"'s settings files.
            | .stage = (if (.id == "generate" or .id == "caller-config") and $mode == "POSTPROCESS" then 1 else 2 end)
            # Reuse the caller chose although the fingerprint did not allow it
            # (or there is none, or it differs from the value in the plan) is unsafe.
            # A stage 1 that came out short (a failed step recorded in its
            # SBOM, or generate degraded or failed here) is not one to keep.
            | if .id == "generate" and $mode == "POSTPROCESS" then
                (if $fp != null and ($s1deg or .status == "degraded" or .status == "failed")
                 then $fp | .reusable = false | .sha256 = null | .reasons = ((.reasons + ["stage1-degraded"]) | unique)
                 else $fp end) as $fp
                | . + {reused: $reused,
                     reuse_unsafe: ($reused and (($fp.reusable // false) != true or $mismatch == true))}
                  + (if $fp != null then {input_fingerprint: $fp} else {} end)
                  + (if $mismatch != null then {plan_mismatch: $mismatch} else {} end)
              else . end)) as $steps
        | (if $rc == 130 or $rc == 143 then "cancelled"
           elif $rc != 0 then "failed"
           # A step that was asked for and could not run (its tool missing, its
           # input over a limit, its image unavailable) leaves the result short
           # of what was asked, the same as a failed one. Only "nothing to read"
           # (no_input) is neutral.
           elif any($steps[]; .status == "failed" or .status == "degraded"
                    or (.status == "skipped" and .reason != "no_input")) then "succeeded_degraded"
           else "succeeded" end) as $status
        | {
            contract: {name: "bomlens-engine", version: $cv},
            engine: {
              version: (if $ev == "" then null else $ev end),
              image: (if $img == "" then null else $img end),
              image_digest: (if $dig == "" then null else $dig end)
            },
            input: ({
              kind: $kind, mode: $mode,
              target: (if $target == "" then null else $target end)
            } + (if $image != null then {image: $image} else {} end)),
            run: {
              status: $status,
              reason: (if $status == "cancelled" then "cancelled"
                       elif $status == "failed" then "exit_code"
                       elif $status == "succeeded_degraded" then "step_failed_or_degraded"
                       else null end),
              started_at: $started, ended_at: $ended, exit_code: $rc
            },
            steps: $steps,
            tools: $tools,
            engines: $engines,
            data_sources: {trivy_db: $tdb, go_vulndb: $gvdb},
            outputs: $outputs
          } + (if $cc != null then {caller_config: $cc} else {} end)' "$ER_STEPS" > "$tmp" 2>/dev/null || { rm -f "$tmp"; rm -f "$ER_STEPS"; return 0; }
    # Everything the manifest says is settled before it appears: run.end goes
    # to the events, the events file's final size and hash go into the
    # manifest, and only then is the manifest moved into place, in one step.
    # A caller that waits for the file never sees a half-finished one.
    if _er_events_on; then
        er_event run.end "" "$(jq -r '.run.status // empty' "$tmp" 2>/dev/null)"
        if [ -n "$ER_EVENTS_FILE" ] && [ -f "$ER_EVENTS_FILE" ]; then
            local etmp="$tmp.ev"
            jq --arg p "$(basename "$ER_EVENTS_FILE")" --arg h "$(_er_sha256 "$ER_EVENTS_FILE")" \
               --argjson b "$(wc -c < "$ER_EVENTS_FILE" | tr -d '[:space:]')" \
               '.outputs |= map(if .role == "events" and .path == $p then .sha256 = $h | .bytes = $b else . end)' \
               "$tmp" > "$etmp" 2>/dev/null && mv "$etmp" "$tmp" || rm -f "$etmp"
        fi
    fi
    mv "$tmp" "$outdir/$ENGINE_RESULT_NAME" || rm -f "$tmp"
    if owner_handback_wanted; then
        chown "${HOST_UID}:${HOST_GID}" "$outdir/$ENGINE_RESULT_NAME" ${ER_EVENTS_FILE:+"$ER_EVENTS_FILE"} 2>/dev/null || true
    fi
    rm -f "$ER_STEPS"
    return 0
}
