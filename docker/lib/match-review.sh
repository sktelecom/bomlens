#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# match-review.sh - MODE=REVIEW: one action of a source match review on the
# files of a finished scan, for a program that keeps the decisions itself
# (docs/reference/engine-contract.md, "Review mode"). snippet-review.py holds
# the logic; this only picks the inputs, runs one of its commands and records
# the step. Sourced by entrypoint.sh, which calls match_review_run and exits
# with its code.
#
#   BOMLENS_REVIEW_ACTION     apply, state, validate or carry
#   BOMLENS_REVIEW_PREFIX     the prefix of the output names (<prefix>_match_state.json)
#   BOMLENS_REVIEW_INPUT_DIR  the folder of the inputs (default /review-in), read-only
#   BOMLENS_REVIEW_SOURCE_ID  carry: the id of the earlier scan, kept as carried_from
#
# Only these names are read in the input folder: bom.json, vendored_raw.json,
# vendored_review.json, decisions.json and previous-decisions.json. A folder
# with a symbolic link in it, or reached through one, is refused, and no path
# is taken from the environment for a file.

MR_ACTIONS="apply state validate carry"
MR_DECISIONS_MAX=$((8 * 1024 * 1024))
MR_FILE_MAX=$((256 * 1024 * 1024))

# _mr_fail <detail>: record the step as failed and return 1.
_mr_fail() {
    echo "[ERROR] review: $1" >&2
    er_record "$MR_STEP" failed failed "$1" "$ER_PHASE_STARTED"
    er_phase_end
    return 1
}

# _mr_input <name> <limit>: sets MR_FILE to the input of that name when it is
# a regular file of at most limit bytes, and to "" when there is none. Returns 1
# (and says why) for one that is there and is not such a file.
_mr_input() {
    local f="$MR_IN/$1" size
    MR_FILE=""
    if [ ! -e "$f" ] && [ ! -L "$f" ]; then
        return 0
    fi
    if [ -L "$f" ] || [ ! -f "$f" ]; then
        MR_WHY="the input $1 is not a regular file"; return 1
    fi
    size="$(wc -c < "$f" 2>/dev/null | tr -d '[:space:]')"
    case "$size" in ""|*[!0-9]*) MR_WHY="the input $1 cannot be read"; return 1 ;; esac
    if [ "$size" -gt "$2" ]; then
        MR_WHY="the input $1 is over $(($2 / 1024 / 1024)) MiB"; return 1
    fi
    MR_FILE="$f"
    return 0
}

# _mr_need <name> <limit>: as _mr_input, and the file must be there.
_mr_need() {
    _mr_input "$1" "$2" || return 1
    if [ -z "$MR_FILE" ]; then
        MR_WHY="the input folder has no $1"; return 1
    fi
    return 0
}

# _mr_log <stderr file>: what snippet-review.py printed, without the warnings
# that quote a decision (a person's text) and without the summary line.
_mr_log() {
    local skipped
    skipped="$(grep -c 'skipping a malformed or incomplete decision' "$1" 2>/dev/null)" || skipped=0
    grep -v -e 'skipping a malformed or incomplete decision' -e '^{' "$1" >&2 2>/dev/null || true
    if [ "${skipped:-0}" -gt 0 ]; then
        echo "[WARN] review: $skipped decision(s) are not complete and were left out" >&2
    fi
    return 0
}

# _mr_write <tmp> <name>: move a finished document into the output
# folder under <prefix><name> and list it.
_mr_write() {
    local dst="$MR_OUT/${MR_PREFIX}$2"
    # Readable by the user the review runs as only, as its inputs are: the
    # reviewed SBOM carries the reasons, and state and carry the decisions.
    chmod 600 "$1" && mv -f "$1" "$dst" || return 1
    ARTIFACTS+=("$dst")
    return 0
}

# ER_MATCH_DECISIONS is read by engine-result.sh.
# shellcheck disable=SC2034
match_review_run() {
    local action="${BOMLENS_REVIEW_ACTION:-}" tool="$LIBDIR/snippet-review.py"
    local bom="" raw="" queue="" dec="" prev="" source_id="" rc=0 tmp err counts sha="" bytes=0 summary detail="" file_error=""
    MR_PREFIX="${BOMLENS_REVIEW_PREFIX:-}"
    MR_IN="${BOMLENS_REVIEW_INPUT_DIR:-/review-in}"
    MR_OUT="${HOST_OUTPUT_DIR:-.}"
    case " $MR_ACTIONS " in
        *" $action "*) ;;
        *) echo "[ERROR] BOMLENS_REVIEW_ACTION must be one of: $MR_ACTIONS" >&2; return 1 ;;
    esac
    MR_STEP="match-$action"
    er_phase "$MR_STEP"
    if ! [[ "$MR_PREFIX" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$ ]]; then
        _mr_fail "BOMLENS_REVIEW_PREFIX is not a file name prefix"; return 1
    fi
    MR_PREFIX="${MR_PREFIX}_"
    # The input folder: an absolute path with no . or .. part, a folder that is
    # not reached through a link and holds none.
    if ! [[ "$MR_IN" =~ ^/[A-Za-z0-9._/-]*$ ]]; then
        _mr_fail "BOMLENS_REVIEW_INPUT_DIR is not an absolute path"; return 1
    fi
    case "/$MR_IN/" in */./*|*/../*) _mr_fail "BOMLENS_REVIEW_INPUT_DIR has a . or .. part"; return 1 ;; esac
    MR_IN="${MR_IN%/}"
    if [ ! -d "$MR_IN" ] || [ -L "$MR_IN" ] || [ "$(cd "$MR_IN" 2>/dev/null && pwd -P)" != "$MR_IN" ]; then
        _mr_fail "the input folder is missing or reached through a symbolic link"; return 1
    fi
    if [ -n "$(find "$MR_IN" -mindepth 1 -maxdepth 1 -type l 2>/dev/null | head -n 1)" ]; then
        _mr_fail "the input folder holds a symbolic link"; return 1
    fi
    if [ ! -d "$MR_OUT" ]; then
        _mr_fail "the output folder is missing"; return 1
    fi
    MR_WHY=""
    case "$action" in
        apply)
            _mr_need bom.json "$MR_FILE_MAX" || { _mr_fail "$MR_WHY"; return 1; }
            bom="$MR_FILE"
            _mr_need vendored_raw.json "$MR_FILE_MAX" || { _mr_fail "$MR_WHY"; return 1; }
            raw="$MR_FILE"
            _mr_need decisions.json "$MR_DECISIONS_MAX" || { _mr_fail "$MR_WHY"; return 1; }
            dec="$MR_FILE" ;;
        state)
            _mr_need vendored_review.json "$MR_FILE_MAX" || { _mr_fail "$MR_WHY"; return 1; }
            queue="$MR_FILE"
            _mr_input decisions.json "$MR_DECISIONS_MAX" || { _mr_fail "$MR_WHY"; return 1; }
            dec="$MR_FILE" ;;
        validate)
            _mr_need decisions.json "$MR_DECISIONS_MAX" || { _mr_fail "$MR_WHY"; return 1; }
            dec="$MR_FILE"
            _mr_input vendored_review.json "$MR_FILE_MAX" || { _mr_fail "$MR_WHY"; return 1; }
            queue="$MR_FILE" ;;
        carry)
            _mr_need vendored_review.json "$MR_FILE_MAX" || { _mr_fail "$MR_WHY"; return 1; }
            queue="$MR_FILE"
            _mr_need previous-decisions.json "$MR_DECISIONS_MAX" || { _mr_fail "$MR_WHY"; return 1; }
            prev="$MR_FILE"
            _mr_input decisions.json "$MR_DECISIONS_MAX" || { _mr_fail "$MR_WHY"; return 1; }
            dec="$MR_FILE"
            source_id="${BOMLENS_REVIEW_SOURCE_ID:-}"
            if ! [[ "$source_id" =~ ^[A-Za-z0-9._:-]{1,200}$ ]]; then
                _mr_fail "BOMLENS_REVIEW_SOURCE_ID must be 1 to 200 letters, digits, '.', '_', ':' or '-'"; return 1
            fi ;;
    esac
    # The decisions file this run read, by sha256 and size, on the step
    # (engine-result.sh); not its content.
    if [ -n "$dec" ]; then
        sha="$(_er_sha256 "$dec" 2>/dev/null)" || sha=""
        bytes="$(wc -c < "$dec" | tr -d '[:space:]')"
        [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || { _mr_fail "the decisions file cannot be read"; return 1; }
    fi
    tmp="$(mktemp "$MR_OUT/.review.XXXXXX")" || { _mr_fail "the output folder cannot be written"; return 1; }
    err="$(mktemp "${TMPDIR:-/tmp}/bomlens-review.XXXXXX")" || { rm -f "$tmp"; _mr_fail "no temporary folder"; return 1; }
    case "$action" in
        apply)
            python3 "$tool" apply-bom "$bom" "$raw" "$dec" --out "$tmp" --quiet > /dev/null 2> "$err" || rc=$? ;;
        state)
            python3 "$tool" state "$queue" ${dec:+--decisions "$dec"} --quiet > "$tmp" 2> "$err" || rc=$? ;;
        validate)
            python3 "$tool" validate "$dec" ${queue:+--review "$queue"} --file-errors > "$tmp" 2> "$err" || rc=$? ;;
        carry)
            python3 "$tool" carry "$queue" --from "$prev" ${dec:+--decisions "$dec"} --source-id "$source_id" --quiet \
                > "$tmp" 2> "$err" || rc=$? ;;
    esac
    _mr_log "$err"
    summary="$(grep '^{' "$err" 2>/dev/null | tail -n 1)" || summary=""
    rm -f "$err"
    if [ "$action" = apply ] && [ "$rc" = 2 ]; then
        # No decision of the file holds for this scan: nothing to write.
        rm -f "$tmp"
        counts="$(jq -c '{decisions: (.decisions // 0), matched: (.matched // 0)} | map_values(if type == "number" then floor else 0 end)' \
            <<<"${summary:-"{}"}" 2>/dev/null)" || counts=""
        [ -z "$dec" ] || ER_MATCH_DECISIONS="{\"sha256\":\"$sha\",\"bytes\":$bytes,\"applied\":false}"
        if [ "$(jq -r '.later == true' <<<"${summary:-"{}"}" 2>/dev/null)" = true ]; then
            er_record "$MR_STEP" skipped no_match "only later marks in the file apply to this scan: their items still wait for a decision, so nothing was applied" \
                "$ER_PHASE_STARTED" "" "$counts"
        else
            er_record "$MR_STEP" skipped no_match "no decision in the file applies to this scan" "$ER_PHASE_STARTED" "" "$counts"
        fi
        er_phase_end
        return 0
    fi
    if [ "$rc" != 0 ]; then
        rm -f "$tmp"
        [ -z "$dec" ] || ER_MATCH_DECISIONS="{\"sha256\":\"$sha\",\"bytes\":$bytes,\"applied\":false}"
        if [ "$action" = apply ] && [ "$rc" = 3 ]; then
            _mr_fail "the decisions file is not a list of decisions"
        else
            _mr_fail "snippet-review.py $action exited $rc"
        fi
        return 1
    fi
    case "$action" in
        apply)
            counts="$(jq -c '{decisions, matched, left_out: .leftOut, pending, components}
                | map_values(if type == "number" then floor else 0 end)' <<<"${summary:-"{}"}" 2>/dev/null)" || counts=""
            _mr_write "$tmp" bom.reviewed.json || { rm -f "$tmp"; _mr_fail "the reviewed SBOM cannot be written"; return 1; }
            # How many items are left after the decisions, as the web UI keeps it.
            if tmp="$(mktemp "$MR_OUT/.review.XXXXXX")"; then
                if python3 "$tool" counts "$raw" --decisions "$dec" > "$tmp" 2>/dev/null; then
                    _mr_write "$tmp" match_counts.json || rm -f "$tmp"
                else
                    rm -f "$tmp"
                fi
            fi ;;
        state)
            counts="$(jq -c '.counts | {decide, auto, reference, decided, recheck, total}
                | map_values(if type == "number" then floor else 0 end)' "$tmp" 2>/dev/null)" || counts=""
            _mr_write "$tmp" match_state.json || { rm -f "$tmp"; _mr_fail "the state cannot be written"; return 1; } ;;
        validate)
            counts="$(jq -c '{entries: (.entries | length), invalid: ([.entries[] | select(.ok != true)] | length),
                    file_errors: (if .file_error then 1 else 0 end)}' "$tmp" 2>/dev/null)" || counts=""
            # A file that is not a list of decisions: its fixed code on the step too.
            file_error="$(jq -r '.file_error // empty' "$tmp" 2>/dev/null)" || file_error=""
            case "$file_error" in
                not_utf8|not_json|not_a_list) detail="the decisions file is not valid: $file_error" ;;
            esac
            _mr_write "$tmp" match_validation.json || { rm -f "$tmp"; _mr_fail "the validation cannot be written"; return 1; } ;;
        carry)
            counts="$(jq -c '{usable, needs_recheck: .needsRecheck, already_decided: .alreadyDecided,
                    carried: (.entries | length), not_carried: (.notCarried | length)}
                | map_values(if type == "number" then floor else 0 end)' "$tmp" 2>/dev/null)" || counts=""
            _mr_write "$tmp" match_carry.json || { rm -f "$tmp"; _mr_fail "the carry cannot be written"; return 1; } ;;
    esac
    [ -z "$dec" ] || ER_MATCH_DECISIONS="{\"sha256\":\"$sha\",\"bytes\":$bytes,\"applied\":true}"
    er_record "$MR_STEP" ok "" "$detail" "$ER_PHASE_STARTED" "" "$counts"
    er_phase_end
    return 0
}
