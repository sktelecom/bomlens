#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# The decisions file the source match is given (SCANOSS_DECISIONS), for the
# vendored step of the result manifest (engine-result.sh): its sha256 and
# size, and whether identify-vendored.sh applied it. Its content is not
# recorded, nor the address of the match service. Sourced by entrypoint.sh.
#
#   match_decisions_begin
#       before identify-vendored.sh: reads the file and makes the mark file
#       identify-vendored.sh writes 1 to once it applied the decisions. Give
#       it to the script as VENDORED_DECISIONS_APPLIED_FILE="$MD_MARK".
#   match_decisions_end <status> <reason> <vendored sbom>
#       after it: sets ER_MATCH_DECISIONS and MD_STATUS, MD_REASON and
#       MD_DETAIL, the vendored step's status, reason and detail. A match
#       that ran without the decisions it was given is degraded
#       (not_applied), and the detail says when the match itself was
#       unavailable (bomlens:scanoss:status in the vendored SBOM).

# The MD_* values and ER_MATCH_DECISIONS are read by entrypoint.sh and engine-result.sh.
# shellcheck disable=SC2034
match_decisions_begin() {
    ER_MATCH_DECISIONS=""
    MD_SHA="" MD_BYTES="" MD_MARK=""
    if [ -n "${SCANOSS_DECISIONS:-}" ] && [ -f "$SCANOSS_DECISIONS" ] && [ ! -L "$SCANOSS_DECISIONS" ]; then
        MD_SHA="$(sha256sum < "$SCANOSS_DECISIONS" 2>/dev/null | cut -d' ' -f1)"
        MD_BYTES="$(wc -c < "$SCANOSS_DECISIONS" 2>/dev/null | tr -d ' ')"
        case "$MD_SHA" in
            *[!0-9a-f]*|"") MD_SHA="" ;;
            *) if [ "${#MD_SHA}" -ne 64 ]; then MD_SHA=""; fi ;;
        esac
        case "$MD_BYTES" in ""|*[!0-9]*) MD_BYTES=0 ;; esac
        if [ -n "$MD_SHA" ]; then
            MD_MARK="$(mktemp "${TMPDIR:-/tmp}/bomlens-md.XXXXXX" 2>/dev/null)" || MD_MARK=""
        fi
    fi
    return 0
}

match_decisions_end() {
    MD_STATUS="$1" MD_REASON="$2" MD_DETAIL=""
    local sbom="${3:-}" applied=false scanoss=""
    if [ -n "$MD_SHA" ]; then
        if [ -n "$MD_MARK" ] && [ "$(cat "$MD_MARK" 2>/dev/null)" = 1 ]; then applied=true; fi
        ER_MATCH_DECISIONS="{\"sha256\":\"$MD_SHA\",\"bytes\":$MD_BYTES,\"applied\":$applied}"
        if [ "$applied" = false ] && [ "$MD_STATUS" = ok ]; then
            MD_STATUS=degraded MD_REASON=not_applied
            if [ -n "$sbom" ]; then
                scanoss="$(jq -r '[.metadata.properties[]? | select(.name == "bomlens:scanoss:status") | .value][0] // ""' \
                    "$sbom" 2>/dev/null)" || scanoss=""
            fi
            if [ "$scanoss" = unavailable ]; then
                MD_DETAIL="match service unavailable; decisions not applied"
            else
                MD_DETAIL="decisions not applied"
            fi
        fi
    fi
    if [ -n "$MD_MARK" ]; then rm -f "$MD_MARK"; fi
    MD_SHA="" MD_BYTES="" MD_MARK=""
    return 0
}
