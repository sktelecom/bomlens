#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#     http://www.apache.org/licenses/LICENSE-2.0
# See the License for the specific language governing permissions and
# limitations under the License.
#
# check-artifact-registry-sync.sh — guard against the four places that know
# about a scan-output filename suffix drifting apart.
#
# docker/entrypoint.sh writes every artifact; docker/web/server.py's
# ARTIFACT_SUFFIXES decides what the web UI lists, downloads and deletes;
# .gitignore keeps them out of git status; docs/reference/artifacts.md tells a
# user what to expect. A suffix can legitimately be excluded from any one of
# these (a merge-scratch sidecar is not meant to be independently downloadable,
# for instance), so this is not "one list, four copies" — it is a hand-kept
# registry of what SHOULD be true for each suffix, checked against what
# actually is. Add a line to REGISTRY below whenever entrypoint.sh starts
# writing a new one (this script cross-checks entrypoint.sh itself below, so
# forgetting to update the registry now fails CI instead of staying silent).
#
# Scope: the entrypoint.sh cross-check only reads that one file. A sidecar
# written exclusively from docker/lib/*.py or *.sh without ever being named in
# entrypoint.sh (as an ARTIFACTS+= entry or an `[ -f ... ]` check) is outside
# what this direction can see — entrypoint.sh's own varied string styles (an
# f-string, a `+`-concatenation, a bash for-loop over extensions) already
# defeat one regular expression; every producer script's own dialect would
# need its own.
#
# Columns: SUFFIX :: web(yes/no) :: gitignore(yes/no) :: docs-pattern
#   web       — must (yes) / must not (no) appear in server.py's ARTIFACT_SUFFIXES
#   gitignore — must (yes) appear in .gitignore (every suffix here should be)
#   docs      — a grep -E pattern that must appear in docs/reference/artifacts.md,
#               or "skip" for an internal sidecar the docs need not mention. A
#               row whose extension is one of several the doc groups onto one
#               line (docs write "_NOTICE.txt` / `.html`", not each suffix in
#               full) gives the shared stem as the pattern rather than its own
#               full suffix.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SERVER="$ROOT/docker/web/server.py"
GITIGNORE="$ROOT/.gitignore"
DOCS="$ROOT/docs/reference/artifacts.md"
ENTRYPOINT="$ROOT/docker/entrypoint.sh"
fail=0

REGISTRY="
_bom.json               :: yes :: yes :: _bom\.json
_bom.json.sig           :: yes :: yes :: _bom\.json\.sig
_bom.spdx.json          :: yes :: yes :: _bom\.spdx\.json
_bom.spdx.json.sig      :: yes :: yes :: _bom\.spdx\.json\.sig
_bom.spdx-3.0.json      :: yes :: yes :: _bom\.spdx-3\.0\.json
_bom.spdx-3.0.json.sig  :: yes :: yes :: _bom\.spdx-3\.0\.json
_NOTICE.txt             :: yes :: yes :: _NOTICE
_NOTICE.html            :: yes :: yes :: _NOTICE
_NOTICE.pdf             :: yes :: yes :: _NOTICE
_security.json          :: yes :: yes :: _security\.
_security.md            :: yes :: yes :: _security\.
_security.html          :: yes :: yes :: _security\.
_conformance.json       :: yes :: yes :: _conformance
_conformance.md         :: yes :: yes :: _conformance
_conformance.html       :: yes :: yes :: _conformance
_conformance.result     :: no  :: yes :: _conformance\.result
_summary.result         :: no  :: yes :: _summary\.result
_gate.result            :: no  :: yes :: _gate\.result
_risk-report.md         :: yes :: yes :: _risk-report
_risk-report.html       :: yes :: yes :: _risk-report
_scancode.json          :: yes :: yes :: _scancode\.json
_files.json             :: yes :: yes :: _files\.json
_source.json            :: yes :: yes :: _source\.json
_input.json             :: yes :: yes :: _input\.json
_yocto_vex.json         :: yes :: yes :: _yocto_vex\.json
_security_epss.json     :: yes :: yes :: _security_epss\.json
_completeness.json      :: yes :: yes :: _completeness\.json
_vendored.cdx.json      :: yes :: yes :: _vendored\.cdx\.json
_ai-profile.json        :: yes :: yes :: _ai-profile
_ai-profile.md          :: yes :: yes :: _ai-profile
_vex.json               :: yes :: yes :: _vex\.json
_vex.cdx.json           :: yes :: yes :: _vex\.cdx\.json
_vex_imported.json      :: yes :: yes :: _vex_imported\.json
_modelica.cdx.json      :: no  :: yes :: skip
_cocoapods.cdx.json     :: no  :: yes :: skip
_conda.cdx.json         :: no  :: yes :: skip
_version-catalog.cdx.json :: no :: yes :: skip
_security_cvebintool.json :: no :: yes :: skip
_security_grype.json    :: no  :: yes :: skip
_security_yocto.json    :: no  :: yes :: skip
_security_govulndb.json :: no  :: yes :: skip
_security_trivy.json    :: no  :: yes :: _security_trivy\.json
_bom.spdx3.json         :: yes :: yes :: _bom\.spdx3\.json
_bom.spdx3.json.sig     :: yes :: yes :: _bom\.spdx3\.json
_spdx3-check.json       :: yes :: yes :: _spdx3-check
_spdx3-check.md         :: yes :: yes :: _spdx3-check
_ai-declaration.json    :: yes :: yes :: _ai-declaration\.json
_ai-declaration.template.json :: yes :: yes :: _ai-declaration\.template\.json
_component-versions.template.csv :: yes :: yes :: _component-versions\.template\.csv
_components.template.cdx.json :: yes :: yes :: _components\.template\.cdx\.json
_components.remaining.cdx.json :: yes :: yes :: _components\.remaining\.cdx\.json
_reachability.cdx.json  :: yes :: yes :: _reachability\.cdx\.json
_bom.refused.json       :: yes :: yes :: _bom\.refused\.json
_bom.json.incomplete    :: no  :: no  :: _bom\.json\.incomplete
_govulncheck_stage1.json :: no :: yes :: skip
_govulncheck_stage1.err :: no  :: yes :: skip
_govulncheck_stage1.rc  :: no  :: yes :: skip
_vendored_raw.json      :: no  :: yes :: _vendored_raw\.json
_vendored_review.html   :: no  :: yes :: _vendored_review
_vendored_review.ko.html :: no :: yes :: _vendored_review
_vendored_review.json   :: no  :: yes :: _vendored_review\.json
_vendored_texts.json    :: no  :: yes :: _vendored_texts\.json
_match_decisions.json   :: no  :: yes :: _match_decisions\.json
_match_applied.json     :: no  :: yes :: skip
_match_originals.json   :: no  :: yes :: _match_originals\.json
_match_counts.json      :: no  :: yes :: _match_counts\.json
_match_state.json       :: no  :: yes :: _match_state\.json
_match_validation.json  :: no  :: yes :: _match_validation\.json
_match_carry.json       :: no  :: yes :: _match_carry\.json
_bom.reviewed.json      :: yes :: yes :: _bom\.reviewed\.json
_cdxgen.log             :: no  :: yes :: _cdxgen\.log
_scan.log               :: no  :: yes :: _scan\.log
"

# _vex.json and _vex_imported.json are deliberately absent from entrypoint.sh's
# KNOWN_ARTIFACT_SUFFIXES below, and that is not an oversight for the forward
# check to catch: they hold what a person supplied, not what a scan derived
# (POST /vex-verdict and POST /vex-import in server.py write them after a scan
# is done; --vex writes _vex_imported.json during one, only when a document is
# given), so they are the two entries that must NOT be swept by a re-scan's
# stale-artifact cleanup. A CVE judgement a supplier recorded, or a VEX
# document they sent, against last week's scan of this project/version has to
# survive scanning it again today; every other suffix here is regenerated
# fresh each run, which is exactly why the cleanup sweeps it first.
# _ai-declaration.json is the same kind of file: what the model's publisher
# declared (with --ai-declare or in the web UI), applied again on a re-scan.
# _match_decisions.json too: what a person decided about the source matches in
# the web UI. A re-scan keeps it; a decision whose files changed is shown for
# another look instead of being applied.
# The _govulncheck_stage1.* files are stage 1's hand-off to stage 2 for
# --reachability (build-prep.sh writes them, reachability.sh reads and removes
# them): swept at the start of stage 2, they would be gone before they are
# read. bomlens.sh removes an earlier run's copies before stage 1 instead.
# _cdxgen.log is the stage 1 log bomlens.sh keeps when a preprocessing step
# failed; it is written before stage 2 starts, and bomlens.sh removes an
# earlier run's copy itself. _scan.log, the scan container's own output, is
# written by bomlens.sh after that container ends, and removed the same way.
# _bom.json.incomplete is what a CLI run that did not finish had written over
# an input of the same name; bomlens.sh writes it after the container ends and
# removes an earlier one itself. It is not a result, so the web UI does not
# list it. Any input can get the .incomplete ending, so .gitignore holds the
# one pattern *.incomplete rather than this name (gitignore column no).
CLEANUP_EXEMPT="
_vex.json
_vex_imported.json
_ai-declaration.json
_match_decisions.json
_govulncheck_stage1.json
_govulncheck_stage1.err
_govulncheck_stage1.rc
_cdxgen.log
_scan.log
_bom.json.incomplete
"

[ -f "$SERVER" ] || { echo "ERROR: $SERVER not found"; exit 2; }
[ -f "$GITIGNORE" ] || { echo "ERROR: $GITIGNORE not found"; exit 2; }
[ -f "$DOCS" ] || { echo "ERROR: $DOCS not found"; exit 2; }
[ -f "$ENTRYPOINT" ] || { echo "ERROR: $ENTRYPOINT not found"; exit 2; }

# The ARTIFACT_SUFFIXES tuple, as a flat list of suffix literals. Comment
# lines are dropped before the quote extraction (otherwise a suffix-shaped
# string mentioned only in a comment would be misread as a real entry), and
# the result is filtered to the actual suffix shape as a second net.
suffixes_in_code=$(awk '/^ARTIFACT_SUFFIXES = \(/,/^\)/' "$SERVER" \
    | grep -v '^[[:space:]]*#' \
    | grep -oE '"_[A-Za-z0-9._-]+"' \
    | tr -d '"' \
    | grep -E '^_[A-Za-z0-9._-]+$' || true)
[ -n "$suffixes_in_code" ] || { echo "ERROR: could not find the ARTIFACT_SUFFIXES tuple in $SERVER"; exit 2; }

registry_suffixes=$(printf '%s\n' "$REGISTRY" | awk -F ' :: ' 'NF==4 {gsub(/ /,"",$1); print $1}')

while IFS= read -r line; do
    [ -z "$line" ] && continue
    nf=$(printf '%s' "$line" | awk -F ' :: ' '{print NF}')
    if [ "$nf" -ne 4 ]; then
        echo "FAIL: malformed REGISTRY line (expected SUFFIX :: web :: gitignore :: docs-pattern): $line"
        fail=1
        continue
    fi
    suf=$(printf '%s' "$line" | awk -F ' :: ' '{gsub(/ /,"",$1); print $1}')
    web=$(printf '%s' "$line" | awk -F ' :: ' '{gsub(/ /,"",$2); print $2}')
    gi=$(printf '%s' "$line" | awk -F ' :: ' '{gsub(/ /,"",$3); print $3}')
    docpat=$(printf '%s' "$line" | awk -F ' :: ' '{gsub(/^ +| +$/,"",$4); print $4}')

    case "$web" in
        yes|no) ;;
        *) echo "FAIL: $suf has an invalid web column '$web' (must be yes/no)."; fail=1; continue ;;
    esac
    case "$gi" in
        yes|no) ;;
        *) echo "FAIL: $suf has an invalid gitignore column '$gi' (must be yes/no)."; fail=1; continue ;;
    esac
    if [ -z "$docpat" ]; then
        echo "FAIL: $suf has an empty docs-pattern column (use 'skip' to intentionally skip)."
        fail=1
        continue
    fi

    in_code=$(grep -qFx "$suf" <<<"$suffixes_in_code" && echo yes || echo no)
    if [ "$web" != "$in_code" ]; then
        if [ "$web" = "yes" ]; then
            echo "FAIL: $suf should be in server.py's ARTIFACT_SUFFIXES (web UI results/download/delete) but is not."
        else
            echo "FAIL: $suf is in server.py's ARTIFACT_SUFFIXES but the registry says it should not be — either it's a genuine sidecar that leaked in, or this registry entry is stale."
        fi
        fail=1
    fi

    if [ "$gi" = "yes" ] && ! grep -qFx "*${suf}" "$GITIGNORE"; then
        echo "FAIL: *${suf} is missing from .gitignore."
        fail=1
    fi

    if [ "$docpat" != "skip" ] && ! grep -qE -- "$docpat" "$DOCS"; then
        echo "FAIL: $suf (pattern: $docpat) is missing from docs/reference/artifacts.md."
        fail=1
    fi
done < <(printf '%s\n' "$REGISTRY")

# Reverse direction (server.py -> registry): a suffix in ARTIFACT_SUFFIXES
# that the registry has never heard of.
while IFS= read -r suf; do
    [ -z "$suf" ] && continue
    if ! grep -qFx "$suf" <<<"$registry_suffixes"; then
        echo "FAIL: server.py's ARTIFACT_SUFFIXES has '$suf', which is not in the REGISTRY here."
        echo "      Add a line for it in scripts/check-artifact-registry-sync.sh."
        fail=1
    fi
done < <(printf '%s\n' "$suffixes_in_code")

# Reverse direction (entrypoint.sh -> registry): a suffix entrypoint.sh writes
# (ARTIFACTS+= or an `[ -f ... ]` existence check naming it) that the registry
# has never heard of. entrypoint.sh's for-loops build some suffixes from a
# variable extension (e.g. "${OUT_PREFIX}_ai-profile.${ext}"), which this
# regex can only capture up to the trailing dot; those are matched against the
# registry by stem instead of by exact suffix.
entrypoint_suffixes=$(grep -ohE '\$\{OUT_PREFIX\}_[A-Za-z0-9._-]+' "$ENTRYPOINT" \
    | sed 's/^\${OUT_PREFIX}//' | sort -u)
while IFS= read -r suf; do
    [ -z "$suf" ] && continue
    stem="${suf%.}"
    if [ "$stem" != "$suf" ]; then
        if ! grep -qF "$stem" <<<"$registry_suffixes"; then
            echo "FAIL: entrypoint.sh writes a '${stem}.<ext>' family the REGISTRY has no entry for."
            echo "      Add a line for it in scripts/check-artifact-registry-sync.sh."
            fail=1
        fi
        continue
    fi
    if ! grep -qFx "$suf" <<<"$registry_suffixes"; then
        echo "FAIL: entrypoint.sh writes '$suf', which is not in the REGISTRY here."
        echo "      Add a line for it in scripts/check-artifact-registry-sync.sh."
        fail=1
    fi
done < <(printf '%s\n' "$entrypoint_suffixes")

# entrypoint.sh's own stale-artifact cleanup (KNOWN_ARTIFACT_SUFFIXES) is meant
# to mirror the REGISTRY exactly: every suffix any producer script can write,
# so a re-scan's leftover from a previous run's mode/options is always
# recognized. Checked both directions: the array must have everything the
# REGISTRY has, and nothing the REGISTRY does not.
cleanup_suffixes=$(awk '/^KNOWN_ARTIFACT_SUFFIXES=\(/,/^\)/' "$ENTRYPOINT" \
    | grep -v '^[[:space:]]*#' \
    | grep -v '^KNOWN_ARTIFACT_SUFFIXES=' \
    | grep -oE '_[A-Za-z0-9._-]+' \
    | grep -E '^_[A-Za-z0-9._-]+$' | sort -u || true)
if [ -z "$cleanup_suffixes" ]; then
    echo "FAIL: could not find entrypoint.sh's KNOWN_ARTIFACT_SUFFIXES array (stale-artifact cleanup)."
    fail=1
else
    while IFS= read -r suf; do
        [ -z "$suf" ] && continue
        if grep -qFx "$suf" <<<"$CLEANUP_EXEMPT"; then
            continue
        fi
        if ! grep -qFx "$suf" <<<"$cleanup_suffixes"; then
            echo "FAIL: $suf is in the REGISTRY but missing from entrypoint.sh's KNOWN_ARTIFACT_SUFFIXES, so a re-scan would not clean up a stale one."
            fail=1
        fi
    done < <(printf '%s\n' "$registry_suffixes")
    while IFS= read -r suf; do
        [ -z "$suf" ] && continue
        if ! grep -qFx "$suf" <<<"$registry_suffixes"; then
            echo "FAIL: entrypoint.sh's KNOWN_ARTIFACT_SUFFIXES has '$suf', which is not in the REGISTRY here."
            echo "      Add a line for it in scripts/check-artifact-registry-sync.sh."
            fail=1
        fi
    done < <(printf '%s\n' "$cleanup_suffixes")
fi

# The files of the sensitive output roles (docker/lib/engine-result.sh,
# _er_sensitive and _er_role) must be the ones server.py's GET /file refuses
# (REVIEW_PRIVATE_FILES), except _match_decisions.json (what a person wrote, no
# output role of a run) and the two offline review pages, which the web UI
# serves on purpose through GET /file under their own Content-Security-Policy.
ENGINE_RESULT="$ROOT/docker/lib/engine-result.sh"
sens_roles=$(awk '/^_er_sensitive\(\) \{/,/^\}/' "$ENGINE_RESULT" | grep -oE '(match-review|vendored)\.[a-z]+' | sort -u || true)
sens_files=""
while IFS= read -r role; do
    [ -z "$role" ] && continue
    suf=$(grep -E "echo \"${role//./\.}\"" "$ENGINE_RESULT" | grep -oE '\*_[A-Za-z0-9._-]+' | sed 's/^\*//' || true)
    if [ -z "$suf" ]; then
        echo "FAIL: engine-result.sh marks the role $role sensitive but _er_role gives it no file."
        fail=1
        continue
    fi
    sens_files="$sens_files$(printf '%s\n' "$suf" | grep -vE '^_vendored_review(\.ko)?\.html$' || true)"$'\n'
done <<<"$sens_roles"
private_files=$(awk '/^REVIEW_PRIVATE_FILES = \(/,/\)$/' "$SERVER" | grep -oE '"_[A-Za-z0-9._-]+"' | tr -d '"' \
    | grep -vFx '_match_decisions.json' | sort -u || true)
if [ -z "$sens_files" ] || [ -z "$private_files" ]; then
    echo "FAIL: could not read the sensitive roles of engine-result.sh or REVIEW_PRIVATE_FILES of server.py."
    fail=1
elif [ "$(printf '%s' "$sens_files" | grep . | sort -u)" != "$private_files" ]; then
    echo "FAIL: the sensitive output roles of engine-result.sh and server.py's REVIEW_PRIVATE_FILES name different files."
    echo "      roles:   $(printf '%s' "$sens_files" | grep . | sort -u | tr '\n' ' ')"
    echo "      private: $(printf '%s' "$private_files" | tr '\n' ' ')"
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    echo ""
    echo "Artifact registry sync check failed — entrypoint.sh/server.py/.gitignore/docs disagree about a scan output file."
    exit 1
fi
echo "OK: entrypoint.sh, server.py, .gitignore and docs/reference/artifacts.md agree with the artifact registry."
