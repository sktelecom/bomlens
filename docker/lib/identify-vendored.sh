#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# identify-vendored.sh — identify open source copied (vendored) into a source tree.
#
# Usage: identify-vendored.sh <source_dir> <output_sbom.json> <version>
#   produces <output_sbom.json> (CycloneDX 1.6) whose components are the open-source
#   files SCANOSS matched against its public knowledge base (OSSKB).
#
# Why this exists: a C/C++ embedded source tree with no package manager (raw
# CMake/Make) yields an almost-empty SBOM — cdxgen lists each source file as a
# pkg:generic component with no name/version. The real open source lives in files
# copied straight into the tree (liblfds, djbdns, libaes, openssl, …). SCANOSS
# winnowing fingerprints those files and matches them to a known release, so we
# can record them as proper components (name + version + purl).
#
# Precision: only FULL-FILE matches (id == "file") are promoted to components.
# Snippet matches (a few lines copied from elsewhere) are noisy and are skipped
# here, so the SBOM that feeds the security/notice pipeline stays clean.
#
# Privacy: SCANOSS sends file FINGERPRINTS (hashes), not source code, to the
# OSSKB API. Endpoint/credentials are overridable via SCANOSS_API_URL /
# SCANOSS_API_KEY. With neither set, the client still uses the free api.osskb.org,
# which is suspended (it answers HTTP 410); with only a key it uses api.scanoss.com.
#
# Best-effort: a missing tool, no network, or no match degrades to an empty
# components array rather than aborting — the caller always gets a valid SBOM.
#
# The client runs with the image's Python, the one the Dockerfile installs scanoss into
# (/usr/local/bin/python3), never with the interpreter a scanoss-py on PATH names.
set -e
# -I keeps the working folder (the scan target) and PYTHON* variables out of the module search path.
SCANOSS_PYTHON=/usr/local/bin/python3

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=docker/lib/cdx-version.sh
. "$SCRIPT_DIR/cdx-version.sh"

# The key reaches only the scanoss-py process, in its environment, as decided below. The client's own
# variables are cleared before any Python runs, so that no other process reads them.
GIVEN_KEY="${SCANOSS_API_KEY:-}"
SCAN_KEY="$GIVEN_KEY"
# The local match engine needs no key, and none may reach it: the key is dropped for good.
LOCAL_ENGINE=false
if [ "${BOMLENS_MATCH_SOURCE:-}" = local ]; then
    LOCAL_ENGINE=true; GIVEN_KEY=""; SCAN_KEY=""
fi
unset SCANOSS_API_KEY SCANOSS_SCAN_URL

SRC="$1"
OUTPUT="$2"
VERSION="${3:-unknown}"

if [ -z "$SRC" ] || [ ! -d "$SRC" ]; then
    echo "[vendored] source directory not found: $SRC" >&2
    exit 1
fi
if [ -z "$OUTPUT" ]; then
    echo "[vendored] output path is required (usage: identify-vendored.sh <src> <out.json> <version>)" >&2
    exit 1
fi

GEN_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Always emit a valid (possibly empty) CycloneDX envelope, used on every
# graceful-degrade path below so the caller never sees a missing/half file.
# $1 = scanoss status recorded on metadata.properties so the UI can tell apart
# "search failed (rate limit / no network / no token)" from "search ran, found
# nothing". Defaults to unavailable since this is only called on failure paths.
write_empty() {
    local status="${1:-unavailable}"
    jq -n --arg version "$VERSION" --arg ts "$GEN_AT" --arg status "$status" --arg spec "$CDX_SPEC_VERSION" '
    {
      bomFormat: "CycloneDX", specVersion: $spec, version: 1,
      metadata: {
        timestamp: $ts,
        tools: { components: [ { type: "application", name: "scanoss" } ] },
        component: { type: "application", name: "vendored", version: $version },
        properties: [ { name: "bomlens:scanoss:status", value: $status } ]
      },
      components: []
    }' > "$OUTPUT"
}

# url_host <url or host>: the host as host_of() in scanoss_client.py gives it, the one match-origin.py uses:
# lower case, no trailing dot, and the port, read as a number, only when it is not the scheme's default.
url_host() {
    "$SCANOSS_PYTHON" -I "$SCRIPT_DIR/scanoss_client.py" host "$1"
}

# The local match engine did not start (bomlens.sh said why): the identification was not done.
if [ "$LOCAL_ENGINE" = true ] && [ -n "${BOMLENS_MATCH_UNAVAILABLE:-}" ]; then
    echo "[vendored] WARN: the local match engine was not available; vendored identification was not done." >&2
    write_empty "unavailable"
    exit 0
fi
if [ "$LOCAL_ENGINE" = true ]; then
    # The engine is on the scan's private network: a proxy must not see the request. Each
    # variable keeps its own list (the client reads the lower case one first).
    _np_upper="${NO_PROXY:-}"; _np_lower="${no_proxy:-}"
    export NO_PROXY="${_np_upper:-$_np_lower}"
    export no_proxy="${_np_lower:-$_np_upper}"
    # The engine's host is the one in the address it was given (match-engine on the command line,
    # the engine's own name in the web UI).
    _engine_host="${SCANOSS_API_URL#*://}"; _engine_host="${_engine_host%%/*}"; _engine_host="${_engine_host%%:*}"
    NO_PROXY="${NO_PROXY:+$NO_PROXY,}${_engine_host:-match-engine}"
    no_proxy="${no_proxy:+$no_proxy,}${_engine_host:-match-engine}"
fi
if ! command -v scanoss-py >/dev/null 2>&1; then
    echo "[vendored] scanoss-py not installed in this image; skipping vendored identification." >&2
    echo "[vendored]   Rebuild with: docker build --build-arg SBOM_SCANOSS=true -t bomlens ./docker" >&2
    write_empty
    exit 0
fi
if ! command -v jq >/dev/null 2>&1; then
    echo "[vendored] ERROR: jq not installed in this image." >&2
    exit 1
fi
if [ ! -x "$SCANOSS_PYTHON" ]; then
    echo "[vendored] WARN: $SCANOSS_PYTHON, the Python the SCANOSS client is installed for, was not found; no vendored components." >&2
    write_empty "unavailable"
    exit 0
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
RAW="$WORK/scanoss-raw.json"

# Folders owned by a package manager or a build (their contents are already
# declared by the cdxgen scan, or are generated output). Excluding them keeps
# SCANOSS from re-identifying known dependencies as duplicate pkg:github
# components — the main over-detection risk when this option is enabled on a
# normal, package-managed project. (Name reconciliation in entrypoint.sh is the
# second line of defence for anything that slips through.)
SKIP_FOLDERS="node_modules vendor dist build target out .venv venv \
__pycache__ .gradle .m2 .git bower_components Pods .next .tox .cargo .bundle"
SKIP_ARGS=()
for d in $SKIP_FOLDERS; do SKIP_ARGS+=(--skip-folder "$d"); done
# Ignore tiny files: too little content to identify reliably, a common source of
# spurious file matches (boilerplate headers, empty stubs).
SKIP_ARGS+=(--skip-size 256)
# BomLens result folders in the tree (result-folders.sh, the list in
# BOMLENS_RESULT_FOLDERS when entrypoint.sh gives one), an earlier scan's
# results, are not fingerprinted, and each is named in the log. --skip-folder
# goes by folder name, so these go by their path, which scanoss_client.py reads
# from BOMLENS_SKIP_PATHS.
# shellcheck source=docker/lib/result-folders.sh
. "$SCRIPT_DIR/result-folders.sh"
RESULT_FOLDERS="$(result_folders_given "$SRC")"
result_folders_note vendored "$RESULT_FOLDERS" >&2

# Run SCANOSS. --skip-snippets keeps it to full-file matching (precision) and is
# faster/lighter on the API. We take the RAW result (default JSON, keyed by file
# path) rather than scanoss' own CycloneDX so we fully control which matches are
# promoted and which provenance properties are attached.
#
# --all-hidden: web-UI uploads and git clones are extracted UNDER the server's
# .uploads/ directory, and scanoss-py skips any path with a dot-prefixed
# component by default — so without this flag every uploaded/cloned source
# fingerprints zero files and never matches. The SKIP_FOLDERS list below still
# excludes .git/.gradle/etc., so this only re-includes the real source tree.
#
# --skip-settings-file: scanoss-py otherwise reads a scanoss.json from the scanned folder or the current folder,
# which can set the address that receives the fingerprints and the key. Only SCANOSS_API_URL chooses it:
# the client's own SCANOSS_SCAN_URL and SCANOSS_API_KEY variables are cleared at the start, and the key is
# given back only when SCANOSS_API_URL does not name the public OSSKB service.
# Snippet matching is off by default: whole-file matches only. SCANOSS_SNIPPETS=true also asks for partial
# matches, which the review page (snippet-review.py) shows; they never become components without a decision.
SNIPPET_ARG="--skip-snippets"
[ "${SCANOSS_SNIPPETS:-}" = "true" ] && SNIPPET_ARG=""
SENT="file hashes"
[ -n "$SNIPPET_ARG" ] || SENT="file hashes and line fingerprints"
echo "[vendored] SCANOSS: fingerprinting $SRC ($SENT only; source stays local)..."
# scanoss-py leaves a rejected request (the fingerprints) in the current folder; only those of this run are removed.
printf '%s\n' bad_request-*.txt > "$WORK/dumps-before"
# This check only chooses the message: scanoss_client.py itself keeps the key from any request to the public
# service. It reads the address the way requests does: spaces, port, percent-encoding, case and a trailing dot.
PUBLIC_URL_SET=false
API_URL_TRIMMED="$(printf '%s' "${SCANOSS_API_URL:-}" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
if [ -n "$API_URL_TRIMMED" ] && [ "$("$SCANOSS_PYTHON" -I "$SCRIPT_DIR/scanoss_client.py" public "$API_URL_TRIMMED")" = "yes" ]; then
    PUBLIC_URL_SET=true
    if [ -n "$SCAN_KEY" ]; then
        echo "[vendored] WARN: SCANOSS_API_URL names the public OSSKB service, so SCANOSS_API_KEY is not sent. To use the SCANOSS commercial service with the key, remove SCANOSS_API_URL." >&2
    fi
    SCAN_KEY=""
fi
# scanoss-py runs through scanoss_client.py, so that no request to the public service and no redirect to
# another host gets the key headers.
# The key is in that process's environment, where scanoss-py reads it, and not in its argument list.
SCAN_OK=true
# shellcheck disable=SC2086
SCANOSS_API_KEY="$SCAN_KEY" BOMLENS_SKIP_PATHS="$RESULT_FOLDERS" "$SCANOSS_PYTHON" -I "$SCRIPT_DIR/scanoss_client.py" run scan "$SRC" --all-hidden --skip-settings-file ${SNIPPET_ARG:+"$SNIPPET_ARG"} "${SKIP_ARGS[@]}" --output "$RAW" \
        ${SCANOSS_API_URL:+--apiurl "$SCANOSS_API_URL"} >"$WORK/scanoss.log" 2>&1 || SCAN_OK=false
# The client says when it cannot leave those folders out; that goes to the scan log, not only to its own.
grep -m 1 -F '[vendored] WARN: this SCANOSS client cannot leave out folders by path' "$WORK/scanoss.log" >&2 || true
for f in bad_request-*.txt; do
    if [ -f "$f" ] && ! grep -qxF -- "$f" "$WORK/dumps-before"; then rm -f -- "$f"; fi
done
if [ "$SCAN_OK" = "false" ]; then
    echo "[vendored] WARN: SCANOSS scan failed (no network / rate limit / bad endpoint); no vendored components." >&2
    # The client's last lines only say that it failed, so name the cause when the log shows one.
    # Only the error that ended the scan counts: a retried request leaves warnings behind.
    FINAL_ERROR="$(awk '/^ERROR:/ { n = NR } { line[NR] = $0 } END { for (i = n; n && i <= NR; i++) print line[i] }' "$WORK/scanoss.log")"
    # The status the service answered comes first; an earlier one may follow it ("HTTP 403, previous HTTP 410").
    HTTP_CODE="$(printf '%s\n' "$FINAL_ERROR" | grep -m 1 '^ERROR:' | grep -oE 'HTTP [45][0-9][0-9]' | head -n 1 | grep -oE '[0-9]+$' || true)"
    # The host the client contacted: the one its retry warnings name, else the one scanoss-py 1.54.3 picks
    # from the call above (SCANOSS_API_URL, then api.scanoss.com when a key was passed, else api.osskb.org).
    CONTACTED="$(grep -oE 'from https?://[^/ ]+' "$WORK/scanoss.log" | tail -n 1 | sed -E 's#^from ##' || true)"
    if [ -z "$CONTACTED" ]; then
        CONTACTED="${SCANOSS_API_URL:-}"
        if [ -z "$CONTACTED" ]; then
            if [ -n "$SCAN_KEY" ]; then CONTACTED="api.scanoss.com"; else CONTACTED="api.osskb.org"; fi
        fi
    fi
    CONTACTED="$(url_host "$CONTACTED")"
    REASON=""
    if printf '%s\n' "$FINAL_ERROR" | grep -q 'OSSKB_SUSPENDED' || { [ "$HTTP_CODE" = 410 ] && [ "$CONTACTED" = "api.osskb.org" ]; }; then
        if [ "$PUBLIC_URL_SET" = true ]; then
            echo "[vendored] WARN: the public OSSKB service is suspended. Set SCANOSS_API_URL to a self-hosted SCANOSS engine, or remove SCANOSS_API_URL (it names the public service) and set SCANOSS_API_KEY for the SCANOSS commercial service." >&2
        else
            echo "[vendored] WARN: the public OSSKB service is suspended. Set SCANOSS_API_URL to a self-hosted SCANOSS engine, or SCANOSS_API_KEY for the SCANOSS commercial service." >&2
        fi
    elif grep -q 'CERTIFICATE_VERIFY_FAILED' "$WORK/scanoss.log"; then
        echo "[vendored] WARN: the server certificate is not trusted. Behind a proxy that inspects HTTPS, set SBOM_EXTRA_CA_CERTS to its CA file and scan again." >&2
    elif printf '%s\n' "$FINAL_ERROR" | grep -qE 'ConnectTimeout|ConnectTimeoutError|connect timeout'; then
        echo "[vendored] WARN: no connection to $CONTACTED. Check the address, the port and the firewall between this computer and it." >&2
    elif [[ "$HTTP_CODE" == 5* ]]; then
        echo "[vendored] WARN: the match service is busy or unavailable (HTTP $HTTP_CODE). Scan again later." >&2
    elif [ "$HTTP_CODE" = 429 ]; then
        echo "[vendored] WARN: the match service request limit was reached (HTTP 429). Scan again later, or set SCANOSS_API_KEY." >&2
    elif [ "$HTTP_CODE" = 401 ] || [ "$HTTP_CODE" = 403 ]; then
        if [ -n "${SCANOSS_API_URL:-}" ] && [ -z "$SCAN_KEY" ]; then
            echo "[vendored] WARN: the match service refused the request (HTTP $HTTP_CODE). Set SCANOSS_API_KEY if it needs a key, or ask its operator whether this computer may use it." >&2
        else
            echo "[vendored] WARN: the match service refused the request (HTTP $HTTP_CODE). Check SCANOSS_API_KEY." >&2
        fi
    else
        REASON="$(grep -iE 'error|warning|http|capacity|limit|denied|timed? ?out' "$WORK/scanoss.log" |
            grep -vE 'Scanning analysis ran into some trouble' | tail -n 1 || true)"
    fi
    [ -n "$GIVEN_KEY" ] && REASON="${REASON//"$GIVEN_KEY"/***}"
    [ -z "$REASON" ] || echo "[vendored] WARN: scanoss-py said: ${REASON:0:300}" >&2
    write_empty "unavailable"
    exit 0
fi
if [ ! -s "$RAW" ] || ! jq empty "$RAW" >/dev/null 2>&1; then
    echo "[vendored] WARN: SCANOSS produced no usable result; no vendored components." >&2
    write_empty "unavailable"
    exit 0
fi

# Files that Autoconf, Automake, Libtool, gettext and the like copy unchanged into every project (and the
# unchanged GNU licence texts) are no evidence of a copy: they are taken out of the raw result here, once, so that
# the component list, the version lookup, the source match review and its counts are all made from the same files
# (build-tool-files.json). Nothing else filters them later, so a result written earlier is read as it is.
if LEFT_OUT="$("$SCANOSS_PYTHON" -I "$SCRIPT_DIR/snippet-review.py" drop-build-files "$RAW" 2>/dev/null)"; then
    if [ "${LEFT_OUT:-0}" -gt 0 ] 2>/dev/null; then
        echo "[vendored] $LEFT_OUT build-tool or licence file match(es) left out (they say nothing about what the project copied)."
    fi
else
    echo "[vendored] WARN: could not leave out the build-tool files; every file match is kept." >&2
fi

# Transform raw SCANOSS JSON -> CycloneDX components.
#   - keep only full-file matches (.id == "file")
#   - carry SCANOSS' cpe through when present (lets Trivy match CVEs directly;
#     normalize-sbom.sh fills the gap for libraries SCANOSS gives no cpe for)
#   - normalize the version: OSSKB returns git-tag forms (e.g. "openssl-3.0.0",
#     "v1.2.13"), which would otherwise produce a malformed CPE and miss CVEs.
#     Strip a leading "<component>-"/"<component>_" and a leading "v" before a digit.
#   - tag provenance: bomlens:layer=vendored, identifiedBy=scanoss, match %, source file
#   - dedupe by purl (fallback name@version), matching merge-sbom.sh
#
# Components are written to a file and passed to the final jq via --slurpfile, NOT
# --argjson: a large source tree yields thousands of matches, and a multi-hundred-KB
# --argjson string overflows Linux's per-argument limit (MAX_ARG_STRLEN, 128 KB),
# which would silently produce an empty/invalid SBOM on the (Linux) scanner image.
# Coverage filter (precision over noise). The free OSSKB often matches a
# widely-copied file to a downstream project that vendored the library rather than
# the canonical upstream, so a real source tree produces many one-off matches to
# unrelated forks. Group file matches by library NAME and promote a component only
# when at least SCANOSS_MIN_FILES files agree on it; single-file fork noise is
# dropped. Within a kept group the version and PURL are the consensus (most common)
# value, which also fixes per-file version disagreement. Set SCANOSS_MIN_FILES=1 to
# disable the filter (keep every single-file match). The build-tool and GNU licence files above stay out then too.
MIN_FILES="${SCANOSS_MIN_FILES:-2}"
case "$MIN_FILES" in ''|*[!0-9]*) MIN_FILES=2 ;; esac
COMPS_FILE="$WORK/comps.json"
# Files copied whole: the engine names an early release that holds each file, so with a line index the
# version is the release that holds the most of a component's matched files (snippet-versions.py components).
# A component the index cannot tell about is not listed and keeps the engine's version.
FILE_VERSIONS="$WORK/file-versions.json"
echo '{}' > "$FILE_VERSIONS"
REMOTE_INDEX=0
if [ -z "${SCANOSS_VERSION_INDEX:-}" ] && [ -n "${BOMLENS_MATCH_INDEX_VOLUME:-}" ]; then
    # A scan inside the web UI container cannot mount the installed line index. A short container of the
    # same image reads it and answers for both lookups at once (it also adds the release candidates of
    # the partial matches to $RAW); any failure keeps the engine's versions.
    REMOTE_INDEX=1
    REMOTE_ARGS=(remote --raw "$RAW" --root "$SRC" --out "$WORK/file-versions.out")
    [ "${SCANOSS_SNIPPETS:-}" != "true" ] || REMOTE_ARGS+=(--snippets)
    # In the background with wait, so a cancel (TERM) is acted on at once: the lookup removes its container.
    python3 "$SCRIPT_DIR/match-index-lookup.py" "${REMOTE_ARGS[@]}" --work "$WORK" &
    LOOKUP_PID=$!
    trap 'kill -TERM "$LOOKUP_PID" 2>/dev/null; wait "$LOOKUP_PID" 2>/dev/null; exit 143' TERM
    trap 'kill -TERM "$LOOKUP_PID" 2>/dev/null; wait "$LOOKUP_PID" 2>/dev/null; exit 130' INT
    REMOTE_RC=0; wait "$LOOKUP_PID" || REMOTE_RC=$?
    trap 'exit 143' TERM
    trap 'exit 130' INT
    if [ "$REMOTE_RC" -eq 0 ] \
            && jq -e 'type=="object"' "$WORK/file-versions.out" >/dev/null 2>&1; then
        mv "$WORK/file-versions.out" "$FILE_VERSIONS"
    fi
elif [ -n "${SCANOSS_VERSION_INDEX:-}" ]; then
    if python3 "$SCRIPT_DIR/snippet-versions.py" components "$SCANOSS_VERSION_INDEX" "$RAW" "$SRC" > "$WORK/file-versions.out" 2>/dev/null \
            && jq -e 'type=="object"' "$WORK/file-versions.out" >/dev/null 2>&1; then
        mv "$WORK/file-versions.out" "$FILE_VERSIONS"
    else
        echo "[vendored] WARN: could not read $SCANOSS_VERSION_INDEX; versions are as the engine gave them." >&2
    fi
fi
jq -c --argjson minfiles "$MIN_FILES" --slurpfile fileversions "$FILE_VERSIONS" '
    [ to_entries[]
      | .key as $file
      | .value[]?
      | select((.id // "") == "file")
      | { name: (.component // ((.purl[0]? // "") | sub("^pkg:[^/]+/"; ""))),
          version: ( (.component // "") as $c
                     | (.version // "")
                     | ltrimstr($c + "-") | ltrimstr($c + "_")
                     | sub("^[vV](?=[0-9])"; "") ),
          purl: (.purl[0]? // null),
          cpe: (.cpe[0]? // null),
          matched: (.matched // ""),
          licenses: [ .licenses[]?.name // empty ] }
      | select((.name // "") != "")
    ]
    | group_by(.name | ascii_downcase)
    | map(
        . as $g
        | ($g | length) as $files
        | select($files >= $minfiles)
        | ($g | map(.version) | map(select(. != ""))) as $vers
        | ($g | map(.purl) | map(select(. != null))) as $purls
        | (if ($purls | length) > 0 then ($purls | group_by(.) | max_by(length) | .[0]) else null end) as $purl
        | (if ($vers | length) > 0 then ($vers | group_by(.) | max_by(length) | .[0]) else "" end) as $ver
        # The releases the line index says hold the most of the files: one is the version, several are listed
        # as candidates with no version (and no cpe or purl version), as in the source match review. The engine
        # values stay in bomlens:scanoss:*, which snippet-review.py reads when a person names the release.
        | ($g[0].name) as $cname
        | ( ($fileversions[0][($cname | ascii_downcase)].versions // [])
            | map(if type == "string" then (ltrimstr($cname + "-") | ltrimstr($cname + "_") | sub("^[vV](?=[0-9])"; "")) else "" end)
            | reduce .[] as $v ([]; if index([$v]) then . else . + [$v] end) ) as $held
        | (if ($held | length) > 0 and all($held[]; . != "" and (contains(",") | not)) then $held else null end) as $fix
        | (if $fix != null and ($fix | length) == 1 then $fix[0] else null end) as $only
        | (if $fix != null and ($fix | length) > 1 then ($fix | join(",")) else null end) as $cands
        | (if $fix == null or ($purl | type) != "string" then $purl
           else $purl | sub("^(?<head>[^?#]*)@[^@/?#]*(?<rest>[?#].*)?$"; .head + (if $only != null then "@" + ($only | @uri | gsub("%2B"; "+")) else "" end) + (.rest // ""))
           end) as $outpurl
        | ($g | map(.cpe) | map(select(. != null)) | (.[0] // null)) as $enginecpe
        | $enginecpe as $cpe
        | (if $fix == null or ($cpe | type) != "string" then $cpe
           elif $only == null then null
           elif ($cpe | test("^cpe:/"))
           then ($cpe | sub("^(?<head>cpe:/[^:]*:[^:]*:[^:]*)(?::[^:]*)?(?<rest>:.*)?$"; .head + ":" + ($only | @uri) + (.rest // "")))
           elif ($cpe | test("^cpe:2\\.3:[^:]*:(?:\\\\.|[^:\\\\])*:(?:\\\\.|[^:\\\\])*:"))
           then ($cpe | sub("^(?<head>cpe:2\\.3:[^:]*:(?:\\\\.|[^:\\\\])*:(?:\\\\.|[^:\\\\])*:)(?:\\\\.|[^:\\\\])*";
                            .head + ($only | gsub("(?<c>[^A-Za-z0-9._-])"; "\\" + .c))))
           else null end) as $cpe
        | { type: "library",
            name: ($g[0].name),
            version: (if $only != null then $only elif $fix != null then "" else $ver end),
            purl: $outpurl,
            cpe: $cpe,
            licenses: ( [ $g[].licenses[]? ] | map(select(. != null and . != ""))
                        | unique | map({ license: { name: . } }) ),
            properties: ( [
                { name: "bomlens:layer",         value: "vendored" },
                { name: "bomlens:identifiedBy",  value: "scanoss" },
                { name: "bomlens:scanoss:files", value: ($files | tostring) },
                { name: "bomlens:scanoss:match", value: ($g[0].matched) },
                { name: "bomlens:scanoss:purl",  value: ($purl // "") },
                { name: "bomlens:scanoss:cpe",   value: (if $cands != null and ($enginecpe | type) == "string" then $enginecpe else "" end) },
                { name: "bomlens:versionCandidates", value: ($cands // "") }
              ] | map(select((.value // "") != "")) )
          }
        | with_entries(select(.value != null and .value != "" and .value != []))
      )
    | sort_by(.purl // ((.name // "") + "@" + (.version // "")))
' "$RAW" > "$COMPS_FILE" 2>/dev/null && TRANSFORM_OK=1 || TRANSFORM_OK=0
# Guard: ensure a valid JSON array even if the transform failed. A failed
# transform is NOT a clean "nothing vendored" result — the `?`-guarded fields
# above keep one malformed remote record from aborting the whole response, but
# an outright-invalid RAW (an OSSKB error/rate-limit body, a bad proxy) still
# lands here, and reporting that as "no-match" would be a false all-clear.
if [ ! -s "$COMPS_FILE" ] || ! jq -e 'type=="array"' "$COMPS_FILE" >/dev/null 2>&1; then
    echo '[]' > "$COMPS_FILE"; TRANSFORM_OK=0
fi

# A partial match names one file of the knowledge base, but the copied lines are usually in other releases
# too. With a line index of the releases (snippet-versions.py build) every release that fits is listed.
if [ "$REMOTE_INDEX" = 0 ] && [ -n "${SCANOSS_VERSION_INDEX:-}" ] && [ "${SCANOSS_SNIPPETS:-}" = "true" ]; then
    python3 "$SCRIPT_DIR/snippet-versions.py" annotate "$SCANOSS_VERSION_INDEX" "$RAW" "$SRC" \
        || echo "[vendored] WARN: could not read $SCANOSS_VERSION_INDEX; versions are as the engine gave them." >&2
fi

# Keep the raw match result for the review page when asked, and apply a review decisions file: code a
# person decided is their own, a coincidence or already declared leaves the list, and every group that
# still needs a decision is marked pending instead of being dropped.
if [ -n "${SCANOSS_RAW_OUT:-}" ]; then
    if cp "$RAW" "$SCANOSS_RAW_OUT" 2>/dev/null; then
        [ -z "${HOST_UID:-}" ] || chown "$HOST_UID:${HOST_GID:-$HOST_UID}" "$SCANOSS_RAW_OUT" 2>/dev/null || true
    else
        echo "[vendored] WARN: could not write $SCANOSS_RAW_OUT" >&2
    fi
fi
if [ -n "${SCANOSS_DECISIONS:-}" ] && [ -f "$SCANOSS_DECISIONS" ] && [ "$TRANSFORM_OK" = "1" ]; then
    if python3 "$SCRIPT_DIR/snippet-review.py" apply "$COMPS_FILE" "$RAW" "$SCANOSS_DECISIONS" --root "$SRC" > "$WORK/reviewed.json" \
            && jq -e 'type=="array"' "$WORK/reviewed.json" >/dev/null 2>&1; then
        mv "$WORK/reviewed.json" "$COMPS_FILE"
        # Tell entrypoint.sh the decisions were applied (the result manifest's vendored step).
        [ -z "${VENDORED_DECISIONS_APPLIED_FILE:-}" ] || echo 1 > "$VENDORED_DECISIONS_APPLIED_FILE" 2>/dev/null || true
    else
        echo "[vendored] WARN: could not apply $SCANOSS_DECISIONS; keeping every match." >&2
    fi
fi

NCOMP=$(jq 'length' "$COMPS_FILE" 2>/dev/null || echo 0)
# matched when SCANOSS returned full-file hits; no-match when the search ran
# cleanly but found nothing vendored; unavailable when the search or its
# response could not be processed (so the UI prompts a retry instead of a
# reassuring all-clear). The earlier network/auth failure paths also set
# "unavailable".
if [ "${NCOMP:-0}" -gt 0 ]; then SCANOSS_STATUS="matched"
elif [ "${TRANSFORM_OK:-0}" = "0" ]; then SCANOSS_STATUS="unavailable"
else SCANOSS_STATUS="no-match"; fi

jq -n \
    --slurpfile comps "$COMPS_FILE" \
    --arg version "$VERSION" \
    --arg ts "$GEN_AT" \
    --arg status "$SCANOSS_STATUS" \
    --arg spec "$CDX_SPEC_VERSION" '
{
  bomFormat: "CycloneDX",
  specVersion: $spec,
  version: 1,
  metadata: {
    timestamp: $ts,
    tools: { components: [ { type: "application", name: "scanoss" } ] },
    properties: [ { name: "bomlens:scanoss:status", value: $status } ]
  },
  components: $comps[0]
}' > "$OUTPUT"

echo "[vendored] SBOM written: $OUTPUT (vendored components=${NCOMP})"
