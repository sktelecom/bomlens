#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# registry-auth.sh <file> - check the registry credentials of an image scan.
#
# <file> is a Docker config file (config.json) with the credentials for the
# registry of the image under scan (BOMLENS_REGISTRY_AUTH_FILE; the engine
# runner mounts its registry-auth role there). entrypoint.sh gives the reads
# of the image, syft and Trivy, DOCKER_CONFIG set to the file's folder when
# this check accepts it. Both read config.json in that folder and nothing
# else there.
#
# Prints one caller_config entry as JSON on stdout:
#   {"role":"registry-auth","status":..., "reason":..., "hosts":[...]}
# with status applied (hosts: the registry hosts it holds credentials for),
# not_found, unreadable (not-a-file, no-read-permission) or refused (a reason
# below). Neither a user name nor any credential value is printed, here or
# in an error. Exits 0, and 2 when jq or python3 is missing.
#
# Refused:
#   registry-auth-file-name     the file is not named config.json, the only
#                               name syft and Trivy read under DOCKER_CONFIG
#   registry-auth-too-large     over 1 MiB
#   registry-auth-not-json      not a JSON object
#   registry-auth-key-conflict  two keys of one object that are the same name
#                               but for case (or the same key twice): Go would
#                               take the last, or merge two objects
#   registry-auth-key-non-ascii an object key with a non-ASCII character: Go
#                               matches some (U+017F, U+212A) to ASCII letters
#   registry-auth-creds-store   credsStore is set, under any spelling of the
#                               key (CredsStore): syft and Trivy would run a
#   registry-auth-cred-helpers  docker-credential-* program, or credHelpers
#                               (any spelling) names one; the image has none, and a program
#                               run from the file is not what a scan should do
#   registry-auth-no-auths      no auths object (a legacy .dockercfg file, the
#                               key of a kubernetes.io/dockercfg Secret, has
#                               none)
#   registry-auth-host-invalid  an auths key that is not a registry host
#                               ([scheme://]host[:port][/path])
#   registry-auth-auth-invalid  an auth value that is not base64 of
#                               user:password with both parts non-empty
#   registry-auth-no-credentials  no auths entry holds a credential (auth,
#                               username and password, identitytoken or
#                               registrytoken)
set -u

FILE="${1:-}"
MAX_BYTES=1048576

command -v jq >/dev/null 2>&1 || exit 2
command -v python3 >/dev/null 2>&1 || exit 2

emit() {  # emit <status> [reason] [hosts-json]
    jq -nc --arg s "$1" --arg r "${2:-}" --argjson h "${3:-[]}" \
        '{role: "registry-auth", status: $s, reason: (if $r == "" then null else $r end)}
         + (if ($h | length) > 0 then {hosts: $h} else {} end)'
    exit 0
}

[ -n "$FILE" ] || emit not_found
case "${FILE##*/}" in config.json) ;; *) emit refused registry-auth-file-name ;; esac
[ -e "$FILE" ] || emit not_found
[ -f "$FILE" ] || emit unreadable not-a-file
[ -r "$FILE" ] || emit unreadable no-read-permission
size="$(wc -c < "$FILE" 2>/dev/null | tr -d '[:space:]')" || emit unreadable no-read-permission
[ -n "$size" ] || emit unreadable no-read-permission
[ "$size" -le "$MAX_BYTES" ] || emit refused registry-auth-too-large

# registry-auth-check.py reads the file as syft and Trivy do (Go matches a
# key to a field whatever its case) and decides; it prints "<status>
# <reason>" and, when applied, the hosts as a JSON array on the next line.
verdict="$(python3 -I "$(dirname "${BASH_SOURCE[0]}")/registry-auth-check.py" "$FILE" 2>/dev/null)" \
    || emit refused registry-auth-not-json

status="$(printf '%s\n' "$verdict" | sed -n '1s/ .*//p')"
reason="$(printf '%s\n' "$verdict" | sed -n '1s/^[^ ]* //p')"
[ "$reason" = "-" ] && reason=""
case "$status" in
    applied) emit applied "" "$(printf '%s\n' "$verdict" | sed -n '2p')" ;;
    refused) emit refused "$reason" ;;
    *) emit refused registry-auth-not-json ;;
esac
