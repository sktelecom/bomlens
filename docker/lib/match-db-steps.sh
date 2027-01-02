#!/bin/sh
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# match-db-steps.sh: the steps of --install-match-db that run inside a
# container. docker/lib/match-db.sh mounts this file read-only, so it does not
# depend on the image version. POSIX sh; the images ship dash or bash.
#
#   copy <src> <stage>                       copy a bundle folder into the staging volume
#   download <repo> <edition> <stage> [list] download a bundle from the latest release
#   verify <stage> <family> <idre> <issuer> [edition]
#                                            signature, hashes, manifest; prints KEY=value
#   space <dir>                              prints FREE_BYTES=<bytes free on that filesystem>
#   unpack <stage> <target> <edition> <part>...
#   ready <target> <sha256>                  writes READY last, by rename
#   state <target>                           prints READY=<sha256>, or READY=none
#   probe <stage> <url> <edition>            asks the engine about the manifest's probe files
#
# A failure prints "ERROR: <cause>" on stderr and exits 1.
set -u

TRUSTED_ROOT="${MATCH_DB_TRUSTED_ROOT:-/usr/share/bomlens/sigstore-trusted-root.json}"

die() { echo "ERROR: $*" >&2; exit 1; }

# A name taken from the bundle: one path component, no leading dot or dash.
safe_name() {
    case "$1" in
        ''|-*|.*|*[!A-Za-z0-9._-]*) return 1 ;;
    esac
    [ "${#1}" -le 128 ]
}

sha_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | cut -d' ' -f1
    else shasum -a 256 < "$1" | cut -d' ' -f1; fi
}

# Copies only what the bundle's own SHA256SUMS names (plus the signature), so a
# file that is not listed is never opened. The list is verified later, in the
# staging copy.
cmd_copy() {
    src="$1"; stage="$2"; n=0
    [ -d "$src" ] || die "the bundle folder is not readable inside the container"
    [ -f "$src/SHA256SUMS" ] && [ ! -L "$src/SHA256SUMS" ] || die "SHA256SUMS is missing from the bundle folder"
    cp "$src/SHA256SUMS" "$stage/SHA256SUMS" || die "copying SHA256SUMS into the staging volume failed (disk full?)"
    names="SHA256SUMS"
    while IFS= read -r line || [ -n "$line" ]; do
        name="${line#*  }"
        safe_name "$name" || die "SHA256SUMS lists an unsafe file name"
        [ -f "$src/$name" ] && [ ! -L "$src/$name" ] || die "$name is listed but is not a regular file in the bundle folder"
        n=$((n + 1))
        [ "$n" -le 200 ] || die "SHA256SUMS lists more than 200 files"
        cp "$src/$name" "$stage/$name" || die "copying $name into the staging volume failed (disk full?)"
        names="$names $name"
    done < "$stage/SHA256SUMS"
    if [ -f "$src/SHA256SUMS.sigstore.json" ] && [ ! -L "$src/SHA256SUMS.sigstore.json" ]; then
        cp "$src/SHA256SUMS.sigstore.json" "$stage/SHA256SUMS.sigstore.json" || die "copying the signature failed"
        names="$names SHA256SUMS.sigstore.json"
    fi
    # The check runs as a user without rights to a file that is private to its owner.
    chmod 0644 "$stage"/* || die "could not set the mode of the staged files"
    for f in "$src"/* "$src"/.[!.]*; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        case " $names " in *" ${f##*/} "*) ;; *) echo "NOTE: ignored, not in SHA256SUMS (not opened): ${f##*/}" >&2 ;; esac
    done
}

curl_get() {
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
        --retry 3 --connect-timeout 30 "$@"
}

# curl_code <file> <url>: writes the body to <file> and prints the HTTP status; a transport failure
# (DNS, timeout, TLS) prints the curl exit code and fails.
curl_code() {
    cc_out="$(curl --proto '=https' --tlsv1.2 --silent --show-error --location --retry 3 --connect-timeout 30 \
        --output "$1" --write-out '%{http_code}' "$2")" && { echo "$cc_out"; return 0; }
    echo "$?"; return 1
}

cmd_download() {
    repo="$1"; edition="$2"; stage="$3"; listonly="${4:-}"
    final="$(curl_get --output /dev/null --write-out '%{url_effective}' "https://github.com/$repo/releases/latest")" \
        || die "could not reach github.com to find the latest release"
    case "$final" in
        */releases/tag/*) tag="${final##*/releases/tag/}" ;;
        *) die "no release of the match database is published yet; until one is, it can be installed only from a bundle folder (--match-db-from <folder>)" ;;
    esac
    safe_name "$tag" || die "the release tag is not a plain name"
    base="https://github.com/$repo/releases/download/$tag"
    echo "TAG=$tag"
    # Only an HTTP 404 says the release has no such bundle; a timeout, a DNS failure, 403 or 5xx is an error.
    code="$(curl_code "$stage/SHA256SUMS" "$base/$edition-SHA256SUMS")" || die "could not fetch the $edition bundle list of release $tag (curl: $code)"
    case "$code" in
        200) ;;
        404) rm -f "$stage/SHA256SUMS"; die "the $edition bundle is not part of release $tag" ;;
        *) rm -f "$stage/SHA256SUMS"; die "could not fetch the $edition bundle list of release $tag (HTTP $code)" ;;
    esac
    echo "LIST_SHA=$(sha_of "$stage/SHA256SUMS")"
    [ "$listonly" = list ] && return 0
    curl_get --output "$stage/SHA256SUMS.sigstore.json" "$base/$edition-SHA256SUMS.sigstore.json" \
        || die "the signature of the $edition bundle is not part of release $tag"
    while IFS= read -r line || [ -n "$line" ]; do
        name="${line#*  }"
        safe_name "$name" || die "unsafe file name in the bundle list: $name"
        curl_get --output "$stage/$name.part" "$base/$edition-$name" || die "download of $name failed"
        mv "$stage/$name.part" "$stage/$name" || die "could not place $name"
    done < "$stage/SHA256SUMS"
}

cmd_verify() {
    stage="$1"; family="$2"; idre="$3"; issuer="$4"; want="${5:-}"
    cd "$stage" || die "the staging volume is not readable"
    for f in SHA256SUMS SHA256SUMS.sigstore.json manifest.json; do
        [ -f "$f" ] && [ ! -L "$f" ] || die "$f is missing from the bundle"
    done

    # Without this file cosign asks the network, which this container does not have, and the error reads as a bad signature.
    [ -s "$TRUSTED_ROOT" ] || die "this scanner image has no Sigstore trust root ($TRUSTED_ROOT), so it cannot check signatures offline; use a newer image"
    if ! cosign verify-blob --bundle SHA256SUMS.sigstore.json \
            --certificate-identity-regexp "$idre" --certificate-oidc-issuer "$issuer" \
            --trusted-root "$TRUSTED_ROOT" SHA256SUMS >"${TMPDIR:-/tmp}/cosign.out" 2>&1; then
        die "the signature of SHA256SUMS is not valid for this project, or the trust root in this scanner image is outdated (use a newer image) ($(tail -n 2 "${TMPDIR:-/tmp}/cosign.out" | tr '\n' ' ' | cut -c1-300))"
    fi

    # The signed list: "<64 hex>  <name>", every name a plain file name.
    listed=""; count=0
    while IFS= read -r line || [ -n "$line" ]; do
        h="${line%%  *}"; name="${line#*  }"
        [ "$line" = "$h  $name" ] && [ "${#h}" -eq 64 ] || die "SHA256SUMS has a line that is not '<sha256>  <name>'"
        case "$h" in *[!0-9a-f]*) die "SHA256SUMS has a line that is not '<sha256>  <name>'" ;; esac
        safe_name "$name" || die "SHA256SUMS lists an unsafe file name"
        case "$name" in SHA256SUMS|SHA256SUMS.sigstore.json) die "SHA256SUMS lists $name" ;; esac
        case " $listed " in *" $name "*) die "SHA256SUMS lists $name twice" ;; esac
        listed="$listed $name"; count=$((count + 1))
        [ "$count" -le 200 ] || die "SHA256SUMS lists more than 200 files"
        [ -f "$name" ] && [ ! -L "$name" ] || die "$name is listed but missing from the bundle"
        [ "$(sha_of "$name")" = "$h" ] || die "the SHA-256 of $name does not match the signed list"
    done < SHA256SUMS
    case " $listed " in *" manifest.json "*) ;; *) die "manifest.json is not in the signed list" ;; esac

    for f in ./* ./.[!.]*; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        f="${f#./}"
        case " $listed SHA256SUMS SHA256SUMS.sigstore.json " in *" $f "*) ;; *) echo "NOTE: ignored, not in the signed list: $f" >&2 ;; esac
    done

    jq -e '.format == 1' manifest.json >/dev/null 2>&1 || die "manifest.json: format is not 1"
    edition="$(jq -r '.edition // empty' manifest.json 2>/dev/null)"
    case "$edition" in file|full|index) ;; *) die "manifest.json: edition is not file, full or index" ;; esac
    [ -z "$want" ] || [ "$want" = "$edition" ] || die "manifest.json says edition $edition, expected $want"
    version="$(jq -r '.version // empty' manifest.json 2>/dev/null)"
    case "$version" in ''|[!0-9A-Za-z]*|*[!0-9A-Za-z._-]*) die "manifest.json: version is not a plain version string" ;; esac
    [ "${#version}" -le 32 ] || die "manifest.json: version is too long"
    fam="$(jq -r '.engineFamily // empty' manifest.json 2>/dev/null)"
    [ "$fam" = "$family" ] || die "this database is for engine family '$fam' but this BomLens installs '$family'"
    jq -e '(.unpackedBytes | type) == "number" and .unpackedBytes > 0 and .unpackedBytes < 1e15 and (.unpackedBytes | floor) == .unpackedBytes' \
        manifest.json >/dev/null 2>&1 || die "manifest.json: unpackedBytes is not a positive whole number"
    bytes="$(jq -r '.unpackedBytes | floor | tostring' manifest.json)"

    if [ "$edition" != index ]; then
        jq -e '(.probe | type) == "array" and (.probe | length) >= 1 and (.probe | length) <= 50
               and all(.probe[]; (.wfp | type) == "string" and (.wfp | test("^file=[0-9a-f]{32},[0-9]+,[^[:cntrl:]]+$"))
                                 and (.component | type) == "string" and (.component | test("^[A-Za-z0-9._+@/-]{1,100}$")))' \
            manifest.json >/dev/null 2>&1 || die "manifest.json: probe is missing or malformed"
        [ "$edition" != full ] || jq -e '.snippetProbe != null' manifest.json >/dev/null 2>&1 \
            || die "manifest.json: the full edition needs a snippetProbe"
        jq -e '(.snippetProbe == null) or ((.snippetProbe.wfp | type) == "string" and (.snippetProbe.wfp | length) < 100000
               and (.snippetProbe.wfp | startswith("file=")) and (.snippetProbe.component | test("^[A-Za-z0-9._+@/-]{1,100}$")))' \
            manifest.json >/dev/null 2>&1 || die "manifest.json: snippetProbe is malformed"
    fi

    # The payload: parts numbered from 000 without a gap, or one .sqlite3.xz.
    payload=""
    for name in $(printf '%s\n' $listed | LC_ALL=C sort); do
        [ "$name" = manifest.json ] && continue
        payload="$payload $name"
    done
    payload="${payload# }"
    [ -n "$payload" ] || die "the signed list has no data files"
    if [ "$edition" = index ]; then
        case "$payload" in
            *" "*) die "an index bundle holds exactly one .sqlite3.xz file" ;;
            *.sqlite3.xz) ;;
            *) die "an index bundle holds exactly one .sqlite3.xz file" ;;
        esac
    else
        prefix=""; i=0
        for name in $payload; do
            case "$name" in
                *.tar.xz.[0-9][0-9][0-9]) ;;
                *) die "the signed list holds $name, which is not a .tar.xz.NNN part" ;;
            esac
            p="${name%.[0-9][0-9][0-9]}"
            [ -n "$prefix" ] || prefix="$p"
            [ "$p" = "$prefix" ] || die "the parts do not share one name"
            want_name="$prefix.$(printf '%03d' "$i")"
            [ "$name" = "$want_name" ] || die "part $(printf '%03d' "$i") is missing (parts are numbered from 000 without a gap)"
            i=$((i + 1))
        done
    fi

    echo "EDITION=$edition"
    echo "VERSION=$version"
    echo "UNPACKED_BYTES=$bytes"
    echo "BUNDLE_SHA=$(sha_of SHA256SUMS)"
    echo "PAYLOAD=$payload"
}

cmd_space() {
    df -Pk "$1" 2>/dev/null | awk 'NR == 2 { printf "FREE_BYTES=%.0f\n", $4 * 1024 }'
}

cmd_unpack() {
    stage="$1"; target="$2"; edition="$3"; shift 3
    [ "$#" -gt 0 ] || die "no data files to unpack"
    t="$(mktemp -d)" || die "no scratch space"
    umask 022
    if [ "$edition" = index ]; then
        out="$target/versions.sqlite3"
        ( cd "$stage" && xz -dc -- "$1" ) > "$out.tmp" || die "decompressing the index failed"
        [ "$(head -c 15 "$out.tmp")" = "SQLite format 3" ] || die "the index is not an SQLite file"
        mv "$out.tmp" "$out" || die "could not place the index"
        return 0
    fi
    # Each stage of cat | xz | tar reports its own exit code, so a failure
    # in the first stages cannot hide behind tar's.
    ( cd "$stage" && cat -- "$@"; echo $? > "$t/rc1" ) \
        | ( xz -dc -T0; echo $? > "$t/rc2" ) \
        | ( tar --sparse --no-same-owner --no-same-permissions -xvvf - -C "$target" > "$t/list"; echo $? > "$t/rc3" )
    for n in 1 2 3; do
        rc="$(cat "$t/rc$n" 2>/dev/null)"
        [ "$rc" = 0 ] && continue
        case "$n" in 1) what="reading the parts" ;; 2) what="decompressing" ;; *) what="extracting" ;; esac
        die "unpacking failed while $what (exit ${rc:-unknown})"
    done
    # Only regular files and folders below oss/.
    bad="$(awk '
        { t = substr($0, 1, 1); name = $0
          for (i = 0; i < 5; i++) sub(/^[^ ]+ +/, "", name)
          if (t != "-" && t != "d" && t != "S") { print "entry type " t ": " name; exit }
          if (name != "oss" && name != "oss/" && index(name, "oss/") != 1) { print "entry outside oss/: " name; exit }
          if (name ~ /(^|\/)\.\.(\/|$)/) { print "entry with ..: " name; exit } }' "$t/list")"
    [ -z "$bad" ] || die "the archive holds an unsafe $bad"
    [ -z "$(find "$target" -mindepth 1 \( -type l -o ! -type f ! -type d \) 2>/dev/null | head -n 1)" ] \
        || die "the archive produced a link or a special file"
    [ -z "$(find "$target" -mindepth 1 -maxdepth 1 ! -name oss 2>/dev/null | head -n 1)" ] \
        || die "the archive produced entries outside oss/"
    [ -s "$target/oss/version.json" ] || die "the archive has no oss/version.json"
}

cmd_ready() {
    printf '%s\n' "$2" > "$1/.READY.tmp" || die "could not write READY"
    # The data first: after a power loss READY must not stand on files that were never written out.
    sync || die "could not write the data to disk"
    mv "$1/.READY.tmp" "$1/READY" || die "could not place READY"
}

cmd_state() {
    [ -d "$1" ] || die "the volume is not readable"
    h=""
    # "none" allows deleting the volume, so it is said only after the folder was listed without READY.
    names="$(ls -A "$1")" || die "the volume cannot be listed"
    printf '%s\n' "$names" | grep -qx READY && { h="$(head -n 1 "$1/READY")" || die "READY is not readable"; }
    case "$h" in *[!0-9a-f]*) h="" ;; esac
    [ "${#h}" -eq 64 ] || h=none
    echo "READY=$h"
}

cmd_probe() {
    stage="$1"; url="$2"; edition="$3"
    t="$(mktemp -d)" || die "no scratch space"
    jq -r '.probe[].wfp' "$stage/manifest.json" > "$t/probe.wfp"
    ask() { # <wfp file> -> response in $t/r.json, retried until the deadline
        end=$(( $(date +%s) + 60 ))
        while :; do
            if curl --silent --noproxy '*' --max-time 20 --fail -F "file=@$1" -o "$t/r.json" "$url" 2>/dev/null \
               && jq -e 'type == "object"' "$t/r.json" >/dev/null 2>&1; then return 0; fi
            [ "$(date +%s)" -lt "$end" ] || return 1
            sleep 0.5
        done
    }
    ask "$t/probe.wfp" || die "the engine did not answer the probe request within 60 seconds"
    miss="$(jq -r --slurpfile m "$stage/manifest.json" '
        . as $r | $m[0].probe[]
        | (.wfp | split(",")[2:] | join(",")) as $p | .component as $c
        | select((($r[$p] // []) | map(.component) | index($c)) == null) | $c' "$t/r.json" 2>/dev/null)" \
        || die "the engine's answer to the probe request cannot be read"
    miss="$(printf '%s' "$miss" | head -n 3 | tr '\n' ' ')"
    [ -z "$miss" ] || die "the engine did not identify the probe file(s): $miss"
    if [ "$edition" = full ]; then
        jq -r '.snippetProbe.wfp' "$stage/manifest.json" > "$t/snippet.wfp"
        ask "$t/snippet.wfp" || die "the engine did not answer the snippet probe request"
        path="$(jq -r '.snippetProbe.wfp | split("\n")[0] | split(",")[2:] | join(",")' "$stage/manifest.json")"
        comp="$(jq -r '.snippetProbe.component' "$stage/manifest.json")"
        jq -e --arg p "$path" --arg c "$comp" '(.[$p] // []) | map(.component) | index($c) != null' "$t/r.json" >/dev/null 2>&1 \
            || die "the engine did not identify the snippet probe as $comp"
    fi
}

# ask <url> <seconds>: a lookup for a file that is not in any database. Succeeds
# when the engine answers with a JSON object (an empty one is the normal answer),
# and fails when it does not within the time given.
cmd_ask() {
    url="$1"; secs="$2"
    case "$secs" in ''|*[!0-9]*) die "bad time limit" ;; esac
    t="$(mktemp -d)" || die "no scratch space"
    echo "file=00000000000000000000000000000000,1,bomlens-ready-check.txt" > "$t/q.wfp"
    end=$(( $(date +%s) + secs ))
    while :; do
        if curl --silent --noproxy '*' --max-time 5 --fail -F "file=@$t/q.wfp" -o "$t/r.json" "$url" 2>/dev/null \
           && jq -e 'type == "object"' "$t/r.json" >/dev/null 2>&1; then return 0; fi
        [ "$(date +%s)" -lt "$end" ] || die "the engine did not answer"
        sleep 0.3
    done
}

# empty <dir>: EMPTY=yes when the folder holds nothing at all.
cmd_empty() {
    [ -d "$1" ] || die "the volume is not readable"
    names="$(ls -A "$1")" || die "the volume cannot be listed"
    if [ -z "$names" ]; then echo "EMPTY=yes"; else echo "EMPTY=no"; fi
}

sub="${1:-}"; [ "$#" -eq 0 ] || shift
case "$sub" in
    copy) [ "$#" -eq 2 ] || die "usage: copy <src> <stage>"; cmd_copy "$@" ;;
    download) [ "$#" -ge 3 ] || die "usage: download <repo> <edition> <stage> [list]"; cmd_download "$@" ;;
    verify) [ "$#" -ge 4 ] || die "usage: verify <stage> <family> <idre> <issuer> [edition]"; cmd_verify "$@" ;;
    space) [ "$#" -eq 1 ] || die "usage: space <dir>"; cmd_space "$@" ;;
    unpack) [ "$#" -ge 4 ] || die "usage: unpack <stage> <target> <edition> <part>..."; cmd_unpack "$@" ;;
    ready) [ "$#" -eq 2 ] || die "usage: ready <target> <sha256>"; cmd_ready "$@" ;;
    state) [ "$#" -eq 1 ] || die "usage: state <target>"; cmd_state "$@" ;;
    ask) [ "$#" -eq 2 ] || die "usage: ask <url> <seconds>"; cmd_ask "$@" ;;
    empty) [ "$#" -eq 1 ] || die "usage: empty <dir>"; cmd_empty "$@" ;;
    probe) [ "$#" -eq 3 ] || die "usage: probe <stage> <url> <edition>"; cmd_probe "$@" ;;
    *) die "unknown step '$sub'" ;;
esac
