#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# source-detect.sh — shared language detection + cdxgen image selection.
#
# Sourced by BOTH scripts/bomlens.sh (host CLI) and docker/entrypoint.sh
# (web UI source scan inside the scanner image). Keeping the logic here means
# the CLI and the UI pick the same cdxgen language image, so a source scan
# resolves transitive dependencies identically on both paths.
#
# Defaults use ${VAR:-default} so a caller that already exported these (the CLI)
# keeps its values; a caller that did not (the UI) gets the defaults.

# Exact release tags, not the floating major tag: cdxgen rebuilds its v13
# images nightly from the main branch, so a "v13" pull can change the SBOM
# between two scans of the same tree (the 2026-10-05 build began listing every
# LICENSE file under node_modules/ as a component). Bump both together.
# renovate: datasource=docker depName=ghcr.io/cdxgen/cdxgen
CDXGEN_TAG="${CDXGEN_TAG:-13.9.0}"                               # cdxgen language image tag
# renovate: datasource=docker depName=ghcr.io/cdxgen/cdxgen
CDXGEN_ALLINONE="${CDXGEN_ALLINONE:-ghcr.io/cdxgen/cdxgen:13.9.0}"
# Where the cdxgen images are pulled from: everything before the image name.
# A registry mirror (a network with no route to ghcr.io) sets its own, for
# example registry.example/mirror/cdxgen/; the names, the tag and, in the
# execution plan, the digests stay the same.
CDXGEN_IMAGE_PREFIX="${CDXGEN_IMAGE_PREFIX:-ghcr.io/cdxgen/}"
case "$CDXGEN_IMAGE_PREFIX" in */) ;; *) CDXGEN_IMAGE_PREFIX="$CDXGEN_IMAGE_PREFIX/" ;; esac
# A local name, not a registry one: the Android SDK is not open source and its
# terms bar redistributing it, so this image is built on the machine that uses
# it rather than published. bomlens.sh prints the build command when it is
# missing. Point this at a registry to use an image built elsewhere, including
# the ones published before this changed (ghcr.io/sktelecom/bomlens-android-sdk).
ANDROID_IMAGE_PREFIX="${ANDROID_IMAGE_PREFIX:-bomlens-android-sdk}"
ANDROID_API_DEFAULT="${ANDROID_API_DEFAULT:-34}"
# cdxgen does not resolve dependency licenses by default, leaving the SBOM (and
# the NOTICE derived from it) without license data. FETCH_LICENSE=true makes
# cdxgen look up each component's license. On by default; set FETCH_LICENSE=false
# to skip the extra network lookups for a faster, license-sparse scan.
FETCH_LICENSE="${FETCH_LICENSE:-true}"

# Source-scan options that build-prep.sh reads. build-prep runs inside the cdxgen
# container, so every path that starts it (bomlens.sh stage 1, the web UI
# container, generate_sbom_cdxgen in entrypoint.sh) passes these on by name.
# docker skips a name-only -e whose variable is unset.
# The proxy variables reach the package managers cdxgen runs; passed on with
# the options above.
PROXY_ENV_NAMES="HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy"
# The CA bundle of a proxy that inspects TLS, a path inside the container
# (extra-ca.sh). The CLI never passes the host's own value on: it mounts
# SBOM_EXTRA_CA_CERTS at EXTRA_CA_TARGET and sets the variable itself
# (extra_ca_mount). The web UI container passes on the value it was given,
# and its sibling containers see the file through --volumes-from.
EXTRA_CA_ENV_NAMES="BOMLENS_EXTRA_CA_CERTS"
# shellcheck disable=SC2034  # read by bomlens.sh
EXTRA_CA_TARGET="/bomlens-ca/extra.pem"
BUILD_PREP_ENV_NAMES="BOMLENS_KEEP_BUILD_OUTPUT BOMLENS_MAVEN_FULL_GRAPH BOMLENS_MAVEN_INCLUDE_PROVIDED BOMLENS_ANDROID_FULL_GRAPH BOMLENS_ANDROID_R8 BOMLENS_GRADLE_FULL_GRAPH BOMLENS_GRADLE_USER_CACHE BOMLENS_NODE_FULL_GRAPH BOMLENS_PHP_FULL_GRAPH BOMLENS_INCLUDE_NON_SHIPPED BOMLENS_INCLUDE_DEV_DEPENDENCIES BOMLENS_NO_COPYRIGHT BOMLENS_NO_CARGO_LICENSE BOMLENS_NO_AI_USAGE BOMLENS_AI_USAGE_TIMEOUT BOMLENS_PREP_TIMEOUT BOMLENS_LICENSE_PROBE_TIMEOUT BOMLENS_LICENSE_FETCH_TIMEOUT BOMLENS_BUILD_TOOL BOMLENS_MAVEN_ARGS BOMLENS_MAVEN_USER_REPOSITORY BOMLENS_MAVEN_PROBE_TIMEOUT BOMLENS_PYTHON_VENV BOMLENS_NODE_INSTALLED_LOCK BOMLENS_GO_TARGET_PLATFORM"

# Settings for the network the post-processing container reaches: the proxy,
# where Trivy gets its vulnerability database (a mirror, or a cache with the
# update skipped) and the EPSS and KEV lookups (off, or a mirror), and which
# Go vulnerability database export it reads (BOMLENS_GO_VULNDB*). Passed on
# by name, so a value is never on a command line.
STAGE2_NETWORK_ENV_NAMES="$PROXY_ENV_NAMES $EXTRA_CA_ENV_NAMES TRIVY_DB_REPOSITORY TRIVY_JAVA_DB_REPOSITORY TRIVY_SKIP_DB_UPDATE TRIVY_SKIP_JAVA_DB_UPDATE TRIVY_OFFLINE_SCAN TRIVY_USERNAME TRIVY_PASSWORD TRIVY_REGISTRY_TOKEN TRIVY_INSECURE BOMLENS_TRIVY_DB_MAX_AGE_DAYS BOMLENS_GRYPE_DB_MAX_AGE_DAYS GRYPE_DB_UPDATE_URL BOMLENS_GO_VULNDB BOMLENS_GO_VULNDB_PATH BOMLENS_GO_VULNDB_MAX_AGE_DAYS BOMLENS_GO_VULNDB_URL KEV_URL EPSS_API COCOAPODS_CDN_URL COCOAPODS_LICENSE_BUDGET"

# Prints "-e NAME" for the names above and for any other TRIVY_* variable set
# here, except TRIVY_CACHE_DIR: a path on this host means nothing in the
# container (the CLI mounts a cache folder with SBOM_TRIVY_CACHE instead).
# Names only, safe inside the eval'd docker command.
stage2_network_env_args() {
    local n out=""
    for n in $(_passable_names $STAGE2_NETWORK_ENV_NAMES) $(compgen -e | grep '^TRIVY_' | grep -vx 'TRIVY_CACHE_DIR' || true); do
        case " $out " in *" -e $n "*) ;; *) out="$out -e $n" ;; esac
    done
    printf '%s' "${out# }"
}

# The names given, less a proxy set to this machine's own loopback address
# (a local authenticating proxy at 127.0.0.1 or localhost): inside a container
# that address is the container itself, so the proxy Docker sets up for its
# containers is left to apply instead.
_passable_names() {
    local n v
    for n in "$@"; do
        case "$n" in
            HTTP_PROXY|HTTPS_PROXY|http_proxy|https_proxy)
                v="${!n:-}"
                case "$v" in
                    *://127.*|127.*|*://localhost|*://localhost[:/]*|localhost|localhost[:/]*|*://\[::1\]*|\[::1\]*) continue ;;
                esac ;;
        esac
        printf '%s\n' "$n"
    done
}

# mask_log_stream [-u]: copy standard input to standard output with what can
# identify a credential masked: the user and password of a URL
# (scheme://user:pass@ becomes scheme://***@, a password that holds an @
# included), the value of an Authorization header, a Bearer or Basic
# credential, the value given to a token, password, secret or API key name
# (npmrc _authToken and _password too), the value of an npmrc _auth, and the
# text of a <password>, <passphrase>, <token> or <secret> element (Maven
# settings.xml). -u reads and writes a line at a time, for a live log.
mask_log_stream() {
    local q="[\"']" u=()
    [ "${1:-}" = "-u" ] && u=(-u)
    sed -E ${u[@]+"${u[@]}"} \
        -e "s#([A-Za-z][A-Za-z0-9+.-]*://)[^/[:space:]\"']+@#\\1***@#g" \
        -e "s#([Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]${q}?[[:space:]]*[:=][[:space:]]*${q}?)([A-Za-z]+[[:space:]]+)?[^[:space:]\"',;]+#\\1\\2***#g" \
        -e "s#([Bb][Ee][Aa][Rr][Ee][Rr]|[Bb][Aa][Ss][Ii][Cc])[[:space:]]+[A-Za-z0-9._~+/=-]{8,}#\\1 ***#g" \
        -e "s#(([Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]|_[Aa][Uu][Tt][Hh])${q}?[[:space:]]*[:=][[:space:]]*${q}?)[^[:space:]\"',;&]+#\\1***#g" \
        -e "s#(<(password|passphrase|token|secret|Password|Passphrase|Token|Secret)>)[^<]+(</)#\\1***\\3#g"
}

# mask_log_secrets <in> <out>: mask_log_stream for a file kept beside the
# outputs. Returns non-zero (and writes nothing) when sed fails.
mask_log_secrets() {
    mask_log_stream < "$1" > "$2.tmp" 2>/dev/null && mv "$2.tmp" "$2" && return 0
    rm -f "$2.tmp"
    return 1
}

# Prints "-e NAME" for each name above. Names only, never values, so the output
# is safe to splice into the eval'd docker command in bomlens.sh.
build_prep_env_args() {
    local n out=""
    for n in $BUILD_PREP_ENV_NAMES $(_passable_names $PROXY_ENV_NAMES) $EXTRA_CA_ENV_NAMES; do out="$out -e $n"; done
    printf '%s' "${out# }"
}

# Where stage 1 finds this machine's Maven local repository (the
# maven-repository mount role), read-only. build-prep.sh has Maven read it
# after BomLens's own repository (maven.repo.local.tail), and never writes it.
# shellcheck disable=SC2034  # read by bomlens.sh
MAVEN_USER_REPOSITORY_TARGET="/bomlens-settings/m2/repository"

# maven_user_repository [home]: this user's Maven local repository, for the
# mount above. It is <localRepository> in <home>/.m2/settings.xml when that
# names one (outside XML comments; ${user.home} is filled in), else
# <home>/.m2/repository. Printed only when it is a folder that exists, and
# nothing when BOMLENS_MAVEN_USER_REPOSITORY is false or 0. A
# <localRepository> that uses another property or is not an absolute path is
# not guessed at. A path holding a quote, $, ` or backslash is not printed
# either: the CLI splices it into an eval'd docker command. On Git Bash a
# Windows path (C:\...) is turned into its POSIX form with cygpath.
maven_user_repository() {
    local home="${1:-$HOME}" settings repo=""
    case "${BOMLENS_MAVEN_USER_REPOSITORY:-}" in false|0) return 0 ;; esac
    [ -n "$home" ] || return 0
    settings="$home/.m2/settings.xml"
    if [ -f "$settings" ]; then
        repo="$(awk 'BEGIN { RS = "\001" }
            {
                s = $0; out = ""
                while ((i = index(s, "<!--")) > 0) {
                    out = out substr(s, 1, i - 1); s = substr(s, i + 4)
                    j = index(s, "-->"); if (j == 0) { s = ""; break }
                    s = substr(s, j + 3)
                }
                out = out s
                if (match(out, /<localRepository>[^<]*<\/localRepository>/)) {
                    v = substr(out, RSTART + 17, RLENGTH - 35)
                    gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, "", v)
                    print v
                }
            }' "$settings" 2>/dev/null)"
    fi
    if [ -n "$repo" ]; then
        # shellcheck disable=SC2016  # a literal Maven property, not a shell one
        repo="${repo//'${user.home}'/$home}"
        case "$repo" in *'${'*) return 0 ;; esac
        case "$repo" in
            [A-Za-z]:[\\/]*)
                command -v cygpath >/dev/null 2>&1 || return 0
                repo="$(cygpath -u -- "$repo" 2>/dev/null)" || return 0 ;;
        esac
        case "$repo" in /*) ;; *) return 0 ;; esac
    else
        repo="$home/.m2/repository"
    fi
    case "$repo" in *[\"\$\`\\]*) return 0 ;; esac
    [ -d "$repo" ] || return 0
    printf '%s\n' "$repo"
}

# The SBOM_TRIVY_CACHE folder as "-v <host path>:/trivy-cache -e TRIVY_CACHE_DIR"
# arguments, one per line, or nothing when it is unset or cannot be made.
trivy_cache_args() {
    [ -n "${SBOM_TRIVY_CACHE:-}" ] || return 0
    if ! mkdir -p "$SBOM_TRIVY_CACHE" 2>/dev/null || [ ! -d "$SBOM_TRIVY_CACHE" ]; then
        echo "[WARN] SBOM_TRIVY_CACHE=$SBOM_TRIVY_CACHE is not a folder that can be created; Trivy keeps its database in the container." >&2
        return 0
    fi
    printf '%s\n' -v "$(cd "$SBOM_TRIVY_CACHE" && pwd):/trivy-cache" -e TRIVY_CACHE_DIR=/trivy-cache
}

# SBOM_GO_VULNDB: a Go vulnerability database export on this host (vulndb.zip
# from https://vuln.go.dev/vulndb.zip, or that archive unpacked into a folder),
# read in place of the snapshot the image carries. Prints the host path and the
# path inside the container, one per line; the caller mounts the first at the
# second, read-only, and sets BOMLENS_GO_VULNDB_PATH to the second.
go_vulndb_mount() {
    [ -n "${SBOM_GO_VULNDB:-}" ] || return 0
    if [ -f "$SBOM_GO_VULNDB" ]; then
        printf '%s\n' "$(cd "$(dirname "$SBOM_GO_VULNDB")" && pwd)/$(basename "$SBOM_GO_VULNDB")" /go-vulndb.zip
    elif [ -d "$SBOM_GO_VULNDB" ]; then
        printf '%s\n' "$(cd "$SBOM_GO_VULNDB" && pwd)" /go-vulndb
    else
        echo "[WARN] SBOM_GO_VULNDB=$SBOM_GO_VULNDB is neither a file nor a folder; the Go vulnerability database snapshot in the image is used. Download https://vuln.go.dev/vulndb.zip and point SBOM_GO_VULNDB at it." >&2
    fi
}

# SBOM_EXTRA_CA_CERTS: the CA bundle (PEM) of a proxy that inspects TLS, on
# this host. Prints its absolute path, for the caller to bind-mount read-only
# at EXTRA_CA_TARGET (docker run --mount, which fails at once when the Docker
# engine cannot see the file, where -v would mount an empty folder) with
# BOMLENS_EXTRA_CA_CERTS set to that target; nothing when it is unset. A
# Windows path typed with backslashes (C:\certs\ca.pem in Git Bash) is read
# with cygpath when there is one, otherwise with the backslashes as slashes.
# A path that is not a readable file holding a PEM certificate, or that holds
# a comma or a double quote (they would split the --mount value), is an error
# (exit status 1) with the cause and the fix on stderr: the scan would
# otherwise fail later, in every HTTPS call, with less to go on.
extra_ca_mount() {
    local f="${SBOM_EXTRA_CA_CERTS:-}"
    [ -n "$f" ] || return 0
    case "$f" in
        *\\*)
            if command -v cygpath >/dev/null 2>&1; then
                f="$(cygpath -u -- "$f" 2>/dev/null)" || f="${SBOM_EXTRA_CA_CERTS//\\//}"
            else
                f="${f//\\//}"
            fi ;;
    esac
    case "$f" in
        *,*|*\"*)
            echo "[ERROR] SBOM_EXTRA_CA_CERTS=$SBOM_EXTRA_CA_CERTS has a comma or a double quote in its path, which Docker's --mount option cannot take. Copy the bundle to a path without them." >&2
            return 1 ;;
    esac
    if [ -d "$f" ] || [ ! -f "$f" ] || [ ! -r "$f" ]; then
        echo "[ERROR] SBOM_EXTRA_CA_CERTS=$SBOM_EXTRA_CA_CERTS is not a readable file. Point it at the proxy's CA bundle in PEM form (a .pem or .crt file with -----BEGIN CERTIFICATE----- lines), or unset it." >&2
        return 1
    fi
    if ! grep -q -- '-----BEGIN CERTIFICATE-----' "$f" 2>/dev/null; then
        echo "[ERROR] SBOM_EXTRA_CA_CERTS=$SBOM_EXTRA_CA_CERTS holds no PEM certificate (no -----BEGIN CERTIFICATE----- line). A DER (binary) certificate converts with: openssl x509 -inform der -in ca.cer -out ca.pem" >&2
        return 1
    fi
    printf '%s\n' "$(cd "$(dirname "$f")" && pwd)/$(basename "$f")"
}

# What a TLS client prints when it does not trust the certificate it was
# shown: Go (x509), Java (PKIX), Python (CERTIFICATE_VERIFY_FAILED), Node.js
# and OpenSSL (UNABLE_TO_GET_ISSUER_CERT_LOCALLY, UNABLE_TO_GET_ISSUER_CERT,
# UNABLE_TO_VERIFY_LEAF_SIGNATURE, unable to get local issuer certificate,
# SELF_SIGNED_CERT_IN_CHAIN, DEPTH_ZERO_SELF_SIGNED_CERT, CERT_UNTRUSTED,
# self-signed certificate).
TLS_TRUST_ERROR_RE='x509: certificate signed by unknown authority|PKIX path building failed|CERTIFICATE_VERIFY_FAILED|UNABLE_TO_GET_ISSUER_CERT|UNABLE_TO_VERIFY_LEAF_SIGNATURE|unable to get local issuer certificate|SELF_SIGNED_CERT_IN_CHAIN|DEPTH_ZERO_SELF_SIGNED_CERT|CERT_UNTRUSTED|self[- ]signed certificate'

# What a package manager prints when the registry refused the login (HTTP 401
# or 403): npm (code E401, a bare E403), pnpm (ERR_PNPM_FETCH_401), Yarn
# (YN0041, or the status text below), pip (HTTP error 401, 403 Client Error),
# Maven (status code: 401, Return code is: 403, Not authorized), Gradle
# (Received status code 401) and the plain status lines. Each status number
# comes with the words around it, so a version or file name holding 401 or
# 403 does not match.
# REGISTRY_AUTH_TOOL_RE holds the forms only a package manager prints, plus
# npm's "403 Forbidden - GET <url>"; it is what the partial-result warning
# (registry_auth_hint) reads, since a successful run's log can also hold a
# plain 403 from a licence lookup on a code host. REGISTRY_AUTH_ERROR_RE adds
# the plain status lines, for classifying a run that produced no SBOM.
REGISTRY_AUTH_TOOL_RE='code E40[13]([^0-9]|$)|(^|[[:space:]])E40[13]:?([[:space:]]|$)|ERR_PNPM_FETCH_40[13]([^0-9]|$)|YN0041|Invalid authentication|HTTP error 40[13]([^0-9]|$)|40[13] Client Error|status code:? 40[13]([^0-9]|$)|Return code is: 40[13]([^0-9]|$)|40[13] (Forbidden|Unauthorized) - GET https?://'
REGISTRY_AUTH_ERROR_RE="$REGISTRY_AUTH_TOOL_RE|Not authorized|401 Unauthorized|403 Forbidden"

# tls_trust_hint <step> <file|->...: when a file (or stdin, given as -) holds
# one of those errors, prints a one-line [WARN] naming SBOM_EXTRA_CA_CERTS,
# once per run. A step that fails this way most often sits behind a proxy
# that inspects TLS. The CLI prints it for stage 1 itself and then passes
# _BOMLENS_TLS_HINT_SHOWN=1 to stage 2, so stage 2 does not print it again.
TLS_TRUST_HINT_SHOWN="${_BOMLENS_TLS_HINT_SHOWN:-}"
tls_trust_hint() {
    local step="$1"; shift
    [ -z "$TLS_TRUST_HINT_SHOWN" ] || return 0
    [ "$#" -gt 0 ] || return 0
    grep -qE -- "$TLS_TRUST_ERROR_RE" "$@" 2>/dev/null || return 0
    TLS_TRUST_HINT_SHOWN=1
    if [ -n "${SBOM_EXTRA_CA_CERTS:-}${BOMLENS_EXTRA_CA_CERTS:-}" ]; then
        echo "[WARN] $step: a TLS certificate was not trusted even with the CA bundle in SBOM_EXTRA_CA_CERTS; check that the bundle holds the root CA your proxy signs with." >&2
    else
        echo "[WARN] $step: a TLS certificate was not trusted, most likely by a proxy that inspects HTTPS. Set SBOM_EXTRA_CA_CERTS to the proxy's CA bundle (PEM) and scan again." >&2
    fi
    return 0
}

# scan_input_kind [scanmeta]: how the source of this scan came in, as folder,
# git (a cloned URL) or archive (an extracted .zip or .tar.gz). The advice for
# a refused registry depends on it: a clone or an archive was never built on
# the user's machine, so its settings for the company's registry are not
# there either. Read from the scan's .scanmeta.json, which the CLI and the web
# UI both write into the output folder before the scan starts (source git-url
# or zip-upload); anything else is a folder.
scan_input_kind() {
    local meta="${1:-${HOST_OUTPUT_DIR:-.}/.scanmeta.json}" src=""
    if [ -f "$meta" ]; then
        src="$(grep -Eo '"source": *"(git-url|zip-upload)"' "$meta" 2>/dev/null | head -n 1)" || src=""
    fi
    case "$src" in
        *git-url*) echo git ;;
        *zip-upload*) echo archive ;;
        *) echo folder ;;
    esac
}

# registry_failure_advice <reason> <input kind>: one or two [HINT] lines on
# what to do when stage 1 could not use a package registry, for the reasons
# tls-trust, registry-auth, npmrc-refused and network (stage1_fail_reason).
# Others print nothing. The certificate advice is the one tls_trust_hint gives and is not
# printed again once that has run.
REGISTRY_GUIDE_URL="https://sktelecom.github.io/bomlens/guides/company-network/"
registry_failure_advice() {
    local reason="$1" kind="${2:-folder}"
    case "$reason" in
        registry-auth)
            REGISTRY_AUTH_HINT_SHOWN=1
            case "$kind" in
                git|archive)
                    echo "[HINT] Dependencies were resolved in a container that has no login to your company's package repository. Scan the project folder on a machine where it builds, or in CI; or commit a complete lock file and scan with --detection static." >&2 ;;
                *)
                    echo "[HINT] The scan container has no login for npm or pip registries (the CLI passes Maven's ~/.m2/settings.xml and Gradle's settings). Scan in CI, where the build has its settings, or use a complete lock file with --detection static." >&2 ;;
            esac
            echo "[HINT] Scanning on a company network: $REGISTRY_GUIDE_URL" >&2 ;;
        tls-trust)
            [ -z "$TLS_TRUST_HINT_SHOWN" ] || return 0
            TLS_TRUST_HINT_SHOWN=1
            echo "[HINT] Set SBOM_EXTRA_CA_CERTS to the CA bundle (PEM) of the proxy that inspects HTTPS, and scan again." >&2 ;;
        npmrc-refused)
            echo "[HINT] Commit a lock file, or remove that setting from .npmrc (pass a proxy or CA through HTTPS_PROXY and SBOM_EXTRA_CA_CERTS instead), then scan again." >&2
            echo "[HINT] Scanning on a company network: $REGISTRY_GUIDE_URL" >&2 ;;
        network)
            echo "[HINT] The package registry could not be reached from the Docker engine. Check the proxy variables (HTTP_PROXY, HTTPS_PROXY, NO_PROXY), and whether the registry's address only works through a VPN the engine does not use." >&2
            echo "[HINT] Scanning on a company network: $REGISTRY_GUIDE_URL" >&2 ;;
    esac
    return 0
}

# registry_auth_refused <log>: true when the log of a stage 1 holds a package
# manager's own 401/403 form (REGISTRY_AUTH_TOOL_RE).
registry_auth_refused() {
    [ -n "${1:-}" ] && [ -f "$1" ] || return 1
    grep -qE -- "$REGISTRY_AUTH_TOOL_RE" "$1" 2>/dev/null
}

# registry_auth_hint <step> <log> [input kind]: a stage 1 that wrote an SBOM
# although the registry refused some downloads (401/403) leaves a result short
# of dependencies with nothing else to say so. One [WARN] plus the advice
# above, once per run like tls_trust_hint (a failure classified registry-auth
# has printed the advice already). _BOMLENS_REGISTRY_HINT_SHOWN=1 from the
# caller keeps a later step quiet.
REGISTRY_AUTH_HINT_SHOWN="${_BOMLENS_REGISTRY_HINT_SHOWN:-}"
registry_auth_hint() {
    local step="$1" log="${2:-}" kind="${3:-}"
    [ -z "$REGISTRY_AUTH_HINT_SHOWN" ] || return 0
    registry_auth_refused "$log" || return 0
    [ -n "$kind" ] || kind="$(scan_input_kind)"
    echo "[WARN] $step: the package registry refused the login for some downloads (HTTP 401/403), so some dependencies may be missing from the SBOM." >&2
    registry_failure_advice registry-auth "$kind"
}

# tls_trust_wait_hint <step> <log>: for a step that is still running. npm and
# others retry a refused certificate for a long time before they give up, so
# the end-of-step hint would come late. When the live log already shows the
# error, prints one [WARN] saying so (once per run, shared with tls_trust_hint).
tls_trust_wait_hint() {
    local step="$1" log="${2:-}"
    [ -z "$TLS_TRUST_HINT_SHOWN" ] || return 0
    [ -n "$log" ] && [ -f "$log" ] || return 0
    grep -qE -- "$TLS_TRUST_ERROR_RE" "$log" 2>/dev/null || return 0
    TLS_TRUST_HINT_SHOWN=1
    if [ -n "${SBOM_EXTRA_CA_CERTS:-}${BOMLENS_EXTRA_CA_CERTS:-}" ]; then
        echo "[WARN] $step is still running, but its log shows a TLS certificate that was not trusted even with the CA bundle in SBOM_EXTRA_CA_CERTS. Check that the bundle holds the root CA your proxy signs with. Stop with Ctrl+C and scan again." >&2
    else
        echo "[WARN] $step is still running, but its log shows a TLS certificate that was not trusted, most likely by a proxy that inspects HTTPS. Stop with Ctrl+C, set SBOM_EXTRA_CA_CERTS to the proxy's CA bundle (PEM) and scan again." >&2
    fi
    return 0
}

# Folders whose manifests a source scan leaves out by default: test suites and
# their fixtures, examples, benchmarks and demo playgrounds. The GitHub Actions
# workflows under .github/workflows and the Gradle wrapper under gradle/wrapper
# (NON_SHIPPED_PATHS, at any depth) are left out too. None of it ships with the
# product. NON_SHIPPED_PATH_FILE_RE names the files under those paths that are
# recorded as left out. build-prep.sh runs alone in the cdxgen container and
# keeps its own copy of the lists; tests/test-postprocess.sh checks the copies
# stay equal.
# BOMLENS_INCLUDE_NON_SHIPPED=1 (or true) keeps everything.
NON_SHIPPED_DIRS="test tests spec fixtures testdata __tests__ e2e example examples sample samples bench benches benchmark benchmarks demo demos playground"
NON_SHIPPED_MANIFEST_RE='(^|/)(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile|Pipfile\.lock|setup\.py|setup\.cfg|environment\.ya?ml|pom\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|gradle\.lockfile|go\.mod|go\.sum|Cargo\.toml|Cargo\.lock|Gemfile|Gemfile\.lock|[^/]+\.gemspec|composer\.json|composer\.lock|[^/]+\.(cs|fs|vb)proj|packages\.config|packages\.lock\.json|Directory\.Packages\.props|Package\.swift|Package\.resolved|Podfile|Podfile\.lock|conanfile\.txt|conanfile\.py|vcpkg\.json|METADATA|PKG-INFO)$'
NON_SHIPPED_PATHS=".github/workflows gradle/wrapper"
NON_SHIPPED_PATH_FILE_RE='(^|/)(\.github/workflows/[^/]+\.ya?ml|gradle/wrapper/[^/]+\.jar)$'
# Lock files vendored inside an installed dependency (a PHP framework's error
# page ships its own package-lock.json). Only the file goes, not the folder.
NON_SHIPPED_FILE_GLOBS="vendor/**/package-lock.json"

# Static detection: read the lock file instead of building.
#
# A complete lock file already records every package at its resolved version, so
# resolving the project again in a language image (a container start, an image
# pull on the first run, the package manager's own work) adds nothing to the
# component list. Measured on the benchmark's lock-file projects, the component
# lists of a build and of `trivy fs` are the same for npm, pnpm and bun lock files
# and for gradle.lockfile; the licenses are the part a static read leaves out, and
# the registry lookup fills them. The same read of a project with no lock file
# finds a fraction of what a build does (pom.xml 4 of 13, requirements.txt 4 of 11,
# no lock file 0), so "auto" only chooses it when a lock file of a kind listed
# here covers the whole tree. Cargo.lock, poetry.lock, uv.lock and yarn.lock are not
# listed on purpose: a static read of a Cargo project has the same packages as a
# build but not the 73 of 98 copyright notices the build reads from the downloaded
# crates, poetry.lock's dev group differs from what a build installs, and the
# component lists of yarn.lock and uv.lock have not been measured against a build
# since a static read stopped listing the project itself.
#
# static_detection_check <dir> <lang>: returns 0 and sets STATIC_DETECTION_WHY to
# the lock file when the tree is covered by one; returns 1 and sets it to the
# reason when it is not.
STATIC_NODE_LOCKS="package-lock.json npm-shrinkwrap.json pnpm-lock.yaml bun.lock"
# shellcheck disable=SC2034  # STATIC_DETECTION_WHY is read by the caller after the call
static_detection_check() {
    local d="$1" lang="$2" l found="" nested
    STATIC_DETECTION_WHY=""
    case "$lang" in
        node)
            for l in $STATIC_NODE_LOCKS; do [ -f "$d/$l" ] && { found="$l"; break; }; done
            if [ -z "$found" ]; then
                STATIC_DETECTION_WHY="no package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml or bun.lock"
                # The lock npm or pnpm wrote at install is read by the build, not
                # here: it records one machine's install, not a committed lock.
                if [ -f "$d/node_modules/.package-lock.json" ] || [ -f "$d/node_modules/.pnpm/lock.yaml" ]; then
                    STATIC_DETECTION_WHY="$STATIC_DETECTION_WHY (the lock file written at install under node_modules is read in a build)"
                fi
                return 1
            fi
            ;;
        java)
            [ -f "$d/pom.xml" ] && { STATIC_DETECTION_WHY="a Maven project resolves in a build"; return 1; }
            [ -f "$d/gradle.lockfile" ] || { STATIC_DETECTION_WHY="no gradle.lockfile"; return 1; }
            found="gradle.lockfile"
            ;;
        *) STATIC_DETECTION_WHY="no lock file kind is verified for this language"; return 1 ;;
    esac
    # Left-out folders (tests, examples) carry manifests the build leaves out of the
    # SBOM and records; a static read would have to reproduce that, so they stay on
    # the build.
    # (The Gradle wrapper jar and the workflow files are listed there too, but they are
    # not manifests and do not change what a lock file covers.)
    if non_shipped_enabled && [ -n "$(non_shipped_manifests "$d" | { grep -Ev '(^|/)(gradle/wrapper/|\.github/workflows/)' || true; })" ]; then
        STATIC_DETECTION_WHY="manifests under folders that are left out of the scan"; return 1
    fi
    # Another manifest further down is a second project the root lock file may not
    # cover, and in a workspace the members' own dependencies come into a static read
    # that a build leaves out (a real monorepo read statically had 231 packages
    # against 26 built). Both stay on the build.
    # An installed Python environment's files are not a second project. (A
    # filter, not a prune: -mindepth 2 keeps a top-level folder from being
    # pruned.)
    local venv venv_skip=()
    for venv in $(python_venv_folders "$d"); do venv_skip+=(! -path "./$venv/*"); done
    nested="$(cd "$d" 2>/dev/null && find . -mindepth 2 -maxdepth 5 \( -name .git -o -name node_modules -o -name vendor -o -name build -o -name target \) -prune -o -type f "${venv_skip[@]}" \
        \( -name package.json -o -name pom.xml -o -name 'build.gradle*' -o -name requirements.txt -o -name pyproject.toml -o -name go.mod -o -name Cargo.toml -o -name Gemfile -o -name composer.json \) -print -quit 2>/dev/null)"
    if [ -n "$nested" ]; then
        STATIC_DETECTION_WHY="another manifest below the root ($nested)"; return 1
    fi
    # A workspace root with no manifest of a member below it (or one that is itself a
    # member list) is a monorepo too.
    if [ "$lang" = node ] && { [ -f "$d/pnpm-workspace.yaml" ] || grep -q '"workspaces"' "$d/package.json" 2>/dev/null; }; then
        STATIC_DETECTION_WHY="a workspace root"; return 1
    fi
    STATIC_DETECTION_WHY="$found"
    return 0
}

# python_venv_folders <root>: the installed Python environments at the top of
# a source tree, one name per line: every top-level folder that holds a
# pyvenv.cfg (.venv/, venv/ and the others read-python-venv.py looks in). A
# source scan never reads them as the project's code, whether or not
# BOMLENS_INCLUDE_NON_SHIPPED is set: syft lists every package installed there,
# and cdxgen does not finish with the package index out of reach. A name with
# a character outside letters, digits, dot, underscore and hyphen, or one
# starting with a hyphen, is left out of the list: it would not survive as one
# glob. The same rule as python_venv_exclude_find in build-prep.sh, which runs
# alone in the cdxgen container; tests/test-python-venv.sh checks they agree.
python_venv_folders() {
    local root="$1" d n
    [ -n "$root" ] && [ -d "$root" ] || return 0
    for d in "$root"/* "$root"/.[!.]* "$root"/..?*; do
        [ -d "$d" ] && [ -f "$d/pyvenv.cfg" ] || continue
        n="${d##*/}"
        case "$n" in -*|*[!A-Za-z0-9._-]*) continue ;; esac
        printf '%s\n' "$n"
    done
}

# trivy --skip-dirs flags for the folders a source scan leaves out, plus the
# installed packages: the lock file is the authority in a static read. With
# <root>, the installed Python environments at its top as well (trivy reads a
# requirements file inside one).
non_shipped_trivy_args() {
    local d out="--skip-dirs **/node_modules"
    if non_shipped_enabled; then
        for d in $NON_SHIPPED_DIRS $NON_SHIPPED_PATHS; do out="$out --skip-dirs **/$d"; done
    fi
    for d in $(python_venv_folders "${1:-}"); do out="$out --skip-dirs $d"; done
    printf '%s' "$out"
}

# True unless BOMLENS_INCLUDE_NON_SHIPPED asks to keep the non-shipped trees.
non_shipped_enabled() {
    case "${BOMLENS_INCLUDE_NON_SHIPPED:-}" in 1|true) return 1 ;; esac
    return 0
}

# _declares_deps <file>: true when a manifest or lock file lists at least one
# dependency. A file whose format this does not know counts as declaring.
# Development-only dependencies do not count for package.json: a source scan
# leaves them out, so an empty result is then correct.
_declares_deps() {
    local f="$1"
    case "$f" in
        */package.json|package.json)
            jq -e '[.dependencies, .optionalDependencies, .peerDependencies]
                   | map(select(type == "object") | length) | add // 0 | . > 0' "$f" >/dev/null 2>&1 ;;
        */package-lock.json|package-lock.json|*/npm-shrinkwrap.json|npm-shrinkwrap.json)
            jq -e '(.packages // {} | keys | map(select(. != "")) | length) + (.dependencies // {} | length) > 0' "$f" >/dev/null 2>&1 ;;
        */yarn.lock|yarn.lock|*/pnpm-lock.yaml|pnpm-lock.yaml)
            grep -Eq '^[^#[:space:]][^:]*:[[:space:]]*$|^  [^ #][^:]*:[[:space:]]*$' "$f" 2>/dev/null \
                && grep -Eq 'version|resolution' "$f" 2>/dev/null ;;
        */pyproject.toml|pyproject.toml)
            awk '
                /^\[project\][[:space:]]*$/ { sec="project"; next }
                /^\[tool\.poetry\.(group\.[^]]+\.)?dependencies\][[:space:]]*$/ { sec="poetry"; next }
                /^\[/ { sec=""; inarr=0; next }
                sec=="project" && /^[[:space:]]*dependencies[[:space:]]*=[[:space:]]*\[/ {
                    line=$0; sub(/^[^[]*\[/, "", line)
                    if (line ~ /["'"'"']/) found=1; else inarr=1; next }
                inarr && /["'"'"']/ { found=1 }
                inarr && /\]/ { inarr=0 }
                sec=="poetry" && /^[[:space:]]*[A-Za-z0-9_.-]+[[:space:]]*=/ {
                    k=$0; sub(/[[:space:]]*=.*/, "", k); gsub(/[[:space:]]/, "", k)
                    if (tolower(k) != "python") found=1 }
                END { exit !found }' "$f" ;;
        */Cargo.toml|Cargo.toml)
            awk '/^\[(.*\.)?(dev-|build-)?dependencies\][[:space:]]*$/{t=1; next} /^\[(.*\.)?(dev-|build-)?dependencies\.[^]]+\]/{found=1} /^\[/{t=0} t && /^[A-Za-z0-9_-]+[[:space:]]*=/{found=1} END{exit !found}' "$f" ;;
        */Cargo.lock|Cargo.lock)
            [ "$(grep -c '^\[\[package\]\]' "$f" 2>/dev/null)" -gt 1 ] ;;
        */go.mod|go.mod)
            grep -Eq '^[[:space:]]*require[[:space:]]' "$f" 2>/dev/null ;;
        */go.sum|go.sum)
            [ -s "$f" ] ;;
        */requirements*.txt|requirements*.txt)
            grep -Eq '^[[:space:]]*[A-Za-z0-9]' "$f" 2>/dev/null ;;
        */Pipfile|Pipfile)
            awk '/^\[packages\]/{t=1; next} /^\[/{t=0} t && /^[A-Za-z0-9_.-]+[[:space:]]*=/{found=1} END{exit !found}' "$f" ;;
        */pom.xml|pom.xml)
            grep -q '<dependency>' "$f" 2>/dev/null ;;
        */build.gradle|build.gradle|*/build.gradle.kts|build.gradle.kts)
            grep -Eq '^[[:space:]]*(implementation|api|compile|runtimeOnly|compileOnly)[[:space:](]' "$f" 2>/dev/null ;;
        */settings.gradle|settings.gradle|*/settings.gradle.kts|settings.gradle.kts)
            return 1 ;;
        */Gemfile|Gemfile)
            grep -Eq '^[[:space:]]*gem[[:space:]]' "$f" 2>/dev/null ;;
        */Gemfile.lock|Gemfile.lock)
            grep -Eq '^    [A-Za-z0-9]' "$f" 2>/dev/null ;;
        *.csproj|*.fsproj|*.vbproj)
            grep -q 'PackageReference' "$f" 2>/dev/null ;;
        */packages.config|packages.config)
            grep -q '<package ' "$f" 2>/dev/null ;;
        */composer.json|composer.json)
            jq -e '(.require // {}) | keys | map(select(. != "php" and (startswith("ext-") | not))) | length > 0' "$f" >/dev/null 2>&1 ;;
        */Package.swift|Package.swift)
            grep -q '\.package(' "$f" 2>/dev/null ;;
        */Podfile|Podfile)
            grep -Eq '^[[:space:]]*pod[[:space:]]' "$f" 2>/dev/null ;;
        *) return 0 ;;
    esac
}

# source_manifests <dir> [max]: the dependency manifests and lock files in a
# source tree that declare at least one dependency (_declares_deps), as paths
# relative to <dir> joined with ", " (at most [max], default 5). Dependency,
# VCS and non-shipped folders are skipped; an installed package's own
# METADATA/PKG-INFO is not a manifest. The tree is listed once and filtered by
# name in one grep, so a large source tree costs a single walk.
source_manifests() {
    local dir="$1" max="${2:-5}" f rel out="" n=0
    local -a prune=(-name .git -o -name node_modules -o -name vendor -o -name .venv -o -name site-packages)
    if non_shipped_enabled; then
        for f in $NON_SHIPPED_DIRS; do prune+=(-o -name "$f"); done
    fi
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        rel="${f#"$dir"/}"
        case "$rel" in */METADATA|METADATA|*/PKG-INFO|PKG-INFO) continue ;; esac
        _declares_deps "$f" || continue
        out="$out, $rel"
        n=$((n + 1))
        [ "$n" -ge "$max" ] && break
    done < <(find "$dir" \( -type d \( "${prune[@]}" \) -prune \) -o -type f -print 2>/dev/null \
             | grep -E "$NON_SHIPPED_MANIFEST_RE" | LC_ALL=C sort)
    # A CMakeLists.txt that fetches a dependency (FetchContent_Declare) declares
    # one too. Kept out of NON_SHIPPED_MANIFEST_RE on purpose: that expression is
    # shared with the fingerprint and the non-shipped folder rules, and every
    # CMake project has a CMakeLists.txt.
    if [ "$n" -lt "$max" ]; then
        while IFS= read -r f; do
            [ -n "$f" ] || continue
            grep -qi 'FetchContent_Declare' "$f" 2>/dev/null || continue
            rel="${f#"$dir"/}"
            out="$out, $rel"
            n=$((n + 1))
            [ "$n" -ge "$max" ] && break
        done < <(find "$dir" \( -type d \( "${prune[@]}" \) -prune \) -o -type f -name CMakeLists.txt -print 2>/dev/null \
                 | LC_ALL=C sort)
    fi
    printf '%s' "${out#, }"
}

# source_dev_only_manifests <dir> [max]: the package.json files in a source
# tree that declare development dependencies and nothing else (no
# dependencies, optionalDependencies or peerDependencies), the ones
# _declares_deps does not count. Printed as "<path> devDependencies: <names>"
# (the first 5 names, then "(+N more)"), joined with "; ", at most [max]
# files (default 5), skipping the same folders as source_manifests. A source
# scan leaves these dependencies out by default, so an empty SBOM from such a
# tree is the exclusion, not a wrong folder.
source_dev_only_manifests() {
    local dir="$1" max="${2:-5}" f rel names out="" n=0
    local -a prune=(-name .git -o -name node_modules -o -name vendor -o -name .venv -o -name site-packages)
    if non_shipped_enabled; then
        for f in $NON_SHIPPED_DIRS; do prune+=(-o -name "$f"); done
    fi
    command -v jq >/dev/null 2>&1 || return 0
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        # shellcheck disable=SC2016  # jq program, not shell
        names="$(jq -r '
            if type == "object"
               and ([.dependencies, .optionalDependencies, .peerDependencies]
                    | map(select(type == "object") | length) | add // 0) == 0
               and (.devDependencies | type) == "object" and (.devDependencies | length) > 0
            then (.devDependencies | keys_unsorted | map(tostring | gsub("[\\p{Cc};]"; " ") | .[0:80])) as $k
                 | ($k[0:5] | join(", ")) + (if ($k | length) > 5 then " (+\(($k | length) - 5) more)" else "" end)
            else empty end' "$f" 2>/dev/null)" || names=""
        [ -n "$names" ] || continue
        rel="${f#"$dir"/}"
        out="$out; $rel devDependencies: $names"
        n=$((n + 1))
        [ "$n" -ge "$max" ] && break
    done < <(find "$dir" \( -type d \( "${prune[@]}" \) -prune \) -o -type f -name package.json -print 2>/dev/null \
             | LC_ALL=C sort)
    printf '%s' "${out#; }"
}

# stage1_fail_reason <oom> [log] [exit code]: why stage 1 (cdxgen) gave no
# SBOM, in the words bomlens:sbom-tool-degraded uses: oom (the container was
# killed for memory, or Gradle reports its build daemon disappeared),
# cdxgen-unavailable (exit 127, the shell's "command not
# found": stage 1 never started, or a caller of an unsupported plan says it
# did not run), disk-space, tls-trust (a registry's certificate was not
# trusted), registry-auth (a registry refused the login, HTTP 401/403),
# npmrc-refused (cdxgen refused the package install because of a key in the
# project's .npmrc), network, or cdxgen-crash. The CLI, the web UI and the post-processing step
# all classify with this.
stage1_fail_reason() {
    if [ "${1:-}" = "true" ]; then echo oom; return; fi
    if [ "${3:-}" = "127" ]; then echo cdxgen-unavailable; return; fi
    local log="${2:-}" own=""
    if [ -n "$log" ] && [ -f "$log" ]; then
        # BomLens's own note on the licence lookup quotes the probe's error
        # (ETIMEDOUT, a certificate message) for a registry stage 1 does not
        # need; it is not why stage 1 failed, so it is read without it.
        own="$(mktemp 2>/dev/null)" || own=""
        if [ -n "$own" ]; then
            grep -v '^\[build-prep\] license-fetch:' "$log" > "$own" 2>/dev/null || true
            log="$own"
        fi
        _stage1_fail_reason_of "$log"
        [ -z "$own" ] || rm -f "$own"
        return
    fi
    echo cdxgen-crash
}

# The reason stage1_fail_reason reads from the stage 1 log.
_stage1_fail_reason_of() {
    local log="$1"
    if [ -f "$log" ]; then
        # cdxgen stops before the package install it would run in a folder
        # without a lock file when the project's .npmrc sets a key it does not
        # allow there (a proxy or TLS key for yarn and pnpm, or for one
        # registry or scope; prefix, global and the like for any manager).
        if grep -qE -- "$NPMRC_REFUSED_RE" "$log"; then echo npmrc-refused; return; fi
        if grep -qi "no space left on device" "$log"; then echo disk-space; return; fi
        # Gradle's own report that its build process died. Nothing in the log
        # says why, and the usual cause is the kernel killing it for memory (the
        # container's own kill flag is not set when only the daemon, a child, is
        # killed), so it is reported as oom, which names the memory fix.
        if grep -qEi "gradle build daemon disappeared unexpectedly|daemon (process )?(was )?killed" "$log"; then echo oom; return; fi
        # Before network: a refused certificate or login is often retried
        # until the client gives up with a timeout, and the fix is a
        # different one.
        if grep -qE -- "$TLS_TRUST_ERROR_RE" "$log"; then echo tls-trust; return; fi
        if grep -qE -- "$REGISTRY_AUTH_ERROR_RE" "$log"; then echo registry-auth; return; fi
        if grep -qEi "temporary failure in name resolution|could not resolve host|network is unreachable|connection timed out|connect timed out|no route to host|ENOTFOUND|ETIMEDOUT|ECONNREFUSED|EAI_AGAIN|npm registry [^ ]+ did not answer" "$log"; then
            echo network; return
        fi
    fi
    echo cdxgen-crash
}

# cdxgen's own line when it refuses that install, for example
#   Error: Refusing to run pnpm install with the dangerous configuration strict-ssl in /app/.npmrc.
NPMRC_REFUSED_RE='Refusing to run [A-Za-z0-9_-]+ [A-Za-z0-9_-]+ with the dangerous configuration [^ ]+ in .*\.npmrc'

# stage1_npmrc_refused_key <log>: the .npmrc key named in that line, such as
# strict-ssl or //registry.example.com/:strict-ssl. Empty when the log has no
# such line, or when the key holds a character outside the ones npm keys use
# (it comes from the scanned project and is printed).
stage1_npmrc_refused_key() {
    local key=""
    [ -n "${1:-}" ] && [ -f "$1" ] || return 0
    key="$(grep -E -m 1 -- "$NPMRC_REFUSED_RE" "$1" 2>/dev/null \
        | sed -nE 's/.*Refusing to run [A-Za-z0-9_-]+ [A-Za-z0-9_-]+ with the dangerous configuration ([^ ]+) in .*\.npmrc.*/\1/p' | head -n 1)"
    case "$key" in
        *[!A-Za-z0-9@/:._-]*) key="" ;;
    esac
    [ "${#key}" -le 120 ] || key=""
    printf '%s' "$key"
}

# npmrc_refused_cause <log>: "the project's .npmrc sets <key>" when the log
# names the key, else a sentence part without it (stage 2 of a CLI run gets
# the reason, not the log).
npmrc_refused_cause() {
    local key
    key="$(stage1_npmrc_refused_key "${1:-}")"
    if [ -n "$key" ]; then
        printf "because the project's .npmrc sets %s" "$key"
    else
        printf "because of a setting in the project's .npmrc"
    fi
}

# npmrc_refused_text <log> <rc>: the [WARN] text (without the prefix) for the
# npmrc-refused reason.
npmrc_refused_text() {
    printf 'cdxgen refused to run the package install %s (rc=%s).' "$(npmrc_refused_cause "${1:-}")" "${2:-1}"
}

# The glob patterns applied, relative to the scan root, joined with ", ". With
# <root>, the installed Python environments at its top follow (.venv/**); they
# are left out even when BOMLENS_INCLUDE_NON_SHIPPED keeps the rest.
non_shipped_globs() {
    local d out=""
    if non_shipped_enabled; then
        for d in $NON_SHIPPED_DIRS $NON_SHIPPED_PATHS; do out="$out, **/$d/**"; done
        for d in $NON_SHIPPED_FILE_GLOBS; do out="$out, **/$d"; done
    fi
    for d in $(python_venv_folders "${1:-}"); do out="$out, $d/**"; done
    printf '%s' "${out#, }"
}

# Prints $1 with every letter as a two-case character class ([tT]), so a glob
# matches the name in any letter case the way cdxgen's ignore list does.
non_shipped_any_case() {
    local s="$1" out="" c i
    for ((i = 0; i < ${#s}; i++)); do
        c="${s:i:1}"
        if [[ "$c" == [[:lower:]] ]]; then out="${out}[$c$(printf '%s' "$c" | tr '[:lower:]' '[:upper:]')]"; else out="$out$c"; fi
    done
    printf '%s' "$out"
}

# syft --exclude flags for the same patterns; empty when the option keeps them.
# syft's globs are case-sensitive, so the folder names go in as character
# classes. Read the output with `read -ra`, which does not expand the globs.
# With <root>, the installed Python environments at its top are excluded in
# every case (syft lists each package installed in one).
non_shipped_syft_args() {
    local d out=""
    if non_shipped_enabled; then
        for d in $NON_SHIPPED_DIRS; do out="$out --exclude ./**/$(non_shipped_any_case "$d")/**"; done
        for d in $NON_SHIPPED_PATHS; do out="$out --exclude ./**/$d/**"; done
        for d in $NON_SHIPPED_FILE_GLOBS; do out="$out --exclude ./**/$d"; done
    fi
    for d in $(python_venv_folders "${1:-}"); do out="$out --exclude ./$d/**"; done
    printf '%s' "${out# }"
}

# Manifest files under the non-shipped folders, and workflow files, relative to
# the scan root and sorted. Names match in any letter case, as in cdxgen. The
# installed Python environments are not walked: their files are installed
# packages, recorded as the folder's pattern only.
non_shipped_manifests() {
    local root="$1" d re="" venv_prune=()
    for d in $NON_SHIPPED_DIRS; do re="$re|$d"; done
    re="(^|/)(${re#|})/"
    for d in $(python_venv_folders "$root"); do venv_prune+=(-o -path "./$d"); done
    (cd "$root" 2>/dev/null && find . \( -name node_modules -o -name .git "${venv_prune[@]}" \) -prune -o -type f -print 2>/dev/null) \
        | sed 's#^\./##' \
        | { grep -Ei "$NON_SHIPPED_PATH_FILE_RE|$re" || true; } \
        | { grep -Ei "$NON_SHIPPED_PATH_FILE_RE|$NON_SHIPPED_MANIFEST_RE" || true; } \
        | LC_ALL=C sort
    # Lock files under vendor/ (NON_SHIPPED_FILE_GLOBS) are left out too.
    (cd "$root" 2>/dev/null && find . \( -name node_modules -o -name .git "${venv_prune[@]}" \) -prune -o -type f -name package-lock.json -path '*/vendor/*' -print 2>/dev/null) \
        | sed 's#^\./##' | LC_ALL=C sort
}

# static_project_name <root>: the project's own package name, for the two lock
# file kinds that list the project as a package (yarn.lock beside package.json,
# uv.lock beside pyproject.toml). Prints nothing for any other tree.
static_project_name() {
    local root="$1"
    if [ -f "$root/yarn.lock" ] && [ -f "$root/package.json" ]; then
        jq -r '.name // empty' "$root/package.json" 2>/dev/null
    elif [ -f "$root/uv.lock" ] && [ -f "$root/pyproject.toml" ]; then
        awk '
            /^\[project\][[:space:]]*$/ { sec=1; next }
            /^\[/ { sec=0 }
            sec && /^[[:space:]]*name[[:space:]]*=/ {
                v=$0; sub(/^[^=]*=[[:space:]]*/, "", v)
                gsub(/^["'"'"']|["'"'"'][[:space:]]*(#.*)?$/, "", v)
                print v; exit }' "$root/pyproject.toml" 2>/dev/null
    fi
}

# static_drop_project_package <root> <sbom>: takes the project's own package out
# of a static read. Trivy lists it for yarn.lock and uv.lock, where a build does
# not, and puts it between the lock file and the direct dependencies; the
# dependencies it held move up to whatever listed it, so the graph still reaches
# every package. Nothing changes when the tree has neither lock file or no
# component carries the project's name.
static_drop_project_package() {
    local root="$1" sbom="$2" name py=false tmp="$2.self.tmp"
    name="$(static_project_name "$root")"
    [ -n "$name" ] || return 0
    [ -f "$root/uv.lock" ] && py=true
    if jq --arg name "$name" --argjson py "$py" '
        def norm: if $py then ascii_downcase | gsub("[-_.]+"; "-") else . end;
        def full: if (.group // "") != "" then "\(.group)/\(.name)" else (.name // "") end;
        ([.components[]?
          | select(.type == "library" and ((.purl // "") | startswith(if $py then "pkg:pypi/" else "pkg:npm/" end))
                   and ((full | norm) == ($name | norm)))
          | ."bom-ref"]) as $self
        | if ($self | length) == 0 then .
          else
            ([.dependencies[]? | select(.ref as $r | $self | any(. == $r)) | .dependsOn[]?] | unique) as $kids
            | .components |= map(select(."bom-ref" as $r | $self | any(. == $r) | not))
            | if has("dependencies") then
                .dependencies |= (map(select(.ref as $r | $self | any(. == $r) | not))
                  | map(if ((.dependsOn // []) | any(. as $d | $self | any(. == $d)))
                        then .dependsOn = (((.dependsOn - $self) + $kids) | unique) else . end))
              else . end
          end' "$sbom" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$sbom"
    else
        rm -f "$tmp"; return 1
    fi
}

# static_lift_lock_file_nodes <sbom>: Trivy puts one node per lock file between
# the root and the packages (root -> lock file -> direct dependencies). The lock
# file components come out of the list, so their dependency entries would point
# at nothing. Each ref that is neither a component nor the root is replaced by
# what it depends on (followed through further such refs, without repeats), and
# its own entry goes. With several lock files, the direct dependencies of each
# become the root's. Components are never removed.
static_lift_lock_file_nodes() {
    local sbom="$1" tmp="$1.lift.tmp"
    jq -e '(.dependencies | type) == "array"' "$sbom" >/dev/null 2>&1 || return 0
    if jq '
        (.metadata.component["bom-ref"] // "") as $root
        | (reduce (((.components // [])[]? | .["bom-ref"] // empty), (if $root != "" then $root else empty end)) as $r
             ({}; .[$r] = true)) as $known
        | (reduce .dependencies[] as $d ({};
             .[$d.ref // ""] = ((.[$d.ref // ""] // []) + ($d.dependsOn // [])))) as $down
        | def lift($seen):
            .[] | select(type == "string") | . as $r
            | if $known[$r] then $r
              elif any($seen[]; . == $r) then empty
              else ($down[$r] // []) | lift($seen + [$r]) end;
          .dependencies |= [ .[] | select($known[.ref // ""])
            | .ref as $self
            | if (.dependsOn | type) == "array"
              then .dependsOn = ([ .dependsOn | lift([]) ] | unique | map(select(. != $self)))
              else . end ]' "$sbom" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$sbom"
    else
        rm -f "$tmp"; return 1
    fi
}

# static_drop_gradle_boms <root> <sbom>: takes the BOMs out of a static read of
# gradle.lockfile. The lock file lists every module Gradle resolved, and a BOM
# (jackson-bom, kotlinx-coroutines-bom) is resolved as a platform: it has no
# jar and ships nothing. The lock file does not say which module is one, so a
# Maven component whose name ends in -bom is taken as a BOM (a build tells them
# apart exactly, by the platform variant). The graph loses the same refs.
# Nothing changes for a tree with no gradle.lockfile.
static_drop_gradle_boms() {
    local root="$1" sbom="$2" tmp="$2.bom.tmp"
    [ -f "$root/gradle.lockfile" ] || return 0
    if jq '
        def bom: ((.purl // "") | test("^pkg:maven/[^@?]*-bom(@|\\?|$)"));
        ([.components[]? | select(bom) | ."bom-ref" // empty]) as $drop
        | if ([.components[]? | select(bom)] | length) == 0 then .
          else
            .components |= map(select(bom | not))
            | if has("dependencies") then
                .dependencies |= (map(select(.ref as $r | $drop | any(. == $r) | not))
                  | map(if (.dependsOn | type) == "array"
                        then .dependsOn = (.dependsOn - $drop) else . end))
              else . end
          end' "$sbom" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$sbom"
    else
        rm -f "$tmp"; return 1
    fi
}

# generate_sbom_static <root> <out>: the SBOM of a source tree read from its lock
# file, with no build. `trivy fs` reads the lock files (the license scanner is
# the one that needs no vulnerability database), the lock files themselves come
# out of the list (Trivy lists each as a component without a purl) and the root
# depends on their direct dependencies (static_lift_lock_file_nodes), the project's
# own package comes out for yarn.lock and uv.lock (static_drop_project_package), the BOMs
# of gradle.lockfile come out (static_drop_gradle_boms), the
# lock file's package hashes are added (static-lock-hashes.py), and Trivy's 1.7
# document is lowered to 1.6 when the pipeline emits 1.6. Returns 1 when anything
# fails, so the caller can fall back to a build.
generate_sbom_static() {
    local root="$1" out="$2" tmp="$2.static.tmp" skip=() have
    command -v trivy >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || return 1
    read -ra skip <<< "$(non_shipped_trivy_args "$root")"
    if ! trivy fs --quiet --scanners license --format cyclonedx --offline-scan "${skip[@]}" -o "$tmp" "$root" 2>/dev/null \
       || ! jq -e '.bomFormat == "CycloneDX"' "$tmp" >/dev/null 2>&1; then
        rm -f "$tmp"; return 1
    fi
    if ! jq '.components = [(.components // [])[] | select(((.type == "application") and ((.purl // "") == "")) | not)]' "$tmp" > "$out" 2>/dev/null; then
        rm -f "$tmp" "$out"; return 1
    fi
    rm -f "$tmp"
    static_lift_lock_file_nodes "$out" || { rm -f "$out"; return 1; }
    static_drop_project_package "$root" "$out" || { rm -f "$out"; return 1; }
    static_drop_gradle_boms "$root" "$out" || { rm -f "$out"; return 1; }
    # Trivy leaves out the hashes the lock file records; a build writes them.
    if command -v python3 >/dev/null 2>&1; then
        python3 "${LIBDIR:-$(dirname "${BASH_SOURCE[0]}")}/static-lock-hashes.py" "$root" "$out" >/dev/null 2>&1 || true
    fi
    # Trivy writes 1.7. The pipeline's later step raises a 1.6 document to 1.7 when
    # asked, and lowering 1.7 to 1.6 is what cdx-copy-as-1.6.sh does (syft's own
    # convert would turn the root component into a component).
    have="$(jq -r '.specVersion // ""' "$out" 2>/dev/null)"
    if [ "$have" = "1.7" ] && [ "${CDX_SPEC_VERSION:-1.6}" = "1.6" ]; then
        if bash "${LIBDIR:-$(dirname "${BASH_SOURCE[0]}")}/cdx-copy-as-1.6.sh" "$out" "$out.conv" 2>/dev/null && [ -s "$out.conv" ]; then
            mv "$out.conv" "$out"
        else
            rm -f "$out" "$out.conv"; return 1
        fi
    fi
    return 0
}

# mark_sbom_detection <file> <how> <why>: say on the SBOM which way it was made.
mark_sbom_detection() {
    local file="$1" how="$2" why="$3" tmp
    [ -f "$file" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    tmp="${file}.detection.tmp"
    if jq --arg h "$how" --arg w "$why" '
        .metadata = (.metadata // {})
        | .metadata.properties = (((.metadata.properties // [])
              | map(select(.name != "bomlens:detection" and .name != "bomlens:detection-source")))
            + [{name: "bomlens:detection", value: $h}]
            + (if $w != "" then [{name: "bomlens:detection-source", value: $w}] else [] end))' "$file" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$file"
    else
        rm -f "$tmp"
    fi
}

# Record the patterns and the manifest files left out, in the two properties
# build-prep.sh writes on the cdxgen path. The file list is capped at 50. An
# installed Python environment at the top of <root> is recorded as its pattern
# even when BOMLENS_INCLUDE_NON_SHIPPED keeps the rest.
mark_sbom_excluded() {
    local file="$1" root="$2" list="" globs tmp
    [ -f "$file" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    globs=$(non_shipped_globs "$root")
    [ -n "$globs" ] || return 0
    if non_shipped_enabled; then list=$(non_shipped_manifests "$root"); fi
    tmp="${file}.excluded.tmp"
    if jq --arg globs "$globs" --arg list "$list" '
        ($list | split("\n") | map(select(length > 0))) as $f
        | .metadata = (.metadata // {})
        | .metadata.properties = (((.metadata.properties // [])
              | map(select(.name != "bomlens:excluded-paths" and .name != "bomlens:excluded-manifests")))
            + [{name: "bomlens:excluded-paths", value: $globs}]
            + (if ($f | length) > 0
               then [{name: "bomlens:excluded-manifests",
                      value: (($f[0:50] | join(", "))
                              + (if ($f | length) > 50 then " (+\(($f | length) - 50) more)" else "" end))}]
               else [] end))' "$file" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$file"
    else
        rm -f "$tmp"
    fi
}

# Record that the SBOM came from the shallow syft fallback (direct deps only),
# with the reason, so the web UI can explain why the dependency graph is thin.
# Mirrors the other bomlens:* metadata signals the server reads (survives
# stamp/normalize like bomlens:suggest-identify-vendored does). Shared by
# entrypoint.sh (web UI) and, through the MODE=SOURCE-FALLBACK entrypoint.sh
# branch, bomlens.sh (CLI) -- both run this inside the scanner image, where
# jq is guaranteed, rather than depending on a host jq.
mark_sbom_degraded() {
    local file="$1" reason="$2" tmp
    [ -f "$file" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    tmp="${file}.degraded.tmp"
    if jq --arg r "$reason" \
        '(.metadata.properties) = ((.metadata.properties // []) + [{name:"bomlens:sbom-tool-degraded", value:$r}])' \
        "$file" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$file"
    else
        rm -f "$tmp"
    fi
}

# mark_sbom_registry_refused <file> [reason]: record on the SBOM that stage 1
# wrote it although the package registry refused some downloads, as
# bomlens:registry-refused (registry-auth, the stage1_fail_reason word for a
# refused login). The web UI shows a notice for it, and
# mark_compositions_aggregate declares the graph incomplete. An entry already
# there is replaced, so the property appears once.
mark_sbom_registry_refused() {
    local file="$1" reason="${2:-registry-auth}" tmp
    [ -f "$file" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    tmp="${file}.registry.tmp"
    if jq --arg r "$reason" '
        .metadata = (.metadata // {})
        | .metadata.properties = (((.metadata.properties // [])
              | map(select(.name != "bomlens:registry-refused")))
            + [{name: "bomlens:registry-refused", value: $r}])' "$file" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$file"
    else
        rm -f "$tmp"
    fi
}

# package.json files the syft fallback's quality gate reads: the root and, if
# it declares workspaces, each workspace member. npm/yarn workspaces come from
# package.json's own "workspaces" field (array, or "packages" under an
# object); pnpm's come from pnpm-workspace.yaml's "packages:" list. Globs are
# resolved with a plain shell glob, not full workspace semantics (no
# negation, no nested globstars) -- enough to tell "nothing declared" from
# "something declared", which is all the gate needs.
_node_workspace_package_jsons() {
    local root="$1" glob dir
    if [ -f "$root/pnpm-workspace.yaml" ]; then
        while IFS= read -r glob; do
            [ -n "$glob" ] || continue
            for dir in "$root"/$glob; do
                [ -f "$dir/package.json" ] && printf '%s\n' "$dir/package.json"
            done
        done <<EOF
$(sed -n "s/^[[:space:]]*-[[:space:]]*['\"]\\{0,1\\}\\([^'\"]*\\)['\"]\\{0,1\\}[[:space:]]*\$/\\1/p" "$root/pnpm-workspace.yaml")
EOF
    elif [ -f "$root/package.json" ] && command -v jq >/dev/null 2>&1; then
        while IFS= read -r glob; do
            [ -n "$glob" ] || continue
            for dir in "$root"/$glob; do
                [ -f "$dir/package.json" ] && printf '%s\n' "$dir/package.json"
            done
        done <<EOF
$(jq -r '.workspaces? | if type=="array" then .[] elif type=="object" then (.packages // [])[] else empty end' "$root/package.json" 2>/dev/null)
EOF
    fi
}

# Declared dependency names (dependencies + devDependencies, deduplicated)
# from the root package.json and every workspace member found above.
_node_declared_dep_names() {
    local root="$1" pkg names=""
    command -v jq >/dev/null 2>&1 || return 0
    for pkg in "$root/package.json" $(_node_workspace_package_jsons "$root"); do
        [ -f "$pkg" ] || continue
        names="$names
$(jq -r '((.dependencies // {}) + (.devDependencies // {})) | keys[]?' "$pkg" 2>/dev/null)"
    done
    printf '%s\n' "$names" | sed '/^$/d' | LC_ALL=C sort -u
}

# Node/npm quality gate for the syft fallback (direct deps only, no build):
# syft's pnpm-lock.yaml parsing can miss every real dependency and return only
# its own platform tooling -- a "successful" scan that in fact describes
# nothing about the project. If not one declared name (root or any workspace
# member) shows up in the fallback SBOM, the result is not usable.
# Returns 0 (fallback covers at least one declared name, keep it), 1 (covers
# none -- discard it), or 2 (no package.json/no declared names anywhere, or no
# jq -- the gate does not apply, accept the fallback as-is).
node_fallback_covers_declared_deps() {
    local root="$1" sbom="$2" names found
    command -v jq >/dev/null 2>&1 || return 2
    [ -f "$sbom" ] || return 2
    names=$(_node_declared_dep_names "$root")
    [ -n "$names" ] || return 2
    found=$(jq -r '[.components[]?.name] | unique | .[]?' "$sbom" 2>/dev/null)
    while IFS= read -r n; do
        [ -n "$n" ] || continue
        printf '%s\n' "$found" | grep -qxF "$n" && return 0
    done <<EOF
$names
EOF
    return 1
}

# Applies the gate above to a just-written syft-fallback SBOM: removes it and
# prints actionable guidance on the stream named by $3 (usually stderr) if it
# covers none of the declared dependencies, leaves it alone otherwise. $1 the
# SBOM file, $2 the scanned root, $4 the stage 1 reason and $5, with
# npmrc-refused, the cause npmrc_refused_cause gave for its log, when known.
# With npmrc-refused the guidance names that cause, not a missing lock file.
# Returns 0 (kept) or 1 (discarded).
apply_node_fallback_quality_gate() {
    local file="$1" root="$2" stream="${3:-2}" reason="${4:-}" cause="${5:-}"
    node_fallback_covers_declared_deps "$root" "$file"
    case $? in
        1)
            rm -f "$file"
            if [ "$reason" = npmrc-refused ]; then
                {
                    echo "[ERROR] cdxgen refused to run the package install ${cause:-$(npmrc_refused_cause "")}, and the fallback scan found none of the project's declared dependencies (direct-deps-only manifest reading), so no SBOM is written."
                    echo "        Commit a lock file (package-lock.json, yarn.lock or pnpm-lock.yaml), or remove that setting from .npmrc (pass a proxy or CA through HTTPS_PROXY and SBOM_EXTRA_CA_CERTS instead), then re-scan."
                } >&"$stream"
                return 1
            fi
            {
                echo "[ERROR] The dependency resolver failed and the fallback scan found none of the project's declared dependencies (direct-deps-only manifest reading), so the result would misrepresent the scan as covering the dependency tree when it covers none of it."
                echo "        Commit a lockfile (package-lock.json, npm-shrinkwrap.json, yarn.lock or pnpm-lock.yaml) that matches package.json if one is missing, or run 'npm install'/'pnpm install' once so a resolvable lockfile is present, then re-scan."
                echo "        Or scan from an environment where cdxgen itself can run (Docker access for the web UI's source scan; a working docker.sock for the CLI's transitive resolution) instead of relying on this direct-deps-only fallback."
            } >&"$stream"
            return 1
            ;;
        *) return 0 ;;
    esac
}

# Prints the first file under $1, at most $2 levels deep, that matches the find
# tests after them. VCS data, installed dependencies and build output are not
# walked, nor are the non-shipped folders when NON_SHIPPED_DIRS is defined.
_detect_first() {
    local d="$1" depth="$2" n prune=()
    shift 2
    for n in .git node_modules vendor build target bin obj .build Pods .venv ${NON_SHIPPED_DIRS:-}; do
        prune+=(-o -name "$n")
    done
    (cd "$d" 2>/dev/null && find . -maxdepth "$depth" \( "${prune[@]:1}" \) -prune -o -type f \( "$@" \) -print -quit 2>/dev/null)
}

# True when $1 holds a Gradle settings or build script.
_detect_gradle_root() {
    local g
    for g in settings.gradle settings.gradle.kts build.gradle build.gradle.kts; do
        [ -f "$1/$g" ] && return 0
    done
    return 1
}

# True when $1/package.json declares devDependencies and no dependencies. Read
# without jq, which the host CLI does not require.
_detect_node_dev_only() {
    local flat
    [ -f "$1/package.json" ] || return 1
    flat=$(tr -d '\r\n' < "$1/package.json")
    case "$flat" in *'"devDependencies"'*) ;; *) return 1 ;; esac
    ! printf '%s' "$flat" | grep -qE '"dependencies"[[:space:]]*:[[:space:]]*\{[[:space:]]*"'
}

detect_lang() {
    local d="$1" langs=""
    # Android: a Gradle project (a settings or build script at the root) that
    # applies the Android plugin. The plugin shows up as its id in the version
    # catalog, as the id or a catalog alias in a build script, as the Groovy or
    # Kotlin DSL `namespace`, or through an AndroidManifest.xml (app/src/main is
    # four levels down). Without a Gradle root a manifest alone does not count: a
    # .NET MAUI app carries one under Platforms/Android.
    if _detect_gradle_root "$d" && {
           grep -qsE 'id *= *"com\.android\.(application|library)"' "$d/gradle/libs.versions.toml" \
        || grep -qsE "com\.android\.(application|library)|namespace *=? *['\"]|alias\(libs\.plugins\.android\.(application|library)\)" \
               "$d"/build.gradle "$d"/build.gradle.kts "$d"/app/build.gradle "$d"/app/build.gradle.kts \
        || [ -n "$(_detect_first "$d" 6 -name AndroidManifest.xml)" ]; }; then
        echo "android"; return
    fi
    # iOS / Swift: SPM (Package.swift), CocoaPods (Podfile), or Xcode project
    if [ -f "$d/Package.swift" ] || [ -f "$d/Podfile" ] || [ -f "$d/Podfile.lock" ] \
       || ls "$d"/*.xcodeproj >/dev/null 2>&1 || ls "$d"/*.xcworkspace >/dev/null 2>&1; then
        echo "swift"; return
    fi
    [ -f "$d/Cargo.toml" ] && langs="$langs rust"
    [ -f "$d/go.mod" ] && langs="$langs go"
    [ -f "$d/Gemfile" ] && langs="$langs ruby"
    # Separate single-pattern globs: `ls a.gradle *.gradle.kts` exits non-zero when
    # one variant is absent, which would mis-skip gradle-only / kts-only projects.
    { [ -f "$d/pom.xml" ] || ls "$d"/*.gradle >/dev/null 2>&1 || ls "$d"/*.gradle.kts >/dev/null 2>&1; } && langs="$langs java"
    # setup.py/setup.cfg predate pyproject.toml and are still what a lot of
    # scientific Python ships: leaving them out made such a project detect as
    # "unknown", which sent it to the all-in-one image AND told the user no
    # manifest was found while the scan went on to resolve its dependencies.
    { [ -f "$d/requirements.txt" ] || [ -f "$d/pyproject.toml" ] \
      || [ -f "$d/setup.py" ] || [ -f "$d/setup.cfg" ] || [ -f "$d/Pipfile" ]; } && langs="$langs python"
    [ -f "$d/package.json" ] && langs="$langs node"
    [ -f "$d/composer.json" ] && langs="$langs php"
    { ls "$d"/*.csproj >/dev/null 2>&1 || ls "$d"/*.fsproj >/dev/null 2>&1 \
      || ls "$d"/*.sln >/dev/null 2>&1 || ls "$d"/*.slnx >/dev/null 2>&1; } && langs="$langs dotnet"
    # C/C++ with a package manager (Conan / vcpkg). cdxgen's all-in-one image
    # resolves these; raw CMake/Make C/C++ has no manifest and stays "unknown".
    { [ -f "$d/conanfile.txt" ] || [ -f "$d/conanfile.py" ] || [ -f "$d/vcpkg.json" ]; } && langs="$langs cpp"
    # .NET solutions usually keep their projects in subfolders (src/App/App.csproj).
    # A .NET project found there counts like one at the root. A package.json with
    # only devDependencies beside it is an e2e or tooling setup, not a Node.js
    # project, so it does not turn the tree into mixed.
    case "$langs " in
        *" dotnet "*) ;;
        *)
            [ -n "$(_detect_first "$d" 4 -name '*.csproj' -o -name '*.fsproj' -o -name '*.sln' -o -name '*.slnx')" ] \
                && langs="$langs dotnet" ;;
    esac
    case "$langs " in
        *" dotnet "*)
            case "$langs " in *" node "*) _detect_node_dev_only "$d" && langs="${langs/ node/}" ;; esac ;;
    esac
    # shellcheck disable=SC2086
    set -- $langs
    # Nothing at the root: an Xcode project or a Swift package one or two folders
    # down (App/App.xcodeproj, ios/Podfile) still means Swift. Only when no other
    # language was found, so a Node.js or Flutter tree with an ios/ folder keeps
    # the language its root manifest names. project.pbxproj is the file inside an
    # .xcodeproj; the search is files, as _detect_first reads them.
    if [ "$#" -eq 0 ] && [ -n "$(_detect_first "$d" 3 -name project.pbxproj -o -name Package.swift -o -name Podfile -o -name Podfile.lock -o -name Package.resolved)" ]; then
        echo "swift"; return
    fi
    if [ "$#" -eq 1 ]; then echo "$1"; elif [ "$#" -eq 0 ]; then echo "unknown"; else echo "mixed"; fi
}

# manifest_below_root <dir>: the first package manifest of a kind detect_lang
# reads at the root, found in a folder one or two levels below $1 (app-node/,
# services/api/), relative to $1. Prints nothing when there is none.
# detect_lang reads the root only, so a tree that keeps its projects in
# subfolders is "unknown" and goes to the all-in-one image, which reads every
# folder: the caller uses this to tell that tree from one with no manifest of
# its own. Deeper folders, and folders that usually hold copied-in code or
# documentation (MANIFEST_BELOW_ROOT_SKIP, at any depth and in any letter
# case, so ThirdParty/ too), are not searched: a
# .sln deep in a vendored zlib does not make a C/C++ tree a project with a
# manifest. Nor are the folders _detect_first skips and the installed Python
# environments.
MANIFEST_BELOW_ROOT_SKIP="third_party third-party thirdparty 3rdparty external extern contrib vendor deps docs"
manifest_below_root() {
    local d="$1" venv n skip=() found
    [ -n "$d" ] && [ -d "$d" ] || return 0
    for venv in $(python_venv_folders "$d"); do skip+=(! -path "./$venv/*"); done
    for n in $MANIFEST_BELOW_ROOT_SKIP; do skip+=(! -ipath "*/$n/*"); done
    found="$(_detect_first "$d" 3 \( -name package.json -o -name requirements.txt -o -name pyproject.toml \
        -o -name setup.py -o -name setup.cfg -o -name Pipfile -o -name pom.xml -o -name '*.gradle' \
        -o -name '*.gradle.kts' -o -name go.mod -o -name Cargo.toml -o -name Gemfile -o -name composer.json \
        -o -name '*.csproj' -o -name '*.fsproj' -o -name '*.sln' -o -name '*.slnx' -o -name conanfile.txt \
        -o -name conanfile.py -o -name vcpkg.json -o -name Package.swift -o -name Podfile \) "${skip[@]}")"
    printf '%s' "${found#./}"
}

# has_c_sources <dir> [--skip-installed]: true when a C or C++ source or
# header file is anywhere under $1. The test suggest-vendored.sh and the
# no-manifest notes use to decide whether --identify-vendored is worth
# suggesting. With --skip-installed, node_modules and .git are not walked: a
# header an npm package ships (node_modules/nan/nan.h) is not the project's
# C/C++ source.
has_c_sources() {
    local prune=()
    [ -n "${1:-}" ] && [ -d "$1" ] || return 1
    [ "${2:-}" = --skip-installed ] && prune=(\( -name node_modules -o -name .git \) -prune -o)
    [ -n "$(find "$1" ${prune[@]+"${prune[@]}"} -type f \( -name '*.c' -o -name '*.cc' -o -name '*.cpp' -o -name '*.cxx' \
        -o -name '*.h' -o -name '*.hpp' -o -name '*.hh' \) -print -quit 2>/dev/null)" ]
}

# The highest Java toolchain version the Gradle builds under $1 declare, or
# nothing. A Gradle toolchain asks for that exact JDK, and without a toolchain
# download repository (auto-provisioning) the build fails to resolve its
# dependencies when the image has another one. Read from *.gradle and
# *.gradle.kts files in $1 and up to five folders below it (buildSrc and
# build-logic convention plugins sit that deep), skipping the folders
# _detect_first skips (the non-shipped ones unless BOMLENS_INCLUDE_NON_SHIPPED
# is set) and comments:
#   JavaLanguageVersion.of(25)  (languageVersion.set(...), languageVersion = ...)
#   jvmToolchain(25)            (Kotlin)
# The argument may also be a variable defined in the same file, optionally
# converted (.toInteger(), .toInt(), .toString(), as int); its value is read
# from that definition (_java_toolchain_awk). A version from a version
# catalog, from a variable of another file or from an environment variable
# alone is not read. A Maven pom.xml is read by maven_java_pick instead.
java_toolchain_version() {
    local d="$1" n prune=()
    [ -n "$d" ] && [ -d "$d" ] || return 0
    for n in .git .gradle node_modules vendor build target bin obj .build Pods .venv; do
        prune+=(-o -name "$n")
    done
    if non_shipped_enabled; then
        for n in $NON_SHIPPED_DIRS; do prune+=(-o -name "$n"); done
    fi
    # The gradle.properties values come first, from regular files only (find
    # -type f: never a symlink, a FIFO or a device), as "folder<TAB>key<TAB>value"
    # lines, at most 64 KB of them. The build files' awk gets them through the
    # environment and opens no file itself.
    (cd "$d" 2>/dev/null || exit 0
     _JAVA_TC_PROPS="$(find . -maxdepth 6 \( "${prune[@]:1}" \) -prune -o -type f -name gradle.properties \
         -exec awk "$(_java_toolchain_props_awk)" {} + 2>/dev/null | head -c 65536)" \
         find . -maxdepth 6 \( "${prune[@]:1}" \) -prune -o -type f \( -name '*.gradle' -o -name '*.gradle.kts' \) \
         -exec awk "$(_java_toolchain_awk)" {} + 2>/dev/null) \
        | grep -E '^[0-9]{1,3}$' | sed 's/^0*\([0-9]\)/\1/' | sort -n | tail -1 || true
}

# _java_toolchain_props_awk: the awk program that reads gradle.properties
# files for java_toolchain_version. Prints "folder<TAB>key<TAB>value" for each
# key Gradle property names can take (letters, digits, _ . -) with a value of
# at most 16 characters. A line over 4096 characters and a path holding a tab
# are skipped.
_java_toolchain_props_awk() {
    cat <<'AWK'
FNR == 1 { dir = FILENAME; sub(/\/[^\/]*$/, "", dir); skip = (FILENAME ~ /\t/) }
skip || length($0) > 4096 { next }
{
    line = $0; sub(/^[ \t]+/, "", line)
    if (line == "" || line ~ /^[#!]/) next
    if (!match(line, /[=: \t]/)) next
    key = substr(line, 1, RSTART - 1)
    if (key !~ /^[A-Za-z0-9_.-]+$/) next
    val = substr(line, RSTART); sub(/^[ \t]*[=:]?[ \t]*/, "", val); sub(/[ \t\r]+$/, "", val)
    if (length(val) <= 16) print dir "\t" key "\t" val
}
AWK
}

# _java_toolchain_awk: the awk program java_toolchain_version runs over the
# build files, printing one candidate version per line. It drops // line
# comments and /* */ blocks (across lines too, and never past the end of a
# file) before anything is matched. A line over 4096 characters holds no
# declaration worth reading and is skipped, in a gradle.properties file too,
# which keeps the scan of a crafted file linear. Per file it reads:
#   JavaLanguageVersion.of(25), jvmToolchain("25")     the number itself
#   JavaLanguageVersion.of(v), jvmToolchain(v.toInt())  v, looked up below
#   def v = <expression> (also val, var, final, a type, val v: String = ...)
#                                                       the first one in the file
#   val v: String by project                            the Gradle property v
# A definition outside any { } block wins over one inside a block; among
# equals the first in the file counts (a later reassignment is not followed;
# the rerun in java_retry_image covers a build where that matters).
# A definition that reads a Gradle property p (hasProperty("p"), getProperty,
# findProperty, property, providers.gradleProperty("p"), properties["p"]; not
# System.getProperty) takes p=N from the gradle.properties nearest the build
# file, up to the scanned folder, as _java_toolchain_props_awk read it into
# _JAVA_TC_PROPS (the last value of a key in a file counts, as in Gradle). Failing that, the default it gives counts:
# the number after its last ?: or the ternary's :, or in getOrElse("N"); or
# the number it is set to. Only the awk features busybox, mawk and the BSD
# awk share are used.
_java_toolchain_awk() {
    cat <<'AWK'
function strip(s) {
    sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s
}
function digits(s) { gsub(/[^0-9]/, "", s); return s }
BEGIN {
    n = split(ENVIRON["_JAVA_TC_PROPS"], pl, "\n")
    for (i = 1; i <= n; i++) {
        if (split(pl[i], pf, "\t") != 3) continue
        props[pf[1] SUBSEP pf[2]] = pf[3]
    }
}
# The value of Gradle property p in the gradle.properties nearest file f.
function gprop(f, p,    dir) {
    dir = f
    while (dir ~ /\//) {
        sub(/\/[^\/]*$/, "", dir)
        if ((dir SUBSEP p) in props) return (props[dir SUBSEP p] ~ /^[0-9]+$/) ? props[dir SUBSEP p] : ""
    }
    return ""
}
# The Gradle property an expression reads, or "".
function propname(e,    pre, m) {
    while (match(e, /([Pp]roperty[ \t]*\([ \t]*|properties[ \t]*\[[ \t]*)["'][A-Za-z0-9_.-]+["']/)) {
        pre = substr(e, 1, RSTART - 1)
        m = substr(e, RSTART, RLENGTH)
        e = substr(e, RSTART + RLENGTH)
        if (pre ~ /System\.(get)?$/) continue
        sub(/^[^"']*["']/, "", m); sub(/["']$/, "", m)
        return m
    }
    return ""
}
# The number an expression falls back to, or "".
function fallback(e) {
    if (match(e, /getOrElse[ \t]*\([ \t]*["']?[0-9]+["']?[ \t]*\)/)) return digits(substr(e, RSTART, RLENGTH))
    if (e ~ /\?/ && match(e, /:[ \t]*\(?[ \t]*["']?[0-9]+["']?[ \t]*\)?[ \t]*(\.(toInteger|toInt|toString)\(\)|[ \t]+as[ \t]+(int|Integer))?[ \t]*\)?[ \t]*;?[ \t]*$/))
        return digits(substr(e, RSTART, RLENGTH))
    if (e ~ /^[ \t]*["']?[0-9]+["']?[ \t]*(\.(toInteger|toInt|toString)\(\)|[ \t]+as[ \t]+(int|Integer))?[ \t]*;?[ \t]*$/) return digits(e)
    return ""
}
function flush(f,    name, e, p, v) {
    for (name in refs) {
        v = ""
        if (name in byproj) v = gprop(f, name)
        else if (name in defs) {
            e = (name in defs0) ? defs0[name] : defs[name]
            p = propname(e)
            if (p != "") v = gprop(f, p)
            if (v == "") v = fallback(e)
        }
        if (v != "") print v
    }
    split("", refs); split("", defs); split("", defs0); split("", byproj)
}
FNR == 1 { if (cur != "") flush(cur); cur = FILENAME; blk = 0; depth = 0 }
length($0) > 4096 { next }
{
    line = $0; out = ""
    while (line != "") {
        if (blk) { i = index(line, "*/"); if (!i) { line = ""; break }; line = substr(line, i + 2); blk = 0; continue }
        a = index(line, "/*"); b = index(line, "//")
        if (b && (!a || b < a)) { out = out substr(line, 1, b - 1); line = ""; break }
        if (a) { out = out substr(line, 1, a - 1); line = substr(line, a + 2); blk = 1; continue }
        out = out line; line = ""
    }
    if (match(out, /^[ \t]*val[ \t]+[A-Za-z_][A-Za-z0-9_]*([ \t]*:[ \t]*[A-Za-z?]+)?[ \t]+by[ \t]+project([^A-Za-z0-9_.]|$)/)) {
        h = out; sub(/^[ \t]*val[ \t]+/, "", h); match(h, /^[A-Za-z_][A-Za-z0-9_]*/)
        h = substr(h, 1, RLENGTH)
        if (!(h in defs) && !(h in byproj)) byproj[h] = 1
    } else if (match(out, /^[ \t]*((def|val|var|final|static|private|int|Integer|String)[ \t]+)+[A-Za-z_][A-Za-z0-9_]*([ \t]*:[ \t]*[A-Za-z?]+)?[ \t]*=/) \
               && substr(out, RSTART + RLENGTH, 1) != "=") {
        h = substr(out, 1, RLENGTH - 1); e = substr(out, RLENGTH + 1)
        sub(/[ \t]*:[ \t]*[A-Za-z?]+[ \t]*$/, "", h); h = strip(h)
        match(h, /[A-Za-z_][A-Za-z0-9_]*$/); h = substr(h, RSTART, RLENGTH)
        if (!(h in defs) && !(h in byproj)) defs[h] = e
        if (depth == 0 && !(h in defs0)) defs0[h] = e
    }
    rest = out
    while (match(rest, /(JavaLanguageVersion\.of|jvmToolchain)[ \t]*\([ \t]*/)) {
        rest = substr(rest, RSTART + RLENGTH)
        if (match(rest, /^["']?[0-9]+/)) { print digits(substr(rest, 1, RLENGTH)); continue }
        if (match(rest, /^[A-Za-z_][A-Za-z0-9_]*[ \t]*(\.(toInteger|toInt|toString)\(\)|[ \t]+as[ \t]+(int|Integer))?[ \t]*\)/)) {
            h = substr(rest, 1, RLENGTH); match(h, /^[A-Za-z_][A-Za-z0-9_]*/)
            refs[substr(h, 1, RLENGTH)] = 1
        }
    }
    # The block depth at the start of the next line.
    t = out; depth += gsub(/\{/, "", t); t = out; depth -= gsub(/\}/, "", t)
    if (depth < 0) depth = 0
}
END { if (cur != "") flush(cur) }
AWK
}

# The cdxgen image table, build-images.txt beside this file (the web UI's
# build broker reads the same file): CDXGEN_LANG_IMAGES and
# CDXGEN_JDK_IMAGES hold "key=name" words, CDXGEN_JAVA_JDKS the JDKs the
# published cdxgen Java images carry and CDXGEN_JAVA_DEFAULT the one used when
# nothing in the build asks for another. Every Java image also has its own
# Gradle (8.14.5), used when the build has no wrapper.
CDXGEN_LANG_IMAGES=""
CDXGEN_JDK_IMAGES=""
CDXGEN_JAVA_JDKS=""
CDXGEN_JAVA_DEFAULT=""
_load_build_images() {
    local f kind key name _rest
    f="$(dirname "${BASH_SOURCE[0]}")/build-images.txt"
    if [ ! -r "$f" ]; then
        echo "[ERROR] $f is missing, so no cdxgen image can be chosen. Reinstall BomLens." >&2
        return 0
    fi
    while read -r kind key name _rest || [ -n "$kind" ]; do
        key="${key%$'\r'}"; name="${name%$'\r'}"
        case "$kind" in
            lang) CDXGEN_LANG_IMAGES="${CDXGEN_LANG_IMAGES:+$CDXGEN_LANG_IMAGES }$key=$name" ;;
            jdk)  CDXGEN_JDK_IMAGES="${CDXGEN_JDK_IMAGES:+$CDXGEN_JDK_IMAGES }$key=$name"
                  CDXGEN_JAVA_JDKS="${CDXGEN_JAVA_JDKS:+$CDXGEN_JAVA_JDKS }$key" ;;
            default-jdk) CDXGEN_JAVA_DEFAULT="$key" ;;
        esac
    done < "$f"
}
_load_build_images

# _build_image_name <key=name words> <key>: the name the table gives <key>.
_build_image_name() {
    local e
    for e in $1; do
        [ "${e%%=*}" != "$2" ] || { echo "${e#*=}"; return 0; }
    done
    return 1
}

# _java_image_name <jdk>: the cdxgen image name for a JDK in CDXGEN_JAVA_JDKS.
_java_image_name() {
    _build_image_name "$CDXGEN_JDK_IMAGES" "$1"
}

# _java_has_image <jdk>: true when a published image has that JDK.
_java_has_image() {
    case " $CDXGEN_JAVA_JDKS " in *" ${1:-x} "*) return 0 ;; esac
    return 1
}

# maven_args_problem <value>: why a BOMLENS_MAVEN_ARGS value is refused, or
# nothing when it is accepted. The value is split on spaces and never goes
# through eval or a shell, but it reaches every Maven the scan runs, so only
# these are accepted:
#   -P<profiles>, -P <profiles>, --activate-profiles <profiles>
#   -pl <modules>, --projects <modules>, -am, -amd, -N
#   -D<name>[=<value>] (a value has no space or quote)
#   -o, --offline, -U, -nsu
# Refused: any other option and any goal or phase; -s, -gs, -t, -f and -l
# (the scan sets the settings, toolchains, pom and log itself); -D names that
# move Maven's own folders (maven.repo.*, maven.home, settings.*, user.*, and
# the like) or that set what the goals the scan runs write, skip or include
# (mdep.*, cyclonedx.*, quarkus.dependency.sbom.*, quarkus.analytics.*,
# skip, includes, excludes, outputEncoding, outputFile, outputType, outputName,
# outputFormat, outputDirectory, appendOutput, artifact, schemaVersion, the
# scope and include/exclude filters, and so on; ordinary project properties
# such as skipTests and revision are accepted); a message never prints a -D
# value (it can be a secret); and any character outside letters, digits, space and _ . , : = @ / + ! -
# build-prep.sh keeps its own copy of this check (it is mounted alone into the
# stage 1 container); tests/test-maven-build-env.sh checks the two agree.
maven_args_problem() {
    local mva_a mva_t mva_want mva_name mva_n
    mva_a="${1:-}"; mva_want=""; mva_n=0
    case "$mva_a" in
        *[!A-Za-z0-9\ _.,:=@/+!-]*)
            echo "it holds a character that is not allowed (only letters, digits, space and _ . , : = @ / + ! - are; shell characters such as ; | & \$ \` quotes < > ( ) * ? are refused)"
            return 0 ;;
    esac
    set -f
    for mva_t in $mva_a; do
        mva_n=$((mva_n + 1))
        if [ -n "$mva_want" ]; then
            case "$mva_t" in -*) set +f; echo "$mva_want needs a value, not another option (argument $mva_n)"; return 0 ;; esac
            mva_want=""; continue
        fi
        case "$mva_t" in
            -P|--activate-profiles) mva_want="$mva_t" ;;
            -pl|--projects) mva_want="$mva_t" ;;
            -P?*|--activate-profiles=?*|-pl?*|--projects=?*) ;;
            -am|-amd|-N|-o|--offline|-U|-nsu) ;;
            -s|-s?*|--settings*|-gs|-gs?*|--global-settings*|-t|-t?*|--toolchains*|-gt|-gt?*|--global-toolchains*|-f|-f?*|--file*|-l|-l?*|--log-file*)
                set +f; echo "'${mva_t%%=*}' is refused: the scan sets the Maven settings, toolchains, pom and log itself"; return 0 ;;
            -D?*)
                mva_name="${mva_t#-D}"; mva_name="${mva_name%%=*}"
                case "$mva_name" in
                    '') set +f; echo "-D needs a property name (-D<name>[=<value>], argument $mva_n)"; return 0 ;;
                    *[!A-Za-z0-9_.-]*) set +f; echo "a -D property name has a character that is not allowed (-D<name>[=<value>], argument $mva_n)"; return 0 ;;
                    maven.repo.*|maven.home*|maven.multiModule*|maven.ext.*|maven.user.*|maven.installation.*|maven.project.*|settings.*|user.*|java.home*|java.io.tmpdir*)
                        set +f; echo "'-D$mva_name' is refused: it moves a folder the scan manages (the Maven local repository, settings or home)"; return 0 ;;
                    mdep.*|cyclonedx.*|quarkus.dependency.sbom.*|quarkus.analytics.*|skip|includes|excludes|outputEncoding|outputFile|outputType|outputName|outputFormat|outputDirectory|outputAbsoluteArtifactFilename|appendOutput|artifact|schemaVersion|projectType|scope|verbose|tokens|sort|silent|includeScope|excludeScope|includeCompileScope|includeProvidedScope|includeRuntimeScope|includeSystemScope|includeTestScope|excludeTransitive|includeTypes|excludeTypes|includeClassifiers|excludeClassifiers|includeArtifactIds|excludeArtifactIds|includeGroupIds|excludeGroupIds|excludeTestProject|includeLicenseText|includeBomSerialNumber|skipNotDeployed)
                        set +f; echo "'-D$mva_name' is refused: it sets what the Maven goals the scan runs write, skip or include (output file and format, scopes, skip flags)"; return 0 ;;
                esac ;;
            -*) set +f; echo "'${mva_t%%=*}' is not accepted (accepted: -P, -pl, -am, -amd, -N, -D<name>[=<value>], -o, -U, -nsu)"; return 0 ;;
            *) set +f; echo "argument $mva_n is not an option; goals and phases are not accepted (the scan runs its own goals)"; return 0 ;;
        esac
    done
    set +f
    [ -z "$mva_want" ] || echo "$mva_want needs a value"
    return 0
}

# maven_java_pick <dir>: the Java image JDK a Maven build asks for, as one
# tab separated line, or nothing when nothing in the root pom.xml of <dir>
# changes the image. The first field is
#   pick    a JDK other than Java 21 (CDXGEN_JAVA_DEFAULT): fields 2 and 3 are
#           the JDK and what asked for it
#   nofit   what the pom asks for (field 3) fits no image JDK; Java 21 stays
#   bad     a Java version requirement (field 3) that cannot be read; Java 21
#           stays
# Java 21 is the default because the JDK Maven itself runs on is not the JDK
# it compiles for: java.version, maven.compiler.release, source and target
# (as properties or in a plugin's <configuration>) name the bytecode target,
# and dependency resolution runs without them. A Java 8 target resolves on
# Java 21, and a Java 8 image would break the Maven extensions and plugins
# that need Java 11 or later. So a compiler value only moves the image when
# it is above 21 (the smallest image JDK at or above it), and the Enforcer's
# <requireJavaVersion><version> and the toolchains plugin's <jdk><version>
# only when they do not admit Java 21. The first is a minimum when it is a bare
# version and a range otherwise; the second is exactly that version when it is
# bare and a range otherwise (Maven's version range rules, with exclusive
# bounds and unions). For the Enforcer an image JDK J is the version J.0.99, a
# recent patch release of J (the images track the latest one), so (,17] does
# not admit the Java 17 image and (21,) and [21.0.5,) admit Java 21; for the
# toolchains plugin it is the version J, as toolchains.xml lists it (1.8 reads
# as 8 in both). The JDK chosen is the one every such requirement admits
# and that is at or above the compiler values, the closest to 21 (the lower
# one on a tie). Only the root pom.xml is read (no parent pom, no module, no
# profile), after dropping comments and resolving ${property} from its own
# <properties>. The compiler plugin's <configuration> counts from <plugins> and
# <pluginManagement> (the plugin's artifactId is maven-compiler-plugin); the
# Enforcer and toolchains plugins only from <plugins>, since a managed plugin
# is not active. A folder that holds a Gradle build next to pom.xml is read as
# Gradle, as build-prep.sh does, unless BOMLENS_BUILD_TOOL=maven, so its pom
# is not read then.
maven_java_pick() {
    local f="${1:-}/pom.xml"
    [ -f "$f" ] && [ ! -L "$f" ] || return 0
    if [ -f "${1:-}/build.gradle" ] || [ -f "${1:-}/build.gradle.kts" ]; then
        [ "${BOMLENS_BUILD_TOOL:-}" = maven ] || return 0
    fi
    head -c 1048576 "$f" 2>/dev/null | awk "$(_maven_java_release_awk)" \
        | awk -F '\t' -v jdks="$CDXGEN_JAVA_JDKS" -v def="$CDXGEN_JAVA_DEFAULT" "$(_maven_java_pick_awk)" || true
}

# _maven_java_release_awk: the awk program maven_java_pick runs first,
# printing one "kind<TAB>value" line per Java value in the pom (c: a compiler
# release, e: an Enforcer version, t: a toolchains version). It reads line by line (a tag may span
# lines), skips a line over 65536 characters, and uses only the awk features
# busybox, mawk and the BSD awk share.
_maven_java_release_awk() {
    cat <<'AWK'
function trim(s) { sub(/^[ \t\r]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
function pathstr(   i, p) { p = ""; for (i = 1; i <= depth; i++) p = p "/" stack[i]; return p }
function addc(v, kind) { n++; raw[n] = v; knd[n] = kind }
function hit(p, v) {
    if (p ~ /^\/project\/properties\/[^\/]+$/) {
        name = p; sub(/^.*\//, "", name); props[name] = v; return
    }
    if (p ~ /^\/project\/build\/(pluginManagement\/)?plugins\/plugin\/artifactId$/) { pname = v; return }
    if (p ~ /^\/project\/build\/(pluginManagement\/)?plugins\/plugin\/(executions\/execution\/)?configuration\/(release|source|target)$/) {
        np++; pv[np] = v; return
    }
    if (p !~ /^\/project\/build\/plugins\//) return
    if (p ~ /\/requireJavaVersion\/version$/) addc(v, "e")
    else if (p ~ /\/toolchains\/jdk\/version$/) addc(v, "t")
}
function endplugin(   i) {
    if (pname == "maven-compiler-plugin") for (i = 1; i <= np; i++) addc(pv[i], "c")
    pname = ""; np = 0
}
function norm(v,   a) {
    gsub(/[ \t]/, "", v)
    if (v !~ /^[0-9]+(\.[0-9]+)*$/) return ""
    split(v, a, ".")
    if (a[1] == "1" && a[2] != "") return a[2]
    return a[1]
}
function resolve(v,   i, key) {
    for (i = 0; i < 4; i++) {
        if (!match(v, /\$\{[^}]*\}/)) break
        key = substr(v, RSTART + 2, RLENGTH - 3)
        if (!(key in props)) break
        v = substr(v, 1, RSTART - 1) props[key] substr(v, RSTART + RLENGTH)
    }
    return v
}
{
    if (length($0) > 65536) next
    line = $0
    if (carry != "") { line = carry " " line; carry = "" }
    out = ""
    while (line != "") {
        if (incomment) {
            i = index(line, "-->")
            if (!i) { line = ""; break }
            line = substr(line, i + 3); incomment = 0; continue
        }
        i = index(line, "<!--")
        if (!i) { out = out line; line = ""; break }
        out = out substr(line, 1, i - 1); line = substr(line, i + 4); incomment = 1
    }
    line = out
    gsub(/<!\[CDATA\[/, "", line); gsub(/\]\]>/, "", line)
    if (match(line, /<[^>]*$/)) {
        carry = substr(line, RSTART); line = substr(line, 1, RSTART - 1)
        if (length(carry) > 65536) carry = ""
    }
    while (match(line, /<[^>]*>/)) {
        txt = txt substr(line, 1, RSTART - 1)
        tag = substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
        if (tag ~ /^[?!]/) continue
        if (tag ~ /^\//) {
            v = trim(txt)
            if (depth > 0) {
                cur = pathstr()
                if (v != "") hit(cur, v)
                if (cur ~ /^\/project\/build\/(pluginManagement\/)?plugins\/plugin$/) endplugin()
                depth--
            }
        } else {
            nm = tag; sub(/[ \t\r\/].*$/, "", nm)
            if (tag !~ /\/[ \t\r]*$/ && depth < 64) { depth++; stack[depth] = nm }
        }
        txt = ""
    }
    txt = txt line
}
END {
    split("maven.compiler.release maven.compiler.source maven.compiler.target java.version", pn, " ")
    for (k = 1; k <= 4; k++) if (pn[k] in props) addc(props[pn[k]], "c")
    for (k = 1; k <= n; k++) {
        v = resolve(raw[k])
        if (knd[k] == "c") {
            r = norm(v)
            if (r != "") print "c\t" r
        } else {
            gsub(/[ \t\r]/, "", v)
            print knd[k] "\t" v
        }
    }
}
AWK
}

# _maven_java_pick_awk: the awk program that decides, from the lines
# _maven_java_release_awk prints, the line maven_java_pick prints. Run with
# -v jdks="8 11 17 ..." -v def=21.
_maven_java_pick_awk() {
    cat <<'AWK'
function vcmp(a, b,   x, y, nx, ny, m, i, p, q) {
    nx = split(a, x, "."); ny = split(b, y, ".")
    m = (nx > ny) ? nx : ny
    for (i = 1; i <= m; i++) {
        p = (i <= nx) ? x[i] + 0 : 0; q = (i <= ny) ? y[i] + 0 : 0
        if (p < q) return -1
        if (p > q) return 1
    }
    return 0
}
function bnorm(v) {
    if (v !~ /^[0-9]+(\.[0-9]+)*$/) return "!"
    if (v ~ /^1\.[0-9]/) sub(/^1\./, "", v)
    return v
}
# parse(spec, kind): fills rlo, rhi (a bound, or "" for none), rli and rhn
# (whether the lower and the upper bound are inclusive) and returns the number of restrictions, or -1.
function parse(spec, kind,   s, c, p, p1, p2, inner, a, na, b, v) {
    nr = 0
    if (spec !~ /^[[(]/) {
        b = bnorm(spec)
        if (b == "!") return -1
        nr = 1; rlo[1] = b; rli[1] = 1
        if (kind == "t") { rhi[1] = b; rhn[1] = 1 } else { rhi[1] = ""; rhn[1] = 0 }
        return 1
    }
    s = spec
    while (s != "") {
        c = substr(s, 1, 1)
        if (c != "[" && c != "(") return -1
        p1 = index(s, "]"); p2 = index(s, ")")
        if (!p1 && !p2) return -1
        p = (!p1) ? p2 : ((!p2) ? p1 : ((p1 < p2) ? p1 : p2))
        inner = substr(s, 2, p - 2)
        na = split(inner, a, ",")
        nr++
        if (na == 1) {
            if (c != "[" || substr(s, p, 1) != "]") return -1
            v = bnorm(a[1]); if (v == "!") return -1
            rlo[nr] = v; rhi[nr] = v; rli[nr] = 1; rhn[nr] = 1
        } else if (na == 2) {
            if (inner ~ /^,$/ || inner == "") return -1
            rlo[nr] = ""; rhi[nr] = ""
            if (a[1] != "") { v = bnorm(a[1]); if (v == "!") return -1; rlo[nr] = v }
            if (a[2] != "") { v = bnorm(a[2]); if (v == "!") return -1; rhi[nr] = v }
            rli[nr] = (c == "["); rhn[nr] = (substr(s, p, 1) == "]")
        } else return -1
        s = substr(s, p + 1)
        if (s != "") { if (substr(s, 1, 1) != ",") return -1; s = substr(s, 2) }
    }
    return nr
}
function admits(j,   r, fits, cm) {
    for (r = 1; r <= nr; r++) {
        fits = 1
        if (rlo[r] != "") { cm = vcmp(j, rlo[r]); if (cm < 0 || (cm == 0 && !rli[r])) fits = 0 }
        if (fits && rhi[r] != "") { cm = vcmp(j, rhi[r]); if (cm > 0 || (cm == 0 && !rhn[r])) fits = 0 }
        if (fits) return 1
    }
    return 0
}
$1 == "c" { if ($2 + 0 > top) top = $2 + 0; next }
$1 == "e" || $1 == "t" {
    nc++; spec[nc] = $2
    if (parse($2, $1) < 0 || $2 == "") { if (bad == "") bad = $2; next }
    for (k = 1; k <= nj; k++) ok[nc, k] = admits(($1 == "e") ? jl[k] ".0.99" : jl[k])
    next
}
BEGIN { nj = split(jdks, jl, " ") }
END {
    if (bad != "") { print "bad\t\t" bad; exit }
    need = 0; asked = ""
    for (c = 1; c <= nc; c++) {
        d = 0
        for (k = 1; k <= nj; k++) if (jl[k] == def) d = ok[c, k]
        if (!d) { need = 1; asked = asked (asked == "" ? "" : ", ") spec[c] }
    }
    if (top <= def && !need) exit
    all = ""
    for (c = 1; c <= nc; c++) all = all (all == "" ? "" : ", ") spec[c]
    if (top > def) asked = top
    best = ""
    for (k = 1; k <= nj; k++) {
        j = jl[k]
        if (j + 0 < top) continue
        g = 1
        for (c = 1; c <= nc; c++) if (!ok[c, k]) g = 0
        if (!g) continue
        dist = (j > def) ? j - def : def - j
        if (best == "" || dist < bd) { best = j; bd = dist }
    }
    if (best == "") {
        if (top > 0) all = (all == "" ? "" : all ", ") "release " top
        print "nofit\t\t" all
    } else print "pick\t" best "\t" asked
}
AWK
}

# _gradle_wrapper_props_version <gradle-wrapper.properties>: the Gradle
# version of the distribution its distributionUrl names, as X.Y.Z, or
# nothing. Only the file name at the end of the URL is read, in Gradle's own
# form: gradle-X.Y[.Z][-rc-N|-milestone-N|-<snapshot>]-(bin|all).zip. A
# milestone, release candidate or snapshot counts as its release. The key and
# the value may be separated by =, : or white space, as in any .properties file.
_gradle_wrapper_props_version() {
    local url v
    url="$(grep -E '^[[:space:]]*distributionUrl([[:space:]]|[=:])' "$1" 2>/dev/null | head -1 \
        | sed -E 's/^[[:space:]]*distributionUrl[[:space:]]*[=:]?[[:space:]]*//; s/[[:space:]]+$//')" || true
    url="${url##*/}"
    v="$(printf '%s\n' "$url" | grep -E '^gradle-[0-9]{1,3}\.[0-9]{1,3}(\.[0-9]{1,3})?(-[A-Za-z0-9.+-]+)?-(bin|all)\.zip$' \
        | grep -oE '^gradle-[0-9]{1,3}\.[0-9]{1,3}(\.[0-9]{1,3})?')" || true
    v="${v#gradle-}"
    case "$v" in
        '') return 0 ;;
        *.*.*) echo "$v" ;;
        *) echo "$v.0" ;;
    esac
}

# _gradle_version_number <X.Y.Z>: the version as one comparable number.
_gradle_version_number() {
    local a b c
    IFS=. read -r a b c <<EOF
$1
EOF
    echo $(( 10#${a:-0} * 1000000 + 10#${b:-0} * 1000 + 10#${c:-0} ))
}

# _gradle_has_build <dir>: true when <dir> holds a Gradle settings or build file.
_gradle_has_build() {
    [ -f "$1/settings.gradle" ] || [ -f "$1/settings.gradle.kts" ] \
        || [ -f "$1/build.gradle" ] || [ -f "$1/build.gradle.kts" ]
}

# _gradle_included_builds <dir>: the builds its settings file names in
# includeBuild("..."), one relative path per line, inside <dir> only.
_gradle_included_builds() {
    local x
    for x in $(cat "$1/settings.gradle" "$1/settings.gradle.kts" 2>/dev/null \
               | sed 's#//.*##' \
               | grep -oE 'includeBuild[[:space:]]*\(?[[:space:]]*["'"'"'][A-Za-z0-9_./-]+["'"'"']' \
               | sed -E 's/^includeBuild[[:space:]]*\(?[[:space:]]*["'"'"']//; s/["'"'"']$//; s#^\./##; s#/$##'); do
        case "$x" in ''|/*|..|../*|*/../*|*/..) continue ;; esac
        printf '%s\n' "$x"
    done
}

# gradle_wrappers <dir>: the Gradle wrappers a source scan of <dir> runs.
# Sets GRADLE_WRAPPER_VERSIONS (their versions, space separated, or empty)
# and GRADLE_WRAPPER_UNREADABLE (the properties files of the wrappers whose
# version could not be read, one path per line, relative to <dir>). A wrapper counts only
# with its gradlew script beside it; without one the image's own Gradle runs.
#   - <dir> has gradlew: its wrapper alone runs, readable or not.
#   - <dir> has a Gradle settings or build file and no gradlew: the image's
#     Gradle runs once there, and no nested wrapper runs.
#   - otherwise: every build below it with gradlew beside a settings or build
#     file, found as build-prep.sh finds them: up to five folders below <dir>,
#     skipping build, .gradle, node_modules, buildSrc, build-logic, dot
#     folders, the non-shipped folders (unless BOMLENS_INCLUDE_NON_SHIPPED is
#     set) and the builds another one's settings names in includeBuild(...).
gradle_wrappers() {
    local d="$1" n f b v incl prune=() roots=()
    GRADLE_WRAPPER_VERSIONS=""; GRADLE_WRAPPER_UNREADABLE=""
    [ -n "$d" ] && [ -d "$d" ] || return 0
    if [ -f "$d/gradlew" ]; then
        f="gradle/wrapper/gradle-wrapper.properties"
        v="$(_gradle_wrapper_props_version "$d/$f")"
        if [ -n "$v" ]; then GRADLE_WRAPPER_VERSIONS="$v"; else GRADLE_WRAPPER_UNREADABLE="$f"; fi
        return 0
    fi
    _gradle_has_build "$d" && return 0
    for n in build .gradle node_modules buildSrc build-logic '.?*'; do
        prune+=(-o -name "$n")
    done
    if non_shipped_enabled; then
        for n in $NON_SHIPPED_DIRS; do prune+=(-o -name "$n"); done
    fi
    while IFS= read -r f; do
        b="${f%/gradlew}"; b="${b#./}"
        case "$b" in ''|.|gradlew) continue ;; esac
        if _gradle_has_build "$d/$b"; then roots+=("$b"); fi
    done <<EOF
$(cd "$d" 2>/dev/null && find . -maxdepth 6 -type d \( "${prune[@]:1}" \) ! -path . -prune -o -type f -name gradlew -print 2>/dev/null | LC_ALL=C sort)
EOF
    [ "${#roots[@]}" -gt 0 ] || return 0
    for b in "${roots[@]}"; do
        # An included build runs inside the build that names it.
        for n in "${roots[@]}"; do
            [ "$n" != "$b" ] || continue
            while IFS= read -r incl; do
                if [ -n "$incl" ] && [ "$n/$incl" = "$b" ]; then continue 3; fi
            done <<EOF
$(_gradle_included_builds "$d/$n")
EOF
        done
        f="$b/gradle/wrapper/gradle-wrapper.properties"
        v="$(_gradle_wrapper_props_version "$d/$f")"
        if [ -n "$v" ]; then
            GRADLE_WRAPPER_VERSIONS="${GRADLE_WRAPPER_VERSIONS:+$GRADLE_WRAPPER_VERSIONS }$v"
        else
            GRADLE_WRAPPER_UNREADABLE="${GRADLE_WRAPPER_UNREADABLE:+$GRADLE_WRAPPER_UNREADABLE
}$f"
        fi
    done
    return 0
}

# _gradle_runs_on <X.Y.Z> <jdk>: true when that Gradle version runs on that
# JDK, from Gradle's compatibility matrix
# (https://docs.gradle.org/current/userguide/compatibility.html): Java 8 runs
# Gradle up to 8.14.x, 11 from 5.0 to 8.14.x, 17 from 7.3, 21 from 8.5, 24
# from 8.14 and 25 from 9.1.0.
_gradle_runs_on() {
    local n min
    n="$(_gradle_version_number "$1")"
    case "$2" in
        8)  min=0 ;;
        11) min=5000000 ;;
        17) min=7003000 ;;
        21) min=8005000 ;;
        24) min=8014000 ;;
        25) min=9001000 ;;
        *)  return 1 ;;
    esac
    [ "$n" -ge "$min" ] || return 1
    case "$2" in 8|11) [ "$n" -lt 9000000 ] || return 1 ;; esac
    return 0
}

# _gradle_jdks <version>...: the image JDKs every one of these Gradle
# versions runs on, space separated (all of them for no version).
_gradle_jdks() {
    local j v out=""
    for j in $CDXGEN_JAVA_JDKS; do
        for v in "$@"; do _gradle_runs_on "$v" "$j" || continue 2; done
        out="$out $j"
    done
    echo "${out# }"
}

# _java_choose <dir>: decide the Java image for <dir>. Sets JAVA_PICK_JDK (the
# image's JDK), JAVA_PICK_TOOLCHAIN (the declared toolchain, or empty; when no
# Gradle toolchain is declared it is the image JDK maven_java_pick chose for
# the root pom.xml, then JAVA_PICK_BUILD is Maven, JAVA_PICK_MAVEN is pick,
# nofit or bad and JAVA_PICK_ASKED holds what the pom asks for),
# JAVA_PICK_WRAPPER (the wrapper versions, comma separated, or empty),
# JAVA_PICK_WRAPPER_CONFLICT (true when no image JDK runs every wrapper),
# JAVA_PICK_UNREADABLE (gradle_wrappers' GRADLE_WRAPPER_UNREADABLE) and
# JAVA_PICK_WHY:
#   toolchain   the declared toolchain's own image
#   conflict    an image has the toolchain's JDK, but a wrapper cannot run on it
#   no-image    no image has the toolchain's JDK
#   (empty)     nothing asked for another image than the wrappers allow
# The JDKs the wrappers run on are those every wrapper runs on; when there is
# none, those the lowest wrapper runs on. From them the toolchain's JDK is
# taken when it is one, else Java 21 when it is one, else the newest.
_java_choose() {
    local v low="" lown=0 vn runs
    JAVA_PICK_TOOLCHAIN="$(java_toolchain_version "${1:-}")"
    JAVA_PICK_BUILD="Gradle"; JAVA_PICK_ASKED=""; JAVA_PICK_MAVEN=""
    if [ -z "$JAVA_PICK_TOOLCHAIN" ]; then
        local mp mk
        mp="$(maven_java_pick "${1:-}")"
        if [ -n "$mp" ]; then
            mk="${mp%%$'\t'*}"; mp="${mp#*$'\t'}"
            JAVA_PICK_BUILD="Maven"; JAVA_PICK_MAVEN="$mk"
            JAVA_PICK_TOOLCHAIN="${mp%%$'\t'*}"; JAVA_PICK_ASKED="${mp#*$'\t'}"
        fi
    fi
    gradle_wrappers "${1:-}"
    JAVA_PICK_UNREADABLE="$GRADLE_WRAPPER_UNREADABLE"
    JAVA_PICK_WRAPPER=""; JAVA_PICK_WRAPPER_CONFLICT=""; JAVA_PICK_WHY=""
    for v in $GRADLE_WRAPPER_VERSIONS; do
        JAVA_PICK_WRAPPER="${JAVA_PICK_WRAPPER:+$JAVA_PICK_WRAPPER, }$v"
        vn="$(_gradle_version_number "$v")"
        if [ -z "$low" ] || [ "$vn" -lt "$lown" ]; then low="$v"; lown="$vn"; fi
    done
    # shellcheck disable=SC2086 # one argument per version
    runs="$(_gradle_jdks $GRADLE_WRAPPER_VERSIONS)"
    if [ -z "$runs" ]; then
        JAVA_PICK_WRAPPER_CONFLICT="true"
        runs="$(_gradle_jdks "$low")"
    fi
    case " $runs " in
        *" $JAVA_PICK_TOOLCHAIN "*)
            JAVA_PICK_JDK="$JAVA_PICK_TOOLCHAIN"
            [ "$JAVA_PICK_JDK" = "$CDXGEN_JAVA_DEFAULT" ] || JAVA_PICK_WHY="toolchain"
            return 0 ;;
        *" $CDXGEN_JAVA_DEFAULT "*) JAVA_PICK_JDK="$CDXGEN_JAVA_DEFAULT" ;;
        *) JAVA_PICK_JDK="${runs##* }" ;;
    esac
    if [ -n "$JAVA_PICK_TOOLCHAIN" ] && [ "$JAVA_PICK_BUILD" = Gradle ]; then
        if _java_has_image "$JAVA_PICK_TOOLCHAIN"; then JAVA_PICK_WHY="conflict"; else JAVA_PICK_WHY="no-image"; fi
    fi
    return 0
}

# CDXGEN_JAVA_IMAGE when it is set and reads as an image reference, else
# nothing. The value reaches a docker command line. A ghcr.io/cdxgen/ name
# comes from CDXGEN_IMAGE_PREFIX, like CDXGEN_ALLINONE.
_java_image_override() {
    case "${CDXGEN_JAVA_IMAGE:-}" in
        [A-Za-z0-9]*) case "$CDXGEN_JAVA_IMAGE" in *[!A-Za-z0-9._/:@-]*) return 0 ;; esac
            case "$CDXGEN_JAVA_IMAGE" in
                ghcr.io/cdxgen/*) echo "${CDXGEN_IMAGE_PREFIX}${CDXGEN_JAVA_IMAGE#ghcr.io/cdxgen/}" ;;
                *) echo "$CDXGEN_JAVA_IMAGE" ;;
            esac ;;
    esac
}

# _java_toolchain_warn <version> <what the image has> <what to do>
_java_toolchain_warn() {
    echo "[WARN] The Gradle build declares a Java $1 toolchain, and $2."
    echo "[WARN]   Gradle needs a Java $1 JDK, so dependency resolution can fail unless the build configures toolchain auto-provisioning."
    echo "[WARN]   $3"
}

# java_image_note <dir>: the lines that say why img_for_lang picked the Java
# image it did for <dir>; nothing for the default image when nothing in the
# build asked for another.
java_image_note() {
    local f
    if [ -n "${CDXGEN_JAVA_IMAGE:-}" ]; then
        if [ -n "$(_java_image_override)" ]; then
            echo "[INFO] Java image from CDXGEN_JAVA_IMAGE: $(_java_image_override)"
            return 0
        fi
        echo "[WARN] CDXGEN_JAVA_IMAGE is not an image reference and is ignored: $CDXGEN_JAVA_IMAGE"
    fi
    _java_choose "${1:-}"
    local tc="$JAVA_PICK_TOOLCHAIN" w="$JAVA_PICK_WRAPPER" j="$JAVA_PICK_JDK"
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        echo "[INFO] The Gradle wrapper version could not be read from $f (distributionUrl); the Java image is chosen without it."
    done <<EOF
$JAVA_PICK_UNREADABLE
EOF
    if [ -n "$JAVA_PICK_WRAPPER_CONFLICT" ]; then
        echo "[WARN] No cdxgen Java image runs every Gradle wrapper in this tree (Gradle $w); using the cdxgen Java $j image, chosen for the lowest one."
        echo "[WARN]   The other builds can fail to resolve their dependencies. Scan them on their own, or set CDXGEN_JAVA_IMAGE to an image with a JDK they all run on."
    fi
    case "$JAVA_PICK_WHY" in
        toolchain)
            if [ "$JAVA_PICK_BUILD" = Maven ]; then
                echo "[INFO] The Maven build (pom.xml) asks for Java $JAVA_PICK_ASKED; using the cdxgen Java $j image."
            else
                echo "[INFO] The Gradle build declares a Java $tc toolchain; using the cdxgen Java $j image."
            fi ;;
        conflict)
            echo "[WARN] The Gradle build declares a Java $tc toolchain, but its wrapper (Gradle $w) cannot run on Java $tc; using the cdxgen Java $j image, which it runs on."
            echo "[WARN]   Gradle needs a Java $tc JDK too, so dependency resolution can fail unless the build configures toolchain auto-provisioning."
            echo "[WARN]   Set CDXGEN_JAVA_IMAGE to an image with a JDK Gradle $w runs on and a Java $tc JDK." ;;
        no-image)
            _java_toolchain_warn "$tc" "the cdxgen Java image has Java $j" \
                "Set CDXGEN_JAVA_IMAGE to an image that has a Java $tc JDK." ;;
    esac
    case "$JAVA_PICK_MAVEN" in
        nofit) echo "[INFO] No cdxgen Java image fits what the Maven build (pom.xml) asks for ($JAVA_PICK_ASKED); using the cdxgen Java $j image." ;;
        bad) echo "[INFO] The Maven build (pom.xml) has a Java version requirement that cannot be read ($JAVA_PICK_ASKED); using the cdxgen Java $j image." ;;
    esac
    if [ -n "$w" ] && [ "$j" != "$CDXGEN_JAVA_DEFAULT" ] && [ "$JAVA_PICK_WHY" != toolchain ]; then
        echo "[INFO] The Gradle wrapper (Gradle $w) cannot run on Java $CDXGEN_JAVA_DEFAULT; using the cdxgen Java $j image."
    fi
}

# java_retry_image <dir> <stage-1 log> <image used>: sets JAVA_RETRY_IMAGE to
# the cdxgen Java image to run stage 1 again in, or to nothing. Stage 1's build-prep.sh writes
# "java-toolchain-missing=N" when Gradle failed for want of a Java N
# toolchain, which covers a version this file cannot read (a version catalog,
# a convention plugin's own logic). Sets JAVA_RETRY_JDK to N. Nothing when
# CDXGEN_JAVA_IMAGE names the image, when no published image has Java N, when
# that image is the one used, or when a Gradle wrapper of <dir> cannot run on
# Java N (the second run would fail too).
java_retry_image() {
    local n img
    JAVA_RETRY_IMAGE=""; JAVA_RETRY_JDK=""
    [ -z "$(_java_image_override)" ] || return 0
    [ -f "${2:-}" ] || return 0
    n="$(grep -oE '^\[build-prep\] gradle-[a-z-]+: .*\(java-toolchain-missing=[0-9]+\)' "$2" 2>/dev/null \
        | grep -oE '[0-9]+\)$' | tr -d ')' | grep -E '^[0-9]{1,3}$' | sed 's/^0*\([0-9]\)/\1/' | sort -n | tail -1)" || n=""
    [ -n "$n" ] && _java_has_image "$n" || return 0
    gradle_wrappers "${1:-}"
    # shellcheck disable=SC2086 # one argument per version
    case " $(_gradle_jdks $GRADLE_WRAPPER_VERSIONS) " in *" $n "*) ;; *) return 0 ;; esac
    img="${CDXGEN_IMAGE_PREFIX}$(_java_image_name "$n"):$CDXGEN_TAG"
    [ "$img" != "${3:-}" ] || return 0
    # shellcheck disable=SC2034  # read by the caller after the call
    {
        JAVA_RETRY_IMAGE="$img"
        JAVA_RETRY_JDK="$n"
    }
}

# java_retry_image_ready <image>: true when the image is here or a pull of it
# succeeds now, for the web UI (the CLI uses its _optin_image_ready, which
# does the same). The pull shows docker's own progress. SBOM_PULL=never only
# looks, so an offline run does not try; SBOM_PULL=always pulls a present
# image too and uses the local copy when that pull fails.
java_retry_image_ready() {
    if [ "${SBOM_PULL:-missing}" != always ] && engine_image_present "$1"; then
        return 0
    fi
    [ "${SBOM_PULL:-missing}" != never ] || return 1
    echo "[INFO] Pulling $1..."
    engine_pull "$1" && return 0
    [ "${SBOM_PULL:-missing}" = always ] && engine_image_present "$1" || return 1
    echo "[WARN] Could not pull $1 (SBOM_PULL=always); using the copy already here."
}

# java_mixed_note <dir>: a mixed tree runs in the all-in-one image, whatever
# the toolchain. Warn when a Gradle build in it declares one other than the
# default Java image's.
java_mixed_note() {
    local v
    v="$(java_toolchain_version "${1:-}")"
    [ -n "$v" ] && [ "$v" != "$CDXGEN_JAVA_DEFAULT" ] || return 0
    _java_toolchain_warn "$v" "this mixed-language tree is scanned in the cdxgen all-in-one image, which may not have that JDK" \
        "Scan the Java project's folder on its own, with CDXGEN_JAVA_IMAGE naming an image that has a Java $v JDK if no published one does."
}

# img_for_lang <lang> [dir]: the cdxgen image for a detected language. For
# java, <dir> is the scanned tree, and the image follows its Gradle toolchain
# and wrapper (_java_choose). CDXGEN_JAVA_IMAGE, a full image reference, wins.
img_for_lang() {
    local p="$CDXGEN_IMAGE_PREFIX" v=""
    case "$1" in
        java)   v="$(_java_image_override)"
                if [ -n "$v" ]; then echo "$v"; return 0; fi
                _java_choose "${2:-}"
                echo "${p}$(_java_image_name "$JAVA_PICK_JDK"):$CDXGEN_TAG" ;;
        # a language in build-images.txt; a mixed or unknown tree gets the
        # all-in-one image, from the mirror too unless CDXGEN_ALLINONE names
        # another
        *)      if v="$(_build_image_name "$CDXGEN_LANG_IMAGES" "${1:-}")"; then
                    echo "${p}$v:$CDXGEN_TAG"; return 0
                fi
                case "$CDXGEN_ALLINONE" in
                    ghcr.io/cdxgen/*) echo "${p}${CDXGEN_ALLINONE#ghcr.io/cdxgen/}" ;;
                    *) echo "$CDXGEN_ALLINONE" ;;
                esac ;;
    esac
}

# A Java (Maven/Gradle) or Android build runs inside the engine and is killed
# when the engine has too little memory; the scan then falls back to a
# shallower, direct-dependencies-only result. Say so before the build starts.
# Shared by the CLI (bomlens.sh) and the web UI's source scan (entrypoint.sh).
# `docker info` reports the engine's own memory (the VM behind Docker Desktop,
# Rancher Desktop or Colima, the WSL 2 VM, or the whole host on native Linux),
# not the host's. A best-effort hint: it never stops the scan, and a value that
# cannot be read prints nothing. A 4 GiB engine reports a little under that
# (about 3.8 GiB), so the line is drawn at 3.5 GiB. Every line carries [WARN]
# because the web UI keeps only the lines that start with it.
warn_low_engine_memory() {  # warn_low_engine_memory <build-kind>
    local bytes mb
    if _broker_ready; then
        bytes=$(broker_engine_value memBytes) || return 0
    else
        bytes=$(docker info --format '{{.MemTotal}}' 2>/dev/null) || return 0
    fi
    bytes=${bytes%%$'\r'*}
    case "$bytes" in ''|*[!0-9]*) return 0 ;; esac
    mb=$((bytes / 1024 / 1024))
    [ "$mb" -gt 0 ] && [ "$mb" -lt 3584 ] || return 0
    echo "[WARN] The Docker engine has about $(( (mb + 512) / 1024 )) GB of memory. A $1 build needs about 4 GB; with less, it can be killed and the scan falls back to direct dependencies only."
    echo "[WARN]   Colima:          colima stop && colima start --memory 4"
    echo "[WARN]   Docker Desktop:  Settings > Resources > Memory (WSL 2 backend: memory=4GB in %UserProfile%\\.wslconfig, then wsl --shutdown)"
    echo "[WARN]   Rancher Desktop: Preferences > Virtual Machine > Memory (Windows: .wslconfig as above). Native Linux uses the host's memory."
}

# Which build does this tree need, if any: the language decides for Java and
# Android; a mixed or unrecognised tree still runs Maven or Gradle when it holds
# a pom.xml or build.gradle within four levels (cdxgen collects recursively).
warn_low_engine_memory_for() {  # warn_low_engine_memory_for <lang> <dir>
    local kind=""
    case "$1" in
        java)    kind="Java" ;;
        android) kind="Gradle" ;;
        mixed|unknown)
            if [ -n "$(find "$2" -maxdepth 4 \( -name .git -o -name node_modules \) -prune -o -name pom.xml -print 2>/dev/null | head -n 1)" ]; then
                kind="Maven"
            elif [ -n "$(find "$2" -maxdepth 4 \( -name .git -o -name node_modules \) -prune -o \( -name build.gradle -o -name build.gradle.kts \) -print 2>/dev/null | head -n 1)" ]; then
                kind="Gradle"
            fi ;;
    esac
    [ -z "$kind" ] || warn_low_engine_memory "$kind"
}

# android_api <dir>: the SDK level the build needs, the highest compileSdk found.
# A project that sets it in a convention plugin (build-logic/ or buildSrc/) or in
# the version catalog (a key such as android-compileSdk) has nothing in its own
# build files, and a module may use a higher level than the app, so every place
# is read and the largest value wins: the highest module's SDK must be present
# for the build to resolve. A value read from another variable (compileSdk =
# libs.versions.x.get().toInt()) has no number here and is skipped; its number
# comes from the catalog line.
android_api() {
    local d="$1" api f sub list
    local sdk_files=()
    for f in "$d"/build.gradle "$d"/build.gradle.kts "$d"/app/build.gradle "$d"/app/build.gradle.kts \
             "$d"/gradle/libs.versions.toml; do
        if [ -f "$f" ]; then sdk_files+=("$f"); fi
    done
    for sub in build-logic buildSrc; do
        [ -d "$d/$sub" ] || continue
        list=$(find "$d/$sub" -maxdepth 8 -type d \( -name build -o -name .gradle -o -name node_modules \) -prune -o \
                    -type f \( -name '*.kt' -o -name '*.kts' -o -name '*.gradle' \) -print 2>/dev/null | LC_ALL=C sort)
        while IFS= read -r f; do
            if [ -n "$f" ]; then sdk_files+=("$f"); fi
        done <<< "$list"
    done
    if [ "${#sdk_files[@]}" -gt 0 ]; then
        api=$( {
            # compileSdk = 34, compileSdkVersion 34, compileSdk(34)
            grep -hoE 'compileSdk(Version)?[[:space:]]*[=(]?[[:space:]]*[0-9]+' "${sdk_files[@]}" 2>/dev/null
            # compileSdk { version = release(36) }
            grep -hoE 'version[[:space:]]*=[[:space:]]*release\([0-9]+' "${sdk_files[@]}" 2>/dev/null
            # catalog keys: android-compileSdk = "37", compile_sdk = 35
            grep -hioE '^[[:space:]]*[A-Za-z0-9_.-]*compile[-_.]?sdk[A-Za-z0-9_.-]*[[:space:]]*=[[:space:]]*"?[0-9]+' "${sdk_files[@]}" 2>/dev/null
        } | grep -oE '[0-9]+$' | awk '$1 >= 1 && $1 <= 999 { if ($1 + 0 > m) m = $1 + 0 } END { if (m) print m }' || true)
    fi
    echo "${api:-$ANDROID_API_DEFAULT}"
}

# android_wrapper_jdk_check <dir> [quiet]: tell, before an Android scan starts,
# that a Gradle wrapper the build runs cannot run on the SDK image's JDK (21:
# Gradle 8.5 and later). The scan goes on, because the user may know better, but
# it would fail inside the build with a Gradle error that does not name the
# cause. Sets ANDROID_WRAPPER_JDK_BAD (the wrapper versions, space separated;
# empty when every wrapper runs on Java 21); with a second argument it only sets
# that. entrypoint.sh records the failure on the SBOM as the resolution step
# gradle-wrapper-jdk (see completeness-reasons.json).
ANDROID_WRAPPER_JDK_BAD=""
android_wrapper_jdk_check() {
    local v
    ANDROID_WRAPPER_JDK_BAD=""
    # A different image prefix is an SDK image the user built, possibly on an
    # older JDK: its Java is not known here, so nothing is said or recorded.
    [ "$ANDROID_IMAGE_PREFIX" = "bomlens-android-sdk" ] || return 0
    gradle_wrappers "${1:-}"
    for v in $GRADLE_WRAPPER_VERSIONS; do
        _gradle_runs_on "$v" 21 || ANDROID_WRAPPER_JDK_BAD="${ANDROID_WRAPPER_JDK_BAD:+$ANDROID_WRAPPER_JDK_BAD }$v"
    done
    if [ -z "$ANDROID_WRAPPER_JDK_BAD" ] || [ -n "${2:-}" ]; then return 0; fi
    echo "[WARN] This project's Gradle wrapper ($ANDROID_WRAPPER_JDK_BAD) does not run on the Java 21 of the Android SDK image (Gradle 8.5 or later does), so the build is likely to fail and the result to fall back to direct dependencies only."
    echo "[WARN]   Fix: raise distributionUrl in gradle/wrapper/gradle-wrapper.properties to Gradle 8.5 or later, or build the SDK image on an older JDK (docker/android/Dockerfile, build argument BASE_JDK_IMAGE) and scan with its ANDROID_IMAGE_PREFIX."
    echo "[WARN] 이 프로젝트의 Gradle 래퍼($ANDROID_WRAPPER_JDK_BAD)는 안드로이드 SDK 이미지의 Java 21에서 실행되지 않습니다(Gradle 8.5 이상이어야 함). 빌드가 실패해 직접 의존성만 남을 수 있습니다."
    echo "[WARN]   해결: gradle/wrapper/gradle-wrapper.properties의 distributionUrl을 Gradle 8.5 이상으로 올리거나, 더 낮은 JDK 기반으로 SDK 이미지를 직접 만들어(docker/android/Dockerfile의 BASE_JDK_IMAGE) 그 ANDROID_IMAGE_PREFIX로 스캔하세요."
}

# android_sdk_image_missing <image> <api> [build-dir]: the stop for an Android
# source scan whose SDK image is not here. Printed instead of falling back to a
# manifest-only scan, which finds no dependencies in a Gradle Android project
# and would hand back an empty result. The word after [ERROR] is the code
# ANDROID_SDK_IMAGE_MISSING, which a program showing its own dialog reads; the
# English and the Korean block each start with it. A build directory that is not
# on this machine (a CLI archive, the scanner container) is replaced by the
# repository's own docker/android folder, which docker build reads over the web,
# at the tag of the release this image or CLI belongs to (bomlens_release_tag).
ANDROID_SDK_IMAGE_MISSING_CODE="ANDROID_SDK_IMAGE_MISSING"

# bomlens_release_tag: the git tag (vX.Y.Z) of the release in use, so a recipe read
# from GitHub matches it. The version is the BOMLENS_VERSION the image is built
# with (inside the scanner container), or the one the scanner image on this
# machine carries (the CLI). Prints nothing when it is not a release (a local
# build, or latest-<commit> from main); the caller then reads main.
bomlens_release_tag() {
    local v="${BOMLENS_VERSION:-}"
    if [ -z "$v" ] && command -v docker >/dev/null 2>&1; then
        v="$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' \
                "${SBOM_SCANNER_IMAGE:-ghcr.io/sktelecom/bomlens:latest}" 2>/dev/null | sed -n 's/^BOMLENS_VERSION=//p' | head -n 1)"
    fi
    v="${v#v}"
    case "$v" in
        [0-9]*.[0-9]*.[0-9]*) case "$v" in *[!0-9A-Za-z._-]*) return 0 ;; esac; echo "v$v" ;;
    esac
}

android_sdk_image_missing() {
    local img="$1" api="$2" dir="${3:-}" ctx pfx="" tag
    if [ -n "$dir" ] && [ -f "$dir/Dockerfile" ]; then
        ctx="$dir"
    else
        tag="$(bomlens_release_tag)"
        ctx="https://github.com/sktelecom/bomlens.git#${tag:-main}:docker/android"
    fi
    [ "${CDXGEN_IMAGE_PREFIX:-ghcr.io/cdxgen/}" = "ghcr.io/cdxgen/" ] || pfx=" --build-arg CDXGEN_IMAGE_PREFIX=$CDXGEN_IMAGE_PREFIX"
    echo "[ERROR] $ANDROID_SDK_IMAGE_MISSING_CODE: Android SDK image not found: $img"
    echo "        The scan stopped before building. The image is not published (the Android SDK"
    echo "        terms bar redistribution), so build it once and scan again:"
    echo "          docker build --build-arg ANDROID_API=$api$pfx -t $img $ctx"
    echo "        Building it means accepting https://developer.android.com/studio/terms"
    echo "        The finished image takes about $(_mb_as_gb "$(image_size_mb bomlens-android-sdk || echo 6300)") GB of disk."
    echo "        An image built elsewhere works too: set ANDROID_IMAGE_PREFIX."
    echo "[ERROR] $ANDROID_SDK_IMAGE_MISSING_CODE: 안드로이드 SDK 이미지가 없어 스캔을 시작하지 않았습니다: $img"
    echo "        SDK 약관상 배포할 수 없는 이미지입니다. 한 번 직접 만든 뒤 다시 스캔하세요:"
    echo "          docker build --build-arg ANDROID_API=$api$pfx -t $img $ctx"
    echo "        이미지를 만들면 https://developer.android.com/studio/terms 약관에 동의하는 것입니다."
    echo "        만든 이미지는 디스크를 약 $(_mb_as_gb "$(image_size_mb bomlens-android-sdk || echo 6300)")GB 차지합니다."
}

# ---------------------------------------------------------------------------
# Image sizes and free disk space in the container engine.
#
# A first scan downloads an image of 3 to 16 GB (docker/lib/image-sizes.json),
# and an engine whose disk is full used to fail after minutes of downloading.
# image_size_note says what is about to be downloaded; disk_check_verdict
# compares it with the free space the engine reports. The CLI (bomlens.sh)
# stops before downloading when the space is short, the web UI path
# (entrypoint.sh) warns, and BOMLENS_SKIP_DISK_CHECK=1 turns both checks off.
# ---------------------------------------------------------------------------
DISK_MARGIN_MB=2048   # room left for the scan itself after the download

# image_size_mb <image>: the expected on-disk size in MB of an image listed in
# image-sizes.json, matched by its name alone (registry, path, tag and digest
# do not matter, so a mirror finds it too). Prints nothing, returns 1, when the
# image is not listed.
image_size_mb() {
    local name="${1%%@*}" f v
    name="${name##*/}"; name="${name%%:*}"
    case "$name" in
        bomlens-android-sdk[0-9]*) name="bomlens-android-sdk" ;;
        sbom-generator|sbom-scanner) name="bomlens" ;;
    esac
    case "$name" in ''|*[!a-z0-9-]*) return 1 ;; esac
    f="$(dirname "${BASH_SOURCE[0]}")/image-sizes.json"
    [ -f "$f" ] || return 1
    v="$(sed -n "s/^[[:space:]]*\"$name\":[[:space:]]*\([0-9][0-9]*\).*/\1/p" "$f" | head -n 1)"
    [ -n "$v" ] || return 1
    echo "$v"
}

# _mb_as_gb <mb>: 14700 -> 14.7
_mb_as_gb() {
    awk -v m="$1" 'BEGIN { printf "%.1f", m / 1000 }'
}

# image_size_note <image>: two [INFO] lines (English, Korean) saying how much
# disk the image takes. Prints nothing for an image with no recorded size.
image_size_note() {
    local mb gb
    mb="$(image_size_mb "$1")" || return 0
    gb="$(_mb_as_gb "$mb")"
    echo "[INFO] $1 takes about $gb GB of disk once downloaded."
    echo "[INFO] $1 이미지는 내려받으면 디스크를 약 ${gb}GB 차지합니다."
}

# _engine_docker <args>: docker, through DOCKER_ENV where bomlens.sh defines it.
# _broker_ready: true when a web UI scan runs with the build broker on
# (BOMLENS_BUILD_BROKER, build-broker.sh, which only entrypoint.sh sources):
# the engine is reached through it. Never for the command line.
_broker_ready() {
    [ -n "${BOMLENS_BUILD_BROKER:-}" ] && declare -F broker_request >/dev/null 2>&1
}

# engine_image_present <image>: true when the image is on the engine.
engine_image_present() {
    if _broker_ready; then
        broker_image_present "$1"
        return
    fi
    _engine_docker image inspect "$1" >/dev/null 2>&1
}

# engine_pull <image>: pull the image, with docker's own output.
engine_pull() {
    if _broker_ready; then
        broker_pull "$1"
        return
    fi
    docker pull "$1"
}

_engine_docker() {
    if declare -p DOCKER_ENV >/dev/null 2>&1 && [ "${#DOCKER_ENV[@]}" -gt 0 ]; then
        "${DOCKER_ENV[@]}" docker "$@"
    else
        docker "$@"
    fi
}

# host_vm_disk_free_mb: on macOS and Windows the engine runs in a VM whose disk
# is a file on the host (under the home folder), and the VM disk can be larger
# than the host disk has room for: Rancher Desktop and Docker Desktop on WSL 2
# show their maximum size, not what the host can still give. This is the free
# space, in MB, of the host disk that holds the home folder; elsewhere (Linux,
# and inside a container) it returns 1 with no output.
# BOMLENS_FAKE_HOST_FREE_MB stands in for the measurement (a test hook).
host_vm_disk_free_mb() {
    local mb
    if [ -n "${BOMLENS_FAKE_HOST_FREE_MB:-}" ]; then
        case "$BOMLENS_FAKE_HOST_FREE_MB" in *[!0-9]*) return 1 ;; esac
        echo "$BOMLENS_FAKE_HOST_FREE_MB"; return 0
    fi
    case "$(uname -s 2>/dev/null)" in
        Darwin|MINGW*|MSYS*|CYGWIN*) ;;
        *) return 1 ;;
    esac
    [ -n "${HOME:-}" ] && [ -d "$HOME" ] || return 1
    mb="$(df -Pm "$HOME" 2>/dev/null | tr -d '\r' | awk 'NR==2 {print $4}')"
    case "$mb" in ''|*[!0-9]*) return 1 ;; esac
    echo "$mb"
}

# engine_free_mb [<probe image>]: free space, in MB, the container engine has
# for images. The root of a short container shows the engine's disk (on Docker
# Desktop, Rancher Desktop and Colima the disk of the engine's VM); on macOS and
# Windows the smaller of that and the host disk under it (host_vm_disk_free_mb)
# is used. The probe image is the one given when it is here, otherwise any
# image already here; with none, or one without df, the value is unknown and
# the function returns 1 with no output. BOMLENS_FAKE_FREE_MB stands in for the
# engine measurement (a test hook); with it, only BOMLENS_FAKE_HOST_FREE_MB
# stands for the host.
engine_free_mb() {
    local probe="${1:-}" out mb host
    if [ -n "${BOMLENS_FAKE_FREE_MB:-}" ]; then
        case "$BOMLENS_FAKE_FREE_MB" in *[!0-9]*) return 1 ;; esac
        mb="$BOMLENS_FAKE_FREE_MB"
        if [ -n "${BOMLENS_FAKE_HOST_FREE_MB:-}" ] && host="$(host_vm_disk_free_mb)" && [ "$host" -lt "$mb" ]; then
            mb="$host"
        fi
        echo "$mb"; return 0
    fi
    if _broker_ready; then
        broker_engine_value freeMb
        return
    fi
    command -v docker >/dev/null 2>&1 || return 1
    if [ -z "$probe" ] || ! _engine_docker image inspect "$probe" >/dev/null 2>&1; then
        probe="$(_engine_docker image ls --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -v '<none>' | head -n 1)"
    fi
    [ -n "$probe" ] || return 1
    out="$(_engine_docker run --rm --pull never --entrypoint df "$probe" -Pm / 2>/dev/null)" || return 1
    mb="$(printf '%s\n' "$out" | tr -d '\r' | awk 'NR==2 {print $4}')"
    case "$mb" in ''|*[!0-9]*) return 1 ;; esac
    if host="$(host_vm_disk_free_mb)" && [ "$host" -lt "$mb" ]; then
        mb="$host"
    fi
    echo "$mb"
}

# disk_check_verdict <image>...: compares the free space with the size of the
# images in the list that are not here yet, plus DISK_MARGIN_MB. Sets
# DISK_NEED_MB (those images, without the margin) and DISK_FREE_MB.
#   0  enough room, nothing to download, no recorded size, or the check is off
#   1  not enough room
#   2  the free space could not be measured (DISK_NEED_MB is set)
# BOMLENS_SKIP_DISK_CHECK=1 turns the check off.
disk_check_verdict() {
    local img mb free
    DISK_NEED_MB=0; DISK_FREE_MB=""
    [ "${BOMLENS_SKIP_DISK_CHECK:-}" = "1" ] && return 0
    for img in "$@"; do
        if engine_image_present "$img"; then continue; fi
        mb="$(image_size_mb "$img")" || continue
        DISK_NEED_MB=$((DISK_NEED_MB + mb))
    done
    [ "$DISK_NEED_MB" -gt 0 ] || return 0
    free="$(engine_free_mb "${1:-}")" || return 2
    # shellcheck disable=SC2034  # read by the callers
    DISK_FREE_MB="$free"
    [ "$free" -ge $((DISK_NEED_MB + DISK_MARGIN_MB)) ] || return 1
    return 0
}

# disk_cleanup_hint: how to free engine disk, in English then Korean.
disk_cleanup_hint() {
    echo "Free space with: docker image prune -a   (removes every image no container uses; images are downloaded again when needed)"
    echo "Docker Desktop and Rancher Desktop: raise the disk size in Settings > Resources, or compact the disk. Colima: colima ssh -- sudo fstrim -av"
    echo "공간 확보: docker image prune -a   (쓰지 않는 이미지를 모두 지우며, 필요하면 다시 내려받습니다)"
    echo "Docker Desktop과 Rancher Desktop은 Settings > Resources에서 디스크 크기를 늘리거나 디스크를 압축하세요. Colima는 colima ssh -- sudo fstrim -av 를 실행하세요."
}
