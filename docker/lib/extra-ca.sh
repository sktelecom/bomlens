#!/bin/sh
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# extra-ca.sh - trust an extra CA bundle in this container.
#
# Behind a proxy that inspects TLS (it re-signs HTTPS with its own CA), every
# HTTPS call made in a scan container fails until that CA is trusted.
# BOMLENS_EXTRA_CA_CERTS names a PEM file in the container (the CLI mounts the
# host's SBOM_EXTRA_CA_CERTS read-only at /bomlens-ca/extra.pem). extra_ca_trust
# writes, under /tmp only (the root may be read-only):
#   bundle.pem  the bundle this container already uses (SSL_CERT_FILE, else
#               REQUESTS_CA_BUNDLE, else the system bundle) plus the extra
#               certificates, for SSL_CERT_FILE (OpenSSL, Go, Python, .NET,
#               Ruby, PHP), REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE,
#               CARGO_HTTP_CAINFO, GIT_SSL_CAINFO and PIP_CERT
#   extra.pem   the extra certificates alone, for NODE_EXTRA_CA_CERTS
#   cacerts     a JKS copy of the Java trust store in use (the one
#               JAVA_TOOL_OPTIONS already names, else the JDK's cacerts) with
#               them imported, named in JAVA_TOOL_OPTIONS (Maven, Gradle and
#               every other JVM). JKS, because every JVM reads it: a PKCS12
#               store written by a newer keytool can use algorithms an older
#               JVM (a Gradle toolchain's Java 8) cannot read.
# and exports those variables, so the package managers and the tools started
# afterwards inherit them.
#
# Sourced by entrypoint.sh. build-prep.sh runs alone in the cdxgen container,
# so it keeps its own copy of extra_ca_trust; tests/test-postprocess.sh checks
# the copies stay equal. POSIX sh, and safe under set -e: it never fails.

extra_ca_trust() {
    _ec_src="${BOMLENS_EXTRA_CA_CERTS:-}"
    [ -n "$_ec_src" ] || return 0
    # Applied once per container: a scan started inside this one inherits it.
    [ "${BOMLENS_EXTRA_CA_APPLIED:-}" != "$_ec_src" ] || return 0
    if [ ! -f "$_ec_src" ] || [ ! -r "$_ec_src" ]; then
        echo "[WARN] BOMLENS_EXTRA_CA_CERTS=$_ec_src is not a readable file in this container, so no extra CA is trusted. Mount the PEM bundle and point the variable at its path inside the container." >&2
        return 0
    fi
    if ! grep -q -- '-----BEGIN CERTIFICATE-----' "$_ec_src" 2>/dev/null; then
        echo "[WARN] BOMLENS_EXTRA_CA_CERTS=$_ec_src holds no PEM certificate (no -----BEGIN CERTIFICATE----- line), so no extra CA is trusted." >&2
        return 0
    fi
    if ! _ec_dir="$(mktemp -d /tmp/bomlens-ca.XXXXXX 2>/dev/null)"; then
        echo "[WARN] /tmp cannot be written, so the CA bundle in BOMLENS_EXTRA_CA_CERTS is not trusted. Mount a writable /tmp." >&2
        return 0
    fi
    # The certificates only: a private key in the same file is left behind.
    # Blanks around each line are removed: keytool reads a PEM line with a
    # trailing space or tab as an error in some JDKs (8 and 25 measured).
    if ! tr -d '\r' < "$_ec_src" | awk '{ sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
            /-----BEGIN CERTIFICATE-----/ { p = 1 } p { print } /-----END CERTIFICATE-----/ { p = 0 }' \
            > "$_ec_dir/extra.pem"; then
        echo "[WARN] could not read the certificates in BOMLENS_EXTRA_CA_CERTS=$_ec_src, so no extra CA is trusted." >&2
        return 0
    fi
    _ec_n="$(grep -c -- '-----BEGIN CERTIFICATE-----' "$_ec_dir/extra.pem" 2>/dev/null)" || _ec_n=0
    # Extended, not replaced: a bundle the image or the caller already names
    # comes first, the system bundle only when there is none.
    _ec_base=""
    for _ec_f in "${SSL_CERT_FILE:-}" "${REQUESTS_CA_BUNDLE:-}" /etc/ssl/certs/ca-certificates.crt \
            /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem \
            /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem; do
        if [ -n "$_ec_f" ] && [ -f "$_ec_f" ] && [ -r "$_ec_f" ] && [ -s "$_ec_f" ]; then _ec_base="$_ec_f"; break; fi
    done
    {
        if [ -n "$_ec_base" ]; then cat "$_ec_base"; echo; fi
        cat "$_ec_dir/extra.pem"
    } > "$_ec_dir/bundle.pem" 2>/dev/null || true
    if [ -z "$_ec_base" ]; then
        echo "[WARN] no CA bundle found in this image: only the certificates in BOMLENS_EXTRA_CA_CERTS are trusted for TLS outside Java and Node.js." >&2
    fi
    SSL_CERT_FILE="$_ec_dir/bundle.pem"
    REQUESTS_CA_BUNDLE="$_ec_dir/bundle.pem"
    CURL_CA_BUNDLE="$_ec_dir/bundle.pem"
    CARGO_HTTP_CAINFO="$_ec_dir/bundle.pem"
    GIT_SSL_CAINFO="$_ec_dir/bundle.pem"
    PIP_CERT="$_ec_dir/bundle.pem"
    export SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE CARGO_HTTP_CAINFO GIT_SSL_CAINFO PIP_CERT
    # Node.js adds these to its own roots. One the image already names is kept.
    if [ -n "${NODE_EXTRA_CA_CERTS:-}" ] && [ -r "$NODE_EXTRA_CA_CERTS" ]; then
        { cat "$NODE_EXTRA_CA_CERTS"; echo; cat "$_ec_dir/extra.pem"; } > "$_ec_dir/node-extra.pem" 2>/dev/null || true
        NODE_EXTRA_CA_CERTS="$_ec_dir/node-extra.pem"
    else
        NODE_EXTRA_CA_CERTS="$_ec_dir/extra.pem"
    fi
    export NODE_EXTRA_CA_CERTS
    # Java. The trust store JAVA_TOOL_OPTIONS already names (with its password
    # and type, when given) is the one extended; the other options are kept.
    _ec_java=""
    _ec_ts_old=""; _ec_ts_pw=""; _ec_ts_type=""; _ec_jto_rest=""
    case "$-" in *f*) _ec_glob_off=1 ;; *) _ec_glob_off="" ;; esac
    set -f
    for _ec_w in ${JAVA_TOOL_OPTIONS:-}; do
        case "$_ec_w" in
            -Djavax.net.ssl.trustStore=*) _ec_ts_old="${_ec_w#*=}" ;;
            -Djavax.net.ssl.trustStorePassword=*) _ec_ts_pw="${_ec_w#*=}" ;;
            -Djavax.net.ssl.trustStoreType=*) _ec_ts_type="${_ec_w#*=}" ;;
            *) _ec_jto_rest="${_ec_jto_rest:+$_ec_jto_rest }$_ec_w" ;;
        esac
    done
    [ -n "$_ec_glob_off" ] || set +f
    _ec_jh="${JAVA_HOME:-}"
    if [ -z "$_ec_jh" ] && command -v java >/dev/null 2>&1; then
        _ec_jbin="$(readlink -f "$(command -v java)" 2>/dev/null)" || _ec_jbin=""
        [ -z "$_ec_jbin" ] || _ec_jh="$(dirname "$(dirname "$_ec_jbin")")"
    fi
    _ec_store=""; _ec_store_pw="changeit"; _ec_store_type=""
    if [ -n "$_ec_ts_old" ] && [ -f "$_ec_ts_old" ] && [ -r "$_ec_ts_old" ]; then
        _ec_store="$_ec_ts_old"; _ec_store_pw="${_ec_ts_pw:-changeit}"; _ec_store_type="$_ec_ts_type"
    elif [ -n "$_ec_jh" ]; then
        for _ec_f in "$_ec_jh/lib/security/cacerts" "$_ec_jh/jre/lib/security/cacerts"; do
            if [ -f "$_ec_f" ]; then _ec_store="$_ec_f"; break; fi
        done
    fi
    _ec_keytool=""
    if [ -n "$_ec_jh" ] && [ -x "$_ec_jh/bin/keytool" ]; then
        _ec_keytool="$_ec_jh/bin/keytool"
    elif command -v keytool >/dev/null 2>&1; then
        _ec_keytool="$(command -v keytool)"
    fi
    if [ -n "$_ec_store" ] && [ -z "$_ec_keytool" ]; then
        echo "[WARN] there is a Java trust store ($_ec_store) but no keytool in this image, so Java builds do not trust the certificates in BOMLENS_EXTRA_CA_CERTS." >&2
    elif [ -n "$_ec_store" ]; then
        _ec_java="no"
        # The JVM each keytool starts must not read a trust store set by an
        # earlier call, so JAVA_TOOL_OPTIONS is cleared for it.
        if JAVA_TOOL_OPTIONS="" "$_ec_keytool" -importkeystore -noprompt \
                -srckeystore "$_ec_store" -srcstorepass "$_ec_store_pw" ${_ec_store_type:+-srcstoretype "$_ec_store_type"} \
                -destkeystore "$_ec_dir/cacerts" -deststoretype JKS -deststorepass changeit >/dev/null 2>&1; then
            chmod 600 "$_ec_dir/cacerts" 2>/dev/null || true
            awk -v d="$_ec_dir" '/-----BEGIN CERTIFICATE-----/ { n++; f = sprintf("%s/cert-%d.pem", d, n) }
                f != "" { print > f } /-----END CERTIFICATE-----/ { if (f != "") close(f); f = "" }' "$_ec_dir/extra.pem" 2>/dev/null || true
            # A certificate the store already holds (a public root in a
            # corporate bundle) is not imported again. One keytool call lists
            # the store: its aliases, and the SHA-256 fingerprints of its
            # trusted certificates (not those in a private key's chain). The
            # bundle's come from the DER, decoded by base64 (or by openssl); a
            # certificate whose DER cannot be read for sure is imported.
            JAVA_TOOL_OPTIONS="" "$_ec_keytool" -J-Duser.language=en -list -v -keystore "$_ec_dir/cacerts" \
                    -storetype JKS -storepass changeit 2>/dev/null \
                | tr -d '\r' | awk '
                    /^Alias name: / { a = substr($0, 13); print "A " tolower(a); t = 0; next }
                    /^Entry type: / { t = ($0 ~ /trustedCertEntry/); next }
                    t && /^[[:space:]]*SHA256:/ {
                        sub(/^[[:space:]]*SHA256:[[:space:]]*/, ""); gsub(/[:[:space:]]/, "")
                        print "F " tolower($0); t = 0 }' > "$_ec_dir/store.list" 2>/dev/null || : > "$_ec_dir/store.list"
            sed -n 's/^F //p' "$_ec_dir/store.list" > "$_ec_dir/store.fp" 2>/dev/null || : > "$_ec_dir/store.fp"
            # Aliases the store does not use yet: keytool -importkeystore
            # replaces an entry of the same name without a word, so a store
            # that already holds bomlens-extra-ca-* (an earlier run, or the
            # store JAVA_TOOL_OPTIONS names) gets the next free prefix.
            _ec_pfx="bomlens-extra-ca-"; _ec_k=1
            while grep -q -- "^A $_ec_pfx" "$_ec_dir/store.list" 2>/dev/null; do
                _ec_k=$((_ec_k + 1)); _ec_pfx="bomlens-extra-ca-$_ec_k-"
            done
            _ec_fptool=""
            if command -v sha256sum >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1; then
                _ec_fptool="sha256sum"
            elif command -v openssl >/dev/null 2>&1; then
                _ec_fptool="openssl"
            fi
            _ec_i=0; _ec_ok=0; _ec_have=0; _ec_todo=""
            set --
            : > "$_ec_dir/todo.pem"
            while [ -f "$_ec_dir/cert-$((_ec_i + 1)).pem" ]; do
                _ec_i=$((_ec_i + 1))
                _ec_f="$_ec_dir/cert-$_ec_i.pem"
                _ec_fp=""
                if [ "$_ec_fptool" = "sha256sum" ]; then
                    # Every blank removed first: GNU base64 stops at a
                    # trailing space and hashes only what came before it.
                    if grep -v -- '-----' "$_ec_f" | tr -d ' \t\r\n' | base64 -d > "$_ec_dir/cert.der" 2>/dev/null \
                            && [ -s "$_ec_dir/cert.der" ]; then
                        _ec_fp="$(sha256sum "$_ec_dir/cert.der" 2>/dev/null)" || _ec_fp=""
                        _ec_fp="${_ec_fp%% *}"
                    fi
                    rm -f "$_ec_dir/cert.der"
                elif [ "$_ec_fptool" = "openssl" ]; then
                    _ec_fp="$(openssl x509 -in "$_ec_f" -noout -fingerprint -sha256 2>/dev/null)" || _ec_fp=""
                    _ec_fp="$(printf '%s' "${_ec_fp#*=}" | tr -d ':' | tr 'ABCDEF' 'abcdef')"
                fi
                case "$_ec_fp" in *[!0-9a-f]*) _ec_fp="" ;; esac
                [ "${#_ec_fp}" -eq 64 ] || _ec_fp=""
                if [ -n "$_ec_fp" ] && grep -qx -- "$_ec_fp" "$_ec_dir/store.fp" 2>/dev/null; then
                    _ec_have=$((_ec_have + 1))
                    rm -f "$_ec_f"
                    continue
                fi
                [ -z "$_ec_fp" ] || echo "$_ec_fp" >> "$_ec_dir/store.fp"
                _ec_todo="$_ec_todo $_ec_i"
                cat "$_ec_f" >> "$_ec_dir/todo.pem"
                set -- "$@" -caname "$_ec_pfx$_ec_i"
            done
            # The rest in one keytool call, through a PKCS12 file whose
            # certificates OpenSSL 3.2 or later marks as trusted for Java
            # (-jdktrust). The store is restored if that import is short, and
            # then each certificate is imported on its own.
            if [ -n "$_ec_todo" ] && command -v openssl >/dev/null 2>&1 \
                    && openssl pkcs12 -export -nokeys -in "$_ec_dir/todo.pem" -jdktrust anyExtendedKeyUsage "$@" \
                        -passout pass:changeit -out "$_ec_dir/todo.p12" >/dev/null 2>&1 \
                    && cp "$_ec_dir/cacerts" "$_ec_dir/cacerts.before" 2>/dev/null; then
                # shellcheck disable=SC2086 # a list of numbers
                set -- $_ec_todo
                _ec_out="$(JAVA_TOOL_OPTIONS="" "$_ec_keytool" -J-Duser.language=en -importkeystore -noprompt \
                    -srckeystore "$_ec_dir/todo.p12" -srcstoretype PKCS12 -srcstorepass changeit \
                    -destkeystore "$_ec_dir/cacerts" -deststoretype JKS -deststorepass changeit 2>&1)" || _ec_out=""
                _ec_out="$(printf '%s\n' "$_ec_out" | sed -n 's/^Import command completed:[[:space:]]*\([0-9][0-9]*\) entr.*/\1/p')"
                if [ "${_ec_out:-0}" = "$#" ]; then
                    _ec_ok="$#"; _ec_todo=""
                    rm -f "$_ec_dir/cacerts.before"
                else
                    mv -f "$_ec_dir/cacerts.before" "$_ec_dir/cacerts" 2>/dev/null || true
                fi
            fi
            rm -f "$_ec_dir/todo.pem" "$_ec_dir/todo.p12" "$_ec_dir/store.fp" "$_ec_dir/store.list"
            for _ec_i in $_ec_todo; do
                if JAVA_TOOL_OPTIONS="" "$_ec_keytool" -importcert -noprompt -trustcacerts \
                        -alias "$_ec_pfx$_ec_i" -file "$_ec_dir/cert-$_ec_i.pem" \
                        -keystore "$_ec_dir/cacerts" -storetype JKS -storepass changeit >/dev/null 2>&1; then
                    _ec_ok=$((_ec_ok + 1))
                fi
            done
            rm -f "$_ec_dir"/cert-*.pem
            if [ $((_ec_ok + _ec_have)) -gt 0 ]; then
                JAVA_TOOL_OPTIONS="${_ec_jto_rest:+$_ec_jto_rest }-Djavax.net.ssl.trustStore=$_ec_dir/cacerts -Djavax.net.ssl.trustStorePassword=changeit -Djavax.net.ssl.trustStoreType=JKS"
                export JAVA_TOOL_OPTIONS
                _ec_java="yes"
            fi
        fi
        if [ "$_ec_java" != "yes" ]; then
            echo "[WARN] could not import the certificates in BOMLENS_EXTRA_CA_CERTS into a copy of $_ec_store (keytool failed, or the store password is wrong); Java builds do not trust them." >&2
        elif [ "${_ec_have:-0}" -gt 0 ]; then
            _ec_java="yes, $_ec_have already in it"
        fi
    fi
    BOMLENS_EXTRA_CA_APPLIED="$_ec_src"
    export BOMLENS_EXTRA_CA_APPLIED
    echo "[INFO] Trusting $_ec_n extra CA certificate(s) from $_ec_src${_ec_java:+ (Java trust store: $_ec_java)}." >&2
    return 0
}
