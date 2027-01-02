#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-match-db.sh - No-Docker tests for --install-match-db and --remove-match-db
# (docker/lib/match-db.sh and docker/lib/match-db-steps.sh).
#
# `docker` is a stub script that keeps volumes, containers and networks as
# files and runs the mounted steps script on the host with the container paths
# mapped to host folders; `cosign`, `curl` and `df` are stubs too. Needs jq,
# xz, tar and split (GNU) on the host.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="$ROOT_DIR/scripts/bomlens.sh"
STEPS="$ROOT_DIR/docker/lib/match-db-steps.sh"
PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }
ok() { if [ "$1" -eq 0 ]; then pass "$2"; else fail "$2" "${3:-}"; fi; }

for tool in jq xz tar split sha256sum setsid; do
    command -v "$tool" >/dev/null 2>&1 || { echo "[SKIP] $tool is not installed"; exit 0; }
done

WORK="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$WORK"' EXIT
BIN="$WORK/bin"; mkdir -p "$BIN"
export FAKE_DOCKER_DIR="$WORK/docker"
export STUB_STEPS="$STEPS"
echo '{}' > "$WORK/trust.json"; export MATCH_DB_TRUSTED_ROOT="$WORK/trust.json"
REAL_DF="$(command -v df)"; export REAL_DF

# ---- stubs ------------------------------------------------------------------------
cat > "$BIN/docker" <<'STUB'
#!/bin/bash
S="$FAKE_DOCKER_DIR"; mkdir -p "$S/vols" "$S/ctr" "$S/net" "$S/inuse" "$S/images"
echo "$*" >> "$S/calls.log"
now() { date -u +%Y-%m-%dT%H:%M:%S.000000000Z; }
alive() { local p; p="$(sed -n 's/^pid=//p' "$S/ctr/$1" 2>/dev/null)"; [ -z "$p" ] || kill -0 "$p" 2>/dev/null; }
label_of() { sed -n "s/^label\\.$2=//p" "$1" | head -n 1; }
# a record whose client died counts as gone for inspect, but an orphan for ps
exists() { [ -f "$S/ctr/$1" ] && { alive "$1" || { rm -f "$S/ctr/$1"; return 1; }; }; }
filter_label() { # <kind dir> <key=value>: names
    local f n
    for f in "$S/$1"/*; do
        [ -e "$f" ] || continue; n="${f##*/}"
        grep -qxF "label.$2" "$f/labels" "$f" 2>/dev/null && echo "$n"
    done
}
case "$1" in
    --version) echo "${STUB_VERSION:-Docker version 27.0.0, build x}"; exit 0 ;;
    info)
        case "$*" in
            *SecurityOptions*) if [ -n "${STUB_ROOTLESS:-}" ]; then echo '["name=seccomp","name=rootless"]'; else echo '["name=seccomp,profile=builtin"]'; fi ;;
            *Rootless*) echo "${STUB_ROOTLESS:+true}" ;;
        esac; exit 0 ;;
    image)
        [ -z "${STUB_NO_IMAGE:-}" ] || case "$3" in *$STUB_NO_IMAGE*) exit 1 ;; esac
        exit 0 ;;
    pull) echo "pull $2" >> "$S/pulls.log"; [ -z "${STUB_PULL_FAIL:-}" ] || { echo denied >&2; exit 1; }; exit 0 ;;
    volume)
        sub="$2"; shift 2
        [ "${STUB_VOLUME_FAIL:-}" != "$sub" ] || { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
        case "$sub" in
            create)
                if [ -n "${STUB_RACE:-}" ] && [ "${*: -1}" = "$STUB_RACE" ]; then mkdir -p "$S/vols/$STUB_RACE/data"; echo mine > "$S/vols/$STUB_RACE/data/file"; : > "$S/vols/$STUB_RACE/labels"; echo "$STUB_RACE"; exit 0; fi
                labels=(); while [ "$#" -gt 1 ]; do [ "$1" = --label ] && labels+=("label.$2"); shift 2; done
                name="$1"; mkdir -p "$S/vols/$name/data"; : > "$S/vols/$name/labels"
                for l in "${labels[@]}"; do echo "$l" >> "$S/vols/$name/labels"; done; echo "$name" ;;
            ls) # -q --filter label=k=v
                f="${3#label=}"; for d in "$S/vols"/*; do [ -d "$d" ] || continue; grep -qxF "label.$f" "$d/labels" && echo "${d##*/}"; done; exit 0 ;;
            inspect) # [-f {{index .Labels "K"}}] name
                [ "$1" = -f ] || { [ -d "$S/vols/$1" ]; exit; }
                [ -d "$S/vols/$3" ] || exit 1
                # STUB_LABEL_FAIL_ONCE: the first read of the version label fails
                case "$2" in *version*) if [ -n "${STUB_LABEL_FAIL_ONCE:-}" ] && [ ! -e "$S/label-failed" ]; then : > "$S/label-failed"; exit 1; fi ;; esac
                k="$(printf '%s' "$2" | sed 's/.*Labels \\*"\([^"\\]*\)\\*".*/\1/')"; sed -n "s/^label\\.$k=//p" "$S/vols/$3/labels" 2>/dev/null; exit 0 ;;
            rm)
                [ "$1" = -f ] && shift
                for n in "$@"; do
                    if [ -e "$S/inuse/$n" ]; then echo "Error response from daemon: remove $n: volume is in use" >&2; exit 1; fi
                    rm -rf "$S/vols/$n"
                done; exit 0 ;;
        esac ;;
    network)
        sub="$2"; shift 2
        case "$sub" in
            create) labels=(); while [ "$#" -gt 1 ]; do case "$1" in --label) labels+=("label.$2"); shift 2 ;; *) shift ;; esac; done
                    printf '%s\n' "${labels[@]}" > "$S/net/$1"; echo "$1" ;;
            ls) f="${3#label=}"; for d in "$S/net"/*; do [ -f "$d" ] || continue; grep -qxF "label.$f" "$d" && echo "${d##*/}"; done; exit 0 ;;
            rm) rm -f "$S/net/$1"; exit 0 ;;
        esac ;;
    ps) f="${4#label=}"; for d in "$S/ctr"/*; do [ -f "$d" ] || continue; grep -qxF "label.$f" "$d" && echo "${d##*/}"; done; exit 0 ;;
    rm) shift; [ "$1" = -f ] && shift
        for n in "$@"; do p="$(sed -n 's/^pid=//p' "$S/ctr/$n" 2>/dev/null)"; [ -z "$p" ] || kill -9 "$p" 2>/dev/null; rm -f "$S/ctr/$n"; done; exit 0 ;;
    logs) echo "bomlens-engine: refusing to start: knowledge base is empty"; exit 0 ;;
    inspect)
        shift; fmt=""; [ "$1" = -f ] && { fmt="$2"; shift 2; }
        n="$1"; exists "$n" || exit 1
        st="$(sed -n 's/^state=//p' "$S/ctr/$n")"
        case "$fmt" in
            "") exit 0 ;;
            *Created*) echo "$st|$(sed -n 's/^created=//p' "$S/ctr/$n")|$n" ;;
            *Running*) r=false; [ "$st" = running ] && r=true; echo "$r $(label_of "$S/ctr/$n" 'com.sktelecom.bomlens.match.lock')" ;;
            *) echo "$st" ;;
        esac; exit 0 ;;
    run) shift ;;
    *) exit 0 ;;
esac

# ---- run
name=""; ent=""; labels=(); mounts=(); envs=(); detach=0; interactive=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --name) name="$2"; shift 2 ;;
        --label) labels+=("label.$2"); shift 2 ;;
        -v) mounts+=("$2"); shift 2 ;;
        -e) envs+=("$2"); shift 2 ;;
        --entrypoint) ent="$2"; shift 2 ;;
        --network|--network-alias|--user|--tmpfs|--cap-drop|--cap-add|--security-opt) shift 2 ;;
        -d) detach=1; shift ;;
        -i) interactive=1; shift ;;
        --rm|--read-only) shift ;;
        -*) shift ;;
        *) break ;;
    esac
done
image="$1"; shift
echo "image=$image" >> "$S/run-images.log"
case " ${STUB_RUN_FAIL:-none} " in *" ${2:-} "*) echo "docker: Error response from daemon: no space left on device" >&2; exit 125 ;; esac
[ -n "$name" ] || name="anon-$$"
if exists "$name"; then echo "docker: Error response from daemon: Conflict. The container name \"/$name\" is already in use" >&2; exit 125; fi
rec() { { echo "pid=$1"; echo "state=$2"; echo "created=$(now)"; printf '%s\n' "${labels[@]}"; } > "$S/ctr/$name"; }
if [ "$detach" = 1 ]; then
    if [ -n "${STUB_ENGINE_FAIL:-}" ]; then rec "" exited; else rec "" running; fi
    echo "$name"; exit 0
fi
rec "$$" running
trap 'rm -f "$S/ctr/$name"' EXIT
if [ "$ent" = cat ] && [ "$interactive" = 1 ]; then cat > /dev/null; exit 0; fi
# map container paths to host folders
args=("$@"); maps=()
for m in "${mounts[@]}"; do
    src="${m%%:*}"; rest="${m#*:}"; dst="${rest%%:*}"
    case "$src" in /*) host="$src" ;; *) host="$S/vols/$src/data"; mkdir -p "$host" ;; esac
    maps+=("$dst=$host")
done
mapped=()
for a in "${args[@]}"; do
    for m in "${maps[@]}"; do d="${m%%=*}"; h="${m#*=}"; case "$a" in "$d") a="$h"; break ;; "$d"/*) a="$h${a#"$d"}"; break ;; esac; done
    mapped+=("$a")
done
envcmd=(env)
for e in "${envs[@]}"; do case "$e" in *=*) envcmd+=("$e") ;; esac; done
case "$ent" in
    cat) "${envcmd[@]}" cat "${mapped[@]}"; exit $? ;;
    sh)
        script="${mapped[0]}"; sub="${mapped[1]}"
        if [ "${STUB_HANG_ON:-}" = "$sub" ]; then : > "$S/hanging"; sleep 300; exit 1; fi
        echo "$sub ${mapped[*]:2}" >> "$S/steps.log"
        "${envcmd[@]}" sh "$STUB_STEPS" "${mapped[@]:1}"; exit $? ;;
esac
exit 0
STUB

cat > "$BIN/cosign" <<'STUB'
#!/bin/bash
# valid when the bundle holds "valid <sha256 of the blob>"
echo "$*" >> "$FAKE_DOCKER_DIR/cosign.log"
bundle=""; blob=""
while [ "$#" -gt 0 ]; do case "$1" in --bundle) bundle="$2"; shift 2 ;; --certificate-identity-regexp|--certificate-oidc-issuer|--trusted-root) shift 2 ;; verify-blob) shift ;; *) blob="$1"; shift ;; esac; done
want="valid $(sha256sum "$blob" | cut -d' ' -f1)"
[ "$(cat "$bundle" 2>/dev/null)" = "$want" ] || { echo "Error: no matching signatures" >&2; exit 1; }
STUB

cat > "$BIN/df" <<'STUB'
#!/bin/bash
if [ -n "${STUB_FREE_KB:-}" ]; then printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\nstub 99999999 1 %s 1%% /\n' "$STUB_FREE_KB"; exit 0; fi
exec "$REAL_DF" "$@"
STUB

cat > "$BIN/curl" <<'STUB'
#!/bin/bash
# the engine's answer (-F file=@x) and the release download
out=""; wo=""; file=""; url=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output|-o) out="$2"; shift 2 ;; --write-out) wo="$2"; shift 2 ;;
        -F) file="${2#file=@}"; shift 2 ;;
        --proto|--retry|--connect-timeout|--max-time|--noproxy) shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
S="$FAKE_DOCKER_DIR"
echo "curl $url" >> "$S/curl.log"
if [ -n "$file" ]; then
    comp="${STUB_ENGINE_COMPONENT:-xmlsec1}"
    if [ -n "${STUB_ENGINE_BAD:-}" ]; then jq -Rn '[inputs | select(startswith("file=")) | split(",")[2:] | join(",")] | map({(.): "busy"}) | add' < "$file" > "$out"; exit 0; fi
    jq -Rn --arg c "$comp" '[inputs | select(startswith("file=")) | split(",")[2:] | join(",")] | map({(.): [{component:$c}]}) | add' < "$file" > "${out:-/dev/stdout}"
    exit 0
fi
case "$url" in
    */releases/latest)
        [ -z "$STUB_RELEASE" ] && u="https://github.com/r/releases" || u="https://github.com/r/releases/tag/$STUB_RELEASE"
        [ -n "$out" ] && : > "$out"; printf '%s' "$u"; exit 0 ;;
    */releases/download/*)
        f="$S/release/$(basename "$url")"
        # STUB_CURL_FAIL_INDEX: a transport failure (DNS, timeout), STUB_HTTP_INDEX: a status, for index assets only
        case "$url" in */index-*)
            [ -z "${STUB_CURL_FAIL_INDEX:-}" ] || { echo "curl: ($STUB_CURL_FAIL_INDEX) Could not resolve host" >&2; exit "$STUB_CURL_FAIL_INDEX"; } ;;
        esac
        if [ -n "${STUB_HTTP_INDEX:-}" ] && case "$url" in */index-*) true ;; *) false ;; esac; then code="$STUB_HTTP_INDEX"
        elif [ -f "$f" ]; then code=200; else code=404; fi
        case "$wo" in
            *http_code*) [ "$code" != 200 ] || cp "$f" "$out"; printf '%s' "$code"; exit 0 ;;
        esac
        [ "$code" = 200 ] || { echo "curl: (22) The requested URL returned error: $code" >&2; exit 22; }
        cp "$f" "$out" ;;
esac
STUB
chmod +x "$BIN"/*
export PATH="$BIN:$PATH"

# ---- helpers ----------------------------------------------------------------------
newenv() {
    rm -rf "$FAKE_DOCKER_DIR" "$WORK/src" "$WORK/run"; mkdir -p "$FAKE_DOCKER_DIR" "$WORK/src" "$WORK/run"
    unset STUB_LABEL_FAIL_ONCE STUB_RUN_FAIL STUB_VOLUME_FAIL STUB_RACE STUB_ENGINE_BAD STUB_HANG_ON STUB_FREE_KB STUB_ROOTLESS STUB_VERSION STUB_NO_IMAGE STUB_ENGINE_FAIL STUB_ENGINE_COMPONENT STUB_RELEASE STUB_HTTP_INDEX STUB_CURL_FAIL_INDEX
    unset SBOM_PULL SBOM_SCANNER_IMAGE BOMLENS_MATCH_ENGINE_IMAGE
}

# resign <dir>: rewrite SHA256SUMS (every file but itself and the signature) and the signature.
resign() {
    ( cd "$1" && rm -f SHA256SUMS SHA256SUMS.sigstore.json \
      && files="$(ls | LC_ALL=C sort)" && printf '%s\n' "$files" | xargs -d '\n' sha256sum > SHA256SUMS \
      && echo "valid $(sha256sum SHA256SUMS | cut -d' ' -f1)" > SHA256SUMS.sigstore.json )
}

# mkbundle <dir> <edition> <version> [family]: a small signed bundle, data in 3 parts.
mkbundle() {
    local d="$1" ed="$2" ver="$3" fam="${4:-ldb-4.1}" t
    t="$(mktemp -d "$WORK/b.XXXXXX")"; mkdir -p "$d"
    if [ "$ed" = index ]; then
        { printf 'SQLite format 3\0'; head -c 9000 /dev/urandom; } > "$t/versions.sqlite3"
        xz -c "$t/versions.sqlite3" > "$d/bomlens-match-versions.sqlite3.xz"
    else
        mkdir -p "$t/oss/file" "$t/oss/url"
        echo "{\"version\":\"$ver\"}" > "$t/oss/version.json"
        head -c 24000 /dev/urandom > "$t/oss/file/00.ldb"; head -c 100 /dev/urandom > "$t/oss/url/00.ldb"
        tar -C "$t" -cf - oss | xz -c | split -b 9000 -d -a 3 - "$d/bomlens-match-$ed.tar.xz."
    fi
    jq -n --arg ed "$ed" --arg v "$ver" --arg fam "$fam" \
        '{format:1, edition:$ed, version:$v, engineFamily:$fam, unpackedBytes:30000}
         + (if $ed == "index" then {} else {probe:[{wfp:"file=464cb594b9d60d32f8c6171ddb79290b,61006,00/xmlsec1-1.3.10/src/xmltree.c", component:"xmlsec1"}]} end)
         + (if $ed == "full" then {snippetProbe:{wfp:"file=464cb594b9d60d32f8c6171ddb79290b,61006,part/xmltree.c\n4=aabbccdd", component:"xmlsec1"}} else {} end)' > "$d/manifest.json"
    resign "$d"
    rm -rf "$t"
}

# cli <args>: runs the real script; output in $WORK/out and $WORK/err, code in $RC.
cli() {
    RC=0
    ( cd "$WORK/run" && bash "$CLI" "$@" ) > "$WORK/out" 2> "$WORK/err" || RC=$?
}
calls() { cat "$FAKE_DOCKER_DIR/calls.log" 2>/dev/null; }
vols() { ls "$FAKE_DOCKER_DIR/vols" 2>/dev/null | tr '\n' ' '; }
ready_of() { cat "$FAKE_DOCKER_DIR/vols/$1/data/READY" 2>/dev/null; }
sha_of_sums() { sha256sum "$1/SHA256SUMS" | cut -d' ' -f1; }
leftovers() { # containers, networks and staging volumes that should not outlive a command
    { ls -A "$FAKE_DOCKER_DIR/ctr"; ls -A "$FAKE_DOCKER_DIR/net"; find "$FAKE_DOCKER_DIR/vols" -mindepth 1 -maxdepth 1 -name '*stage*' -printf '%f\n'; } 2>/dev/null | tr '\n' ' '
}
has() { grep -qF -- "$2" "$1"; }

# ---- 1) options -------------------------------------------------------------------
echo "== option errors (nothing is done)"
newenv; mkdir -p "$WORK/folder"; : > "$WORK/afile"
bad() { # <label> <expected text> <args...>
    local label="$1" want="$2"; shift 2
    cli "$@"
    if [ "$RC" -ne 0 ] && has "$WORK/err" "$want" && [ ! -s "$FAKE_DOCKER_DIR/calls.log" ]; then pass "$label"
    else fail "$label" "rc=$RC err=$(head -n 2 "$WORK/err" | tr '\n' ' ') calls=$(calls | head -n 1)"; fi
}
bad "install with remove" "cannot be used together" --install-match-db --remove-match-db
bad "install with a scan option" "cannot be combined with scan or UI options" --install-match-db --project p --version 1
bad "install with --ui" "cannot be combined with scan or UI options" --install-match-db --ui
bad "remove with a scan option" "cannot be combined with scan or UI options" --remove-match-db --target .
bad "--no-match-index alone" "work only with --install-match-db" --no-match-index
bad "--match-db-from alone" "work only with --install-match-db" --match-db-from "$WORK/folder"
bad "remove with --no-match-index" "work only with --install-match-db" --remove-match-db --no-match-index
bad "--match-db-from without a value" "needs a folder" --install-match-db --match-db-from
bad "--match-db-from with an empty value" "needs a folder" --install-match-db --match-db-from ""
bad "--match-db-from with an option as value" "needs a folder" --install-match-db --match-db-from --no-match-index
bad "--match-db-from with a missing path" "not a folder" --install-match-db --match-db-from "$WORK/none"
bad "--match-db-from with a file" "not a folder" --install-match-db --match-db-from "$WORK/afile"
bad "no bundle in the folder" "No bundle found" --install-match-db --match-db-from "$WORK/folder"
cli --install-match-db --help
[ "$RC" -eq 0 ] && has "$WORK/out" "--install-match-db" && pass "--help still prints the help next to the new options" || fail "--help next to --install-match-db" "rc=$RC"
cli --help
for w in "--install-match-db" "--match-db-from <folder>" "--no-match-index" "--remove-match-db" "BOMLENS_MATCH_ENGINE_IMAGE"; do
    has "$WORK/out" "$w" && pass "help text names $w" || fail "help text names $w"
done

# ---- 2) install -------------------------------------------------------------------
newenv; mkdir -p "$FAKE_DOCKER_DIR/vols/keep/data"
cli --project --help --remove-match-db
[ "$RC" -ne 0 ] && ! grep -q "^volume rm" "$FAKE_DOCKER_DIR/calls.log" 2>/dev/null && pass "--help as another option's value does not let remove run" || fail "help bypass" "rc=$RC"
cli --remove-match-db --help
[ "$RC" -eq 0 ] && has "$WORK/out" "Usage:" && pass "--help with one of the options prints the help" || fail "help" "rc=$RC"
cli --project "a --no-match-index b" --help
[ "$RC" -eq 0 ] && pass "an option name inside another value is not taken for the option" || fail "value with option text" "rc=$RC $(cat "$WORK/err")"

echo "== install from a folder"
newenv; mkbundle "$WORK/src/file" file 2027.01
cli --install-match-db --match-db-from "$WORK/src/file"
V="bomlens-match-db-file-2027.01"
[ "$RC" -eq 0 ] && [ "$(ready_of "$V")" = "$(sha_of_sums "$WORK/src/file")" ] \
    && pass "installs without --project/--version; READY holds the sha256 of SHA256SUMS" || fail "install" "rc=$RC $(cat "$WORK/err")"
[ -f "$FAKE_DOCKER_DIR/vols/$V/data/oss/version.json" ] && pass "the data is unpacked under oss/" || fail "unpacked data"
grep -qx "label.com.sktelecom.bomlens.match.edition=file" "$FAKE_DOCKER_DIR/vols/$V/labels" \
    && grep -qx "label.com.sktelecom.bomlens.match.version=2027.01" "$FAKE_DOCKER_DIR/vols/$V/labels" \
    && grep -qx "label.com.sktelecom.bomlens.match.kind=db" "$FAKE_DOCKER_DIR/vols/$V/labels" && pass "the volume carries edition, version and kind labels" || fail "labels"
[ -z "$(leftovers)" ] && pass "no container, network or staging volume is left" || fail "leftovers" "$(leftovers)"
has "$FAKE_DOCKER_DIR/cosign.log" "--certificate-oidc-issuer https://token.actions.githubusercontent.com" \
    && has "$FAKE_DOCKER_DIR/cosign.log" '--certificate-identity-regexp ^https://github\.com/sktelecom/bomlens-match-data/\.github/workflows/' \
    && pass "cosign gets the issuer and the identity derived from the repository constant" || fail "cosign arguments" "$(cat "$FAKE_DOCKER_DIR/cosign.log")"
grep -q "unpack" "$FAKE_DOCKER_DIR/steps.log" && ! grep -q "extra" "$FAKE_DOCKER_DIR/steps.log" && pass "steps ran in order" || fail "steps"
cli --install-match-db --match-db-from "$WORK/src/file"
n_unpack="$(grep -c '^unpack' "$FAKE_DOCKER_DIR/steps.log")"
[ "$RC" -eq 0 ] && has "$WORK/out" "already installed" && [ "$n_unpack" -eq 1 ] && pass "a second install of the same bundle says so and unpacks nothing" || fail "second install" "rc=$RC unpack=$n_unpack $(cat "$WORK/out")"
export BOMLENS_MATCH_ENGINE_IMAGE="registry.example/mirror/engine:9"; export SBOM_SCANNER_IMAGE="registry.example/mirror/bomlens:9"
cli --install-match-db --match-db-from "$WORK/src/file"
has "$FAKE_DOCKER_DIR/run-images.log" "image=registry.example/mirror/bomlens:9" && pass "SBOM_SCANNER_IMAGE names the scanner image" || fail "scanner image override"
newenv; mkbundle "$WORK/src/file" file 2027.01
BOMLENS_MATCH_ENGINE_IMAGE="registry.example/mirror/engine:9" cli --install-match-db --match-db-from "$WORK/src/file"
has "$FAKE_DOCKER_DIR/run-images.log" "image=registry.example/mirror/engine:9" && pass "BOMLENS_MATCH_ENGINE_IMAGE names the engine image" || fail "engine image override"
newenv; mkbundle "$WORK/src/file" file 2027.01
cli --install-match-db --match-db-from "$WORK/src/file"
has "$FAKE_DOCKER_DIR/run-images.log" "image=ghcr.io/sktelecom/bomlens-match-engine:" && pass "the engine image defaults to the published name" || fail "default engine image"
SBOM_PULL=never STUB_NO_IMAGE=bomlens-match-engine cli --install-match-db --match-db-from "$WORK/src/file"
[ "$RC" -ne 0 ] && has "$WORK/err" "SBOM_PULL=never" && pass "SBOM_PULL=never with a missing image stops with the reason" || fail "SBOM_PULL=never" "rc=$RC $(cat "$WORK/err")"
newenv; mkbundle "$WORK/src/file" file 2027.01
STUB_NO_IMAGE=bomlens-match-engine cli --install-match-db --match-db-from "$WORK/src/file"
has "$FAKE_DOCKER_DIR/pulls.log" "bomlens-match-engine" && pass "a missing image is pulled (SBOM_PULL=missing)" || fail "pull of a missing image"
STUB_PULL_FAIL=1 STUB_NO_IMAGE=bomlens-match-engine cli --install-match-db --match-db-from "$WORK/src/file"
[ "$RC" -ne 0 ] && has "$WORK/err" "may not be published yet" && pass "a refused engine image download says it may not be published yet" || fail "refused engine image" "rc=$RC $(cat "$WORK/err")"
STUB_PULL_FAIL=1 STUB_NO_IMAGE=mirror/engine BOMLENS_MATCH_ENGINE_IMAGE="registry.example/mirror/engine:9" cli --install-match-db --match-db-from "$WORK/src/file"
[ "$RC" -ne 0 ] && has "$WORK/err" "Failed to pull" && ! has "$WORK/err" "may not be published yet" && pass "another image's refused download does not say so" || fail "refused mirror image" "rc=$RC $(cat "$WORK/err")"

echo "== path with spaces, Korean characters and a comma"
newenv; P="$WORK/src/번들 폴더, 하나"; mkbundle "$P" file 2027.01
cli --install-match-db --match-db-from "$P"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && pass "installs from a folder with spaces, Korean characters and a comma" || fail "odd path" "rc=$RC $(cat "$WORK/err")"

echo "== a folder with file, full and index subfolders"
newenv; mkbundle "$WORK/src/all/file" file 2027.01; mkbundle "$WORK/src/all/index" index 2027.01
cli --install-match-db --no-match-index --match-db-from "$WORK/src/all"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && [ -z "$(ready_of bomlens-match-index-2027.01)" ] && has "$WORK/out" "--no-match-index" \
    && pass "--no-match-index leaves the index bundle out" || fail "index skipped" "rc=$RC $(cat "$WORK/out")"
cli --install-match-db --match-db-from "$WORK/src/all"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-index-2027.01)" ] && [ -f "$FAKE_DOCKER_DIR/vols/bomlens-match-index-2027.01/data/versions.sqlite3" ] \
    && pass "run again without the option: a machine that has only the database gets the missing index" || fail "index install" "rc=$RC $(cat "$WORK/err")"
[ "$(grep -c '^unpack.* file ' "$FAKE_DOCKER_DIR/steps.log")" -eq 1 ] && pass "the database was not unpacked again" || fail "database unpacked twice"

# ---- 3) failures leave the installed DB alone --------------------------------------
echo "== bundles that must be refused"
fresh_with_v1() { newenv; mkbundle "$WORK/src/v1" file 2027.01; cli --install-match-db --match-db-from "$WORK/src/v1"; }
refused() { # <label> <expected cause text>
    local label="$1" want="$2"
    if [ "$RC" -ne 0 ] && has "$WORK/err" "$want" && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] \
       && [ "$(vols | tr ' ' '\n' | grep -c 'bomlens-match-db')" -eq 1 ] && [ -z "$(leftovers)" ]; then pass "$label"
    else fail "$label" "rc=$RC want='$want' err=$(head -n 2 "$WORK/err" | tr '\n' ' ') vols=$(vols) left=$(leftovers)"; fi
}
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02
f="$(ls "$WORK/src/v2"/*.tar.xz.001)"; printf 'x' | dd of="$f" bs=1 seek=10 conv=notrunc 2>/dev/null
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "a tampered part is refused; the old version stays; staging is removed" "does not match the signed list"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; rm "$WORK/src/v2/SHA256SUMS.sigstore.json"
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "a missing signature file is refused" "SHA256SUMS.sigstore.json is missing"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; echo "garbage" > "$WORK/src/v2/SHA256SUMS.sigstore.json"
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "an invalid signature is refused" "signature of SHA256SUMS is not valid"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; sed -i '1s/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' "$WORK/src/v2/SHA256SUMS"
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "a signed-list edit without a new signature is refused" "signature of SHA256SUMS is not valid"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; head -c 50 /dev/urandom > "$WORK/src/v2/bomlens-match-file.tar.xz.009"
cli --install-match-db --match-db-from "$WORK/src/v2"
if [ "$RC" -eq 0 ] && has "$WORK/err" "not in SHA256SUMS (not opened): bomlens-match-file.tar.xz.009" && [ -n "$(ready_of bomlens-match-db-file-2027.02)" ] \
   && ! grep -q "tar.xz.009" "$FAKE_DOCKER_DIR/steps.log" && [ -d "$FAKE_DOCKER_DIR/vols/bomlens-match-db-file-2027.02/data/oss" ]; then
    pass "a part that is not in SHA256SUMS is named, not opened and not copied"
else fail "unlisted extra part" "rc=$RC $(cat "$WORK/err")"; fi
# the same, with a listed middle part missing
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; rm "$WORK/src/v2/bomlens-match-file.tar.xz.001"; resign "$WORK/src/v2"
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "a missing middle part is refused" "part 001 is missing"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; rm "$WORK/src/v2/bomlens-match-file.tar.xz.000"; resign "$WORK/src/v2"
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "parts that do not start at 000 are refused" "part 000 is missing"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; mv "$WORK/src/v2/bomlens-match-file.tar.xz.002" "$WORK/src/v2/evil.txt"; resign "$WORK/src/v2"
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "a listed file that is not a part is refused" "not a .tar.xz.NNN part"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; printf '%s  %s\n' "$(printf x | sha256sum | cut -d' ' -f1)" "../evil" >> "$WORK/src/v2/SHA256SUMS"
echo "valid $(sha256sum "$WORK/src/v2/SHA256SUMS" | cut -d' ' -f1)" > "$WORK/src/v2/SHA256SUMS.sigstore.json"
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "a signed list with a path in it is refused" "unsafe file name"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02 ldb-5.0
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "a wrong engine family is refused" "engine family 'ldb-5.0'"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; jq '.unpackedBytes = "big"' "$WORK/src/v2/manifest.json" > "$WORK/m" && cp "$WORK/m" "$WORK/src/v2/manifest.json"; resign "$WORK/src/v2"
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "a bad manifest is refused" "unpackedBytes"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; touch "$WORK/src/v2/has space.txt"; ln -s /etc/passwd "$WORK/src/v2/link.txt"
cli --install-match-db --match-db-from "$WORK/src/v2"
[ "$RC" -eq 0 ] && has "$WORK/err" "not opened): has space.txt" && has "$WORK/err" "not opened): link.txt" \
    && pass "files in the folder that the list does not name (odd names, links) are ignored" || fail "unlisted odd files in the folder" "rc=$RC $(cat "$WORK/err")"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; rm "$WORK/src/v2/bomlens-match-file.tar.xz.002"; ln -s /etc/hostname "$WORK/src/v2/bomlens-match-file.tar.xz.002"
cli --install-match-db --match-db-from "$WORK/src/v2"
refused "a listed file that is a link in the folder is refused" "is not a regular file"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; STUB_ENGINE_COMPONENT=other cli --install-match-db --match-db-from "$WORK/src/v2"
refused "an engine that names another component fails the probe" "did not identify the probe file"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; STUB_ENGINE_FAIL=1 cli --install-match-db --match-db-from "$WORK/src/v2"
refused "an engine that does not start fails the install" "engine does not start"

echo "== the line index is installed with the database"
newenv; mkbundle "$WORK/src/all/file" file 2027.01; mkbundle "$WORK/src/all/index" index 2027.01
cli --install-match-db --match-db-from "$WORK/src/all"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && [ -n "$(ready_of bomlens-match-index-2027.01)" ] \
    && pass "without any option the database and the index of the same version are installed" || fail "default install" "rc=$RC $(cat "$WORK/err")"
cli --install-match-db --no-match-index --match-db-from "$WORK/src/all/file"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-index-2027.01)" ] && has "$WORK/out" "left as it is (--no-match-index)" \
    && pass "--no-match-index with an installed index leaves it and says so" || fail "index kept" "rc=$RC $(cat "$WORK/out" "$WORK/err")"
newenv; mkbundle "$WORK/src/file" file 2027.01
cli --install-match-db --match-db-from "$WORK/src/file"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && [ -z "$(ready_of bomlens-match-index-2027.01)" ] && has "$WORK/err" "No index bundle was given, so only the database is installed" \
    && pass "a folder without an index bundle installs the database, says what is missing and exits 0" || fail "no index bundle" "rc=$RC $(cat "$WORK/out" "$WORK/err")"
cli --install-match-db --no-match-index --match-db-from "$WORK/src/file"
! has "$WORK/err" "No index bundle was given" && pass "with --no-match-index the missing index bundle is not mentioned" || fail "no-index warning shown anyway"
newenv; mkbundle "$WORK/src/all/file" file 2027.01; mkbundle "$WORK/src/all/index" index 2027.01
cli --install-match-db --no-match-index --match-db-from "$WORK/src/all/index"
[ "$RC" -ne 0 ] && has "$WORK/err" "only an index bundle was given, and --no-match-index leaves it out" && [ -z "$(vols)" ] \
    && pass "--no-match-index with only an index bundle has nothing to install" || fail "index only, no index" "rc=$RC $(cat "$WORK/err")"
# an index bundle that fails its check: the new database stays usable, the exit code says it failed
newenv; mkbundle "$WORK/src/all/file" file 2027.01; mkbundle "$WORK/src/all/index" index 2027.01
echo tampered >> "$WORK/src/all/index/bomlens-match-versions.sqlite3.xz"
cli --install-match-db --match-db-from "$WORK/src/all"
[ "$RC" -ne 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && [ -z "$(ready_of bomlens-match-index-2027.01)" ] && has "$WORK/err" "The database is installed and can be used; only the line index was not installed" \
    && pass "a failed index leaves the new database usable, says so and exits with an error" || fail "failed index" "rc=$RC $(cat "$WORK/err")"
# a release without an index bundle installs the database
newenv; mkbundle "$WORK/src/v1" file 2027.01; mkdir -p "$FAKE_DOCKER_DIR/release"
for f in "$WORK/src/v1"/*; do cp "$f" "$FAKE_DOCKER_DIR/release/file-$(basename "$f")"; done
STUB_RELEASE=v2027.01 cli --install-match-db
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && has "$WORK/err" "release has no index bundle" \
    && pass "a release without an index bundle installs the database and says so" || fail "release without index" "rc=$RC $(cat "$WORK/err")"
mkbundle "$WORK/src/ix" index 2027.01
for f in "$WORK/src/ix"/*; do cp "$f" "$FAKE_DOCKER_DIR/release/index-$(basename "$f")"; done
cli --remove-match-db >/dev/null 2>&1; STUB_RELEASE=v2027.01 cli --install-match-db
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && [ -n "$(ready_of bomlens-match-index-2027.01)" ] \
    && pass "a release with both bundles installs both" || fail "release with index" "rc=$RC $(cat "$WORK/err")"
# only a 404 means the release has no index; any other answer is an error that names it
cli --remove-match-db >/dev/null 2>&1
STUB_HTTP_INDEX=503 STUB_RELEASE=v2027.01 cli --install-match-db
[ "$RC" -ne 0 ] && has "$WORK/err" "HTTP 503" && ! has "$WORK/err" "release has no index bundle" && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && [ -z "$(ready_of bomlens-match-index-2027.01)" ] && has "$WORK/err" "only the line index was not installed" \
    && pass "an HTTP 503 for the index is an error that names it, not 'no index in the release'" || fail "http 503" "rc=$RC $(cat "$WORK/err")"
cli --remove-match-db >/dev/null 2>&1
STUB_HTTP_INDEX=403 STUB_RELEASE=v2027.01 cli --install-match-db
[ "$RC" -ne 0 ] && has "$WORK/err" "HTTP 403" && ! has "$WORK/err" "release has no index bundle" && pass "an HTTP 403 is an error too" || fail "http 403" "rc=$RC $(cat "$WORK/err")"
cli --remove-match-db >/dev/null 2>&1
STUB_CURL_FAIL_INDEX=6 STUB_RELEASE=v2027.01 cli --install-match-db
[ "$RC" -ne 0 ] && has "$WORK/err" "curl: 6" && ! has "$WORK/err" "release has no index bundle" && pass "a transport failure (DNS, timeout) is an error that names it" || fail "curl failure" "rc=$RC $(cat "$WORK/err")"

echo "== free space"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02
STUB_FREE_KB=1000 cli --install-match-db --match-db-from "$WORK/src/v2"
refused "not enough space stops before unpacking" "Not enough free space in Docker's storage"
has "$WORK/err" "GB needed" && has "$WORK/err" "GB free" && has "$WORK/err" "--remove-match-db first" && pass "the message gives GB needed and free, and the remove hint" || fail "space message" "$(cat "$WORK/err")"
[ "$(grep -c '^unpack' "$FAKE_DOCKER_DIR/steps.log")" -eq 1 ] && pass "the refused bundle was not unpacked (one unpack, for the first install)" || fail "unpack ran for the refused bundle"
# room for the database alone is not room for the database and the index: the default checks both up front
newenv; mkbundle "$WORK/src/all/file" file 2027.01; mkbundle "$WORK/src/all/index" index 2027.01
STUB_FREE_KB=1048621 cli --install-match-db --match-db-from "$WORK/src/all"
[ "$RC" -ne 0 ] && has "$WORK/err" "for the database and the line index" && has "$WORK/err" "--no-match-index" && [ -z "$(vols)" ] && [ "$(grep -c '^unpack' "$FAKE_DOCKER_DIR/steps.log" 2>/dev/null)" -eq 0 ] \
    && pass "a first install that has room for the database only is stopped before anything is unpacked, and the message names the index" || fail "space for both" "rc=$RC $(cat "$WORK/err") vols=$(vols)"
STUB_FREE_KB=1048621 cli --install-match-db --no-match-index --match-db-from "$WORK/src/all"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && pass "the same room is enough for the database with --no-match-index" || fail "space for the database only" "rc=$RC $(cat "$WORK/err")"
newenv; mkbundle "$WORK/src/all/file" file 2027.01; mkbundle "$WORK/src/all/index" index 2027.01; cli --install-match-db --match-db-from "$WORK/src/all"
mkbundle "$WORK/src/upd/file" file 2027.02; mkbundle "$WORK/src/upd/index" index 2027.02
STUB_FREE_KB=1048621 cli --install-match-db --match-db-from "$WORK/src/upd"
[ "$RC" -ne 0 ] && has "$WORK/err" "keeps the installed version until the new one works" && has "$WORK/err" "--remove-match-db first" && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] \
    && pass "an update that has no room for both versions stops, keeps the installed one and explains remove then install" || fail "update space" "rc=$RC $(cat "$WORK/err")"
# room is not reserved for an index that is already installed in that version ...
newenv; mkbundle "$WORK/src/pair/file" file 2027.01; mkbundle "$WORK/src/pair/index" index 2027.01; cli --install-match-db --match-db-from "$WORK/src/pair"
mkbundle "$WORK/src/upd2/file" file 2027.02; cp -r "$WORK/src/pair/index" "$WORK/src/upd2/index"
STUB_FREE_KB=1048621 cli --install-match-db --match-db-from "$WORK/src/upd2"
[ -n "$(ready_of bomlens-match-db-file-2027.02)" ] && ! has "$WORK/err" "Not enough free space" && pass "no room is kept for an index that is already installed in that version" || fail "installed index reserved" "rc=$RC $(cat "$WORK/err")"
# ... nor for one the release does not have
newenv; mkbundle "$WORK/src/v1" file 2027.01; mkdir -p "$FAKE_DOCKER_DIR/release"
for f in "$WORK/src/v1"/*; do cp "$f" "$FAKE_DOCKER_DIR/release/file-$(basename "$f")"; done
STUB_FREE_KB=1048621 STUB_RELEASE=v2027.01 cli --install-match-db
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && pass "no room is kept for an index the release does not have" || fail "absent index reserved" "rc=$RC $(cat "$WORK/err")"
# the staged index archive counts: room for both unpacked sizes and the margin, but not for the archive too
newenv; mkbundle "$WORK/src/all/file" file 2027.01; mkbundle "$WORK/src/all/index" index 2027.01
STUB_FREE_KB=1048636 cli --install-match-db --match-db-from "$WORK/src/all"
[ "$RC" -ne 0 ] && has "$WORK/err" "for the database and the line index" && [ -z "$(vols)" ] && pass "the archive of the index is counted: room for the unpacked sizes alone is not enough" || fail "archive counted" "rc=$RC $(cat "$WORK/err")"
STUB_FREE_KB=1048700 cli --install-match-db --match-db-from "$WORK/src/all"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-index-2027.01)" ] && pass "a little more room installs both" || fail "room for both" "rc=$RC $(cat "$WORK/err")"

# ---- 4) versions ------------------------------------------------------------------
echo "== versions: replace after READY, keep on failure, in use, older, same version"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02
cli --install-match-db --match-db-from "$WORK/src/v2"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.02)" ] && [ ! -d "$FAKE_DOCKER_DIR/vols/bomlens-match-db-file-2027.01" ] \
    && pass "the old version is removed after the new one is READY" || fail "replace" "rc=$RC vols=$(vols)"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; : > "$FAKE_DOCKER_DIR/inuse/bomlens-match-db-file-2027.01"
cli --install-match-db --match-db-from "$WORK/src/v2"
[ "$RC" -eq 0 ] && [ -d "$FAKE_DOCKER_DIR/vols/bomlens-match-db-file-2027.01" ] && has "$WORK/err" "in use; the next install or remove deletes it" \
    && pass "an old version that is in use is left and reported" || fail "in use" "rc=$RC $(cat "$WORK/err")"
cli --remove-match-db
[ "$RC" -ne 0 ] && has "$WORK/err" "bomlens-match-db-file-2027.01" && [ -z "$(ready_of bomlens-match-db-file-2027.02)" ] \
    && pass "remove reports what it could not remove and exits non-zero" || fail "remove in use" "rc=$RC vols=$(vols) $(cat "$WORK/err")"
rm -f "$FAKE_DOCKER_DIR/inuse/"*; cli --remove-match-db
[ "$RC" -eq 0 ] && [ -z "$(vols)" ] && pass "remove succeeds once nothing uses the volumes" || fail "remove" "rc=$RC vols=$(vols)"
fresh_with_v1; mkbundle "$WORK/src/v0" file 2026.12
cli --install-match-db --match-db-from "$WORK/src/v0"
[ "$RC" -eq 0 ] && has "$WORK/err" "older than the installed 2027.01" && pass "installing an older version warns" || fail "older version" "rc=$RC $(cat "$WORK/err")"
fresh_with_v1; mkbundle "$WORK/src/v1b" file 2027.01; head -c 10 /dev/urandom >> "$WORK/src/v1b/manifest.json" ; resign "$WORK/src/v1b"
jq '.unpackedBytes = 31000' "$WORK/src/v1/manifest.json" > "$WORK/src/v1b/manifest.json"; resign "$WORK/src/v1b"
cli --install-match-db --match-db-from "$WORK/src/v1b"
[ "$RC" -ne 0 ] && has "$WORK/err" "installed from a different bundle" && pass "the same version from a different bundle is refused" || fail "same version, other bundle" "rc=$RC $(cat "$WORK/err")"

echo "== a volume that cannot be read, and one that is not ours"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02
STUB_RUN_FAIL=state cli --install-match-db --match-db-from "$WORK/src/v2"
[ "$RC" -ne 0 ] && has "$WORK/err" "Could not read the installed volume" && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] \
    && pass "a database whose READY cannot be read is kept, and the install stops" || fail "unreadable volume" "rc=$RC vols=$(vols) $(cat "$WORK/err")"
newenv; mkdir -p "$FAKE_DOCKER_DIR/vols/bomlens-match-db-file-2027.01/data"; echo mine > "$FAKE_DOCKER_DIR/vols/bomlens-match-db-file-2027.01/data/file"; : > "$FAKE_DOCKER_DIR/vols/bomlens-match-db-file-2027.01/labels"
mkbundle "$WORK/src/v1" file 2027.01; cli --install-match-db --match-db-from "$WORK/src/v1"
[ "$RC" -ne 0 ] && has "$WORK/err" "already exists" && [ "$(cat "$FAKE_DOCKER_DIR/vols/bomlens-match-db-file-2027.01/data/file")" = mine ] \
    && pass "a volume of that name without our labels is not written to or removed" || fail "foreign volume" "rc=$RC vols=$(vols) $(cat "$WORK/err")"

newenv; mkbundle "$WORK/src/v1" file 2027.01
STUB_RACE=bomlens-match-db-file-2027.01 cli --install-match-db --match-db-from "$WORK/src/v1"
[ "$RC" -ne 0 ] && has "$WORK/err" "created by another program" && [ "$(cat "$FAKE_DOCKER_DIR/vols/bomlens-match-db-file-2027.01/data/file")" = mine ] \
    && pass "a volume another program makes at the same moment is not written to or removed" || fail "volume race" "rc=$RC vols=$(vols) $(cat "$WORK/err")"
fresh_with_v1; STUB_VOLUME_FAIL="ls" cli --remove-match-db
[ "$RC" -ne 0 ] && has "$WORK/err" "could not list its volumes" && pass "remove fails when Docker cannot list the volumes" || fail "volume ls" "rc=$RC $(cat "$WORK/out" "$WORK/err")"

newenv; mkbundle "$WORK/src/v1" file 2027.01; mkdir -p "$FAKE_DOCKER_DIR/release"
for f in "$WORK/src/v1"/*; do cp "$f" "$FAKE_DOCKER_DIR/release/file-$(basename "$f")"; done
STUB_RELEASE=v2027.01 cli --install-match-db; STUB_LABEL_FAIL_ONCE=1 STUB_RELEASE=v2027.01 cli --install-match-db
[ "$RC" -ne 0 ] && has "$WORK/err" "Could not read the labels" && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] \
    && pass "a failed label read stops the command and keeps the database" || fail "label read" "rc=$RC vols=$(vols) $(cat "$WORK/out" "$WORK/err")"
mkdir -p "$WORK/st"; sh "$STEPS" state "$WORK/st" > "$WORK/st.out" 2>&1; [ "$(cat "$WORK/st.out")" = "READY=none" ] && pass "an unfinished volume reads as READY=none" || fail "state none" "$(cat "$WORK/st.out")"
rc=0; sh "$STEPS" state "$WORK/none-such" > "$WORK/st.out" 2>&1 || rc=$?; [ "$rc" -ne 0 ] && ! has "$WORK/st.out" "READY=" && pass "a volume that cannot be read does not read as unfinished" || fail "state unreadable" "$(cat "$WORK/st.out")"
newenv; mkbundle "$WORK/src/v1" file 2027.01; chmod 0600 "$WORK/src/v1"/*; cli --install-match-db --match-db-from "$WORK/src/v1"
grep -q "^verify" "$FAKE_DOCKER_DIR/steps.log" && [ "$RC" -eq 0 ] && pass "a bundle with private files installs" || fail "private files" "rc=$RC $(cat "$WORK/err")"
mkdir -p "$WORK/stg"; sh "$STEPS" copy "$WORK/src/v1" "$WORK/stg" && [ -z "$(find "$WORK/stg" -type f ! -perm -004)" ] && pass "the staged copy is readable by the checking user" || fail "staged mode" "$(ls -l "$WORK/stg")"
newenv; mkbundle "$WORK/src/v1" file 2027.01; MATCH_DB_TRUSTED_ROOT=/none-such cli --install-match-db --match-db-from "$WORK/src/v1"
[ "$RC" -ne 0 ] && has "$WORK/err" "no Sigstore trust root" && [ -z "$(vols)" ] && pass "an image without a trust root is named as the cause" || fail "trust root" "rc=$RC $(cat "$WORK/err")"

echo "== the engine check"
newenv; mkbundle "$WORK/src/v1" file 2027.01; STUB_ENGINE_BAD=1 cli --install-match-db --match-db-from "$WORK/src/v1"
[ "$RC" -ne 0 ] && has "$WORK/err" "cannot be read" && [ -z "$(vols)" ] && pass "an answer that is not a match list fails the install" || fail "bad answer" "rc=$RC vols=$(vols) $(cat "$WORK/err")"
newenv; mkbundle "$WORK/src/f" full 2027.01; cli --install-match-db --match-db-from "$WORK/src/f"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-full-2027.01)" ] && pass "the full edition passes the file and the partial match check" || fail "full edition" "rc=$RC $(cat "$WORK/err")"
newenv; mkbundle "$WORK/src/f" full 2027.01; jq 'del(.snippetProbe)' "$WORK/src/f/manifest.json" > "$WORK/m"; mv "$WORK/m" "$WORK/src/f/manifest.json"; resign "$WORK/src/f"
cli --install-match-db --match-db-from "$WORK/src/f"
[ "$RC" -ne 0 ] && has "$WORK/err" "needs a snippetProbe" && pass "a full edition without a partial match check is refused" || fail "no snippet probe" "rc=$RC $(cat "$WORK/err")"

echo "== an old version is removed on the next run"
fresh_with_v1; mkbundle "$WORK/src/v2" file 2027.02; : > "$FAKE_DOCKER_DIR/inuse/bomlens-match-db-file-2027.01"
cli --install-match-db --match-db-from "$WORK/src/v2"; rm -f "$FAKE_DOCKER_DIR/inuse/"*; cli --install-match-db --match-db-from "$WORK/src/v2"
[ "$RC" -eq 0 ] && has "$WORK/out" "nothing to do" && [ "$(vols)" = "bomlens-match-db-file-2027.02 " ] && pass "installing the same version again removes the old one once it is free" || fail "late prune" "rc=$RC vols=$(vols)"

echo "== the line index"
newenv; mkbundle "$WORK/src/pair/file" file 2027.01; mkbundle "$WORK/src/pair/index" index 2027.01; mkbundle "$WORK/src/v2" file 2027.02
cli --install-match-db --match-db-from "$WORK/src/pair"; cli --install-match-db --match-db-from "$WORK/src/v2"
[ "$RC" -eq 0 ] && has "$WORK/err" "line index is version 2027.01, which matches no installed database" \
    && pass "an update of the database alone says that the index no longer matches" || fail "stale index" "rc=$RC $(cat "$WORK/err")"
fresh_with_v1; mkbundle "$WORK/src/ix2" index 2027.02
cli --install-match-db --match-db-from "$WORK/src/ix2"
[ "$RC" -ne 0 ] && has "$WORK/err" "line index is version 2027.02, but the installed database is version 2027.01" && [ -z "$(vols | grep -o 'bomlens-match-index[^ ]*')" ] \
    && pass "an index of another version than the database is refused" || fail "index mismatch" "rc=$RC $(cat "$WORK/err")"
newenv; mkbundle "$WORK/src/ix1" index 2027.01
cli --install-match-db --match-db-from "$WORK/src/ix1"
[ "$RC" -ne 0 ] && has "$WORK/err" "installed database is version none" && pass "an index without a database is refused" || fail "index without database" "rc=$RC $(cat "$WORK/err")"
newenv; mkbundle "$WORK/src/all/file" file 2027.01; mkbundle "$WORK/src/all/index" index 2027.02
cli --install-match-db --match-db-from "$WORK/src/all"
[ "$RC" -ne 0 ] && has "$WORK/err" "line index is version 2027.02" && pass "an index of another version than the database in the same command is refused" || fail "index mismatch in one command" "rc=$RC $(cat "$WORK/err")"

echo "== runtimes that are not supported"
fresh_with_v1
STUB_ROOTLESS=1 cli --install-match-db --match-db-from "$WORK/src/v1"
[ "$RC" -ne 0 ] && has "$WORK/err" "rootless Docker" && pass "rootless Docker is refused with the reason" || fail "rootless" "rc=$RC $(cat "$WORK/err")"
STUB_VERSION="podman version 5.0.0" cli --remove-match-db
[ "$RC" -ne 0 ] && has "$WORK/err" "Podman" && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && pass "Podman is refused with the reason; nothing is removed" || fail "podman" "rc=$RC $(cat "$WORK/err")"

# ---- 5) the lock -------------------------------------------------------------------
echo "== the lock"
start_bg() { # <stub hang step> <args...>: prints the process group id
    local hang="$1"; shift
    : > "$WORK/bg.out"; rm -f "$FAKE_DOCKER_DIR/hanging"
    ( cd "$WORK/run" && STUB_HANG_ON="$hang" setsid bash -c 'echo $$ > "$0"; exec bash "$@"' "$WORK/bg.pid" "$CLI" "$@" > "$WORK/bg.out" 2> "$WORK/bg.err" ) &
    wait_pid=$!
    for _ in $(seq 100); do [ -f "$FAKE_DOCKER_DIR/hanging" ] && { BG="$(cat "$WORK/bg.pid")"; return 0; }; sleep 0.1; done
    BG="$(cat "$WORK/bg.pid" 2>/dev/null)"; return 1
}
newenv; mkbundle "$WORK/src/v1" file 2027.01
start_bg unpack --install-match-db --match-db-from "$WORK/src/v1"; started=$?
[ "$started" -eq 0 ] && [ -f "$FAKE_DOCKER_DIR/ctr/bomlens-match-install" ] && pass "the lock container runs while the install works" || fail "lock held" "started=$started"
cli --install-match-db --match-db-from "$WORK/src/v1"
[ "$RC" -ne 0 ] && has "$WORK/err" "Another --install-match-db or --remove-match-db is running" && pass "a second install at the same time is refused" || fail "second install" "rc=$RC $(cat "$WORK/err")"
cli --remove-match-db
[ "$RC" -ne 0 ] && has "$WORK/err" "Another" && pass "remove is refused while an install runs" || fail "remove during install" "rc=$RC"
kill -9 -- "-$BG" 2>/dev/null; { wait "$wait_pid"; } 2>/dev/null
sleep 0.3
cli --install-match-db --match-db-from "$WORK/src/v1"
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && has "$WORK/out" "Removed leftovers of an interrupted install" && [ -z "$(leftovers)" ] \
    && pass "after kill -9 the lock is free and the next install cleans up and succeeds" || fail "after kill" "rc=$RC $(cat "$WORK/err") left=$(leftovers)"

for step in copy verify space unpack probe ready; do
    newenv; mkbundle "$WORK/src/v1" file 2027.01
    start_bg "$step" --install-match-db --match-db-from "$WORK/src/v1"; started=$?
    kill -9 -- "-$BG" 2>/dev/null; { wait "$wait_pid"; } 2>/dev/null; sleep 0.3
    no_ready=1; for v in "$FAKE_DOCKER_DIR"/vols/bomlens-match-db-*; do [ -e "$v/data/READY" ] && no_ready=0; done
    cli --install-match-db --match-db-from "$WORK/src/v1"
    if [ "$started" -eq 0 ] && [ "$no_ready" -eq 1 ] && [ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && [ -z "$(leftovers)" ]; then
        pass "kill -9 during '$step' leaves no READY and the next install recovers"
    else fail "kill during $step" "started=$started no_ready=$no_ready rc=$RC $(cat "$WORK/err") left=$(leftovers)"; fi
done

newenv; mkbundle "$WORK/src/v1" file 2027.01; rm -f "$FAKE_DOCKER_DIR/hanging"
start_bg unpack --install-match-db --match-db-from "$WORK/src/v1" >/dev/null 2>&1
for _ in $(seq 100); do [ -e "$FAKE_DOCKER_DIR/hanging" ] && break; sleep 0.1; done
docker rm -f bomlens-match-install; cli --install-match-db --match-db-from "$WORK/src/v1"; rc2=$RC
for _ in $(seq 100); do kill -0 "-$(cat "$WORK/bg.pid")" 2>/dev/null || break; sleep 0.1; done
[ "$rc2" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && pass "a command that lost its lock does not remove what the next one installed" || fail "lost lock" "rc2=$rc2 vols=$(vols) $(cat "$WORK/err" "$WORK/bg.err")"

echo "== a leftover lock container"
newenv; mkbundle "$WORK/src/v1" file 2027.01; mkdir -p "$FAKE_DOCKER_DIR/ctr"
old="$(date -u -d '-5 minutes' +%Y-%m-%dT%H:%M:%S.000000000Z)"
printf 'pid=\nstate=created\ncreated=%s\nlabel.com.sktelecom.bomlens.match.lock=dead\n' "$old" > "$FAKE_DOCKER_DIR/ctr/bomlens-match-install"
cli --install-match-db --match-db-from "$WORK/src/v1"
[ "$RC" -eq 0 ] && pass "a container in state created for more than a minute is removed" || fail "old created lock" "rc=$RC $(cat "$WORK/err")"
newenv; mkbundle "$WORK/src/v1" file 2027.01; mkdir -p "$FAKE_DOCKER_DIR/ctr"
young="$(date -u -d '-10 seconds' +%Y-%m-%dT%H:%M:%S.000000000Z)"
printf 'pid=\nstate=created\ncreated=%s\nlabel.com.sktelecom.bomlens.match.lock=live\n' "$young" > "$FAKE_DOCKER_DIR/ctr/bomlens-match-install"
cli --install-match-db --match-db-from "$WORK/src/v1"
[ "$RC" -ne 0 ] && [ -f "$FAKE_DOCKER_DIR/ctr/bomlens-match-install" ] && pass "a container in state created for less than a minute is left alone" || fail "young created lock" "rc=$RC"

# ---- 6) download ------------------------------------------------------------------
echo "== download"
newenv; mkbundle "$WORK/src/v1" file 2027.01
cli --install-match-db
[ "$RC" -ne 0 ] && has "$WORK/err" "no release of the match database is published yet" && has "$WORK/err" "--match-db-from" && [ -z "$(vols)" ] \
    && pass "without a published release the download fails with a clear message" || fail "no release" "rc=$RC $(cat "$WORK/err")"
mkdir -p "$FAKE_DOCKER_DIR/release"
for f in "$WORK/src/v1"/*; do cp "$f" "$FAKE_DOCKER_DIR/release/file-$(basename "$f")"; done
STUB_RELEASE=v2027.01 cli --install-match-db
[ "$RC" -eq 0 ] && [ -n "$(ready_of bomlens-match-db-file-2027.01)" ] && has "$FAKE_DOCKER_DIR/curl.log" "releases/download/v2027.01/file-SHA256SUMS" \
    && pass "the latest release is downloaded into staging and installed" || fail "download" "rc=$RC $(cat "$WORK/err")"
STUB_RELEASE=v2027.01 cli --install-match-db
[ "$RC" -eq 0 ] && has "$WORK/out" "already installed" && [ "$(grep -c 'file-bomlens-match-file.tar.xz.000' "$FAKE_DOCKER_DIR/curl.log")" -eq 1 ] \
    && pass "an up-to-date install downloads only the list" || fail "download again" "rc=$RC $(cat "$WORK/out")"

# ---- 7) remove --------------------------------------------------------------------
echo "== the scanner image's trust root and the signature error"
DF="$ROOT_DIR/docker/Dockerfile"; WF="$ROOT_DIR/.github/workflows/docker-publish.yml"
arg_l="$(grep -n '^ARG TRUST_ROOT_REFRESH' "$DF" | head -n 1 | cut -d: -f1)"; run_l="$(grep -n 'trusted-root create' "$DF" | head -n 1 | cut -d: -f1)"
last_copy="$(grep -n '^COPY \|^ADD ' "$DF" | tail -n 1 | cut -d: -f1)"
[ -n "$arg_l" ] && [ -n "$run_l" ] && [ "$arg_l" -lt "$run_l" ] && [ "$run_l" -gt "$last_copy" ] && [ "$(grep -n '^RUN ' "$DF" | awk -F: -v a="$arg_l" '$1 > a' | wc -l)" -eq 1 ] \
    && sed -n "${arg_l},${run_l}p" "$DF" | grep -q 'trust root refresh: \$TRUST_ROOT_REFRESH' \
    && pass "the trust root is fetched by the last step, after a build argument that changes, so only that step is rebuilt" || fail "trust root step" "arg=$arg_l run=$run_l copy=$last_copy"
[ "$(grep -c 'TRUST_ROOT_REFRESH=' "$WF")" -ge 1 ] && [ "$(grep -c 'TRUST_ROOT_REFRESH=' "$WF")" -eq "$(grep -c 'NVD_FEED_REF=.{{ needs.build-cpe-index' "$WF")" ] \
    && pass "every image build of the publish workflow passes the argument" || fail "workflow build argument" "$(grep -c 'TRUST_ROOT_REFRESH=' "$WF") vs $(grep -c 'NVD_FEED_REF=..{ needs.build-cpe-index' "$WF")"
grep -q 'use a newer image' "$STEPS" && grep -n 'not valid for this project' "$STEPS" | grep -q 'newer image' && pass "the signature error says that a newer image may be needed" || fail "signature error text"

echo "== remove"
newenv; mkbundle "$WORK/src/all/file" file 2027.01; mkbundle "$WORK/src/all/index" index 2027.01
cli --install-match-db --match-db-from "$WORK/src/all"
mkdir -p "$FAKE_DOCKER_DIR/vols/bomlens-match-stage-old/data"; printf 'label.com.sktelecom.bomlens.match.kind=stage\n' > "$FAKE_DOCKER_DIR/vols/bomlens-match-stage-old/labels"
mkdir -p "$FAKE_DOCKER_DIR/vols/bomlens-match-db-file-2099.01/data"; printf 'label.com.sktelecom.bomlens.match.kind=db\n' > "$FAKE_DOCKER_DIR/vols/bomlens-match-db-file-2099.01/labels"
cli --remove-match-db
[ "$RC" -eq 0 ] && [ -z "$(vols)" ] && [ -z "$(leftovers)" ] && pass "remove deletes every edition, the index and leftovers" || fail "remove all" "rc=$RC vols=$(vols)"
cli --remove-match-db
[ "$RC" -eq 0 ] && has "$WORK/out" "No match database is installed" && pass "remove with nothing installed says so" || fail "remove nothing" "rc=$RC"

# ---- 8) the container steps on their own -------------------------------------------
echo "== unpack refuses unsafe archives (steps script run directly)"
unpack_case() { # <label> <expected text> <setup command creating $WORK/u/in/x.tar.xz.000 from $WORK/u/tree>
    local label="$1" want="$2"
    rm -rf "$WORK/u/out"; mkdir -p "$WORK/u/out"
    RC=0; sh "$STEPS" unpack "$WORK/u/in" "$WORK/u/out" file x.tar.xz.000 > "$WORK/u.out" 2> "$WORK/u.err" || RC=$?
    if [ "$RC" -ne 0 ] && has "$WORK/u.err" "$want"; then pass "$label"; else fail "$label" "rc=$RC $(cat "$WORK/u.err")"; fi
}
rm -rf "$WORK/u"; mkdir -p "$WORK/u/in" "$WORK/u/tree/oss/file"
echo '{"v":1}' > "$WORK/u/tree/oss/version.json"; echo data > "$WORK/u/tree/oss/file/00.ldb"
tar -C "$WORK/u/tree" -cf - oss | xz -c > "$WORK/u/in/x.tar.xz.000"
rm -rf "$WORK/u/out"; mkdir -p "$WORK/u/out"
sh "$STEPS" unpack "$WORK/u/in" "$WORK/u/out" file x.tar.xz.000 2>/dev/null && [ -s "$WORK/u/out/oss/version.json" ] && pass "a normal archive unpacks" || fail "normal unpack"
ln -s /etc/passwd "$WORK/u/tree/oss/link"; tar -C "$WORK/u/tree" -cf - oss | xz -c > "$WORK/u/in/x.tar.xz.000"; rm "$WORK/u/tree/oss/link"
unpack_case "a symbolic link in the archive is refused" "unsafe entry type l"
mkdir -p "$WORK/u/tree/other"; echo x > "$WORK/u/tree/other/f"; tar -C "$WORK/u/tree" -cf - oss other | xz -c > "$WORK/u/in/x.tar.xz.000"
unpack_case "an entry outside oss/ is refused" "outside oss/"
tar -C "$WORK/u/tree" -cf - oss | xz -c > "$WORK/u/in/x.tar.xz.000"; head -c 120 "$WORK/u/in/x.tar.xz.000" > "$WORK/u/in/y"; mv "$WORK/u/in/y" "$WORK/u/in/x.tar.xz.000"
unpack_case "a truncated archive fails in the decompress stage" "decompressing"
unpack_case "(the cause names the stage)" "exit"
echo "not xz at all" > "$WORK/u/in/x.tar.xz.000"
unpack_case "data that is not xz fails" "unpacking failed"
tar -C "$WORK/u/tree" -cf - oss | xz -c > "$WORK/u/in/x.tar.xz.000"; rm "$WORK/u/in/x.tar.xz.000"
unpack_case "a part that cannot be read fails in the first stage" "reading the parts"

echo
echo "Passed: $PASS  Failed: $FAIL"
[ "$FAIL" -eq 0 ]
