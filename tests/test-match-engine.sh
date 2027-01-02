#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# shellcheck disable=SC2046,SC2010,SC2120  # ok $(...) takes the status as a word; the listings are plain names
# test-match-engine.sh - No-Docker tests for the local match engine that a
# command line scan with --identify-vendored starts (docker/lib/match-engine.sh,
# scripts/bomlens.sh, docker/lib/identify-vendored.sh).
#
# `docker` is a stub that keeps volumes, containers and networks as files, runs
# the mounted steps script on the host, and logs every `run` it is given. The
# scans are real runs of bomlens.sh against that stub.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="$ROOT_DIR/scripts/bomlens.sh"
STEPS="$ROOT_DIR/docker/lib/match-db-steps.sh"
PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }
ok() { if [ "$1" -eq 0 ]; then pass "$2"; else fail "$2" "${3:-}"; fi; }

for tool in jq tar sha256sum setsid; do
    command -v "$tool" >/dev/null 2>&1 || { echo "[SKIP] $tool is not installed"; exit 0; }
done

WORK="$(mktemp -d)"
cleanup_all() { kill $(jobs -p) ${SLEEPERS:-} 2>/dev/null; [ -n "${KEEP_WORK:-}" ] || rm -rf "$WORK"; }
trap cleanup_all EXIT
BIN="$WORK/bin"; mkdir -p "$BIN"
export FAKE_DOCKER_DIR="$WORK/docker"
export STUB_STEPS="$STEPS"
S="$FAKE_DOCKER_DIR"

# ---- stubs ------------------------------------------------------------------------
cat > "$BIN/docker" <<'STUB'
#!/bin/bash
S="$FAKE_DOCKER_DIR"; mkdir -p "$S/vols" "$S/ctr" "$S/net" "$S/images"
echo "$*" >> "$S/calls.log"
alive() { local p; p="$(sed -n 's/^pid=//p' "$S/ctr/$1" 2>/dev/null)"; [ -z "$p" ] || kill -0 "$p" 2>/dev/null; }
running() { [ -f "$S/ctr/$1" ] && [ "$(sed -n 's/^state=//p' "$S/ctr/$1")" = running ] && alive "$1"; }
label_filter() { # <kind dir> <k=v> : names whose labels hold it
    local f
    for f in "$S/$1"/*; do [ -f "$f" ] || [ -f "$f/labels" ] || continue; grep -qxF "label.$2" "$f" "$f/labels" 2>/dev/null && echo "${f##*/}"; done
}
mounted() { grep -lx "mount=$1" "$S/ctr"/* 2>/dev/null | while read -r f; do n="${f##*/}"; running "$n" && echo "$n"; done | grep -q .; }
case "$1" in
    --version) echo "${STUB_VERSION:-Docker version 27.0.0, build x}"; exit 0 ;;
    info)
        [ -z "${STUB_INFO_FAIL:-}" ] || exit 1
        [ -z "${STUB_INFO_FAIL_AFTER_STAGE1:-}" ] || ! grep -q build-prep.sh "$S/runs.log" 2>/dev/null || exit 1
        case "$*" in
            *SecurityOptions*) if [ -n "${STUB_ROOTLESS:-}" ]; then echo '["name=seccomp","name=rootless"]'; else echo '["name=seccomp,profile=builtin"]'; fi ;;
            *Rootless*) echo "${STUB_ROOTLESS:+true}" ;;
        esac; exit 0 ;;
    image)
        case "$2" in
            inspect) case "$*" in *engine-contract*) echo 1 ;; esac
                [ -z "${STUB_NO_IMAGE:-}" ] || case "${*: -1}" in *$STUB_NO_IMAGE*) exit 1 ;; esac
                exit 0 ;;
        esac; exit 0 ;;
    pull) echo "pull $2" >> "$S/pulls.log"; [ -z "${STUB_PULL_SLEEP:-}" ] || { echo $$ > "$S/pull.pid"; exec sleep "$STUB_PULL_SLEEP"; }
           [ "$(grep -c "pull $2" "$S/pulls.log")" -le "${STUB_PULLS_OK:-99}" ]; exit ;;
    volume)
        sub="$2"; shift 2
        case "$sub" in
            ls) f="${3#label=}"; for d in "$S/vols"/*; do [ -d "$d" ] || continue; grep -qxF "label.$f" "$d/labels" && echo "${d##*/}"; done; exit 0 ;;
            inspect)
                [ "$1" = -f ] || { [ -d "$S/vols/$1" ]; exit; }
                [ -d "$S/vols/$3" ] || exit 1
                k="$(printf '%s' "$2" | sed 's/.*Labels \\*"\([^"\\]*\)\\*".*/\1/')"; sed -n "s/^label\\.$k=//p" "$S/vols/$3/labels" 2>/dev/null; exit 0 ;;
            rm)
                [ "$1" = -f ] && shift
                for n in "$@"; do
                    if mounted "$n"; then echo "Error response from daemon: remove $n: volume is in use" >&2; exit 1; fi
                    echo "rm $n" >> "$S/volume-rm.log"; rm -rf "$S/vols/$n"
                done; exit 0 ;;
        esac; exit 0 ;;
    network)
        sub="$2"; shift 2
        case "$sub" in
            create) labels=(); while [ "$#" -gt 1 ]; do case "$1" in --label) labels+=("label.$2"); shift 2 ;; *) echo "$1" >> "$S/net-create-flags.log"; shift ;; esac; done
                    [ -z "${STUB_NET_FAIL:-}" ] || { echo "network create failed" >&2; exit 1; }
                    # The daemon finishes a create that it has, also when its client is killed.
                    [ -z "${STUB_CREATE_SLEEP:-}" ] || { echo create >> "$S/creating.log"; ( sleep "$STUB_CREATE_SLEEP"; printf '%s\n' "${labels[@]}" > "$S/net/$1" ) >/dev/null 2>&1 & wait $!; }
                    printf '%s\n' "${labels[@]}" > "$S/net/$1"; echo "$1" ;;
            ls) f=""; for a in "$@"; do case "$a" in label=*) f="${a#label=}" ;; esac; done; label_filter net "$f"; exit 0 ;;
            inspect) [ "$3" != bridge ] || { echo "${STUB_MTU:-}"; exit 0; }
                     [ -f "$S/net/$3" ] || exit 1
                     k="$(printf '%s' "$2" | sed 's/.*Labels \\*"\([^"\\]*\)\\*".*/\1/')"; sed -n "s/^label\\.$k=//p" "$S/net/$3" | head -n 1; exit 0 ;;
            connect) [ -z "${STUB_CONNECT_FAIL:-}" ] || { echo "Error response from daemon: cannot connect to a host network" >&2; exit 1; }
                     [ -f "$S/net/$1" ] || exit 1; mkdir -p "$S/netmem"; echo "$2" >> "$S/netmem/$1"; echo "connect $1 $2" >> "$S/netmem.log"; [ -z "${STUB_CONNECT_SLEEP:-}" ] || sleep "$STUB_CONNECT_SLEEP"; exit 0 ;;
            disconnect) [ "$1" = -f ] && shift; echo "disconnect $1 $2" >> "$S/netmem.log"; [ -f "$S/netmem/$1" ] && grep -vx "$2" "$S/netmem/$1" > "$S/netmem/$1.n"; mv "$S/netmem/$1.n" "$S/netmem/$1" 2>/dev/null; exit 0 ;;
            rm) if [ -s "$S/netmem/$1" ]; then echo "Error response from daemon: error while removing network: has active endpoints" >&2; exit 1; fi
                echo "net-rm $1" >> "$S/netmem.log"; rm -f "$S/net/$1" "$S/netmem/$1"; exit 0 ;;
        esac; exit 0 ;;
    ps) f=""; for a in "$@"; do case "$a" in label=*) f="${a#label=}" ;; esac; done
        [ -z "$f" ] || for n in $(label_filter ctr "$f"); do [ -f "$S/ctr/$n" ] && echo "$n"; done; exit 0 ;;
    rm) [ -z "${STUB_RM_SLEEP:-}" ] || sleep "$STUB_RM_SLEEP"; shift; [ "$1" = -f ] && shift
        for n in "$@"; do p="$(sed -n 's/^pid=//p' "$S/ctr/$n" 2>/dev/null)"; [ -z "$p" ] || kill -9 "$p" 2>/dev/null; rm -f "$S/ctr/$n"; echo "rm $n" >> "$S/ctr-rm.log"; done; exit 0 ;;
    stop) exit 0 ;;
    wait) echo 0; exit 0 ;;
    logs) echo "bomlens-engine: refusing to start: knowledge base is empty"; exit 0 ;;
    inspect)
        shift; fmt=""; [ "$1" = -f ] && { fmt="$2"; shift 2; }
        n="$1"
        case "$fmt" in
            *OOMKilled*) echo false; exit 0 ;;
            *Created*) [ -f "$S/ctr/$n" ] && alive "$n" || exit 1; echo "$(sed -n 's/^state=//p' "$S/ctr/$n")|$(date -u +%Y-%m-%dT%H:%M:%S.000000000Z)|$n"; exit 0 ;;
            *"State.Running"*"lock"*) r=false; running "$n" && r=true; echo "$r $(sed -n 's/^label\.com.sktelecom.bomlens.match.lock=//p' "$S/ctr/$n" 2>/dev/null)"; exit 0 ;;
            *State.Running*) [ -f "$S/ctr/$n" ] || { echo "${STUB_INSPECT_MSG:-error: no such object: $n}" >&2; exit 1; }
                             if running "$n"; then echo true; else echo false; fi; exit 0 ;;
            *State.Status*) [ -f "$S/ctr/$n" ] || exit 1; if alive "$n"; then sed -n 's/^state=//p' "$S/ctr/$n"; else echo exited; fi; exit 0 ;;
        esac
        [ -f "$S/ctr/$n" ]; exit ;;
    run) shift ;;
    *) exit 0 ;;
esac

# ---- run
printf '%q ' "$@" >> "$S/runs.log"; echo >> "$S/runs.log"
name=""; ent=""; labels=(); mounts=(); detach=0; envs=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --name) name="$2"; shift 2 ;;
        --label) labels+=("label.$2"); shift 2 ;;
        -v) mounts+=("$2"); shift 2 ;;
        -e) envs+=("$2"); shift 2 ;;
        --entrypoint) ent="$2"; shift 2 ;;
        --network|--network-alias|--user|-u|--tmpfs|--cap-drop|--cap-add|--security-opt|--add-host|-w|--cidfile|--memory|--cpus) shift 2 ;;
        -d) detach=1; shift ;;
        --rm|--read-only|--init|-i|-t|-it) shift ;;
        -*) shift ;;
        *) break ;;
    esac
done
image="$1"; shift
[ -n "$name" ] || name="anon-$$"
rec() { { echo "pid=$1"; echo "state=$2"; printf '%s\n' "${labels[@]}"; for m in "${mounts[@]}"; do case "${m%%:*}" in /*) ;; *) echo "mount=${m%%:*}" ;; esac; done; } > "$S/ctr/$name"; }
if [ "$detach" = 1 ]; then
    # Docker makes an empty volume for a name that is gone, and the engine then refuses to start.
    state=running
    for m in "${mounts[@]}"; do
        v="${m%%:*}"; case "$v" in /*) continue ;; esac
        case " ${STUB_VANISH:-} " in *" $v "*) if [ ! -e "$S/vanished-$v" ]; then rm -rf "$S/vols/$v"; : > "$S/vanished-$v"; fi ;; esac
        if [ ! -d "$S/vols/$v" ]; then mkdir -p "$S/vols/$v/data"; : > "$S/vols/$v/labels"; case "$m" in *:/var/lib/ldb*) state=exited ;; esac; fi
    done
    [ -z "${STUB_ENGINE_FAIL:-}" ] || state=exited
    rec "" "$state"; echo "$name"; exit 0
fi
# the lock of an install or remove: held while its input stays open
if [ "$ent" = cat ]; then
    if [ -f "$S/ctr/$name" ] && alive "$name"; then echo "docker: Conflict. The container name \"/$name\" is already in use" >&2; exit 125; fi
    rec "$$" running; trap 'rm -f "$S/ctr/$name"' EXIT; cat > /dev/null; exit 0
fi
# the scan container of the second stage
case " ${envs[*]} " in *" MODE=POSTPROCESS "*)
    rec "$$" running
    trap 'rm -f "$S/ctr/$name"' EXIT
    echo "$name" > "$S/scan-name"
    [ -z "${STUB_SCAN_MARK:-}" ] || : > "$S/$STUB_SCAN_MARK"
    if [ -n "${STUB_STAGE2_FAIL_ONCE:-}" ] && [ ! -e "$S/stage2-failed" ]; then
        : > "$S/stage2-failed"; for m in "${mounts[@]}"; do case "$m" in *:/host-output) rm -f "${m%%:*}"/*_bom.json ;; esac; done; exit 1
    fi
    if [ -n "${STUB_SCAN_SLEEP:-}" ]; then sleep "$STUB_SCAN_SLEEP"; fi
    exit 0 ;;
esac
# the first stage: the SBOM file named after /out/
case " $* " in *" /tmp/build-prep.sh "*)
    for m in "${mounts[@]}"; do case "$m" in *:/out) outdir="${m%%:*}" ;; esac; done
    for a in "$@"; do case "$a" in /out/*) f="${a#/out/}" ;; esac; done
    [ -z "${outdir:-}" ] || [ -z "${f:-}" ] || echo '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}' > "$outdir/$f"
    exit 0 ;;
esac
# a step of the install and scan helpers: the mounted steps script, run on the host
if [ "$ent" = sh ] && { [ "${1:-}" = /match-db-steps.sh ] || [ "${1:-}" = /usr/local/lib/sbom/match-db-steps.sh ]; }; then
    args=("$@"); maps=()
    for m in "${mounts[@]}"; do
        src="${m%%:*}"; rest="${m#*:}"; dst="${rest%%:*}"
        case "$src" in /*) host="$src" ;; *) host="$S/vols/$src/data"
            case " ${STUB_VANISH_READ:-} " in *" $src "*) if [ ! -e "$S/vanished-$src" ]; then rm -rf "$S/vols/$src"; : > "$S/vanished-$src"; fi ;; esac
            # as Docker does: a name that is gone becomes an empty volume without labels
            [ -d "$S/vols/$src" ] || { mkdir -p "$host"; : > "$S/vols/$src/labels"; } ;; esac
        maps+=("$dst=$host")
    done
    mapped=()
    for a in "${args[@]}"; do
        for m in "${maps[@]}"; do d="${m%%=*}"; h="${m#*=}"; case "$a" in "$d") a="$h"; break ;; "$d"/*) a="$h${a#"$d"}"; break ;; esac; done
        mapped+=("$a")
    done
    sub="${mapped[1]}"
    if [ "$sub" = state ] && [ -n "${STUB_STATE_FAIL:-}" ]; then echo "ERROR: the volume is not readable" >&2; exit 1; fi
    echo "$sub" >> "$S/steps.log"
    exec sh "$STUB_STEPS" "${mapped[@]:1}"
fi
exit 0
STUB

cat > "$BIN/curl" <<'STUB'
#!/bin/bash
# the engine's answer to the ready check: an empty JSON object while an engine runs
out=""
while [ "$#" -gt 0 ]; do case "$1" in -o) out="$2"; shift 2 ;; --max-time|--noproxy|-F) shift 2 ;; *) shift ;; esac; done
S="$FAKE_DOCKER_DIR"
[ -z "${STUB_ASK_FAIL:-}" ] || exit 7
for f in "$S/ctr"/bomlens-match-engine-*; do
    [ -f "$f" ] && [ "$(sed -n 's/^state=//p' "$f")" = running ] && { echo '{}' > "$out"; exit 0; }
done
exit 7
STUB
chmod +x "$BIN"/*

# ---- helpers ----------------------------------------------------------------------
HEX64="$(printf 'a%.0s' $(seq 64))"
mkvol() { # <name> <kind> <edition> <version> [nolabels]
    mkdir -p "$S/vols/$1/data"
    if [ "${5:-}" = nolabels ]; then : > "$S/vols/$1/labels"; else
        printf 'label.com.sktelecom.bomlens.match.kind=%s\nlabel.com.sktelecom.bomlens.match.edition=%s\nlabel.com.sktelecom.bomlens.match.version=%s\n' "$2" "$3" "$4" > "$S/vols/$1/labels"
    fi
    echo "$HEX64" > "$S/vols/$1/data/READY"
}
reset() { rm -rf "$S"; mkdir -p "$S"; }
objects() { # what is left: containers, networks
    ls "$S/ctr" "$S/net" 2>/dev/null | grep -v '^$' | grep -v ':$'
}
# A scan in its own session with SIGINT at its default (a shell started in the background ignores it).
SPAWN="$WORK/spawn.py"
cat > "$SPAWN" <<'PY'
import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.setsid()
os.execvp(sys.argv[1], sys.argv[1:])
PY
SRC="$WORK/src"; SRC2="$WORK/src2"; mkdir -p "$SRC" "$SRC2"; echo 'int main(void) { return 0; }' > "$SRC/a.c"; cp "$SRC/a.c" "$SRC2/a.c"
NSCAN=0
# scan [extra args]: a real CLI source scan with --identify-vendored; stdout and stderr in $WORK/out and $WORK/err.
scan() {
    NSCAN=$((NSCAN + 1)); OUTDIR="$WORK/o$NSCAN"
    ( cd "$SRC" && PATH="$BIN:$PATH" SBOM_PULL="${SBOM_PULL:-never}" HOME="$WORK/home" SBOM_SCANNER_IMAGE=scanner:t BOMLENS_MATCH_ENGINE_IMAGE=engine:t \
        setsid bash "${SCRIPT:-$CLI}" --project p --version 1 --target . --generate-only --identify-vendored -o "$OUTDIR" "$@" >"$WORK/out" 2>"$WORK/err" )
    RC=$?
}
stage2() { grep -- 'MODE=POSTPROCESS' "$S/runs.log" | head -n 1; }
engine_run() { grep -- 'bomlens-match-engine:\|engine:t' "$S/runs.log" | grep -- '--name bomlens-match-engine-' | head -n 1; }
norm() { sed -E "s#bomlens-scan-[0-9]+-[0-9]+#SCAN#g; s#$WORK/o[0-9]+#OUT#g; s#$BASE#REPO#g; s#$ROOT_DIR#REPO#g; s#/tmp/tmp\\.[A-Za-z0-9]+#TMP#g; s#[0-9a-f]{64}#HASH#g"; }

# The same scan without the local engine, for the comparison of the docker command.
BASE="$WORK/base"; mkdir -p "$BASE/docker"
cp -R "$ROOT_DIR/scripts" "$BASE/scripts"; cp -R "$ROOT_DIR/docker/lib" "$BASE/docker/lib"; cp "$ROOT_DIR/docker/entrypoint.sh" "$BASE/docker/"
HAVE_BASE=0
if [ "$(grep -c '^    me_prepare ' "$BASE/scripts/bomlens.sh")" = 1 ]; then
    grep -v '^    me_prepare ' "$ROOT_DIR/scripts/bomlens.sh" > "$BASE/scripts/bomlens.sh"; HAVE_BASE=1
fi
ok $([ "$HAVE_BASE" = 1 ] && echo 0 || echo 1) "the comparison base is there"

echo "== the address decides; a remote never falls back to the local engine"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
SCANOSS_API_URL=https://team.example scan; RC1=$RC; cp "$S/runs.log" "$WORK/runs-remote"
ok $([ "$RC1" = 0 ] && ! grep -q 'bomlens-match' "$S/runs.log" && [ ! -e "$S/volume-rm.log" ] && echo 0 || echo 1) "SCANOSS_API_URL set: scan ends 0, no engine, network or match volume is touched" "rc=$RC1 $(head -c 300 "$WORK/err")"
run2="$(stage2)"
ok $(case "$run2" in *--network*|*BOMLENS_MATCH*|*match-engine*) echo 1 ;; *) echo 0 ;; esac) "SCANOSS_API_URL set: the scan container has no network, no match variable"
ok $(! grep -qE '^(volume|network) ' "$S/calls.log" && echo 0 || echo 1) "SCANOSS_API_URL set: no volume or network command at all"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
SCANOSS_SCAN_URL=https://team.example scan
ok $([ -n "$(engine_run)" ] && ! grep -q 'team.example' "$S/runs.log" && echo 0 || echo 1) "SCANOSS_SCAN_URL is not an address BomLens uses: the local engine runs"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
SCANOSS_API_KEY=secret-key-1234 scan
ok $(! grep -q 'bomlens-match' "$S/runs.log" && ! grep -q 'secret-key-1234' "$S/runs.log" "$S/calls.log" && echo 0 || echo 1) "a key only: the commercial service as today, no engine, key not on a command line"
ok $(! grep -qE '^(volume|network) ' "$S/calls.log" && echo 0 || echo 1) "a key only: no volume or network command"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
BOMLENS_MATCH_ENGINE=off scan
ok $([ "$RC" = 0 ] && ! grep -q 'bomlens-match' "$S/runs.log" && ! grep -qE '^(volume|network) ' "$S/calls.log" && echo 0 || echo 1) "BOMLENS_MATCH_ENGINE=off: no engine, no volume or network command"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
BOMLENS_MATCH_ENGINE=yes scan
ok $([ "$RC" = 1 ] && grep -q 'BOMLENS_MATCH_ENGINE=yes is not a valid value' "$WORK/err" && [ ! -s "$S/runs.log" ] && echo 0 || echo 1) "BOMLENS_MATCH_ENGINE=yes is an error before any container runs" "rc=$RC"
reset; BOMLENS_MATCH_ENGINE="" scan
ok $([ "$RC" = 0 ] && echo 0 || echo 1) "BOMLENS_MATCH_ENGINE empty counts as automatic"

if [ "$HAVE_BASE" = 1 ]; then
    echo "== the local engine changes nothing in the docker command for the remote, key, off and no-database cases"
    cmp_case() { # <label> <env assignments...>: the scan container's command, before and after
        local label="$1" a; shift
        reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; [ "$label" != "no database" ] || rm -rf "$S/vols"
        ( for a in "$@"; do export "${a%%=*}=${a#*=}"; done; SCRIPT="$BASE/scripts/bomlens.sh" scan ); stage2 | norm > "$WORK/cmd-before"
        reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; [ "$label" != "no database" ] || rm -rf "$S/vols"
        ( for a in "$@"; do export "${a%%=*}=${a#*=}"; done; scan ); stage2 | norm > "$WORK/cmd-after"
        if [ -s "$WORK/cmd-before" ] && cmp -s "$WORK/cmd-before" "$WORK/cmd-after"; then pass "$label: the scan container's docker command is unchanged"
        else fail "$label: the docker command changed" "$(diff "$WORK/cmd-before" "$WORK/cmd-after" | head -c 600)"; fi
    }
    cmp_case "remote address" SCANOSS_API_URL=https://team.example
    cmp_case "key only" SCANOSS_API_KEY=k1
    cmp_case "engine off" BOMLENS_MATCH_ENGINE=off
    cmp_case "no database" NOTHING=1
fi

echo "== no database: today's behaviour and one line on how to install"
reset; scan
ok $([ "$RC" = 0 ] && [ "$(grep -c 'install it with: bomlens.sh --install-match-db' "$WORK/err")" = 1 ] && echo 0 || echo 1) "one install line, the scan goes on" "rc=$RC $(head -c 300 "$WORK/err")"
ok $(case "$(stage2)" in *--network*|*BOMLENS_MATCH*) echo 1 ;; *) echo 0 ;; esac) "the scan container is as before"
ok $([ -z "$(objects)" ] && echo 0 || echo 1) "nothing is left behind" "$(objects)"

echo "== a ready database: engine, network, scan container"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_SCAN_SLEEP=0 scan
run2="$(stage2)"; eng="$(engine_run)"
ok $([ "$RC" = 0 ] && echo 0 || echo 1) "the scan ends 0" "rc=$RC $(head -c 400 "$WORK/err")"
ok $(case "$eng" in *--network-alias\ match-engine*--read-only*--cap-drop\ ALL*) echo 0 ;; *) echo 1 ;; esac) "engine: alias match-engine, read-only root, cap-drop ALL" "$eng"
ok $(case "$eng" in *--publish*|*" -p "*|*--network\ host*) echo 1 ;; *) echo 0 ;; esac) "engine: no published port"
ok $(case "$eng" in *bomlens-match-db-file-2027.01:/var/lib/ldb:ro*) echo 0 ;; *) echo 1 ;; esac) "engine: the database volume is read-only"
ok $(case "$eng" in *" -e "*) echo 1 ;; *) echo 0 ;; esac) "engine: no environment variable at all (so no key)"
ok $(case "$eng" in *--name\ bomlens-match-engine-*--network\ bomlens-match-*) echo 0 ;; *) echo 1 ;; esac) "names bomlens-match-engine-<run id> and bomlens-match-<run id>"
net="$(sed -n 's/.*--network \(bomlens-match-[0-9-]*\).*/\1/p' <<< "$run2" | head -n 1)"
ok $([ -n "$net" ] && case "$eng" in *"--network $net"*) true ;; *) false ;; esac && echo 0 || echo 1) "the scan container joins the engine's network ($net)" "$run2"
ok $(case "$run2" in *--add-host=host.docker.internal:host-gateway*) echo 0 ;; *) echo 1 ;; esac) "the scan container keeps --add-host"
ok $(grep -q -- '--internal' "$S/net-create-flags.log" 2>/dev/null && echo 1 || echo 0) "the network is not --internal"
ok $(case "$run2" in *"-e BOMLENS_MATCH_SOURCE=local"*"SCANOSS_API_URL=http://match-engine:5443/scan/direct"*|*"SCANOSS_API_URL=http://match-engine:5443/scan/direct"*"-e BOMLENS_MATCH_SOURCE=local"*) echo 0 ;; *) echo 1 ;; esac) "the scan container gets BOMLENS_MATCH_SOURCE=local and the engine address" "$run2"
ok $(case "$run2" in *"-e SCANOSS_API_KEY"*) echo 1 ;; *) echo 0 ;; esac) "no -e SCANOSS_API_KEY for the scan container"
ok $([ "$(grep -c 'bomlens-match-engine-' "$S/runs.log")" -ge 1 ] && [ -z "$(objects)" ] && echo 0 || echo 1) "engine and network are gone at the end" "$(objects)"
ok $(grep -q "^rm bomlens-match-engine-" "$S/ctr-rm.log" && echo 0 || echo 1) "the engine was removed by the cleanup"
ok $(grep -q 'local match engine on the file database 2027.01' "$WORK/out" && echo 0 || echo 1) "a line says which database is used"

echo "== the key never reaches a container"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
SCANOSS_API_KEY=secret-key-1234 BOMLENS_MATCH_ENGINE=off scan
ok $(! grep -rq 'secret-key-1234' "$S"/*.log && echo 0 || echo 1) "a key and the engine off: the key is on no command line"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
SCANOSS_API_KEY="" scan
ok $(! grep -q 'SCANOSS_API_KEY' "$S/runs.log" && echo 0 || echo 1) "an empty key with the local engine: the name is not passed either"

echo "== which volumes: full before file, the newest, a matching index"
reset; mkvol bomlens-match-db-file-2027.02 db file 2027.02; mkvol bomlens-match-db-full-2027.01 db full 2027.01; mkvol bomlens-match-db-full-2026.12 db full 2026.12
mkvol bomlens-match-index-2027.01 index file 2027.01
scan; eng="$(engine_run)"; run2="$(stage2)"
ok $(case "$eng" in *bomlens-match-db-full-2027.01:/var/lib/ldb:ro*) echo 0 ;; *) echo 1 ;; esac) "the full edition, newest version, is chosen over a newer file edition" "$eng"
ok $(case "$eng" in *bomlens-match-index-2027.01:/match-index:ro*) echo 0 ;; *) echo 1 ;; esac) "the engine holds the index volume of the same version" "$eng"
ok $(case "$run2" in *bomlens-match-index-2027.01:/vendored-in/match-index:ro*SCANOSS_VERSION_INDEX=/vendored-in/match-index/versions.sqlite3*) echo 0 ;; *) echo 1 ;; esac) "the scan container mounts the index and points SCANOSS_VERSION_INDEX at it" "$run2"
reset; mkvol bomlens-match-db-file-2027.02 db file 2027.02; mkvol bomlens-match-index-2027.01 index file 2027.01
scan
ok $(case "$(stage2)" in *match-index*) echo 1 ;; *) echo 0 ;; esac) "an index of another version is not mounted"
ok $(grep -q 'installed line index is version 2027.01, not 2027.02' "$WORK/err" && echo 0 || echo 1) "and the user is told"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; mkvol bomlens-match-index-2027.01 index file 2027.01
echo x > "$WORK/my-index.sqlite3"; SCANOSS_VERSION_INDEX="$WORK/my-index.sqlite3" scan
ok $(case "$(stage2)" in *bomlens-match-index*) echo 1 ;; *) echo 0 ;; esac) "SCANOSS_VERSION_INDEX from the user: the installed index is not used"
ok $(case "$(stage2)" in *"$WORK/my-index.sqlite3:/vendored-in/versions.sqlite3:ro"*) echo 0 ;; *) echo 1 ;; esac) "the user's file is mounted as before"
ok $(grep -q 'Using the line index given in SCANOSS_VERSION_INDEX' "$WORK/err" && echo 0 || echo 1) "and the user is told"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
scan
ok $(grep -q 'No line index is installed' "$WORK/err" && echo 0 || echo 1) "no index installed: a line says versions are the engine's"
echo "== the file edition has no partial matches"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
SCANOSS_SNIPPETS=true scan
ok $(grep -q 'no partial-match data' "$WORK/err" && case "$(stage2)" in *"-e SCANOSS_SNIPPETS= "*) true ;; *) false ;; esac && echo 0 || echo 1) "SCANOSS_SNIPPETS=true with the file edition: said, and whole files only" "$(stage2 | grep -o 'SCANOSS_SNIPPETS=[^ ]*')"
reset; mkvol bomlens-match-db-full-2027.01 db full 2027.01
SCANOSS_SNIPPETS=true scan
ok $(case "$(stage2)" in *"-e SCANOSS_SNIPPETS=true"*) echo 0 ;; *) echo 1 ;; esac) "the full edition keeps SCANOSS_SNIPPETS=true"

echo "== a volume that vanished between the choice and the start"
reset; mkvol bomlens-match-db-full-2027.02 db full 2027.02; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_VANISH=bomlens-match-db-full-2027.02 scan
ok $([ "$RC" = 0 ] && grep -q 'rm bomlens-match-db-full-2027.02' "$S/volume-rm.log" && echo 0 || echo 1) "the empty volume Docker made is removed" "rc=$RC"
ok $(grep -c 'rm ' "$S/volume-rm.log" | grep -qx 1 && echo 0 || echo 1) "and nothing else is removed" "$(cat "$S/volume-rm.log" 2>/dev/null)"
ok $(grep -q 'match engine on the file database 2027.01' "$WORK/out" && echo 0 || echo 1) "the next choice is used" "$(cat "$WORK/out" | head -c 300)"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_VANISH=bomlens-match-db-file-2027.01 scan
ok $([ "$RC" = 0 ] && case "$(stage2)" in *BOMLENS_MATCH_UNAVAILABLE=1*) true ;; *) false ;; esac && echo 0 || echo 1) "nothing left to choose: the scan goes on and records that it was not done" "rc=$RC $(head -c 300 "$WORK/err")"
ok $(case "$(stage2)" in *--network*) echo 1 ;; *) echo 0 ;; esac) "and the scan container gets no network"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; mkvol bomlens-match-index-2027.01 index index 2027.01
STUB_VANISH="bomlens-match-db-file-2027.01 bomlens-match-index-2027.01" scan
ok $([ "$RC" = 0 ] && [ ! -d "$S/vols/bomlens-match-db-file-2027.01" ] && [ ! -d "$S/vols/bomlens-match-index-2027.01" ] && echo 0 || echo 1) "database and index both gone: neither empty copy stays to stop a later install" "$(ls "$S/vols")"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; mkvol bomlens-match-index-2027.01 index index 2027.01
STUB_VANISH=bomlens-match-index-2027.01 scan
ok $([ "$RC" = 0 ] && grep -q 'line index was removed' "$WORK/err" && [ ! -d "$S/vols/bomlens-match-index-2027.01" ] && [ -d "$S/vols/bomlens-match-db-file-2027.01" ] && echo 0 || echo 1) "only the index gone: the scan goes on without it, and its empty copy is removed" "$(ls "$S/vols")"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01 nolabels
scan
ok $(grep -q 'install it with' "$WORK/err" && echo 0 || echo 1) "a volume without labels is not a database (it is never removed)"
ok $([ ! -e "$S/volume-rm.log" ] && echo 0 || echo 1) "and nothing was removed"

reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_VANISH_READ=bomlens-match-db-file-2027.01 scan
ok $([ "$RC" = 0 ] && [ -z "$(ls "$S/vols")" ] && grep -q 'install it with' "$WORK/err" && echo 0 || echo 1) "gone between the listing and the read: its empty copy is removed" "$(ls "$S/vols")"

echo "== with a database installed, no failure sends the fingerprints to the public service"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
SBOM_PULL=always STUB_PULLS_OK=1 scan
ok $([ "$RC" = 0 ] && case "$(stage2)" in *SCANOSS_API_URL=http://match-engine*) true ;; *) false ;; esac && echo 0 || echo 1) "a second pull of an image that fails" "rc=$RC $(stage2 | grep -o 'SCANOSS_API_URL=[^ ]*')"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_STATE_FAIL=1 scan
ok $(case "$(stage2)" in *SCANOSS_API_URL=http://match-engine*) echo 0 ;; *) echo 1 ;; esac) "a database that cannot be read"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
BOMLENS_MATCH_READY_SECS=08 scan
ok $([ "$RC" = 0 ] && [ -n "$(engine_run)" ] && echo 0 || echo 1) "a time limit with a leading zero" "rc=$RC $(head -c 300 "$WORK/err")"

reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_INFO_FAIL_AFTER_STAGE1=1 scan
ok $(grep -q 'Cannot reach the Docker engine' "$WORK/err" && case "$(stage2)" in *SCANOSS_API_URL=http://match-engine*BOMLENS_MATCH_UNAVAILABLE=1*) true ;; *) false ;; esac && echo 0 || echo 1) "Docker that stops answering for a moment" "rc=$RC $(head -c 300 "$WORK/err")"

echo "== the scan that starts again with a build"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
SRC_C="$SRC"; SRC="$WORK/src3"; mkdir -p "$SRC"; cp "$SRC_C/a.c" "$SRC/"
echo '{"name":"p","version":"1.0.0"}' > "$SRC/package.json"
echo '{"name":"p","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"}}}' > "$SRC/package-lock.json"
mkdir -p "$WORK/t"; export SCANOSS_API_URL=""; TMPDIR="$WORK/t" STUB_STAGE2_FAIL_ONCE=1 scan; unset SCANOSS_API_URL; SRC="$SRC_C"
ok $(grep -q 'scanning again with a build' "$WORK/out" "$WORK/err" && echo 0 || echo 1) "the scan started again" "rc=$RC $(tail -c 400 "$WORK/err")"
ok $([ "$(grep -c -- '--name bomlens-match-engine-' "$S/runs.log")" = 2 ] && echo 0 || echo 1) "the second scan starts its own engine" "$(grep -c -- '--name bomlens-match-engine-' "$S/runs.log")"
ok $([ -z "$(objects)" ] && [ -z "$(ls "$WORK/t" | grep bomlens-match)" ] && echo 0 || echo 1) "nothing of the first engine stays" "$(objects) $(ls "$WORK/t")"

echo "== the network takes over the packet size set for Docker's bridge"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_MTU=1400 scan
ok $(grep -q 'network create -o com.docker.network.driver.mtu=1400' "$S/calls.log" && echo 0 || echo 1) "mtu 1400 is passed on"
ok $(! grep -qx -- '--internal' "$S/net-create-flags.log" 2>/dev/null && echo 0 || echo 1) "the command line's network is an ordinary one (the scanner may need a way out)"

echo "== an engine that does not get ready never fails the scan"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_ASK_FAIL=1 BOMLENS_MATCH_READY_SECS=5 scan
ok $([ "$RC" = 0 ] && case "$(stage2)" in *BOMLENS_MATCH_UNAVAILABLE=1*) true ;; *) false ;; esac && echo 0 || echo 1) "no answer: rc 0, recorded as not available" "rc=$RC"
ok $(grep -q 'local match engine is not available' "$WORK/err" && echo 0 || echo 1) "and a warning says so"
ok $([ -z "$(objects)" ] && echo 0 || echo 1) "engine and network are removed" "$(objects)"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_ENGINE_FAIL=1 scan
ok $([ "$RC" = 0 ] && case "$(stage2)" in *BOMLENS_MATCH_UNAVAILABLE=1*) true ;; *) false ;; esac && echo 0 || echo 1) "an engine that stops at once: rc 0, recorded as not available" "rc=$RC"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_NET_FAIL=1 scan
ok $([ "$RC" = 0 ] && case "$(stage2)" in *BOMLENS_MATCH_UNAVAILABLE=1*) true ;; *) false ;; esac && echo 0 || echo 1) "a network that cannot be made: rc 0, recorded as not available"

echo "== a database that cannot be read is an error, never 'not installed'"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_STATE_FAIL=1 scan
ok $(grep -q 'Could not read the installed volume' "$WORK/err" && ! grep -q 'install it with' "$WORK/err" && echo 0 || echo 1) "the message names the volume, not 'not installed'" "$(head -c 300 "$WORK/err")"
ok $([ "$RC" = 0 ] && [ ! -e "$S/volume-rm.log" ] && [ -d "$S/vols/bomlens-match-db-file-2027.01" ] && case "$(stage2)" in *BOMLENS_MATCH_UNAVAILABLE=1*) true ;; *) false ;; esac && echo 0 || echo 1) "nothing is deleted, the scan records that identification was not done"

echo "== runtimes without the local engine, and the image"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_ROOTLESS=1 scan
ok $(grep -q 'does not support rootless Docker' "$WORK/err" && ! grep -q 'bomlens-match' "$S/runs.log" && echo 0 || echo 1) "rootless Docker: no engine, with the reason"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_VERSION="podman version 5.0.0" scan
ok $(grep -q 'does not support Podman' "$WORK/err" && ! grep -q 'bomlens-match' "$S/runs.log" && echo 0 || echo 1) "Podman: no engine, with the reason"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
STUB_NO_IMAGE=engine SBOM_PULL=never scan
ok $([ "$RC" = 0 ] && case "$(stage2)" in *BOMLENS_MATCH_UNAVAILABLE=1*) true ;; *) false ;; esac && [ ! -e "$S/pulls.log" ] && echo 0 || echo 1) "SBOM_PULL=never and no engine image: rc 0, not available, nothing pulled" "rc=$RC"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
( cd "$SRC" && STUB_NO_IMAGE=engine PATH="$BIN:$PATH" SBOM_PULL=missing HOME="$WORK/home" SBOM_SCANNER_IMAGE=scanner:t BOMLENS_MATCH_ENGINE_IMAGE=engine:t \
    bash "$CLI" --project p --version 1 --target . --generate-only --identify-vendored -o "$WORK/om" >"$WORK/out" 2>"$WORK/err" ); RC=$?
ok $([ "$RC" = 0 ] && grep -q 'pull engine:t' "$S/pulls.log" && echo 0 || echo 1) "an engine image that is missing is pulled (SBOM_PULL=missing)"

echo "== two scans at once, and a scan that is killed"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
( export STUB_SCAN_SLEEP=10; cd "$SRC" && PATH="$BIN:$PATH" SBOM_PULL="${SBOM_PULL:-never}" HOME="$WORK/home" SBOM_SCANNER_IMAGE=scanner:t BOMLENS_MATCH_ENGINE_IMAGE=engine:t \
    bash "$CLI" --project a --version 1 --target . --generate-only --identify-vendored -o "$WORK/oa" >"$WORK/outa" 2>&1 ) &
PA=$!
( export STUB_SCAN_SLEEP=10; cd "$SRC2" && PATH="$BIN:$PATH" SBOM_PULL="${SBOM_PULL:-never}" HOME="$WORK/home" SBOM_SCANNER_IMAGE=scanner:t BOMLENS_MATCH_ENGINE_IMAGE=engine:t \
    bash "$CLI" --project b --version 1 --target . --generate-only --identify-vendored -o "$WORK/ob" >"$WORK/outb" 2>&1 ) &
PB=$!
for _ in $(seq 100); do [ "$(ls "$S/net" 2>/dev/null | wc -l)" -ge 2 ] && break; sleep 0.2; done
ok $([ "$(ls "$S/net" 2>/dev/null | wc -l)" -ge 2 ] && [ "$(ls "$S/ctr" | grep -c '^bomlens-match-engine-')" -ge 2 ] && echo 0 || echo 1) "each scan has its own network and engine" "$(ls "$S/net" "$S/ctr")"
wait "$PA"; RA=$?; wait "$PB"; RB=$?
ok $([ "$RA" = 0 ] && [ "$RB" = 0 ] && [ -z "$(objects)" ] && echo 0 || echo 1) "both end 0 and leave nothing" "$RA $RB $(objects)"

echo "== a killed scan leaves its engine, a later run removes it, and not a running scan's"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
( cd "$SRC" && STUB_SCAN_SLEEP=30 PATH="$BIN:$PATH" SBOM_PULL="${SBOM_PULL:-never}" HOME="$WORK/home" SBOM_SCANNER_IMAGE=scanner:t BOMLENS_MATCH_ENGINE_IMAGE=engine:t \
    exec python3 "$SPAWN" bash "$CLI" --project k --version 1 --target . --generate-only --identify-vendored -o "$WORK/ok" >"$WORK/outk" 2>&1 ) &
KP=$!
for _ in $(seq 100); do [ -f "$S/scan-name" ] && break; sleep 0.2; done
KILLED_ENGINE="$(ls "$S/ctr" | grep '^bomlens-match-engine-' | head -n 1)"
kill -9 -- -"$KP" 2>/dev/null; wait "$KP" 2>/dev/null
ok $([ -n "$KILLED_ENGINE" ] && [ -f "$S/ctr/$KILLED_ENGINE" ] && [ "$(ls "$S/net" | wc -l)" = 1 ] && echo 0 || echo 1) "after kill -9 the engine and network are still there" "$(ls "$S/ctr" "$S/net")"
# the next scan removes the leftovers of the killed one, and a scan that is still running is left alone
( cd "$SRC2" && STUB_SCAN_MARK=r-started STUB_SCAN_SLEEP=14 PATH="$BIN:$PATH" SBOM_PULL="${SBOM_PULL:-never}" HOME="$WORK/home" SBOM_SCANNER_IMAGE=scanner:t BOMLENS_MATCH_ENGINE_IMAGE=engine:t \
    bash "$CLI" --project r --version 1 --target . --generate-only --identify-vendored -o "$WORK/orr" >"$WORK/outr" 2>&1 ) &
PR=$!
for _ in $(seq 150); do [ -f "$S/r-started" ] && break; sleep 0.2; done
ok $([ -f "$S/r-started" ] && [ ! -f "$S/ctr/$KILLED_ENGINE" ] && echo 0 || echo 1) "a later run removes the engine of the killed scan" "$(ls "$S/ctr" "$S/net")"
scan
ok $([ "$RC" = 0 ] && [ "$(ls "$S/ctr" | grep -c '^bomlens-match-engine-')" = 1 ] && [ "$(ls "$S/net" | wc -l)" = 1 ] && echo 0 || echo 1) "a scan that starts while another runs leaves the running scan's engine and network" "$(ls "$S/ctr" "$S/net")"
wait "$PR"
ok $([ -z "$(objects)" ] && echo 0 || echo 1) "the scans leave nothing" "$(objects)"

echo "== Ctrl-C and TERM remove the engine, and --remove-match-db reports a volume in use"
for sig in INT TERM; do
    reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01
    ( cd "$SRC" && STUB_SCAN_SLEEP=30 PATH="$BIN:$PATH" SBOM_PULL="${SBOM_PULL:-never}" HOME="$WORK/home" SBOM_SCANNER_IMAGE=scanner:t BOMLENS_MATCH_ENGINE_IMAGE=engine:t \
        exec python3 "$SPAWN" bash "$CLI" --project s --version 1 --target . --generate-only --identify-vendored -o "$WORK/os$sig" >"$WORK/outs" 2>&1 ) &
    KP=$!
    for _ in $(seq 100); do [ -f "$S/scan-name" ] && break; sleep 0.2; done
    if [ "$sig" = INT ]; then
        # the stub's lock container can be slow to start under load: one more try
        for _try in 1 2 3; do
            ( cd "$SRC" && PATH="$BIN:$PATH" SBOM_PULL="${SBOM_PULL:-never}" HOME="$WORK/home" SBOM_SCANNER_IMAGE=scanner:t bash "$CLI" --remove-match-db >"$WORK/rm.out" 2>"$WORK/rm.err" )
            grep -q 'Another --install-match-db' "$WORK/rm.err" || break
            sleep 1
        done
        ok $(grep -qi 'in use' "$WORK/rm.err" "$WORK/rm.out" && [ -d "$S/vols/bomlens-match-db-file-2027.01" ] && echo 0 || echo 1) "--remove-match-db reports the volume in use while a scan runs" "$(cat "$WORK/rm.out" "$WORK/rm.err" | head -c 300)"
    fi
    kill -"$sig" -- -"$KP" 2>/dev/null
    for _ in $(seq 50); do [ -z "$(objects)" ] && break; sleep 0.2; done
    ok $([ -z "$(objects)" ] && echo 0 || echo 1) "$sig: the engine and the network are removed" "$(objects)"
    kill -9 -- -"$KP" 2>/dev/null; wait "$KP" 2>/dev/null
done

echo "== identify-vendored.sh with the local engine"
# A client that records its environment and the address it was given.
FAKEPY="$WORK/fakepy"; mkdir -p "$FAKEPY/bin" "$FAKEPY/lib"
cat > "$FAKEPY/bin/scanoss-py" <<'E'
#!/bin/sh
exit 0
E
chmod +x "$FAKEPY/bin/scanoss-py"
# SCANOSS_PYTHON is /usr/local/bin/python3 in the image; the script is run here with a copy that points at a fake.
sed "s#^SCANOSS_PYTHON=.*#SCANOSS_PYTHON=$FAKEPY/python3#" "$ROOT_DIR/docker/lib/identify-vendored.sh" > "$FAKEPY/lib/identify-vendored.sh"
for f in cdx-version.sh result-folders.sh scanoss_client.py; do cp "$ROOT_DIR/docker/lib/$f" "$FAKEPY/lib/"; done
cat > "$FAKEPY/python3" <<'E'
#!/bin/sh
# records what the client sees, then fails like an unreachable engine
case "$*" in *" public "*) echo no; exit 0 ;; *" host "*) echo host.example; exit 0 ;; esac
{ echo "KEY=[${SCANOSS_API_KEY:-}]"; echo "SCAN_URL=[${SCANOSS_SCAN_URL:-}]"; echo "NO_PROXY=[${NO_PROXY:-}]"; echo "no_proxy=[${no_proxy:-}]"; echo "ARGS=$*"; } > "$FAKE_SEEN"
exit 1
E
chmod +x "$FAKEPY/python3"
export FAKE_SEEN="$WORK/seen"
run_iv() { ( cd "$WORK" && env "$@" PATH="$FAKEPY/bin:$PATH" bash "$FAKEPY/lib/identify-vendored.sh" "$SRC" "$WORK/iv.json" 1.0 >"$WORK/iv.out" 2>&1 ); }
rm -f "$FAKE_SEEN"
run_iv BOMLENS_MATCH_SOURCE=local SCANOSS_API_KEY=secret-key-1234 SCANOSS_SCAN_URL=https://x.example SCANOSS_API_URL=http://match-engine:5443/scan/direct NO_PROXY=a.example no_proxy=b.example
ok $(grep -qx 'KEY=\[\]' "$FAKE_SEEN" && grep -qx 'SCAN_URL=\[\]' "$FAKE_SEEN" && ! grep -q 'secret-key-1234' "$FAKE_SEEN" "$WORK/iv.out" && echo 0 || echo 1) "local: the key variables are empty before the client runs, and the key is not printed" "$(cat "$FAKE_SEEN" 2>&1)"
ok $(grep -qx 'NO_PROXY=\[a.example,match-engine\]' "$FAKE_SEEN" && grep -qx 'no_proxy=\[b.example,match-engine\]' "$FAKE_SEEN" && echo 0 || echo 1) "local: match-engine is added to NO_PROXY and no_proxy, each keeping its own list" "$(grep -i proxy "$FAKE_SEEN")"
rm -f "$FAKE_SEEN"
run_iv BOMLENS_MATCH_SOURCE=local NO_PROXY=a.example SCANOSS_API_URL=http://match-engine:5443/scan/direct
ok $(grep -qx 'NO_PROXY=\[a.example,match-engine\]' "$FAKE_SEEN" && grep -qx 'no_proxy=\[a.example,match-engine\]' "$FAKE_SEEN" && echo 0 || echo 1) "local: one variable set, the other takes its list" "$(grep -i proxy "$FAKE_SEEN")"
rm -f "$FAKE_SEEN"
run_iv BOMLENS_MATCH_SOURCE=local SCANOSS_API_URL=http://bomlens-match-engine-1-2-3:5443/scan/direct
ok $(grep -qx 'NO_PROXY=\[bomlens-match-engine-1-2-3\]' "$FAKE_SEEN" && grep -qx 'no_proxy=\[bomlens-match-engine-1-2-3\]' "$FAKE_SEEN" && echo 0 || echo 1) "local: the engine's own host name (the web UI's) is the one kept out of the proxy" "$(grep -i proxy "$FAKE_SEEN")"
rm -f "$FAKE_SEEN"
run_iv BOMLENS_MATCH_SOURCE=local SCANOSS_API_URL=http://match-engine:5443/scan/direct
ok $(grep -qx 'NO_PROXY=\[match-engine\]' "$FAKE_SEEN" && grep -qx 'no_proxy=\[match-engine\]' "$FAKE_SEEN" && echo 0 || echo 1) "local: neither set, both become match-engine" "$(grep -i proxy "$FAKE_SEEN")"
ok $(jq -e '.metadata.properties[] | select(.name=="bomlens:scanoss:status" and .value=="unavailable")' "$WORK/iv.json" >/dev/null 2>&1 && echo 0 || echo 1) "a failing local engine is recorded as unavailable, not as an empty result"
rm -f "$FAKE_SEEN"
run_iv SCANOSS_API_KEY=remote-key-5678 SCANOSS_API_URL=https://team.example
ok $(grep -qx 'KEY=\[remote-key-5678\]' "$FAKE_SEEN" && grep -qx 'NO_PROXY=\[\]' "$FAKE_SEEN" && echo 0 || echo 1) "remote: the key still reaches the client, NO_PROXY is untouched" "$(cat "$FAKE_SEEN" 2>&1)"
rm -f "$FAKE_SEEN"
run_iv BOMLENS_MATCH_SOURCE=local BOMLENS_MATCH_UNAVAILABLE=1 SCANOSS_API_KEY=secret-key-1234
ok $([ ! -e "$FAKE_SEEN" ] && jq -e '.metadata.properties[] | select(.name=="bomlens:scanoss:status" and .value=="unavailable")' "$WORK/iv.json" >/dev/null 2>&1 && grep -q 'was not available; vendored identification was not done' "$WORK/iv.out" && echo 0 || echo 1) "an engine that was not available: the client is not run, the result says unavailable" "$(cat "$WORK/iv.out" | head -c 300)"


echo "== the web UI's helper (match-engine-hold.sh)"
HOLD="$ROOT_DIR/docker/lib/match-engine-hold.sh"
# A UI container the stub knows: alive while its sleep runs.
ui_up() { # <name>
    mkdir -p "$S/ctr"; sleep 600 >/dev/null 2>&1 & UIPID=$!; disown "$UIPID" 2>/dev/null; SLEEPERS="${SLEEPERS:-} $UIPID"
    printf 'pid=%s\nstate=running\n' "$UIPID" > "$S/ctr/$1"; eval "UIPID_$1=$UIPID"
}
ui_down() { local v="UIPID_$1"; kill -9 "${!v}" 2>/dev/null; sleep 0.2; sed -i "/^$1\$/d" "$S"/netmem/* 2>/dev/null; true; }   # Docker drops the endpoints of a stopped container
# hold_start <n> <env assignments...> -- <helper arguments>: the helper in its own session, its input a pipe kept open on fd 8+n.
hold_start() {
    local n="$1"; shift; local envs=()
    while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
    rm -f "$WORK/h$n.in" "$WORK/h$n.out" "$WORK/h$n.err"; mkfifo "$WORK/h$n.in"
    ( exec 11>&- 12>&- 13>&- 14>&-   # another helper's input is not this one's to hold open
      env PATH="$BIN:$PATH" SBOM_PULL=never HOME="$WORK/home" BOMLENS_MATCH_ENGINE_IMAGE=engine:t "${envs[@]}" \
        python3 "$SPAWN" bash "$HOLD" run "$@" < "$WORK/h$n.in" > "$WORK/h$n.out" 2> "$WORK/h$n.err" & echo $! > "$WORK/h$n.pid" )
    eval "exec $((10 + n))>\"$WORK/h$n.in\""
    for _ in $(seq 150); do [ -s "$WORK/h$n.out" ] && break; sleep 0.2; done
}
hold_close() { eval "exec $((10 + $1))>&-"; }
hold_wait_gone() { local _; for _ in $(seq 60); do [ -z "$(objects | grep -v '^ui')" ] && return 0; sleep 0.2; done; return 1; }
jf() { jq -r "$2" "$WORK/h$1.out" 2>/dev/null; }
objs_no_ui() { objects | grep -v '^UI'; }

reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_start 1 -- --image scanner:t --ui-id UI1 --join UI1
eng="$(jf 1 .engine)"; net="$(jf 1 .network)"
ok $([ "$(jf 1 .state)" = local ] && [ "$(jf 1 .edition)" = file ] && [ "$(jf 1 .version)" = 2027.01 ] && echo 0 || echo 1) "run: one JSON line with state local, edition and version" "$(cat "$WORK/h1.out" "$WORK/h1.err" | head -c 400)"
ok $([ "$(wc -l < "$WORK/h1.out")" = 1 ] && echo 0 || echo 1) "run: exactly one line on standard output"
ok $([ "$(jf 1 .address)" = "http://$eng:5443/scan/direct" ] && case "$eng" in bomlens-match-engine-*) true ;; *) false ;; esac && echo 0 || echo 1) "the address is the engine's own unique name, not the alias" "$(jf 1 .address)"
ok $(grep -q "^connect $net UI1$" "$S/netmem.log" && echo 0 || echo 1) "the UI container joined the scan's network" "$(cat "$S/netmem.log" 2>&1)"
ok $(grep -qx 'label.com.sktelecom.bomlens.match.ui=UI1' "$S/ctr/$eng" "$S/net/$net" && echo 0 || echo 1) "the engine and the network carry the UI container's id"
ok $(grep -qx -- '--internal' "$S/net-create-flags.log" && echo 0 || echo 1) "the network the UI container joins is internal: Docker would otherwise move the published ports to it and cut the page's open connections"
ok $(! grep -q 'match-db-steps.sh:ro' "$S/runs.log" && echo 0 || echo 1) "the steps run from the scanner image, no host path is mounted"
ok $(grep -q -- 'scanner:t /usr/local/lib/sbom/match-db-steps.sh state' "$S/runs.log" && echo 0 || echo 1) "the steps script is the image's own copy"
ok $(! grep -q 'SCANOSS_API_KEY\|secret' "$WORK/h1.out" && echo 0 || echo 1) "no key in the output"
hold_close 1; hold_wait_gone
ok $([ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "end of input: the engine and the network are removed" "$(objs_no_ui)"
ok $(awk '/^disconnect /{d=NR} /^net-rm /{r=NR} END{exit !(d && r && d < r)}' "$S/netmem.log" && echo 0 || echo 1) "the UI container left the network before it was removed" "$(cat "$S/netmem.log")"
ok $(! kill -0 "$(cat "$WORK/h1.pid")" 2>/dev/null && echo 0 || echo 1) "the helper itself has ended"

echo "== two UI scans at once"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_start 1 -- --image scanner:t --ui-id UI1 --join UI1
sleep 1.1
hold_start 2 -- --image scanner:t --ui-id UI1 --join UI1
ok $([ "$(jf 1 .state)" = local ] && [ "$(jf 2 .state)" = local ] && [ "$(jf 1 .engine)" != "$(jf 2 .engine)" ] && [ "$(jf 1 .address)" != "$(jf 2 .address)" ] && echo 0 || echo 1) "two engines with different names and addresses" "$(cat "$WORK/h1.out" "$WORK/h2.out" | head -c 500)"
ok $([ "$(grep -c '^connect ' "$S/netmem.log")" = 2 ] && echo 0 || echo 1) "the UI container joined both networks"
hold_close 1; sleep 2
ok $([ -f "$S/ctr/$(jf 2 .engine)" ] && [ ! -f "$S/ctr/$(jf 1 .engine)" ] && [ -f "$S/net/$(jf 2 .network)" ] && echo 0 || echo 1) "ending one scan leaves the other one's engine and network" "$(objs_no_ui)"
hold_close 2; hold_wait_gone
ok $([ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "then the second is removed too" "$(objs_no_ui)"

echo "== cancel and signals end the hold"
for sig in TERM INT HUP; do
    reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
    hold_start 1 -- --image scanner:t --ui-id UI1 --join UI1
    kill -"$sig" "$(cat "$WORK/h1.pid")" 2>/dev/null; hold_wait_gone
    ok $([ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "$sig: the engine and the network are removed" "$(objs_no_ui)"
    hold_close 1
done

echo "== the server is killed: the pipe closes and the helper cleans up"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_start 1 -- --image scanner:t --ui-id UI1 --join UI1
hold_close 1   # the same thing a dead server does
hold_wait_gone
ok $([ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "no input left: cleaned up" "$(objs_no_ui)"

echo "== a sibling scan: no join, the network is for --network"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_start 1 -- --image scanner:t --ui-id UI1
ok $([ "$(jf 1 .state)" = local ] && [ ! -s "$S/netmem.log" ] && echo 0 || echo 1) "without --join nothing is connected" "$(cat "$S/netmem.log" 2>&1)"
hold_close 1; hold_wait_gone

echo "== other outcomes"
reset; ui_up UI1
hold_start 1 -- --image scanner:t --ui-id UI1 --join UI1
ok $([ "$(jf 1 .state)" = none ] && jf 1 '.messages[]' | grep -q 'install it with' && [ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "no database: state none, how to install, nothing left" "$(cat "$WORK/h1.out" | head -c 300)"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_start 1 STUB_ENGINE_FAIL=1 -- --image scanner:t --ui-id UI1 --join UI1
ok $([ "$(jf 1 .state)" = unavailable ] && [ -n "$(jf 1 .address)" ] && [ -n "$(jf 1 .why)" ] && [ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "engine does not start: unavailable with an address and a reason, nothing left" "$(cat "$WORK/h1.out" | head -c 300)"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_start 1 STUB_CONNECT_FAIL=1 -- --image scanner:t --ui-id UI1 --join UI1
ok $([ "$(jf 1 .state)" = unavailable ] && jf 1 .why | grep -q 'could not join' && [ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "the UI container cannot join: unavailable, nothing left" "$(cat "$WORK/h1.out" | head -c 300)"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_start 1 BOMLENS_MATCH_ENGINE=off -- --image scanner:t --ui-id UI1 --join UI1
ok $([ "$(jf 1 .state)" = off ] && [ ! -e "$S/calls.log" ] && echo 0 || echo 1) "off: state off and Docker is not called" "$(cat "$WORK/h1.out" | head -c 200)"
hold_start 1 BOMLENS_MATCH_ENGINE=yes -- --image scanner:t --ui-id UI1 --join UI1
ok $([ "$(jf 1 .state)" = invalid ] && jf 1 .why | grep -q 'not a valid value' && echo 0 || echo 1) "a bad value: state invalid with the reason" "$(cat "$WORK/h1.out" | head -c 200)"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_start 1 STUB_ROOTLESS=1 -- --image scanner:t --ui-id UI1 --join UI1
ok $([ "$(jf 1 .state)" = unsupported ] && [ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "rootless Docker: unsupported" "$(cat "$WORK/h1.out" | head -c 200)"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_start 1 STUB_INFO_FAIL=1 -- --image scanner:t --ui-id UI1 --join UI1
ok $([ "$(jf 1 .state)" = unavailable ] && jf 1 .why | grep -q 'Cannot reach the Docker engine' && [ -n "$(jf 1 .address)" ] && [ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "Docker not answering: unavailable with the reason, an address, nothing left" "$(head -c 400 "$WORK/h1.out")"

echo "== the file edition drops partial matches, the index needs the same version"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_start 1 -- --image scanner:t --ui-id UI1 --snippets true
ok $([ "$(jf 1 .dropSnippets)" = true ] && jf 1 '.messages[]' | grep -q 'SCANOSS_SNIPPETS does not apply' && echo 0 || echo 1) "file edition with partial matches asked: dropped, with a message" "$(cat "$WORK/h1.out" | head -c 400)"
hold_close 1; hold_wait_gone
reset; mkvol bomlens-match-db-full-2027.01 db full 2027.01; ui_up UI1
hold_start 1 -- --image scanner:t --ui-id UI1 --snippets true
ok $([ "$(jf 1 .dropSnippets)" = false ] && echo 0 || echo 1) "full edition keeps partial matches"
hold_close 1; hold_wait_gone
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; mkvol bomlens-match-index-2027.01 index file 2027.01; ui_up UI1
hold_start 1 -- --image scanner:t --ui-id UI1
ok $([ "$(jf 1 .indexVolume)" = bomlens-match-index-2027.01 ] && echo 0 || echo 1) "an index of the same version is reported"
hold_close 1; hold_wait_gone
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; mkvol bomlens-match-index-2026.12 index file 2026.12; ui_up UI1
hold_start 1 -- --image scanner:t --ui-id UI1
ok $([ -z "$(jf 1 .indexVolume)" ] && jf 1 '.messages[]' | grep -q 'not used' && echo 0 || echo 1) "an index of another version is not reported"
hold_close 1; hold_wait_gone

echo "== lookup starts no container"
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; mkvol bomlens-match-index-2027.01 index file 2027.01
out="$(PATH="$BIN:$PATH" bash "$HOLD" lookup --image scanner:t)"
ok $([ "$(jq -r .state <<< "$out")" = local ] && [ "$(jq -r .edition <<< "$out")" = file ] && [ ! -s "$S/runs.log" ] && echo 0 || echo 1) "lookup: the installed edition from the labels, no docker run" "$out"
reset; out="$(PATH="$BIN:$PATH" bash "$HOLD" lookup --image scanner:t)"
ok $([ "$(jq -r .state <<< "$out")" = none ] && echo 0 || echo 1) "lookup: nothing installed" "$out"

echo "== a killed UI container leaves an engine; a later UI and the command line remove it"
leftover() { # <ui name> : a helper killed with its container
    reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up "$1"
    hold_start 1 -- --image scanner:t --ui-id "$1" --join "$1"
    kill -9 -- "-$(cat "$WORK/h1.pid")" 2>/dev/null; hold_close 1
    LEFT_ENG="$(jf 1 .engine)"; LEFT_NET="$(jf 1 .network)"
    # the stub's engine is a file only: give it the pid of something alive, as a running engine has
    sleep 600 >/dev/null 2>&1 & EP=$!; disown "$EP" 2>/dev/null; SLEEPERS="${SLEEPERS:-} $EP"
    sed -i "s/^pid=.*/pid=$EP/" "$S/ctr/$LEFT_ENG"
}
leftover UI1
ok $([ -f "$S/ctr/$LEFT_ENG" ] && [ -f "$S/net/$LEFT_NET" ] && echo 0 || echo 1) "setup: the killed helper left an engine and a network"
ui_up UI2
PATH="$BIN:$PATH" bash "$HOLD" sweep --image scanner:t --ui-id UI2
ok $([ -f "$S/ctr/$LEFT_ENG" ] && [ -f "$S/net/$LEFT_NET" ] && echo 0 || echo 1) "a sweep while the UI container runs removes nothing"
ui_down UI1
PATH="$BIN:$PATH" bash "$HOLD" sweep --image scanner:t --ui-id UI2
ok $([ ! -f "$S/ctr/$LEFT_ENG" ] && [ ! -f "$S/net/$LEFT_NET" ] && [ -f "$S/ctr/UI2" ] && echo 0 || echo 1) "a later UI's sweep removes the engine of a stopped UI container, not the new UI container" "$(objects)"
kill "$EP" 2>/dev/null
leftover UI1
scan   # a command line scan with no database sweeps too
ok $([ -f "$S/ctr/$LEFT_ENG" ] && echo 0 || echo 1) "the command line does not remove it while the UI container runs"
ui_down UI1
scan
ok $([ ! -f "$S/ctr/$LEFT_ENG" ] && [ ! -f "$S/net/$LEFT_NET" ] && echo 0 || echo 1) "the command line removes it once the UI container is gone" "$(objects)"
kill "$EP" 2>/dev/null
leftover UI1
rm -f "$S/ctr/UI1"; sed -i "/^UI1\$/d" "$S"/netmem/* 2>/dev/null    # the container was removed altogether
PATH="$BIN:$PATH" bash "$HOLD" sweep --image scanner:t --ui-id UI2
ok $([ ! -f "$S/ctr/$LEFT_ENG" ] && echo 0 || echo 1) "a UI container that no longer exists counts as gone"
kill "$EP" 2>/dev/null

echo "== the helper ends at once on TERM, in the middle of a pull or a connect"
# hold_launch <n> <env assignments...> -- <helper arguments>: as hold_start, without waiting for the answer.
hold_launch() {
    local n="$1"; shift; local envs=()
    while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
    rm -f "$WORK/h$n.in" "$WORK/h$n.out" "$WORK/h$n.err"; mkfifo "$WORK/h$n.in"
    ( exec 11>&- 12>&- 13>&- 14>&-
      env PATH="$BIN:$PATH" HOME="$WORK/home" BOMLENS_MATCH_ENGINE_IMAGE=engine:t "${envs[@]}" \
        python3 "$SPAWN" bash "$HOLD" run "$@" < "$WORK/h$n.in" > "$WORK/h$n.out" 2> "$WORK/h$n.err" & echo $! > "$WORK/h$n.pid" )
    eval "exec $((10 + n))>\"$WORK/h$n.in\""
}
gone_within() { local _; for _ in $(seq $(($2 * 5))); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.2; done; return 1; }
reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
mkdir -p "$WORK/tmp5"; rm -f "$S/pull.pid"
hold_launch 1 SBOM_PULL=missing STUB_NO_IMAGE=engine STUB_PULL_SLEEP=60 TMPDIR="$WORK/tmp5" -- --image scanner:t --ui-id UI1 --join UI1
for _ in $(seq 50); do [ -s "$S/pull.pid" ] && break; sleep 0.2; done
PULLPID="$(cat "$S/pull.pid" 2>/dev/null)"; SLEEPERS="${SLEEPERS:-} $PULLPID"
ok $([ -n "$PULLPID" ] && kill -0 "$PULLPID" 2>/dev/null && echo 0 || echo 1) "setup: the helper is pulling the engine image"
kill -TERM "$(cat "$WORK/h1.pid")"
ok $(gone_within "$(cat "$WORK/h1.pid")" 5 && echo 0 || echo 1) "TERM during a pull ends the helper within seconds, not after the pull"
ok $(! kill -0 "$PULLPID" 2>/dev/null && echo 0 || echo 1) "the pull client is ended with it"
ok $([ -z "$(ls -A "$WORK/tmp5")" ] && [ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "no temporary entry, engine or network is left" "$(ls -A "$WORK/tmp5") $(objs_no_ui)"
hold_close 1

reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
hold_launch 1 SBOM_PULL=never STUB_CONNECT_SLEEP=30 -- --image scanner:t --ui-id UI1 --join UI1
for _ in $(seq 100); do grep -q '^connect ' "$S/netmem.log" 2>/dev/null && break; sleep 0.2; done
ok $(grep -q '^connect ' "$S/netmem.log" 2>/dev/null && echo 0 || echo 1) "setup: the connect has started"
kill -TERM "$(cat "$WORK/h1.pid")"
ok $(gone_within "$(cat "$WORK/h1.pid")" 8 && echo 0 || echo 1) "TERM during the connect ends the helper"
ok $(grep -q '^disconnect ' "$S/netmem.log" && [ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "the UI container is disconnected even though the connect had not returned, and the network goes" "$(cat "$S/netmem.log"; objs_no_ui)"
hold_close 1

for sig in TERM INT; do
    reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1
    hold_start 1 STUB_RM_SLEEP=1.5 -- --image scanner:t --ui-id UI1 --join UI1
    kill -"$sig" "$(cat "$WORK/h1.pid")"; sleep 0.5; kill -TERM "$(cat "$WORK/h1.pid")" 2>/dev/null
    gone_within "$(cat "$WORK/h1.pid")" 8
    ok $([ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "a second signal after $sig does not cut the cleanup short" "$(objs_no_ui)"
    hold_close 1
done

reset; mkvol bomlens-match-db-file-2027.01 db file 2027.01; ui_up UI1; rm -f "$S/creating.log"
hold_launch 1 SBOM_PULL=never STUB_CREATE_SLEEP=2 -- --image scanner:t --ui-id UI1 --join UI1
for _ in $(seq 100); do [ -s "$S/creating.log" ] && break; sleep 0.1; done
ok $([ -s "$S/creating.log" ] && echo 0 || echo 1) "setup: the network is being created"
kill -TERM "$(cat "$WORK/h1.pid")"; gone_within "$(cat "$WORK/h1.pid")" 8; sleep 2.5
ok $([ -z "$(objs_no_ui)" ] && echo 0 || echo 1) "TERM while Docker creates the network leaves none behind" "$(objs_no_ui)"
hold_close 1

echo "== the sweep: what counts as gone, and a restarted UI container's own leftovers"
for msg in "Error response from daemon: No such object: UI1" "error: no such object: UI1" "Error: No such container: UI1"; do
    leftover UI1; rm -f "$S/ctr/UI1"; sed -i "/^UI1\$/d" "$S"/netmem/* 2>/dev/null
    STUB_INSPECT_MSG="$msg" PATH="$BIN:$PATH" bash "$HOLD" sweep --image scanner:t --ui-id UI2
    ok $([ ! -f "$S/ctr/$LEFT_ENG" ] && echo 0 || echo 1) "'$msg' means the container is gone" "$(objects)"
    kill "$EP" 2>/dev/null
done
for msg in "open /var/lib/docker/containers/x: no such file or directory" "Cannot connect: lookup docker.sock: no such host" "request canceled: timeout"; do
    leftover UI1; rm -f "$S/ctr/UI1"; sed -i "/^UI1\$/d" "$S"/netmem/* 2>/dev/null
    STUB_INSPECT_MSG="$msg" PATH="$BIN:$PATH" bash "$HOLD" sweep --image scanner:t --ui-id UI2
    ok $([ -f "$S/ctr/$LEFT_ENG" ] && [ -f "$S/net/$LEFT_NET" ] && echo 0 || echo 1) "'$msg' is not an answer: the engine stays" "$(objects)"
    kill "$EP" 2>/dev/null
done
leftover UI1
# UI1 runs again with the same id, as after a restart
PATH="$BIN:$PATH" bash "$HOLD" sweep --image scanner:t --ui-id UI1
ok $([ -f "$S/ctr/$LEFT_ENG" ] && echo 0 || echo 1) "a sweep without --own keeps what a running container of that id has"
PATH="$BIN:$PATH" bash "$HOLD" sweep --own --image scanner:t --ui-id UI1
ok $([ ! -f "$S/ctr/$LEFT_ENG" ] && [ ! -f "$S/net/$LEFT_NET" ] && [ -f "$S/ctr/UI1" ] && echo 0 || echo 1) "at its start, a UI container removes what its own earlier run left, not itself" "$(objects)"
kill "$EP" 2>/dev/null

echo
echo "Passed: $PASS  Failed: $FAIL"
[ "$FAIL" -eq 0 ]
