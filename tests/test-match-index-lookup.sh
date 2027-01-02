#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# test-match-index-lookup.sh - No-Docker tests for docker/lib/match-index-lookup.py, the lookup of the installed
# line index from a scan that runs inside the web UI container. A stand-in docker runs the container's command
# on this machine, so the arguments, the tar the container gets and every failure can be checked.
set -u
# shellcheck disable=SC2015  # pass and fail always return 0
LIB="$(cd "$(dirname "$0")/../docker/lib" && pwd)"
PASS=0; FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }
for t in jq python3; do command -v "$t" >/dev/null 2>&1 || { echo "[ERROR] $t is required"; exit 1; }; done
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
# shellcheck source=tests/lib/scanoss-mock.sh
. "$(dirname "$0")/lib/scanoss-mock.sh"

# ---- fixture: one component in three releases, a tree that holds release 2.0 --------------------
python3 - "$TMP" <<'PY'
import io, os, sys, tarfile
tmp = sys.argv[1]
def src(tag, n):
    return ('\n'.join(f'int {tag}_value_{i}_{n} = {i};' for i in range(12)) + '\n').encode()
kb = {'1.0': {'src/a.c': src('a', 0), 'src/b.c': src('b', 0)},
      '2.0': {'src/a.c': src('a', 0), 'src/b.c': src('b', 1)},
      '3.0': {'src/a.c': src('a', 0), 'src/b.c': src('b', 2)}}
with open(f'{tmp}/kb.csv', 'w') as fh:
    for v, files in kb.items():
        with tarfile.open(f'{tmp}/lib-{v}.tar.gz', 'w:gz') as tf:
            for path, data in files.items():
                ti = tarfile.TarInfo(f'lib-{v}/{path}'); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
        fh.write(f'lib,{v},{tmp}/lib-{v}.tar.gz\n')
os.makedirs(f'{tmp}/tree/src')
for path, data in kb['2.0'].items():
    open(f'{tmp}/tree/{path}', 'wb').write(data)
# a partial copy of the middle of a.c's release-2.0 neighbour
open(f'{tmp}/tree/part.c', 'wb').write(b'\n'.join(kb['2.0']['src/b.c'].split(b'\n')[2:10]) + b'\n')
PY
IDX="$TMP/idx.sqlite3"
python3 "$LIB/snippet-versions.py" build --kb "$TMP/kb.csv" --out "$IDX" || { echo "[ERROR] no index"; exit 1; }
# hostile entries in the tree: a link out of it, a large file, odd names
echo 'secret' > "$TMP/outside.c"
ln -s "$TMP/outside.c" "$TMP/tree/link.c"
head -c 5000000 /dev/zero > "$TMP/tree/huge.c"
printf 'x\n' > "$TMP/tree/-rf"
printf 'x\n' > "$TMP/tree/ev"$'\n'"il.c"
raw() {   # raw <out> : a raw result with whole-file matches, a partial match and the hostile names
    python3 - "$1" <<'PY'
import json, sys
def whole(f): return {'id': 'file', 'matched': '100%', 'component': 'lib', 'version': '1.0', 'file': f'src/{f}', 'purl': ['pkg:github/acme/lib']}
raw = {'src/a.c': [whole('a.c')], 'src/b.c': [whole('b.c')],
       'part.c': [{'id': 'snippet', 'matched': '80%', 'lines': '1-8', 'component': 'lib', 'version': '1.0', 'file': 'src/b.c'}],
       'link.c': [whole('a.c')], 'huge.c': [whole('a.c')], '-rf': [whole('a.c')], 'ev\nil.c': [whole('a.c')],
       '/etc/passwd': [whole('a.c')], '../outside.c': [whole('a.c')], 'a" --privileged "b': [whole('a.c')]}
json.dump(raw, open(sys.argv[1], 'w'))
PY
}

# ---- stand-in docker ----------------------------------------------------------------------------
mkdir -p "$TMP/bin"
cat > "$TMP/bin/docker" <<'DOCKER'
#!/bin/bash
echo "$*" >> "$STUB_LOG"
case "$1" in
    volume)
        case "$2" in
            inspect) [ -z "${STUB_VOLUME_GONE:-}" ] || exit 1
                     case "$*" in
                         *"len .Labels"*) if [ -n "${STUB_VOLUME_EMPTY:-}" ] || [ -e "$STUB_LOG.vanished" ]; then echo 0; else echo 1; fi; exit 0 ;;
                     esac
                     [ -z "${STUB_VOLUME_EMPTY:-}" ] || { echo; exit 0; }
                     # STUB_VOLUME_VANISH: the volume is there for the first check and empty (made again by Docker) after it
                     [ -z "${STUB_VOLUME_VANISH:-}" ] || : > "$STUB_LOG.vanished"
                     echo index ;;
            rm) echo "volume rm $3" >> "$STUB_LOG.rm" ;;
        esac ;;
    rm) echo "$*" >> "$STUB_LOG.rm" ;;
    run)
        printf '%s\n' "$@" > "$STUB_LOG.args"
        [ -z "${STUB_RUN_FAIL:-}" ] || { echo "boom from the container" >&2; exit 3; }
        [ -z "${STUB_RUN_SLEEP:-}" ] || sleep "$STUB_RUN_SLEEP"
        [ -z "${STUB_RUN_BIG:-}" ] || { head -c 70000000 /dev/zero; exit 0; }
        tee "$STUB_LOG.tar" | python3 "$LIB/match-index-lookup.py" serve "$IDX" ${STUB_SNIPPETS:+--snippets} ;;
esac
DOCKER
chmod +x "$TMP/bin/docker"
export LIB IDX
settings() {
    export PATH="$TMP/bin:$PATH" STUB_LOG="$TMP/docker.log" BOMLENS_MATCH_INDEX_VOLUME=bomlens-match-index-2027.01 \
        BOMLENS_MATCH_LOOKUP_IMAGE=ghcr.io/sktelecom/bomlens:1.19.7 BOMLENS_MATCH_RUN_ID=1767000000-123-456 BOMLENS_MATCH_UI_ID=abc123def456
}
settings
remote() {   # remote [--snippets] : runs the lookup with a fresh raw result; stderr in $TMP/remote.err
    rm -f "$STUB_LOG" "$STUB_LOG".*; raw "$TMP/raw.json"
    python3 "$LIB/match-index-lookup.py" remote --raw "$TMP/raw.json" --root "$TMP/tree" --out "$TMP/versions.json" "$@" 2>"$TMP/remote.err"
}

# ---- the answer equals the one of the mounted index ---------------------------------------------
raw "$TMP/raw-direct.json"
python3 "$LIB/snippet-versions.py" components "$IDX" "$TMP/raw-direct.json" "$TMP/tree" > "$TMP/direct-components.json" 2>/dev/null
python3 "$LIB/snippet-versions.py" annotate "$IDX" "$TMP/raw-direct.json" "$TMP/tree" 2>/dev/null
[ "$(jq -c '.lib.versions' "$TMP/direct-components.json")" = '["2.0"]' ] && pass "the direct lookup names release 2.0 (fixture check)" || fail "fixture" "$(cat "$TMP/direct-components.json")"
STUB_SNIPPETS=1 remote --snippets; rc=$?
[ "$rc" -eq 0 ] && [ "$(jq -S . "$TMP/versions.json")" = "$(jq -S . "$TMP/direct-components.json")" ] && pass "components: the answer of the container equals the direct lookup" || fail "components differ" "rc=$rc $(cat "$TMP/versions.json" "$TMP/remote.err" 2>&1)"
[ "$(jq -S . "$TMP/raw.json")" = "$(jq -S . "$TMP/raw-direct.json")" ] && [ "$(jq '[.[][] | select(has("version_candidates"))] | length' "$TMP/raw.json")" -ge 1 ] \
    && pass "annotate: the partial matches get the same release candidates" || fail "annotate differs" "$(jq -c . "$TMP/raw.json") vs $(jq -c . "$TMP/raw-direct.json")"
remote; rc=$?
[ "$rc" -eq 0 ] && [ "$(jq '[.[][] | select(has("version_candidates"))] | length' "$TMP/raw.json")" -eq 0 ] && pass "without partial matching the raw result is left as it was" || fail "raw changed" "$(jq -c . "$TMP/raw.json")"

# ---- what the container gets and what it cannot do ----------------------------------------------
args="$(tr '\n' ' ' < "$TMP/docker.log.args")"
for w in "--network none" "--read-only" "--cap-drop ALL" "--security-opt no-new-privileges" "--user 10001:10001" "--rm" \
         "-v bomlens-match-index-2027.01:/index:ro" "--label com.sktelecom.bomlens.match.kind=scan" \
         "--label com.sktelecom.bomlens.match.run=1767000000-123-456" "--label com.sktelecom.bomlens.match.ui=abc123def456" "--tmpfs /tmp"; do
    case "$args" in *"$w"*) ;; *) fail "the container is started without: $w" "$args" ;; esac
done
case "$args" in *--volumes-from*|*docker.sock*|*--privileged*|*--network\ host*|*SECRET*|*KEY*|*TOKEN*|*--env-file*) fail "a forbidden option is in the container command" "$args" ;; *) pass "no shared volumes, socket, host network or key reach the container" ;; esac
[ "$(tr ' ' '\n' <<<"$args" | grep -c '^-v$')" -eq 1 ] && [ "$(tr ' ' '\n' <<<"$args" | grep -c '^-e$')" -eq 1 ] && pass "one mount (the index, read only) and one fixed variable" || fail "mounts or variables" "$args"
case "$args" in *evil*|*passwd*|*"-rf"*|*privileged*|*outside*|*huge*|*link.c*) fail "a name from the scanned source is in the docker arguments" "$args" ;; *) pass "no name from the scanned source reaches the docker arguments" ;; esac
tar tf "$TMP/docker.log.tar" | grep -vxE 'raw\.json|digests\.json|regions\.json' | grep -q . && fail "the tar has a name that is not fixed" "$(tar tf "$TMP/docker.log.tar" | tr '\n' ' ')" || pass "the tar holds only raw.json, digests.json and regions.json"
tar tf "$TMP/docker.log.tar" | tr '\n' ' ' | grep -qx 'raw.json digests.json ' && pass "without partial matching the tar holds the raw result and the digests" || fail "tar members" "$(tar tf "$TMP/docker.log.tar" | tr '\n' ' ')"
! tar xOf "$TMP/docker.log.tar" | grep -q "a_value_0\|b_value_1" && pass "no source file content is in the tar" || fail "source content was sent"
want="$(tar xOf "$TMP/docker.log.tar" digests.json | jq -c 'to_entries | map(select(.value == "") | .key) | sort')"
[ "$want" = '["../outside.c","/etc/passwd","a\" --privileged \"b","huge.c","link.c"]' ] && pass "a link out of the tree, a path outside it, a missing and an oversized file have no digest, as in the direct lookup" || fail "empty digests" "$want"

# ---- failures keep the engine's versions --------------------------------------------------------
fails() {   # fails <label> <grep> : the last remote call failed with one WARN that says the scan goes on
    local rc=$?
    [ "$rc" -ne 0 ] && [ "$(grep -c WARN "$TMP/remote.err")" -eq 1 ] && grep -q "versions are as the engine gave them" "$TMP/remote.err" && grep -q -- "$2" "$TMP/remote.err" \
        && pass "$1: one warning, the engine's versions stay" || fail "$1" "rc=$rc $(cat "$TMP/remote.err")"
}
STUB_RUN_FAIL=1 remote; fails "a container that fails" "boom from the container"
STUB_VOLUME_GONE=1 remote; fails "an index volume that is not there any more" "not there any more"
[ ! -e "$STUB_LOG.args" ] && pass "a missing volume starts no container" || fail "a container was started for a missing volume"
STUB_VOLUME_EMPTY=1 remote; fails "a volume without the index label" "not there any more"
STUB_RUN_BIG=1 remote; fails "an answer over the size limit" "too large"
STUB_RUN_SLEEP=30 BOMLENS_MATCH_LOOKUP_SECONDS=5 remote; fails "a container over the time limit" "longer than 5 seconds"
grep -q "^rm -f bomlens-match-lookup-1767000000-123-456-" "$STUB_LOG.rm" && pass "a container over the time limit is removed" || fail "no docker rm -f after the timeout" "$(cat "$STUB_LOG.rm" 2>/dev/null)"
for bad in "-v /:/x" "a b" "../x" ""; do
    BOMLENS_MATCH_INDEX_VOLUME="$bad" remote
    [ "$?" -ne 0 ] && [ ! -e "$STUB_LOG.args" ] || fail "a bad volume name was accepted: $bad"
done
pass "a volume name that is not a plain Docker name starts no container"
BOMLENS_MATCH_LOOKUP_IMAGE="img --privileged" remote; [ "$?" -ne 0 ] && [ ! -e "$STUB_LOG.args" ] && pass "an image that is not a plain reference starts no container" || fail "a bad image was accepted"
BOMLENS_MATCH_RUN_ID="x y" remote; [ "$?" -ne 0 ] && [ ! -e "$STUB_LOG.args" ] && pass "a run id that is not the engine's form starts no container" || fail "a bad run id was accepted"
# an index volume Docker made empty while the container started is removed, as the install code does
STUB_VOLUME_EMPTY=1 STUB_RUN_FAIL=1 remote
grep -q "volume rm" "$STUB_LOG.rm" 2>/dev/null && fail "a volume that was gone before the run was removed twice" || pass "a volume that was never there is not created or removed by the lookup"

# a cancel (the scan is ended with TERM) removes the container
rm -f "$STUB_LOG" "$STUB_LOG".*; raw "$TMP/raw.json"
STUB_RUN_SLEEP=30 python3 "$LIB/match-index-lookup.py" remote --raw "$TMP/raw.json" --root "$TMP/tree" --out "$TMP/versions.json" 2>/dev/null & LP=$!
for _ in $(seq 50); do [ -e "$STUB_LOG.args" ] && break; sleep 0.1; done
kill -TERM "$LP"; wait "$LP" 2>/dev/null
grep -q "^rm -f bomlens-match-lookup-1767000000-123-456-" "$STUB_LOG.rm" 2>/dev/null && pass "ending the scan with TERM removes the lookup container at once" || fail "no docker rm -f after TERM" "$(cat "$STUB_LOG.rm" 2>/dev/null)"

# a volume that is there for the check and is made again (empty) by Docker while the container starts is removed
STUB_VOLUME_VANISH=1 STUB_RUN_FAIL=1 remote
grep -q "^volume rm bomlens-match-index-2027.01" "$STUB_LOG.rm" 2>/dev/null && pass "an index volume that Docker made again empty during the run is removed" || fail "the emptied volume was not removed" "$(cat "$STUB_LOG.rm" 2>/dev/null)"
STUB_RUN_FAIL=1 remote
! grep -q "volume rm" "$STUB_LOG.rm" 2>/dev/null && pass "a volume that still has its labels is never removed" || fail "a labelled volume was removed"

# ---- many files, big trees, limits: no silent partial answer ---------------------------------------
python3 - "$TMP" <<'PY'
import json, os, sys
tmp = sys.argv[1]
tree = tmp + '/tree'
for i in range(70):                                           # 70 files of 4 MB: more than 256 MB in all
    with open(f'{tree}/big{i}.c', 'wb') as fh:
        fh.write(b'int big_%d;\n' % i + b'x' * ((4 << 20) - 20))
def whole(f, comp='lib'): return {'id': 'file', 'matched': '100%', 'component': comp, 'version': '1.0', 'file': f, 'purl': ['pkg:github/acme/lib']}
raw = {f'big{i}.c': [whole('src/a.c')] for i in range(70)}
for i in range(25000):                                        # more than 20000 matches, one real file
    raw[f'd{i}/../src/b.c'] = [whole('src/b.c')]
raw['src/a.c'] = [whole('src/a.c')]
json.dump(raw, open(tmp + '/raw-many.json', 'w'))
snip = {f'p{i}/../part.c': [{'id': 'snippet', 'matched': '80%', 'lines': '1-8', 'component': 'lib', 'version': '1.0', 'file': 'src/b.c'}] for i in range(25000)}
json.dump(snip, open(tmp + '/raw-snips.json', 'w'))
PY
many() {   # many <raw file> [--snippets]: the direct answer and the container's answer for one raw result
    local f="$1"; shift
    cp "$f" "$TMP/raw-d.json"; cp "$f" "$TMP/raw.json"
    python3 "$LIB/snippet-versions.py" components "$IDX" "$TMP/raw-d.json" "$TMP/tree" > "$TMP/direct-many.json" 2>/dev/null
    [ "${1:-}" != "--snippets" ] || python3 "$LIB/snippet-versions.py" annotate "$IDX" "$TMP/raw-d.json" "$TMP/tree" 2>/dev/null
    rm -f "$STUB_LOG" "$STUB_LOG".*
    STUB_SNIPPETS="${1:+1}" python3 "$LIB/match-index-lookup.py" remote --raw "$TMP/raw.json" --root "$TMP/tree" --out "$TMP/versions.json" "$@" 2>"$TMP/remote.err"
}
many "$TMP/raw-many.json"; rc=$?
[ "$rc" -eq 0 ] && [ "$(jq -S . "$TMP/versions.json")" = "$(jq -S . "$TMP/direct-many.json")" ] && [ "$(jq -r '.lib.files' "$TMP/versions.json")" -gt 20000 ] \
    && pass "more than 20000 whole-file matches over more than 256 MB of source: the answer equals the direct lookup" || fail "many whole-file matches" "rc=$rc $(head -c 300 "$TMP/remote.err") $(head -c 200 "$TMP/versions.json")"
many "$TMP/raw-snips.json" --snippets; rc=$?
[ "$rc" -eq 0 ] && [ "$(jq -S . "$TMP/raw.json")" = "$(jq -S . "$TMP/raw-d.json")" ] && [ "$(jq '[.[][] | select(has("version_candidates"))] | length' "$TMP/raw.json")" -gt 20000 ] \
    && pass "more than 20000 partial matches: the candidates equal the direct lookup" || fail "many partial matches" "rc=$rc $(head -c 300 "$TMP/remote.err")"
BOMLENS_MATCH_LOOKUP_MAX_DOC=1000 many "$TMP/raw-snips.json" --snippets; rc=$?
[ "$rc" -ne 0 ] && [ "$(grep -c WARN "$TMP/remote.err")" -eq 1 ] && grep -q "too many to send\|too large" "$TMP/remote.err" && [ ! -e "$STUB_LOG.args" ] && [ "$(jq -c . "$TMP/raw.json")" = "$(jq -c . "$TMP/raw-snips.json")" ] \
    && pass "a limit that is hit fails with one warning and changes nothing, never a partial answer" || fail "limit" "rc=$rc $(cat "$TMP/remote.err")"
BOMLENS_MATCH_LOOKUP_MAX_DOC=1000 many "$TMP/raw-many.json"; rc=$?
[ "$rc" -ne 0 ] && [ "$(grep -c WARN "$TMP/remote.err")" -eq 1 ] && [ ! -e "$STUB_LOG.args" ] && pass "the same for the whole-file digests" || fail "digest limit" "rc=$rc $(cat "$TMP/remote.err")"

for bad in '[1]' null; do
    echo "$bad" > "$TMP/raw.json"
    E="$(python3 "$LIB/match-index-lookup.py" remote --raw "$TMP/raw.json" --root "$TMP/tree" --out "$TMP/versions.json" --snippets --work "$TMP" 2>&1)" && fail "a raw result of $bad is accepted" "$E"
    [ "$(printf '%s\n' "$E" | grep -c .)" -eq 1 ] && printf '%s' "$E" | grep -q "WARN: the line index could not be used" && pass "a raw result of $bad gives the one warning" || fail "raw result $bad" "$E"
done
# the matched lines of a large tree are not all in memory at once (the direct lookup)
MEM="$(python3 -I - "$LIB" "$TMP/mem" <<'PY'
import importlib.util, os, sys, tracemalloc
spec = importlib.util.spec_from_file_location("sv", os.path.join(sys.argv[1], "snippet-versions.py")); sv = importlib.util.module_from_spec(spec); spec.loader.exec_module(sv)
d = sys.argv[2]; os.makedirs(d); raw = {}
for n in range(100):
    with open(os.path.join(d, "f%d.c" % n), "w") as fh:
        fh.writelines("int value_%d_%d = compute(%d);\n" % (n, i, i) for i in range(2000))
    raw["f%d.c" % n] = [{"id": "snippet", "lines": "1-2000"}]
tracemalloc.start()
seen = sum(len(by[0]) for _rel, by in sv.snippet_regions(raw, os.path.realpath(d)))
print(seen, tracemalloc.get_traced_memory()[1] >> 20)
PY
)"
[ "${MEM% *}" = 200000 ] && [ "${MEM#* }" -lt 6 ] && pass "the line hashes are read one file at a time" || fail "line hashes in memory" "$MEM"

# ---- the work file --------------------------------------------------------------------------------
mkdir -p "$TMP/wk"; raw "$TMP/raw.json"
python3 "$LIB/match-index-lookup.py" remote --raw "$TMP/raw.json" --root "$TMP/tree" --out "$TMP/versions.json" --work "$TMP/wk" 2>/dev/null
STUB_RUN_FAIL=1 python3 "$LIB/match-index-lookup.py" remote --raw "$TMP/raw.json" --root "$TMP/tree" --out "$TMP/versions.json" --work "$TMP/wk" 2>/dev/null
[ -z "$(ls -A "$TMP/wk")" ] && pass "the work file is gone after an answer and after a failure" || fail "work file left" "$(ls "$TMP/wk")"
rm -f "$STUB_LOG".*
STUB_RUN_SLEEP=30 python3 "$LIB/match-index-lookup.py" remote --raw "$TMP/raw.json" --root "$TMP/tree" --out "$TMP/versions.json" --work "$TMP/wk" 2>/dev/null & LP=$!
for _ in $(seq 50); do [ -e "$STUB_LOG.args" ] && break; sleep 0.1; done
[ -e "$TMP/wk/match-index-lookup.tar" ] && kill -TERM "$LP"; wait "$LP" 2>/dev/null
[ -z "$(ls -A "$TMP/wk")" ] && pass "the work file is gone after a cancel" || fail "work file left after TERM" "$(ls "$TMP/wk")"

# ---- through the scan script --------------------------------------------------------------------
scanoss_mock_env "$TMP/mockenv" >/dev/null
VENDORED="$(scanoss_mock_lib "$LIB" "$TMP/vendored-lib" "$TMP/mockenv/bin/python")"
cat > "$TMP/bin/scanoss-mock" <<'MOCK'
#!/bin/bash
out=""; prev=""
for a in "$@"; do [ "$prev" = "--output" ] && out="$a"; prev="$a"; done
cp "$RAW_FIXTURE" "$out"
MOCK
scanoss_mock_bin "$TMP/bin"
jq '{"src/a.c": .["src/a.c"], "src/b.c": .["src/b.c"]}' "$TMP/raw-direct.json" | jq 'map_values(map(del(.version_candidates)))' > "$TMP/fixture.json"
jq -c '.' "$TMP/fixture.json" >/dev/null
scan() {   # scan <out> [env...] : the scan script over the tree; its log in $TMP/scan.log
    local out="$1"; shift
    env -u SCANOSS_VERSION_INDEX -u BOMLENS_MATCH_INDEX_VOLUME RAW_FIXTURE="$TMP/fixture.json" "$@" bash "$VENDORED" "$TMP/tree" "$out" 1.0 >/dev/null 2>"$TMP/scan.log"
}
scan "$TMP/plain.json"
scan "$TMP/direct.json" SCANOSS_VERSION_INDEX="$IDX"
rm -f "$STUB_LOG" "$STUB_LOG".*
scan "$TMP/remote.json" BOMLENS_MATCH_INDEX_VOLUME=bomlens-match-index-2027.01
c="$(jq -r '.components[0].version' "$TMP/remote.json")"
[ "$(jq -r '.components[0].version' "$TMP/plain.json")" = "1.0" ] && [ "$c" = "2.0" ] && pass "a scan with the installed index in the web UI names the release the index gives" || fail "version" "plain=$(jq -r '.components[0].version' "$TMP/plain.json") remote=$c $(cat "$TMP/scan.log")"
[ "$(jq -S 'del(.metadata.timestamp)' "$TMP/remote.json")" = "$(jq -S 'del(.metadata.timestamp)' "$TMP/direct.json")" ] && pass "and the SBOM equals the one of the mounted index" || fail "SBOM differs from the direct path"
[ "$(grep -c '^run ' "$STUB_LOG")" -eq 1 ] && pass "one container answers for the scan" || fail "containers per scan" "$(cat "$STUB_LOG")"
scan "$TMP/remote2.json" BOMLENS_MATCH_INDEX_VOLUME=bomlens-match-index-2027.01 SCANOSS_VERSION_INDEX="$IDX"
[ "$(grep -c '^run ' "$STUB_LOG")" -eq 1 ] && [ "$(jq -r '.components[0].version' "$TMP/remote2.json")" = "2.0" ] && pass "an index file the user gave wins: no container is started" || fail "user index" "$(cat "$STUB_LOG")"
STUB_RUN_FAIL=1 scan "$TMP/failed.json" BOMLENS_MATCH_INDEX_VOLUME=bomlens-match-index-2027.01
[ "$(jq -S 'del(.metadata.timestamp)' "$TMP/failed.json")" = "$(jq -S 'del(.metadata.timestamp)' "$TMP/plain.json")" ] && [ "$(grep -c 'WARN: the line index could not be used' "$TMP/scan.log")" -eq 1 ] \
    && pass "a failed lookup leaves the engine's versions, with one warning, and the scan goes on" || fail "failed lookup" "$(cat "$TMP/scan.log")"

# a cancelled scan ends the lookup within seconds and removes its container
rm -f "$STUB_LOG" "$STUB_LOG".*
STUB_RUN_SLEEP=60 RAW_FIXTURE="$TMP/fixture.json" BOMLENS_MATCH_INDEX_VOLUME=bomlens-match-index-2027.01 env -u SCANOSS_VERSION_INDEX bash "$VENDORED" "$TMP/tree" "$TMP/cancel.json" 1.0 >/dev/null 2>&1 &
VP=$!
for _ in $(seq 100); do [ -e "$STUB_LOG.args" ] && break; sleep 0.1; done
T0=$(date +%s); kill -TERM "$VP"; wait "$VP" 2>/dev/null; T1=$(date +%s)
[ -e "$STUB_LOG.args" ] && [ $((T1 - T0)) -le 5 ] && grep -q "^rm -f bomlens-match-lookup-" "$STUB_LOG.rm" 2>/dev/null \
    && pass "TERM to the scan script ends the lookup in $((T1 - T0)) s and removes its container" || fail "cancel" "started=$([ -e "$STUB_LOG.args" ] && echo yes || echo no) took=$((T1 - T0)) rm=$(cat "$STUB_LOG.rm" 2>/dev/null)"
# entrypoint.sh: the vendored step is waited for in the background, so its TERM trap acts at once
eval "$(sed -n '/^run_vendored_step() {/,/^}/p' "$(dirname "$0")/../docker/entrypoint.sh")"
mkdir -p "$TMP/el"; export LIBDIR="$TMP/el" MD_MARK=""
printf '#!/bin/bash\ntrap "echo got-term > %s; exit 143" TERM\nsleep 60 & wait\n' "$TMP/el/term" > "$TMP/el/identify-vendored.sh"
( trap 'exit 143' TERM; run_vendored_step a b c; echo "rc=$?" > "$TMP/el/rc" ) &
EP=$!
sleep 1; T0=$(date +%s); kill -TERM "$EP"; wait "$EP" 2>/dev/null; T1=$(date +%s); sleep 0.3
[ "$(cat "$TMP/el/term" 2>/dev/null)" = "got-term" ] && [ $((T1 - T0)) -le 5 ] && pass "a TERM to the scan reaches the vendored step at once, though it runs long" || fail "entrypoint TERM" "term=$(cat "$TMP/el/term" 2>/dev/null) took=$((T1 - T0))"

echo
echo "Passed: $PASS  Failed: $FAIL"
[ "$FAIL" -eq 0 ]
