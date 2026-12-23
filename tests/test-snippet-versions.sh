#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# test-snippet-versions.sh — No-Docker tests for docker/lib/snippet-versions.py and its use by the review tool.
set -u
# shellcheck disable=SC2015  # pass and fail always return 0
LIB="$(cd "$(dirname "$0")/../docker/lib" && pwd)"
PASS=0; FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }
for t in jq python3; do command -v "$t" >/dev/null 2>&1 || { echo "[ERROR] $t is required"; exit 1; }; done
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Three releases of one file: 2.0 changes the top, 3.0 also changes the middle.
python3 - "$TMP" <<'PY'
import io, os, sys, tarfile
tmp = sys.argv[1]
def body(top, mid):
    return ([f'int top_value_{i} = {top};' for i in range(10)] + [f'int middle_value_{i} = {mid};' for i in range(10)]
            + [f'int bottom_value_{i} = 1;' for i in range(10)])
rel = {'1.0': body(1, 1), '2.0': body(2, 1), '3.0': body(2, 3)}
with open(f'{tmp}/kb.csv', 'w') as kb:
    for v, lines in rel.items():
        data = ('\n'.join(lines) + '\n').encode()
        with tarfile.open(f'{tmp}/lib-{v}.tar.gz', 'w:gz') as tf:
            ti = tarfile.TarInfo(f'./lib-{v}/src/a.c'); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
        kb.write(f'lib,{v},{tmp}/lib-{v}.tar.gz\n')
os.makedirs(f'{tmp}/tree')
open(f'{tmp}/tree/middle.c', 'w').write('\n'.join(rel['2.0'][10:22]) + '\n')
open(f'{tmp}/tree/bottom.c', 'w').write('\n'.join(rel['1.0'][20:30]) + '\n')
open(f'{tmp}/tree/other.c', 'w').write('\n'.join(f'int unrelated_name_{i};' for i in range(10)) + '\n')
PY
IDX="$TMP/idx.sqlite3"
python3 "$LIB/snippet-versions.py" build --kb "$TMP/kb.csv" --out "$IDX" && pass "the line index builds from release tarballs" || fail "the index did not build"
res() { python3 "$LIB/snippet-versions.py" resolve "$IDX" "$TMP/tree/$1" lib src/a.c "$2" | jq -c '.versions // null'; }
[ "$(res middle.c 1-12)" = '["1.0","2.0"]' ] && pass "lines shared by two releases name both, though their files differ" || fail "middle lines" "$(res middle.c 1-12)"
[ "$(res bottom.c 1-10)" = '["1.0","2.0","3.0"]' ] && pass "lines every release has name every release" || fail "bottom lines" "$(res bottom.c 1-10)"
[ "$(res other.c 1-10)" = 'null' ] && pass "lines the file does not hold give no answer" || fail "unrelated lines were resolved" "$(res other.c 1-10)"
[ "$(res middle.c 1-2)" = 'null' ] && pass "too few lines give no answer" || fail "two lines were resolved"

pre() { python3 "$LIB/snippet-versions.py" resolve "$IDX" "$TMP/tree/middle.c" lib "$1" 1-12 | jq -c '.versions // null'; }
[ "$(pre lib-2.0/src/a.c)" = '["1.0","2.0"]' ] && pass "a path that keeps the archive's top folder is found" || fail "top folder path" "$(pre lib-2.0/src/a.c)"
[ "$(pre ipv6/src/a.c)" = 'null' ] && pass "another folder is not stripped from the path" || fail "a plain folder was stripped"

printf '%s' '{"middle.c":[{"id":"snippet","matched":"90%","lines":"1-12","component":"lib","version":"2.0","file":"src/a.c","purl":["pkg:github/acme/lib"]}],"../kb.csv":[{"id":"snippet","lines":"1-3","component":"lib","file":"src/a.c"}]}' > "$TMP/raw.json"
python3 "$LIB/snippet-versions.py" annotate "$IDX" "$TMP/raw.json" "$TMP/tree" 2>/dev/null
[ "$(jq -c '."middle.c"[0].version_candidates' "$TMP/raw.json")" = '["1.0","2.0"]' ] && pass "a raw scan result gets the candidates" || fail "annotate" "$(cat "$TMP/raw.json")"
[ "$(jq '."../kb.csv"[0] | has("version_candidates")' "$TMP/raw.json")" = "false" ] && pass "a path outside the source tree is not read" || fail "a path outside the tree was read"
echo '[]' > "$TMP/comps.json"
printf '[{"component":"pkg:github/acme/lib","decision":"add","reason":"copied","reviewer":"a","files":[{"key":"x","alt":"abc:1-12"}]}]' > "$TMP/dec.json"
jq 'del(."../kb.csv") | ."middle.c"[0].source_hash = "abc"' "$TMP/raw.json" > "$TMP/raw2.json"
out="$(python3 "$LIB/snippet-review.py" apply "$TMP/comps.json" "$TMP/raw2.json" "$TMP/dec.json" 2>/dev/null)"
if [ "$(jq -r '.[0] | has("version")' <<<"$out")" = "false" ] \
   && [ "$(jq -r '.[0].properties[] | select(.name == "bomlens:versionCandidates") | .value' <<<"$out")" = "1.0,2.0" ]; then
    pass "an accepted component with several fitting releases lists them and has no version"
else fail "candidates did not reach the component" "$out"; fi

# ---- review tiers and odd input -------------------------------------------------------------
py() { python3 - "$LIB" <<'PY'
import importlib.util, sys
def load(n, f):
    s = importlib.util.spec_from_file_location(n, f'{sys.argv[1]}/{f}'); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
sr, sv = load('sr', 'snippet-review.py'), load('sv', 'snippet-versions.py')
def m(c): return [{'id': 'snippet', 'matched': '90%', 'lines': '1-60', 'component': 'lib', 'version': c[0], 'version_candidates': c}]
def g(*cands): return sr.groups_of({f'{i}.c': m(c) for i, c in enumerate(cands)})[0]
one, two, apart = g(['2.0', '10.0']), g(['1.0', '2.0'], ['2.0', '3.0']), g(['1.0'], ['3.0'])
print('versions' in one['reasons'], list(one['versions']), list(two['versions']), 'versions' in apart['reasons'])
print(sv.parse_ranges('\u00b2-5,1-3,2-4,x', 9))
PY
}
out="$(py)"
[ "$(sed -n 1p <<<"$out")" = "False ['2.0', '10.0'] ['2.0'] True" ] && pass "several releases for one file are not a disagreement; files narrow each other; releases that never meet are asked about" || fail "tiers" "$out"
[ "$(sed -n 2p <<<"$out")" = "[1, 2, 3, 4]" ] && pass "odd line ranges are ignored and repeated ones counted once" || fail "ranges" "$out"

# ---- the scan script ------------------------------------------------------------------------
# shellcheck source=tests/lib/scanoss-mock.sh
. "$(dirname "$0")/lib/scanoss-mock.sh"
scanoss_mock_env "$TMP/mockenv" >/dev/null
VENDORED="$(scanoss_mock_lib "$LIB" "$TMP/vendored-lib" "$TMP/mockenv/bin/python")"
mkdir -p "$TMP/bin"
cat > "$TMP/bin/scanoss-mock" <<'MOCK'
#!/bin/bash
printf '%s\n' "$*" > "$ARGS_OUT"
out=""; prev=""
for a in "$@"; do [ "$prev" = "--output" ] && out="$a"; prev="$a"; done
cp "$RAW_FIXTURE" "$out"
MOCK
scanoss_mock_bin "$TMP/bin"
jq 'del(."../kb.csv") | ."middle.c"[0] |= del(.version_candidates)' "$TMP/raw.json" > "$TMP/fixture.json"
scan() { env PATH="$TMP/bin:$PATH" ARGS_OUT="$TMP/args" RAW_FIXTURE="$TMP/fixture.json" SCANOSS_RAW_OUT="$TMP/kept.json" "$@" bash "$VENDORED" "$TMP/tree" "$TMP/vend.json" 1.0 >/dev/null 2>&1; }
scan SCANOSS_VERSION_INDEX="$IDX"
grep -q -- '--skip-snippets' "$TMP/args" && [ "$(jq '."middle.c"[0] | has("version_candidates")' "$TMP/kept.json")" = "false" ] \
    && pass "partial matching is off unless asked, and the index is then not applied" || fail "default scan" "$(cat "$TMP/args")"
scan SCANOSS_SNIPPETS=true SCANOSS_VERSION_INDEX="$IDX"
! grep -q -- '--skip-snippets' "$TMP/args" && [ "$(jq -c '."middle.c"[0].version_candidates' "$TMP/kept.json")" = '["1.0","2.0"]' ] \
    && pass "with partial matching the kept result carries the candidates" || fail "snippet scan" "$(cat "$TMP/kept.json" 2>/dev/null)"
# The error names the key, and only when the client has it.
cat > "$TMP/bin/scanoss-mock" <<'MOCK'
#!/bin/bash
printf '%s\n' "$*" > "$ARGS_OUT"
[ "${SCANOSS_API_KEY:-}" = sekret ] || { echo "ERROR: the client got no key"; exit 1; }
echo fingerprints > bad_request-1.txt
if [ "${MOCK_ERROR:-}" = generic ]; then
    echo "ERROR: connection reset while sending key $SCANOSS_API_KEY"
else
    echo "ERROR: HTTP 504 OSSKB is at capacity, key $SCANOSS_API_KEY"
fi
exit 1
MOCK
mkdir -p "$TMP/cwd"; echo old > "$TMP/cwd/bad_request-old.txt"; touch -t 200001010000 "$TMP/cwd/bad_request-old.txt"
log="$(cd "$TMP/cwd" && env PATH="$TMP/bin:$PATH" ARGS_OUT="$TMP/args" SCANOSS_API_KEY=sekret bash "$VENDORED" "$TMP/tree" "$TMP/vend.json" 1.0 2>&1)"
grep -q 'busy or unavailable (HTTP 504)' <<<"$log" && ! grep -q sekret <<<"$log" && [ "$(ls "$TMP/cwd")" = "bad_request-old.txt" ] \
    && pass "a failed scan names the cause without the key and leaves no request dump" || fail "failed scan" "$log"
log="$(cd "$TMP/cwd" && env PATH="$TMP/bin:$PATH" ARGS_OUT="$TMP/args" MOCK_ERROR=generic SCANOSS_API_KEY=sekret bash "$VENDORED" "$TMP/tree" "$TMP/vend.json" 1.0 2>&1)"
grep -qF 'scanoss-py said: ERROR: connection reset while sending key ***' <<<"$log" && ! grep -q sekret <<<"$log" \
    && pass "an error without a status code is quoted with the key masked" || fail "generic error" "$log"
grep -q -- '--output' "$TMP/args" && ! grep -q sekret "$TMP/args" \
    && pass "the key reaches the client in its environment, not in its arguments" || fail "client arguments" "$(cat "$TMP/args")"

echo
echo "snippet versions: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
