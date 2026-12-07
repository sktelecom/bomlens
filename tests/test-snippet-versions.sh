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
            ti = tarfile.TarInfo(f'lib-{v}/src/a.c'); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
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

echo
echo "snippet versions: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
