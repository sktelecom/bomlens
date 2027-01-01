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
# ---- whole-file matches: the release that holds the most files ---------------------------------
# Three files in three releases of `lib`. `early` is what the engine names for every file.
python3 - "$TMP" <<'PY'
import io, os, sys, tarfile
tmp = sys.argv[1]
def src(tag, n):
    return ('\n'.join(f'int {tag}_value_{i}_{n} = {i};' for i in range(12)) + '\n').encode()
def archive(name, version, files, members=None):
    with tarfile.open(f'{tmp}/{name}-{version}.tar.gz', 'w:gz') as tf:
        for path, data in files.items():
            ti = tarfile.TarInfo((members or {}).get(path, f'{name}-{version}/{path}')); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
    return f'{name},{version},{tmp}/{name}-{version}.tar.gz\n'
# unique: a in 1.0 2.0 3.0, b in 2.0 3.0, c in 2.0 only -> 2.0 holds all three
# tie:    a in every release, b only in 3.0, c only in 2.0 -> 2.0 and 3.0 hold two each
uniq = {'1.0': {'src/a.c': src('a', 0), 'src/b.c': src('b', 0), 'src/c.c': src('c', 0)},
        '2.0': {'src/a.c': src('a', 0), 'src/b.c': src('b', 1), 'src/c.c': src('c', 1)},
        '3.0': {'src/a.c': src('a', 0), 'src/b.c': src('b', 1), 'src/c.c': src('c', 2)}}
tie = {'1.0': {'src/a.c': src('a', 0), 'src/b.c': src('b', 0), 'src/c.c': src('c', 0)},
       '2.0': {'src/a.c': src('a', 0), 'src/b.c': src('b', 1), 'src/c.c': src('c', 1)},
       '3.0': {'src/a.c': src('a', 0), 'src/b.c': src('b', 2), 'src/c.c': src('c', 2)}}
for name, kb in (('uniq', uniq), ('tie', tie)):
    with open(f'{tmp}/{name}.csv', 'w') as fh:
        for v, files in kb.items():
            fh.write(archive(name + 'lib', v, files))
# the tree holds the files of 2.0 for `uniq`; for `tie` a and c of 2.0 and b of 3.0
for name, kb, rel in (('uniq', uniq, {'src/a.c': '2.0', 'src/b.c': '2.0', 'src/c.c': '2.0'}),
                      ('tie', tie, {'src/a.c': '2.0', 'src/b.c': '3.0', 'src/c.c': '2.0'})):
    os.makedirs(f'{tmp}/{name}tree/src')
    for path, v in rel.items():
        open(f'{tmp}/{name}tree/{path}', 'wb').write(kb[v][path])
# odd member names
odd = {'src/a.c': src('a', 0), 'src/b.c': src('b', 0), 'src/c.c': src('c', 0), 'src/d.c': src('d', 0)}
with open(f'{tmp}/odd.csv', 'w') as fh:
    fh.write(archive('oddlib', '1.0', odd, {'src/a.c': 'oddlib-1.0//src/a.c', 'src/b.c': 'oddlib-1.0/./src/b.c',
                                            'src/c.c': './oddlib-1.0/src/c.c', 'src/d.c': 'oddlib-1.0/x/../../d.c'}))
PY
for n in uniq tie odd; do python3 "$LIB/snippet-versions.py" build --kb "$TMP/$n.csv" --out "$TMP/$n.sqlite3" || fail "the $n index did not build"; done
paths="$(python3 -c "import sqlite3,sys; print(','.join(sorted(r[0] for r in sqlite3.connect(sys.argv[1]).execute('select path from variant'))))" "$TMP/odd.sqlite3")"
[ "$paths" = "src/a.c,src/b.c,src/c.c" ] && pass "a doubled slash and a ./ in a member name are not kept in the stored path, and a name that climbs is skipped" || fail "stored paths" "$paths"

whole() {      # whole <component> <tree> <file...>: raw result with full-file matches that name release 1.0
    local c="$1" t="$2"; shift 2
    local f; printf '{' > "$TMP/whole.json"; local sep=""
    for f in "$@"; do
        printf '%s"%s":[{"id":"file","matched":"100%%","component":"%s","version":"1.0","file":"src/%s","purl":["pkg:github/acme/%s"],"cpe":["cpe:2.3:a:acme:%s:1.0:*:*:*:*:*:*:*"],"licenses":[{"name":"MIT"}]}]' "$sep" "src/$f" "$c" "$f" "$c" "$c" >> "$TMP/whole.json"; sep=","
    done
    printf '}' >> "$TMP/whole.json"
    cp "$TMP/whole.json" "$TMP/whole-$c.json"
}
run() {        # run <tree> <raw fixture> [env...]: the SBOM the scan script writes, its log in $TMP/run.log
    local t="$1" f="$2"; shift 2
    env PATH="$TMP/bin:$PATH" ARGS_OUT="$TMP/args" RAW_FIXTURE="$f" "$@" bash "$VENDORED" "$t" "$TMP/whole-out.json" 1.0 >/dev/null 2>"$TMP/run.log"
}
cat > "$TMP/bin/scanoss-mock" <<'MOCK'
#!/bin/bash
printf '%s\n' "$*" > "$ARGS_OUT"
out=""; prev=""
for a in "$@"; do [ "$prev" = "--output" ] && out="$a"; prev="$a"; done
cp "$RAW_FIXTURE" "$out"
MOCK
# the file entries are named `src/x.c` in the tree, so that the scanned path and the knowledge base path are the same
whole uniqlib "$TMP/uniqtree" a.c b.c c.c
whole tielib "$TMP/tietree" a.c b.c c.c
run "$TMP/uniqtree" "$TMP/whole-uniqlib.json"
[ "$(jq -r '.components[0].version' "$TMP/whole-out.json")" = "1.0" ] && pass "without an index a whole-file component keeps the engine's version" || fail "no index" "$(cat "$TMP/whole-out.json")"
cp "$TMP/whole-out.json" "$TMP/plain-out.json"
same() { [ "$(jq -S 'del(.metadata.timestamp)' "$TMP/whole-out.json")" = "$(jq -S 'del(.metadata.timestamp)' "$TMP/plain-out.json")" ]; }
run "$TMP/uniqtree" "$TMP/whole-uniqlib.json" SCANOSS_VERSION_INDEX="$TMP/uniq.sqlite3"
c="$(jq -c '.components[0] | [.version, .purl, .cpe, ([.properties[] | select(.name == "bomlens:versionCandidates")] | length)]' "$TMP/whole-out.json")"
[ "$c" = '["2.0","pkg:github/acme/uniqlib","cpe:2.3:a:acme:uniqlib:2.0:*:*:*:*:*:*:*",0]' ] \
    && pass "the one release that holds all files is the version, with no snippet matching asked for, over an early majority" || fail "unique release" "$c"
# an engine that keeps a top folder without a version in its name
jq 'map_values(map(.file |= "uniqlib/" + .))' "$TMP/whole-uniqlib.json" > "$TMP/whole-top.json"
run "$TMP/uniqtree" "$TMP/whole-top.json" SCANOSS_VERSION_INDEX="$TMP/uniq.sqlite3"
[ "$(jq -r '.components[0].version' "$TMP/whole-out.json")" = "2.0" ] && pass "a top folder the engine kept is left out, with no version in its name" || fail "top folder" "$(cat "$TMP/whole-out.json")"
jq 'map_values(map(.file |= "uniqlib-a6b4b6f/" + .))' "$TMP/whole-uniqlib.json" > "$TMP/whole-top.json"
run "$TMP/uniqtree" "$TMP/whole-top.json" SCANOSS_VERSION_INDEX="$TMP/uniq.sqlite3"
[ "$(jq -r '.components[0].version' "$TMP/whole-out.json")" = "2.0" ] && pass "a top folder named by the component and a commit is left out" || fail "commit folder" "$(cat "$TMP/whole-out.json")"
jq 'map_values(map(.file |= "other/" + .))' "$TMP/whole-uniqlib.json" > "$TMP/whole-top.json"
run "$TMP/uniqtree" "$TMP/whole-top.json" SCANOSS_VERSION_INDEX="$TMP/uniq.sqlite3"
[ "$(jq -r '.components[0].version' "$TMP/whole-out.json")" = "1.0" ] && pass "another top folder is part of the path" || fail "other folder" "$(cat "$TMP/whole-out.json")"
# the purl: only the version before the qualifiers changes, and one that is not text does not empty the result
purl_of() { jq --argjson p "$1" 'map_values(map(.purl = [$p]))' "$TMP/whole-uniqlib.json" > "$TMP/whole-purl.json"
    run "$TMP/uniqtree" "$TMP/whole-purl.json" SCANOSS_VERSION_INDEX="$TMP/uniq.sqlite3"; jq -c '.components[0] | [.version, .purl]' "$TMP/whole-out.json"; }
c="$(purl_of '"pkg:generic/x?ref=a@old"')$(purl_of '"pkg:npm/%40a/x@1.0?ref=a@old"')$(purl_of 42)"
[ "$c" = '["2.0","pkg:generic/x?ref=a@old"]["2.0","pkg:npm/%40a/x@2.0?ref=a@old"]["2.0",42]' ] && pass "the purl version follows the chosen version, its qualifiers stay" || fail "purl" "$c"
# releases that are one version once the prefix is gone are one release
cp "$TMP/tie.sqlite3" "$TMP/same.sqlite3"; python3 -c 'import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute("UPDATE release SET version = ? WHERE version = ?", ("v2.0", "3.0")); c.commit()' "$TMP/same.sqlite3"
run "$TMP/tietree" "$TMP/whole-tielib.json" SCANOSS_VERSION_INDEX="$TMP/same.sqlite3"
[ "$(jq -r '.components[0].version' "$TMP/whole-out.json")" = "2.0" ] && pass "versions equal after normalisation are one candidate" || fail "same version" "$(cat "$TMP/whole-out.json")"
# the same index cannot name a component it does not know
run "$TMP/uniqtree" "$TMP/whole-uniqlib.json" SCANOSS_VERSION_INDEX="$TMP/tie.sqlite3"
same && pass "an index that does not hold the component leaves the output as it was" || fail "unknown component changed the output"
run "$TMP/tietree" "$TMP/whole-tielib.json" SCANOSS_VERSION_INDEX="$TMP/tie.sqlite3"
c="$(jq -c '.components[0] | [has("version"), has("cpe"), (.properties[] | select(.name == "bomlens:versionCandidates") | .value)]' "$TMP/whole-out.json")"
[ "$c" = '[false,false,"2.0,3.0"]' ] && pass "a tie gives no version, no cpe and the releases as candidates in release order" || fail "tie" "$c"
# a person names one of the tied releases: the version, the cpe and the purl version follow it
jq 'map_values(map(.purl = ["pkg:github/acme/tielib@1.0"]))' "$TMP/whole-tielib.json" > "$TMP/whole-tiepurl.json"
run "$TMP/tietree" "$TMP/whole-tiepurl.json" SCANOSS_VERSION_INDEX="$TMP/tie.sqlite3"
c="$(jq -c '.components[0] | [.purl, has("cpe")]' "$TMP/whole-out.json")"
echo '[{"component":"pkg:github/acme/tielib@1.0","decision":"version","version":"2.0","reason":"release notes","reviewer":"r"}]' > "$TMP/tie-decisions.json"
run "$TMP/tietree" "$TMP/whole-tiepurl.json" SCANOSS_VERSION_INDEX="$TMP/tie.sqlite3" SCANOSS_DECISIONS="$TMP/tie-decisions.json"
c="$c$(jq -c '.components[0] | [.version, .purl, .cpe]' "$TMP/whole-out.json")"
[ "$c" = '["pkg:github/acme/tielib",false]["2.0","pkg:github/acme/tielib@2.0","cpe:2.3:a:acme:tielib:2.0:*:*:*:*:*:*:*"]' ] \
    && pass "a tie settled in review gets the cpe and the purl version of the named release" || fail "tie decision" "$c $(cat "$TMP/run.log")"
# the same decision applied to the finished SBOM
run "$TMP/tietree" "$TMP/whole-tiepurl.json" SCANOSS_VERSION_INDEX="$TMP/tie.sqlite3"
python3 "$LIB/snippet-review.py" apply-bom "$TMP/whole-out.json" "$TMP/whole-tiepurl.json" "$TMP/tie-decisions.json" --out "$TMP/tie-bom.json" > "$TMP/run.log" 2>&1
c="$(jq -c '.components[0] | [.version, .purl, .cpe]' "$TMP/tie-bom.json")"
[ "$c" = '["2.0","pkg:github/acme/tielib@2.0","cpe:2.3:a:acme:tielib:2.0:*:*:*:*:*:*:*"]' ] && pass "and so does one settled on the finished SBOM" || fail "tie decision on the SBOM" "$c $(cat "$TMP/run.log")"
jq 'map_values(map(.cpe = ["cpe:/a:acme:uniqlib:1.0"]))' "$TMP/whole-uniqlib.json" > "$TMP/whole-cpe22.json"
run "$TMP/uniqtree" "$TMP/whole-cpe22.json" SCANOSS_VERSION_INDEX="$TMP/uniq.sqlite3"
[ "$(jq -r '.components[0].cpe' "$TMP/whole-out.json")" = "cpe:/a:acme:uniqlib:2.0" ] && pass "a cpe in the older form follows the chosen version" || fail "cpe 2.2" "$(cat "$TMP/whole-out.json")"
# a file the index has but that the engine matched twice counts once; odd entries are skipped
jq '.["src/a.c"] += .["src/a.c"] | .["src/x.c"] = "x" | .["src/y.c"] = [{"id": "file", "component": "uniqlib"}, {"id": "none"}]' "$TMP/whole-uniqlib.json" > "$TMP/whole-odd.json"
run "$TMP/uniqtree" "$TMP/whole-odd.json" SCANOSS_VERSION_INDEX="$TMP/uniq.sqlite3"
[ "$(jq -r '.components[0].version' "$TMP/whole-out.json")" = "2.0" ] && pass "a repeated match counts its file once and malformed records are skipped" || fail "odd records" "$(cat "$TMP/run.log" "$TMP/whole-out.json")"
# a file outside the tree is not read (a missing file gives no answer)
jq 'with_entries(.key |= "../" + .)' "$TMP/whole-uniqlib.json" > "$TMP/whole-out-of-tree.json"
run "$TMP/uniqtree" "$TMP/whole-out-of-tree.json" SCANOSS_VERSION_INDEX="$TMP/uniq.sqlite3"
[ "$(jq -r '.components[0].version' "$TMP/whole-out.json")" = "1.0" ] && pass "files outside the source tree are not read for the version" || fail "outside the tree" "$(cat "$TMP/whole-out.json")"
# an unreadable index: a warning, the output as it was
echo 'not a database' > "$TMP/broken.sqlite3"
run "$TMP/uniqtree" "$TMP/whole-uniqlib.json" SCANOSS_VERSION_INDEX="$TMP/broken.sqlite3"
if grep -q 'WARN: could not read .*broken.sqlite3' "$TMP/run.log" && same; then
    pass "an unreadable index gives a warning and the engine's versions"
else fail "broken index" "$(cat "$TMP/run.log")"; fi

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
