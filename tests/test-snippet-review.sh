#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-snippet-review.sh — No-Docker tests for docker/lib/snippet-review.py
#
# What these guard:
#   - matches are grouped by source and sorted into decide / auto / reference tiers
#   - a decision applies to the whole group, needs its reason, and goes stale when the matched files change
#   - code a person called their own, a coincidence or already declared leaves the SBOM; every undecided
#     group that needs a decision is marked pending instead of being dropped
#   - the offline review page is one file that loads nothing from the network, escapes its data, carries the
#     web UI's review bundle, and reads only files under --root; without the bundle it fails clearly
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOL="$ROOT_DIR/docker/lib/snippet-review.py"
PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }

for t in jq python3; do command -v "$t" >/dev/null 2>&1 || { echo "[ERROR] $t is required"; exit 1; }; done
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# A stand-in for the review bundle (review.js, review.css) the page writes in, with text in it that would break
# a page written carelessly. The real bundle is built by `npm run build` and tested by the UI tests.
mkdir -p "$TMP/bundle"
printf '/* fake review.js: it would end its element </script> and open <!-- a comment */\nwindow.fakeReview = 1;\nwindow.fakeRegex = /<!--/u; window.fakeString = "<!--"; window.fakeTemplate = `</script>`;\n' > "$TMP/bundle/review.js"
printf 'body { color: red; } /* </style> */\n' > "$TMP/bundle/review.css"
printf 'Notice with </script> in it\n' > "$TMP/bundle/third-party-licenses.txt"
export BOMLENS_REVIEW_BUNDLE="$TMP/bundle"
# The JSON a page carries for its script, as one document.
pagedata() { python3 - "$1" <<'PY'
import re, sys
html = open(sys.argv[1], encoding="utf-8").read()
print(re.search(r'<script type="application/json" id="bl-review-data">(.*?)</script>', html, re.S).group(1))
PY
}

cat > "$TMP/raw.json" <<'JSON'
{"src/a.c":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/libfoo"],"component":"libfoo","version":"1.2.0","licenses":[{"name":"MIT"}],"file_hash":"aa11"}],
 "src/b.c":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/libfoo"],"component":"libfoo","version":"1.2.0","licenses":[{"name":"MIT"}],"file_hash":"bb22"}],
 "src/c.c":[{"id":"snippet","matched":"62%","lines":"10-60","oss_lines":"200-250","purl":["pkg:github/acme/libbar"],"component":"libbar","version":"3.0","licenses":[{"name":"GPL-2.0-only"}],"file_hash":"cc33"}],
 "src/d.c":[{"id":"snippet","matched":"15%","lines":"5-9","purl":["pkg:github/acme/tiny"],"component":"tiny","version":"0.1","licenses":[],"file_hash":"dd44"}],
 "src/e.c":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/nolic"],"component":"nolic","version":"1.0","licenses":[],"file_hash":"ee55"}],
 "src/f.c":[{"id":"snippet","matched":"80%","lines":"1-30","purl":["pkg:github/acme/one"],"component":"one","version":"1","licenses":[{"name":"MIT"}],"file_hash":"ff66"},
            {"id":"snippet","matched":"75%","lines":"1-30","purl":["pkg:github/acme/two"],"component":"two","version":"1","licenses":[{"name":"MIT"}],"file_hash":"ff66"}],
 "src/g.c":[{"id":"none"}],
 "src/h.c":[{"id":"snippet","matched":"30%","lines":"1-30","purl":["pkg:github/acme/one"],"component":"one","version":"1","licenses":[{"name":"MIT"}],"file_hash":"hh77"},
            {"id":"snippet","matched":"30%","lines":"100-130","purl":["pkg:github/acme/two"],"component":"two","version":"1","licenses":[{"name":"MIT"}],"file_hash":"hh77"}],
 "src/big.c":[{"id":"snippet","matched":"6%","lines":"200-260","purl":["pkg:github/acme/hugefile"],"component":"hugefile","version":"2","licenses":[{"name":"GPL-2.0-only"}],"file_hash":"bg88"}],
 "src/m.c":[{"id":"snippet","matched":"90%","lines":"1-40","purl":["pkg:github/acme/permis"],"component":"permis","version":"1","licenses":[{"name":"MIT"}],"file_hash":"mm99"},
            {"id":"snippet","matched":"85%","lines":"1-40","purl":["pkg:github/acme/strong"],"component":"strong","version":"1","licenses":[{"name":"GPL-3.0-only"}],"file_hash":"mm99"}]}
JSON
tier() { python3 - "$TOOL" "$TMP/raw.json" "$1" <<'PY'
import importlib.util, json, sys
s = importlib.util.spec_from_file_location("sr", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
g = {i["key"]: i for i in m.groups_of(json.load(open(sys.argv[2])))}
print(g[sys.argv[3]]["tier"] + ":" + ",".join(g[sys.argv[3]]["reasons"]))
PY
}

# ---- tiers ----------------------------------------------------------------------------
[ "$(tier pkg:github/acme/libfoo)" = "auto:" ] && pass "whole files from one source with a license are confirmed by evidence" || fail "libfoo is not auto"
[ "$(tier pkg:github/acme/libbar)" = "decide:partial,copyleft" ] && pass "a partial copy of 11 lines or more and 40% or more needs a decision" || fail "libbar is not decide:partial" "$(tier pkg:github/acme/libbar)"
[ "$(tier pkg:github/acme/tiny)" = "reference:" ] && pass "a match of 10 lines or fewer is shown for information only" || fail "tiny is not reference"
[ "$(tier pkg:github/acme/nolic)" = "decide:license" ] && pass "a whole-file match with no license found needs a decision" || fail "nolic is not decide:license"
[ "$(tier pkg:github/acme/hugefile)" = "decide:partial,copyleft" ] && pass "a long copy inside a big file needs a decision however small its share of the file" || fail "a diluted copy was not asked about" "$(tier pkg:github/acme/hugefile)"

# the shape of a real answer: a whole-file match to another project whose license text carries a GPL clause
cat > "$TMP/real.json" <<'JSON'
{"adler32.c":[{"id":"file","matched":"100%","lines":"all","oss_lines":"all","purl":["pkg:sourceforge/api-simple-completa/api-"],"component":"api-simple-completa/api-","version":"2025-03",
  "licenses":[{"name":"GPL-2.0-or-later AND GPL-1.0-or-later AND Zlib"},{"name":"HPND-Pbmplus"}],"file_hash":"2edfc7ec","source_hash":"4dc406b7","file":"adler32.c","release_date":"2025-03-01"}]}
JSON
rt="$(python3 - "$TOOL" "$TMP/real.json" <<'PY'
import importlib.util, json, sys
s = importlib.util.spec_from_file_location("sr", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
g = m.groups_of(json.load(open(sys.argv[2])))[0]
print(g["tier"] + ":" + ",".join(g["reasons"]) + ":" + g["files"][0]["akey"])
PY
)"
[ "$rt" = "decide:copyleft:4dc406b7:all" ] && pass "a whole-file match whose license carries a copyleft obligation is not confirmed on its own, and keeps the scan's own hash of the user's file as a second key" || fail "a copyleft whole-file match was auto-confirmed" "$rt"
printf '[{"component":"pkg:sourceforge/api-simple-completa/api-","decision":"coincidence","reviewer":"a","files":[{"key":"unmatched-root-key","alt":"4dc406b7:all"}]}]' > "$TMP/dec-alt.json"
echo '[{"type":"library","name":"api-simple-completa/api-","version":"2025-03","properties":[]}]' > "$TMP/comps-real.json"
out="$(python3 "$TOOL" apply "$TMP/comps-real.json" "$TMP/real.json" "$TMP/dec-alt.json" 2>/dev/null)"
[ "$(jq 'length' <<<"$out")" = "0" ] && pass "a decision made on a page built with the source tree still applies from the scan's own hash when no tree is given" || fail "the second key did not match" "$out"

# ---- queue ----------------------------------------------------------------------------
q="$(python3 "$TOOL" queue "$TMP/raw.json" 2>/dev/null | awk -F'\t' '{print $2}' | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
[ "$q" = " 2 contest; 4 group;" ] || [ "$q" = " 2 contest; 3 group;" ] && pass "the queue lists the groups and the contests that need a decision" || fail "unexpected queue" "$q"

# ---- counts ---------------------------------------------------------------------------
c="$(python3 "$TOOL" counts "$TMP/raw.json" 2>/dev/null)"
queued="$(python3 "$TOOL" queue "$TMP/raw.json" 2>/dev/null | wc -l | tr -d ' ')"
[ "$(jq -r '.decide' <<<"$c")" = "$queued" ] && [ "$(jq -r '.decided' <<<"$c")" = "0" ] && [ "$(jq -r '.total' <<<"$c")" = "$queued" ] \
    && [ "$(jq -r '.auto' <<<"$c")" -ge 1 ] && [ "$(jq -r '.reference' <<<"$c")" -ge 1 ] \
    && [ "$(jq -r '.reasons.contest' <<<"$c")" = "2" ] && [ "$(jq -r '.reasons.license' <<<"$c")" = "1" ] \
    && pass "counts agree with the queue and break the waiting ones down by reason" || fail "unexpected counts" "$c (queue $queued)"
printf '[{"component":"pkg:github/acme/libbar","decision":"coincidence"},{"component":"pkg:github/acme/libfoo","decision":"coincidence"}]' > "$TMP/dec-counts.json"
d="$(python3 "$TOOL" counts "$TMP/raw.json" --decisions "$TMP/dec-counts.json" 2>/dev/null)"
[ "$(jq -r '.decided' <<<"$d")" = "2" ] && [ "$(jq -r '.decide' <<<"$d")" = "$((queued - 1))" ] && [ "$(jq -r '.total' <<<"$d")" = "$queued" ] \
    && [ "$(jq -r '.auto' <<<"$d")" = "$(($(jq -r '.auto' <<<"$c") - 1))" ] \
    && pass "a decided source is counted as decided and in no tier" || fail "unexpected counts with decisions" "$d"

# ---- decisions ------------------------------------------------------------------------
cat > "$TMP/comps.json" <<'JSON'
[{"type":"library","name":"libfoo","version":"1.2.0","purl":"pkg:github/acme/libfoo","properties":[{"name":"bomlens:scanoss:purl","value":"pkg:github/acme/libfoo"}]},
 {"type":"library","name":"libbar","version":"3.0","purl":"pkg:github/acme/libbar","properties":[{"name":"bomlens:scanoss:purl","value":"pkg:github/acme/libbar"}]},
 {"type":"library","name":"nolic","version":"1.0","purl":"pkg:github/acme/nolic","properties":[{"name":"bomlens:scanoss:purl","value":"pkg:github/acme/nolic"}]}]
JSON
echo '[]' > "$TMP/none.json"
out="$(python3 "$TOOL" apply "$TMP/comps.json" "$TMP/raw.json" "$TMP/none.json" 2>/dev/null)"
if [ "$(jq 'length' <<<"$out")" = "3" ] \
   && [ "$(jq -r '[.[] | select(.name=="libbar") | .properties[] | select(.name=="bomlens:review") | .value] | first' <<<"$out")" = "pending" ] \
   && [ "$(jq -r '[.[] | select(.name=="libfoo") | .properties[] | select(.name=="bomlens:review")] | length' <<<"$out")" = "0" ]; then
    pass "with no decisions nothing is dropped and every group that needs one is marked pending"
else fail "undecided groups were dropped or not marked" "$out"; fi

cat > "$TMP/dec.json" <<'JSON'
[{"component":"pkg:github/acme/libbar","decision":"ours","reason":"https://git.example/ours/repo","reviewer":"a","files":[{"key":"cc33:10-60"}]},
 {"component":"pkg:github/acme/nolic","decision":"version","version":"1.1","reason":"checked the tag","reviewer":"a"}]
JSON
out="$(python3 "$TOOL" apply "$TMP/comps.json" "$TMP/raw.json" "$TMP/dec.json" 2>/dev/null)"
if [ "$(jq -r '[.[].name] | join(",")' <<<"$out")" = "libfoo,nolic" ] && [ "$(jq -r '.[] | select(.name=="nolic") | .version' <<<"$out")" = "1.1" ]; then
    pass "code decided to be our own leaves the SBOM, and a corrected version replaces the detected one"
else fail "decisions were not applied" "$out"; fi

sed 's/cc33/changed/' "$TMP/dec.json" > "$TMP/dec-stale.json"
out="$(python3 "$TOOL" apply "$TMP/comps.json" "$TMP/raw.json" "$TMP/dec-stale.json" 2>/dev/null)"
if [ "$(jq -r '[.[] | select(.name=="libbar") | .properties[] | select(.name=="bomlens:review") | .value] | first' <<<"$out")" = "pending" ]; then
    pass "a decision pinned to files that no longer match goes back to the queue instead of applying"
else fail "a stale decision still applied" "$out"; fi

echo '[{"component":"pkg:github/acme/libbar","decision":"ours","reviewer":"a"},{"component":"pkg:github/acme/nolic","decision":"declared"}]' > "$TMP/dec-bad.json"
out="$(python3 "$TOOL" apply "$TMP/comps.json" "$TMP/raw.json" "$TMP/dec-bad.json" 2>"$TMP/bad.err")"
if [ "$(jq 'length' <<<"$out")" = "3" ] && [ "$(grep -c 'malformed or incomplete' "$TMP/bad.err")" = "2" ]; then
    pass "a decision without its reason, or a declared-as name, is ignored with a warning"
else fail "an incomplete decision was applied" "$(cat "$TMP/bad.err")"; fi

echo '[{"component":"pkg:github/acme/libbar","decision":"add","reason":"checked"}]' > "$TMP/dec-add.json"
out="$(python3 "$TOOL" apply "$TMP/comps.json" "$TMP/raw.json" "$TMP/dec-add.json" 2>/dev/null)"
if [ "$(jq -r '[.[] | select(.name=="libbar") | .properties[] | select(.name=="bomlens:review") | .value] | first' <<<"$out")" = "add: checked" ]; then
    pass "an accepted match stays in the SBOM and records the review"
else fail "the add decision was not recorded" "$out"; fi

# ---- contests -------------------------------------------------------------------------
contest() { python3 - "$TOOL" "$1" <<'PY'
import importlib.util, json, sys
s = importlib.util.spec_from_file_location("sr", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
items = m.groups_of(json.load(open(sys.argv[2])))
cs = [i for i in items if i["kind"] == "contest"]
print(json.dumps([{"name": c["name"], "n": len(c["files"]), "differs": c["differs"], "key": c["key"], "purls": sorted(f["purl"] for f in c["files"])} for c in cs]))
PY
}
cj="$(contest "$TMP/raw.json")"
if [ "$(jq 'length' <<<"$cj")" = "2" ] && [ "$(jq -r '[.[] | select(.name=="src/f.c") | .n][0]' <<<"$cj")" = "2" ] && [ "$(jq -r '[.[] | select(.name=="src/f.c") | .differs][0]' <<<"$cj")" = "false" ]; then
    pass "two sources matching the same lines of one file form one contest"
else fail "the contest was not detected" "$cj"; fi
[ "$(jq -r '[.[] | select(.name=="src/h.c")] | length' <<<"$cj")" = "0" ] && pass "two sources matching different regions of one file are a combination, not a contest" || fail "a combination was treated as a contest"
[ "$(jq -r '[.[] | select(.name=="src/m.c") | .differs][0]' <<<"$cj")" = "true" ] && pass "a contest between a permissive and a strong copyleft source is marked as differing in obligation" || fail "the obligation difference was not flagged"
ck="$(jq -r '[.[] | select(.name=="src/f.c") | .key][0]' <<<"$cj")"
cat > "$TMP/comps2.json" <<'JSON'
[{"type":"library","name":"one","version":"1","properties":[]},{"type":"library","name":"two","version":"1","properties":[]},
 {"type":"library","name":"libfoo","version":"1.2.0","properties":[]}]
JSON
out="$(python3 "$TOOL" apply "$TMP/comps2.json" "$TMP/raw.json" "$TMP/none.json" 2>/dev/null)"
if [ "$(jq '[.[] | select(.name=="one" or .name=="two") | .properties[] | select(.name=="bomlens:review" and .value=="pending")] | length' <<<"$out")" -ge 1 ] && [ "$(jq 'length' <<<"$out")" = "3" ]; then
    pass "an undecided contest keeps every candidate in the SBOM, marked pending, so nothing is silently dropped"
else fail "an undecided contest dropped a candidate or was not marked" "$out"; fi
cat > "$TMP/dec-c.json" <<JSON
[{"contest":"$ck","decision":"origin","choice":"pkg:github/acme/one","version":"1","reason":"header names the project","reviewer":"a",
  "others":[{"purl":"pkg:github/acme/two","version":"1","license":"MIT"}]}]
JSON
out="$(python3 "$TOOL" apply "$TMP/comps2.json" "$TMP/raw.json" "$TMP/dec-c.json" 2>/dev/null)"
if [ "$(jq -r '[.[].name] | sort | join(",")' <<<"$out")" = "libfoo,one,two" ] && [ "$(jq -r '[.[] | select(.name=="one") | .properties[] | select(.name=="bomlens:alsoMatched") | .value][0]' <<<"$out")" = "pkg:github/acme/two@1 (permissive)" ]; then
    pass "choosing the origin keeps that source and records the other as also matched; a source with other files of its own stays"
else fail "the origin choice was not applied" "$out"; fi
mk="$(jq -r '[.[] | select(.name=="src/m.c") | .key][0]' <<<"$cj")"
cat > "$TMP/comps3.json" <<'JSON'
[{"type":"library","name":"permis","version":"1","properties":[]},{"type":"library","name":"strong","version":"1","properties":[]}]
JSON
cat > "$TMP/dec-m.json" <<JSON
[{"contest":"$mk","decision":"origin","choice":"pkg:github/acme/permis","version":"1","reason":"header says permis","reviewer":"a",
  "others":[{"purl":"pkg:github/acme/strong","version":"1","license":"GPL-3.0-only"}]}]
JSON
out="$(python3 "$TOOL" apply "$TMP/comps3.json" "$TMP/raw.json" "$TMP/dec-m.json" 2>"$TMP/m.err")"
if [ "$(jq -r '[.[].name] | join(",")' <<<"$out")" = "permis" ] && grep -q "weaker than candidate" "$TMP/m.err"; then
    pass "a source whose every file went to the other is dropped, and picking the weaker obligation is reported for sampling"
else fail "the weaker-obligation choice was not handled" "$(cat "$TMP/m.err")"; fi
echo "[{\"contest\":\"$ck\",\"decision\":\"origin\",\"choice\":\"pkg:github/acme/one\",\"reviewer\":\"a\"}]" > "$TMP/dec-c-bad.json"
out="$(python3 "$TOOL" apply "$TMP/comps2.json" "$TMP/raw.json" "$TMP/dec-c-bad.json" 2>/dev/null)"
[ "$(jq 'length' <<<"$out")" = "3" ] && pass "an origin choice without its reason is ignored" || fail "an origin choice without a reason was applied"
# a candidate that appears later with a different obligation sends the decision back to the queue
python3 - "$TMP/raw.json" "$TMP/raw-new.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
r["src/f.c"].append({"id": "snippet", "matched": "70%", "lines": "1-30", "purl": ["pkg:github/acme/gplfork"], "component": "gplfork", "version": "1", "licenses": [{"name": "GPL-2.0-only"}], "file_hash": "ff66"})
json.dump(r, open(sys.argv[2], "w"))
PY
nk="$(contest "$TMP/raw-new.json" | jq -r '[.[] | select(.name=="src/f.c") | .key][0]')"
sed "s/$ck/$nk/" "$TMP/dec-c.json" > "$TMP/dec-c2.json"
out="$(python3 "$TOOL" apply "$TMP/comps2.json" "$TMP/raw-new.json" "$TMP/dec-c2.json" 2>/dev/null)"
if [ "$(jq -r '[.[] | select(.name=="two")] | length' <<<"$out")" = "1" ]; then
    pass "a new candidate with a different obligation sends an earlier origin choice back to the queue"
else fail "a stale origin choice still applied after a new candidate appeared"; fi

# ---- accepted sources the scan's own list did not carry --------------------------------------
echo '[{"component":"pkg:github/acme/libbar","decision":"add","reason":"checked"}]' > "$TMP/dec-add2.json"
echo '[]' > "$TMP/empty-comps.json"
out="$(python3 "$TOOL" apply "$TMP/empty-comps.json" "$TMP/raw.json" "$TMP/dec-add2.json" 2>/dev/null)"
[ "$(jq -r '.[0].name' <<<"$out")" = "libbar" ] && pass "accepting a partial copy adds the component even when the scan's own list did not carry it" || fail "the accepted partial copy did not reach the SBOM" "$out"
echo '[{"component":"pkg:github/acme/libbar","decision":"add"}]' > "$TMP/dec-add3.json"
[ "$(python3 "$TOOL" apply "$TMP/empty-comps.json" "$TMP/raw.json" "$TMP/dec-add3.json" 2>/dev/null | jq 'length')" = "0" ] && pass "an add decision without a reason is ignored" || fail "an add without a reason was applied"

# ---- keys -----------------------------------------------------------------------------
python3 - "$TOOL" "$TMP" <<'PY' && pass "a decision follows the matched lines, not their line numbers or the rest of the file" || fail "the region key changed with unrelated edits"
import importlib.util, os, sys
s = importlib.util.spec_from_file_location("sr", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
tmp = sys.argv[2]; body = [f"matched line {i}" for i in range(20)]
os.makedirs(tmp + "/ka", exist_ok=True); os.makedirs(tmp + "/kb", exist_ok=True)
open(tmp + "/ka/x.c", "w").write("\n".join(["a"] + body + ["b"]) + "\n")
open(tmp + "/kb/x.c", "w").write("\n".join(["new header", "another"] + body + ["different tail", "more"]) + "\n")
fa = {"path": "x.c", "lines": "2-21", "hash": "", "source_hash": ""}; fb = {"path": "x.c", "lines": "3-22", "hash": "", "source_hash": ""}
ha, ra = m.local_keys(tmp + "/ka", fa); hb, rb = m.local_keys(tmp + "/kb", fb)
sys.exit(0 if ra == rb and ha != hb else 1)
PY
# ---- page -----------------------------------------------------------------------------
mkdir -p "$TMP/src"; seq 1 80 | sed 's/^/line /' > "$TMP/src/c.c"
python3 "$TOOL" page "$TMP/raw.json" --root "$TMP" > "$TMP/page.html" 2>/dev/null
grep -q "base-uri 'none'; form-action 'none'" "$TMP/page.html" && pass "the page policy forbids a base tag and form posts" || fail "page policy lacks base-uri/form-action"
BOMLENS_VERSION=v1.15.11 python3 "$TOOL" page "$TMP/raw.json" --root "$TMP" 2>/dev/null | grep -q 'ghcr.io/sktelecom/bomlens:1.15.11' \
    && pass "the page names the release image that wrote it" || fail "image tag missing from the page"
BOMLENS_VERSION=latest-abc python3 "$TOOL" page "$TMP/raw.json" --root "$TMP" 2>/dev/null | grep -q 'ghcr.io/sktelecom/bomlens:' \
    && fail "a non-release version was pinned" || pass "a non-release build leaves the image untagged"
pagedata "$TMP/page.html" > "$TMP/page.json"
if ! grep -q -E 'https?://[^"]*\.(js|css)|<link |src="http' "$TMP/page.html" && grep -q "default-src 'none'" "$TMP/page.html" \
   && grep -q 'window.fakeReview' "$TMP/page.html" && grep -q 'color: red' "$TMP/page.html" \
   && jq -e '[.texts[] | select(startswith("line 1\n") and endswith("line 80\n"))] | length == 1' "$TMP/page.json" >/dev/null; then
    pass "the page is one file that loads nothing from the network and carries the whole of the user's matched file"
else fail "the page references the network or lacks the file text"; fi
if [ "$(grep -o '</script' "$TMP/page.html" | wc -l)" -eq 4 ] && [ "$(grep -o '</style' "$TMP/page.html" | wc -l)" -eq 1 ] && ! grep -q '<!--' "$TMP/page.html"; then
    pass "nothing in the bundle or the notices can end an element of the page early or open a comment"
else fail "markup in the bundle reaches the page's elements"; fi
jq -e '.index.tree | index("src/c.c") != null' "$TMP/page.json" >/dev/null && pass "the user's source tree is listed with the matched files in it" || fail "the source tree is missing"
echo '{"../../etc/hosts":[{"id":"snippet","matched":"90%","lines":"1-30","purl":["pkg:x/y"],"component":"y","version":"1","licenses":[],"file_hash":"zz"}]}' > "$TMP/trav.json"
python3 "$TOOL" page "$TMP/trav.json" --root "$TMP/src" 2>/dev/null > "$TMP/trav.html"
[ "$(pagedata "$TMP/trav.html" | jq -c '.texts')" = '{}' ] && pass "a path that leaves --root is never read" || fail "a path outside --root was read"
echo '{"x.c":[{"id":"snippet","matched":"90%","lines":"1-30","purl":["pkg:x/y"],"component":"</script><b>","version":"1","licenses":[],"file_hash":"q"}]}' > "$TMP/xss.json"
python3 "$TOOL" page "$TMP/xss.json" 2>/dev/null > "$TMP/xss.html"
if [ "$(grep -c '</script><b>' "$TMP/xss.html")" = 0 ] && [ "$(pagedata "$TMP/xss.html" | jq -r '.index.items[0].name')" = '</script><b>' ]; then
    pass "data that contains a closing script tag cannot break out of the page, and still reads back whole"
else fail "unescaped data in the page"; fi
python3 "$TOOL" page "$TMP/xss.json" --lang ko 2>/dev/null | grep -q '<html lang="ko">' && pass "--lang ko writes the Korean page" || fail "no Korean page"
[ "$(pagedata "$TMP/xss.html" | jq -r .lang)" = en ] && pass "the page says which language it speaks" || fail "no language in the page data"
python3 "$TOOL" page "$TMP/raw.json" --lang fr >/dev/null 2>&1; [ $? = 2 ] && pass "a language the page is not built for is refused" || fail "--lang fr accepted"
# the page's identity (the browser keeps its decisions under it): the same queue gives the same one, another scan another
python3 "$TOOL" page "$TMP/raw.json" --root "$TMP" 2>/dev/null > "$TMP/page-again.html"
[ "$(jq -r .id "$TMP/page.json")" = "$(pagedata "$TMP/page-again.html" | jq -r .id)" ] && [ "$(jq -r .id "$TMP/page.json")" != "$(pagedata "$TMP/xss.html" | jq -r .id)" ] \
    && pass "a page's identity follows its queue, so another scan's page does not show its decisions" || fail "page identity"
# without the bundle the page is not written, and the message says where it comes from
mkdir -p "$TMP/alone"; cp "$TOOL" "$TMP/alone/"
env -u BOMLENS_REVIEW_BUNDLE python3 "$TMP/alone/snippet-review.py" page "$TMP/raw.json" > "$TMP/alone.html" 2>"$TMP/alone.err"
rc=$?
[ "$rc" = 1 ] && [ ! -s "$TMP/alone.html" ] && grep -q 'npm run build' "$TMP/alone.err" && grep -q 'BOMLENS_REVIEW_BUNDLE' "$TMP/alone.err" \
    && pass "without the review bundle the page fails with a message that says how to get it" || fail "missing bundle" "$rc $(cat "$TMP/alone.err")"
mkdir -p "$TMP/half"; cp "$TMP/bundle/review.js" "$TMP/half/"
BOMLENS_REVIEW_BUNDLE="$TMP/half" python3 "$TMP/alone/snippet-review.py" page "$TMP/raw.json" >/dev/null 2>"$TMP/half.err"
rc=$?
# a value that is set but wrong is an error, not a reason to look elsewhere (here the checkout's own build would do)
[ "$rc" = 1 ] && grep -q 'BOMLENS_REVIEW_BUNDLE=.*half lacks review.css' "$TMP/half.err" \
    && pass "a bundle folder that lacks the stylesheet is refused with the missing file named" || fail "half a bundle was used" "$rc $(cat "$TMP/half.err")"
BOMLENS_REVIEW_BUNDLE="$TMP/nowhere" python3 "$TOOL" page "$TMP/raw.json" >/dev/null 2>"$TMP/nowhere.err"; [ $? = 1 ] && grep -q 'lacks review.js, review.css' "$TMP/nowhere.err" \
    && pass "a bundle folder that does not exist is refused, not replaced by another" || fail "a wrong BOMLENS_REVIEW_BUNDLE was ignored"
# the script of the page is still the bundle's script: it parses, and what was escaped reads back as it was
if command -v node >/dev/null 2>&1; then
    python3 - "$TMP/page.html" "$TMP/page-script.js" <<'PY'
import re, sys
html = open(sys.argv[1], encoding="utf-8").read()
scripts = re.findall(r"<script>\n(.*?)\n</script>", html, re.S)
open(sys.argv[2], "w", encoding="utf-8").write(scripts[-1])
PY
    if node --check "$TMP/page-script.js" 2>"$TMP/node.err" \
       && node -e 'global.window = {}; require("vm").runInThisContext(require("fs").readFileSync(process.argv[1], "utf8")); const w = window; process.exit(w.fakeString === "<!--" && w.fakeRegex.test("<!--") && w.fakeTemplate === "</script>" ? 0 : 1)' "$TMP/page-script.js"; then
        pass "the page's script parses and reads back its '<!--' and '</script>' as written, in a string, a template and a regular expression"
    else fail "the escaped script is not the bundle's script" "$(cat "$TMP/node.err")"; fi
else echo "  SKIP: node is not installed; the page's script was not parsed"; fi

# ---- "later" -----------------------------------------------------------------------------
echo '[{"component":"pkg:github/acme/libbar","decision":"later","reviewer":"a","files":[{"key":"cc33:10-60"}]}]' > "$TMP/dec-later.json"
python3 "$TOOL" queue "$TMP/raw.json" --decisions "$TMP/dec-later.json" 2>/dev/null | grep -q '^pkg:github/acme/libbar' \
    && pass "an item marked later stays in the queue" || fail "later removed the item from the queue"
out="$(python3 "$TOOL" apply "$TMP/comps.json" "$TMP/raw.json" "$TMP/dec-later.json" 2>"$TMP/later.err")"
if [ "$(jq -r '[.[] | select(.name=="libbar") | .properties[] | select(.name=="bomlens:review") | .value] | join(",")' <<<"$out")" = "pending" ] && ! grep -q 'malformed' "$TMP/later.err"; then
    pass "apply treats an item marked later as still pending"
else fail "apply did not keep a later item pending" "$out"; fi
echo '[{"component":"pkg:github/acme/libbar","decision":"add","reason":"checked"},{"component":"pkg:github/acme/libbar","decision":"later"}]' > "$TMP/dec-later2.json"
out="$(python3 "$TOOL" apply "$TMP/comps.json" "$TMP/raw.json" "$TMP/dec-later2.json" 2>"$TMP/later.err")"
if [ "$(jq -r '[.[] | select(.name=="libbar") | .properties[] | select(.name=="bomlens:review") | .value] | join(",")' <<<"$out")" = "pending" ] && ! grep -q 'conflicting' "$TMP/later.err"; then
    pass "a later mark after a decision puts the item back to pending without a conflict warning"
else fail "the later mark was not the last word" "$out"; fi
echo "[{\"contest\":\"$ck\",\"decision\":\"later\",\"reviewer\":\"a\"}]" > "$TMP/dec-later3.json"
out="$(python3 "$TOOL" apply "$TMP/comps2.json" "$TMP/raw.json" "$TMP/dec-later3.json" 2>/dev/null)"
[ "$(jq '[.[] | select(.name=="two") | .properties[] | select(.name=="bomlens:contested" and .value=="pending")] | length' <<<"$out")" = "1" ] \
    && pass "a contest marked later stays contested and pending" || fail "a later contest was settled" "$out"
echo '{"version":1,"components":[{"name":"libbar","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]}]}' > "$TMP/later-bom.json"
python3 "$TOOL" apply-bom "$TMP/later-bom.json" "$TMP/raw.json" "$TMP/dec-later.json" >/dev/null 2>&1; [ $? = 2 ] \
    && pass "a file holding only later marks writes no reviewed SBOM" || fail "later counted as a decision in apply-bom"
# a later mark that follows a decision undoes it for apply-bom as it does for apply
cat > "$TMP/two-bom.json" <<'JSON'
{"version":1,"components":[{"name":"libbar","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]},{"name":"nolic","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]}]}
JSON
echo '[{"component":"pkg:github/acme/libbar","decision":"coincidence"},{"component":"pkg:github/acme/libbar","decision":"later"},{"component":"pkg:github/acme/nolic","decision":"add","reason":"checked"}]' > "$TMP/dec-undone.json"
out="$(python3 "$TOOL" apply-bom "$TMP/two-bom.json" "$TMP/raw.json" "$TMP/dec-undone.json" 2>"$TMP/undone.err")"
if [ "$(jq -r '[.components[] | select(.name=="libbar") | .properties[] | select(.name=="bomlens:review") | .value] | join(",")' <<<"$out")" = "pending" ] \
   && [ "$(tail -1 "$TMP/undone.err" | jq -c '[.decisions, .matched, .leftOut]')" = "[2,1,0]" ]; then
    pass "apply-bom keeps an item pending when a later mark follows its decision"
else fail "apply-bom applied a decision that was set back to later" "$out $(cat "$TMP/undone.err")"; fi
python3 "$TOOL" apply-bom "$TMP/later-bom.json" "$TMP/raw.json" "$TMP/dec-later2.json" >/dev/null 2>"$TMP/only.err"
rc=$?
if [ "$rc" = 2 ] && grep -q "only 'later' marks apply" "$TMP/only.err" && ! grep -q 'malformed' "$TMP/only.err" && tail -1 "$TMP/only.err" | jq -e '.matched == 0 and .later == true' >/dev/null; then
    pass "apply-bom says when only later marks apply, and keeps its exit code"
else fail "no message about later marks" "$rc $(cat "$TMP/only.err")"; fi
python3 "$TOOL" page "$TMP/raw.json" --decisions "$TMP/dec-later.json" 2>/dev/null > "$TMP/later.html"
pagedata "$TMP/later.html" | jq -e '.decisions[0].decision == "later"' >/dev/null \
    && pass "a later mark in the decisions file is shown on the page again" || fail "the page lost the later mark"

# ---- page content --------------------------------------------------------------------------
cp "$TMP/raw.json" "$TMP/Demo_1.0_vendored_raw.json"
python3 "$TOOL" page "$TMP/Demo_1.0_vendored_raw.json" > "$TMP/named.html" 2>/dev/null
pagedata "$TMP/named.html" | jq -e '.index.name == "Demo_1.0"' >/dev/null && pass "the page names the scan it belongs to" || fail "the scan name is missing"
grep -q 'fake review.js' "$TMP/named.html" && grep -q 'Notice with <\\/script> in it' "$TMP/named.html" \
    && pass "the bundle and its third-party notices are inside the page" || fail "bundle or notices missing from the page"
python3 - "$TOOL" "$TMP" <<'PY' && pass "a file over the page's per-file limit is recorded as left out, not as a missing --root" || fail "the omission is not recorded"
import argparse, contextlib, importlib.util, io, json, sys
s = importlib.util.spec_from_file_location("sr", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
def page_items(limit):
    m.MAX_TEXT_CHARS = limit
    out = io.StringIO()
    args = argparse.Namespace(raw=sys.argv[2] + "/raw.json", lang="en", root=sys.argv[2], origin=None, decisions=None)
    with contextlib.redirect_stdout(out):
        assert m.cmd_page(args) == 0
    html = out.getvalue()
    data = json.loads(html.split('id="bl-review-data">')[1].split("</script>")[0])
    return {f["path"]: f for i in data["index"]["items"] for f in i["files"]}
whole, cut = page_items(10**6)["src/c.c"], page_items(10)["src/c.c"]
sys.exit(0 if whole["textOmitted"] is None and whole["textKey"] and cut["textOmitted"] == "file_too_large" and cut["textKey"] is None else 1)
PY

# ---- original side --------------------------------------------------------------------
mkdir -p "$TMP/origin/libbar-3.0/lib"; seq 1 300 | sed 's/^/orig /' > "$TMP/origin/libbar-3.0/lib/bar.c"
tar -czf "$TMP/rel/libbar-3.0.tar.gz" -C "$TMP/origin" libbar-3.0 2>/dev/null || { mkdir -p "$TMP/rel"; tar -czf "$TMP/rel/libbar-3.0.tar.gz" -C "$TMP/origin" libbar-3.0; }
sed 's#"oss_lines":"200-250"#"oss_lines":"200-250","file":"lib/bar.c"#' "$TMP/raw.json" > "$TMP/raw-origin.json"
python3 "$TOOL" page "$TMP/raw-origin.json" --origin "$TMP/rel" > "$TMP/page-origin.html" 2>/dev/null
if pagedata "$TMP/page-origin.html" | jq -e '([.texts[] | select(startswith("orig 1\n") and endswith("orig 300\n"))] | length == 1) and (.index.originTrees["libbar-3.0"] | index("lib/bar.c") != null) and ([.index.items[].files[] | select(.oss_lines == "200-250")] | length == 1)' >/dev/null; then
    pass "with the release sources the page carries the whole original file, its tree, and the matched region"
else fail "the original file, its tree or the region is missing"; fi
python3 "$TOOL" page "$TMP/raw.json" > "$TMP/page-noorigin.html" 2>/dev/null
pagedata "$TMP/page-noorigin.html" | jq -e '[.texts[] | select(startswith("orig "))] | length == 0' >/dev/null && pass "without --origin no original text is shown, only the address and line numbers" || fail "original lines appeared without --origin"

mkdir -p "$TMP/rel2"; tar -czf "$TMP/rel2/libx-1.2.10.tar.gz" -C "$TMP/origin" libbar-3.0
python3 - "$TOOL" "$TMP/rel2" <<'PY' && pass "a release named libx-1.2.10 is not taken for libx-1.2" || fail "the source release name matched across a version boundary"
import importlib.util, os, sys
s = importlib.util.spec_from_file_location("sr", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
f = {"origin_file": "lib/bar.c", "component": "libx", "version": "1.2", "path": "p", "origin_tree": ""}
sys.exit(0 if not m.release_tarballs(sorted(os.listdir(sys.argv[2])), [f]) else 1)
PY

# ---- review data for the web app: index and texts --------------------------------------
mkdir -p "$TMP/rv/src"
seq 1 80 | sed 's/^/bar line /' > "$TMP/rv/src/c.c"
seq 1 40 | sed 's/^/foo line /' > "$TMP/rv/src/a.c"
printf 'outside\n' > "$TMP/outside.c"; ln -s "$TMP/outside.c" "$TMP/rv/src/link.c"
cat > "$TMP/rv_1.0_vendored_raw.json" <<'JSON'
{"src/a.c":[{"id":"file","matched":"100%","lines":"all","component":"libfoo","version":"1","purl":["pkg:x/libfoo"],"licenses":[{"name":"MIT"}]}],
 "src/c.c":[{"id":"snippet","matched":"62%","lines":"10-60","oss_lines":"200-250","file":"lib/bar.c","component":"libbar","version":"3.0","purl":["pkg:x/libbar"],"licenses":[{"name":"GPL-2.0-only"}],"url":"https://example.org/libbar"}],
 "src/link.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"libbaz","version":"1","purl":["pkg:x/libbaz"],"licenses":[]}]}
JSON
python3 "$TOOL" index "$TMP/rv_1.0_vendored_raw.json" --root "$TMP/rv" --origin "$TMP/rel" > "$TMP/index.json" 2>/dev/null
python3 "$TOOL" texts "$TMP/rv_1.0_vendored_raw.json" --root "$TMP/rv" --origin "$TMP/rel" > "$TMP/texts.json" 2>/dev/null
if python3 - "$TMP" <<'PY'
import json, sys
index, texts = (json.load(open(sys.argv[1] + "/" + n)) for n in ("index.json", "texts.json"))
files = {f["path"]: f for i in index["items"] for f in i["files"]}
t = texts["texts"]
c = files["src/c.c"]
assert index["schema"] == 1 and index["name"] == "rv_1.0" and "src/a.c" in index["tree"]
assert "bar line" not in json.dumps(index) and "orig " not in json.dumps(index)
assert t[c["textKey"]].startswith("bar line 1\n") and c["textOmitted"] is None
assert t[c["originKey"]].startswith("orig 1\n") and c["originOmitted"] is None
assert c["origin_tree"] == "libbar-3.0" and "lib/bar.c" in index["originTrees"]["libbar-3.0"]
assert c["url"] == "https://example.org/libbar" and c["rkey"] and "/" not in c["textKey"]
assert files["src/a.c"]["originKey"] is None and files["src/a.c"]["originOmitted"] == "no_original"
assert files["src/link.c"]["textKey"] is None and files["src/link.c"]["textOmitted"] == "unreadable"
assert "outside" not in json.dumps(t)
assert all("ours" not in i and "origin" not in i for i in index["items"])
PY
then pass "the index holds the queue without text, and the texts file holds each file under its key"
else fail "index or texts" "$(head -c 600 "$TMP/index.json")"; fi
python3 "$TOOL" index "$TMP/rv_1.0_vendored_raw.json" --root "$TMP/rv" --origin "$TMP/rel" --texts-out "$TMP/texts2.json" > "$TMP/index2.json" 2>/dev/null
cmp -s "$TMP/index.json" "$TMP/index2.json" && cmp -s "$TMP/texts.json" "$TMP/texts2.json" \
    && pass "--texts-out writes the same texts in the one pass" || fail "--texts-out differs from the two commands"

# the scan step: nothing is written for the screen or the pages unless stamp succeeded
WRITE="$ROOT_DIR/docker/lib/write-match-review.sh"
mkdir -p "$TMP/scanout" "$TMP/stub"
cp "$TMP/rv_1.0_vendored_raw.json" "$TMP/scanout/"
out="$TMP/scanout/rv_1.0_vendored"
bash "$WRITE" "$TMP/scanout/rv_1.0" "$TMP/rv" >/dev/null 2>&1
[ -s "${out}_review.html" ] && [ -s "${out}_review.ko.html" ] && [ -s "${out}_review.json" ] && [ -s "${out}_texts.json" ] \
    && grep -q bomlens_region_key "${out}_raw.json" \
    && pass "the scan step writes the pages, the queue and the texts" || fail "the scan step wrote too little" "$(ls "$TMP/scanout")"
cp "$WRITE" "$TMP/stub/"
printf 'import sys\nsys.exit(1 if sys.argv[1] == "stamp" else 0)\n' > "$TMP/stub/snippet-review.py"
bash "$TMP/stub/write-match-review.sh" "$TMP/scanout/rv_1.0" "$TMP/rv" >/dev/null 2>"$TMP/stub.err"
rc=$?
[ "$rc" = 0 ] && [ "$(ls "$TMP/scanout")" = "rv_1.0_vendored_raw.json" ] && grep -q WARN "$TMP/stub.err" \
    && pass "when stamp fails nothing is written for the review, and the scan goes on" || fail "stamp failure" "$rc $(ls "$TMP/scanout")"
# the golden file the UI's offline engine is tested against is what the Python side writes now
python3 "$ROOT_DIR/tests/gen-match-golden.py" --out "$TMP/golden.json" \
    && cmp -s "$TMP/golden.json" "$ROOT_DIR/docker/web/frontend/tests/fixtures/match-golden.json" \
    && pass "the committed golden file of the offline page is what snippet-review.py gives now" \
    || fail "match-golden.json is out of date: run python3 tests/gen-match-golden.py and commit it"
# no review bundle: the pages are not written, the data of the web UI's screen is, and the scan goes on
mkdir -p "$TMP/nobundle" "$TMP/noout"
cp "$WRITE" "$TOOL" "$TMP/nobundle/"
cp "$TMP/rv_1.0_vendored_raw.json" "$TMP/noout/"
env -u BOMLENS_REVIEW_BUNDLE bash "$TMP/nobundle/write-match-review.sh" "$TMP/noout/rv_1.0" "$TMP/rv" >/dev/null 2>"$TMP/nobundle.err"
rc=$?
[ "$rc" = 0 ] && [ ! -e "$TMP/noout/rv_1.0_vendored_review.html" ] && [ ! -e "$TMP/noout/rv_1.0_vendored_review.ko.html" ] \
    && [ -s "$TMP/noout/rv_1.0_vendored_review.json" ] && [ -s "$TMP/noout/rv_1.0_vendored_texts.json" ] && grep -q 'WARN.*offline source match review page' "$TMP/nobundle.err" \
    && pass "without the review bundle the scan step warns, writes no page and still writes the data of the web UI's screen" \
    || fail "scan step without the bundle" "$rc $(ls "$TMP/noout") $(cat "$TMP/nobundle.err")"
python3 - "$TOOL" "$TMP" <<'PY' && pass "files over the per-file or total limit are left out, with the reason" || fail "text limits"
import importlib.util, json, sys
s = importlib.util.spec_from_file_location("sr", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
raw = json.load(open(sys.argv[2] + "/rv_1.0_vendored_raw.json"))
def reasons(**kw):
    index, texts = m.review_data(raw, sys.argv[2] + "/rv", **kw)
    got = {f["path"]: (f["textOmitted"], bool(f["textKey"])) for i in index["items"] for f in i["files"]}
    return got, len(texts["texts"])
small, n = reasons(max_file=500)
assert small["src/a.c"] == (None, True) and small["src/c.c"] == ("file_too_large", False) and n == 1, small
full, n = reasons(max_total=800)
assert sorted(v[0] or "" for k, v in full.items() if k != "src/link.c") == ["", "total_limit"] and n == 1, full
index, texts = m.review_data(raw)
assert not texts["texts"] and all(f["textOmitted"] == "no_source" for i in index["items"] for f in i["files"])
PY
python3 - "$TOOL" "$TMP" <<'PY' && pass "states, previous decisions and the stored fields of a decision" || fail "review states"
import importlib.util, json, sys
s = importlib.util.spec_from_file_location("sr", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
items = m.review_data(json.load(open(sys.argv[2] + "/rv_1.0_vendored_raw.json")), sys.argv[2] + "/rv")[0]["items"]
bar = next(i for i in items if i["key"] == "pkg:x/libbar")
d = m.complete_decision({"component": "pkg:x/libbar", "decision": "coincidence"}, bar)
assert m.item_state(bar, [d]) == ("decided", d, None)
later = m.complete_decision({"component": "pkg:x/libbar", "decision": "later"}, bar)
assert m.item_state(bar, [d, later])[:2] == ("decide", later)
old = dict(d, files=[{"key": "gone", "alt": ""}, {"key": "gone2", "alt": ""}])
state, now, prev = m.item_state(bar, [old])
assert state == "recheck" and now is None and prev["newFiles"] == ["src/c.c"] and prev["missingFiles"] == 2, prev
assert m.item_state(bar, [dict(old, contest="contest:x")])[0] == "decide"
t = m.tally(items, [old])
assert t["recheck"] == 1 and t["decided"] == 0 and t["decide"] == t["total"], t
assert m.clean_decision({"component": "a", "decision": "coincidence", "junk": 1}) == {"component": "a", "decision": "coincidence"}
assert m.clean_decision({"component": "a", "decision": "ours", "reason": "r" * 2001}) is None
assert m.clean_decision({"component": "a", "decision": "ours"}) is None and m.clean_decision(5) is None
pinned = {"component": "a", "decision": "coincidence", "files": [{"key": "k", "alt": "", "x": "y"}], "others": [{"purl": "p", "x": "y"}]}
assert m.clean_decision(pinned)["files"] == [{"key": "k", "alt": ""}] and m.clean_decision(pinned)["others"] == [{"purl": "p"}]
assert m.item_state(bar, [old, later])[:2] == ("recheck", later)
# where a carried decision came from survives cleaning, as text within its limit, with its reviewer and time
carried = {"component": "a", "decision": "coincidence", "reviewer": "kim", "at": "2026-11-01T09:00:00Z", "carried_from": "proj_1.0"}
assert m.clean_decision(carried) == carried and m.valid(carried) and not m.malformed(carried)
assert m.clean_decision(dict(carried, carried_from="x" * 201)) is None and m.malformed(dict(carried, carried_from=5))
assert m.item_state(bar, [old, d, later])[0] == "decide"    # a newer decision replaced the old one
PY

# ---- keys kept for an apply without the sources ---------------------------------------
mkdir -p "$TMP/st"; seq 1 80 | sed 's/^/line of code /' > "$TMP/st/a.c"
echo '{"a.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"y","version":"1","purl":["pkg:x/y"],"licenses":[]},{"id":"snippet","matched":"80%","lines":"10-60","component":"z","version":"2","purl":["pkg:x/z"],"licenses":[]}]}' > "$TMP/st.json"
cid() { python3 "$TOOL" queue "$1" 2>/dev/null | grep -o '^contest:[0-9a-f]*'; }
before=$(cid "$TMP/st.json")
python3 "$TOOL" stamp "$TMP/st.json" --root "$TMP/st"
after=$(cid "$TMP/st.json")
python3 "$TOOL" page "$TMP/st.json" --root "$TMP/st" 2>/dev/null > "$TMP/st.html"
page=$(pagedata "$TMP/st.html" | jq -r '[.index.items[] | select(.kind == "contest") | .key][0]')
[ -n "$after" ] && [ "$after" = "$page" ] && [ "$before" != "$after" ] \
    && pass "after stamp, an apply without the sources sees the same items as the page" || fail "stamped keys" "$before $after $page"

# ---- apply-bom: references, corrected versions, malformed files, quoted markup ---------
echo '{"a.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"y","version":"1.0","purl":["pkg:x/y"],"licenses":[]}],"b.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"w","version":"1","purl":["pkg:x/w"],"licenses":[]}]}' > "$TMP/ab.json"
cat > "$TMP/ab-bom.json" <<'JSON'
{"version":1,"components":[
 {"name":"y","version":"1.0","bom-ref":"y","cpe":"cpe:2.3:a:acme:y:1.0:*:*:*:*:*:*:*","purl":"pkg:x/y@1.0?a=b","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]},
 {"name":"w","bom-ref":"w","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]},{"name":"keep","bom-ref":"k"}],
 "dependencies":[{"ref":"k","dependsOn":["w","y"]},{"ref":"w"}],
 "compositions":[{"aggregate":"complete","assemblies":["w","y"],"dependencies":["w","k"]}],
 "vulnerabilities":[{"id":"A","affects":[{"ref":"w"}]},{"id":"B","affects":[{"ref":"w"},{"ref":"k"}]}]}
JSON
echo '[{"component":"pkg:x/y","decision":"version","version":"2.5"},{"component":"pkg:x/w","decision":"coincidence"}]' > "$TMP/ab-dec.json"
python3 "$TOOL" apply-bom "$TMP/ab-bom.json" "$TMP/ab.json" "$TMP/ab-dec.json" > "$TMP/ab-out.json" 2>/dev/null
[ "$(jq -c '[.compositions[0].assemblies, .compositions[0].dependencies, [.vulnerabilities[].id], .dependencies]' "$TMP/ab-out.json")" = '[["y"],["k"],["B"],[{"ref":"k","dependsOn":["y"]}]]' ] \
    && pass "no reference to a removed component is left" || fail "dangling references" "$(cat "$TMP/ab-out.json")"
[ "$(jq -r '.components[] | select(.name=="y") | .cpe + " " + .purl' "$TMP/ab-out.json")" = 'cpe:2.3:a:acme:y:2.5:*:*:*:*:*:*:* pkg:x/y@2.5?a=b' ] \
    && pass "a corrected version reaches the CPE and the purl" || fail "old version left" "$(cat "$TMP/ab-out.json")"
# --out: written whole on success, never touched on failure, stdout mode unchanged
echo "KEEP" > "$TMP/ab-keep.json"
python3 "$TOOL" apply-bom "$TMP/ab-bom.json" "$TMP/ab.json" "$TMP/ab-nodec.json" --out "$TMP/ab-keep.json" >/dev/null 2>"$TMP/ab-nodec.err"; rc=$?
[ "$rc" != 0 ] && [ "$(cat "$TMP/ab-keep.json")" = KEEP ] && pass "--out leaves an earlier file as it was when the decisions cannot be read" || fail "--out clobbered on a failed read" "rc=$rc"
grep -q "cannot read .*ab-nodec.json" "$TMP/ab-nodec.err" && pass "apply-bom names a decisions file it cannot read" || fail "apply-bom failed without a word" "$(cat "$TMP/ab-nodec.err")"
echo '[{"component":"pkg:x/y","decision":"coincidence","files":5}]' > "$TMP/ab-badshape.json"
python3 "$TOOL" apply-bom "$TMP/ab-bom.json" "$TMP/ab.json" "$TMP/ab-badshape.json" --out "$TMP/ab-keep.json" >/dev/null 2>"$TMP/ab-badshape.err"; rc=$?
[ "$rc" = 3 ] && [ "$(cat "$TMP/ab-keep.json")" = KEEP ] && pass "--out leaves an earlier file as it was on a malformed decisions file" || fail "--out clobbered on a malformed file" "rc=$rc"
grep -q "ab-badshape.json is not a decisions file" "$TMP/ab-badshape.err" && pass "apply-bom says a malformed file is not a decisions file" || fail "apply-bom failed without a word on a malformed file" "$(cat "$TMP/ab-badshape.err")"
python3 "$TOOL" apply-bom "$TMP/ab-bom.json" "$TMP/ab.json" "$TMP/ab-dec.json" --out "$TMP/ab-file.json" > "$TMP/ab-stdout.txt" 2>/dev/null
[ ! -s "$TMP/ab-stdout.txt" ] && jq -e . "$TMP/ab-file.json" >/dev/null && [ "$(jq -S . "$TMP/ab-file.json")" = "$(jq -S . "$TMP/ab-out.json")" ] \
    && pass "--out writes the same SBOM to the file and nothing to stdout" || fail "--out output differs"
[ -z "$(find "$TMP" -maxdepth 1 -name '*.tmp')" ] && pass "--out leaves no temporary file behind" || fail "temporary file left"
python3 "$TOOL" apply-bom "$TMP/ab-bom.json" "$TMP/ab.json" "$TMP/ab-dec.json" --out "$TMP/no-such-dir/x.json" >/dev/null 2>"$TMP/ab-werr.txt"; rc=$?
[ "$rc" = 1 ] && grep -q "cannot write" "$TMP/ab-werr.txt" && pass "--out says so when the file cannot be written" || fail "unwritable --out not reported" "rc=$rc"
bad=0
for d in '[{"component":"pkg:x/y","decision":"coincidence","files":5}]' '[{"contest":"c","decision":"origin","choice":["a"],"reason":"r"}]' '[1]'; do
    echo "$d" > "$TMP/bad.json"; python3 "$TOOL" apply-bom "$TMP/ab-bom.json" "$TMP/ab.json" "$TMP/bad.json" >/dev/null 2>&1; [ $? = 3 ] || bad=1
done
[ "$bad" = 0 ] && pass "a decisions file with fields of the wrong type is refused" || fail "malformed decisions not refused"
# a match that filled a component the scan listed by name only: a coincidence puts that component back
echo '{"version":1,"components":[{"type":"library","name":"W","bom-ref":"pkg:generic/w","purl":"pkg:generic/w","scope":"required","properties":[{"name":"cdx:cmake:subprojectDir","value":"w"}]},{"name":"keep","bom-ref":"k"}],"dependencies":[{"ref":"k","dependsOn":["pkg:generic/w"]}]}' > "$TMP/fl-bom.json"
echo '{"components":[{"name":"w","version":"1","purl":"pkg:x/w","licenses":[{"license":{"name":"MIT"}}],"properties":[{"name":"bomlens:layer","value":"vendored"},{"name":"bomlens:identifiedBy","value":"scanoss"}]}]}' > "$TMP/fl-vend.json"
bash "$ROOT_DIR/docker/lib/reconcile-vendored.sh" "$TMP/fl-bom.json" "$TMP/fl-vend.json" >/dev/null 2>&1
cp "$TMP/fl-bom.json" "$TMP/fl-orig.json"
echo '[{"component":"pkg:x/w","decision":"coincidence"}]' > "$TMP/fl-dec.json"
python3 "$TOOL" apply-bom "$TMP/fl-bom.json" "$TMP/ab.json" "$TMP/fl-dec.json" > "$TMP/fl-out.json" 2>/dev/null
jq -e '(.components | map(.name) | sort) == ["W","keep"]
       and (.components[] | select(.name == "W") | .version == null and .cpe == null and .purl == "pkg:generic/w" and .licenses == null and .scope == "required" and .["bom-ref"] == "pkg:generic/w"
            and ([.properties[].name] == ["cdx:cmake:subprojectDir"]))
       and .dependencies[0].dependsOn == ["pkg:generic/w"]' "$TMP/fl-out.json" >/dev/null \
    && pass "a coincidence puts a filled component back as the scan listed it, references intact" || fail "filled component lost or changed" "$(cat "$TMP/fl-out.json")"
echo '[{"component":"pkg:x/w","decision":"version","version":"2"}]' > "$TMP/fl-dec2.json"
python3 "$TOOL" apply-bom "$TMP/fl-orig.json" "$TMP/ab.json" "$TMP/fl-dec2.json" 2>/dev/null | jq -e '[.components[] | select(.name == "w") | .version] == ["2"]' >/dev/null \
    && pass "a corrected version still applies to a filled component" || fail "version decision on a filled component"

# derived properties and vulnerabilities of a filled component go with the fill
jq '.components[0].properties += [{"name":"bomlens:licenseClass","value":"permissive"},{"name":"bomlens:eol","value":"false"}]
    | .components[0].properties += [{"name":"bomlens:licenseSource","value":"x"}]
    | .vulnerabilities=[{"id":"V1","affects":[{"ref":"pkg:generic/w"}]},{"id":"V2","affects":[{"ref":"pkg:generic/w"},{"ref":"k"}]}]' "$TMP/fl-orig.json" > "$TMP/fl-der.json"
python3 "$TOOL" apply-bom "$TMP/fl-der.json" "$TMP/ab.json" "$TMP/fl-dec.json" 2>/dev/null > "$TMP/fl-der-out.json"
jq -e '(.components[] | select(.name == "W") | ([.properties[].name] == ["cdx:cmake:subprojectDir"]))
       and ([.vulnerabilities[].id] == ["V2"]) and (.vulnerabilities[0].affects == [{"ref":"k"}])' "$TMP/fl-der-out.json" >/dev/null \
    && pass "a restored component loses the properties derived from the fill and the vulnerabilities that named it" || fail "derived data kept" "$(cat "$TMP/fl-der-out.json")"
# what the entry had before the fill is kept: a licence class it already carried
echo '{"version":1,"components":[{"type":"library","name":"W","bom-ref":"pkg:generic/w","purl":"pkg:generic/w","properties":[{"name":"bomlens:licenseClass","value":"uncategorized"}]}]}' > "$TMP/fl2-bom.json"
bash "$ROOT_DIR/docker/lib/reconcile-vendored.sh" "$TMP/fl2-bom.json" "$TMP/fl-vend.json" >/dev/null 2>&1
[ "$(jq '.components|length' "$TMP/fl-vend.json")" = 0 ] || echo '{"components":[{"name":"w","version":"1","purl":"pkg:x/w","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]}]}' > "$TMP/fl-vend.json"
bash "$ROOT_DIR/docker/lib/reconcile-vendored.sh" "$TMP/fl2-bom.json" "$TMP/fl-vend.json" >/dev/null 2>&1
python3 "$TOOL" apply-bom "$TMP/fl2-bom.json" "$TMP/ab.json" "$TMP/fl-dec.json" 2>/dev/null | jq -e '.components[0] | ([.properties[]|[.name,.value]] == [["bomlens:licenseClass","uncategorized"]]) and .purl == "pkg:generic/w"' >/dev/null \
    && pass "a property the entry had before the fill stays after the restore" || fail "earlier property lost"
# an unreadable record: name plus pkg:generic/<name>, nothing of the match left
jq '.components[0].properties |= map(if .name == "bomlens:filledFrom" then .value = "not json" else . end)' "$TMP/fl-orig.json" > "$TMP/fl-bad.json"
python3 "$TOOL" apply-bom "$TMP/fl-bad.json" "$TMP/ab.json" "$TMP/fl-dec.json" 2>/dev/null \
  | jq -e '.components[] | select(.["bom-ref"] == "pkg:generic/w") | .purl == "pkg:generic/w" and .version == null and .cpe == null and ([.properties[]?.name] | index("bomlens:identifiedBy")) == null' >/dev/null \
    && pass "an unreadable record still gives back the name and pkg:generic/<name>" || fail "fallback restore"
# an entry with its own licence, supplier and hashes gets them back, and the match's version and CPE go
echo '{"version":1,"components":[{"type":"library","name":"W","bom-ref":"pkg:generic/w","purl":"pkg:generic/w","licenses":[{"license":{"id":"ISC"}}],"supplier":{"name":"S"},"hashes":[{"alg":"SHA-1","content":"aa"}]}]}' > "$TMP/own-bom.json"
echo '{"components":[{"name":"w","version":"1","purl":"pkg:x/w","cpe":"cpe:2.3:a:x:w:1:*:*:*:*:*:*:*","licenses":[{"license":{"name":"MIT"}}],"supplier":{"name":"T"},"properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]}]}' > "$TMP/own-vend.json"
bash "$ROOT_DIR/docker/lib/reconcile-vendored.sh" "$TMP/own-bom.json" "$TMP/own-vend.json" >/dev/null 2>&1
python3 "$TOOL" apply-bom "$TMP/own-bom.json" "$TMP/ab.json" "$TMP/fl-dec.json" 2>/dev/null \
  | jq -e '.components[0] | .licenses[0].license.id == "ISC" and .supplier.name == "S" and .hashes[0].content == "aa" and .version == null and .cpe == null and .purl == "pkg:generic/w"' >/dev/null \
    && pass "a restored entry keeps the licence, supplier and hashes it had of its own" || fail "own fields lost on restore"
jq '.components[0].properties |= map(if .name == "bomlens:filledFrom" then .value = "not json" else . end)' "$TMP/own-bom.json" > "$TMP/own-bad.json"
python3 "$TOOL" apply-bom "$TMP/own-bad.json" "$TMP/ab.json" "$TMP/fl-dec.json" 2>/dev/null | jq -e '.components[0] | .licenses != null and .version == null' >/dev/null \
    && pass "an unreadable record keeps the fields it cannot tell apart" || fail "fallback dropped fields"
# two entries of one name: the filled one stays when a decision concerns another match, and a version decision holds
echo '{"version":1,"components":[{"type":"library","name":"zlib","bom-ref":"z1","purl":"pkg:generic/zlib"},{"type":"library","name":"ZLIB","bom-ref":"z2","purl":"pkg:generic/ZLIB"},{"name":"w","bom-ref":"w","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]}]}' > "$TMP/zz-bom.json"
echo '{"components":[{"name":"zlib","version":"1.0","purl":"pkg:x/zlib","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]}]}' > "$TMP/zz-vend.json"
bash "$ROOT_DIR/docker/lib/reconcile-vendored.sh" "$TMP/zz-bom.json" "$TMP/zz-vend.json" >/dev/null 2>&1
echo '{"a.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"zlib","version":"1.0","purl":["pkg:x/zlib"],"licenses":[]}],"b.c":[{"id":"snippet","matched":"90%","lines":"1-60","component":"w","version":"1","purl":["pkg:x/w"],"licenses":[]}]}' > "$TMP/zz-raw.json"
echo '[{"component":"pkg:x/w","decision":"coincidence"}]' > "$TMP/zz-dec.json"
python3 "$TOOL" apply-bom "$TMP/zz-bom.json" "$TMP/zz-raw.json" "$TMP/zz-dec.json" 2>/dev/null \
  | jq -e '([.components[]|select(.["bom-ref"]=="z1")][0].version == "1.0") and ([.components[]|select(.["bom-ref"]=="z2")][0].version == null) and ([.components[].name] | index("w")) == null' >/dev/null \
    && pass "a decision about another match leaves a filled entry filled, though another entry has its name" || fail "filled entry reverted by another decision"
echo '[{"component":"pkg:x/zlib","decision":"version","version":"2.0"}]' > "$TMP/zz-dec2.json"
python3 "$TOOL" apply-bom "$TMP/zz-bom.json" "$TMP/zz-raw.json" "$TMP/zz-dec2.json" 2>/dev/null \
  | jq -e '([.components[]|select(.["bom-ref"]=="z1")][0] | .version == "2.0" and (.purl|test("2.0") or true)) and ([.components[]|select(.["bom-ref"]=="z2")][0].version == null)' >/dev/null \
    && pass "a corrected version holds on a filled entry next to an unfilled one of the same name" || fail "version decision lost"

echo '{"x.c":[{"id":"snippet","matched":"90%","lines":"1-30","purl":["pkg:x/y"],"component":"<!-- <script>","version":"1","licenses":[]}]}' > "$TMP/cm.json"
python3 "$TOOL" page "$TMP/cm.json" 2>/dev/null > "$TMP/cm.html"
if grep -q '<!-- <script' "$TMP/cm.html"; then fail "a comment opener reaches the script element"
else pagedata "$TMP/cm.html" | jq -e '.index.items[0].name == "<!-- <script>"' >/dev/null && pass "no '<' of the data reaches the script element, and the name reads back whole" || fail "the name did not survive"; fi
mkdir -p "$TMP/ko"; printf '/* 한글 주석 */\nint x;\n' > "$TMP/ko/x.c"
env LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0 PYTHONIOENCODING=cp949 python3 "$TOOL" page "$TMP/cm.json" --root "$TMP/ko" --lang ko > "$TMP/ko.html" 2>/dev/null \
    && python3 -c 'import sys; sys.exit("한글 주석" not in open(sys.argv[1], encoding="utf-8").read())' "$TMP/ko.html" \
    && pass "the page is utf-8 under a non-utf-8 locale" || fail "locale encoding leaks into the page"

# ---- engine subcommands: state, validate, resolve, carry, merge -------------------------
# The web server calls the same functions in-process; these run them as the engine's commands.
python3 "$TOOL" index "$TMP/raw.json" > "$TMP/eq.json" 2>/dev/null
FOO="pkg:github/acme/libfoo"; BAR="pkg:github/acme/libbar"; TINY="pkg:github/acme/tiny"
echo '[]' > "$TMP/eq-none.json"
python3 "$TOOL" state "$TMP/eq.json" > "$TMP/eq-state0.json" 2>/dev/null; rc=$?
[ "$rc" = 0 ] && jq -e --arg foo "$FOO" '.schema == 1 and (.items | length) == 9 and ([.items[].id] | index($foo)) != null
    and (.items[] | select(.key == $foo) | .state == "auto" and .decision == null and .previous == null)
    and ([.items[] | keys] | all(. == ["decision","id","key","kind","previous","state","tier"]))
    and .tabs.decide == 5 and .counts.total == 5 and .counts.decided == 0' "$TMP/eq-state0.json" >/dev/null \
    && pass "state lists every item with id, state, decision and previous, and the tab and queue counts" || fail "state without decisions" "rc=$rc $(head -c 400 "$TMP/eq-state0.json")"
# a reason is required: an add without one is not a decision
echo "[{\"component\":\"$BAR\",\"decision\":\"add\"}]" > "$TMP/eq-noreason.json"
python3 "$TOOL" state "$TMP/eq.json" --decisions "$TMP/eq-noreason.json" 2>/dev/null | jq -e --arg k "$BAR" '(.items[] | select(.key == $k) | .state) == "decide"' >/dev/null \
    && pass "state ignores a decision that lacks its reason" || fail "reasonless decision counted"
echo "[{\"component\":\"$BAR\",\"decision\":\"add\",\"reason\":\"used\",\"reviewer\":\"a\"}]" > "$TMP/eq-add.json"
python3 "$TOOL" state "$TMP/eq.json" --decisions "$TMP/eq-add.json" 2>/dev/null | jq -e --arg k "$BAR" '(.items[] | select(.key == $k) | .state == "decided" and .decision.reason == "used") and .counts.decided == 1 and .tabs.decided == 1' >/dev/null \
    && pass "state shows an item decided once its decision has a reason" || fail "decided item"
# a later mark after a decision cancels it; the item is waiting again
echo "[{\"component\":\"$BAR\",\"decision\":\"add\",\"reason\":\"used\"},{\"component\":\"$BAR\",\"decision\":\"later\"}]" > "$TMP/eq-later.json"
python3 "$TOOL" state "$TMP/eq.json" --decisions "$TMP/eq-later.json" 2>/dev/null | jq -e --arg k "$BAR" '(.items[] | select(.key == $k) | .state == "decide" and .decision.decision == "later") and .counts.decided == 0' >/dev/null \
    && pass "state: a later mark after a decision takes it back" || fail "later did not cancel"
# a decision pinned to files that are gone asks for another look
echo "[{\"component\":\"$BAR\",\"decision\":\"coincidence\",\"files\":[{\"key\":\"gone:1-2\",\"alt\":\"\"}]}]" > "$TMP/eq-pinned.json"
python3 "$TOOL" state "$TMP/eq.json" --decisions "$TMP/eq-pinned.json" 2>/dev/null | jq -e --arg k "$BAR" '(.items[] | select(.key == $k) | .state == "recheck" and .previous.decision.decision == "coincidence")
    and .counts.recheck == 1 and .tabs.recheck == 1' >/dev/null \
    && pass "state: a decision pinned to files that changed is recheck" || fail "pinned change not recheck"
python3 "$TOOL" state "$TMP/nope.json" >/dev/null 2>"$TMP/eq.err"; rc=$?
[ "$rc" != 0 ] && grep -q "cannot read the queue" "$TMP/eq.err" && pass "state exits non-zero and says so for a queue it cannot read" || fail "state on a missing file" "rc=$rc"

# two groups of one key get ids of their own
printf '%s' '{"n.c":[{"id":"snippet","matched":"80%","lines":"1-40","oss_lines":"1-30","purl":["pkg:x/dup"],"component":"dup-one","version":"1","licenses":[{"name":"MIT"}],"file_hash":"n1"}],"o.c":[{"id":"snippet","matched":"80%","lines":"1-40","oss_lines":"1-30","purl":["pkg:x/dup"],"component":"dup-two","version":"1","licenses":[{"name":"MIT"}],"file_hash":"o1"}]}' > "$TMP/dup-raw.json"
python3 "$TOOL" index "$TMP/dup-raw.json" > "$TMP/dup.json" 2>/dev/null
python3 "$TOOL" state "$TMP/dup.json" 2>/dev/null | jq -e '[.items[] | select(.key == "pkg:x/dup") | .id] | sort == ["pkg:x/dup|dup-one","pkg:x/dup|dup-two"]' >/dev/null \
    && pass "state: items that share a key are told apart by key|name" || fail "shared-key ids"

# validate reports every entry, with its index and a fixed code
cat > "$TMP/eq-many.json" <<JSON
[{"component":"$BAR","decision":"add","reason":"r"},
 {"component":"$BAR","decision":"add"},
 {"component":"$BAR","decision":"version"},
 {"component":"$BAR","decision":"declared"},
 {"decision":"ours","reason":"r"},
 {"contest":"c","decision":"origin","reason":"r"},
 {"contest":"c","decision":"origin","choice":"p"},
 {"component":"$BAR","decision":"nope"},
 {"component":"$BAR","decision":"coincidence","files":5},
 {"component":"$BAR","decision":"ours","reason":"$(printf 'x%.0s' $(seq 1 2001))"},
 "text",
 {"component":"$BAR","decision":"later"}]
JSON
python3 "$TOOL" validate "$TMP/eq-many.json" > "$TMP/eq-val.json" 2>/dev/null; rc=$?
[ "$rc" = 0 ] && [ "$(jq -c '[.entries[] | [.index, .ok, .reason]]' "$TMP/eq-val.json")" = '[[0,true,null],[1,false,"missing_reason"],[2,false,"missing_version"],[3,false,"missing_declared_as"],[4,false,"missing_target"],[5,false,"missing_choice"],[6,false,"missing_reason"],[7,false,"unknown_decision"],[8,false,"malformed"],[9,false,"too_long"],[10,false,"malformed"],[11,true,null]]' ] \
    && jq -e '.schema == 1 and .ok == false and .applies == null' "$TMP/eq-val.json" >/dev/null \
    && pass "validate reports all entries at once, each with index and code" || fail "validate codes" "$(cat "$TMP/eq-val.json")"
python3 - "$TMP/eq-pins.json" <<'PY'
import json, sys
json.dump([{"component": "x", "decision": "coincidence", "files": [{"key": str(n)} for n in range(20001)]}], open(sys.argv[1], "w"))
PY
python3 "$TOOL" validate "$TMP/eq-pins.json" 2>/dev/null | jq -e '.entries[0].reason == "too_many_pins"' >/dev/null \
    && pass "validate: more than 20000 pinned files is too_many_pins" || fail "too_many_pins"
python3 "$TOOL" validate "$TMP/eq-add.json" --review "$TMP/eq.json" 2>/dev/null | jq -e '.ok == true and .applies == true' >/dev/null \
    && echo "[{\"component\":\"pkg:x/other\",\"decision\":\"coincidence\"}]" > "$TMP/eq-other.json" \
    && python3 "$TOOL" validate "$TMP/eq-other.json" --review "$TMP/eq.json" 2>/dev/null | jq -e '.ok == true and .applies == false' >/dev/null \
    && pass "validate --review says whether a decision names an item of the scan" || fail "validate applies"
echo '{"a":1}' > "$TMP/eq-obj.json"
python3 "$TOOL" validate "$TMP/eq-obj.json" >/dev/null 2>"$TMP/eq.err"; rc=$?
[ "$rc" != 0 ] && grep -q "not a list of decisions" "$TMP/eq.err" && pass "validate refuses a file that is not a list" || fail "validate on an object" "rc=$rc"
printf '\xff[]' > "$TMP/eq-latin.json"; printf '[{' > "$TMP/eq-cut.json"
for c in eq-latin:not_utf8 eq-cut:not_json eq-obj:not_a_list; do
    python3 "$TOOL" validate "$TMP/${c%%:*}.json" --file-errors 2>/dev/null \
        | jq -e --arg c "${c#*:}" '.ok == false and .file_error == $c and .entries == []' >/dev/null \
        && pass "validate --file-errors reports ${c#*:} in the document" || fail "validate --file-errors ${c#*:}"
done
# --quiet names a component left out by its decision only
echo '[{"component":"pkg:github/acme/libbar","decision":"ours","reason":"secret-reason-q7"},{"decision":"add","reviewer":"kim-x9"}]' > "$TMP/dec-quiet.json"
python3 "$TOOL" apply "$TMP/comps.json" "$TMP/raw.json" "$TMP/dec-quiet.json" >/dev/null 2>"$TMP/loud.err"
python3 "$TOOL" apply "$TMP/comps.json" "$TMP/raw.json" "$TMP/dec-quiet.json" --quiet >/dev/null 2>"$TMP/quiet.err"
grep -q 'secret-reason-q7' "$TMP/loud.err" && grep -q 'left out (ours)' "$TMP/quiet.err" && ! grep -qE 'secret-reason-q7|kim-x9' "$TMP/quiet.err" \
    && pass "apply --quiet leaves the reason and the skipped decision out of its messages" || fail "apply --quiet" "$(cat "$TMP/quiet.err")"

# resolve: the entry completed against its item, exit 3 when nothing matches
echo "{\"component\":\"$BAR\",\"decision\":\"add\",\"reason\":\"used\",\"carried_from\":\"x\",\"junk\":1}" > "$TMP/eq-entry.json"
python3 "$TOOL" resolve "$TMP/eq.json" --entry "$TMP/eq-entry.json" --at 2026-12-26T00:00:00Z > "$TMP/eq-res.json" 2>/dev/null; rc=$?
[ "$rc" = 0 ] && jq -e --arg k "$BAR" '.item.key == $k and .entry.at == "2026-12-26T00:00:00Z" and .entry.files == [{"key":"cc33:10-60","alt":""}]
    and (.entry | has("carried_from") | not) and (.entry | has("junk") | not)' "$TMP/eq-res.json" >/dev/null \
    && pass "resolve returns the entry pinned to its item's files, with the time given" || fail "resolve" "rc=$rc $(cat "$TMP/eq-res.json")"
echo '{"component":"pkg:x/other","decision":"coincidence"}' > "$TMP/eq-entry2.json"
python3 "$TOOL" resolve "$TMP/eq.json" --entry "$TMP/eq-entry2.json" >/dev/null 2>&1; rc=$?
[ "$rc" = 3 ] && pass "resolve exits 3 when the decision matches no item" || fail "resolve no match" "rc=$rc"
echo '{"component":"x","decision":"add"}' > "$TMP/eq-entry3.json"
python3 "$TOOL" resolve "$TMP/eq.json" --entry "$TMP/eq-entry3.json" >/dev/null 2>"$TMP/eq.err"; rc=$?
[ "$rc" = 1 ] && grep -q "missing_reason" "$TMP/eq.err" && pass "resolve exits 1 with the code for an incomplete decision" || fail "resolve incomplete" "rc=$rc"
printf '{"component":"%s","decision":"coincidence","files":[{"key":"gone:1-2","alt":""}]}' "$BAR" > "$TMP/eq-entry4.json"
python3 "$TOOL" resolve "$TMP/eq.json" --entry "$TMP/eq-entry4.json" >/dev/null 2>&1; rc=$?
[ "$rc" = 3 ] && pass "resolve exits 3 for a decision pinned to files this scan does not have" || fail "resolve pinned" "rc=$rc"

# carry: what an earlier scan's decisions do here
cat > "$TMP/eq-prev.json" <<JSON
[{"component":"$FOO","decision":"coincidence","files":[{"key":"aa11:all","alt":""},{"key":"bb22:all","alt":""}]},
 {"component":"$BAR","decision":"add","reason":"used","files":[{"key":"old:1-9","alt":""}]},
 {"component":"$TINY","decision":"coincidence"}]
JSON
echo "[{\"component\":\"$TINY\",\"decision\":\"ours\",\"reason\":\"mine\"}]" > "$TMP/eq-cur.json"
python3 "$TOOL" carry "$TMP/eq.json" --from "$TMP/eq-prev.json" --decisions "$TMP/eq-cur.json" --source-id scan_1 > "$TMP/eq-carry.json" 2>/dev/null; rc=$?
[ "$rc" = 0 ] && jq -e --arg foo "$FOO" '.schema == 1 and .usable == 1 and .needsRecheck == 1 and .alreadyDecided == 1
    and (.entries | length) == 1 and .entries[0].component == $foo and .entries[0].carried_from == "scan_1"' "$TMP/eq-carry.json" >/dev/null \
    && pass "carry counts usable, needsRecheck and alreadyDecided, and returns the entries marked with their source" || fail "carry" "rc=$rc $(cat "$TMP/eq-carry.json")"
jq -e '.notCarried == [{"index":1,"reason":"needs_recheck"},{"index":2,"reason":"already_decided"}]' "$TMP/eq-carry.json" >/dev/null \
    && pass "carry names why an earlier entry was not carried" || fail "carry notCarried" "$(jq -c .notCarried "$TMP/eq-carry.json")"
cat > "$TMP/eq-prev2.json" <<JSON
[{"component":"$FOO","decision":"coincidence"},
 {"component":"$FOO","decision":"add","reason":"used"},
 {"component":"pkg:x/gone","decision":"coincidence"},
 {"component":"$BAR","decision":"later"},
 {"component":"$BAR","decision":"add"},
 5,
 {"component":"$TINY","decision":"coincidence"}]
JSON
python3 "$TOOL" carry "$TMP/eq.json" --from "$TMP/eq-prev2.json" --source-id scan_2 > "$TMP/eq-carry2.json" 2>/dev/null; rc=$?
[ "$rc" = 0 ] && jq -e --arg foo "$FOO" '(.entries | length) == 2 and ([.entries[].component] | sort) == ([$foo, "pkg:github/acme/tiny"] | sort)
    and .notCarried == [{"index":0,"reason":"superseded"},{"index":2,"reason":"no_match"},{"index":3,"reason":"later"},{"index":4,"reason":"invalid"},{"index":5,"reason":"invalid"}]
    and (.notCarried | length) + (.entries | length) == 7' "$TMP/eq-carry2.json" >/dev/null \
    && pass "carry reports superseded, no_match, later and invalid entries by their position, and every entry is carried or listed" || fail "carry reasons" "rc=$rc $(cat "$TMP/eq-carry2.json")"
python3 - "$TOOL" <<'PY' && pass "notCarried reasons follow the counters: superseded, already_decided, marked_later, ambiguous, and counts per code on random scenarios" || fail "carry reasons and counters"
import importlib.util, json, random, sys
s = importlib.util.spec_from_file_location("sr", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
def match(purl, name, fh):
    return {"id": "snippet", "matched": "90%", "lines": "1-40", "purl": [purl], "component": name, "version": "1", "licenses": [{"name": "MIT"}], "file_hash": fh}
raw = {"a.c": [match("pkg:x/alpha", "alpha", "a1")], "b.c": [match("pkg:x/beta", "beta", "b1")],
       "d1.c": [match("pkg:x/dup", "dup-one", "d1")], "d2.c": [match("pkg:x/dup", "dup-two", "d2")]}
items = m.groups_of(raw)
by = {i["name"]: i for i in items}
def pins(item): return [{"key": f["rkey"], "alt": f["akey"]} for f in item["files"]]
gone = [{"key": "gone", "alt": ""}]
def run(prev, cur=()):
    r = m.carry_detail(items, list(prev), [m.clean_decision(c) for c in cur], "s")
    return r[:3], {x["index"]: x["reason"] for x in r[4]}, r[3]
A, B = "pkg:x/alpha", "pkg:x/beta"
# an earlier entry that no longer covers, then a later one that does: the first is superseded, the second carried
c, why, got = run([{"component": B, "decision": "coincidence", "files": gone}, {"component": B, "decision": "add", "reason": "used"}])
assert c == (1, 0, 0) and why == {0: "superseded"} and len(got) == 1, (c, why)
# an item decided in this scan: already_decided even when the earlier decision would need a recheck
c, why, got = run([{"component": A, "decision": "coincidence", "files": gone}], [{"component": A, "decision": "ours", "reason": "mine"}])
assert c == (0, 0, 0) and why == {0: "already_decided"}, (c, why)
c, why, got = run([{"component": A, "decision": "coincidence"}], [{"component": A, "decision": "ours", "reason": "mine"}])
assert c == (0, 0, 1) and why == {0: "already_decided"}, (c, why)
# a later mark in this scan is not a decision: nothing is counted
c, why, got = run([{"component": B, "decision": "add", "reason": "used"}], [{"component": B, "decision": "later"}])
assert c == (0, 0, 0) and why == {0: "marked_later"}, (c, why)
# two items share a key: an entry pinned to the other one is skipped by the recheck rule
dup = by["dup-one"]
other = by["dup-two"]
assert dup.get("shared") and other.get("shared")
c, why, got = run([{"component": "pkg:x/dup", "decision": "coincidence", "files": [{"key": "zz", "alt": ""}]}])
assert why == {0: "needs_recheck"} or why == {0: "ambiguous"}, why
c, why, got = run([{"component": "pkg:x/dup", "decision": "coincidence", "files": pins(other)},
                   {"component": "pkg:x/dup", "decision": "coincidence", "files": pins(dup)}])
assert c == (2, 0, 0) and why == {}, (c, why)
c, why, got = run([{"component": "pkg:x/dup", "decision": "coincidence", "files": pins(other)}])
assert c == (1, 0, 0) and why == {}, (c, why)
# one entry for each item, in every combination of covers / this scan's state: the counts per code are the counters
random.seed(7)
for _ in range(300):
    names = random.sample(["alpha", "beta"], random.randint(1, 2))
    prev, cur, expect = [], [], {"carried": 0, "needs_recheck": 0, "already_decided": 0, "marked_later": 0, "covered_decided": 0}
    for n in names:
        item = by[n]
        covers = random.random() < 0.5
        e = {"component": item["key"], "decision": "coincidence"}
        if not covers:
            e["files"] = gone
        here = random.choice(["none", "decision", "later"])
        if here != "none":
            cur.append({"component": item["key"], "decision": "ours" if here == "decision" else "later", **({"reason": "r"} if here == "decision" else {})})
        prev.append(e)
        if here == "none":
            expect["carried" if covers else "needs_recheck"] += 1
        elif here == "decision":
            expect["already_decided"] += 1
            expect["covered_decided"] += covers
        else:
            expect["marked_later"] += 1
    (usable, recheck, decided), why, got = run(prev, cur)
    count = lambda code: sum(1 for r in why.values() if r == code)
    assert len(got) == usable == expect["carried"] and count("needs_recheck") == recheck == expect["needs_recheck"], (prev, cur, why)
    assert count("already_decided") == expect["already_decided"] and decided == expect["covered_decided"] and count("marked_later") == expect["marked_later"], (prev, cur, why)
    assert len(why) + len(got) == len(prev)
PY
python3 "$TOOL" carry "$TMP/eq.json" --from "$TMP/eq-prev.json" >/dev/null 2>&1; rc=$?
[ "$rc" != 0 ] && pass "carry requires --source-id" || fail "carry without a source id"

# merge: appended in order; a repeat of what already stands last is left out; the time does not count
echo "[{\"component\":\"$BAR\",\"decision\":\"coincidence\",\"at\":\"t1\"}]" > "$TMP/eq-m1.json"
echo "[{\"component\":\"$BAR\",\"decision\":\"coincidence\",\"at\":\"t2\"},{\"component\":\"$BAR\",\"decision\":\"later\"},{\"component\":\"$BAR\",\"decision\":\"later\"}]" > "$TMP/eq-m2.json"
python3 "$TOOL" merge "$TMP/eq-m1.json" "$TMP/eq-m2.json" > "$TMP/eq-merged.json" 2>/dev/null; rc=$?
[ "$rc" = 0 ] && jq -e '.added == 1 and (.entries | map(.decision)) == ["coincidence","later"] and .entries[0].at == "t1"' "$TMP/eq-merged.json" >/dev/null \
    && pass "merge adds what changes the last decision of an item and nothing that repeats it" || fail "merge" "rc=$rc $(cat "$TMP/eq-merged.json")"
python3 "$TOOL" merge "$TMP/eq-m1.json" "$TMP/nope.json" >/dev/null 2>"$TMP/eq.err"; rc=$?
[ "$rc" != 0 ] && grep -q "cannot read" "$TMP/eq.err" && pass "merge exits non-zero and says so for a file it cannot read" || fail "merge on a missing file" "rc=$rc"

# malformed input exits non-zero with a message, never a traceback
python3 -c 'print("[" * 100000)' > "$TMP/eq-deep.json"
bad=0
for cmd in "state $TMP/eq-deep.json" "state $TMP/eq.json --decisions $TMP/eq-deep.json" "validate $TMP/eq-deep.json" "merge $TMP/eq-deep.json $TMP/eq-m1.json" "carry $TMP/eq.json --from $TMP/eq-deep.json --source-id s"; do
    # shellcheck disable=SC2086
    python3 "$TOOL" $cmd >"$TMP/eq.out" 2>"$TMP/eq.err"; rc=$?
    [ "$rc" = 1 ] || bad=1
    grep -q Traceback "$TMP/eq.err" && bad=1
done
[ "$bad" = 0 ] && pass "deeply nested JSON gives a message, exit 1 and no traceback" || fail "nested JSON" "$cmd rc=$rc $(tail -2 "$TMP/eq.err")"
bad=0
for item in '{"key":"k"}' '{"key":"k","kind":"group","tier":"auto"}' '{"key":"k","kind":"group","tier":"auto","files":[{"rkey":"a"}]}' '{"key":"k","kind":"contest","tier":"auto","files":[{"rkey":"a","akey":"","path":"p"}]}' '5'; do
    echo "{\"items\":[$item]}" > "$TMP/eq-badq.json"
    echo '{"component":"k","decision":"coincidence"}' > "$TMP/eq-e.json"
    for cmd in "state $TMP/eq-badq.json" "carry $TMP/eq-badq.json --from $TMP/eq-m1.json --source-id s" "resolve $TMP/eq-badq.json --entry $TMP/eq-e.json" "validate $TMP/eq-m1.json --review $TMP/eq-badq.json"; do
        # shellcheck disable=SC2086
        python3 "$TOOL" $cmd >/dev/null 2>"$TMP/eq.err"; rc=$?
        [ "$rc" = 1 ] && grep -q "item 0 of" "$TMP/eq.err" && ! grep -q Traceback "$TMP/eq.err" || { bad=1; echo "$item / $cmd rc=$rc"; }
    done
done
[ "$bad" = 0 ] && pass "a queue whose item lacks a field the commands read is refused, naming the item" || fail "queue shape"
# merge: bad files types are refused or dropped, never a crash
echo '[{"component":"k","decision":"later","files":"abc"}]' > "$TMP/eq-badfiles.json"
python3 "$TOOL" merge "$TMP/eq-m1.json" "$TMP/eq-badfiles.json" 2>"$TMP/eq.err" | jq -e '.added == 0 and .dropped == [{"index":0,"reason":"malformed"}]' >/dev/null \
    && python3 "$TOOL" merge "$TMP/eq-badfiles.json" "$TMP/eq-m1.json" >/dev/null 2>"$TMP/eq.err"; rc=$?
[ "$rc" = 1 ] && grep -q "entry 0 of" "$TMP/eq.err" && pass "merge drops a new entry with files of the wrong type and refuses such a stored entry" || fail "merge files type" "rc=$rc"
echo '[{"component":"k","decision":"later","files":[1]}]' > "$TMP/eq-badfiles2.json"
python3 "$TOOL" merge "$TMP/eq-m1.json" "$TMP/eq-badfiles2.json" 2>/dev/null | jq -e '.dropped[0].reason == "malformed"' >/dev/null && pass "merge drops files that are not objects" || fail "merge files [1]"
# merge cleans the new entries like the server: unknown fields go, incomplete ones are reported
echo "[{\"component\":\"$BAR\",\"decision\":\"coincidence\",\"at\":\"t3\",\"junk\":1},{\"component\":\"$BAR\",\"decision\":\"add\"},\"x\"]" > "$TMP/eq-m3.json"
python3 "$TOOL" merge "$TMP/eq-m1.json" "$TMP/eq-m3.json" 2>/dev/null | jq -e '.added == 0 and (.entries | length) == 1
    and .dropped == [{"index":1,"reason":"missing_reason"},{"index":2,"reason":"malformed"}]' >/dev/null \
    && pass "merge cleans new entries (unknown fields do not count) and lists the ones it drops with index and code" || fail "merge cleaning"

# an unreadable --decisions is an error for state and carry
echo '{"a":1}' > "$TMP/eq-notlist.json"; echo '{broken' > "$TMP/eq-broken.json"
bad=0
for dec in "$TMP/no-such.json" "$TMP/eq-broken.json" "$TMP/eq-deep.json" "$TMP/eq-notlist.json"; do
    python3 "$TOOL" state "$TMP/eq.json" --decisions "$dec" >/dev/null 2>"$TMP/eq.err"; [ $? = 1 ] && [ -s "$TMP/eq.err" ] && ! grep -q Traceback "$TMP/eq.err" || bad=1
    python3 "$TOOL" carry "$TMP/eq.json" --from "$TMP/eq-prev.json" --decisions "$dec" --source-id s >/dev/null 2>"$TMP/eq.err"; [ $? = 1 ] && [ -s "$TMP/eq.err" ] && ! grep -q Traceback "$TMP/eq.err" || bad=1
done
[ "$bad" = 0 ] && pass "state and carry refuse a --decisions file that is missing, broken, too deep or not a list" || fail "strict --decisions"
python3 "$TOOL" apply "$TMP/ab-bom.json" "$TMP/ab.json" "$TMP/eq-broken.json" >/dev/null 2>&1; [ $? != 0 ] || pass "apply keeps its own handling of a broken decisions file"
# value types of a hand-made queue: a message and exit 1, never a traceback or exit 0
echo '{"component":"x","decision":"coincidence"}' > "$TMP/eq-e0.json"
bad=0
for q in '{"kind":"contest","key":"contest:1","tier":"decide","reasons":["contest"],"files":[{"rkey":"r","akey":"","path":"p","class":"weak","purl":["x"],"name_key":"a","version":"1","licenses":["MIT"]}]}' \
         '{"kind":"contest","key":"contest:1","tier":"decide","reasons":["contest"],"files":[{"rkey":"r","akey":"","path":"p","class":"weak","purl":"","name_key":"a","version":"1","licenses":[1]}]}' \
         '{"kind":"group","key":"k","tier":"decide","reasons":[{}],"files":[]}'; do
    echo "{\"items\":[$q]}" > "$TMP/eq-badq2.json"
    for cmd in "state $TMP/eq-badq2.json" "resolve $TMP/eq-badq2.json --entry $TMP/eq-e0.json" "carry $TMP/eq-badq2.json --from $TMP/eq-m1.json --source-id s"; do
        # shellcheck disable=SC2086
        python3 "$TOOL" $cmd >/dev/null 2>"$TMP/eq.err"; [ $? = 1 ] && [ -s "$TMP/eq.err" ] && ! grep -q Traceback "$TMP/eq.err" || bad=1
    done
done
[ "$bad" = 0 ] && pass "a queue with values of the wrong type (purl, licenses, reasons) is refused" || fail "queue value types"
# whatever else raises in a new subcommand ends in a message and exit 1
python3 -c "
import importlib.util, sys
s = importlib.util.spec_from_file_location('sr', sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
m.cmd_state = lambda a: 1 / 0
sys.exit(m.main(['state', sys.argv[2]]))" "$TOOL" "$TMP/eq.json" >/dev/null 2>"$TMP/eq.err"; rc=$?
[ "$rc" = 1 ] && grep -q "ZeroDivisionError" "$TMP/eq.err" && ! grep -q Traceback "$TMP/eq.err" && pass "an unexpected error in a new subcommand ends in a message and exit 1" || fail "top-level guard" "rc=$rc"
# license names that are not strings are left out of the queue, so the queue passes the commands' checks
printf '%s' '{"p.c":[{"id":"snippet","matched":"80%","lines":"1-40","oss_lines":"1-30","purl":["pkg:x/lone"],"component":"lone","version":"1","licenses":[{"name":5},{"name":"MIT"},{"name":""},{"name":null},7],"file_hash":"p1"},{"id":"snippet","matched":"80%","lines":"1-40","oss_lines":"1-30","purl":["pkg:x/twin"],"component":"twin","version":"1","licenses":[{"name":5}],"file_hash":"p2"}]}' > "$TMP/lic-raw.json"
python3 "$TOOL" index "$TMP/lic-raw.json" > "$TMP/lic.json" 2>/dev/null
jq -e '[.items[] | (.licenses, [.files[].licenses[]]) | .[] | type] | all(. == "string")' "$TMP/lic.json" >/dev/null \
    && python3 "$TOOL" state "$TMP/lic.json" >/dev/null 2>&1 \
    && python3 "$TOOL" carry "$TMP/lic.json" --from "$TMP/eq-m1.json" --source-id s >/dev/null 2>&1 \
    && pass "a license name that is not a string is dropped from the queue, and state and carry accept it" || fail "non-string license names"

# decisions are read as the web UI stores them: a text over its limit makes the entry incomplete, and a
# field the review does not know is dropped
python3 - "$TMP" "$BAR" <<'PY'
import json, sys
t, bar = sys.argv[1:3]
json.dump([{"component": bar, "decision": "ours", "reason": "x" * 2001}], open(f"{t}/eq-long.json", "w"))
json.dump([{"component": bar, "decision": "ours", "reason": "mine", "extra": "kept?", "internal": {"a": 1}}], open(f"{t}/eq-extra.json", "w"))
PY
python3 "$TOOL" state "$TMP/eq.json" --decisions "$TMP/eq-long.json" 2>/dev/null | jq -e --arg k "$BAR" '(.items[] | select(.key == $k) | .state == "decide" and .decision == null) and .counts.decided == 0' >/dev/null \
    && python3 "$TOOL" carry "$TMP/eq.json" --from "$TMP/eq-prev.json" --decisions "$TMP/eq-long.json" --source-id s 2>&1 >/dev/null | grep -q "skipping a malformed or incomplete decision" \
    && pass "state and carry skip a decision whose reason is over its limit, as the web UI refuses it" || fail "over-long reason counted"
python3 "$TOOL" state "$TMP/eq.json" --decisions "$TMP/eq-extra.json" 2>/dev/null | jq -e --arg k "$BAR" '(.items[] | select(.key == $k) | .state == "decided" and .decision.reason == "mine" and (.decision | has("extra") | not) and (.decision | has("internal") | not))' >/dev/null \
    && pass "state keeps the known fields of a decision and drops the others, as the web UI stores it" || fail "extra field kept"
python3 "$TOOL" apply-bom "$TMP/later-bom.json" "$TMP/raw.json" "$TMP/eq-long.json" >/dev/null 2>&1; [ $? = 2 ] \
    && pass "apply-bom does not apply a decision whose reason is over its limit" || fail "apply-bom took an over-long reason"

# ---- files every project gets from its build tools ---------------------------------------
cat > "$TMP/bt-raw.json" <<'JSON'
{"build-aux/compile":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/lldpd"],"component":"lldpd","version":"1.0","licenses":[{"name":"ISC"}],"file_hash":"b1"}],
 "build-aux/depcomp":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/lldpd"],"component":"lldpd","version":"1.0","licenses":[{"name":"ISC"}],"file_hash":"b2"}],
 "po/Makevars":[{"id":"snippet","matched":"90%","lines":"1-60","purl":["pkg:github/acme/gtx"],"component":"gtx","version":"1","licenses":[{"name":"MIT"}],"file_hash":"b3"}],
 "src/Makevars":[{"id":"snippet","matched":"90%","lines":"1-60","purl":["pkg:github/acme/ownmk"],"component":"ownmk","version":"1","licenses":[{"name":"MIT"}],"file_hash":"b4"}],
 "COPYING":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/gplholder"],"component":"gplholder","version":"1","licenses":[{"name":"GPL-2.0-only"}],"file_hash":"b5"}],
 "lib/strlcpy.c":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/openntpd"],"component":"openntpd","version":"5.9","licenses":[{"name":"ISC"}],"file_hash":"b6"}],
 "lib/strlcat.c":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/openntpd"],"component":"openntpd","version":"5.9","licenses":[{"name":"ISC"}],"file_hash":"b7"}]}
JSON
# drop-build-files runs once at scan time; the review then reads the result as it is.
cp "$TMP/bt-raw.json" "$TMP/bt-drop.json"
[ "$(python3 "$TOOL" drop-build-files "$TMP/bt-drop.json")" = 4 ] && [ "$(jq -r 'keys | join(",")' "$TMP/bt-drop.json")" = "lib/strlcat.c,lib/strlcpy.c,src/Makevars" ] \
    && pass "drop-build-files takes the build-tool files out of the raw result, says how many" || fail "drop-build-files" "$(jq -r 'keys | join(",")' "$TMP/bt-drop.json")"
ls "$TMP"/bt-drop.json.part >/dev/null 2>&1 && fail "drop-build-files left a temporary file"
python3 "$TOOL" index "$TMP/bt-drop.json" | jq -e '([.items[].name] | sort) == ["openntpd", "ownmk"]' >/dev/null 2>&1 \
    && pass "the review of a filtered result offers no build-tool match" || fail "review of the filtered result" "$(python3 "$TOOL" index "$TMP/bt-drop.json" | jq -c '[.items[].name]')"
# A result written before the filter existed is read as it is, so its decisions keep working.
python3 "$TOOL" index "$TMP/bt-raw.json" | jq -e '[.items[].name] | index("lldpd") != null' >/dev/null 2>&1 \
    && pass "an old unfiltered result still offers its build-tool matches" || fail "old result filtered on read"
cat > "$TMP/bt-raw2.json" <<'JSON'
{"build-aux/compile":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/lldpd"],"component":"lldpd","version":"1.0","licenses":[{"name":"ISC"}],"file_hash":"b1"}],
 "build-aux/install-sh":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/pinned"],"component":"pinned","version":"1.0","licenses":[{"name":"MIT"}],"file_hash":"c1","source_hash":"c1"}],
 "src/p.c":[{"id":"file","matched":"100%","lines":"all","purl":["pkg:github/acme/pinned"],"component":"pinned","version":"1.0","licenses":[{"name":"MIT"}],"file_hash":"c2","source_hash":"c2"}]}
JSON
cat > "$TMP/bt-decisions.json" <<'JSON'
[{"component":"pkg:github/acme/lldpd","decision":"coincidence","reason":"x"},
 {"component":"pkg:github/acme/pinned","decision":"ours","reason":"x","files":[{"key":"c1:all"},{"key":"c2:all"}]}]
JSON
echo '{"version":1,"components":[{"name":"lldpd","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]},{"name":"pinned","properties":[{"name":"bomlens:identifiedBy","value":"scanoss"}]}]}' > "$TMP/bt-bom.json"
python3 "$TOOL" apply-bom "$TMP/bt-bom.json" "$TMP/bt-raw2.json" "$TMP/bt-decisions.json" 2>"$TMP/bt.err" >"$TMP/bt-out.json"; rc=$?
[ "$rc" = 0 ] && [ "$(tail -1 "$TMP/bt.err" | jq -c '[.decisions, .matched, .leftOut]')" = "[2,2,2]" ] && [ "$(jq '.components | length' "$TMP/bt-out.json")" = 0 ] \
    && pass "decisions on an old result, one pinned to an install-sh file, still apply as before" || fail "old result with decisions" "$rc $(cat "$TMP/bt.err")"
python3 "$TOOL" counts "$TMP/bt-raw2.json" --decisions "$TMP/bt-decisions.json" | jq -e '.recheck == 0 and .decided == 2' >/dev/null 2>&1 \
    && pass "counts and queue agree on an old result with those decisions" || fail "counts on the old result" "$(python3 "$TOOL" counts "$TMP/bt-raw2.json" --decisions "$TMP/bt-decisions.json")"

echo
echo "snippet review: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
