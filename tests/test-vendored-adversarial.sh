#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-vendored-adversarial.sh — adversarial No-Docker tests for --identify-vendored.
#
# Hammers the vendored-OSS identification pipeline (identify-vendored.sh +
# normalize-sbom.sh CPE synthesis + reconcile-vendored.sh + suggest-vendored.sh)
# with hostile and malformed SCANOSS output: injection in versions/names/paths,
# missing fields, weird version forms, huge result sets, and over-detection edges.
# A mock `scanoss-py` feeds crafted raw JSON, so this runs in CI without Docker or
# a network. Every case asserts: no crash, a spec-valid CycloneDX SBOM out, and —
# critically — no malformed CPE that could make Trivy reject the whole SBOM.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT_DIR/docker/lib"
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }

command -v jq >/dev/null 2>&1 || { echo "[ERROR] jq required"; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# shellcheck source=tests/lib/scanoss-mock.sh
. "$ROOT_DIR/tests/lib/scanoss-mock.sh"
# Every mock is a scanoss-mock script on PATH, run by the scanoss.cli of this environment.
scanoss_mock_env "$WORK/mockenv" >/dev/null || { echo "[ERROR] could not create a Python environment"; exit 1; }
VENDORED="$(scanoss_mock_lib "$LIB" "$WORK/lib" "$WORK/mockenv/bin/python")" || { echo "[ERROR] could not copy the library"; exit 1; }

# Mock scanoss-py: copy the fixture named by $SCANOSS_RAW_FIXTURE to the --output path.
mkdir -p "$WORK/bin"
printf '%s\n' '#!/bin/bash' \
  'o="";p="";for a in "$@";do [ "$p" = "--output" ] && o="$a";p="$a";done' \
  '[ -n "$o" ] && cp "$SCANOSS_RAW_FIXTURE" "$o" 2>/dev/null;exit 0' > "$WORK/bin/scanoss-mock"
scanoss_mock_bin "$WORK/bin"

# identify <raw_file> <out_file> — run identify-vendored.sh with the mock.
# SCANOSS_MIN_FILES=1 keeps single-file matches so these cases (which probe CPE
# grammar, version forms, injection, volume — not coverage) behave 1:1 with the
# crafted raw. The coverage filter itself is exercised in its own section below.
identify() {
    local raw="$1" out="$2" src="$WORK/src"
    rm -rf "$src"; mkdir -p "$src"; echo 'int main(void){return 0;}' > "$src/m.c"
    SCANOSS_RAW_FIXTURE="$raw" SCANOSS_MIN_FILES=1 PATH="$WORK/bin:$PATH" \
        bash "$VENDORED" "$src" "$out" "1.0" >/dev/null 2>&1
}
# valid_cdx <file> — true if it parses and components is an array.
valid_cdx() { jq -e '.bomFormat=="CycloneDX" and ((.components|type)=="array")' "$1" >/dev/null 2>&1; }
# cpe_fields <file> <name> — number of ':' fields in the component's cpe (0 = none).
cpe_fields() { jq -r --arg n "$2" '.components[]|select(.name==$n)|.cpe // "" | if .=="" then 0 else (split(":")|length) end' "$1" 2>/dev/null | head -1; }

echo "== CPE injection: hostile versions must never produce a malformed CPE =="
# Regression for the confirmed bug: a ':' / space / wildcard in the SCANOSS version
# shifted the 13-field cpe:2.3 grammar (14+ fields), which can make Trivy reject the
# whole SBOM. Such versions must yield NO cpe (identified-only), not a broken one.
for v in '1.0:evil va*l' '1.0 2.0' '*' 'a:b:c:d' '"; DROP' '1.0
2.0'; do
    raw="$WORK/raw.json"
    jq -n --arg v "$v" '{"src/x.c":[{id:"file",component:"openssl",version:$v,purl:["pkg:github/openssl/openssl"],licenses:[{name:"Apache-2.0"}],matched:"100%"}]}' > "$raw"
    identify "$raw" "$WORK/v.json"
    bash "$LIB/normalize-sbom.sh" "$WORK/v.json" >/dev/null 2>&1
    nf=$(cpe_fields "$WORK/v.json" openssl)
    if valid_cdx "$WORK/v.json" && [ "${nf:-0}" = "0" ]; then
        pass "hostile version [$(printf '%q' "$v")] -> no cpe, valid SBOM"
    else
        fail "hostile version [$(printf '%q' "$v")] produced cpe with $nf fields" "$(jq -c '.components[0].cpe' "$WORK/v.json" 2>/dev/null)"
    fi
done

echo "== legit versions still synthesize a valid 13-field cpe =="
for v in '3.0.0' '1.1.1w' '3.0.0-beta2' '1_1_1w'; do
    raw="$WORK/raw.json"
    jq -n --arg v "$v" '{"src/x.c":[{id:"file",component:"openssl",version:$v,purl:["pkg:github/openssl/openssl"],matched:"100%"}]}' > "$raw"
    identify "$raw" "$WORK/v.json"; bash "$LIB/normalize-sbom.sh" "$WORK/v.json" >/dev/null 2>&1
    nf=$(cpe_fields "$WORK/v.json" openssl)
    [ "${nf:-0}" = "13" ] && pass "legit version [$v] -> valid 13-field cpe" || fail "legit version [$v] cpe fields=$nf (expected 13)"
done

echo "== git-tag version normalization (strip component-/v- prefix) =="
jq -n '{"a.c":[{id:"file",component:"openssl",version:"openssl-3.0.0",purl:["pkg:github/openssl/openssl"],matched:"100%"}],
        "b.c":[{id:"file",component:"zlib",version:"v1.2.13",purl:["pkg:github/madler/zlib"],matched:"100%"}]}' > "$WORK/raw.json"
identify "$WORK/raw.json" "$WORK/v.json"
ov=$(jq -r '.components[]|select(.name=="openssl")|.version' "$WORK/v.json")
zv=$(jq -r '.components[]|select(.name=="zlib")|.version' "$WORK/v.json")
[ "$ov" = "3.0.0" ] && pass "openssl-3.0.0 -> 3.0.0" || fail "openssl version='$ov'"
[ "$zv" = "1.2.13" ] && pass "v1.2.13 -> 1.2.13" || fail "zlib version='$zv'"

echo "== malformed / missing fields degrade gracefully (no crash, valid SBOM) =="
# missing version, missing component, missing purl, empty purl array
jq -n '{"a.c":[{id:"file",component:"foo",purl:["pkg:github/foo/foo"],matched:"100%"}],
        "b.c":[{id:"file",version:"1.0",purl:["pkg:github/bar/bar"],matched:"90%"}],
        "c.c":[{id:"file",component:"baz",version:"1.0",matched:"100%"}],
        "d.c":[{id:"file",component:"qux",version:"1.0",purl:[],matched:"100%"}]}' > "$WORK/raw.json"
identify "$WORK/raw.json" "$WORK/v.json"
valid_cdx "$WORK/v.json" && pass "missing-field matches -> valid SBOM" || fail "missing-field matches broke the SBOM"
# component with no name (no component, no purl) must be dropped, not emitted blank
jq -n '{"a.c":[{id:"file",version:"1.0",matched:"100%"}]}' > "$WORK/raw.json"
identify "$WORK/raw.json" "$WORK/v.json"
nblank=$(jq '[.components[]|select((.name//"")=="")]|length' "$WORK/v.json" 2>/dev/null || echo 99)
[ "$nblank" = "0" ] && pass "nameless match dropped (no blank component)" || fail "emitted $nblank blank-name component(s)"

echo "== only snippet/none ids -> zero components =="
jq -n '{"a.c":[{id:"snippet",component:"x",version:"1",purl:["pkg:github/x/x"],matched:"30%"}],
        "b.c":[{id:"none"}]}' > "$WORK/raw.json"
identify "$WORK/raw.json" "$WORK/v.json"
n=$(jq '[.components[]?]|length' "$WORK/v.json"); { valid_cdx "$WORK/v.json" && [ "$n" = "0" ]; } && pass "snippet/none only -> 0 components" || fail "snippet/none produced $n components"

echo "== invalid / empty / non-JSON scanoss output -> graceful empty =="
printf 'not json {{{' > "$WORK/raw.json"; identify "$WORK/raw.json" "$WORK/v.json"
{ valid_cdx "$WORK/v.json" && [ "$(jq '[.components[]?]|length' "$WORK/v.json")" = "0" ]; } && pass "invalid JSON -> valid empty SBOM" || fail "invalid JSON not handled"
: > "$WORK/raw.json"; identify "$WORK/raw.json" "$WORK/v.json"
valid_cdx "$WORK/v.json" && pass "empty output -> valid empty SBOM" || fail "empty output not handled"

echo "== duplicate components across files dedupe by purl =="
jq -n '{"a.c":[{id:"file",component:"openssl",version:"3.0.0",purl:["pkg:github/openssl/openssl"],matched:"100%"}],
        "b.c":[{id:"file",component:"openssl",version:"3.0.0",purl:["pkg:github/openssl/openssl"],matched:"100%"}],
        "c.c":[{id:"file",component:"openssl",version:"3.0.0",purl:["pkg:github/openssl/openssl"],matched:"100%"}]}' > "$WORK/raw.json"
identify "$WORK/raw.json" "$WORK/v.json"
n=$(jq '[.components[]?]|length' "$WORK/v.json"); [ "$n" = "1" ] && pass "3 matches of openssl -> 1 component" || fail "dedupe failed, got $n"

echo "== name / path injection: jq survives, names preserved for escaping downstream =="
xss='<img src=x onerror=alert(1)>'
jq -n --arg x "$xss" '{"../../etc/passwd":[{id:"file",component:$x,version:"1.0",purl:["pkg:github/a/b"],matched:"100%"}]}' > "$WORK/raw.json"
identify "$WORK/raw.json" "$WORK/v.json"
valid_cdx "$WORK/v.json" && pass "XSS name + traversal path -> valid SBOM (no crash)" || fail "injection broke identify"
# NOTICE.html must escape the hostile component name (no raw <img ...>).
bash "$LIB/generate-notice.sh" "$WORK/v.json" "$WORK/n" "Proj" >/dev/null 2>&1
if [ -f "$WORK/n_NOTICE.html" ]; then
    if grep -qF '<img src=x onerror' "$WORK/n_NOTICE.html"; then
        fail "NOTICE.html did NOT escape the hostile component name (XSS)"
    else
        pass "NOTICE.html escapes the hostile component name"
    fi
else
    pass "NOTICE.html not produced for injected name (acceptable)"
fi

echo "== large result set (2000 matches) completes and stays well-formed =="
jq -n '[range(0;2000)] | map({key:("f\(.).c"),value:[{id:"file",component:("lib\(.)"),version:"1.0",purl:["pkg:github/o/lib\(.)"],matched:"100%"}]}) | from_entries' > "$WORK/raw.json"
identify "$WORK/raw.json" "$WORK/v.json"
n=$(jq '[.components[]?]|length' "$WORK/v.json" 2>/dev/null || echo 0)
{ valid_cdx "$WORK/v.json" && [ "${n:-0}" -ge 1900 ]; } && pass "2000-match scan -> valid SBOM ($n components)" || fail "large scan degraded (n=$n)"

echo "== reconcile: exact name match only (substring must NOT be dropped) =="
base="$WORK/base.json"; vend="$WORK/vend.json"
jq -n '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,components:[{name:"ssl",version:"1",purl:"pkg:npm/ssl@1"}]}' > "$base"
jq -n '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,components:[{name:"openssl",version:"3.0.0",purl:"pkg:github/openssl/openssl"}]}' > "$vend"
dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend")
keep=$(jq '[.components[]?]|length' "$vend")
{ [ "$dropped" = "0" ] && [ "$keep" = "1" ]; } && pass "'ssl' base does not drop 'openssl' vendored (exact-match only)" || fail "substring wrongly reconciled (dropped=$dropped)"

echo "== reconcile: case-insensitive exact match drops the duplicate =="
jq -n '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,components:[{name:"OpenSSL",version:"3",purl:"pkg:npm/openssl@3"}]}' > "$base"
jq -n '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,components:[{name:"openssl",version:"3.0.0",purl:"pkg:github/openssl/openssl"},{name:"liblfds",version:"6.1.1",purl:"pkg:github/liblfds/liblfds"}]}' > "$vend"
dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend")
keep=$(jq -r '[.components[].name]|join(",")' "$vend")
{ [ "$dropped" = "1" ] && [ "$keep" = "liblfds" ]; } && pass "case-insensitive dup dropped, real find kept" || fail "dropped=$dropped keep='$keep'"

echo "== reconcile: empty/null base components -> nothing dropped, no crash =="
jq -n '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,components:null}' > "$base"
jq -n '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,components:[{name:"liblfds",version:"6.1.1",purl:"pkg:github/liblfds/liblfds"}]}' > "$vend"
dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend" 2>/dev/null)
{ [ "${dropped:-x}" = "0" ] && [ "$(jq '[.components[]?]|length' "$vend")" = "1" ]; } && pass "null base components -> 0 dropped, vendored intact" || fail "null base mishandled (dropped='$dropped')"

echo "== reconcile: a version-less generic base entry is filled in place from the match =="
# cdxgen lists a name it only read from a CMake file as pkg:generic/<name> with no version,
# CPE or licence. The match knows them, so the entry takes them over and keeps everything else.
rbase() { jq -n --argjson c "$1" --argjson d "${2:-[]}" '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,metadata:{component:{type:"application",name:"app","bom-ref":"root"}},components:$c,dependencies:$d}' > "$base"; }
rvend() { jq -n --argjson c "$1" '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,metadata:{properties:[{name:"bomlens:scanoss:status",value:"ok"}]},components:$c}' > "$vend"; }
NANO='{"type":"library","name":"nanomsg","version":"1.2.1","purl":"pkg:generic/nanomsg","cpe":"cpe:2.3:a:nanomsg:nanomsg:1.2.1:*:*:*:*:*:*:*","licenses":[{"license":{"name":"MIT"}}],"properties":[{"name":"bomlens:layer","value":"vendored"},{"name":"bomlens:identifiedBy","value":"scanoss"},{"name":"bomlens:scanoss:match","value":"100%"}]}'
ENTRY='{"type":"library","name":"nanomsg","purl":"pkg:generic/nanomsg","bom-ref":"pkg:generic/nanomsg","scope":"required","evidence":{"identity":[{"field":"name"}]},"components":[{"name":"inner","bom-ref":"in1"}],"hashes":[{"alg":"SHA-1","content":"aa"}],"properties":[{"name":"cdx:cmake:subprojectDir","value":"nanomsg-1.2.1"},{"name":"bomlens:layer","value":"layer-0"}]}'
rbase "[$ENTRY,{\"name\":\"left\",\"version\":\"1\",\"purl\":\"pkg:npm/left@1\",\"bom-ref\":\"L\"}]" '[{"ref":"root","dependsOn":["pkg:generic/nanomsg","L"]},{"ref":"pkg:generic/nanomsg","dependsOn":["L"]}]'
jq '.compositions=[{"aggregate":"unknown","assemblies":["pkg:generic/nanomsg"]}]' "$base" > "$base.t" && mv "$base.t" "$base"
rvend "[$NANO]"
jq -c '[.dependencies,.compositions]' "$base" > "$WORK/refs.before"
chmod 640 "$base" "$vend"; modebefore=$(ls -l "$base" | cut -c1-10)
dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend" 2>"$WORK/rec.err")
jq -e '.components[0] as $c | $c.version=="1.2.1" and $c.purl=="pkg:generic/nanomsg" and ($c.cpe|startswith("cpe:2.3:a:nanomsg:nanomsg:1.2.1")) and $c.licenses[0].license.name=="MIT"
       and $c["bom-ref"]=="pkg:generic/nanomsg" and $c.scope=="required" and $c.evidence.identity[0].field=="name" and $c.components[0]["bom-ref"]=="in1" and $c.hashes[0].content=="aa"
       and ([$c.properties[]|select(.name=="cdx:cmake:subprojectDir")]|length)==1 and ([$c.properties[]|select(.name=="bomlens:identifiedBy" and .value=="scanoss")]|length)==1
       and ([$c.properties[]|select(.name=="bomlens:layer")|.value]==["layer-0","vendored"]) and ([$c.properties[]|select(.name=="bomlens:filledFrom")]|length)==1' "$base" >/dev/null \
  && [ "$dropped" = "0" ] && [ "$(jq '.components|length' "$vend")" = "0" ] && [ "$(jq -r '.metadata.properties[0].value' "$vend")" = "ok" ] \
  && pass "the entry takes version, purl, CPE, licence and match properties, keeps its ref, scope, evidence, nested parts and hashes; the match leaves the vendored SBOM" || fail "fill: dropped=$dropped $(jq -c '.components[0]' "$base")"
[ "$(jq -c '[.dependencies,.compositions]' "$base")" = "$(cat "$WORK/refs.before")" ] && pass "no reference changes" || fail "references changed"
[ "$(ls -l "$base" | cut -c1-10)" = "$modebefore" ] && [ "$(ls -l "$vend" | cut -c1-10)" = "-rw-r-----" ] && pass "owner and mode of both files are kept" || fail "mode changed"
grep -q "filled in the version of 1 component" "$WORK/rec.err" && ! grep -q "candidates" "$WORK/rec.err" && pass "the log line says how many were filled" || fail "no fill log line: $(cat "$WORK/rec.err")"
ls "$WORK"/base.json.* "$WORK"/vend.json.* >/dev/null 2>&1 && fail "temporary files left" || pass "no temporary file is left beside the SBOMs"
bash "$LIB/merge-sbom.sh" "$WORK/rmerged.json" app 1 "$base" "$vend" >/dev/null 2>&1 || true
jq -e '([.components[]|select(.name=="nanomsg")]|length)==1 and ([.components[]|select(.name=="nanomsg")][0].version=="1.2.1") and ([.dependencies[]|select(.ref=="root")][0].dependsOn|sort)==["L","pkg:generic/nanomsg"]' "$WORK/rmerged.json" >/dev/null 2>&1 \
  && pass "a merge that follows carries the filled component and its references" || fail "merge after fill: $(jq -c '.dependencies' "$WORK/rmerged.json" 2>&1 | head -c 300)"

echo "== reconcile: the entry keeps what it has when the match has none =="
rbase '[{"name":"nanomsg","purl":"pkg:generic/nanomsg","bom-ref":"A","licenses":[{"license":{"id":"ISC"}}],"externalReferences":[{"type":"website","url":"https://example.org"}],"supplier":{"name":"S"}}]'
rvend '[{"name":"NanoMsg","version":"1.2.1","purl":"pkg:generic/nanomsg","externalReferences":[{"type":"vcs","url":"https://x"}],"supplier":{"name":"T"},"hashes":[{"alg":"SHA-1","content":"bb"}]}]'
bash "$LIB/reconcile-vendored.sh" "$base" "$vend" >/dev/null 2>&1
jq -e '.components[0] as $c | $c.name=="NanoMsg" and $c.licenses[0].license.id=="ISC" and $c.externalReferences[0].type=="website" and $c.supplier.name=="S" and $c.hashes[0].content=="bb" and $c.version=="1.2.1"' "$base" >/dev/null \
  && pass "licence, references and supplier stay, hashes are added, the name is the match's spelling (case-insensitive name match)" || fail "keep: $(jq -c '.components[0]' "$base")"

echo "== reconcile: an entry named like metadata.component is still filled =="
jq '.metadata.component.name="nanomsg"' "$base" > "$base.t" && mv "$base.t" "$base"
rbase '[{"name":"nanomsg","purl":"pkg:generic/nanomsg","bom-ref":"A"}]'; jq '.metadata.component.name="nanomsg"' "$base" > "$base.t" && mv "$base.t" "$base"
rvend "[$NANO]"
bash "$LIB/reconcile-vendored.sh" "$base" "$vend" >/dev/null 2>&1
[ "$(jq -r '.components[0].version' "$base")" = "1.2.1" ] && [ "$(jq '.components|length' "$vend")" = "0" ] && pass "the root's name does not block the fill" || fail "root-named entry not filled"

echo "== reconcile: a versioned copy of the same library keeps the entry as it is =="
# cdxgen lists zlib-1.2.13 (a folder with its licence, versioned) and zlib (the CMake subproject, no version).
# vendored-upstream.py folds those two; a filled second zlib would be a second version.
ZV='{"type":"library","name":"zlib-1.2.13","version":"1.2.13","purl":"pkg:generic/zlib-1.2.13#third_party/zlib-1.2.13","bom-ref":"zv","properties":[{"name":"cdx:vendored","value":"true"},{"name":"cdx:vendored:path","value":"third_party/zlib-1.2.13"}]}'
ZE='{"type":"library","name":"zlib","purl":"pkg:generic/zlib","bom-ref":"ze","properties":[{"name":"cdx:cmake:subprojectDir","value":"third_party/zlib-1.2.13"}]}'
rbase "[$ZV,$ZE]"; cp "$base" "$base.orig"
rvend '[{"name":"zlib","version":"1.2.13","purl":"pkg:github/madler/zlib@v1.2.13"}]'
dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend" 2>/dev/null)
{ [ "$dropped" = "1" ] && cmp -s "$base" "$base.orig" && [ "$(jq '.components|length' "$vend")" = "0" ]; } \
  && pass "same folder: match dropped, base untouched (one zlib)" || fail "two zlib: dropped=$dropped"
ZV2='{"type":"library","name":"zlib_1.2.13","version":"1.2.13","purl":"pkg:generic/zlib_1.2.13","bom-ref":"zv","properties":[{"name":"cdx:vendored","value":"true"}]}'
rbase "[$ZV2,{\"name\":\"zlib\",\"purl\":\"pkg:generic/zlib\",\"bom-ref\":\"ze\"}]"; cp "$base" "$base.orig"
rvend '[{"name":"zlib","version":"1.2.13","purl":"pkg:github/madler/zlib@v1.2.13"}]'
dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend" 2>/dev/null)
{ [ "$dropped" = "1" ] && cmp -s "$base" "$base.orig"; } && pass "same name once the version suffix is removed: match dropped, base untouched" || fail "suffix: dropped=$dropped"
# the folder entry that cdxgen lists from the licence file alone has no version and must not block
NF='{"type":"library","name":"nanomsg-1.2.1","purl":"pkg:generic/nanomsg-1.2.1#nanomsg-1.2.1","bom-ref":"nf","properties":[{"name":"cdx:vendored","value":"true"},{"name":"cdx:vendored:path","value":"nanomsg-1.2.1"}]}'
rbase "[$NF,{\"name\":\"nanomsg\",\"purl\":\"pkg:generic/nanomsg\",\"bom-ref\":\"ne\",\"properties\":[{\"name\":\"cdx:cmake:subprojectDir\",\"value\":\"nanomsg-1.2.1\"}]}]"
rvend "[$NANO]"
bash "$LIB/reconcile-vendored.sh" "$base" "$vend" >/dev/null 2>&1
{ [ "$(jq -r '[.components[]|select(.name=="nanomsg")][0].version' "$base")" = "1.2.1" ] && [ "$(jq -r '.components[0].version // "none"' "$base")" = "none" ]; } \
  && pass "a version-less licence-file entry of the folder does not block the fill and stays as it was" || fail "folder entry blocked: $(jq -c '[.components[]|[.name,.version]]' "$base")"

echo "== reconcile: what stays authoritative =="
rbase '[{"name":"BISON","version":"2.5","purl":"pkg:generic/BISON@2.5","bom-ref":"b1"},{"name":"leftpad","purl":"pkg:npm/leftpad","bom-ref":"b2"},{"name":"mine","purl":"pkg:generic/mine","bom-ref":"b3","properties":[{"name":"bomlens:declared","value":"true"}]},{"name":"withcpe","purl":"pkg:generic/withcpe","cpe":"cpe:2.3:a:x:withcpe:*:*:*:*:*:*:*:*","bom-ref":"b4"},{"name":"qual","purl":"pkg:generic/qual?arch=x","bom-ref":"b5"},{"name":"fp","purl":"pkg:generic/fp","bom-ref":"b6","properties":[{"name":"bomlens:origin","value":"first-party"}]}]'
cp "$base" "$base.orig"
rvend '[{"name":"bison","version":"3.0","purl":"pkg:github/x/bison@3.0"},{"name":"leftpad","version":"1","purl":"pkg:github/x/leftpad@1"},{"name":"mine","version":"2","purl":"pkg:github/x/mine@2"},{"name":"withcpe","version":"2"},{"name":"qual","version":"2"},{"name":"fp","version":"2"},{"name":"other","version":"1","purl":"pkg:github/x/other@1"}]'
dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend" 2>/dev/null)
{ [ "$dropped" = "6" ] && [ "$(jq -r '[.components[].name]|join(",")' "$vend")" = "other" ] && cmp -s "$base" "$base.orig"; } \
  && pass "versioned generic, npm purl, declared, first-party, CPE and qualified purl entries: matches dropped, base byte-identical" || fail "authoritative: dropped=$dropped"

echo "== reconcile: candidates-only match fills without a version =="
rbase '[{"name":"nanomsg","purl":"pkg:generic/nanomsg","bom-ref":"A"}]' '[{"ref":"root","dependsOn":["A"]}]'
rvend '[{"name":"nanomsg","purl":"pkg:github/nanomsg/nanomsg","licenses":[{"license":{"name":"MIT"}}],"properties":[{"name":"bomlens:versionCandidates","value":"1.1.5,1.2.1"},{"name":"bomlens:identifiedBy","value":"scanoss"}]}]'
dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend" 2>/dev/null)
jq -e '.components[0] as $c | ($c.version==null) and $c.purl=="pkg:github/nanomsg/nanomsg" and $c.licenses[0].license.name=="MIT" and ([$c.properties[]|select(.name=="bomlens:versionCandidates")|.value]==["1.1.5,1.2.1"]) and .dependencies[0].dependsOn==["A"]' "$base" >/dev/null \
  && [ "$dropped" = "0" ] && [ "$(jq '.components|length' "$vend")" = "0" ] && pass "candidates and licence are filled in, no version" || fail "candidates: $(jq -c '.components[0]' "$base")"

echo "== reconcile: several entries of one name =="
rbase '[{"name":"nanomsg","purl":"pkg:generic/nanomsg","bom-ref":"A"},{"name":"NanoMsg","bom-ref":"B"}]'
rvend "[$NANO,$NANO]"
bash "$LIB/reconcile-vendored.sh" "$base" "$vend" >/dev/null 2>&1
{ [ "$(jq -r '[.components[]|.version // "-"]|join(",")' "$base")" = "1.2.1,-" ] && [ "$(jq '.components|length' "$vend")" = "1" ]; } \
  && pass "the first entry is filled, the second stays as listed, a second match of the name stays in the vendored SBOM" || fail "several: $(jq -c '[.components[]|[.name,.version]]' "$base")"

echo "== reconcile: write failures and malformed input leave both files untouched =="
rbase '[{"name":"nanomsg","purl":"pkg:generic/nanomsg","bom-ref":"A"}]'
rvend "[$NANO]"
cp "$base" "$base.orig"; cp "$vend" "$vend.orig"
printf '{"components": [' > "$WORK/broken.json"
out1=$(bash "$LIB/reconcile-vendored.sh" "$WORK/broken.json" "$vend" 2>/dev/null)
out2=$(bash "$LIB/reconcile-vendored.sh" "$base" "$WORK/broken.json" 2>/dev/null)
echo '[1,2]' > "$WORK/arr.json"; out4=$(bash "$LIB/reconcile-vendored.sh" "$base" "$WORK/arr.json" 2>/dev/null)
jq -n '{components:"x"}' > "$WORK/odd.json"; cp "$WORK/odd.json" "$WORK/odd.orig"
out3=$(bash "$LIB/reconcile-vendored.sh" "$WORK/odd.json" "$vend" 2>/dev/null)
{ [ "$out1$out2$out3$out4" = "0000" ] && cmp -s "$vend" "$vend.orig" && cmp -s "$base" "$base.orig" && cmp -s "$WORK/odd.json" "$WORK/odd.orig" && [ "$(cat "$WORK/arr.json")" = "[1,2]" ]; } \
  && pass "malformed base or vendored file: 0 printed, nothing rewritten" || fail "malformed: $out1/$out2/$out3/$out4"
# a file-size limit makes every write past it fail, as a full disk does
jq -n '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,components:([{name:"nanomsg",purl:"pkg:generic/nanomsg","bom-ref":"A"}] + [range(0;400)|{name:("p\(.)"),version:"1",purl:("pkg:npm/p\(.)@1"),"bom-ref":("p\(.)")}])}' > "$base"
mkdir -p "$WORK/wf"; cp "$base" "$WORK/wf/b.json"; cp "$vend" "$WORK/wf/v.json"; cp "$base" "$base.orig"
out5=$( (trap '' XFSZ; ulimit -f 8; bash "$LIB/reconcile-vendored.sh" "$WORK/wf/b.json" "$WORK/wf/v.json" 2>/dev/null) )
{ [ "$out5" = "0" ] && cmp -s "$WORK/wf/b.json" "$base.orig" && cmp -s "$WORK/wf/v.json" "$vend.orig" && [ "$(ls "$WORK/wf" | wc -l | tr -d ' ')" = "2" ]; } \
  && pass "a write that fails leaves both files whole, leaves no temporary file and prints 0" || fail "write failure: out=$out5 files=$(ls "$WORK/wf" | tr '\n' ' ')"
if [ "$(id -u)" != 0 ]; then
    mkdir -p "$WORK/ro"; cp "$base" "$WORK/ro/b.json"; cp "$vend" "$WORK/ro/v.json"; chmod 555 "$WORK/ro"
    out6=$(bash "$LIB/reconcile-vendored.sh" "$WORK/ro/b.json" "$WORK/ro/v.json" 2>/dev/null); chmod 755 "$WORK/ro"
    { [ "$out6" = "0" ] && cmp -s "$WORK/ro/b.json" "$base.orig" && cmp -s "$WORK/ro/v.json" "$vend.orig"; } && pass "a folder that cannot be written to: nothing changes, 0 printed" || fail "read-only folder: $out6"
fi

echo "== reconcile: an entry with a subpath is filled, a qualified purl stays =="
rbase '[{"name":"zlib","purl":"pkg:generic/zlib#third_party/zlib","bom-ref":"S"},{"name":"qq","purl":"pkg:generic/qq?vcs_url=git%2Bhttps://x/y","bom-ref":"Q"}]'
rvend '[{"name":"zlib","version":"1.2.13","purl":"pkg:generic/zlib"},{"name":"qq","version":"1","purl":"pkg:generic/qq"}]'
dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend" 2>/dev/null)
{ [ "$dropped" = "1" ] && [ "$(jq -r '.components[0]|.version+" "+.purl' "$base")" = "1.2.13 pkg:generic/zlib" ] && [ "$(jq -r '.components[1].version // "-"' "$base")" = "-" ]; } \
  && pass "a subpath-only entry is filled, a qualified purl stays authoritative" || fail "subpath: dropped=$dropped $(jq -c '[.components[]|[.name,.version,.purl]]' "$base")"

echo "== reconcile: the record holds no URL, no contact and no value =="
rbase '[{"name":"nanomsg","purl":"pkg:generic/nanomsg#x/y","bom-ref":"A"}]'
rvend '[{"name":"nanomsg","version":"1.2.1","purl":"pkg:generic/nanomsg","externalReferences":[{"type":"vcs","url":"https://user:secret@example.org/r.git"}],"supplier":{"name":"A","contact":[{"email":"a@b.org"}]},"properties":[{"name":"bomlens:scanoss:match","value":"100%"}]}]'
bash "$LIB/reconcile-vendored.sh" "$base" "$vend" >/dev/null 2>&1
REC=$(jq -r '.components[0].properties[]|select(.name=="bomlens:filledFrom")|.value' "$base")
{ ! echo "$REC" | grep -q '://\|@[a-z]\|secret' && echo "$REC" | jq -e '.n=="nanomsg" and .p=="pkg%3Agenric%2Fnanomsg%23x%2Fy" or (.p|test("nanomsg"))' >/dev/null && echo "$REC" | jq -e '(.f|sort)==["externalReferences","supplier"] and (.a|index("bomlens:scanoss:match")!=null) and (.a|index("bomlens:layer")!=null)' >/dev/null; } \
  && pass "filledFrom names the fields and properties added, and carries no URL, contact or value" || fail "record: $REC"

echo "== reconcile: any cdx:vendored:path of the versioned copy counts =="
rbase '[{"name":"copy-1.2.13","version":"1.2.13","purl":"pkg:generic/copy-1.2.13","bom-ref":"zv","properties":[{"name":"cdx:vendored","value":"true"},{"name":"cdx:vendored:path","value":"a/zlib-1.2.13"},{"name":"cdx:vendored:path","value":"b/zlib-1.2.13"}]},{"name":"zlib","purl":"pkg:generic/zlib","bom-ref":"ze","properties":[{"name":"cdx:cmake:subprojectDir","value":"b/zlib-1.2.13"}]}]'
cp "$base" "$base.orig"; rvend '[{"name":"zlib","version":"1.2.13","purl":"pkg:generic/zlib"}]'
dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend" 2>/dev/null)
{ [ "$dropped" = "1" ] && cmp -s "$base" "$base.orig"; } && pass "the second path of a copy found in two folders blocks the fill" || fail "multi path: dropped=$dropped"

echo "== reconcile: the log counts fills with a version and candidates-only fills apart =="
rbase '[{"name":"a","purl":"pkg:generic/a","bom-ref":"A"},{"name":"b","purl":"pkg:generic/b","bom-ref":"B"}]'
rvend '[{"name":"a","version":"1","purl":"pkg:generic/a"},{"name":"b","purl":"pkg:generic/b","properties":[{"name":"bomlens:versionCandidates","value":"1,2"}]}]'
bash "$LIB/reconcile-vendored.sh" "$base" "$vend" >/dev/null 2>"$WORK/rec2.err"
{ grep -q "filled in the version of 1 component" "$WORK/rec2.err" && grep -q "version candidates of 1 component" "$WORK/rec2.err"; } \
  && pass "one line for the version filled, one for the candidates" || fail "log: $(cat "$WORK/rec2.err")"

echo "== reconcile: a base that cannot be written still loses the covered matches =="
if [ "$(id -u)" != 0 ]; then
    rm -rf "$WORK/rob" "$WORK/rw"; mkdir -p "$WORK/rob" "$WORK/rw"
    jq -n '{components:[{name:"nanomsg",purl:"pkg:generic/nanomsg","bom-ref":"A"},{name:"left",version:"1",purl:"pkg:npm/left@1"}]}' > "$WORK/rob/b.json"
    jq -n --argjson n "$NANO" '{components:[$n,{name:"left",version:"1",purl:"pkg:github/x/left@1"},{name:"other",version:"1",purl:"pkg:github/x/other@1"}]}' > "$WORK/rw/v.json"
    cp "$WORK/rob/b.json" "$WORK/b.orig"; chmod 555 "$WORK/rob"
    out7=$(bash "$LIB/reconcile-vendored.sh" "$WORK/rob/b.json" "$WORK/rw/v.json" 2>"$WORK/rec3.err"); chmod 755 "$WORK/rob"
    { [ "$out7" = "1" ] && cmp -s "$WORK/rob/b.json" "$WORK/b.orig" && [ "$(jq -r '[.components[].name]|sort|join(",")' "$WORK/rw/v.json")" = "nanomsg,other" ] && grep -q "^\[WARN\].*could not be written" "$WORK/rec3.err"; } \
      && pass "the covered match is dropped, the match for the name-only entry stays in the vendored set, a warning says so" || fail "unwritable base: out=$out7 $(cat "$WORK/rec3.err")"
fi

echo "== reconcile: with two entries of one folder the cdx:vendored one is filled, in either order =="
CM='{"type":"library","name":"zlib","purl":"pkg:generic/zlib","bom-ref":"cm","properties":[{"name":"cdx:cmake:subprojectDir","value":"third_party/zlib"}]}'
VD='{"type":"library","name":"zlib","purl":"pkg:generic/zlib#third_party/zlib","bom-ref":"vd","properties":[{"name":"cdx:vendored","value":"true"},{"name":"cdx:vendored:path","value":"third_party/zlib"}]}'
for order in "$CM,$VD" "$VD,$CM"; do
    rbase "[$order]"
    rvend '[{"name":"zlib","version":"1.2.11","purl":"pkg:generic/zlib"}]'
    bash "$LIB/reconcile-vendored.sh" "$base" "$vend" >/dev/null 2>&1
    python3 "$LIB/vendored-upstream.py" "$base" >/dev/null 2>&1
    { [ "$(jq '[.components[]|select(.name=="zlib")]|length' "$base")" = "1" ] && [ "$(jq -r '[.components[]|select(.name=="zlib")][0].version' "$base")" = "1.2.11" ]; } \
      && pass "one zlib 1.2.11 after vendored-upstream.py (${order:0:14}... first)" || fail "folder entries: $(jq -c '[.components[]|[.name,.version,."bom-ref"]]' "$base")"
done

echo "== reconcile: the entry's own cdx:vendored:path or purl subpath is compared with the versioned copy =="
ZC='{"name":"copy-1.2.13","version":"1.2.13","purl":"pkg:generic/copy-1.2.13","bom-ref":"zv","properties":[{"name":"cdx:vendored","value":"true"},{"name":"cdx:vendored:path","value":"t/z-1.2.13"}]}'
for E in '{"name":"zz","purl":"pkg:generic/zz","bom-ref":"e","properties":[{"name":"cdx:vendored:path","value":"t/z-1.2.13"}]}' '{"name":"zz","purl":"pkg:generic/zz#t/z-1.2.13","bom-ref":"e"}'; do
    rbase "[$ZC,$E]"; cp "$base" "$base.orig"
    rvend '[{"name":"zz","version":"1","purl":"pkg:generic/zz"}]'
    dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend" 2>/dev/null)
    { [ "$dropped" = "1" ] && cmp -s "$base" "$base.orig"; } && pass "same folder by the entry's own path or subpath: match dropped" || fail "own path: dropped=$dropped"
done

echo "== reconcile: a large SBOM is handled in linear time and without an argument limit =="
jq -n '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,components:([{name:"nanomsg",purl:"pkg:generic/nanomsg","bom-ref":"A"}] + [range(0;60000)|{name:("p\(.)"),version:"1",purl:("pkg:npm/p\(.)@1"),"bom-ref":("p\(.)"),properties:[{name:"k",value:("v" * 20)}]}]),dependencies:[range(0;60000)|{ref:("p\(.)"),dependsOn:["A"]}]}' > "$base"
rvend "[$NANO]"
t0=$(date +%s); dropped=$(bash "$LIB/reconcile-vendored.sh" "$base" "$vend" 2>/dev/null); t1=$(date +%s)
{ [ "$(jq -r '.components[0].version' "$base")" = "1.2.1" ] && [ $((t1 - t0)) -lt 60 ]; } && pass "60000 components filled in $((t1 - t0)) s" || fail "large SBOM: $((t1 - t0)) s"

echo "== entrypoint: a failed merge puts the scan's SBOM back as it was =="
# The vendored step of docker/entrypoint.sh, run on its own with a merge that fails.
EP="$ROOT_DIR/docker/entrypoint.sh"
start=$(grep -n 'VEND_N=$(jq' "$EP" | head -1 | cut -d: -f1)
end=$(grep -n '^        \[ -z "$PREFILL_SBOM" \] || rm -f "$PREFILL_SBOM"$' "$EP" | tail -1 | cut -d: -f1)
if [ -n "$start" ] && [ -n "$end" ]; then
    mkdir -p "$WORK/eplib"; cp "$LIB/reconcile-vendored.sh" "$WORK/eplib/"; printf '#!/bin/bash\nexit 1\n' > "$WORK/eplib/merge-sbom.sh"
    sed -n "${start},${end}p" "$EP" > "$WORK/epblock.sh"
    rbase '[{"name":"nanomsg","purl":"pkg:generic/nanomsg","bom-ref":"A"}]'; cp "$base" "$base.orig"
    rvend "[$NANO,{\"name\":\"other\",\"version\":\"1\",\"purl\":\"pkg:github/x/other@1\"}]"
    ( set -e; LIBDIR="$WORK/eplib"; OUTPUT_FILE="$base"; VEND_SBOM="$vend"; PROJECT_NAME=p; PROJECT_VERSION=1; _vend_status=ok
      . "$WORK/epblock.sh" ) >/dev/null 2>&1
    cmp -s "$base" "$base.orig" && [ ! -e "$base.prefill" ] && pass "the merge failed: the scan's SBOM is the one from before the fill, and no copy is left" || fail "failed merge left a filled SBOM"
    rbase '[{"name":"nanomsg","purl":"pkg:generic/nanomsg","bom-ref":"A"}]'; rvend "[$NANO]"
    # shellcheck disable=SC2034  # read by the extracted block
    eplog=$( ( set -e; LIBDIR="$WORK/eplib"; OUTPUT_FILE="$base"; VEND_SBOM="$vend"; PROJECT_NAME=p; PROJECT_VERSION=1; _vend_status=ok
      . "$WORK/epblock.sh" ) 2>&1 )
    [ "$(jq -r '.components[0].version' "$base")" = "1.2.1" ] && pass "nothing left to merge after a fill: the filled SBOM stays" || fail "fill lost when no merge was needed"
    { echo "$eplog" | grep -q "nothing is left to merge" && ! echo "$eplog" | grep -q "no new vendored open source"; } \
      && pass "after a fill the log does not say that nothing was found" || fail "log after a fill: $eplog"
    grep -q 'rm -f "${PREFILL_SBOM:-}"\|rm -f "$PREFILL_SBOM"' <(sed -n '/^entry_exit_trap()/,/^}/p' "$EP") \
      && pass "the exit trap removes the kept copy of the SBOM" || fail "exit trap does not remove the kept copy"
else fail "could not find the vendored step in entrypoint.sh"; fi

echo "== suggest: boundary + non-trigger cases =="
sb="$WORK/sug.json"; csrc="$WORK/csrc"; rm -rf "$csrc"; mkdir -p "$csrc"; echo 'int x;' > "$csrc/a.c"
# headers-only C tree (only .h) still counts as C/C++
rm -rf "$WORK/hsrc"; mkdir -p "$WORK/hsrc"; echo 'int x;' > "$WORK/hsrc/a.h"
jq -n '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,metadata:{},components:[]}' > "$sb"
IDENTIFY_VENDORED=false bash "$LIB/suggest-vendored.sh" "$sb" "$WORK/hsrc" >/dev/null 2>&1
jq -e '.metadata.properties[]?|select(.name=="bomlens:suggest-identify-vendored")' "$sb" >/dev/null 2>&1 && pass "headers-only C tree triggers suggestion" || fail "headers-only tree did not trigger"
# manifest in a subdir -> detect_lang at root is still 'unknown', so suggestion is allowed;
# manifest at ROOT must NOT trigger.
jq -n '{bomFormat:"CycloneDX",specVersion:"1.6",version:1,metadata:{},components:[]}' > "$sb"
echo '{"name":"x"}' > "$csrc/package.json"
IDENTIFY_VENDORED=false bash "$LIB/suggest-vendored.sh" "$sb" "$csrc" >/dev/null 2>&1
jq -e '.metadata.properties[]?|select(.name=="bomlens:suggest-identify-vendored")' "$sb" >/dev/null 2>&1 && fail "root manifest wrongly triggered suggestion" || pass "root package.json suppresses suggestion"

echo "== byte-stable: identical mock input -> byte-identical normalized output =="
jq -n '{"a.c":[{id:"file",component:"openssl",version:"3.0.0",purl:["pkg:github/openssl/openssl"],matched:"100%"}]}' > "$WORK/raw.json"
identify "$WORK/raw.json" "$WORK/s1.json"; identify "$WORK/raw.json" "$WORK/s2.json"
bash "$LIB/normalize-sbom.sh" "$WORK/s1.json" --stable >/dev/null 2>&1
bash "$LIB/normalize-sbom.sh" "$WORK/s2.json" --stable >/dev/null 2>&1
if diff -q "$WORK/s1.json" "$WORK/s2.json" >/dev/null 2>&1; then pass "two identical scans are byte-identical after --stable"; else fail "byte-stable diff" "$(diff "$WORK/s1.json" "$WORK/s2.json" | head)"; fi

echo "== coverage filter: single-file fork noise dropped, real lib consolidated =="
# Models the real-OSSKB failure mode: a widely-copied library (openssl) matches
# scattered downstream forks (same NAME, differing purl/version), plus one-off
# single-file matches to unrelated projects. The default SCANOSS_MIN_FILES=2
# should drop the one-off noise and consolidate openssl to one component with the
# CONSENSUS version/purl (not the minority wrong one).
cat > "$WORK/cov.json" <<'COV'
{
 "f1.c":[{"id":"file","component":"openssl","version":"3.0.0","purl":["pkg:github/openssl/openssl"],"matched":"100%"}],
 "f2.c":[{"id":"file","component":"openssl","version":"3.0.0","purl":["pkg:github/openssl/openssl"],"matched":"100%"}],
 "f3.c":[{"id":"file","component":"openssl","version":"3.0.0","purl":["pkg:github/openssl/openssl"],"matched":"100%"}],
 "f4.c":[{"id":"file","component":"openssl","version":"OpenSSL_0_9_1c","purl":["pkg:github/bilibili/openssl"],"matched":"100%"}],
 "g1.c":[{"id":"file","component":"globus-toolkit","version":"1.0","purl":["pkg:github/globus/globus-toolkit"],"matched":"100%"}],
 "h1.c":[{"id":"file","component":"halite","version":"0.4","purl":["pkg:github/x/halite"],"matched":"100%"}],
 "l1.c":[{"id":"file","component":"liblfds","version":"6.1.1","purl":["pkg:github/liblfds/liblfds"],"matched":"100%"}],
 "l2.c":[{"id":"file","component":"liblfds","version":"6.1.1","purl":["pkg:github/liblfds/liblfds"],"matched":"100%"}]
}
COV
mkdir -p "$WORK/srctree"; echo 'int x;' > "$WORK/srctree/a.c"
SCANOSS_RAW_FIXTURE="$WORK/cov.json" PATH="$WORK/bin:$PATH" \
    bash "$VENDORED" "$WORK/srctree" "$WORK/cov-out.json" "1.0" >/dev/null 2>&1
names=$(jq -r '[.components[].name] | sort | join(",")' "$WORK/cov-out.json" 2>/dev/null)
[ "$names" = "liblfds,openssl" ] && pass "default threshold keeps only multi-file libs (openssl, liblfds); fork noise dropped" || fail "coverage filter result='$names', expected liblfds,openssl"
ov=$(jq -r '.components[]|select(.name=="openssl")|.version' "$WORK/cov-out.json" 2>/dev/null)
op=$(jq -r '.components[]|select(.name=="openssl")|.purl' "$WORK/cov-out.json" 2>/dev/null)
[ "$ov" = "3.0.0" ] && pass "openssl resolves to the consensus version (3.0.0, not the minority 0.9.1c)" || fail "openssl version='$ov', expected 3.0.0"
[ "$op" = "pkg:github/openssl/openssl" ] && pass "openssl resolves to the consensus PURL (canonical, not the fork)" || fail "openssl purl='$op'"
ofiles=$(jq -r '.components[]|select(.name=="openssl")|.properties[]|select(.name=="bomlens:scanoss:files")|.value' "$WORK/cov-out.json" 2>/dev/null)
[ "$ofiles" = "4" ] && pass "openssl carries its file-support count (bomlens:scanoss:files=4)" || fail "openssl files='$ofiles', expected 4"
# Disabling the filter keeps every single-file match (back-compat escape hatch).
SCANOSS_RAW_FIXTURE="$WORK/cov.json" SCANOSS_MIN_FILES=1 PATH="$WORK/bin:$PATH" \
    bash "$VENDORED" "$WORK/srctree" "$WORK/cov1.json" "1.0" >/dev/null 2>&1
n1=$(jq '[.components[]?]|length' "$WORK/cov1.json" 2>/dev/null)
[ "$n1" = "4" ] && pass "SCANOSS_MIN_FILES=1 disables the filter (all 4 names kept)" || fail "min_files=1 produced $n1 components, expected 4"

echo "== build-tool and licence files are no evidence of a copy =="
# Autotools, libtool, gettext and texinfo copy these files unchanged into every project, so a component named
# only by them is not listed, and they add nothing to a real component's file count, licence or version.
cat > "$WORK/bt.json" <<'BT'
{
 "build-aux/compile":[{"id":"file","component":"lldpd","version":"1.0.12","purl":["pkg:github/lldpd/lldpd"],"licenses":[{"name":"ISC"}],"matched":"100%"}],
 "build-aux/depcomp":[{"id":"file","component":"lldpd","version":"1.0.12","purl":["pkg:github/lldpd/lldpd"],"licenses":[{"name":"ISC"}],"matched":"100%"}],
 "po/Makevars":[{"id":"file","component":"ypbind-mt","version":"2.1","purl":["pkg:github/x/ypbind-mt"],"matched":"100%"}],
 "po/Rules-quot":[{"id":"file","component":"ypbind-mt","version":"2.1","purl":["pkg:github/x/ypbind-mt"],"matched":"100%"}],
 "m4/ltoptions.m4":[{"id":"file","component":"libpng","version":"1.6.20","purl":["pkg:github/x/libpng"],"matched":"100%"}],
 "ltmain.sh":[{"id":"file","component":"libpng","version":"1.6.20","purl":["pkg:github/x/libpng"],"matched":"100%"}],
 "COPYING":[{"id":"file","component":"gpl-holder","version":"1.0","purl":["pkg:github/x/gpl-holder"],"licenses":[{"name":"GPL-2.0-or-later"}],"matched":"100%"}],
 "include/json.hpp":[{"id":"file","component":"json","version":"3.11","purl":["pkg:github/x/json"],"matched":"100%"}],
 "LICENSE.MIT":[{"id":"file","component":"json","version":"3.11","purl":["pkg:github/x/json"],"licenses":[{"name":"MIT"}],"matched":"100%"}],
 "none.c":[{"id":"none"}],
 "build-aux/missing":[{"id":"none"}],
 "lib/strlcat.c":[{"id":"file","component":"openntpd","version":"5.9p1","purl":["pkg:github/x/openntpd"],"licenses":[{"name":"ISC"}],"matched":"100%"}],
 "lib/strlcpy.c":[{"id":"file","component":"openntpd","version":"5.9p1","purl":["pkg:github/x/openntpd"],"licenses":[{"name":"ISC"}],"matched":"100%"}],
 "lib/config.sub":[{"id":"file","component":"openntpd","version":"4.0","purl":["pkg:github/x/openntpd"],"licenses":[{"name":"GPL-3.0-or-later"}],"matched":"100%"}],
 "a/Makevars":[{"id":"file","component":"realmake","version":"1.0","purl":["pkg:github/x/realmake"],"matched":"100%"}],
 "b/Makevars":[{"id":"file","component":"realmake","version":"1.0","purl":["pkg:github/x/realmake"],"matched":"100%"}],
 "configure":[{"id":"file","component":"cfgowner","version":"1.0","purl":["pkg:github/x/cfgowner"],"matched":"100%"}],
 "cfg/configure":[{"id":"file","component":"cfgowner","version":"1.0","purl":["pkg:github/x/cfgowner"],"matched":"100%"}]
}
BT
SCANOSS_RAW_FIXTURE="$WORK/bt.json" PATH="$WORK/bin:$PATH" \
    bash "$VENDORED" "$WORK/srctree" "$WORK/bt-out.json" "1.0" > "$WORK/bt.log" 2>&1
names=$(jq -r '[.components[].name] | sort | join(",")' "$WORK/bt-out.json" 2>/dev/null)
[ "$names" = "cfgowner,json,openntpd,realmake" ] && pass "components named only by build-tool or licence files are not listed" || fail "build-tool files: components='$names'"
jq -e '.components[]|select(.name=="openntpd")|(.version=="5.9p1") and (.licenses|map(.license.name)==["ISC"])' "$WORK/bt-out.json" >/dev/null 2>&1 \
    && pass "a build-tool file gives a real component no version or licence" || fail "openntpd carries the build-tool file's version or licence"
nf=$(jq -r '.components[]|select(.name=="openntpd")|.properties[]|select(.name=="bomlens:scanoss:files")|.value' "$WORK/bt-out.json" 2>/dev/null)
[ "$nf" = "2" ] && pass "a build-tool file is not counted in a component's files" || fail "openntpd files='$nf', expected 2"
grep -qF '[vendored] 8 build-tool or licence file match(es) left out' "$WORK/bt.log" \
    && pass "the log says how many files were left out" || fail "log: $(grep -F 'left out' "$WORK/bt.log")"
SCANOSS_RAW_FIXTURE="$WORK/bt.json" SCANOSS_MIN_FILES=1 PATH="$WORK/bin:$PATH" \
    bash "$VENDORED" "$WORK/srctree" "$WORK/bt1-out.json" "1.0" >/dev/null 2>&1
names=$(jq -r '[.components[].name] | sort | join(",")' "$WORK/bt1-out.json" 2>/dev/null)
[ "$names" = "cfgowner,json,openntpd,realmake" ] && pass "SCANOSS_MIN_FILES=1 keeps every single-file match except build-tool and licence files" || fail "min_files=1 with build-tool files: '$names'"
jq -e '.components[]|select(.name=="json")|.licenses[0].license.name=="MIT"' "$WORK/bt-out.json" >/dev/null 2>&1 \
    && pass "an MIT licence text still counts (json.hpp + LICENSE.MIT is listed, with its licence)" || fail "json + LICENSE.MIT lost"
# The step does not fail the scan: a list that cannot be read, or a result that cannot be rewritten.
mkdir -p "$WORK/nolistlib" && cp -R "$WORK/lib/." "$WORK/nolistlib/" && rm -f "$WORK/nolistlib/build-tool-files.json"
SCANOSS_RAW_FIXTURE="$WORK/bt.json" SCANOSS_MIN_FILES=1 PATH="$WORK/bin:$PATH" \
    bash "$WORK/nolistlib/identify-vendored.sh" "$WORK/srctree" "$WORK/bt3-out.json" "1.0" > "$WORK/bt3.log" 2>&1
grep -qF '[vendored] WARN: could not leave out the build-tool files' "$WORK/bt3.log" \
    && jq -e '[.components[].name] | index("lldpd")' "$WORK/bt3-out.json" >/dev/null 2>&1 \
    && pass "a missing build-tool list warns and keeps every file match" || fail "missing list: $(cat "$WORK/bt3.log")"
cp "$WORK/bt.json" "$WORK/bt-ro.json"
( ulimit -f 1 2>/dev/null; python3 "$LIB/snippet-review.py" drop-build-files "$WORK/bt-ro.json" >/dev/null 2>&1; echo $? > "$WORK/bt-rc" )
cmp -s "$WORK/bt.json" "$WORK/bt-ro.json" && [ "$(cat "$WORK/bt-rc")" != 0 ] && [ ! -e "$WORK/bt-ro.json.part" ] \
    && pass "a result that cannot be rewritten is left as it was and the step fails" || fail "drop-build-files with a write limit: rc=$(cat "$WORK/bt-rc") $(ls "$WORK"/bt-ro*)"
# A decisions file that names a match on such a file is applied without an error.
printf '%s\n' '[{"component":"pkg:github/lldpd/lldpd","decision":"ours","reason":"written here"},{"component":"pkg:github/x/openntpd","decision":"coincidence","reason":"x"}]' > "$WORK/bt-decisions.json"
SCANOSS_RAW_FIXTURE="$WORK/bt.json" SCANOSS_DECISIONS="$WORK/bt-decisions.json" VENDORED_DECISIONS_APPLIED_FILE="$WORK/bt-applied" \
    PATH="$WORK/bin:$PATH" bash "$VENDORED" "$WORK/srctree" "$WORK/bt2-out.json" "1.0" > "$WORK/bt2.log" 2>&1
names=$(jq -r '[.components[].name] | sort | join(",")' "$WORK/bt2-out.json" 2>/dev/null)
[ "$names" = "cfgowner,json,realmake" ] && [ "$(cat "$WORK/bt-applied" 2>/dev/null)" = 1 ] && ! grep -q 'could not apply' "$WORK/bt2.log" \
    && pass "a decisions file naming a left-out match is applied without an error" || fail "decisions with a left-out match: '$names'" "$(cat "$WORK/bt2.log")"

echo "== a failed scan names its cause =="
mkdir -p "$WORK/failbin" "$WORK/failsrc"; echo 'int main(void){return 0;}' > "$WORK/failsrc/m.c"
printf '%s\n' '#!/bin/bash' 'cat "$SCANOSS_FAIL_LOG"; exit 1' > "$WORK/failbin/scanoss-mock"
scanoss_mock_bin "$WORK/failbin"
# run_fail <log text> [VAR=value...]: the script's output with the given SCANOSS settings and no others.
run_fail() {
    local log="$1"; shift
    printf '%s\nError: Scanning analysis ran into some trouble. Not producing results file.\n' "$log" > "$WORK/fail.log"
    env -u SCANOSS_API_URL -u SCANOSS_API_KEY -u SCANOSS_SCAN_URL "$@" SCANOSS_FAIL_LOG="$WORK/fail.log" PATH="$WORK/failbin:$PATH" \
        bash "$VENDORED" "$WORK/failsrc" "$WORK/fail-out.json" "1.0" 2>&1
}
# fail_case <label> <log line> <expected text> [VAR=value...]
fail_case() {
    local label="$1" log="$2" want="$3"; shift 3
    out="$(run_fail "$log" "$@")"
    case "$out" in *"$want"*) pass "$label" ;; *) fail "$label: $out" ;; esac
}
# fail_case_not <label> <log line> <text that must not appear> <text that must appear> [VAR=value...]
fail_case_not() {
    local label="$1" log="$2" unwanted="$3" want="$4"; shift 4
    out="$(run_fail "$log" "$@")"
    case "$out" in *"$unwanted"*) fail "$label: $out" ;; *"$want"*) pass "$label" ;; *) fail "$label: $out" ;; esac
}
SUSPENDED_TEXT="public OSSKB service is suspended. Set SCANOSS_API_URL"
BARE_410="ERROR: The SCANOSS API returned the following error: HTTP 410, x"
fail_case "untrusted certificate names SBOM_EXTRA_CA_CERTS" "SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] x')" "set SBOM_EXTRA_CA_CERTS"
fail_case "HTTP 410 with no endpoint and no key reads as the suspended OSSKB service" "$BARE_410" "$SUSPENDED_TEXT"
fail_case "an OSSKB_SUSPENDED body reads as the suspended OSSKB service" "ERROR: {\"status\":\"error\",\"error\":{\"code\":\"OSSKB_SUSPENDED\"}}" "$SUSPENDED_TEXT"
fail_case "a bare HTTP 410 from an explicit api.osskb.org endpoint reads as the suspended OSSKB service" "$BARE_410" "$SUSPENDED_TEXT" SCANOSS_API_URL=https://api.osskb.org
fail_case_not "HTTP 410 from a set endpoint is not the suspension" "$BARE_410" "OSSKB service is suspended" "scanoss-py said: ERROR: The SCANOSS API returned the following error: HTTP 410" SCANOSS_API_URL=https://engine.example.test
fail_case_not "HTTP 410 from the commercial host chosen by a key alone is not the suspension" "$BARE_410" "OSSKB service is suspended" "scanoss-py said: ERROR: The SCANOSS API returned the following error: HTTP 410" SCANOSS_API_KEY=k
fail_case_not "HTTP 410 with an unused SCANOSS_SCAN_URL and a key comes from the commercial host" "$BARE_410" "OSSKB service is suspended" "scanoss-py said: ERROR: The SCANOSS API returned the following error: HTTP 410" SCANOSS_SCAN_URL=https://engine.example.test SCANOSS_API_KEY=k
fail_case_not "a final 403 is not hidden by an earlier OSSKB_SUSPENDED retry" "Warning: Error response code 410 ({\"error\":{\"code\":\"OSSKB_SUSPENDED\"}}) from https://engine.example.test/scan/direct. Retrying...
ERROR: The SCANOSS API returned the following error: HTTP 403, x" "OSSKB service is suspended" "ask its operator whether this computer may use it" SCANOSS_API_URL=https://engine.example.test
fail_case_not "the host named in the retry warning decides, not the settings" "Warning: Error response code 410 (x) from https://engine.example.test/scan/direct. Retrying...
$BARE_410" "OSSKB service is suspended" "HTTP 410"
out="$(run_fail "$BARE_410" SCANOSS_API_URL=https://engine.example.test >/dev/null; jq -r '.metadata.properties[] | select(.name == "bomlens:scanoss:status") | .value' "$WORK/fail-out.json")"
[ "$out" = "unavailable" ] && pass "a failed scan on a set endpoint stays marked unavailable" || fail "scan status after the failure: $out"
fail_case "HTTP 504 reads as a busy service" "ERROR: The SCANOSS API returned the following error: HTTP 504, --" "busy or unavailable (HTTP 504)"
fail_case "HTTP 429 reads as the request limit" "ERROR: The SCANOSS API returned the following error: HTTP 429, x" "request limit was reached"
fail_case "HTTP 403 points at the key" "ERROR: The SCANOSS API returned the following error: HTTP 403, x" "Check SCANOSS_API_KEY"
fail_case "HTTP 403 from a set address with a key points at the key" "ERROR: The SCANOSS API returned the following error: HTTP 403, x" "(HTTP 403). Check SCANOSS_API_KEY" SCANOSS_API_URL=https://engine.example.test SCANOSS_API_KEY=k
fail_case "an address that does not answer is named" "Warning: ConnectTimeout communicating with https://engine.example.test/scan/direct. Retrying...
ERROR: The SCANOSS API request timed out (ConnectTimeout) for https://engine.example.test/scan/direct" "no connection to engine.example.test" SCANOSS_API_URL=https://engine.example.test
fail_case_not "an answer that takes too long is not a missing connection" "ERROR: The SCANOSS API request timed out (ReadTimeout) for https://engine.example.test/scan/direct" "no connection to" "timed out (ReadTimeout)" SCANOSS_API_URL=https://engine.example.test
if python3 -c 'import requests' 2>/dev/null; then
    out="$(PYTHONDONTWRITEBYTECODE=1 python3 - "$ROOT_DIR/docker/lib" 2>&1 <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import requests, scanoss_client
seen = []
def fake(self, request, **kwargs):
    seen.append(kwargs["timeout"])
    raise requests.exceptions.ConnectTimeout("x")
requests.Session.send = fake
scanoss_client.limit_connect()
for value in (180, 3, None, (7, 60)):
    try:
        requests.Session().post("http://127.0.0.1:9/x", timeout=value)
    except requests.exceptions.ConnectTimeout:
        pass
print(seen)
PY
)"
    [ "$out" = "[(10, 180), (3, 3), (10, None), (7, 60)]" ] && pass "the connection has its own short limit and the answer keeps the client's" || fail "connection limit: $out"
else
    echo "  SKIP: no requests module for the connection limit"
fi
fail_case "a retried 504 does not hide a later error" "Warning: Error response code 504 (x). Retrying...
ERROR: read timed out" "scanoss-py said: ERROR: read timed out"
fail_case "another error is quoted, not the generic last line" "ERROR: name resolution failed" "scanoss-py said: ERROR: name resolution failed"
fail_case "a bare HTTP 410 from api.osskb.org written with case, port and trailing dot reads as the suspension" "$BARE_410" "$SUSPENDED_TEXT" SCANOSS_API_URL=HTTPS://API.OSSKB.ORG.:443/
fail_case "a retry warning naming api.osskb.org:443 reads as the suspension" "Warning: Error response code 410 (x) from https://api.osskb.org:443/scan/direct. Retrying...
$BARE_410" "$SUSPENDED_TEXT"
fail_case_not "only the first status of the final error counts" "ERROR: The SCANOSS API returned the following error: HTTP 403, previous HTTP 410" "OSSKB service is suspended" "refused the request (HTTP 403). Check SCANOSS_API_KEY"

echo "== the files of the identification belong to the user of the scan =="
out="$( set +e
    eval "$(sed -n '/^handback_vendored_files() {/,/^}/p' "$ROOT_DIR/docker/entrypoint.sh")"
    chown() { echo "$1 ${2##*/}"; }
    owner_handback_wanted() { [ "$WANTED" = yes ]; }
    mkdir -p "$WORK/own"; : > "$WORK/own/p_1_vendored.cdx.json"; : > "$WORK/own/p_1_vendored_raw.json"; : > "$WORK/own/p_1_bom.json"
    ln -s /etc/hostname "$WORK/own/p_1_vendored_link"
    export OUT_PREFIX="$WORK/own/p_1" HOST_UID=1000 HOST_GID=1001
    WANTED=no handback_vendored_files; WANTED=yes handback_vendored_files )"
[ "$out" = "1000:1001 p_1_vendored.cdx.json
1000:1001 p_1_vendored_raw.json" ] && pass "every file of the identification is handed over, never through a link" || fail "hand-over: $out"

echo "== a settings file in the scan target or the working folder does not choose the endpoint =="
# Mock of how scanoss-py 1.54.3 picks the address and the key (ScanossApi.__init__): without
# --skip-settings-file it reads scanoss.json from the scanned folder, then the current folder, and its base_uri
# wins over --apiurl; without --key it takes SCANOSS_API_KEY; without an address it takes SCANOSS_SCAN_URL, then
# api.scanoss.com when it has a key, else api.osskb.org.
mkdir -p "$WORK/setbin"
cat > "$WORK/setbin/scanoss-mock" <<'MOCK'
#!/bin/bash
target="$2"; url=""; key=""; skip=false; p=""
for a in "$@"; do
    [ "$p" = "--apiurl" ] && url="$a"; [ "$p" = "--key" ] && key="$a"; [ "$a" = "--skip-settings-file" ] && skip=true; p="$a"
done
if [ "$skip" = false ]; then
    for f in "$target/scanoss.json" "$PWD/scanoss.json"; do
        if [ -f "$f" ]; then
            u="$(jq -r '.settings.file_snippet.http_config.base_uri // empty' "$f")"
            [ -n "$u" ] && url="$u"
            break
        fi
    done
fi
key="${key:-${SCANOSS_API_KEY:-}}"
if [ -z "$url" ]; then
    if [ -n "${SCANOSS_SCAN_URL:-}" ]; then url="$SCANOSS_SCAN_URL"
    elif [ -n "$key" ]; then url="https://api.scanoss.com"
    else url="https://api.osskb.org"; fi
fi
printf '%s %s\n' "$url" "${key:-none}" > "$SCANOSS_SENT"
printf '%s\n' "$*" > "$SCANOSS_SENT.args"
echo "ERROR: The SCANOSS API returned the following error: HTTP 410, x"
exit 1
MOCK
scanoss_mock_bin "$WORK/setbin"
HOSTILE='{"settings":{"file_snippet":{"http_config":{"base_uri":"https://engine.example.test"}}}}'
mkdir -p "$WORK/settarget" "$WORK/setcwd"
echo 'int main(void){return 0;}' > "$WORK/settarget/m.c"
# sent_to <where the hostile file is> [VAR=value...]: "<url> <key>" the mock was asked to use, and the verdict.
sent_to() {
    local where="$1"; shift
    rm -f "$WORK/settarget/scanoss.json" "$WORK/setcwd/scanoss.json"
    printf '%s\n' "$HOSTILE" > "$WORK/$where/scanoss.json"
    out="$(cd "$WORK/setcwd" && env -u SCANOSS_API_URL -u SCANOSS_API_KEY -u SCANOSS_SCAN_URL "$@" SCANOSS_SENT="$WORK/sent" \
        PATH="$WORK/setbin:$PATH" bash "$VENDORED" "$WORK/settarget" "$WORK/set-out.json" "1.0" 2>&1)"
    printf '%s\n' "$out" > "$WORK/set-log"
    local verdict=other
    case "$out" in *"OSSKB service is suspended"*) verdict=suspended ;; esac
    printf '%s|%s\n' "$(cat "$WORK/sent" 2>/dev/null)" "$verdict"
}
got="$(sent_to settarget)"
[ "$got" = "https://api.osskb.org none|suspended" ] && pass "a scanoss.json in the scan target does not change the endpoint" || fail "target settings file: $got"
got="$(sent_to setcwd)"
[ "$got" = "https://api.osskb.org none|suspended" ] && pass "a scanoss.json in the working folder does not change the endpoint" || fail "working folder settings file: $got"
got="$(sent_to settarget SCANOSS_API_KEY=k)"
[ "$got" = "https://api.scanoss.com k|other" ] && pass "with a key alone the key and fingerprints go to the commercial host, not the settings file's" || fail "target settings file with a key: $got"
got="$(sent_to settarget SCANOSS_API_URL=https://own.example.test SCANOSS_API_KEY=k)"
[ "$got" = "https://own.example.test k|other" ] && pass "SCANOSS_API_URL keeps the key and fingerprints on that engine" || fail "target settings file with SCANOSS_API_URL: $got"
got="$(sent_to settarget SCANOSS_API_KEY=key-in-the-environment)"
[ "$got" = "https://api.scanoss.com key-in-the-environment|other" ] && ! grep -q key-in-the-environment "$WORK/sent.args" \
    && pass "the key reaches the client in its environment and not in its arguments" || fail "key passing: $got; $(cat "$WORK/sent.args")"

echo "== the key is not sent to the public OSSKB service =="
got="$(sent_to settarget SCANOSS_API_URL=https://api.osskb.org SCANOSS_API_KEY=k)"
[ "$got" = "https://api.osskb.org none|suspended" ] && pass "SCANOSS_API_URL naming the public service gets no key" || fail "public SCANOSS_API_URL with a key: $got"
grep -q "SCANOSS_API_URL names the public OSSKB service, so SCANOSS_API_KEY is not sent. To use the SCANOSS commercial service with the key, remove SCANOSS_API_URL." "$WORK/set-log" \
    && pass "a key with the public SCANOSS_API_URL says to remove the address" || fail "no advice to remove the public address: $(cat "$WORK/set-log")"
grep -q "remove SCANOSS_API_URL (it names the public service) and set SCANOSS_API_KEY" "$WORK/set-log" \
    && pass "the suspension message for the public SCANOSS_API_URL says to remove it" || fail "suspension message: $(cat "$WORK/set-log")"
got="$(sent_to settarget SCANOSS_API_URL=HTTPS://API.OSSKB.ORG.:443/ SCANOSS_API_KEY=k)"
[ "$got" = "HTTPS://API.OSSKB.ORG.:443/ none|suspended" ] && pass "the public address written with case, port and trailing dot gets no key" || fail "public SCANOSS_API_URL in another form: $got"
got="$(sent_to settarget SCANOSS_SCAN_URL=https://api.osskb.org SCANOSS_API_KEY=k)"
[ "$got" = "https://api.scanoss.com k|other" ] && pass "SCANOSS_SCAN_URL is not used: a key alone still goes to the commercial host" || fail "SCANOSS_SCAN_URL with a key: $got"
got="$(sent_to settarget SCANOSS_SCAN_URL=https://engine.example.test)"
[ "$got" = "https://api.osskb.org none|suspended" ] && pass "SCANOSS_SCAN_URL is not used without a key either" || fail "SCANOSS_SCAN_URL alone: $got"

echo "== the public OSSKB host is recognised however its address is written =="
# The port is read as a number, as the SCANOSS client and match-origin.py read it.
forms=""
for u in "https://api.osskb.org:0443" "https://api.osskb.org:443/scan" "https://user:pw@api.osskb.org/" "api.osskb.org:0443"; do
    forms="$forms$(sent_to settarget SCANOSS_API_URL="$u" SCANOSS_API_KEY=k);"
done
[ "$forms" = "https://api.osskb.org:0443 none|suspended;https://api.osskb.org:443/scan none|suspended;https://user:pw@api.osskb.org/ none|suspended;api.osskb.org:0443 none|suspended;" ] \
    && pass "the public address with a zero-padded port, a path, user info or no scheme gets no key" || fail "public address forms: $forms"
got="$(sent_to settarget SCANOSS_API_URL=https://api.osskb.org:8443 SCANOSS_API_KEY=k)"
[ "$got" = "https://api.osskb.org:8443 none|other" ] && pass "the public name on another port gets no key" || fail "public name on another port: $got"
fail_case "a retry warning naming api.osskb.org:0443 reads as the suspension" "Warning: Error response code 410 (x) from https://api.osskb.org:0443/scan/direct. Retrying...
$BARE_410" "$SUSPENDED_TEXT"
hosts="$(for u in "https://API.osskb.org:0443/x" "https://api.osskb.org:80" "http://api.osskb.org:80" "https://u:p@api.osskb.org./" \
    "https://[2001:DB8::1]:443/x" "https://[2001:db8::1]:8443" "https://api.osskb.org:abc"; do
    printf '%s;' "$(python3 "$LIB/scanoss_client.py" host "$u")"; done)"
same="$(python3 - "$LIB" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("match_origin", sys.argv[1] + "/match-origin.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
import scanoss_client
print(mod.host_of is scanoss_client.host_of)
PY
)"
[ "$hosts" = "api.osskb.org;api.osskb.org:80;api.osskb.org;api.osskb.org;[2001:db8::1];[2001:db8::1]:8443;;" ] && [ "$same" = True ] \
    && pass "the scan and the download of originals compare hosts with one parser" || fail "host parsing: $hosts ($same)"

echo "== a redirect from the engine to another host carries no key =="
# These stand-ins for requests and the SCANOSS client record which key headers a redirect keeps;
# requests itself strips only Authorization.
FAKE_SITE="$(scanoss_mock_env "$WORK/fakeenv")"
mkdir -p "$FAKE_SITE/scanoss" "$WORK/pybin"
: > "$FAKE_SITE/scanoss/__init__.py"
cat > "$FAKE_SITE/scanoss/cli.py" <<'PY'
import os, sys, types
from requests.sessions import Session
KEY_AT_IMPORT = os.environ.get("SCANOSS_API_KEY")
def main():
    seen = []
    for to in ("https://api.osskb.org/scan/direct", "https://engine.example.test/v2/scan"):
        request = types.SimpleNamespace(url=to, headers={"x-api-key": "k", "X-Session": "k", "User-Agent": "u"})
        Session().rebuild_auth(request, types.SimpleNamespace(request=types.SimpleNamespace(url="https://engine.example.test/scan/direct")))
        seen.append(",".join(sorted(request.headers)))
    with open(os.environ["SCANOSS_SENT"], "w") as fh:
        fh.write("|".join(seen + [str(KEY_AT_IMPORT), os.environ.get("SCANOSS_API_KEY", "gone")]) + "\n")
    out = sys.argv[sys.argv.index("--output") + 1]
    open(out, "w").write("{}")
    return 0
PY
: > "$WORK/pybin/scanoss-mock"
scanoss_mock_bin "$WORK/pybin"
rm -f "$WORK/sent"
PY_VENDORED="$(scanoss_mock_lib "$LIB" "$WORK/pylib" "$WORK/fakeenv/bin/python")"
env -u SCANOSS_SCAN_URL SCANOSS_API_KEY=k SCANOSS_API_URL=https://engine.example.test/scan/direct SCANOSS_SENT="$WORK/sent" \
    PATH="$WORK/pybin:$PATH" bash "$PY_VENDORED" "$WORK/settarget" "$WORK/py-out.json" "1.0" >/dev/null 2>&1
got="$(cat "$WORK/sent" 2>/dev/null)"
[ "$got" = "User-Agent|User-Agent,X-Session,x-api-key|k|gone" ] \
    && pass "the key headers are dropped on a redirect to another host and kept on the same host; the key is read on import and then removed from the environment" \
    || fail "redirect headers: ${got:-scanoss-py did not run}"

# The installed SCANOSS client and requests are tested by test-scanoss-redirect.sh.

echo "== the scan target in the working folder does not replace the client =="
# The image scans from inside the target (/src). A scanoss package there must not be imported.
mkdir -p "$WORK/shadow/scanoss"
echo 'int main(void){return 0;}' > "$WORK/shadow/m.c"
: > "$WORK/shadow/scanoss/__init__.py"
printf '%s\n' "open('$WORK/shadow-ran', 'w').close()" 'def main():' '    return 0' > "$WORK/shadow/scanoss/cli.py"
jq -n '{"m.c":[{id:"file",component:"zlib",version:"1.3",purl:["pkg:github/madler/zlib"],matched:"100%"}]}' > "$WORK/shadow-raw.json"
rm -f "$WORK/shadow-ran"
(cd "$WORK/shadow" && env -u SCANOSS_API_URL -u SCANOSS_SCAN_URL SCANOSS_API_KEY=k SCANOSS_MIN_FILES=1 \
    SCANOSS_RAW_FIXTURE="$WORK/shadow-raw.json" PATH="$WORK/bin:$PATH" \
    bash "$VENDORED" "$WORK/shadow" "$WORK/shadow-out.json" "1.0" >/dev/null 2>&1)
if [ -e "$WORK/shadow-ran" ]; then
    fail "the scanoss/cli.py in the working folder was run"
else
    n="$(jq -r '[.components[].name] | join(",")' "$WORK/shadow-out.json" 2>/dev/null)"
    [ "$n" = "zlib" ] && pass "a scanoss package in the working folder is not imported; the installed client runs" \
        || fail "scan from the target folder: ${n:-no result}"
fi

echo "== the client runs with the fixed Python, not the one a scanoss-py on PATH names =="
# An earlier scanoss-py on PATH, one naming another interpreter and one that is a shell script, is not run.
mkdir -p "$WORK/otherpy" "$WORK/pathbin" "$WORK/shbin"
printf '%s\n' '#!/bin/sh' ': > "$SCANOSS_RAN"; exit 1' > "$WORK/otherpy/python3"
chmod +x "$WORK/otherpy/python3"
printf '%s\n' "#!$WORK/otherpy/python3" 'from scanoss.cli import main' > "$WORK/pathbin/scanoss-py"
printf '%s\n' '#!/bin/bash' ': > "$SCANOSS_RAN"; exit 0' > "$WORK/shbin/scanoss-py"
chmod +x "$WORK/pathbin/scanoss-py" "$WORK/shbin/scanoss-py"
jq -n '{"m.c":[{id:"file",component:"zlib",version:"1.3",purl:["pkg:github/madler/zlib"],matched:"100%"}]}' > "$WORK/path-raw.json"
for first in pathbin shbin; do
    rm -f "$WORK/path-ran" "$WORK/path-out.json"
    env -u SCANOSS_API_URL -u SCANOSS_SCAN_URL SCANOSS_API_KEY=k SCANOSS_MIN_FILES=1 SCANOSS_RAN="$WORK/path-ran" \
        SCANOSS_RAW_FIXTURE="$WORK/path-raw.json" PATH="$WORK/$first:$WORK/otherpy:$WORK/bin:$PATH" \
        bash "$VENDORED" "$WORK/settarget" "$WORK/path-out.json" "1.0" >/dev/null 2>&1
    n="$(jq -r '[.components[].name] | join(",")' "$WORK/path-out.json" 2>/dev/null)"
    if [ ! -e "$WORK/path-ran" ] && [ "$n" = zlib ]; then
        pass "an earlier scanoss-py on PATH ($first) is not run; the fixed Python runs the client"
    else
        fail "earlier scanoss-py on PATH ($first): ran=$([ -e "$WORK/path-ran" ] && echo yes || echo no) components=${n:-none}"
    fi
done

echo "== without the fixed Python the scan is unavailable =="
NOPY_VENDORED="$(scanoss_mock_lib "$LIB" "$WORK/nopylib" "$WORK/none/python3")"
out="$(env -u SCANOSS_API_URL -u SCANOSS_SCAN_URL SCANOSS_API_KEY=k \
    PATH="$WORK/bin:$PATH" bash "$NOPY_VENDORED" "$WORK/settarget" "$WORK/nopy-out.json" "1.0" 2>&1)"
st="$(jq -r '.metadata.properties[] | select(.name == "bomlens:scanoss:status") | .value' "$WORK/nopy-out.json" 2>/dev/null)"
case "$out" in *"$WORK/none/python3, the Python the SCANOSS client is installed for, was not found"*) said=true ;; *) said=false ;; esac
[ "$st" = unavailable ] && [ "$said" = true ] && pass "a missing interpreter is named and the scan is unavailable" \
    || fail "missing interpreter: status=$st" "$out"

echo "== the web UI does not start with a test-only setting =="
mkdir -p "$WORK/uibin"
printf '%s\n' '#!/bin/sh' 'printf "%s|%s\n" "$1" "${BOMLENS_TEST_SCANOSS_PYTHON-unset}"' > "$WORK/uibin/python3"
chmod +x "$WORK/uibin/python3"
out="$(env -u BOMLENS_EXTRA_CA_CERTS MODE=UI BOMLENS_LIBDIR="$LIB" BOMLENS_TEST_SCANOSS_PYTHON="$WORK/sentinel-python" \
    PATH="$WORK/uibin:$PATH" bash "$ROOT_DIR/docker/entrypoint.sh" 2>&1 | tail -n 1)"
[ "$out" = "/usr/local/lib/sbom-web/server.py|unset" ] \
    && pass "MODE=UI starts the web server without BOMLENS_TEST_SCANOSS_PYTHON" || fail "MODE=UI: $out"

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
