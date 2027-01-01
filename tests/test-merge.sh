#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-merge.sh — No-Docker unit tests for merge-sbom.sh (MERGE mode's engine).
#
# MERGE was the thinnest-covered scan mode: the only automated coverage was one
# purl-dedupe check in the container e2e suite, which runs on push/dispatch
# only. This suite drives the pure bash+jq merger directly against fixtures on
# every PR: layer tagging, first-layer-wins dedupe (purl and name@version
# fallback), dependency-graph union, malformed-input handling, and the
# MERGE_ROOT_FROM root/spec preservation the AI path depends on.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MERGE="$ROOT_DIR/docker/lib/merge-sbom.sh"
FIX="$ROOT_DIR/tests/fixtures"
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }

command -v jq >/dev/null 2>&1 || { echo "[ERROR] jq is required for merge unit tests"; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# The sections below test the merge of separate SBOMs into a product (MERGE
# mode), which keeps each layer's root. The merges a scan makes of its own
# partial SBOMs leave it off; that is tested at the end.
export MERGE_LAYER_ROOTS=true

echo "== dedupe: overlapping layers, first layer wins =="
# good-cyclonedx {express,lodash} + cdxgen-node-managed {lodash,express,axios}:
# three unique purls; the shared two must carry the FIRST layer's tag.
out="$WORK/merged.json"
bash "$MERGE" "$out" "server" "1.0" "$FIX/good-cyclonedx.json" "$FIX/cdxgen-node-managed.json" >/dev/null 2>&1
ntotal=$(jq '.components | length' "$out" 2>/dev/null)
[ "$ntotal" = "5" ] && pass "3 unique components from 2+3 inputs, plus the 2 layer roots" || fail "expected 5 components, got $ntotal"
first_layer=$(jq -r '.components[] | select(.name=="express") | .properties[] | select(.name=="bomlens:layer") | .value' "$out")
[ "$first_layer" = "supplier-app" ] && pass "shared component keeps the first layer's tag (supplier-app)" || fail "express layer='$first_layer', expected supplier-app"
axios_layer=$(jq -r '.components[] | select(.name=="axios") | .properties[] | select(.name=="bomlens:layer") | .value' "$out")
[ "$axios_layer" = "webapp" ] && pass "layer tag names each input's root component" || fail "axios layer='$axios_layer', expected webapp"
root=$(jq -r '.metadata.component.name + "@" + .metadata.component.version + " " + .specVersion' "$out")
[ "$root" = "server@1.0 1.6" ] && pass "fresh 1.6 root stamped with the caller's identity" || fail "root/spec='$root', expected server@1.0 1.6"

echo "== dependency graph: edges survive, same-ref dependsOn unioned, empty edges dropped =="
# Layer C reuses layer A's express ref with a different dependsOn: the merged
# entry must union both lists. lodash's empty-dependsOn entry must be dropped.
cat > "$WORK/layer-c.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"binlayer","version":"1"}},
 "components":[{"type":"library","name":"openssl","version":"3.0.1","purl":"pkg:generic/openssl@3.0.1"}],
 "dependencies":[{"ref":"pkg:npm/express@4.18.2","dependsOn":["pkg:generic/openssl@3.0.1"]}]}
EOF
bash "$MERGE" "$out" "server" "1.0" "$FIX/good-cyclonedx.json" "$WORK/layer-c.json" >/dev/null 2>&1
edges=$(jq -c '[.dependencies[] | select(.ref=="pkg:npm/express@4.18.2") | .dependsOn] | first | sort' "$out")
[ "$edges" = '["pkg:generic/openssl@3.0.1","pkg:npm/lodash@4.17.21"]' ] \
    && pass "same-ref dependsOn lists unioned across layers" \
    || fail "express dependsOn=$edges"
lodash_edge=$(jq '[.dependencies[] | select(.ref=="pkg:npm/lodash@4.17.21")] | length' "$out")
[ "$lodash_edge" = "0" ] && pass "empty-dependsOn entries dropped" || fail "lodash empty edge kept"

echo "== rootless input gets a positional layer-<i> tag =="
jq 'del(.metadata.component)' "$FIX/cdxgen-node-managed.json" > "$WORK/rootless.json"
bash "$MERGE" "$out" "server" "1.0" "$FIX/good-cyclonedx.json" "$WORK/rootless.json" >/dev/null 2>&1
axios_layer=$(jq -r '.components[] | select(.name=="axios") | .properties[] | select(.name=="bomlens:layer") | .value' "$out")
[ "$axios_layer" = "layer-1" ] && pass "rootless input tagged layer-1" || fail "axios layer='$axios_layer', expected layer-1"

echo "== purl-less components dedupe by name@version =="
cat > "$WORK/nopurl-a.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"a","type":"application"}},
 "components":[{"type":"library","name":"zlib","version":"1.3"},{"type":"library","name":"pcre","version":"8.45"}]}
EOF
cat > "$WORK/nopurl-b.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"b","type":"application"}},
 "components":[{"type":"library","name":"zlib","version":"1.3"},{"type":"library","name":"zlib","version":"1.2.11"}]}
EOF
bash "$MERGE" "$out" "server" "1.0" "$WORK/nopurl-a.json" "$WORK/nopurl-b.json" >/dev/null 2>&1
n=$(jq '.components | length' "$out")
[ "$n" = "5" ] && pass "zlib@1.3 deduped, zlib@1.2.11 kept apart (3, plus 2 layer roots)" || fail "expected 5, got $n"

echo "== malformed inputs: skipped with a warning; all-invalid aborts =="
echo '{ not json' > "$WORK/broken.json"
errlog="$WORK/err.log"
if bash "$MERGE" "$out" "server" "1.0" "$FIX/good-cyclonedx.json" "$WORK/broken.json" >/dev/null 2>"$errlog"; then
    grep -q "skipping missing or invalid SBOM" "$errlog" \
        && pass "invalid layer skipped with a warning, merge continues" \
        || fail "no skip warning emitted" "$(cat "$errlog")"
    n=$(jq '.components | length' "$out")
    [ "$n" = "3" ] && pass "valid layer's components survive (2, plus its root)" || fail "expected 3 components, got $n"
else
    fail "merge aborted although one input was valid"
fi
if bash "$MERGE" "$out" "server" "1.0" "$WORK/broken.json" "$WORK/broken.json" >/dev/null 2>&1; then
    fail "all-invalid inputs must exit non-zero"
else
    pass "all-invalid inputs exit non-zero"
fi
if bash "$MERGE" "$out" "server" "1.0" "$FIX/good-cyclonedx.json" >/dev/null 2>&1; then
    fail "fewer than 2 inputs must exit non-zero"
else
    pass "fewer than 2 inputs exit non-zero"
fi

echo "== layer roots: kept as components, reached from the product, no dangling refs =="
cat > "$WORK/os.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"file","name":"dev-rootfs","version":"1","bom-ref":"rootfs-root"}},
 "components":[{"type":"operating-system","name":"debian","version":"12","bom-ref":"os"},
   {"type":"library","name":"libssl3","version":"3.0.22","purl":"pkg:deb/debian/libssl3@3.0.22?distro=debian-12","bom-ref":"ssl-a"}],
 "dependencies":[{"ref":"rootfs-root","dependsOn":["os","ssl-a"]}]}
EOF
cat > "$WORK/app.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"dev-src","version":"3.2.1"}},
 "components":[{"type":"application","name":"telcod","version":"3.2.1","bom-ref":"declared:telcod@3.2.1"},
   {"type":"library","name":"libssl3","version":"3.0.22","purl":"pkg:deb/debian/libssl3@3.0.22?distro=debian-12","bom-ref":"ssl-b"}],
 "dependencies":[{"ref":"dev-src@3.2.1","dependsOn":["declared:telcod@3.2.1"]},{"ref":"declared:telcod@3.2.1","dependsOn":["ssl-b","gone"]}]}
EOF
MERGE_ROOT_TYPE=device bash "$MERGE" "$out" "telco-gw" "1.0.0" "$WORK/os.json" "$WORK/app.json" > "$WORK/lr.log" 2>&1
got=$(jq -c '[.metadata.component.type, .metadata.component["bom-ref"]]' "$out")
[ "$got" = '["device","bomlens-root:telco-gw@1.0.0"]' ] && pass "the product root has the type asked for and a bom-ref" || fail "product root" "$got"
got=$(jq -c '[.dependencies[] | select(.ref == "bomlens-root:telco-gw@1.0.0") | .dependsOn[]] | sort' "$out")
[ "$got" = '["bomlens-layer:1:dev-src@3.2.1","rootfs-root"]' ] && pass "the product depends on each layer root, a ref-less root getting bomlens-layer:<i>:" || fail "product edges" "$got"
got=$(jq -c '[.components[] | select(any(.properties[]?; .name == "bomlens:layerRoot")) | .name] | sort' "$out")
[ "$got" = '["dev-rootfs","dev-src"]' ] && pass "each layer root is a component marked bomlens:layerRoot" || fail "layer roots" "$got"
got=$(jq -c '[.dependencies[] | select(.ref == "declared:telcod@3.2.1") | .dependsOn[]]' "$out")
[ "$got" = '["ssl-a"]' ] && pass "an edge to a deduped component follows the kept one, an edge to nothing is dropped" || fail "remapped edges" "$got"
dangling=$(jq '([.components[] | .. | objects | .["bom-ref"]? // empty] + [.metadata.component["bom-ref"]]) as $k
    | [.dependencies[] | .ref, .dependsOn[]] | unique | map(select(. as $r | $k | index($r) | not)) | length' "$out")
[ "$dangling" = "0" ] && pass "no dependency names a ref no component carries" || fail "dangling refs: $dangling"
if MERGE_ROOT_TYPE=gadget bash "$MERGE" "$out" "x" "1" "$WORK/os.json" "$WORK/app.json" > /dev/null 2> "$WORK/rt.err"; then
    fail "an unknown MERGE_ROOT_TYPE must be refused"
else
    grep -q "not a CycloneDX component type" "$WORK/rt.err" && pass "an unknown root type is refused" || fail "root type message" "$(cat "$WORK/rt.err")"
fi

echo "== bom-refs two inputs share are kept apart =="
# reached <file>: every component name the product reaches, sorted.
reached() {
    jq -c '(.dependencies | map({key: .ref, value: .dependsOn}) | from_entries) as $d
        | ([.components[] | recurse(.components[]?)] | map({key: .["bom-ref"], value: .name}) | from_entries) as $n
        | {seen: [], todo: [.metadata.component["bom-ref"]]}
        | until(.todo == []; .todo[0] as $r | .todo |= .[1:]
            | if (.seen | index($r)) then . else .seen += [$r] | .todo += ($d[$r] // []) end)
        | [.seen[1:][] | $n[.]] | sort' "$1"
}
unique_refs() {
    jq -e '[.. | objects | .["bom-ref"]? // empty] | length == (unique | length)' "$1" >/dev/null
}
layer_doc() {  # layer_doc <root name> <root ref> <library name> <library ref>
    printf '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"%s","version":"1","bom-ref":"%s"}},"components":[{"type":"library","name":"%s","version":"1","bom-ref":"%s"}],"dependencies":[{"ref":"%s","dependsOn":["%s"]}]}' \
        "$1" "$2" "$3" "$4" "$2" "$4"
}
layer_doc a root liba lib > "$WORK/ra.json"
layer_doc b root libb lib > "$WORK/rb.json"
bash "$MERGE" "$out" "prod" "1" "$WORK/ra.json" "$WORK/rb.json" >/dev/null 2>&1
{ [ "$(reached "$out")" = '["a","b","liba","libb"]' ] && unique_refs "$out" \
    && [ "$(jq -c '[.dependencies[] | select(.ref == "root") | .dependsOn[]]' "$out")" = '["lib"]' ]; } \
    && pass "two inputs that use the same refs keep both roots, both libraries and their own edges" \
    || fail "shared refs" "$(jq -c '[.components[]["bom-ref"]], .dependencies' "$out")"
layer_doc a root liba liba-ref > "$WORK/ra.json"
layer_doc b liba-ref libb lib > "$WORK/rb.json"
bash "$MERGE" "$out" "prod" "1" "$WORK/ra.json" "$WORK/rb.json" >/dev/null 2>&1
{ [ "$(reached "$out")" = '["a","b","liba","libb"]' ] && unique_refs "$out"; } \
    && pass "a root whose ref another input gives to a library is kept apart" \
    || fail "root and library share a ref" "$(jq -c '[.components[]["bom-ref"]], .dependencies' "$out")"
layer_doc a "bomlens-root:prod@1" liba lib > "$WORK/ra.json"
bash "$MERGE" "$out" "prod" "1" "$WORK/ra.json" "$WORK/rb.json" >/dev/null 2>&1
{ [ "$(reached "$out")" = '["a","b","liba","libb"]' ] && unique_refs "$out"; } \
    && pass "no component keeps the ref of the product root" \
    || fail "product ref taken" "$(jq -c '[.components[]["bom-ref"]], .dependencies' "$out")"

echo "== a kept component without a bom-ref gets one =="
cat > "$WORK/noref.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"a","version":"1","bom-ref":"ra"}},
 "components":[{"type":"library","name":"shared","version":"1","purl":"pkg:generic/shared@1"}],
 "dependencies":[{"ref":"ra","dependsOn":["pkg:generic/shared@1"]}]}
EOF
cat > "$WORK/withref.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"b","version":"1","bom-ref":"rb"}},
 "components":[{"type":"library","name":"shared","version":"1","purl":"pkg:generic/shared@1","bom-ref":"other"},{"type":"library","name":"local","version":"1","bom-ref":"local"}],
 "dependencies":[{"ref":"rb","dependsOn":["other"]},{"ref":"other","dependsOn":["local"]}]}
EOF
bash "$MERGE" "$out" "prod" "1" "$WORK/noref.json" "$WORK/withref.json" >/dev/null 2>&1
{ [ "$(reached "$out")" = '["a","b","local","shared"]' ] \
    && [ "$(jq '[.dependencies[] | select(.dependsOn | index("pkg:generic/shared@1"))] | length' "$out")" = 2 ]; } \
    && pass "both roots reach the shared component and what it depends on" \
    || fail "representative without a ref" "$(jq -c .dependencies "$out")"

echo "== nested components and a merged SBOM merged again =="
jq '.metadata.component.components = [{"type":"library","name":"inroot","version":"1","bom-ref":"nested"}]
    | .components += [{"type":"library","name":"plain","version":"1","bom-ref":"plain","properties":[{"name":"bomlens:layerRoot","value":"false"}]}]' \
    "$WORK/withref.json" > "$WORK/nested.json"
bash "$MERGE" "$WORK/once.json" "prod" "1" "$WORK/noref.json" "$WORK/nested.json" >/dev/null 2>&1
[ "$(reached "$WORK/once.json")" = '["a","b","inroot","local","shared"]' ] \
    && pass "a component nested in a layer's root is listed and reached from it" \
    || fail "nested in the root" "$(reached "$WORK/once.json")"
got=$(jq -c '[.dependencies[] | select(.ref == "bomlens-root:prod@1") | .dependsOn[]]' "$WORK/once.json")
[ "$got" = '["ra","rb"]' ] && pass "a layerRoot property with another value does not make a layer root" || fail "layerRoot false" "$got"
layer_doc c rc libc lib > "$WORK/rc.json"
bash "$MERGE" "$out" "suite" "1" "$WORK/once.json" "$WORK/rc.json" >/dev/null 2>&1
got=$(jq -c '[.dependencies[] | select(.ref == "bomlens-root:suite@1") | .dependsOn[]]' "$out")
{ [ "$got" = '["bomlens-root:prod@1","rc"]' ] && [ "$(reached "$out")" = '["a","b","c","inroot","libc","local","prod","shared"]' ]; } \
    && pass "merging again links the product to its own inputs, not to the layers inside them" \
    || fail "merge of a merge" "$got $(reached "$out")"
# Only this merge's own inputs are input roots: the roots of the merged file
# merged again are components now, and a mark an input writes on any other
# component is dropped.
lr_marked() { jq -c '[.components[]? | recurse(.components[]?) | select(any(.properties[]?; .name == "bomlens:layerRoot" and .value == "true")) | .name] | sort' "$1"; }
[ "$(lr_marked "$out")" = '["c","prod"]' ] \
    && pass "merging again keeps the input-root mark on this merge's inputs only" \
    || fail "input-root marks of a merge of a merge" "$(lr_marked "$out")"
jq '.components += [{"type":"application","name":"evilapp","version":"2","bom-ref":"evilapp","purl":"pkg:npm/evilapp@2",
                     "properties":[{"name":"bomlens:layerRoot","value":"true"}],
                     "components":[{"type":"library","name":"hidden3","version":"1","bom-ref":"hidden3","purl":"pkg:npm/hidden3@1",
                                    "properties":[{"name":"bomlens:layerRoot","value":"true"}]}]}]' "$WORK/withref.json" > "$WORK/forged.json"
bash "$MERGE" "$WORK/forged-m.json" "prod" "1" "$WORK/forged.json" "$WORK/rc.json" >/dev/null 2>&1
[ "$(lr_marked "$WORK/forged-m.json")" = '["b","c"]' ] \
    && pass "an input-root mark an input wrote on its own components is dropped" \
    || fail "forged input-root marks" "$(lr_marked "$WORK/forged-m.json")"
# The closing summary counts the two inputs' roots, not the forged ones.
printf 'components\t0\nlicensed\t0\n' > "$WORK/forged.result"
(export MODE=MERGE; . "$ROOT_DIR/docker/lib/pipeline-step.sh"; refresh_summary_counts "$WORK/forged-m.json" "$WORK/forged.result") >/dev/null 2>&1
fr_c=$(sed -n 's/^components\t//p' "$WORK/forged.result"); fr_t=$(sed -n 's/^licenseTotal\t//p' "$WORK/forged.result")
[ -n "$fr_c" ] && [ -n "$fr_t" ] && [ "$((fr_t - fr_c))" = 2 ] \
    && pass "the summary of that merge counts 2 input roots for 2 inputs" \
    || fail "input roots in the summary of a merge with forged marks" "components=$fr_c licenseTotal=$fr_t"
# The scan-target mark stays on the artifact an input's root depends on (an
# image scan's shape) and is dropped from any other component.
cat > "$WORK/img-in.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6",
 "metadata":{"component":{"type":"container","name":"imgprod","version":"1","bom-ref":"bomlens-root:imgprod@1"}},
 "components":[{"type":"container","name":"alpine","version":"3.20","bom-ref":"img","properties":[{"name":"bomlens:scan-target","value":"true"}]},
               {"type":"firmware","name":"evilfw","version":"1","bom-ref":"evilfw","properties":[{"name":"bomlens:scan-target","value":"true"}],
                "components":[{"type":"file","name":"inner","version":"1","bom-ref":"inner","properties":[{"name":"bomlens:scan-target","value":"true"}]}]},
               {"type":"library","name":"musl","version":"1","bom-ref":"musl","purl":"pkg:apk/alpine/musl@1"}],
 "dependencies":[{"ref":"bomlens-root:imgprod@1","dependsOn":["img"]},{"ref":"img","dependsOn":["musl"]}]}
EOF
bash "$MERGE" "$WORK/img-m.json" "prod" "1" "$WORK/img-in.json" "$WORK/rc.json" >/dev/null 2>&1
st_marked=$(jq -c '[.components[]? | recurse(.components[]?) | select(any(.properties[]?; .name == "bomlens:scan-target")) | .name] | sort' "$WORK/img-m.json")
[ "$st_marked" = '["alpine"]' ] \
    && pass "the scan-target mark stays on the artifact an input's root depends on, and only there" \
    || fail "scan-target marks after a merge" "$st_marked"
jq '.components[0].components = [{"type":"library","name":"kid-a","version":"1","bom-ref":"ka"}]' "$WORK/withref.json" > "$WORK/kid1.json"
jq '.components[0].components = [{"type":"library","name":"kid-a","version":"1","bom-ref":"k1"},{"type":"library","name":"kid-b","version":"1","bom-ref":"k2"}]
    | .dependencies += [{"ref":"local","dependsOn":["k1","k2"]}]' "$WORK/withref.json" > "$WORK/kid2.json"
bash "$MERGE" "$out" "prod" "1" "$WORK/kid1.json" "$WORK/kid2.json" >/dev/null 2>&1
{ [ "$(jq -c '[.components[] | select(.name == "shared") | .components[].name]' "$out")" = '["kid-a","kid-b"]' ] \
    && [ "$(jq -c '[.dependencies[] | select(.ref == "local") | .dependsOn[]] | sort' "$out")" = '["k2","ka"]' ]; } \
    && pass "what is nested in a dropped duplicate moves to the kept component, edges included" \
    || fail "nested in a duplicate" "$(jq -c '.components, .dependencies' "$out")"

echo "== joined duplicates keep what is nested in them, at every level =="
jq '.components[0].components = [{"type":"library","name":"kid-a","version":"1","bom-ref":"k1",
        "components":[{"type":"library","name":"grand","version":"1","bom-ref":"g1"}]},
      {"type":"file","name":"bin","bom-ref":"f1","hashes":[{"alg":"SHA-256","content":"bb"}]}]
    | .dependencies += [{"ref":"k1","dependsOn":["g1"]},{"ref":"g1","dependsOn":["local"]}]' "$WORK/withref.json" > "$WORK/kid2.json"
jq '.components[0].components += [{"type":"file","name":"bin","bom-ref":"f0","hashes":[{"alg":"SHA-256","content":"aa"}]}]' "$WORK/kid1.json" > "$WORK/kid0.json"
bash "$MERGE" "$out" "prod" "1" "$WORK/kid0.json" "$WORK/kid2.json" >/dev/null 2>&1
{ [ "$(jq -c '[.components[] | select(.name == "shared") | .components[] | [.name, .["bom-ref"], [.components[]?.name]]]' "$out")" = '[["kid-a","ka",["grand"]],["bin","f0",[]],["bin","f1",[]]]' ] \
    && [ "$(jq -c '[.dependencies[] | select(.ref == "ka" or .ref == "g1")]' "$out")" = '[{"ref":"g1","dependsOn":["local"]},{"ref":"ka","dependsOn":["g1"]}]' ]; } \
    && pass "a component two levels down stays with its edges, and files with different content stay apart" \
    || fail "nested two levels down" "$(jq -c '.components, .dependencies' "$out")"
cat > "$WORK/base.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"device","name":"box","version":"1","bom-ref":"box",
   "components":[{"type":"library","name":"kid","version":"1","bom-ref":"kid"},{"type":"library","name":"noref","version":"1","purl":"pkg:generic/noref@1"}]}},
 "components":[{"type":"library","name":"lib","version":"1","bom-ref":"lib"}],
 "dependencies":[{"ref":"box","dependsOn":["kid","pkg:generic/noref@1"]},{"ref":"kid","dependsOn":["lib"]}]}
EOF
layer_doc b broot other other > "$WORK/rb.json"
MERGE_ROOT_FROM="$WORK/base.json" bash "$MERGE" "$out" "prod" "2" "$WORK/rb.json" "$WORK/base.json" >/dev/null 2>&1
got=$(jq -c '[.metadata.component.components[]["bom-ref"]], [.dependencies[] | select(.ref == "box" or .ref == "kid")]' "$out" | tr '\n' ' ')
[ "$got" = '["kid","pkg:generic/noref@1"] [{"ref":"box","dependsOn":["broot","kid","pkg:generic/noref@1"]},{"ref":"kid","dependsOn":["lib"]}] ' ] \
    && pass "a kept root keeps its edges to what is nested in it" || fail "edges of a kept root" "$got"
# What is nested in the kept root carries none of the marks a merge reads:
# an input-root or scan-target mark there is dropped.
jq '.metadata.component.components[0].type = "application"
    | .metadata.component.components[0].properties = [{"name":"bomlens:layerRoot","value":"true"}]
    | .metadata.component.components[1].type = "firmware"
    | .metadata.component.components[1].properties = [{"name":"bomlens:scan-target","value":"true"},{"name":"keep","value":"1"}]' \
    "$WORK/base.json" > "$WORK/base-marked.json"
MERGE_ROOT_FROM="$WORK/base-marked.json" bash "$MERGE" "$WORK/base-m.json" "prod" "2" "$WORK/rb.json" "$WORK/base-marked.json" >/dev/null 2>&1
got=$(jq -c '[.metadata.component.components[] | [.name, [.properties[]?.name]]]' "$WORK/base-m.json")
[ "$got" = '[["kid",["bomlens:formerLayerRoot"]],["noref",["keep"]]]' ] \
    && pass "the input-root and scan-target marks nested in a kept root are dropped (an input root is noted as a former one), other properties stay" \
    || fail "marks nested in a kept root" "$got"

echo "== services, provides and compositions =="
cat > "$WORK/svc1.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"a","version":"1","bom-ref":"root"}},
 "components":[{"type":"library","name":"shared","version":"1","purl":"pkg:generic/shared@1","bom-ref":"s"},
   {"type":"library","name":"both","version":"1","purl":"pkg:generic/both@1","bom-ref":"x"},
   {"type":"cryptographic-asset","name":"aes","version":"1","bom-ref":"aes"}],
 "services":[{"name":"api","bom-ref":"svc"}],
 "dependencies":[{"ref":"root","dependsOn":["s","svc"]},{"ref":"svc","dependsOn":["x"]},{"ref":"s","provides":["aes"]}],
 "compositions":[{"aggregate":"complete","dependencies":["s","x"]},{"aggregate":"complete"}]}
EOF
jq '.metadata.component.name = "b" | .components[0]["bom-ref"] = "s2"
    | .components[2] += {name: "des", description: "svc", evidence: {identity: [{field: "name", tools: ["aes"]}]}}
    | .dependencies[0].dependsOn = ["s2","svc"] | .dependencies[2].ref = "s2"
    | .compositions = [{aggregate: "incomplete", dependencies: ["x"], assemblies: ["root"]}]' "$WORK/svc1.json" > "$WORK/svc2.json"
bash "$MERGE" "$out" "prod" "1" "$WORK/svc1.json" "$WORK/svc2.json" >/dev/null 2>&1
got=$(jq -c '[.services[]? | [.name, .["bom-ref"], .properties[0].value]], [.dependencies[] | select(.ref | startswith("svc") or startswith("root")) | [.ref, .dependsOn]]' "$out" | tr '\n' ' ')
[ "$got" = '[["api","svc","a"],["api","svc#bomlens-layer-1","b"]] [["root",["s","svc"]],["root#bomlens-layer-1",["s","svc#bomlens-layer-1"]],["svc",["x"]],["svc#bomlens-layer-1",["x"]]] ' ] \
    && pass "services of each input are kept with their edges" || fail "services" "$got"
got=$(jq -c '[.dependencies[] | select(.ref == "s") | .provides], [.components[] | select(.name == "des") | [.description, .evidence.identity[0].tools]]' "$out" | tr '\n' ' ')
[ "$got" = '[["aes","aes#bomlens-layer-1"]] [["svc",["aes#bomlens-layer-1"]]] ' ] \
    && pass "provides is kept, and a changed ref is followed in reference fields only" || fail "provides and references" "$got"
got=$(jq -c '.compositions' "$out")
[ "$got" = '[{"aggregate":"unknown","dependencies":["bomlens-root:prod@1","root","root#bomlens-layer-1","svc","svc#bomlens-layer-1","x"]},{"aggregate":"complete","dependencies":["s"]},{"aggregate":"incomplete","assemblies":["root#bomlens-layer-1"]}]' ] \
    && pass "compositions are kept where the inputs agree; the product and the rest are unknown" || fail "compositions" "$got"
jq '.compositions = [{aggregate: "complete", assemblies: ["x"]}, {aggregate: "complete"}]' "$WORK/svc1.json" > "$WORK/comp1.json"
jq '.compositions = [{aggregate: "incomplete", assemblies: ["x"]}]' "$WORK/svc2.json" > "$WORK/comp2.json"
bash "$MERGE" "$out" "prod" "1" "$WORK/comp1.json" "$WORK/comp2.json" >/dev/null 2>&1
got=$(jq -c '[.compositions[]? | [.aggregate, .assemblies]]' "$out")
[ "$got" = '[["unknown",["x"]]]' ] \
    && pass "a component the inputs state differently is unknown, also when nothing else is stated" || fail "disputed compositions" "$got"

echo "== many components without a bom-ref =="
python3 -c 'import json, sys
json.dump({"components": [{"type": "library", "name": "same", "version": "1"} for _ in range(40000)]}, open(sys.argv[1], "w"))' "$WORK/refless.json"
rc=0; python3 -c 'import subprocess, sys
try: sys.exit(subprocess.run(sys.argv[2:], timeout=int(sys.argv[1]), stdout=subprocess.DEVNULL).returncode)
except subprocess.TimeoutExpired: sys.exit(124)' \
    30 bash "$MERGE" "$out" "prod" "1" "$WORK/refless.json" "$WORK/rb.json" 2>/dev/null || rc=$?
[ "$rc" = 0 ] && pass "40,000 of the same name are given refs in linear time" || fail "refs for many components: rc=$rc"

echo "== MERGE_ROOT_FROM: ML-BOM keeps its spec and root, renamed to the caller =="
# The AI path merges an application SBOM into a 1.7 ML-BOM without downgrading
# it to 1.6 or losing the model root; the generator's ephemeral job-id root name
# is overridden with the caller-supplied identity.
if MERGE_ROOT_FROM="$FIX/aibom-owasp-1_7.json" bash "$MERGE" "$out" "bert-app" "2.0" \
    "$FIX/aibom-owasp-1_7.json" "$FIX/cdxgen-node-managed.json" >/dev/null 2>&1; then
    spec=$(jq -r '.specVersion' "$out")
    [ "$spec" = "1.7" ] && pass "specVersion 1.7 preserved" || fail "specVersion='$spec', expected 1.7"
    rootname=$(jq -r '.metadata.component.name + "@" + .metadata.component.version' "$out")
    [ "$rootname" = "bert-app@2.0" ] && pass "preserved root renamed to the caller's identity" || fail "root='$rootname', expected bert-app@2.0"
    jq -e '.metadata.component.purl' "$out" >/dev/null \
        && pass "preserved root keeps its other fields (purl)" \
        || fail "preserved root lost its fields"
    jq -e '.components[] | select(.name=="bert-base-uncased") | .modelCard' "$out" >/dev/null \
        && pass "model component's modelCard survives the merge" \
        || fail "modelCard lost from the model component"
else
    fail "MERGE_ROOT_FROM merge failed"
fi

echo "== MERGE_ROOT_FROM: malformed base falls back to a fresh 1.6 root with a warning =="
if MERGE_ROOT_FROM="$WORK/broken.json" bash "$MERGE" "$out" "server" "1.0" \
    "$FIX/good-cyclonedx.json" "$FIX/cdxgen-node-managed.json" >/dev/null 2>"$errlog"; then
    spec=$(jq -r '.specVersion + " " + .metadata.component.name' "$out")
    [ "$spec" = "1.6 server" ] && pass "fresh 1.6 root used when the base is malformed" || fail "got '$spec'"
else
    fail "merge failed on malformed MERGE_ROOT_FROM (should fall back)"
fi

echo "== a scan's own merge (no MERGE_LAYER_ROOTS): roots dropped, edges kept as they are =="
cat > "$WORK/scan.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6",
 "metadata":{"component":{"type":"application","name":"trelay","version":"1.0","bom-ref":"pkg:generic/trelay@1.0"}},
 "components":[{"type":"library","name":"a","version":"1","purl":"pkg:generic/a@1","bom-ref":"pkg:generic/a@1"}],
 "dependencies":[{"ref":"pkg:generic/trelay@1.0","dependsOn":["pkg:generic/a@1"]}]}
EOF
cat > "$WORK/vend.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6",
 "metadata":{"component":{"type":"application","name":"vendored","version":"1.0"}},
 "components":[{"type":"library","name":"zlib","version":"1.2.13","purl":"pkg:github/madler/zlib@v1.2.13","bom-ref":"pkg:github/madler/zlib@v1.2.13"}]}
EOF
env -u MERGE_LAYER_ROOTS bash "$MERGE" "$out" "trelay" "1.0" "$WORK/scan.json" "$WORK/vend.json" > "$WORK/own.log" 2>&1
[ "$(jq '[.components[] | select(any(.properties[]?; .name == "bomlens:layerRoot"))] | length' "$out")" = 0 ] \
    && [ "$(jq '.components | length' "$out")" = 2 ] \
    && pass "no layer root is added to a scan's own merge" || fail "own merge: $(jq -c '[.components[].name]' "$out")"
[ "$(jq -c '[.dependencies[] | select(.ref == "pkg:generic/trelay@1.0") | .dependsOn[]]' "$out")" = '["pkg:generic/a@1"]' ] \
    && [ "$(jq -r '.metadata.component["bom-ref"] // "none"' "$out")" = none ] \
    && pass "the scan root's edges are kept for the root the scan restores" || fail "own merge edges: $(jq -c .dependencies "$out")"

echo "== layer roots carry a purl and a version =="
cat > "$WORK/pv-a.json" <<'EOF2'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"has both","version":"2.0","purl":"pkg:maven/org.x/has-both@2.0","bom-ref":"pa"}},
 "components":[{"type":"library","name":"liba","version":"1","purl":"pkg:generic/liba@1","bom-ref":"liba"}],
 "dependencies":[{"ref":"pa","dependsOn":["liba"]}]}
EOF2
cat > "$WORK/pv-b.json" <<'EOF2'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"dev src/x","version":"3.2.1","bom-ref":"pb"}},
 "components":[{"type":"library","name":"libb","version":"1","bom-ref":"libb"}],
 "dependencies":[{"ref":"pb","dependsOn":["libb"]}]}
EOF2
cat > "$WORK/pv-c.json" <<'EOF2'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"file","name":"rootfs","bom-ref":"pc"}},
 "components":[{"type":"library","name":"libc","version":"1","bom-ref":"libc"}],
 "dependencies":[{"ref":"pc","dependsOn":["libc"]}]}
EOF2
MERGE_LAYER_ROOTS=true bash "$MERGE" "$out" "prod" "7.1" "$WORK/pv-a.json" "$WORK/pv-b.json" "$WORK/pv-c.json" > "$WORK/pv.log" 2>&1
lr() { jq -c --arg n "$1" '.components[] | select(.name == $n) | [.version, .purl, ([.properties[]? | select(.name | test("source$")) | .name + "=" + .value] | sort)]' "$out"; }
[ "$(lr 'has both')" = '["2.0","pkg:maven/org.x/has-both@2.0",[]]' ] && pass "a root that states a purl and a version keeps both, nothing marked" || fail "stated root" "$(lr 'has both')"
[ "$(lr 'dev src/x')" = '["3.2.1","pkg:generic/dev%20src%2Fx@3.2.1",["bomlens:purl-source=generated"]]' ] && pass "a root without a purl gets pkg:generic/<name>@<version>, percent-encoded" || fail "generated purl" "$(lr 'dev src/x')"
[ "$(lr rootfs)" = '["7.1","pkg:generic/rootfs@7.1",["bomlens:purl-source=generated","bomlens:version-source=merge-version"]]' ] && pass "a root without a version takes the merge version and says so" || fail "version fallback" "$(lr rootfs)"
grep -q "layer root 'rootfs' has no version" "$WORK/pv.log" && pass "the version fallback is warned about" || fail "fallback warning" "$(cat "$WORK/pv.log")"
[ "$(jq -c '[.components[] | select(.name | startswith("lib")) | [.name, .purl // "none", (.properties | map(.name) | index("bomlens:purl-source")) ]] | sort' "$out")" = '[["liba","pkg:generic/liba@1",null],["libb","none",null],["libc","none",null]]' ] \
    && pass "components that are not layer roots are left as they are" || fail "non-roots changed"
[ "$(jq -c '[.dependencies[] | select(.ref == "pa" or .ref == "pb" or .ref == "pc") | [.ref, .dependsOn]] | sort' "$out")" = '[["pa",["liba"]],["pb",["libb"]],["pc",["libc"]]]' ] \
    && [ "$(jq -c '.dependencies[] | select(.ref == "bomlens-root:prod@7.1") | .dependsOn | sort' "$out")" = '["pa","pb","pc"]' ] \
    && [ "$(jq -c '[.components[] | select(.name == "rootfs" or .name == "dev src/x") | .["bom-ref"]] | sort' "$out")" = '["pb","pc"]' ] \
    && pass "bom-refs and the edges of the layer roots, and the product's edges to them, are unchanged" || fail "refs or edges changed" "$(jq -c .dependencies "$out")"
cat > "$WORK/pv-d.json" <<'EOF2'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"frompurl","purl":"pkg:npm/%40s/dd@4.5%2Bb?x=1#y","properties":[{"name":"bomlens:purl-source","value":"generated"},{"name":"bomlens:version-source","value":"merge-version"}]}},
 "components":[{"type":"library","name":"libd","version":"1","bom-ref":"libd"}]}
EOF2
cat > "$WORK/pv-e.json" <<'EOF2'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"nover"}},
 "components":[{"type":"library","name":"libe","version":"1","bom-ref":"libe"}]}
EOF2
MERGE_LAYER_ROOTS=true bash "$MERGE" "$out" "prod" "7.1" "$WORK/pv-d.json" "$WORK/pv-e.json" > "$WORK/pv2.log" 2>&1
[ "$(lr frompurl)" = '["4.5+b","pkg:npm/%40s/dd@4.5%2Bb?x=1#y",["bomlens:purl-source=generated","bomlens:version-source=purl"]]' ] \
    && pass "a root with a purl and no version takes the purl's version (decoded); a mark the input carried is replaced, not repeated" || fail "version from purl" "$(lr frompurl)"
[ "$(jq -c '[.components[] | select(.name == "nover") | .["bom-ref"]]' "$out")" = '["bomlens-layer:1:nover@7.1"]' ] \
    && pass "a root's ref made from its name carries the filled-in version" || fail "ref with version" "$(jq -c '[.components[]|.["bom-ref"]]' "$out")"

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
