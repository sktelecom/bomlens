#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-aibom.sh — No-Docker checks that the common post-processing keeps an AI
# SBOM intact. The OWASP AIBOM Generator (run in the opt-in image, not here)
# emits CycloneDX 1.7; the fixture tests/fixtures/aibom-owasp-1_7.json is a real
# captured output. We drive normalize-sbom.sh and generate-notice.sh over it and
# assert that the 1.7 specVersion, the modelCard, and the model license survive.
# Pure jq/bash, so it runs in CI without Docker, a scanner image, or the network.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT_DIR/docker/lib"
FIX="$ROOT_DIR/tests/fixtures"
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); }

if ! command -v jq >/dev/null 2>&1; then
    echo "[ERROR] jq is required for aibom post-process tests"; exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Datasets are read through docker/lib/hf_dataset.py, which serves a file://
# base from <dir>/datasets/<id>.json and treats a missing file as the hub's 401.
# Every dataset lookup in this file is offline because of this line; a section
# that needs its own datasets writes them with mk_ds.
HFAPI="$WORK/hfapi"
mkdir -p "$HFAPI/datasets"
export BOMLENS_HF_API_BASE="file://$HFAPI"
mk_ds() {  # $1 = dataset id, $2 = REST answer as JSON
    mkdir -p "$(dirname "$HFAPI/datasets/$1.json")"
    printf '%s\n' "$2" > "$HFAPI/datasets/$1.json"
}
mk_ds org/open-ds '{"id":"org/open-ds","sha":"deadbeef1234567890","private":false,"gated":false,
  "description":"A stub corpus.",
  "siblings":[{"rfilename":"data/train.parquet","lfs":{"sha256":"'"$(printf 'b%.0s' $(seq 64))"'"}},{"rfilename":"README.md"}],
  "cardData":{"license":"cc-by-sa-4.0","task_categories":["text-classification"],
              "size_categories":["10K<n<100K"],"source_datasets":["extended|org/upstream"]}}'
mk_ds org/upstream '{"id":"org/upstream","sha":"0badc0de00000000","private":false,"gated":false,
  "siblings":[],"cardData":{"license":"cc-by-sa-4.0","source_datasets":["original"]}}'
mk_ds org/pii-ds '{"id":"org/pii-ds","sha":"feedface12345678","private":false,"gated":false,
  "tags":["pii","language:en"],
  "siblings":[{"rfilename":"data.parquet","lfs":{"sha256":"'"$(printf 'b%.0s' $(seq 64))"'"}}],
  "cardData":{"license":"cc-by-4.0"}}'
mk_ds org/gated-ds '{"id":"org/gated-ds","sha":"0123456789abcdef","private":false,"gated":"manual",
  "siblings":[],"cardData":{"license":"cc-by-4.0"}}'
# Datasets the card names directly (depth 0), as opposed to the sources traced from them.
ROOT_DS='select(.type=="data" and (((.properties // []) | map(select(.name=="bomlens:dataset:depth" and .value!="0")) | length) == 0))'

echo "== fixture is a CycloneDX 1.7 AI SBOM with a model card =="
cp "$FIX/aibom-owasp-1_7.json" "$WORK/a.json"
spec=$(jq -r '.specVersion' "$WORK/a.json")
[ "$spec" = "1.7" ] && pass "fixture specVersion is 1.7" || fail "fixture specVersion='$spec', expected 1.7"
if jq -e '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model" and has("modelCard"))] | length >= 1' "$WORK/a.json" >/dev/null 2>&1; then
    pass "fixture has a machine-learning-model component with a modelCard"
else
    fail "fixture lacks a model component with a modelCard"
fi

echo "== normalize-sbom.sh preserves the 1.7 specVersion and the modelCard =="
bash "$LIB/normalize-sbom.sh" "$WORK/a.json" >/dev/null 2>&1
spec=$(jq -r '.specVersion' "$WORK/a.json")
[ "$spec" = "1.7" ] && pass "specVersion stays 1.7 after normalize (not clobbered to 1.6)" || fail "specVersion='$spec' after normalize, expected 1.7"
if jq -e '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model" and has("modelCard"))] | length >= 1' "$WORK/a.json" >/dev/null 2>&1; then
    pass "modelCard survives normalize"
else
    fail "modelCard lost during normalize"
fi
mlid=$(jq -r '([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .licenses[0].license.id // .licenses[0].license.name // "ABSENT"' "$WORK/a.json")
[ "$mlid" = "Apache-2.0" ] && pass "model license stays Apache-2.0" || fail "model license='$mlid', expected Apache-2.0"

echo "== scan-aibom.sh keeps the generator's 1.7 variant =="
# Mock the OWASP generator (no network/image): a fake `aibom` on PATH writes a 1.6
# file to --output and the 1.7 variant to <out>_1_7.json (the captured fixture).
# This exercises scan-aibom.sh's output-selection without HuggingFace.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/aibom" <<MOCK
#!/bin/bash
out=""; prev=""
for a in "\$@"; do [ "\$prev" = "--output" ] && out="\$a"; prev="\$a"; done
[ -n "\$out" ] || exit 1
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "\$out"
cp "$FIX/aibom-owasp-1_7.json" "\${out%.json}_1_7.json"
exit 0
MOCK
chmod +x "$WORK/bin/aibom"
if PATH="$WORK/bin:$PATH" bash "$LIB/scan-aibom.sh" "google-bert/bert-base-uncased" "$WORK/out.json" "1.0.0" >/dev/null 2>&1; then
    kept=$(jq -r '.specVersion' "$WORK/out.json" 2>/dev/null)
    [ "$kept" = "1.7" ] && pass "scan-aibom.sh kept the 1.7 output (not the 1.6 default)" || fail "kept specVersion='$kept', expected 1.7"
else
    fail "scan-aibom.sh failed against the mock generator"
fi

echo "== scan-aibom.sh rejects a card-less stub (degraded offline output) =="
# Same mock shape, but the 1.7 variant carries a model component with NO
# modelCard — the degraded stub the generator emits when it cannot reach the
# card (offline, or a nonexistent/private model id). The gate must hard-fail and
# leave no artifact, not pass an empty ML-BOM off as a real supply-chain output.
cat > "$WORK/bin/aibom" <<MOCK
#!/bin/bash
out=""; prev=""
for a in "\$@"; do [ "\$prev" = "--output" ] && out="\$a"; prev="\$a"; done
[ -n "\$out" ] || exit 1
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "\$out"
echo '{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"machine-learning-model","name":"stub"}]}' > "\${out%.json}_1_7.json"
exit 0
MOCK
chmod +x "$WORK/bin/aibom"
if PATH="$WORK/bin:$PATH" bash "$LIB/scan-aibom.sh" "ghost/missing-model" "$WORK/stub.json" "1.0.0" >/dev/null 2>&1; then
    fail "scan-aibom.sh rejects a card-less stub" "exited 0 instead of failing"
elif [ -f "$WORK/stub.json" ]; then
    fail "scan-aibom.sh rejects a card-less stub" "left a stub artifact behind"
else
    pass "scan-aibom.sh rejects a card-less stub and leaves no artifact"
fi

echo "== scan-aibom.sh forwards HF_TOKEN without leaking it =="
# A private/gated model resolves only when huggingface_hub finds HF_TOKEN in the
# environment, so the variable must reach the generator untouched. It must never
# reach the logs: this mock records what it received, and the same run's combined
# output is then searched for the value.
HF_SENTINEL="hf_sentinel_do_not_leak_9f3a"
cat > "$WORK/bin/aibom" <<MOCK
#!/bin/bash
out=""; prev=""
for a in "\$@"; do [ "\$prev" = "--output" ] && out="\$a"; prev="\$a"; done
[ -n "\$out" ] || exit 1
printf '%s' "\${HF_TOKEN:-<unset>}" > "$WORK/seen-token.txt"
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "\$out"
cp "$FIX/aibom-owasp-1_7.json" "\${out%.json}_1_7.json"
exit 0
MOCK
chmod +x "$WORK/bin/aibom"
if HF_TOKEN="$HF_SENTINEL" PATH="$WORK/bin:$PATH" \
   bash "$LIB/scan-aibom.sh" "my-org/private-llm" "$WORK/tok.json" "1.0.0" \
   > "$WORK/tok.log" 2>&1; then
    seen=$(cat "$WORK/seen-token.txt" 2>/dev/null)
    [ "$seen" = "$HF_SENTINEL" ] \
        && pass "HF_TOKEN reaches the generator unchanged" \
        || fail "HF_TOKEN reaches the generator unchanged" "generator saw '$seen'"
    if grep -qF "$HF_SENTINEL" "$WORK/tok.log"; then
        fail "scan-aibom.sh keeps HF_TOKEN out of its output" "the token appears in the log"
    else
        pass "scan-aibom.sh keeps HF_TOKEN out of its output"
    fi
    grep -q "HuggingFace auth: enabled" "$WORK/tok.log" \
        && pass "scan-aibom.sh reports the auth state without the value" \
        || fail "scan-aibom.sh reports the auth state without the value" "no auth line in the log"
else
    fail "scan-aibom.sh runs with HF_TOKEN set" "exited non-zero against the mock generator"
fi

echo "== scan-aibom.sh refuses a fabricated card when the model could not be read =="
# The real failure mode observed against HuggingFace: the generator's fetch gets a
# 401, it logs a warning, returns empty metadata, and then fills the card with
# generic defaults — "transformer", "text-generation", string in/out. The result
# is a well-formed ML-BOM with a NON-empty modelCard describing nothing, which
# sails past the card-present gate and yields a conformance report that reads as
# a pass. This mock reproduces that shape exactly: warning on stderr, exit 0,
# plausible card.
cat > "$WORK/bin/aibom" <<MOCK
#!/bin/bash
out=""; prev=""
for a in "\$@"; do [ "\$prev" = "--output" ] && out="\$a"; prev="\$a"; done
[ -n "\$out" ] || exit 1
mid=""
for a in "\$@"; do case "\$a" in -*) ;; *) [ -z "\$mid" ] && mid="\$a" ;; esac; done
echo "Error fetching model info for \$mid: 401 Client Error." >&2
echo "Error fetching model card for \$mid: 401 Client Error." >&2
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "\$out"
cat > "\${out%.json}_1_7.json" <<'STUB'
{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"machine-learning-model","name":"private-test-model","modelCard":{"modelParameters":{"modelArchitecture":"transformer","task":"text-generation"}}}]}
STUB
exit 0
MOCK
chmod +x "$WORK/bin/aibom"
if PATH="$WORK/bin:$PATH" bash "$LIB/scan-aibom.sh" "my-org/private-test-model" "$WORK/fake.json" "1.0.0" \
   > "$WORK/fake.log" 2>&1; then
    fail "scan-aibom.sh refuses a fabricated model card" "exited 0 on an unreadable model"
elif [ -f "$WORK/fake.json" ]; then
    fail "scan-aibom.sh refuses a fabricated model card" "left the fabricated SBOM behind"
else
    pass "scan-aibom.sh refuses a fabricated model card and leaves no artifact"
fi
grep -q "placeholder values" "$WORK/fake.log" \
    && pass "the refusal says the values were placeholders, not the model" \
    || fail "the refusal explains itself" "no placeholder wording in the message"
# 401 with no credential must point at HF_TOKEN; the same 401 with one must not.
grep -q "no credential was supplied" "$WORK/fake.log" \
    && pass "an unauthenticated 401 points at HF_TOKEN" \
    || fail "an unauthenticated 401 points at HF_TOKEN" "hint missing"
HF_TOKEN="$HF_SENTINEL" PATH="$WORK/bin:$PATH" \
    bash "$LIB/scan-aibom.sh" "my-org/private-test-model" "$WORK/fake2.json" "1.0.0" \
    > "$WORK/fake2.log" 2>&1 || true
if grep -q "despite a credential" "$WORK/fake2.log" && ! grep -qF "$HF_SENTINEL" "$WORK/fake2.log"; then
    pass "an authenticated 401 says the token lacks access, without echoing it"
else
    fail "an authenticated 401 says the token lacks access" "wrong hint or the token leaked"
fi
# A model that IS readable must still pass: no warning line, real card kept.
cat > "$WORK/bin/aibom" <<MOCK
#!/bin/bash
out=""; prev=""
for a in "\$@"; do [ "\$prev" = "--output" ] && out="\$a"; prev="\$a"; done
[ -n "\$out" ] || exit 1
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "\$out"
cp "$FIX/aibom-owasp-1_7.json" "\${out%.json}_1_7.json"
exit 0
MOCK
chmod +x "$WORK/bin/aibom"
if PATH="$WORK/bin:$PATH" bash "$LIB/scan-aibom.sh" "google-bert/bert-base-uncased" "$WORK/ok.json" "1.0.0" >/dev/null 2>&1; then
    pass "a readable model is still accepted (the new gate does not over-reject)"
else
    fail "a readable model is still accepted" "the new gate rejected a good run"
fi

echo "== the card-less failure hint depends on whether a token was supplied =="
# Same degraded stub as above. Anonymous and authenticated runs fail for
# different reasons (no credential vs. no access), so they must say so — and
# neither may echo the token.
cat > "$WORK/bin/aibom" <<MOCK
#!/bin/bash
out=""; prev=""
for a in "\$@"; do [ "\$prev" = "--output" ] && out="\$a"; prev="\$a"; done
[ -n "\$out" ] || exit 1
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "\$out"
echo '{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"machine-learning-model","name":"stub"}]}' > "\${out%.json}_1_7.json"
exit 0
MOCK
chmod +x "$WORK/bin/aibom"
env -u HF_TOKEN PATH="$WORK/bin:$PATH" \
    bash "$LIB/scan-aibom.sh" "my-org/private-llm" "$WORK/anon.json" "1.0.0" \
    > "$WORK/anon.log" 2>&1 || true
HF_TOKEN="$HF_SENTINEL" PATH="$WORK/bin:$PATH" \
    bash "$LIB/scan-aibom.sh" "my-org/private-llm" "$WORK/auth.json" "1.0.0" \
    > "$WORK/auth.log" 2>&1 || true
if grep -q "set HF_TOKEN" "$WORK/anon.log" && ! grep -q "set HF_TOKEN" "$WORK/auth.log"; then
    pass "the anonymous failure names HF_TOKEN and the authenticated one does not"
else
    fail "the anonymous failure names HF_TOKEN and the authenticated one does not" \
         "anon/auth hints did not differ as expected"
fi
if grep -qF "$HF_SENTINEL" "$WORK/auth.log"; then
    fail "the authenticated failure hint hides the token" "the token appears in the log"
else
    pass "the authenticated failure hint hides the token"
fi

echo "== generate-notice.sh lists the model license =="
bash "$LIB/generate-notice.sh" "$WORK/a.json" "$WORK/notice" "bert-base-uncased" >/dev/null 2>&1
NOTICE="$WORK/notice_NOTICE.txt"
if [ -f "$NOTICE" ] && grep -q "Apache-2.0" "$NOTICE"; then
    pass "NOTICE lists Apache-2.0"
else
    fail "NOTICE missing or has no Apache-2.0 entry"
fi

echo "== validate-sbom.sh adds registry-driven G7 minimum-element checks =="
bash "$LIB/validate-sbom.sh" "$FIX/aibom-owasp-1_7.json" "$WORK/conf" "bert-base-uncased" >/dev/null 2>&1
CONF="$WORK/conf_conformance.json"
if [ -f "$CONF" ]; then
    # The registry maps the full G7 set (7 clusters, 50 elements + an openness
    # facet), so expect the whole checklist, not just the six model checks.
    g7n=$(jq '[.checks[] | select(.id|startswith("g7-"))] | length' "$CONF")
    [ "$g7n" -ge 40 ] && pass "full G7 checklist present ($g7n checks)" || fail "expected >=40 G7 checks, got $g7n"
    # Every G7 check carries a cluster and a data source (the new schema fields).
    clusters=$(jq -r '[.checks[] | select(.id|startswith("g7-")) | .cluster] | unique | length' "$CONF")
    [ "$clusters" -ge 7 ] && pass "G7 checks span the 7 clusters ($clusters)" || fail "expected 7 clusters, got $clusters"
    srcset=$(jq -r '[.checks[] | select(.id|startswith("g7-")) | .source] | unique | sort | join(",")' "$CONF")
    echo "$srcset" | grep -q "auto" && echo "$srcset" | grep -q "na" && pass "G7 checks tag data source (auto..na: $srcset)" || fail "G7 source tags missing (got '$srcset')"

    licst=$(jq -r '.checks[] | select(.id=="g7-model-license") | .status' "$CONF")
    [ "$licst" = "pass" ] && pass "g7-model-license passes (Apache-2.0 present)" || fail "g7-model-license='$licst', expected pass"
    # Passing checks carry the actual SBOM values as evidence ("met with these").
    licev=$(jq -r '.checks[] | select(.id=="g7-model-license") | (.evidence // []) | join(",")' "$CONF")
    echo "$licev" | grep -q "Apache-2.0" && pass "g7-model-license evidence shows Apache-2.0" || fail "g7-model-license evidence='$licev', expected Apache-2.0"
    liccl=$(jq -r '.checks[] | select(.id=="g7-model-license") | .cluster' "$CONF")
    [ "$liccl" = "models" ] && pass "g7-model-license grouped under the models cluster" || fail "g7-model-license cluster='$liccl', expected models"
    idev=$(jq -r '.checks[] | select(.id=="g7-model-id") | (.evidence // []) | length' "$CONF")
    [ "$idev" -ge 1 ] && pass "g7-model-id carries evidence (the PURL/CPE)" || fail "g7-model-id evidence is empty"

    # Before enrichment the fixture has no hashes / no openness props, so these
    # auto/inferred model checks warn (integrity + openness gaps, surfaced honestly).
    hashst=$(jq -r '.checks[] | select(.id=="g7-model-hash-value") | .status' "$CONF")
    [ "$hashst" = "warn" ] && pass "g7-model-hash-value warns pre-enrich (integrity gap)" || fail "g7-model-hash-value='$hashst', expected warn"
    openst=$(jq -r '.checks[] | select(.id=="g7-model-openness") | .status' "$CONF")
    [ "$openst" = "warn" ] && pass "g7-model-openness warns pre-enrich (not assessed)" || fail "g7-model-openness='$openst', expected warn"

    # Clusters with no automated source (system data flow, KPI, …) are surfaced as
    # review items (source=na, warn), never silently dropped or faked as pass.
    naflow=$(jq -r '.checks[] | select(.id=="g7-slp-data-flow") | "\(.source)/\(.status)"' "$CONF")
    [ "$naflow" = "na/warn" ] && pass "g7-slp-data-flow marked review (na/warn)" || fail "g7-slp-data-flow='$naflow', expected na/warn"

    # G7 checks are advisory: they must not flip the overall result to fail.
    res=$(jq -r '.result' "$CONF")
    [ "$res" != "fail" ] && pass "advisory G7 warnings do not fail the overall result" || fail "overall result is fail; G7 should be warn-only"
else
    fail "validate-sbom.sh did not produce a conformance report"
fi

echo "== enrichment flips the model integrity + openness checks to pass =="
# enrich-aibom.sh injects LFS SHA-256 hashes and openness:* properties from the
# HuggingFace API; that path needs the network, so here we simulate its output
# (inject a hash + openness props) and confirm the G7 evaluator then passes them.
jq '(.components[] | select(.type=="machine-learning-model")) |= (
      .hashes = [{"alg":"SHA-256","content":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}]
      | .properties = ((.properties // []) + [
          {"name":"openness:weights","value":"open-weight"},
          {"name":"openness:training-data","value":"open-data"}
        ]))' "$FIX/aibom-owasp-1_7.json" > "$WORK/enriched.json"
bash "$LIB/validate-sbom.sh" "$WORK/enriched.json" "$WORK/conf2" "bert-base-uncased" >/dev/null 2>&1
CONF2="$WORK/conf2_conformance.json"
hv=$(jq -r '.checks[] | select(.id=="g7-model-hash-value") | .status' "$CONF2")
ha=$(jq -r '.checks[] | select(.id=="g7-model-hash-alg") | .status' "$CONF2")
op=$(jq -r '.checks[] | select(.id=="g7-model-openness") | .status' "$CONF2")
{ [ "$hv" = "pass" ] && [ "$ha" = "pass" ]; } && pass "model integrity checks pass after enrichment" || fail "hash-value='$hv' hash-alg='$ha', expected pass"
[ "$op" = "pass" ] && pass "model openness check passes after enrichment" || fail "g7-model-openness='$op', expected pass"

echo "== per-model coverage: one non-compliant model in a multi-model SBOM is named =="
# ANY-model presence would hide the unlicensed second model; the registry's
# missingPath semantics must warn and list it (old cov() behavior).
jq '.components += [{"type":"machine-learning-model","name":"m2","version":"1"}]' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/multi.json"
bash "$LIB/validate-sbom.sh" "$WORK/multi.json" "$WORK/conf3" "multi" >/dev/null 2>&1
mm=$(jq -r '.checks[] | select(.id=="g7-model-license") | "\(.status)|\(.detail)|\(.missing|join(","))"' "$WORK/conf3_conformance.json")
case "$mm" in
    "warn|1/2 model component(s)|m2") pass "multi-model license gap warns with the offender named" ;;
    *) fail "g7-model-license on 2 models = '$mm', expected warn|1/2 model component(s)|m2" ;;
esac

echo "== a broken registry fails loudly, not silently =="
# A jq syntax error in one cdxPath must not silently drop the G7 section: the
# evaluator warns on stderr and the base checks + overall result survive.
sed 's/length > 0/length >(BROKEN/' "$LIB/g7-registry.json" > "$WORK/broken-reg.json"
BRLOG=$(G7_REGISTRY="$WORK/broken-reg.json" bash "$LIB/validate-sbom.sh" "$FIX/aibom-owasp-1_7.json" "$WORK/conf4" "broken" 2>&1)
grep -q "G7 registry evaluation failed" <<<"$BRLOG" && pass "broken registry warns on stderr" || fail "no loud warning for a broken registry"
# Counted per source, so a second registry's elements do not read as base checks:
# the point is that a broken G7 registry costs the report its G7 section and
# nothing else.
bshape=$(jq -r '"g7=\([.checks[]|select(.id|startswith("g7-"))]|length) cisa=\([.checks[]|select(.id|startswith("cisa-"))]|length) base=\([.checks[]|select((.id|startswith("g7-")|not) and (.id|startswith("cisa-")|not))]|length) result=\(.result)"' "$WORK/conf4_conformance.json")
[ "$bshape" = "g7=0 cisa=23 base=24 result=pass" ] && pass "base checks and result survive a broken registry" || fail "report shape '$bshape' after broken registry"

echo "== legacy CycloneDX tools array does not false-negative the tool checks =="
# metadata.tools as a bare array (pre-1.5 shape) used to hard-error inside the
# expression and read as "not present" while the base tools check passed.
jq '.metadata.tools = [{"name":"syft","version":"1.0"}]' "$FIX/aibom-owasp-1_7.json" > "$WORK/legacy.json"
bash "$LIB/validate-sbom.sh" "$WORK/legacy.json" "$WORK/conf5" "legacy" >/dev/null 2>&1
tl=$(jq -r '[.checks[] | select(.id=="g7-meta-tool-name" or .id=="g7-meta-tool-version") | .status] | unique | join(",")' "$WORK/conf5_conformance.json")
[ "$tl" = "pass" ] && pass "legacy tools array satisfies tool name/version" || fail "tool checks on legacy array = '$tl', expected pass"

echo "== prose openness declarations still count (supplier SBOM without openness:* props) =="
jq '(.components[] | select(.type=="machine-learning-model")).description = "Open-weight model trained on open data." | del(.components[].properties)' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/prose.json"
bash "$LIB/validate-sbom.sh" "$WORK/prose.json" "$WORK/conf6" "prose" >/dev/null 2>&1
po=$(jq -r '.checks[] | select(.id=="g7-model-openness") | .status' "$WORK/conf6_conformance.json")
[ "$po" = "pass" ] && pass "prose openness declaration passes (no property convention required)" || fail "g7-model-openness on prose = '$po', expected pass"

echo "== ref-only dataset references count as dataset names =="
jq '(.components[] | select(.type=="machine-learning-model")).modelCard.modelParameters.datasets = [{"ref":"dataset-a"},{"ref":"dataset-b"}]' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/refds.json"
bash "$LIB/validate-sbom.sh" "$WORK/refds.json" "$WORK/conf7" "refds" >/dev/null 2>&1
ds=$(jq -r '.checks[] | select(.id=="g7-ds-name") | "\(.status)|\(.evidence|join(","))"' "$WORK/conf7_conformance.json")
case "$ds" in
    pass*dataset-a*) pass "ref-only dataset references pass with the refs as evidence" ;;
    *) fail "g7-ds-name on ref-only datasets = '$ds', expected pass with dataset-a evidence" ;;
esac

echo "== enrich-aibom.sh resolves the declared datasets (stubbed HuggingFace) =="
# The collector talks to the datasets API, so the API is stubbed on PYTHONPATH
# rather than skipped: the shape it writes is the contract every check below
# depends on, and a network test would not run in CI anyway.
mkdir -p "$WORK/hfstub"
cat > "$WORK/hfstub/huggingface_hub.py" <<'STUB'
class _S:
    def __init__(self, rfilename, sha=None):
        self.rfilename = rfilename
        self.lfs = {"sha256": sha} if sha else None


class _Info:
    def __init__(self, **kw):
        self.__dict__.update(kw)


MODEL = _Info(
    siblings=[_S("model.safetensors", "a" * 64), _S("config.json")],
    gated=False, private=False, tags=["fill-mask"],
    card_data={"datasets": ["org/open-ds", "org/gone-ds"], "license": "apache-2.0"},
)
OPEN_DS = _Info(
    siblings=[_S("data/train.parquet", "b" * 64), _S("README.md")],
    private=False, gated=False, sha="deadbeef1234567890",
    description="A stub corpus.",
    card_data={"license": "cc-by-sa-4.0", "task_categories": ["text-classification"],
               "size_categories": ["10K<n<100K"], "source_datasets": ["extended|org/upstream"]},
)


class HfApi:
    def model_info(self, mid, files_metadata=False):
        return MODEL

    def dataset_info(self, did, files_metadata=False):
        if did != "org/open-ds":
            raise RuntimeError("404 not found")
        return OPEN_DS
STUB
cp "$FIX/aibom-owasp-1_7.json" "$WORK/enrich-ds.json"
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/enrich-ds.json" google-bert/bert-base-uncased >/dev/null 2>&1
edn=$(jq '[.components[] | '"$ROOT_DS"'] | length' "$WORK/enrich-ds.json")
[ "$edn" -eq 2 ] && pass "both declared datasets become data components" || fail "data components=$edn, expected 2"
edlic=$(jq -r '[.components[] | select(.name=="org/open-ds") | .licenses[]?.license.name] | join(",")' "$WORK/enrich-ds.json")
[ "$edlic" = "cc-by-sa-4.0" ] && pass "the resolved dataset carries its declared license" || fail "resolved dataset license='$edlic'"
edhash=$(jq '[.components[] | select(.name=="org/open-ds") | .hashes[]?] | length' "$WORK/enrich-ds.json")
[ "$edhash" -eq 1 ] && pass "LFS content digests reach the dataset component" || fail "dataset hashes=$edhash, expected 1"
edopen=$(jq -r '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[]? | select(.name=="openness:training-data") | .value] | first' "$WORK/enrich-ds.json")
[ "$edopen" = "open-data" ] && pass "one resolvable dataset makes the training-data axis open-data" || fail "openness:training-data='$edopen'"
# The repository owner has to reach the component-level producer fields, for the
# unreachable dataset too: that is what the G7 dataset cluster and the 2026
# minimum elements read, and a model that declared its training data was scored
# down for every dataset it added while a model that declared none was not.
edsup=$(jq -r '[.components[] | select(.type=="data") | .supplier.name] | unique | join(",")' "$WORK/enrich-ds.json")
edauth=$(jq -r '[.components[] | select(.type=="data") | .authors[]?.name] | unique | join(",")' "$WORK/enrich-ds.json")
{ [ "$edsup" = "org" ] && [ "$edauth" = "org" ]; } && pass "every dataset component names its repository owner as producer" || fail "dataset supplier='$edsup' authors='$edauth', expected org/org"
# Re-running must not append a second copy of anything.
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/enrich-ds.json" google-bert/bert-base-uncased >/dev/null 2>&1
edn2=$(jq '[.components[] | '"$ROOT_DS"'] | length' "$WORK/enrich-ds.json")
eddep2=$(jq '[.dependencies[] | select(.ref|startswith("pkg:huggingface")) | .dependsOn[]] | length' "$WORK/enrich-ds.json")
{ [ "$edn2" -eq 2 ] && [ "$eddep2" -eq 2 ]; } && pass "enriching twice is idempotent" || fail "after re-run: components=$edn2 edges=$eddep2, expected 2/2"

echo "== card dataset names lifted from the prose are dropped =="
# The generator scrapes modelCard.modelParameters.datasets out of the card text,
# so "pretrained on approximately 12.5 trillion tokens" leaves a dataset named
# "approximately" that the G7 dataset cluster then counts as declared training
# data. A name survives only if the frontmatter declares it (org/gone-ds, which
# the stub cannot open) or the API resolves it; a ref points elsewhere in the
# document and is not this step's business.
jq '(.components[] | select(.type=="machine-learning-model")).modelCard.modelParameters.datasets =
      [{"name":"org/gone-ds"},{"name":"approximately"},{"name":"only"},{"ref":"dataset:keep-me"}]' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/prose-ds.json"
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/prose-ds.json" google-bert/bert-base-uncased >/dev/null 2>&1
pkept=$(jq -r '[(([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model")).modelCard.modelParameters.datasets[]? | (.name // .ref)] | join(",")' "$WORK/prose-ds.json")
[ "$pkept" = "org/gone-ds,dataset:keep-me" ] && pass "prose names go, the declared name and the ref stay" || fail "card datasets='$pkept', expected org/gone-ds,dataset:keep-me"
pdrop=$(jq -r '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model")|.properties[]?|select(.name=="bomlens:card:datasetNameDropped")|.value] | first // ""' "$WORK/prose-ds.json")
[ "$pdrop" = "approximately, only" ] && pass "the dropped names stay recorded on the model" || fail "datasetNameDropped='$pdrop'"
# The score the oversight produced must be gone too.
bash "$LIB/validate-sbom.sh" "$WORK/prose-ds.json" "$WORK/conf-prose" "prose-ds" >/dev/null 2>&1
pds=$(jq -r '.checks[] | select(.id=="g7-ds-name") | "\(.status)|\(.evidence|join(","))"' "$WORK/conf-prose_conformance.json")
case "$pds" in
    *approximately*) fail "g7-ds-name still credits a prose name: '$pds'" ;;
    *) pass "no prose name reaches the dataset-name evidence" ;;
esac

echo "== a card that names only unreachable datasets is not called open data =="
cat > "$WORK/hfstub/huggingface_hub.py" <<'STUB'
class _S:
    def __init__(self, rfilename, sha=None):
        self.rfilename = rfilename
        self.lfs = {"sha256": sha} if sha else None


class _Info:
    def __init__(self, **kw):
        self.__dict__.update(kw)


MODEL = _Info(
    siblings=[_S("model.safetensors", "a" * 64)], gated=False, private=False, tags=[],
    card_data={"datasets": ["org/gone-ds"], "license": "apache-2.0"},
)


class HfApi:
    def model_info(self, mid, files_metadata=False):
        return MODEL

    def dataset_info(self, did, files_metadata=False):
        raise RuntimeError("404 not found")
STUB
cp "$FIX/aibom-owasp-1_7.json" "$WORK/enrich-gone.json"
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/enrich-gone.json" google-bert/bert-base-uncased >/dev/null 2>&1
goneval=$(jq -r '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[]? | select(.name=="openness:training-data") | .value] | first' "$WORK/enrich-gone.json")
[ "$goneval" = "declared-unverified" ] && pass "named-but-unreachable datasets read as declared-unverified" || fail "openness:training-data='$goneval', expected declared-unverified"

echo "== enrich-aibom.sh records HuggingFace file-security scan results =="
# The tree API is stubbed like the datasets API above: the property shape it
# writes is the contract the assessment and the UI read. Scenarios cover safe,
# a dangerous pickle import, an unsafe file, and a still-queued scan.
cat > "$WORK/hfstub/huggingface_hub.py" <<'STUB'
import os


class _S:
    def __init__(self, rfilename, sha=None):
        self.rfilename = rfilename
        self.lfs = {"sha256": sha} if sha else None


class _Info:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _Sec:
    def __init__(self, status, safeties=None):
        self.status = status
        self.safe = status == "safe"
        self.av_scan = {"status": status}
        self.pickle_import_scan = (
            {"pickleImports": [{"safety": s} for s in safeties]} if safeties is not None else None
        )


class _F:
    def __init__(self, path, sec):
        self.path = path
        self.security = sec


MODEL = _Info(
    siblings=[_S("model.safetensors", "a" * 64), _S("pytorch_model.bin", "c" * 64)],
    gated=False, private=False, tags=[],
    card_data={"license": "apache-2.0"},
    security_repo_status={"scansDone": True, "filesWithIssues": []},
)


class HfApi:
    def model_info(self, mid, files_metadata=False, securityStatus=False):
        return MODEL

    def dataset_info(self, did, files_metadata=False):
        raise RuntimeError("404 not found")

    def list_repo_tree(self, mid, expand=False):
        calls = os.environ.get("HF_TREE_CALLS")
        if calls:
            with open(calls, "a") as fh:
                fh.write("x")
        scenario = os.environ.get("HF_SCAN_SCENARIO", "safe")
        if scenario == "safe":
            return [_F("model.safetensors", _Sec("safe")),
                    _F("pytorch_model.bin", _Sec("safe", ["innocuous"]))]
        if scenario == "dangerous":
            return [_F("model.safetensors", _Sec("safe")),
                    _F("pytorch_model.bin", _Sec("safe", ["innocuous", "dangerous"]))]
        if scenario == "unsafe":
            return [_F("evil.bin", _Sec("unsafe"))]
        return [_F("pytorch_model.bin", None)]
STUB
run_scan() {  # $1 scenario -> writes $WORK/scan.json
    cp "$FIX/aibom-owasp-1_7.json" "$WORK/scan.json"
    HF_SCAN_SCENARIO="$1" HF_TREE_CALLS="$WORK/tree-calls.txt" ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
        bash "$LIB/enrich-aibom.sh" "$WORK/scan.json" google-bert/bert-base-uncased >/dev/null 2>&1
}
mprop() { jq -r --arg n "$1" '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[]? | select(.name==$n) | .value] | first // ""' "$WORK/scan.json"; }
: > "$WORK/tree-calls.txt"
run_scan safe
[ "$(mprop bomlens:hf:scan:status)" = "safe" ] && pass "all-safe scan reads safe" || fail "scan status='$(mprop bomlens:hf:scan:status)', expected safe"
[ "$(mprop bomlens:weights:formats)" = "bin,safetensors" ] && pass "weight formats recorded from siblings" || fail "weights formats='$(mprop bomlens:weights:formats)'"
[ "$(mprop bomlens:weights:pickleFiles)" = "1" ] && pass "pickle-format weight count recorded" || fail "pickleFiles='$(mprop bomlens:weights:pickleFiles)'"
rs=$(mprop bomlens:hf:scan:repoStatus)
case "$rs" in *scansDone*) pass "repo-level rollup recorded verbatim (never judged)" ;; *) fail "repoStatus='$rs'" ;; esac
bash "$LIB/assess-ai-risk.sh" "$WORK/scan.json" >/dev/null 2>&1
[ "$(mprop bomlens:assessment:security)" = "ok" ] && pass "safe scan assesses the security axis ok" || fail "security axis='$(mprop bomlens:assessment:security)', expected ok"
# This fixture declares no training data, so the trainingData axis rides along;
# what this line checks is that the security axis is recorded beside the license.
[ "$(mprop bomlens:assessment:axes)" = "license,security,trainingData" ] && pass "axes record license,security" || fail "axes='$(mprop bomlens:assessment:axes)'"
run_scan dangerous
[ "$(mprop bomlens:hf:scan:status)" = "unsafe" ] && pass "a dangerous pickle import reads unsafe" || fail "scan status='$(mprop bomlens:hf:scan:status)', expected unsafe"
iss=$(mprop bomlens:hf:scan:issue)
case "$iss" in *"pytorch_model.bin: dangerous pickle import"*) pass "the flagged file and reason are named" ;; *) fail "issue='$iss'" ;; esac
bash "$LIB/assess-ai-risk.sh" "$WORK/scan.json" >/dev/null 2>&1
[ "$(mprop bomlens:assessment:security)" = "caution" ] && pass "unsafe scan assesses caution" || fail "security axis='$(mprop bomlens:assessment:security)', expected caution"
[ "$(mprop bomlens:assessment:overall)" = "caution" ] && pass "overall worst-of picks up the security caution" || fail "overall='$(mprop bomlens:assessment:overall)', expected caution"
run_scan queued
[ "$(mprop bomlens:hf:scan:status)" = "queued" ] && pass "an unscanned pickle weight reads queued" || fail "scan status='$(mprop bomlens:hf:scan:status)', expected queued"
bash "$LIB/assess-ai-risk.sh" "$WORK/scan.json" >/dev/null 2>&1
[ "$(mprop bomlens:assessment:security)" = "review" ] && pass "a pending scan assesses review, not safe" || fail "security axis='$(mprop bomlens:assessment:security)', expected review"
# Idempotency: enriching twice leaves one property set.
HF_SCAN_SCENARIO=safe HF_TREE_CALLS="$WORK/tree-calls.txt" ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/scan.json" google-bert/bert-base-uncased >/dev/null 2>&1
scnt=$(jq '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[]? | select(.name=="bomlens:hf:scan:status")] | length' "$WORK/scan.json")
[ "$scnt" = "1" ] && pass "re-enriching keeps one scan status (idempotent)" || fail "scan status properties=$scnt, expected 1"
# Gate: ENRICH_HF_SECURITY=false must not call the tree API nor stamp a status.
: > "$WORK/tree-calls.txt"
cp "$FIX/aibom-owasp-1_7.json" "$WORK/scan.json"
ENRICH_HF_SECURITY=false HF_TREE_CALLS="$WORK/tree-calls.txt" ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/scan.json" google-bert/bert-base-uncased >/dev/null 2>&1
[ ! -s "$WORK/tree-calls.txt" ] && pass "ENRICH_HF_SECURITY=false skips the tree lookup" || fail "the tree API was called despite the gate"
[ "$(mprop bomlens:hf:scan:status)" = "" ] && pass "no scan status is stamped when the lookup is off" || fail "scan status stamped despite the gate"
bash "$LIB/assess-ai-risk.sh" "$WORK/scan.json" >/dev/null 2>&1
[ "$(mprop bomlens:assessment:axes)" = "license,trainingData" ] && pass "the security axis is omitted, not guessed, when unavailable" || fail "axes='$(mprop bomlens:assessment:axes)'"

echo "== model card: limitations come from the card's own list, or not at all =="
# The generator harvests limitations with a regex over the whole README
# (limitation[s]?[:\s]+([^.]+)), taking whatever follows the word up to the first
# full stop. Measured on three real cards that produced: a heading fragment
# ("and Biases - **Factual reliability"), a sentence about what the model does
# WELL (from a "Performance and Limitations" section), and a paragraph of usage
# advice. All three were displayed to the reader as the model's stated
# limitations. The fixture carries the third.
mk_card_stub() {  # $1 = card file to serve, or "" for a repo with no card
    cat > "$WORK/hfstub/huggingface_hub.py" <<STUB
class _S:
    def __init__(self, rfilename, sha=None):
        self.rfilename = rfilename
        self.lfs = {"sha256": sha} if sha else None


class _Info:
    def __init__(self, **kw):
        self.__dict__.update(kw)


MODEL = _Info(siblings=[_S("model.safetensors", "a" * 64)], gated=False, private=False,
              tags=["fill-mask"], card_data={"license": "apache-2.0"})


class HfApi:
    def model_info(self, mid, files_metadata=False):
        return MODEL

    def dataset_info(self, did, files_metadata=False):
        raise RuntimeError("404 not found")


def hf_hub_download(repo_id, filename):
    card = "$1"
    if not card or filename != "README.md":
        raise RuntimeError("404 not found")
    return card
STUB
}
lims() { jq -r '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .modelCard.considerations.technicalLimitations // []] | .[0] | join("|")' "$1"; }

mk_card_stub "$FIX/model-card-limitations.md"
cp "$FIX/aibom-owasp-1_7.json" "$WORK/card.json"
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/card.json" google-bert/bert-base-uncased >/dev/null 2>&1
got=$(lims "$WORK/card.json")
case "$got" in
    "Factual reliability."*"Modality. Text-only"*"Bias."*)
        pass "a limitations section's bullets replace the harvested fragment" ;;
    *) fail "limitations from the card list" "$got" ;;
esac
case "$got" in
    *'**'*) fail "markdown emphasis is stripped from a limitation" "$got" ;;
    *) pass "markdown emphasis is stripped from a limitation" ;;
esac

# A heading that names a second subject ("Performance and Limitations") opens with
# prose about the model's strengths, and nothing in the text says where that stops.
# Nothing is claimed rather than the wrong thing: an empty field reads as "not
# documented", which is true.
mk_card_stub "$FIX/model-card-mixed-heading.md"
cp "$FIX/aibom-owasp-1_7.json" "$WORK/card.json"
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/card.json" google-bert/bert-base-uncased >/dev/null 2>&1
[ -z "$(lims "$WORK/card.json")" ] \
    && pass "a mixed-subject heading yields no limitations rather than its opening sentence" \
    || fail "mixed heading" "$(lims "$WORK/card.json")"

# No card to check against: only what is visibly not a statement is dropped.
mk_card_stub ""
cp "$FIX/aibom-owasp-1_7.json" "$WORK/card.json"
jq '(.components[] | select(.type=="machine-learning-model") | .modelCard.considerations.technicalLimitations) = ["and Biases - **Factual reliability"]' \
    "$WORK/card.json" > "$WORK/card2.json" && mv "$WORK/card2.json" "$WORK/card.json"
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/card.json" google-bert/bert-base-uncased >/dev/null 2>&1
[ -z "$(lims "$WORK/card.json")" ] \
    && pass "a fragment cut out of a heading is dropped when no card can be read" \
    || fail "fragment kept" "$(lims "$WORK/card.json")"

# "No description available" is the generator's placeholder. Carried through it
# becomes the model's summary on screen and a filled field in the conformance report.
desc=$(jq -r '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .description // ""] | .[0]' "$WORK/card.json")
[ -z "$desc" ] && pass "the placeholder description is not carried into the SBOM" || fail "description='$desc'"

echo "== a model that declares no training data is not assessed as fine =="
# The openness enrichment records an unstated training set as
# openness:training-data=undisclosed. Before this axis existed, a permissive
# model licence alone produced overall=ok, so a reader who looked only at the
# verdict was told a model was fine for a product while the terms of the data it
# learned from had never been stated. Cellpose is the case in point: BSD-3-Clause
# code and model, CC-BY-NC training data declared nowhere a tool can read.
cp "$FIX/aibom-owasp-1_7.json" "$WORK/td.json"
jq 'def state($v): if .type == "machine-learning-model" then
        .licenses = [{"license": {"id": "BSD-3-Clause"}}]
        | .properties = (((.properties // []) | map(select(.name != "openness:training-data")))
                         + [{"name": "openness:training-data", "value": $v}])
      else . end;
    .metadata.component |= state("undisclosed")
    | .components = ((.components // []) | map(state("undisclosed")))' \
   "$WORK/td.json" > "$WORK/td.tmp" && mv "$WORK/td.tmp" "$WORK/td.json"
tdprop() { jq -r --arg n "$1" '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[]? | select(.name==$n) | .value] | first // ""' "$WORK/td.json"; }

AI_USAGE_CONTEXT=product bash "$LIB/assess-ai-risk.sh" "$WORK/td.json" >/dev/null 2>&1
[ "$(tdprop bomlens:assessment:trainingData)" = "review" ] \
    && pass "undisclosed training data is assessed as review, not ok" \
    || fail "trainingData axis='$(tdprop bomlens:assessment:trainingData)', expected review"
[ "$(tdprop bomlens:assessment:overall)" = "review" ] \
    && pass "a permissive licence alone no longer makes the model ok for a product" \
    || fail "overall='$(tdprop bomlens:assessment:overall)', expected review"
case "$(tdprop bomlens:assessment:reasons)" in
    *"training data undisclosed"*) pass "the verdict says which fact was missing" ;;
    *) fail "reasons='$(tdprop bomlens:assessment:reasons)'" ;;
esac

# Internal use and outputs-only are the scenarios a training set's terms do not
# reach, so they are judged without the axis rather than warned at every run.
AI_USAGE_CONTEXT=internal bash "$LIB/assess-ai-risk.sh" "$WORK/td.json" >/dev/null 2>&1
[ "$(tdprop bomlens:assessment:overall)" = "ok" ] \
    && pass "internal use is judged without the training-data axis" \
    || fail "internal overall='$(tdprop bomlens:assessment:overall)', expected ok"

# A model that states its training set is judged on the datasets themselves, so
# the undisclosed axis must not fire on top of it.
jq 'def state($v): if .type == "machine-learning-model" then
        .properties = (((.properties // []) | map(select(.name != "openness:training-data")))
                       + [{"name": "openness:training-data", "value": $v}])
      else . end;
    .metadata.component |= state("open-data")
    | .components = ((.components // []) | map(state("open-data")))' \
   "$WORK/td.json" > "$WORK/td.tmp" && mv "$WORK/td.tmp" "$WORK/td.json"
AI_USAGE_CONTEXT=product bash "$LIB/assess-ai-risk.sh" "$WORK/td.json" >/dev/null 2>&1
[ "$(tdprop bomlens:assessment:trainingData)" = "" ] \
    && pass "a model that declares its training data gets no undisclosed axis" \
    || fail "trainingData axis='$(tdprop bomlens:assessment:trainingData)', expected none"

echo "== dataset tag signals and visibility feed the datasets axis =="
# A publisher tag like "pii" is a declared risk marker; a gated repository is
# an access restriction. Both must reach the dataset entry and roll up into
# the model, without a tagless dataset ever being called clean.
cat > "$WORK/hfstub/huggingface_hub.py" <<'STUB'
class _S:
    def __init__(self, rfilename, sha=None):
        self.rfilename = rfilename
        self.lfs = {"sha256": sha} if sha else None


class _Info:
    def __init__(self, **kw):
        self.__dict__.update(kw)


MODEL = _Info(
    siblings=[_S("model.safetensors", "a" * 64)], gated=False, private=False, tags=[],
    card_data={"datasets": ["org/pii-ds", "org/gated-ds"], "license": "apache-2.0"},
)
PII_DS = _Info(
    siblings=[_S("data.parquet", "b" * 64)], private=False, gated=False,
    sha="feedface12345678", tags=["pii", "language:en"],
    card_data={"license": "cc-by-4.0"},
)
GATED_DS = _Info(
    siblings=[], private=False, gated="manual", sha="0123456789abcdef",
    card_data={"license": "cc-by-4.0"},
)


class HfApi:
    def model_info(self, mid, files_metadata=False, securityStatus=False):
        return MODEL

    def dataset_info(self, did, files_metadata=False):
        return PII_DS if did == "org/pii-ds" else GATED_DS

    def list_repo_tree(self, mid, expand=False):
        return []
STUB
cp "$FIX/aibom-owasp-1_7.json" "$WORK/sig.json"
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/sig.json" google-bert/bert-base-uncased >/dev/null 2>&1
sigv=$(jq -r '[.components[] | select(.name=="org/pii-ds") | .properties[]? | select(.name=="bomlens:dataset:signal") | .value] | join(",")' "$WORK/sig.json")
[ "$sigv" = "pii" ] && pass "a pii tag is stamped as a dataset signal" || fail "signal='$sigv', expected pii"
tagf=$(jq -r '[.components[] | select(.name=="org/pii-ds") | .data[]?.contents.properties[]? | select(.name=="hf:tags") | .value] | first // ""' "$WORK/sig.json")
case "$tagf" in *pii*) pass "the raw tags ride along as an hf:tags facet" ;; *) fail "hf:tags facet='$tagf'" ;; esac
bash "$LIB/assess-ai-risk.sh" "$WORK/sig.json" >/dev/null 2>&1
piiv=$(jq -r '.components[] | select(.name=="org/pii-ds") | .properties[] | select(.name=="bomlens:assessment:signals") | .value' "$WORK/sig.json")
[ "$piiv" = "caution" ] && pass "the pii signal assesses the dataset caution" || fail "pii dataset signals axis='$piiv', expected caution"
gatv=$(jq -r '.components[] | select(.name=="org/gated-ds") | .properties[] | select(.name=="bomlens:assessment:signals") | .value' "$WORK/sig.json")
[ "$gatv" = "review" ] && pass "a gated dataset assesses review (access-restricted)" || fail "gated dataset signals axis='$gatv', expected review"
mdax=$(jq -r '([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[] | select(.name=="bomlens:assessment:datasets") | .value' "$WORK/sig.json")
[ "$mdax" = "caution" ] && pass "the model datasets axis takes the worst dataset verdict" || fail "model datasets axis='$mdax', expected caution"
mre=$(jq -r '([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[] | select(.name=="bomlens:assessment:reasons") | .value' "$WORK/sig.json")
case "$mre" in *"org/pii-ds"*) pass "the offending dataset is named in the model reasons" ;; *) fail "model reasons='$mre'" ;; esac

echo "== the datasets axis is scoped per model via dependencies[], not global =="
# Two models, each depending on a different dataset. A clean model must not
# inherit the worst dataset of a model it does not depend on (the global-
# aggregation bug). Reproduces the multi-model ANALYZE case the single-model
# fixtures miss.
jq -n '{bomFormat:"CycloneDX",specVersion:"1.7",metadata:{component:{name:"m",version:"1"}},
  components:[
    {type:"machine-learning-model","bom-ref":"A",name:"model-A",licenses:[{license:{id:"Apache-2.0"}}]},
    {type:"machine-learning-model","bom-ref":"B",name:"model-B",licenses:[{license:{id:"Apache-2.0"}}]},
    {type:"data","bom-ref":"cleanDS",name:"clean-ds",licenses:[{license:{id:"Apache-2.0"}}]},
    {type:"data","bom-ref":"piiDS",name:"pii-ds",properties:[{name:"bomlens:dataset:signal",value:"pii"}]}],
  dependencies:[{ref:"A",dependsOn:["cleanDS"]},{ref:"B",dependsOn:["piiDS"]}]}' > "$WORK/multi.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/multi.json" >/dev/null 2>&1
mA=$(jq -r '.components[]|select(.name=="model-A")|.properties[]|select(.name=="bomlens:assessment:overall")|.value' "$WORK/multi.json")
mB=$(jq -r '.components[]|select(.name=="model-B")|.properties[]|select(.name=="bomlens:assessment:overall")|.value' "$WORK/multi.json")
[ "$mA" = "ok" ] && pass "a clean model keeps its own verdict (not contaminated by another model's dataset)" || fail "model-A overall='$mA', expected ok"
[ "$mB" = "caution" ] && pass "the model depending on the pii dataset is caution" || fail "model-B overall='$mB', expected caution"
rA=$(jq -r '.components[]|select(.name=="model-A")|.properties[]|select(.name=="bomlens:assessment:reasons")|.value' "$WORK/multi.json")
case "$rA" in *pii-ds*) fail "model-A reasons name a dataset it does not depend on" "$rA" ;; *) pass "model-A reasons do not name the unrelated pii dataset" ;; esac
# A model that depends on no dataset gets no datasets axis (links are not guessed).
jq -n '{components:[{type:"machine-learning-model","bom-ref":"m",name:"solo",licenses:[{license:{id:"MIT"}}]},{type:"data","bom-ref":"d",name:"orphan-ds",properties:[{name:"bomlens:dataset:signal",value:"pii"}]}]}' > "$WORK/solo.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/solo.json" >/dev/null 2>&1
soloax=$(jq -r '.components[]|select(.name=="solo")|.properties[]|select(.name=="bomlens:assessment:axes")|.value' "$WORK/solo.json")
case "$soloax" in *datasets*) fail "a model with no dataset edge got a guessed datasets axis" "$soloax" ;; *) pass "no dataset edge -> no datasets axis (not guessed)" ;; esac

echo "== models nested inside other components are assessed =="
# A model one and two levels down (a received SBOM, a merge, a layer) is judged
# like a top-level one; a model listed both at the top level and nested is
# stamped and counted as two objects, as two top-level copies are; a malformed nested components value or entry does not stop the run.
jq -n '{bomFormat:"CycloneDX",specVersion:"1.7",metadata:{component:{name:"m",version:"1"}},
  components:[
    {type:"machine-learning-model","bom-ref":"top",name:"top-model",licenses:[{license:{id:"Apache-2.0"}}]},
    {type:"library","bom-ref":"layer",name:"layer",components:[
      {type:"machine-learning-model","bom-ref":"n1",name:"nested-one",licenses:[{license:{id:"Apache-2.0"}}]},
      {type:"library","bom-ref":"inner",name:"inner",components:[
        {type:"machine-learning-model","bom-ref":"n2",name:"nested-two",licenses:[{license:{id:"Apache-2.0"}}]}]},
      {type:"machine-learning-model","bom-ref":"top",name:"top-model",licenses:[{license:{id:"Apache-2.0"}}]},
      "junk", null, 7]},
    {type:"library",name:"bad-field",components:{type:"machine-learning-model",name:"ignored"}},
    {type:"library",name:"bad-string",components:"nope"}]}' > "$WORK/nest_bom.json"
nest_out=$(bash "$LIB/assess-ai-risk.sh" "$WORK/nest_bom.json" 2>&1); nest_rc=$?
[ "$nest_rc" -eq 0 ] && pass "nested and malformed components do not stop the assessment" || fail "assess exited $nest_rc on nested/malformed components" "$nest_out"
nprop() { jq -r --arg n "$1" '[.. | objects | select(.type=="machine-learning-model" and .name==$n)][0] | .properties[]? | select(.name=="bomlens:assessment:overall") | .value' "$WORK/nest_bom.json"; }
[ "$(nprop top-model)" = "ok" ] && pass "top-level model is still assessed" || fail "top-model overall='$(nprop top-model)'"
[ "$(nprop nested-one)" = "ok" ] && pass "a model nested one level deep is assessed" || fail "nested-one overall='$(nprop nested-one)', expected ok"
[ "$(nprop nested-two)" = "ok" ] && pass "a model nested two levels deep is assessed" || fail "nested-two overall='$(nprop nested-two)', expected ok"
dupn=$(jq '[.. | objects | select(.["bom-ref"]=="top") | .properties[]? | select(.name=="bomlens:assessment:overall")] | length' "$WORK/nest_bom.json")
[ "$dupn" = "2" ] && pass "the top-level and nested copies of a model are each stamped once" || fail "duplicate stamped entries=$dupn, expected 2"
[ "$(jq -c '.components[2].components' "$WORK/nest_bom.json")" = '{"type":"machine-learning-model","name":"ignored"}' ] \
    && pass "a components value that is not an array is left as it was" || fail "malformed components value was changed"
case "$nest_out" in *"(ok=4)"*) pass "the log counts every model object, the duplicate included" ;; *) fail "stamp counts are not ok=4" "$nest_out" ;; esac
printf '{"project":"n","result":"pass","checks":[{"id":"g7-x","label":"x","cluster":"models","source":"auto","status":"pass"}]}' > "$WORK/nest_conformance.json"
REPORT_LANG=en bash "$LIB/generate-ai-profile.sh" "$WORK/nest" n >/dev/null 2>&1
nm=$(jq -r '[.riskAssessment.models[].name] | sort | join(",")' "$WORK/nest_ai-profile.json")
[ "$nm" = "nested-one,nested-two,top-model" ] && pass "the AI profile lists every model, nested ones included, once by bom-ref" || fail "profile models='$nm'"

echo "== nested datasets, odd values and the document root =="
ov() { jq -r --arg n "$2" '[.. | objects | select(.name==$n and .type=="machine-learning-model")][0] | .properties[]? | select(.name=="bomlens:assessment:overall") | .value' "$1"; }
# Finding: a nested data copy with the same bom-ref as a top-level one must not
# change the link of the top-level model; the earlier (top-level) entry wins.
jq -n '{bomFormat:"CycloneDX",specVersion:"1.7",metadata:{component:{name:"a",version:"1"}},
  components:[
    {type:"machine-learning-model","bom-ref":"m",name:"m",licenses:[{license:{id:"Apache-2.0"}}]},
    {type:"data","bom-ref":"d",name:"d",licenses:[{license:{id:"MIT"}}],properties:[{name:"bomlens:dataset:collectedBy",value:"hf"}]},
    {type:"library",name:"L",components:[
      {type:"data","bom-ref":"d",name:"d",licenses:[{license:{id:"CC-BY-NC-4.0"}}],properties:[{name:"bomlens:dataset:collectedBy",value:"hf"}]}]}],
  dependencies:[{ref:"m",dependsOn:["d"]}]}' > "$WORK/nds.json"
nds_out=$(bash "$LIB/assess-ai-risk.sh" "$WORK/nds.json" 2>&1)
[ "$(ov "$WORK/nds.json" m)" = "ok" ] && pass "a nested dataset copy does not override the top-level dataset the model links to" || fail "m overall='$(ov "$WORK/nds.json" m)', expected ok"
case "$nds_out" in *"(caution=1 ok=2)"*) pass "the model and both dataset copies are stamped, each by its own fields" ;; *) fail "nested dataset counts" "$nds_out" ;; esac
# A nested dataset is stamped too (by its own fields).
nd=$(jq -r '.components[2].components[0].properties[] | select(.name=="bomlens:assessment:overall") | .value' "$WORK/nds.json")
[ "$nd" = "caution" ] && pass "a nested collected dataset is stamped by its own license" || fail "nested dataset not assessed (overall='$nd')"

# Models and datasets under metadata.component, linked through dependencies[].
jq -n '{bomFormat:"CycloneDX",specVersion:"1.7",
  metadata:{component:{type:"application","bom-ref":"app",name:"app",version:"1",components:[
    {type:"machine-learning-model","bom-ref":"m",name:"m",licenses:[{license:{id:"Apache-2.0"}}]},
    {type:"data","bom-ref":"d",name:"d",licenses:[{license:{id:"CC-BY-NC-4.0"}}],properties:[{name:"bomlens:dataset:collectedBy",value:"hf"}]}]}},
  components:[],
  dependencies:[{ref:"m",dependsOn:["d"]}]}' > "$WORK/mroot.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/mroot.json" >/dev/null 2>&1
mrax=$(jq -r '.metadata.component.components[0].properties[] | select(.name=="bomlens:assessment:axes") | .value' "$WORK/mroot.json")
case "$mrax" in *datasets*) pass "a model under metadata.component gets its datasets axis from a dataset beside it" ;; *) fail "metadata.component nested model axes='$mrax'" ;; esac
[ "$(jq -r '.metadata.component.components[0].properties[] | select(.name=="bomlens:assessment:overall") | .value' "$WORK/mroot.json")" = "caution" ] \
    && pass "that dataset's non-commercial license makes the model caution" || fail "metadata.component nested model verdict wrong"

# Same name, no version: different models are each counted (no name-based merge),
# and a top-level library with the model's name or bom-ref hides nothing.
jq -n '{bomFormat:"CycloneDX",specVersion:"1.7",metadata:{component:{name:"a",version:"1"}},
  components:[
    {type:"library","bom-ref":"x",name:"twin"},
    {type:"machine-learning-model","bom-ref":"x",name:"twin",licenses:[{license:{id:"Apache-2.0"}}]},
    {type:"library",name:"L",components:[
      {type:"machine-learning-model",name:"twin",licenses:[{license:{id:"Apache-2.0"}}]},
      {type:"machine-learning-model",name:"twin",licenses:[{license:{id:"llama3"}}]}]}]}' > "$WORK/twin.json"
twin_out=$(bash "$LIB/assess-ai-risk.sh" "$WORK/twin.json" 2>&1)
tn=$(jq '[.. | objects | select(.type=="machine-learning-model") | .properties[]? | select(.name=="bomlens:assessment:overall")] | length' "$WORK/twin.json")
[ "$tn" = "3" ] && pass "same-name models with no version are each assessed" || fail "twin models stamped=$tn, expected 3" "$twin_out"
case "$twin_out" in *"(conditional=1 ok=2)"*) pass "the log counts all three twin models" ;; *) fail "twin counts" "$twin_out" ;; esac

# Non-string name/version together with nesting must not turn into "no models".
jq -n '{bomFormat:"CycloneDX",specVersion:"1.7",metadata:{component:{name:"a",version:"1"}},
  components:[
    {type:"machine-learning-model","bom-ref":"t",name:"top",licenses:[{license:{id:"Apache-2.0"}}]},
    {type:"library",name:"a",version:1},
    {type:"library",name:7,"bom-ref":9,components:[{type:"library",name:"c"},{type:"machine-learning-model",name:"odd",version:2,licenses:[{license:{id:"Apache-2.0"}}]}]}]}' > "$WORK/odd_bom.json"
odd_out=$(bash "$LIB/assess-ai-risk.sh" "$WORK/odd_bom.json" 2>&1)
case "$odd_out" in *skipping*) fail "odd name/version values made the assessment skip" "$odd_out" ;; *"(ok=2)"*) pass "non-string name/version values do not hide models (ok=2)" ;; *) fail "odd values counts" "$odd_out" ;; esac
printf '{"project":"o","result":"pass","checks":[{"id":"g7-x","label":"x","cluster":"models","source":"auto","status":"pass"}]}' > "$WORK/odd_conformance.json"
REPORT_LANG=en bash "$LIB/generate-ai-profile.sh" "$WORK/odd" o >/dev/null 2>&1
[ "$(jq -r '.riskAssessment.counts.ok' "$WORK/odd_ai-profile.json")" = "2" ] && pass "the profile counts both models under odd values" || fail "profile counts with odd values wrong"

# The risk report rollup counts the same models as the profile.
rm -f "$WORK/nest_ai-profile.json"
printf '{"project":"n","result":"pass","checks":[{"id":"g7-x","label":"x","cluster":"models","source":"auto","status":"pass"}]}' > "$WORK/nest_conformance.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/nest_bom.json" >/dev/null 2>&1
REPORT_LANG=en bash "$LIB/generate-ai-profile.sh" "$WORK/nest" n >/dev/null 2>&1
profile_ok=$(jq -r '.riskAssessment.counts.ok' "$WORK/nest_ai-profile.json")
REPORT_LANG=en bash "$LIB/generate-risk-report.sh" "$WORK/nest" n >/dev/null 2>&1
report_row=$(grep -m1 -E '^\| [0-9]+ \| [0-9]+ \| [0-9]+ \| [0-9]+ \|$' "$WORK/nest_risk-report.md" 2>/dev/null)
[ "$report_row" = "| $profile_ok | 0 | 0 | 0 |" ] && [ "$profile_ok" = "3" ] \
    && pass "the risk report rollup and the AI profile both count 3 models (the copy under the same bom-ref once)" || fail "report row='$report_row', profile ok=$profile_ok"
# A nested model that repeats a listed bom-ref with another verdict: the listed
# one's verdict counts, in the profile and the risk report, as in the web UI.
cat > "$WORK/aimd_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","metadata":{"component":{"name":"app","version":"9","type":"application"}},
 "components":[
   {"bom-ref":"m","name":"top-m","version":"1","type":"machine-learning-model","properties":[{"name":"bomlens:assessment:overall","value":"ok"}]},
   {"bom-ref":"p","name":"pkg","version":"1","type":"library"},
   {"name":"holder","version":"1","type":"library","components":[
     {"bom-ref":"m","name":"nested-m","version":"1","type":"machine-learning-model","properties":[{"name":"bomlens:assessment:overall","value":"review"}]},
     {"bom-ref":"p","name":"pkg","version":"1","type":"library"}]}]}
JSON
printf '{"project":"a","result":"pass","checks":[{"id":"g7-x","label":"x","cluster":"models","source":"auto","status":"pass"}]}' > "$WORK/aimd_conformance.json"
REPORT_LANG=en bash "$LIB/generate-ai-profile.sh" "$WORK/aimd" a >/dev/null 2>&1
REPORT_LANG=en bash "$LIB/generate-risk-report.sh" "$WORK/aimd" a >/dev/null 2>&1
aimd_counts=$(jq -c '.riskAssessment.counts | [.ok, .review]' "$WORK/aimd_ai-profile.json" 2>/dev/null)
aimd_row=$(grep -m1 -E '^\| [0-9]+ \| [0-9]+ \| [0-9]+ \| [0-9]+ \|$' "$WORK/aimd_risk-report.md" 2>/dev/null)
[ "$aimd_counts" = "[1,0]" ] && [ "$aimd_row" = "| 1 | 0 | 0 | 0 |" ] \
    && pass "a model repeated under one bom-ref counts once with the listed verdict (profile and risk report)" \
    || fail "repeated model counts" "profile=$aimd_counts report='$aimd_row'"

# An AI usage root is not counted, so the top-level copy under its bom-ref
# is; a model root's nested copy of a bom-ref wins over a top-level one, but a
# file it holds does not (as the web UI lists them).
for rr in au rx rf; do
    case $rr in
        au) jq -n '{bomFormat:"CycloneDX",
              metadata:{component:{"bom-ref":"U",name:"gpt",type:"machine-learning-model",properties:[{name:"bomlens:ai:usage",value:"model"}]}},
              components:[{"bom-ref":"U",name:"gpt",version:"1",type:"machine-learning-model",properties:[{name:"bomlens:assessment:overall",value:"ok"}]},
                          {"bom-ref":"x",name:"x",version:"1",type:"library"}]}' > "$WORK/rr${rr}_bom.json"
            want='[1,0]'; want_row='| 1 | 0 | 0 | 0 |' ;;
        rx) jq -n '{bomFormat:"CycloneDX",
              metadata:{component:{"bom-ref":"R",name:"root-m",version:"1",type:"machine-learning-model",components:[
                {"bom-ref":"X",name:"x-in-root",version:"1",type:"machine-learning-model",properties:[{name:"bomlens:assessment:overall",value:"review"}]}]}},
              components:[{"bom-ref":"X",name:"x-top",version:"1",type:"machine-learning-model",properties:[{name:"bomlens:assessment:overall",value:"ok"}]}]}' > "$WORK/rr${rr}_bom.json"
            want='[0,1]'; want_row='| 0 | 0 | 0 | 1 |' ;;
        # A file the root holds is not listed on its own, so it does not hide
        # a top-level model under its bom-ref.
        rf) jq -n '{bomFormat:"CycloneDX",
              metadata:{component:{"bom-ref":"R",name:"root-m",version:"1",type:"machine-learning-model",components:[
                {"bom-ref":"X",name:"weights.bin",type:"file"}]}},
              components:[{"bom-ref":"X",name:"x-top",version:"1",type:"machine-learning-model",properties:[{name:"bomlens:assessment:overall",value:"ok"}]}]}' > "$WORK/rr${rr}_bom.json"
            want='[1,0]'; want_row='| 1 | 0 | 0 | 0 |' ;;
    esac
    printf '{"project":"r","result":"pass","checks":[{"id":"g7-x","label":"x","cluster":"models","source":"auto","status":"pass"}]}' > "$WORK/rr${rr}_conformance.json"
    REPORT_LANG=en bash "$LIB/generate-ai-profile.sh" "$WORK/rr$rr" r >/dev/null 2>&1
    REPORT_LANG=en bash "$LIB/generate-risk-report.sh" "$WORK/rr$rr" r >/dev/null 2>&1
    rr_counts=$(jq -c '.riskAssessment.counts | [.ok, .review]' "$WORK/rr${rr}_ai-profile.json" 2>/dev/null)
    rr_row=$(grep -m1 -E '^\| [0-9]+ \| [0-9]+ \| [0-9]+ \| [0-9]+ \|$' "$WORK/rr${rr}_risk-report.md" 2>/dev/null)
    [ "$rr_counts" = "$want" ] && [ "$rr_row" = "$want_row" ] \
        && pass "document root ($rr): the profile and the risk report count the copy the web UI lists" \
        || fail "document root ($rr) counts" "profile=$rr_counts report='$rr_row'"
done

echo "== malformed model and dataset objects, top-level and nested =="
# Each shape sits next to a valid Apache-2.0 model, once at the top level and
# once under a library. The run must finish, count what it can judge, keep the
# malformed values as they were, and leave the profile and the report intact.
shape_i=0
while IFS='|' read -r shape want want_nested; do
    shape_i=$((shape_i + 1))
    for where in top nested; do
        want_here="$want"; [ "$where" = nested ] && [ -n "$want_nested" ] && want_here="$want_nested"
        f="$WORK/shape${shape_i}${where}_bom.json"
        jq -n --argjson b "$shape" --arg w "$where" '{bomFormat:"CycloneDX",specVersion:"1.7",components:(
          [{type:"machine-learning-model","bom-ref":"ok1",name:"ok1",licenses:[{license:{id:"Apache-2.0"}}]}]
          + (if $w == "top" then [$b] else [{type:"library",name:"L",components:[$b]}] end))}' > "$f"
        out=$(bash "$LIB/assess-ai-risk.sh" "$f" 2>&1); rc=$?
        case "$out" in *"($want_here)"*) ok=1 ;; *) ok=0 ;; esac
        if [ "$rc" -eq 0 ] && [ "$ok" = 1 ]; then pass "shape $shape_i ($where) assessed ($want_here)"; else fail "shape $shape_i ($where): rc=$rc, expected ($want_here)" "$out"; fi
        # The malformed value itself is not rewritten.
        keep=$(jq -c --argjson b "$shape" '[.. | objects | select(.type == $b.type and (.["bom-ref"] // "") != "ok1")][0] as $o
            | (($b | has("licenses") | not) or $o.licenses == $b.licenses)
              and (($b | has("properties") | not) or $o.properties == $b.properties
                   or (($b.properties | type) == "array" and ($b.properties | all(. as $e | ($o.properties | index([$e])) != null))))' "$f")
        [ "$keep" = "true" ] && pass "shape $shape_i ($where) keeps its own values" || fail "shape $shape_i ($where) values were rewritten"
    done
done <<'SHAPES'
{"type":"machine-learning-model","properties":["junk"]}|ok=1 review=1
{"type":"data","properties":"str"}|ok=1
{"type":"data","properties":[1]}|ok=1 review=1|ok=1
{"type":"machine-learning-model","properties":"str"}|ok=1
{"type":"machine-learning-model","licenses":"str"}|ok=1 review=1
{"type":"data","licenses":[1],"properties":[{"name":"bomlens:dataset:collectedBy","value":"x"}]}|ok=1 review=1
{"type":"machine-learning-model","licenses":[{"license":"x"}]}|ok=1 review=1
SHAPES
# The gate itself must not turn a malformed nested object into "no models".
for sh in '{"type":"machine-learning-model","properties":["junk"]}' '{"type":"data","properties":[1]}'; do
    jq -n --argjson b "$sh" '{components:[{type:"library",name:"L",components:[$b]}]}' > "$WORK/gate_bom.json"
    gout=$(bash "$LIB/assess-ai-risk.sh" "$WORK/gate_bom.json" 2>&1)
    case "$gout" in *WARN*) fail "the gate read a malformed object as an error" "$gout" ;; *) pass "the gate does not warn on a malformed nested object" ;; esac
done
# The profile and the report still count the valid model beside a malformed one.
for where in top nested; do
    pf="$WORK/shape1${where}"
    printf '{"project":"s","result":"pass","checks":[{"id":"g7-x","label":"x","cluster":"models","source":"auto","status":"pass"}]}' > "${pf}_conformance.json"
    REPORT_LANG=en bash "$LIB/generate-ai-profile.sh" "$pf" s >/dev/null 2>&1
    REPORT_LANG=en bash "$LIB/generate-risk-report.sh" "$pf" s >/dev/null 2>&1
    pn=$(jq -r '.riskAssessment.models | length' "${pf}_ai-profile.json")
    rr=$(grep -m1 -E '^\| [0-9]+ \| [0-9]+ \| [0-9]+ \| [0-9]+ \|$' "${pf}_risk-report.md" 2>/dev/null)
    [ "$pn" = "2" ] && [ "$rr" = "| 1 | 0 | 0 | 1 |" ] \
        && pass "profile and report keep both models next to a malformed one ($where)" || fail "profile models=$pn, report row='$rr' ($where)"
done

# A nested dataset is stamped by its own license, not by the entry that owns its key.
jq -n '{bomFormat:"CycloneDX",specVersion:"1.7",components:[
    {type:"machine-learning-model","bom-ref":"m",name:"m",licenses:[{license:{id:"Apache-2.0"}}]},
    {type:"data","bom-ref":"d",name:"d",licenses:[{license:{id:"MIT"}}],properties:[{name:"bomlens:dataset:collectedBy",value:"hf"}]},
    {type:"library",name:"L",components:[
      {type:"data","bom-ref":"d",name:"d",licenses:[{license:{id:"CC-BY-NC-4.0"}}],properties:[{name:"bomlens:dataset:collectedBy",value:"hf"}]}]}],
  dependencies:[{ref:"m",dependsOn:["d"]}]}' > "$WORK/own.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/own.json" >/dev/null 2>&1
top_d=$(jq -r '.components[1].properties[] | select(.name=="bomlens:assessment:overall") | .value' "$WORK/own.json")
nest_d=$(jq -r '.components[2].components[0].properties[] | select(.name=="bomlens:assessment:overall") | .value' "$WORK/own.json")
[ "$top_d" = "ok" ] && [ "$nest_d" != "ok" ] && [ -n "$nest_d" ] \
    && pass "the nested copy is stamped by its own license ($nest_d), the top-level dataset stays ok" || fail "dataset stamps: top='$top_d' nested='$nest_d'"
[ "$(ov "$WORK/own.json" m)" = "ok" ] && pass "the model still links to the top-level dataset" || fail "m overall changed by a nested copy"

echo "== skipped components, uncollected nested datasets, stale verdict values =="
# A properties value that is not a list: left as received, one WARN with the count.
jq -n '{components:[{type:"machine-learning-model",name:"ok1",licenses:[{license:{id:"Apache-2.0"}}]},
  {type:"machine-learning-model",name:"bad1",properties:"str"},
  {type:"library",name:"L",components:[{type:"data",name:"bad2",properties:5,"bom-ref":"x"}]}]}' > "$WORK/skipw.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/skipw.json" 2> "$WORK/skipw.err" >/dev/null
[ "$(grep -c 'WARN' "$WORK/skipw.err")" = "1" ] && grep -q ' 1 model or dataset' "$WORK/skipw.err" \
    && pass "one WARN names how many components were left unassessed (1; a nested dataset with a non-list properties is not counted)" || fail "skip warning wrong" "$(cat "$WORK/skipw.err")"
[ "$(jq -c '.components[1].properties' "$WORK/skipw.json")" = '"str"' ] && pass "the malformed properties value is left as received" || fail "malformed properties rewritten"
# An uncollected nested dataset is never assessed, so a malformed value on it is not a skip;
# a collected one with a list-typed properties is judged, a top-level uncollected one is judged.
jq -n '{components:[{type:"machine-learning-model",name:"ok1",licenses:[{license:{id:"Apache-2.0"}}]},
  {type:"library",name:"L",components:[{type:"data",name:"n",properties:"str"}]}]}' > "$WORK/skipn.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/skipn.json" 2> "$WORK/skipn.err" >/dev/null
[ ! -s "$WORK/skipn.err" ] && pass "no WARN for a malformed nested dataset that is never assessed" || fail "false skip warning" "$(cat "$WORK/skipn.err")"
jq -n '{components:[{type:"machine-learning-model",name:"ok1",licenses:[{license:{id:"Apache-2.0"}}]},{type:"data",name:"top",properties:"str"}]}' > "$WORK/skipt.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/skipt.json" 2> "$WORK/skipt.err" >/dev/null
grep -q ' 1 model or dataset' "$WORK/skipt.err" && pass "a malformed top-level dataset is still counted as skipped" || fail "top-level skip not warned" "$(cat "$WORK/skipt.err")"
bash "$LIB/assess-ai-risk.sh" "$WORK/nest_bom.json" 2> "$WORK/noskip.err" >/dev/null
[ ! -s "$WORK/noskip.err" ] && pass "no WARN when nothing is skipped" || fail "unexpected stderr" "$(cat "$WORK/noskip.err")"

# A nested dataset no collector stamped is neither stamped nor counted; a
# top-level one is judged as before.
jq -n '{components:[
  {type:"machine-learning-model","bom-ref":"m",name:"m",licenses:[{license:{id:"Apache-2.0"}}]},
  {type:"data","bom-ref":"top-ds",name:"top-ds",licenses:[{license:{id:"CC-BY-NC-4.0"}}]},
  {type:"library",name:"L",components:[
    {type:"data","bom-ref":"d",name:"d",licenses:[{license:{id:"CC-BY-NC-4.0"}}]}]}]}' > "$WORK/unc.json"
unc_out=$(bash "$LIB/assess-ai-risk.sh" "$WORK/unc.json" 2>&1)
case "$unc_out" in *"(caution=1 ok=1)"*) pass "only the model and the top-level dataset are counted" ;; *) fail "uncollected nested dataset counts" "$unc_out" ;; esac
[ "$(jq '.components[2].components[0] | has("properties")' "$WORK/unc.json")" = "false" ] && pass "the uncollected nested dataset is not stamped" || fail "uncollected nested dataset was stamped"

# A verdict property that is not a verdict is not counted or listed.
jq -n '{components:[
  {type:"machine-learning-model",name:"ok1",licenses:[{license:{id:"Apache-2.0"}}]},
  {type:"machine-learning-model",name:"usage",properties:[{name:"bomlens:ai:usage",value:"x"},{name:"bomlens:assessment:overall",value:7}]}]}' > "$WORK/stale_bom.json"
stale_out=$(bash "$LIB/assess-ai-risk.sh" "$WORK/stale_bom.json" 2>&1)
case "$stale_out" in *"7="*) fail "a non-verdict value was counted" "$stale_out" ;; *"(ok=1)"*) pass "a non-verdict overall value is not counted" ;; *) fail "stale counts" "$stale_out" ;; esac
printf '{"project":"s","result":"pass","checks":[{"id":"g7-x","label":"x","cluster":"models","source":"auto","status":"pass"}]}' > "$WORK/stale_conformance.json"
REPORT_LANG=en bash "$LIB/generate-ai-profile.sh" "$WORK/stale" s >/dev/null 2>&1
[ "$(jq -r '[.riskAssessment.models[].overall] | join(",")' "$WORK/stale_ai-profile.json")" = "ok" ] && pass "the profile lists only recognised verdicts" || fail "profile lists a non-verdict value"
REPORT_LANG=en bash "$LIB/generate-risk-report.sh" "$WORK/stale" s >/dev/null 2>&1
grep -qE '^\| 1 \| 0 \| 0 \| 0 \|$' "$WORK/stale_risk-report.md" && pass "the report counts one assessed model" || fail "report rollup counts a non-verdict value"

echo "== the AI profile does not let a license string inject markdown =="
# The per-model reason bullet embeds a component-supplied license string from
# an untrusted SBOM. Newlines + markdown in a license name must be flattened,
# not rendered as real headings/list-items/links in the report.
jq -n '{bomFormat:"CycloneDX",specVersion:"1.7",metadata:{component:{name:"m",version:"1"}},components:[{type:"machine-learning-model","bom-ref":"m",name:"acme",licenses:[{license:{name:"Evil\n## INJECTED HEADING\n- fake item\n[phish](http://evil)"}}]}]}' > "$WORK/inj_bom.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/inj_bom.json" >/dev/null 2>&1
printf '{"project":"d","result":"pass","checks":[{"id":"g7-x","label":"x","cluster":"models","source":"auto","status":"pass"}]}' > "$WORK/inj_conformance.json"
REPORT_LANG=en bash "$LIB/generate-ai-profile.sh" "$WORK/inj" d >/dev/null 2>&1
if grep -qE '^(## INJECTED HEADING|- fake item)$' "$WORK/inj_ai-profile.md"; then
    fail "a license name injected real markdown structure into the profile"
else
    pass "the license string is flattened; no markdown injection"
fi

echo "== a custom license (other) is read and its restrictive wording quoted =="
cat > "$WORK/hfstub/huggingface_hub.py" <<'STUB'
import os
import tempfile


class _S:
    def __init__(self, rfilename, sha=None):
        self.rfilename = rfilename
        self.lfs = {"sha256": sha} if sha else None


class _Info:
    def __init__(self, **kw):
        self.__dict__.update(kw)


MODEL = _Info(
    siblings=[_S("model.safetensors", "a" * 64), _S("LICENSE")],
    gated=False, private=False, tags=[],
    card_data={"license": "other", "license_name": "acme-community",
               "license_link": "LICENSE"},
)


class HfApi:
    def model_info(self, mid, files_metadata=False, securityStatus=False):
        return MODEL

    def dataset_info(self, did, files_metadata=False):
        raise RuntimeError("404 not found")

    def list_repo_tree(self, mid, expand=False):
        return []


def hf_hub_download(repo_id, filename, **kw):
    p = os.path.join(tempfile.gettempdir(), "hfstub-license.txt")
    with open(p, "w") as fh:
        fh.write(os.environ.get("HF_LICENSE_TEXT", ""))
    return p
STUB
cp "$FIX/aibom-owasp-1_7.json" "$WORK/cus.json"
HF_LICENSE_TEXT="This model is provided for research purposes only. You may not use it for any commercial deployment." \
    ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/cus.json" acme/custom-model >/dev/null 2>&1
cprop() { jq -r --arg n "$1" '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[]? | select(.name==$n) | .value] | first // ""' "$WORK/cus.json"; }
[ "$(cprop bomlens:license:customScan)" = "matched" ] && pass "restrictive wording in the LICENSE file is detected" || fail "customScan='$(cprop bomlens:license:customScan)'"
[ "$(cprop bomlens:license:customScan:verdict)" = "caution" ] && pass "a clear prohibition maps to caution" || fail "customScan verdict='$(cprop bomlens:license:customScan:verdict)'"
cq=$(cprop bomlens:license:customScan:quote)
case "$cq" in *"research purposes only"*) pass "the verdict quotes the wording it is based on" ;; *) fail "quote='$cq'" ;; esac
[ "$(cprop bomlens:license:customName)" = "acme-community" ] && pass "the declared license_name is recorded" || fail "customName='$(cprop bomlens:license:customName)'"
# The generator has no id to copy for a card that says "other", so it guesses one
# from the LICENSE text by substring: the fixture arrives carrying Apache-2.0.
# What the SBOM presents as the licence has to be the declaration, not the guess.
clic() { jq -r --arg k "$1" '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .licenses[]?.license[$k]] | first // ""' "$WORK/cus.json"; }
[ "$(clic name)" = "acme-community" ] && pass "the declared terms replace the generated license id" || fail "license name='$(clic name)', expected acme-community"
[ -z "$(clic id)" ] && pass "no guessed SPDX id survives on a custom-license model" || fail "license id='$(clic id)', expected none"
[ "$(clic url)" = "https://huggingface.co/acme/custom-model/blob/main/LICENSE" ] && pass "license_link is resolved to the repository file" || fail "license url='$(clic url)'"
[ "$(cprop bomlens:license:replacedGuess)" = "Apache-2.0" ] && pass "the replaced guess stays recorded as a property" || fail "replacedGuess='$(cprop bomlens:license:replacedGuess)'"
bash "$LIB/assess-ai-risk.sh" "$WORK/cus.json" >/dev/null 2>&1
[ "$(cprop bomlens:assessment:license)" = "caution" ] && pass "the license axis picks up the custom-scan caution" || fail "license axis='$(cprop bomlens:assessment:license)'"
# A text with no matched pattern must still read review, never clean.
cp "$FIX/aibom-owasp-1_7.json" "$WORK/cus.json"
HF_LICENSE_TEXT="Enjoy this model however you like." ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/cus.json" acme/custom-model >/dev/null 2>&1
[ "$(cprop bomlens:license:customScan)" = "no-known-restriction" ] && pass "an unmatched text is recorded as no-known-restriction" || fail "customScan='$(cprop bomlens:license:customScan)'"
bash "$LIB/assess-ai-risk.sh" "$WORK/cus.json" >/dev/null 2>&1
cre=$(cprop bomlens:assessment:reasons)
case "$cre" in *"human review still required"*) pass "a pattern miss still demands human review" ;; *) fail "reasons='$cre'" ;; esac

echo "== a mislabeled fine-tune inherits its base model terms =="
cat > "$WORK/hfstub/huggingface_hub.py" <<'STUB'
class _S:
    def __init__(self, rfilename, sha=None):
        self.rfilename = rfilename
        self.lfs = {"sha256": sha} if sha else None


class _Info:
    def __init__(self, **kw):
        self.__dict__.update(kw)


MODEL = _Info(
    siblings=[_S("model.safetensors", "a" * 64)], gated=False, private=False, tags=[],
    card_data={"license": "apache-2.0", "base_model": "org/base-llama"},
)
BASE = _Info(
    siblings=[], gated=False, private=False, tags=[],
    card_data={"license": "llama3", "base_model": None},
)


class HfApi:
    def model_info(self, mid, files_metadata=False, securityStatus=False):
        return BASE if mid == "org/base-llama" else MODEL

    def dataset_info(self, did, files_metadata=False):
        raise RuntimeError("404 not found")

    def list_repo_tree(self, mid, expand=False):
        return []
STUB
cp "$FIX/aibom-owasp-1_7.json" "$WORK/lin.json"
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/lin.json" acme/llama-finetune >/dev/null 2>&1
lprop() { jq -r --arg n "$1" '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[]? | select(.name==$n) | .value] | first // ""' "$WORK/lin.json"; }
[ "$(lprop bomlens:lineage:chain)" = "org/base-llama:llama3" ] && pass "the base-model chain is recorded" || fail "chain='$(lprop bomlens:lineage:chain)'"
[ "$(lprop bomlens:lineage:conflict)" = "true" ] && pass "an undeclared inheritable ancestor license is flagged" || fail "conflict='$(lprop bomlens:lineage:conflict)'"
bash "$LIB/assess-ai-risk.sh" "$WORK/lin.json" >/dev/null 2>&1
[ "$(lprop bomlens:assessment:license)" = "caution" ] && pass "the lineage conflict assesses caution" || fail "license axis='$(lprop bomlens:assessment:license)'"
lre=$(lprop bomlens:assessment:reasons)
case "$lre" in *"org/base-llama (llama3)"*) pass "the conflicting ancestor is named in the reasons" ;; *) fail "reasons='$lre'" ;; esac
# The aligned case: a fine-tune that declares the same family license is no conflict.
python3 - "$WORK/hfstub/huggingface_hub.py" <<'PYEDIT'
import sys
p = sys.argv[1]
s = open(p).read().replace('"license": "apache-2.0"', '"license": "llama3"')
open(p, "w").write(s)
PYEDIT
cp "$FIX/aibom-owasp-1_7.json" "$WORK/lin.json"
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/lin.json" acme/llama-finetune >/dev/null 2>&1
[ "$(lprop bomlens:lineage:conflict)" = "" ] && pass "a correctly declared family license raises no conflict" || fail "conflict='$(lprop bomlens:lineage:conflict)' on the aligned case"

echo "== enrichment keeps the repository facts a later step needs =="
# Weight file names next to their digests, the gate kind, the revision time,
# how the model relates to its base, a merge's other parents, the distributed
# weights scope when the hub's signals agree, and a pedigree built from the
# chain. The base model's current head revision is read by the walk and must
# not be written anywhere: it is not the revision this model was trained from.
mk_fact_stub() {  # $1 = tags (python list), $2 = files (python list of (name, sha)), $3 = library
    cat > "$WORK/hfstub/huggingface_hub.py" <<STUB
import datetime


class _S:
    def __init__(self, rfilename, sha=None):
        self.rfilename = rfilename
        self.lfs = {"sha256": sha} if sha else None


class _Info:
    def __init__(self, **kw):
        self.__dict__.update(kw)


MODEL = _Info(
    siblings=[_S(n, s) for n, s in $2], gated="manual", private=False, tags=$1,
    last_modified=datetime.datetime(2025, 4, 15, 9, 30, tzinfo=datetime.timezone.utc),
    card_data={"license": "llama3", "base_model": ["org/base", "org/other"], "library_name": "$3"},
)
BASE = _Info(
    siblings=[], gated=False, private=False, tags=[], sha="f00dfeed" * 5,
    card_data={"license": "llama3", "base_model": None},
)


class HfApi:
    def model_info(self, mid, files_metadata=False, securityStatus=False):
        return BASE if mid == "org/base" else MODEL

    def dataset_info(self, did, files_metadata=False):
        raise RuntimeError("404 not found")
STUB
}
fact_run() {
    cp "$FIX/aibom-owasp-1_7.json" "$WORK/fact.json"
    ENRICH_HF_SECURITY=false ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
        bash "$LIB/enrich-aibom.sh" "$WORK/fact.json" acme/support-adapter >/dev/null 2>&1
}
fprop() { jq -r --arg n "$1" '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[]? | select(.name==$n) | .value] | join("|")' "$WORK/fact.json"; }
fmodel() { jq -c '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model")] | first' "$WORK/fact.json"; }
ADAPTER_SHA="$(printf 'c%.0s' $(seq 64))"
mk_fact_stub '["base_model:adapter:org/base"]' "[(\"adapter_config.json\", None), (\"adapter_model.safetensors\", \"$ADAPTER_SHA\")]" peft
fact_run
[ "$(fprop bomlens:weights:file)" = "$ADAPTER_SHA  adapter_model.safetensors" ] && pass "each weight file keeps its name next to its digest" || fail "weights:file='$(fprop bomlens:weights:file)'"
[ "$(fprop bomlens:hf:gated)" = "manual" ] && pass "the gate kind is recorded" || fail "hf:gated='$(fprop bomlens:hf:gated)'"
case "$(fprop bomlens:hf:revisionTime)" in 2025-04-15T09:30:00*) pass "the revision time is recorded" ;; *) fail "revisionTime='$(fprop bomlens:hf:revisionTime)'" ;; esac
mkdir -p "$WORK/cdx"; cp "$WORK/fact.json" "$WORK/cdx/enrich-facts.json"
[ "$(fprop bomlens:lineage:relation)" = "adapter" ] && pass "the hub's relation to the base model is recorded" || fail "relation='$(fprop bomlens:lineage:relation)'"
[ "$(fprop bomlens:lineage:otherParents)" = "org/other" ] && pass "a second base model is recorded, not dropped" || fail "otherParents='$(fprop bomlens:lineage:otherParents)'"
[ "$(fprop bomlens:weights:scope)" = "adapter" ] && pass "agreeing signals give the adapter scope" || fail "weights:scope='$(fprop bomlens:weights:scope)'"
anc=$(fmodel | jq -c '[.pedigree.ancestors[]? | {n:.name, p:.purl, l:([.licenses[]?.license.name]|join(",")), v:(.version // "")}]')
[ "$anc" = '[{"n":"org/base","p":"pkg:huggingface/org/base","l":"llama3","v":""},{"n":"org/other","p":"pkg:huggingface/org/other","l":"","v":""}]' ] \
    && pass "the pedigree lists both parents with no version" || fail "ancestors=$anc"
if grep -q "f00dfeed" "$WORK/fact.json"; then
    fail "the base model's current head revision leaked into the SBOM"
else
    pass "the base model's current head revision is written nowhere"
fi
fact_twice=$(cp "$WORK/fact.json" "$WORK/fact-1.json"; ENRICH_HF_SECURITY=false ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/fact.json" acme/support-adapter >/dev/null 2>&1; diff <(jq -S . "$WORK/fact-1.json") <(jq -S . "$WORK/fact.json") >/dev/null && echo same)
[ "$fact_twice" = "same" ] && pass "enriching twice leaves the facts unchanged" || fail "a second run changed the document"
# Disagreeing signals: the tag says quantized, the files say adapter.
mk_fact_stub '["base_model:quantized:org/base"]' "[(\"adapter_config.json\", None), (\"adapter_model.safetensors\", \"$ADAPTER_SHA\")]" ""
fact_run
{ [ -z "$(fprop bomlens:weights:scope)" ] && [ "$(fprop bomlens:weights:scopeSignals)" = "files:adapter, tag:quantized" ]; } \
    && pass "disagreeing signals leave the scope unset and record why" || fail "scope='$(fprop bomlens:weights:scope)' signals='$(fprop bomlens:weights:scopeSignals)'"
# A fine-tune that ships full weights.
mk_fact_stub '["base_model:finetune:org/base"]' "[(\"model.safetensors\", \"$ADAPTER_SHA\"), (\"config.json\", None)]" transformers
fact_run
[ "$(fprop bomlens:weights:scope)" = "full" ] && pass "a fine-tune shipping full weights reads full" || fail "weights:scope='$(fprop bomlens:weights:scope)'"
# No relation tag and nothing else: no scope is guessed.
mk_fact_stub '[]' "[(\"model.safetensors\", \"$ADAPTER_SHA\")]" transformers
fact_run
{ [ -z "$(fprop bomlens:weights:scope)" ] && [ -z "$(fprop bomlens:lineage:relation)" ]; } \
    && pass "without a signal neither the scope nor the relation is guessed" || fail "scope='$(fprop bomlens:weights:scope)' relation='$(fprop bomlens:lineage:relation)'"

echo "== a dataset's sources are read and judged with it =="
# A dataset card can name the datasets it was built from. They are read like
# the dataset itself, within a depth and a lookup budget, linked to it through
# dependencies[], and their terms reach the dataset's verdict and the model's.
# Only something shaped like a hub id is looked up; any other wording is kept
# and marked for review. Each scenario gets its own offline hub directory.
cat > "$WORK/hfstub/huggingface_hub.py" <<'STUB'
import json, os


class _Info:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class HfApi:
    def model_info(self, mid, files_metadata=False, securityStatus=False):
        return _Info(siblings=[], gated=False, private=False, tags=[],
                     card_data={"datasets": json.loads(os.environ["STUB_DATASETS"]),
                                "license": "apache-2.0"})

    def dataset_info(self, did, files_metadata=False):
        raise AssertionError("datasets are read through hf_dataset.py, not huggingface_hub")
STUB
SRC=""
src_hub() {  # fresh hub directory for one scenario
    SRC="$WORK/srchub-$1"; rm -rf "$SRC"; mkdir -p "$SRC/datasets"
}
src_ds() {  # $1 id, $2 license, $3 source_datasets JSON list, [$4 canonical id]
    mkdir -p "$(dirname "$SRC/datasets/$1.json")"
    jq -n --arg id "${4:-$1}" --arg lic "$2" --argjson src "$3" \
        '{id:$id, sha:"5eed5eed00000000", private:false, gated:false, siblings:[],
          cardData:({license:$lic} + (if ($src|length)>0 then {source_datasets:$src} else {} end))}' \
        > "$SRC/datasets/$1.json"
}
src_run() {  # $1 datasets JSON list, then extra env assignments
    local ds="$1"; shift
    cp "$FIX/aibom-owasp-1_7.json" "$WORK/src.json"
    rm -f "$SRC/calls.log"
    env "$@" STUB_DATASETS="$ds" BOMLENS_HF_API_BASE="file://$SRC" ENRICH_HF_SECURITY=false \
        ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
        bash "$LIB/enrich-aibom.sh" "$WORK/src.json" acme/model >/dev/null 2>"$WORK/src.err"
}
sprop() { jq -r --arg c "$1" --arg n "$2" '[.components[] | select(.name==$c) | .properties[]? | select(.name==$n) | .value] | join("|")' "$WORK/src.json"; }
sdeps() { jq -r --arg r "dataset:huggingface/$1" '[.dependencies[] | select(.ref==$r) | .dependsOn[]] | join(",")' "$WORK/src.json"; }
smodel_deps() { jq -r '[.metadata.component["bom-ref"]] as $m | [.dependencies[] | select(.ref==$m[0]) | .dependsOn[]] | join(",")' "$WORK/src.json"; }
sdata() { jq '[.components[] | select(.type=="data")] | length' "$WORK/src.json"; }

# A mixture whose source carries a non-commercial licence.
src_hub ref
src_ds org/mix odc-by '["extended|org/nc"]'
src_ds org/nc cc-by-nc-4.0 '["original"]'
src_run '["org/mix"]'
cp "$WORK/src.json" "$WORK/cdx/enrich-sources.json"
{ [ "$(sdata)" -eq 2 ] && [ "$(sdeps org/mix)" = "dataset:huggingface/org/nc" ]; } \
    && pass "a referenced source becomes a component linked from its dataset" || fail "data=$(sdata) mix->'$(sdeps org/mix)'"
[ "$(sprop org/mix bomlens:dataset:derivedFrom)" = "extended dataset:huggingface/org/nc" ] && pass "the dataset records what it was derived from and how" || fail "derivedFrom='$(sprop org/mix bomlens:dataset:derivedFrom)'"
{ [ "$(sprop org/nc bomlens:dataset:depth)" = "1" ] && [ "$(sprop org/nc bomlens:dataset:sourceDataset)" = "original" ]; } \
    && pass "the source carries its depth and its own declaration" || fail "nc depth='$(sprop org/nc bomlens:dataset:depth)' src='$(sprop org/nc bomlens:dataset:sourceDataset)'"
[ "$(smodel_deps)" = "dataset:huggingface/org/mix" ] && pass "the model depends only on the dataset its card names" || fail "model dependsOn='$(smodel_deps)'"
bash "$LIB/assess-ai-risk.sh" "$WORK/src.json" >/dev/null 2>&1
{ [ "$(sprop org/mix bomlens:assessment:sources)" = "caution" ] && [ "$(sprop org/mix bomlens:assessment:overall)" = "caution" ]; } \
    && pass "the source's non-commercial terms reach the dataset verdict" || fail "mix sources='$(sprop org/mix bomlens:assessment:sources)' overall='$(sprop org/mix bomlens:assessment:overall)'"
case "$(sprop org/mix bomlens:assessment:reasons)" in *"source org/nc: cc-by-nc-4.0 (caution)"*) pass "the reason names the source and its licence" ;; *) fail "mix reasons='$(sprop org/mix bomlens:assessment:reasons)'" ;; esac
mdv=$(jq -r '.metadata.component.properties[] | select(.name=="bomlens:assessment:datasets") | .value' "$WORK/src.json")
[ "$mdv" = "caution" ] && pass "and the model's datasets axis" || fail "model datasets axis='$mdv'"
# Re-running replaces, never appends.
cp "$WORK/src.json" "$WORK/src-1.json"
env STUB_DATASETS='["org/mix"]' BOMLENS_HF_API_BASE="file://$SRC" ENRICH_HF_SECURITY=false ENRICH_CDXGEN=false \
    PYTHONPATH="$WORK/hfstub" bash "$LIB/enrich-aibom.sh" "$WORK/src.json" acme/model >/dev/null 2>&1
{ [ "$(sdata)" -eq 2 ] && [ "$(jq '[.dependencies[] | select(.ref=="dataset:huggingface/org/mix")] | length' "$WORK/src.json")" -eq 1 ]; } \
    && pass "enriching twice keeps one copy of every source and edge" || fail "after re-run data=$(sdata)"
# A permissive source changes nothing.
src_ds org/nc mit '["original"]'
src_run '["org/mix"]'
bash "$LIB/assess-ai-risk.sh" "$WORK/src.json" >/dev/null 2>&1
[ "$(sprop org/mix bomlens:assessment:sources)" = "ok" ] && pass "a permissive source leaves the sources axis ok" || fail "sources='$(sprop org/mix bomlens:assessment:sources)'"

# Bare ids and a shared source.
src_hub bare
src_ds org/a mit '["org/c", "org/d"]'
src_ds org/b mit '["org/c"]'
src_ds org/c mit '[]'
src_ds org/d mit '[]'
src_run '["org/a", "org/b"]'
{ [ "$(sdata)" -eq 4 ] && [ "$(sdeps org/a)" = "dataset:huggingface/org/c,dataset:huggingface/org/d" ] \
  && [ "$(sdeps org/b)" = "dataset:huggingface/org/c" ]; } \
    && pass "a bare id list is followed and a shared source is read once" || fail "data=$(sdata) a->'$(sdeps org/a)' b->'$(sdeps org/b)'"
[ "$(grep -c '^org/c$' "$SRC/calls.log")" -eq 1 ] && pass "the shared source was looked up once" || fail "org/c lookups=$(grep -c '^org/c$' "$SRC/calls.log")"
case "$(sprop org/a bomlens:dataset:derivedFrom)" in "listed dataset:huggingface/org/c|listed dataset:huggingface/org/d") pass "a bare id is recorded as listed" ;; *) fail "derivedFrom='$(sprop org/a bomlens:dataset:derivedFrom)'" ;; esac

# A cycle ends.
src_hub cyc
src_ds org/x mit '["extended|org/y"]'
src_ds org/y mit '["extended|org/x"]'
src_run '["org/x"]'
{ [ "$(sdata)" -eq 2 ] && [ "$(sdeps org/y)" = "dataset:huggingface/org/x" ] \
  && [ "$(sprop org/y bomlens:dataset:sourceTrace)" = "cycle" ] && [ "$(sprop org/x bomlens:dataset:sourceTrace)" = "cycle" ]; } \
    && pass "a cycle is recorded on the datasets in it and the walk stops" || fail "data=$(sdata) y->'$(sdeps org/y)' trace='$(sprop org/y bomlens:dataset:sourceTrace)'"
bash "$LIB/assess-ai-risk.sh" "$WORK/src.json" >/dev/null 2>&1
[ -n "$(sprop org/x bomlens:assessment:overall)" ] && pass "a cycle does not stop the assessment" || fail "no verdict on a cyclic graph"
# A cycle that closes through a branch read later: A->[B, X], B->D, X->C, D->C, C->B.
src_hub cyc2
src_ds org/A mit '["org/B", "org/X"]'
src_ds org/B mit '["org/D"]'
src_ds org/X mit '["org/C"]'
src_ds org/D mit '["org/C"]'
src_ds org/C mit '["org/B"]'
src_run '["org/A"]'
{ [ "$(sprop org/B bomlens:dataset:sourceTrace)" = "cycle" ] && [ "$(sprop org/C bomlens:dataset:sourceTrace)" = "cycle" ] \
  && [ "$(sprop org/D bomlens:dataset:sourceTrace)" = "cycle" ] && [ -z "$(sprop org/A bomlens:dataset:sourceTrace)" ] \
  && [ -z "$(sprop org/X bomlens:dataset:sourceTrace)" ]; } \
    && pass "a cycle closed through a later branch is found, and only its members are marked" || fail "B='$(sprop org/B bomlens:dataset:sourceTrace)' C='$(sprop org/C bomlens:dataset:sourceTrace)' D='$(sprop org/D bomlens:dataset:sourceTrace)' A='$(sprop org/A bomlens:dataset:sourceTrace)'"

# A densely linked graph is judged in time: twelve datasets that all name each other.
src_hub dense
all=$(jq -nc '[range(0;12) | "org/n\(.)"]')
for i in $(seq 0 11); do src_ds "org/n$i" mit "$all"; done
src_run '["org/n0"]' AIBOM_DATASET_DEPTH=3
t0=$(date +%s)
bash "$LIB/assess-ai-risk.sh" "$WORK/src.json" >/dev/null 2>&1
t1=$(date +%s)
{ [ "$(sdata)" -eq 12 ] && [ $((t1 - t0)) -lt 20 ] && [ -n "$(sprop org/n0 bomlens:assessment:overall)" ]; } \
    && pass "a densely linked graph is assessed in $((t1 - t0))s" || fail "dense graph: data=$(sdata) took $((t1 - t0))s"

# Depth limit, and the way back to the old behaviour.
src_hub depth
for i in 0 1 2 3 4 5; do src_ds "org/l$i" mit "[\"extended|org/l$((i + 1))\"]"; done
src_ds org/l6 mit '[]'
src_run '["org/l0"]' AIBOM_DATASET_DEPTH=3
{ [ "$(sdata)" -eq 4 ] && [ "$(sprop org/l3 bomlens:dataset:sourceTrace)" = "depth-limit" ] \
  && [ "$(sprop org/l3 bomlens:dataset:sourceDataset)" = "extended|org/l4" ]; } \
    && pass "the walk stops at the depth limit and says so" || fail "data=$(sdata) trace='$(sprop org/l3 bomlens:dataset:sourceTrace)'"
src_run '["org/l0"]' AIBOM_DATASET_DEPTH=0
{ [ "$(sdata)" -eq 1 ] && [ -z "$(jq -r '[.components[].properties[]? | select(.name|test("dataset:(depth|derivedFrom|sourceTrace|canonicalId)"))] | length | select(.>0)' "$WORK/src.json")" ] \
  && [ "$(sprop org/l0 bomlens:dataset:sourceDataset)" = "extended|org/l1" ]; } \
    && pass "depth 0 reads only the card's datasets and writes nothing new" || fail "depth0 data=$(sdata)"
src_run '["org/l0"]' AIBOM_DATASET_DEPTH=-1
case "$(cat "$WORK/src.err")" in *"AIBOM_DATASET_DEPTH"*) pass "a bad depth value is reported, not obeyed" ;; *) fail "no warning for AIBOM_DATASET_DEPTH=-1" ;; esac

# Depth 0 keeps the old single-level behaviour exactly: every name is tried,
# no merge by canonical id, no budget.
src_hub depth0
src_ds lambada cc-by-4.0 '[]' cimec/lambada
src_ds cimec/lambada cc-by-4.0 '[]'
src_run '["lambada", "cimec/lambada"]' AIBOM_DATASET_DEPTH=0
[ "$(sdata)" -eq 2 ] && pass "depth 0 keeps two names the hub resolves to one dataset" || fail "depth0 canonical merge: data=$(sdata)"
list45=$(jq -nc '[range(0;45) | "org/r\(.)"]')
for i in $(seq 0 44); do src_ds "org/r$i" mit '[]'; done
src_run "$list45" AIBOM_DATASET_DEPTH=0
{ [ "$(sdata)" -eq 45 ] && [ "$(jq '[.components[].properties[]? | select(.name=="bomlens:dataset:unresolved")] | length' "$WORK/src.json")" -eq 0 ]; } \
    && pass "depth 0 reads every dataset the card names, with no budget" || fail "depth0 budget: data=$(sdata)"

# Lookup budget.
src_hub budget
list=$(jq -nc '[range(0;50) | "org/s\(.)"]')
src_ds org/wide mit "$list"
for i in $(seq 0 49); do src_ds "org/s$i" mit '[]'; done
src_run '["org/wide"]' AIBOM_DATASET_MAX_LOOKUPS=10
{ [ "$(grep -c '^org/' "$SRC/calls.log")" -eq 10 ] \
  && [ "$(jq '[.components[].properties[]? | select(.name=="bomlens:dataset:unresolved" and .value=="lookup-budget")] | length' "$WORK/src.json")" -eq 41 ]; } \
    && pass "the lookup budget caps the reads and names what was left" || fail "lookups=$(grep -c '^org/' "$SRC/calls.log") over-budget=$(jq '[.components[].properties[]? | select(.value=="lookup-budget")] | length' "$WORK/src.json")"

# A source that cannot be read, and sources named in words.
src_hub unread
src_ds org/m mit '["extended|org/gone", "extended|other", "Wikipedia dump 2023-01", "other-80-Million-Tiny-Images"]'
src_run '["org/m"]'
{ [ "$(sprop org/gone bomlens:dataset:unresolved)" = "not-readable" ] \
  && [ "$(jq '[.components[] | select(.name=="org/gone") | .licenses // empty] | length' "$WORK/src.json")" -eq 0 ] \
  && [ -z "$(sprop org/gone bomlens:dataset:visibility)" ]; } \
    && pass "an unreadable source keeps its name and no guessed licence or visibility" || fail "gone unresolved='$(sprop org/gone bomlens:dataset:unresolved)'"
[ "$(grep '^org/' "$SRC/calls.log" | sort | tr '\n' ' ')" = "org/gone org/m " ] && pass "words are never looked up" || fail "lookups='$(tr '\n' ' ' < "$SRC/calls.log")'"
[ "$(sprop org/m bomlens:dataset:sourceDataset:unverified)" = "extended|other|Wikipedia dump 2023-01|other-80-Million-Tiny-Images" ] \
    && pass "a source named in words is kept verbatim for review" || fail "unverified='$(sprop org/m bomlens:dataset:sourceDataset:unverified)'"
bash "$LIB/assess-ai-risk.sh" "$WORK/src.json" >/dev/null 2>&1
cp "$WORK/src.json" "$WORK/cdx/assessed-sources.json"
mr=$(sprop org/m bomlens:assessment:reasons)
{ [ "$(sprop org/m bomlens:assessment:sources)" = "review" ] && case "$mr" in *"not a hub reference"*"could not be read"*|*"could not be read"*"not a hub reference"*) true ;; *) false ;; esac; } \
    && pass "unread and unverified sources read review with their reasons" || fail "sources='$(sprop org/m bomlens:assessment:sources)' reasons='$mr'"

# Words that fill the slot without naming a dataset are not looked up.
src_hub words
src_ds org/w mit '["extended", "unknown", "N/A", "crowdsourced"]'
src_ds extended mit '[]'
src_run '["org/w"]'
{ [ "$(grep -v -e '^org/w$' -e '^bookcorpus$' -e '^wikipedia$' "$SRC/calls.log" | wc -l | tr -d ' ')" -eq 0 ] \
  && [ "$(sdata)" -eq 1 ] && [ "$(sprop org/w bomlens:dataset:sourceDataset:unverified)" = "extended|unknown|N/A|crowdsourced" ]; } \
    && pass "markers and placeholders are kept for review, never looked up" || fail "data=$(sdata) lookups='$(tr '\n' ' ' < "$SRC/calls.log")'"

# A free-text source two levels down still reaches the top, and the reason
# names the culprit first.
src_hub deep
src_ds org/top mit '["extended|org/mid"]'
src_ds org/mid mit '["extended|org/low"]'
src_ds org/low mit '["Wikipedia dump 2023-01"]'
src_run '["org/top"]'
bash "$LIB/assess-ai-risk.sh" "$WORK/src.json" >/dev/null 2>&1
{ [ "$(sprop org/top bomlens:assessment:sources)" = "review" ] \
  && case "$(sprop org/top bomlens:assessment:reasons)" in *"source org/low (through org/mid): names its own sources only in words (review)"*) true ;; *) false ;; esac; } \
    && pass "an unverified source deep down reads review at the top, culprit first" || fail "top sources='$(sprop org/top bomlens:assessment:sources)' reasons='$(sprop org/top bomlens:assessment:reasons)'"
src_ds org/low cc-by-nc-4.0 '[]'
src_run '["org/top"]'
bash "$LIB/assess-ai-risk.sh" "$WORK/src.json" >/dev/null 2>&1
case "$(sprop org/top bomlens:assessment:reasons)" in *"source org/low (through org/mid): cc-by-nc-4.0 (caution)"*) pass "a deep licence is named with the dataset it came through" ;; *) fail "reasons='$(sprop org/top bomlens:assessment:reasons)'" ;; esac
# Sources past the depth limit are unknown, not clean.
src_run '["org/top"]' AIBOM_DATASET_DEPTH=1
bash "$LIB/assess-ai-risk.sh" "$WORK/src.json" >/dev/null 2>&1
{ [ "$(sprop org/top bomlens:assessment:sources)" = "review" ] && [ -z "$(sprop org/mid bomlens:dataset:derivedFrom)" ]; } \
    && pass "a depth-limited dataset reads review and links to nothing it did not read" || fail "sources='$(sprop org/top bomlens:assessment:sources)' mid derivedFrom='$(sprop org/mid bomlens:dataset:derivedFrom)'"

# An answer of an unexpected shape costs the datasets, not the rest.
src_hub odd
mkdir -p "$SRC/datasets/org"
printf '%s\n' '["not", "an", "object"]' > "$SRC/datasets/org/list.json"
printf '%s\n' '{"id":"org/weird","siblings":7,"tags":"pii","cardData":{"license":"mit"}}' > "$SRC/datasets/org/weird.json"
src_run '["org/list", "org/weird"]'
{ [ "$(sprop org/list bomlens:dataset:unresolved)" = "not-readable" ] && [ "$(sprop org/weird bomlens:dataset:fileCount)" = "" ] \
  && [ -n "$(jq -r '.metadata.component.properties[]? | select(.name=="openness:weights") | .value' "$WORK/src.json")" ]; } \
    && pass "a non-object answer is unreadable and odd field types are ignored, enrichment goes on" || fail "list='$(sprop org/list bomlens:dataset:unresolved)'"

# A dataset that was a root and is now only a source loses its model edge.
src_hub reroot
src_ds org/p mit '["org/q"]'
src_ds org/q mit '[]'
src_run '["org/p", "org/q"]'
cp "$WORK/src.json" "$WORK/src-keep.json"
cp "$WORK/src-keep.json" "$WORK/src.json"
env STUB_DATASETS='["org/p"]' BOMLENS_HF_API_BASE="file://$SRC" ENRICH_HF_SECURITY=false ENRICH_CDXGEN=false \
    PYTHONPATH="$WORK/hfstub" bash "$LIB/enrich-aibom.sh" "$WORK/src.json" acme/model >/dev/null 2>&1
[ "$(smodel_deps)" = "dataset:huggingface/org/p" ] && pass "a former root that is now only a source keeps no model edge" || fail "model dependsOn='$(smodel_deps)'"

# The hub answers a short id with its canonical one.
src_hub canon
src_ds lambada cc-by-4.0 '[]' cimec/lambada
src_run '["lambada", "cimec/lambada"]'
{ [ "$(sdata)" -eq 1 ] && [ "$(sprop lambada bomlens:dataset:canonicalId)" = "cimec/lambada" ] \
  && [ "$(grep -c 'lambada' "$SRC/calls.log")" -eq 1 ]; } \
    && pass "a canonical id is recorded and the same dataset is read once" || fail "data=$(sdata) canonical='$(sprop lambada bomlens:dataset:canonicalId)'"

echo "== resolved dataset components carry the dataset cluster =="
# enrich-aibom.sh resolves every dataset the model card names into a CycloneDX
# `data` component (license, digests, upstream) linked through dependencies[].
# The fixture is that output. Without it the cluster can only report the name;
# with it, all but the two human-review elements have an automated source.
DSFIX="$FIX/aibom-datasets-1_7.json"
bash "$LIB/validate-sbom.sh" "$DSFIX" "$WORK/confds" "bert-base-uncased" >/dev/null 2>&1
CONFDS="$WORK/confds_conformance.json"
dspass=$(jq '[.checks[] | select((.id|startswith("g7-ds-")) and .status=="pass")] | length' "$CONFDS")
[ "$dspass" -eq 8 ] && pass "8 of the 10 dataset elements pass on resolved datasets" || fail "dataset cluster passes=$dspass, expected 8"
dsrev=$(jq -r '[.checks[] | select((.id|startswith("g7-ds-")) and .source=="na") | .id] | sort | join(" ")' "$CONFDS")
[ "$dsrev" = "g7-ds-sensitivity g7-ds-statistics" ] && pass "only sensitivity and statistics stay human-review" || fail "review-only dataset elements='$dsrev'"
# The same file before enrichment must NOT pass them, or the checks are vacuous.
basepass=$(jq '[.checks[] | select((.id|startswith("g7-ds-")) and .status=="pass")] | length' "$CONF")
[ "$basepass" -eq 1 ] && pass "an unenriched ML-BOM still passes only the dataset name" || fail "unenriched dataset passes=$basepass, expected 1"

echo "== dataset components do not break the package-shaped format checks =="
# A `data` component has no package version and no purl type to carry, so the
# name-version / purl coverage checks must measure packages only. Counting the
# datasets would fail an otherwise complete SBOM for fields that cannot exist.
nvst=$(jq -r '.checks[] | select(.id=="name-version") | .status' "$CONFDS")
purlst=$(jq -r '.checks[] | select(.id=="purl") | .status' "$CONFDS")
{ [ "$nvst" = "pass" ] && [ "$purlst" = "pass" ]; } && pass "datasets excluded from name-version/purl coverage" || fail "name-version='$nvst' purl='$purlst', expected pass"
dsres=$(jq -r '.result' "$CONFDS")
[ "$dsres" = "pass" ] && pass "an enriched AI SBOM still validates overall" || fail "overall result='$dsres', expected pass"

echo "== an unreadable dataset is recorded as unreadable, not as unlicensed =="
unres=$(jq -r '[.components[] | select(.type=="data") | select((.properties // []) | any(.name=="bomlens:dataset:unresolved"))] | length' "$DSFIX")
[ "$unres" -eq 1 ] && pass "the unresolved dataset is marked" || fail "unresolved dataset markers=$unres, expected 1"
fabricated=$(jq '[.components[] | select(.type=="data") | select((.properties // []) | any(.name=="bomlens:dataset:unresolved")) | select(((.licenses // []) | length) > 0)] | length' "$DSFIX")
[ "$fabricated" -eq 0 ] && pass "no license is invented for a dataset that could not be read" || fail "$fabricated unreadable dataset(s) carry a license"

echo "== the model depends on the datasets it was trained on =="
edge=$(jq -r '[.dependencies[] | select(.ref | startswith("pkg:huggingface")) | .dependsOn[]] | map(select(startswith("dataset:"))) | length' "$DSFIX")
[ "$edge" -eq 2 ] && pass "the model links to both datasets in dependencies[]" || fail "model->dataset edges=$edge, expected 2"
orphan=$(jq -r '[.components[] | select(.type=="data") | .["bom-ref"]] - [.dependencies[].ref] | length' "$DSFIX")
[ "$orphan" -eq 0 ] && pass "every dataset ref has its own dependency node" || fail "$orphan dataset ref(s) missing a node"

echo "== the NOTICE tells a dataset license apart from a code license =="
bash "$LIB/generate-notice.sh" "$DSFIX" "$WORK/dsnotice" "bert-base-uncased" >/dev/null 2>&1
grep -q "org/open-ds.*\[dataset\]" "$WORK/dsnotice_NOTICE.txt" && pass "dataset entries are tagged in the NOTICE" || fail "the NOTICE does not distinguish dataset components"
grep -q "bert-base-uncased@86b5e093$" "$WORK/dsnotice_NOTICE.txt" && pass "software components keep their plain entry" || fail "the dataset tag leaked onto a software component"

echo "== human reports separate review items from warnings =="
# na (no automated source) elements must not inflate the warning count; the MD
# headline carries a distinct "needs review" figure.
grep -q "needs review:" "$WORK/conf_conformance.md" && pass "MD headline carries a needs-review count" || fail "MD headline lacks needs review"
nw=$(jq '[.checks[] | select(.status=="warn" and .source!="na")] | length' "$CONF")
hw=$(grep -o 'warnings: [0-9]*' "$WORK/conf_conformance.md" | grep -o '[0-9]*')
[ "$hw" = "$nw" ] && pass "MD warning count excludes review items ($hw)" || fail "MD warnings=$hw, expected $nw (na excluded)"
grep -q "Needs review:" "$WORK/conf_conformance.html" && pass "HTML report carries a needs-review pill" || fail "HTML lacks the needs-review pill"

echo "== 2-layer merge keeps the ML-BOM root (1.7 + modelCard) and fills infrastructure =="
# A tiny application layer (one library + a dep edge) merged onto the model SBOM.
cat > "$WORK/app.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"type":"application","name":"serving-app","version":"1.0"}},
 "components":[{"type":"library","name":"flask","version":"3.0.0","purl":"pkg:pypi/flask@3.0.0","bom-ref":"flask"}],
 "dependencies":[{"ref":"serving-app","dependsOn":["flask"]}]}
JSON
MERGE_ROOT_FROM="$FIX/aibom-owasp-1_7.json" bash "$LIB/merge-sbom.sh" \
    "$WORK/merged.json" "combo" "1.0" "$FIX/aibom-owasp-1_7.json" "$WORK/app.json" >/dev/null 2>&1
mspec=$(jq -r '.specVersion' "$WORK/merged.json")
[ "$mspec" = "1.7" ] && pass "MERGE_ROOT_FROM preserves the ML-BOM specVersion 1.7 (not downgraded to 1.6)" || fail "merged specVersion='$mspec', expected 1.7"
# The preserved root must carry the CALLER's identity, not the generator's
# ephemeral job id (the OWASP root is named "job-<timestamp>").
mroot=$(jq -r '"\(.metadata.component.name)@\(.metadata.component.version)"' "$WORK/merged.json")
[ "$mroot" = "combo@1.0" ] && pass "preserved root renamed to the caller's project/version" || fail "merged root='$mroot', expected combo@1.0"
mcard=$(jq '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model" and (.modelCard!=null))] | length' "$WORK/merged.json")
[ "$mcard" -ge 1 ] && pass "model component + modelCard survive the merge" || fail "modelCard lost in merge"
mflask=$(jq '[.components[] | select(.name=="flask")] | length' "$WORK/merged.json")
[ "$mflask" -ge 1 ] && pass "application software component merged in (infrastructure layer)" || fail "flask not merged"
bash "$LIB/validate-sbom.sh" "$WORK/merged.json" "$WORK/mconf" "combo" >/dev/null 2>&1
infra=$(jq -r '.checks[] | select(.id=="g7-infra-software") | .status' "$WORK/mconf_conformance.json")
[ "$infra" = "pass" ] && pass "g7-infra-software flips to pass on the merged BOM" || fail "g7-infra-software='$infra', expected pass"

echo "== regulation crosswalk: registry integrity =="
XW="$LIB/regulation-crosswalk.json"
jq empty "$XW" >/dev/null 2>&1 && pass "regulation-crosswalk.json is valid JSON" || fail "regulation-crosswalk.json is not valid JSON"
# Drift guard: every mapped id must resolve to something real, else the crosswalk
# has rotted against a renamed/removed requirement and would silently map nothing.
# The map is keyed by check id, which comes from two places — G7 element ids from
# the registry, and the plain check ids validate-sbom.sh emits for every SBOM.
unknown=$(comm -23 <(jq -r '.map | keys[] | select(startswith("g7-"))' "$XW" | sort -u) \
                   <(jq -r '.clusters[].elements[].id' "$LIB/g7-registry.json" | sort -u))
[ -z "$unknown" ] && pass "every crosswalk G7 element id exists in g7-registry.json" || fail "crosswalk maps unknown G7 element id(s)" "$unknown"
# The bsi-* rows are emitted under the bsi-tr-03183-2 profile only, so their
# ids are read from a run under that profile.
# bsi-evaluation appears only on a document the bsi-* rows cannot measure, so
# an SPDX 2.3 one is run too.
CONFORMANCE_PROFILE=bsi-tr-03183-2 bash "$LIB/validate-sbom.sh" "$FIX/aibom-owasp-1_7.json" "$WORK/conf-bsi" "bert-base-uncased" >/dev/null 2>&1
CONFORMANCE_PROFILE=bsi-tr-03183-2 bash "$LIB/validate-sbom.sh" "$FIX/good-spdx.json" "$WORK/conf-bsi-spdx" "x" >/dev/null 2>&1
unknown_chk=$(comm -23 <(jq -r '.map | keys[] | select(startswith("g7-") | not)' "$XW" | sort -u) \
                       <(jq -r '.checks[].id' "$CONF" "$WORK/conf-bsi_conformance.json" "$WORK/conf-bsi-spdx_conformance.json" | sort -u))
[ -z "$unknown_chk" ] && pass "every non-G7 crosswalk id is a check validate-sbom.sh emits" || fail "crosswalk maps unknown check id(s)" "$unknown_chk"
undecl=$(comm -23 <(jq -r '.map[][].framework' "$XW" | sort -u) \
                  <(jq -r '.frameworks | keys[]' "$XW" | sort -u))
[ -z "$undecl" ] && pass "every crosswalk framework is declared" || fail "crosswalk references undeclared framework(s)" "$undecl"
[ -n "$(jq -r '.disclaimer // ""' "$XW")" ] && pass "crosswalk carries a no-certification disclaimer" || fail "crosswalk lacks a disclaimer"

echo "== regulation crosswalk: surfaced in the AI conformance report =="
# $CONF is the AI-fixture conformance JSON from the G7 section above.
xwf=$(jq -r '.regulatoryCrosswalk.frameworks | length' "$CONF" 2>/dev/null)
[ "${xwf:-0}" -ge 1 ] && pass "AI conformance JSON has a regulatoryCrosswalk ($xwf framework(s))" || fail "regulatoryCrosswalk missing from AI conformance JSON"
regn=$(jq '[.checks[] | select((.regulations // []) | length > 0)] | length' "$CONF")
[ "$regn" -ge 1 ] && pass "G7 checks carry regulation refs ($regn tagged)" || fail "no G7 check carries regulations"
grep -q "Regulatory crosswalk" "$WORK/conf_conformance.md" && pass "MD carries the crosswalk section" || fail "MD lacks the crosswalk section"
grep -q "does not certify" "$WORK/conf_conformance.md" && pass "MD crosswalk states the no-certification disclaimer" || fail "MD lacks the disclaimer"
grep -q "Regulatory crosswalk" "$WORK/conf_conformance.html" && pass "HTML carries the crosswalk section" || fail "HTML lacks the crosswalk section"

echo "== regulation crosswalk: informational only (result + G7 count unchanged) =="
# Re-run with the crosswalk disabled (env points at a nonexistent file): the
# crosswalk must never add/remove a check or move the overall result.
REGULATION_CROSSWALK="$WORK/nope.json" bash "$LIB/validate-sbom.sh" "$FIX/aibom-owasp-1_7.json" "$WORK/confx" "x" >/dev/null 2>&1
r_with=$(jq -r '.result' "$CONF"); r_without=$(jq -r '.result' "$WORK/confx_conformance.json")
[ "$r_with" = "$r_without" ] && pass "result identical with/without the crosswalk ($r_with)" || fail "result changed: with=$r_with without=$r_without"
[ "$(jq 'has("regulatoryCrosswalk")' "$WORK/confx_conformance.json")" = "false" ] && pass "no crosswalk file -> no regulatoryCrosswalk (graceful)" || fail "regulatoryCrosswalk present despite disabled crosswalk"
g7_with=$(jq '[.checks[]|select(.id|startswith("g7-"))]|length' "$CONF")
g7_without=$(jq '[.checks[]|select(.id|startswith("g7-"))]|length' "$WORK/confx_conformance.json")
[ "$g7_with" = "$g7_without" ] && pass "G7 check count unchanged by the crosswalk ($g7_with)" || fail "G7 count differs: with=$g7_with without=$g7_without"

echo "== G7 fill-in guidance: registry integrity =="
GD="$LIB/g7-guidance.json"
jq empty "$GD" >/dev/null 2>&1 && pass "g7-guidance.json is valid JSON" || fail "g7-guidance.json is not valid JSON"
# Same drift guard as the crosswalk: guidance keyed by an element id that no
# longer exists would silently show nothing.
gunknown=$(comm -23 <(jq -r '.map | keys[]' "$GD" | sort -u) \
                    <(jq -r '.clusters[].elements[].id' "$LIB/g7-registry.json" | sort -u))
[ -z "$gunknown" ] && pass "every guidance element id exists in g7-registry.json" || fail "guidance maps unknown G7 element id(s)" "$gunknown"
badentry=$(jq -r '.map | to_entries[] | select((.value.snippet // "") == "" or ((.value.docUrl // "") | startswith("https://") | not)) | .key' "$GD")
[ -z "$badentry" ] && pass "every guidance entry has a snippet and an https doc URL" || fail "guidance entries are incomplete" "$badentry"

echo "== G7 fill-in guidance: surfaced in the AI conformance report =="
gn=$(jq '[.checks[] | select((.guidance.snippet // "") != "")] | length' "$CONF")
[ "$gn" -ge 1 ] && pass "G7 checks carry fill-in guidance ($gn tagged)" || fail "no G7 check carries guidance"
grep -q "How to fill the gaps" "$WORK/conf_conformance.md" && pass "MD carries the fill-in section" || fail "MD lacks the fill-in section"
# HTML carries the same guidance inline, in the evidence column of the row it
# belongs to, rather than as a section of its own.
grep -q 'details class="fix"' "$WORK/conf_conformance.html" && pass "HTML carries the fill-in fragment inline" || fail "HTML lacks the inline fill-in fragment"
grep -q "How to fill this" "$WORK/conf_conformance.html" && pass "HTML labels the inline fragment" || fail "HTML lacks the inline fragment label"
grep -q '<a href="https://cyclonedx.org/' "$WORK/conf_conformance.html" && pass "HTML links the reference doc" || fail "HTML leaves the reference URL as text"
# Every link leaves for a new tab: the report is a local file a reviewer keeps open.
bare=$(grep -o '<a href="[^"]*"[^>]*>' "$WORK/conf_conformance.html" | grep -vc 'target="_blank"' || true)
[ "$bare" -eq 0 ] && pass "every report link opens in a new tab" || fail "some report links replace the report" "$bare"
grep -q 'How to fill the gaps' "$WORK/conf_conformance.html" && fail "HTML still carries the standalone fill-in section" || pass "HTML has no standalone fill-in section"

echo "== conformance HTML: table legibility =="
grep -q '<td class="num">1</td>' "$WORK/conf_conformance.html" && pass "rows are numbered" || fail "rows carry no number column"
grep -q 'class="st s-review"' "$WORK/conf_conformance.html" && pass "review rows have their own status colour" || fail "review rows reuse the warn colour"
grep -q 'td.req{white-space:nowrap' "$WORK/conf_conformance.html" && pass "the required cell does not wrap" || fail "the required cell can wrap one glyph per line"
grep -q 'href="https://huggingface.co/' "$WORK/conf_conformance.html" && pass "the project name links to the model repository" || fail "the project name is not linked"

echo "== conformance report: verdict-bearing checks are separated from advisory ones =="
for ext in md html; do
    f="$WORK/conf_conformance.$ext"
    grep -q "SBOM format requirements" "$f" && pass "$ext names the format-requirement section" || fail "$ext lacks the format-requirement section"
    grep -q "G7 minimum elements" "$f" && pass "$ext names the G7 section" || fail "$ext lacks the G7 section"
    grep -qi "a single mandatory failure" "$f" && pass "$ext says why the format checks matter" || fail "$ext states no reason for the format checks"
    grep -q "never move the result" "$f" && pass "$ext says the G7 checks are advisory" || fail "$ext does not mark the G7 checks advisory"
done
# The G7 table drops the required column — every row in it would read "no".
g7hdr=$(sed -n '/G7 minimum elements/,/^$/p' "$WORK/conf_conformance.md" | grep '^| Status')
printf '%s' "$g7hdr" | grep -q "Required" && fail "the G7 table still carries the required column" || pass "the G7 table drops the required column"
sub_rows=$(sed -n '/## SBOM format requirements/,/## G7 minimum elements/p' "$WORK/conf_conformance.md" | grep -c '^| [^S|-]')
[ "$sub_rows" -ge 8 ] && pass "the format-requirement table carries the checks ($sub_rows rows)" || fail "the format-requirement table is short" "$sub_rows"

echo "== review-only elements say what a person has to establish =="
gd="$GD"
reg="$LIB/g7-registry.json"
# Review-only: no automated source at all, or a human-review item until the SBOM
# carries a value (absentSource "na": the system elements a declared service fills).
naids=$(jq -r '[.clusters[].elements[] | select(.source=="na" or .absentSource=="na") | .id] | sort | join(" ")' "$reg")
rvids=$(jq -r '[.review | keys[]] | sort | join(" ")' "$gd")
[ "$naids" = "$rvids" ] && pass "every review-only element has review guidance" || fail "review guidance does not cover the review-only elements" "$naids != $rvids"
badrv=$(jq -r '.review | to_entries[] | select(((.value.how // "") == "") or ((.value.how_ko // "") == "") or ((.value.docUrl // "") | startswith("https://") | not)) | .key' "$gd")
[ -z "$badrv" ] && pass "every review entry carries how / how_ko / an https link" || fail "review entries are incomplete" "$badrv"
grep -q "What to establish" "$WORK/conf_conformance.html" && pass "HTML surfaces the review guidance" || fail "HTML hides the review guidance"

echo "== the crosswalk is a roll-up, not a second copy of the requirement tables =="
xwtb=$(sed -n '/<h2 id="box-[0-9]*">Regulatory crosswalk<\/h2>/,/<\/table>/p' "$WORK/conf_conformance.html")
printf '%s' "$xwtb" | grep -q "<th>Framework</th>" && pass "crosswalk is keyed by framework" || fail "crosswalk lacks the framework column"
printf '%s' "$xwtb" | grep -q "EU AI Act" && pass "crosswalk names the frameworks it covers" || fail "crosswalk lists no framework"
# Regression guard for the duplication this section used to carry: it reprinted
# every mapped requirement with the same label, status, detail and evidence as the
# table one screen up — 33 rows restating 23 that were already on the page.
if printf '%s' "$xwtb" | grep -q "<th>Detail</th>"; then
    fail "crosswalk reprints the requirement rows" "the roll-up grew a Detail column again"
else
    pass "crosswalk does not reprint the requirement rows"
fi
# The provisions each requirement maps to now ride with the requirement itself,
# in both the G7 table and the plain SBOM-format table.
grep -q '<br><span class="meta">EU AI Act Annex' "$WORK/conf_conformance.html" && pass "G7 rows carry their provision refs" || fail "G7 rows lost the provision refs"
grep -q '<br><span class="meta">BSI TR-03183-2 ' "$WORK/conf_conformance.html" && pass "SBOM-format rows carry their CRA/BSI refs" || fail "SBOM-format rows lack the CRA/BSI refs"
# The fragment text itself must reach the reader, not just the heading.
grep -q '"alg": "SHA-256"' "$WORK/conf_conformance.md" && pass "MD prints the CycloneDX fragment" || fail "MD lacks the fragment body"
# Scope: the section covers gaps only. g7-model-license passes on this fixture,
# so its guidance must NOT appear — a report that lists satisfied elements as
# things to fix would be actively misleading.
gapmd=$(sed -n '/## How to fill the gaps/,$p' "$WORK/conf_conformance.md")
if printf '%s' "$gapmd" | grep -q "^### Model license$"; then
    fail "the fill-in section is scoped to gaps" "a passing element (Model license) was listed"
else
    pass "the fill-in section is scoped to gaps (passing elements excluded)"
fi

echo "== G7 fill-in guidance: informational only (result + G7 count unchanged) =="
G7_GUIDANCE="$WORK/nope.json" bash "$LIB/validate-sbom.sh" "$FIX/aibom-owasp-1_7.json" "$WORK/confg" "x" >/dev/null 2>&1
rg_with=$(jq -r '.result' "$CONF"); rg_without=$(jq -r '.result' "$WORK/confg_conformance.json")
[ "$rg_with" = "$rg_without" ] && pass "result identical with/without the guidance ($rg_with)" || fail "result changed: with=$rg_with without=$rg_without"
# Scoped to G7 rows: each baseline carries its own guidance file, and disabling
# one must not be measured by whether another still has hers.
gcount=$(jq '[.checks[] | select((.id|startswith("g7-")) and has("guidance"))] | length' "$WORK/confg_conformance.json")
[ "$gcount" = "0" ] && pass "no guidance file -> no guidance keys (graceful)" || fail "guidance present despite a disabled registry ($gcount)"
g7g_with=$(jq '[.checks[]|select(.id|startswith("g7-"))]|length' "$CONF")
g7g_without=$(jq '[.checks[]|select(.id|startswith("g7-"))]|length' "$WORK/confg_conformance.json")
[ "$g7g_with" = "$g7g_without" ] && pass "G7 check count unchanged by the guidance ($g7g_with)" || fail "G7 count differs: with=$g7g_with without=$g7g_without"

echo "== AI compliance profile re-aggregates conformance + license flags =="
# Reuse the AI-fixture conformance from the G7 section ($WORK/conf_conformance.json);
# give the profile a matching _bom.json carrying one behavioral-use, one
# no-derivatives and one proprietary license flag.
jq '.components[0].properties = ((.components[0].properties // []) + [{name:"bomlens:licenseReview",value:"behavioral-use"}])
    | .components += [{type:"data",name:"nd-data",version:"1.0",licenses:[{license:{id:"CC-BY-ND-4.0"}}],
        properties:[{name:"bomlens:licenseReview",value:"no-derivatives"}]},
      {type:"library",name:"vendor-sdk",version:"2.0",licenses:[{license:{name:"Commercial license"}}],
        properties:[{name:"bomlens:licenseReview",value:"proprietary"}]}]' \
   "$FIX/aibom-owasp-1_7.json" > "$WORK/conf_bom.json"
bash "$LIB/generate-ai-profile.sh" "$WORK/conf" "demo" >/dev/null 2>&1
PROF="$WORK/conf_ai-profile.json"
if [ -f "$PROF" ]; then
    pass "ai-profile artifacts written for an AI SBOM"
    cl=$(jq -r '.g7.clusters | length' "$PROF")
    [ "$cl" = "7" ] && pass "profile rolls up all 7 G7 clusters" || fail "profile clusters=$cl, expected 7"
    inv=$(jq -r '(.g7.present + .g7.gap + .g7.review)' "$PROF"); tot=$(jq -r '.g7.total' "$PROF")
    [ "$inv" = "$tot" ] && pass "G7 present+gap+review == total ($tot)" || fail "G7 counts inconsistent: $inv vs $tot"
    lf=$(jq -r '.licenseReview.total' "$PROF"); lb=$(jq -r '.licenseReview.behavioral' "$PROF")
    { [ "$lf" -ge 1 ] && [ "$lb" -ge 1 ]; } && pass "license-review flag surfaced ($lf total, $lb behavioral-use)" || fail "license flag not surfaced (total=$lf, behavioral=$lb)"
    ld=$(jq -r '.licenseReview.noDerivatives' "$PROF")
    [ "$ld" = "1" ] && grep -q "| No derivatives |" "$WORK/conf_ai-profile.md" \
        && grep -q "1 no-derivatives, " "$WORK/conf_ai-profile.md" \
        && pass "no-derivatives flag counted and labelled in the profile" || fail "no-derivatives flag not surfaced (noDerivatives=$ld)"
    lp=$(jq -r '.licenseReview.proprietary' "$PROF")
    [ "$lp" = "1" ] && grep -q "| Proprietary or commercial |" "$WORK/conf_ai-profile.md" \
        && grep -q "1 proprietary)" "$WORK/conf_ai-profile.md" \
        && pass "proprietary flag counted and labelled in the profile" || fail "proprietary flag not surfaced (proprietary=$lp)"
    # The profile reads components as the NOTICE does (sp_listed): what is nested
    # in a scanned project or a scan target counts, and so does what is nested in
    # an ordinary component, and a malformed property list or license list does
    # not reset the other counts. A scan target keeps its place and is read as
    # any holder, so uncollected data nested in it stays under it, as data of the
    # image; a project is replaced by what it holds, so its data is listed.
    for nm in project target; do
        if [ "$nm" = project ]; then
            holder='{type:"application",name:"proj",version:"1",properties:[{name:"bomlens:source-project",value:"true"}],components:['
            nmode=SOURCE; nextra=3; nnc=2
        else
            holder='{type:"container",name:"img",version:"1",properties:[{name:"bomlens:scan-target",value:"true"}],components:['
            nmode=IMAGE; nextra=2; nnc=1
        fi
        jq ".components += [$holder"'
              {type:"data",name:"child-nc",version:"1",licenses:[{license:{id:"CC-BY-NC-4.0"}}],
               properties:[{name:"bomlens:licenseReview",value:"non-commercial"}]},
              {type:"library",name:"plain",version:"1",components:[
                {type:"library",name:"plain-child",version:"1",licenses:[{license:{id:"CC-BY-NC-4.0"}}],
                 properties:[{name:"bomlens:licenseReview",value:"non-commercial"}]}, "junk", null]}]},
            {type:"library",name:"bad-props",version:"1",properties:["junk"]},
            {type:"library",name:"bad-props2",version:"1",properties:{}},
            {type:"library",name:"bad-lic",version:"1",licenses:"x",properties:[{name:"bomlens:licenseReview",value:"proprietary"}]},
            {type:"library",name:"odd1",version:"1",components:"oops"}]' \
           "$WORK/conf_bom.json" > "$WORK/nest${nm}_bom.json"
        cp "$WORK/conf_conformance.json" "$WORK/nest${nm}_conformance.json"
        MODE=$nmode bash "$LIB/generate-ai-profile.sh" "$WORK/nest${nm}" "demo" >/dev/null 2>&1
        nt=$(jq -r '[.licenseReview.total, .licenseReview.nonCommercial, .licenseReview.proprietary] | join(",")' "$WORK/nest${nm}_ai-profile.json" 2>/dev/null)
        [ "$nt" = "$((lf + nextra)),$nnc,$((lp + 1))" ] && pass "scan $nm: nested flags counted, bad properties tolerated ($nt)" || fail "scan $nm: '$nt', expected $((lf + nextra)),$nnc,$((lp + 1))"
    done
    # The NOTICE's review section and the profile give the same count on this SBOM.
    # The NOTICE counts per license group and merges duplicates, the profile counts
    # one per component, so only a fixture without duplicates is expected to agree.
    cat > "$WORK/agree_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
 {"type":"application","name":"proj","version":"1","properties":[{"name":"bomlens:source-project","value":"true"}],
  "components":[{"type":"data","name":"child-nc","version":"1","licenses":[{"license":{"id":"CC-BY-NC-4.0"}}],
                 "properties":[{"name":"bomlens:licenseReview","value":"non-commercial"}]},
                {"type":"library","name":"plain","version":"1","components":[
                 {"type":"library","name":"plain-child","version":"1","licenses":[{"license":{"id":"CC-BY-ND-4.0"}}],
                  "properties":[{"name":"bomlens:licenseReview","value":"no-derivatives"}]}]}]},
 {"type":"library","name":"top","version":"1","licenses":[{"license":{"name":"Commercial license"}}],
  "properties":[{"name":"bomlens:licenseReview","value":"proprietary"}]}]}
JSON
    cp "$WORK/conf_conformance.json" "$WORK/agree_conformance.json"
    MODE=SOURCE bash "$LIB/generate-ai-profile.sh" "$WORK/agree" "demo" >/dev/null 2>&1
    MODE=SOURCE bash "$LIB/generate-notice.sh" "$WORK/agree_bom.json" "$WORK/agree_notice" "demo" >/dev/null 2>&1
    nn=$(cat "$WORK/agree_notice_NOTICE.txt" 2>/dev/null | sed -n 's/^\[\(behavioral-use\|non-commercial\|no-derivatives\|proprietary\)\] .*(\([0-9]*\) component(s)):$/\2/p' | awk '{s+=$1} END{print s+0}')
    npt=$(jq -r '.licenseReview.total' "$WORK/agree_ai-profile.json" 2>/dev/null)
    [ "$nn" = "3" ] && [ "$npt" = "3" ] && pass "NOTICE review count equals the profile total on the same SBOM ($nn)" || fail "NOTICE review $nn, profile total $npt, expected 3 and 3"
    # A DATASET scan: the scanned dataset is metadata.component (never stamped by
    # normalize-sbom.sh) and a source dataset is a component. Both count.
    cat > "$WORK/ds_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"type":"data","name":"org/ds","version":"1","licenses":[{"license":{"id":"cc-by-nc-4.0"}}],
   "properties":[{"name":"bomlens:dataset:collectedBy","value":"huggingface"}]}},
 "components":[{"type":"data","name":"org/src","version":"1","licenses":[{"license":{"id":"cc-by-nd-4.0"}}]}]}
JSON
    MODE=DATASET bash "$LIB/normalize-sbom.sh" "$WORK/ds_bom.json" >/dev/null 2>&1
    cp "$WORK/conf_conformance.json" "$WORK/ds_conformance.json"
    MODE=DATASET bash "$LIB/generate-ai-profile.sh" "$WORK/ds" "demo" >/dev/null 2>&1
    MODE=DATASET bash "$LIB/generate-notice.sh" "$WORK/ds_bom.json" "$WORK/ds_notice" "demo" >/dev/null 2>&1
    nn=$(cat "$WORK/ds_notice_NOTICE.txt" 2>/dev/null | sed -n 's/^\[\(behavioral-use\|non-commercial\|no-derivatives\|proprietary\)\] .*(\([0-9]*\) component(s)):$/\2/p' | awk '{s+=$1} END{print s+0}')
    dt=$(jq -r '[.licenseReview.total, .licenseReview.nonCommercial, .licenseReview.noDerivatives] | join(",")' "$WORK/ds_ai-profile.json" 2>/dev/null)
    [ "$dt" = "2,1,1" ] && [ "$nn" = "2" ] && pass "DATASET scan: scanned dataset and source dataset counted, same as the NOTICE ($dt, notice $nn)" || fail "DATASET scan: profile '$dt' (want 2,1,1), notice $nn (want 2)"
    # A dataset root whose license name only mentions "non-commercial" inside an
    # MIT name is classified as the NOTICE does (normalized first): no flag.
    cat > "$WORK/dsmit_bom.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"type":"data","name":"org/dsmit","version":"1","licenses":[{"license":{"name":"MIT License (non-commercial use only)"}}],
   "properties":[{"name":"bomlens:dataset:collectedBy","value":"huggingface"}]}},
 "components":[]}
JSON
    cp "$WORK/conf_conformance.json" "$WORK/dsmit_conformance.json"
    MODE=DATASET bash "$LIB/generate-ai-profile.sh" "$WORK/dsmit" "demo" >/dev/null 2>&1
    MODE=DATASET bash "$LIB/generate-notice.sh" "$WORK/dsmit_bom.json" "$WORK/dsmit_notice" "demo" >/dev/null 2>&1
    mt=$(jq -r '.licenseReview.total' "$WORK/dsmit_ai-profile.json" 2>/dev/null)
    if [ "$mt" = "0" ] && [ -f "$WORK/dsmit_notice_NOTICE.txt" ] && ! grep -q "License review needed" "$WORK/dsmit_notice_NOTICE.txt"; then
        pass "DATASET root classified on the normalized license, as in the NOTICE (profile $mt, no NOTICE review)"
    else fail "DATASET normalized-license case: profile total '$mt', NOTICE review section present or file missing"; fi
    xf=$(jq -r '.regulatoryCrosswalk.frameworks | length' "$PROF")
    [ "$xf" -ge 1 ] && pass "profile carries the regulatory crosswalk ($xf framework(s))" || fail "profile lacks the crosswalk"
    grep -q "re-aggregates the conformance and SBOM artifacts" "$WORK/conf_ai-profile.md" && pass "MD states it re-aggregates existing artifacts" || fail "MD lacks the re-aggregation note"
    [ -f "$WORK/conf_ai-profile.html" ] && fail "a separate HTML profile is still written" || pass "no separate HTML profile (the rollup opens the conformance report)"
    grep -q "G7 minimum elements by cluster" "$WORK/conf_conformance.html" && pass "conformance HTML opens with the cluster rollup" || fail "conformance HTML lacks the cluster rollup"
    grep -q "Licenses flagged for review" "$WORK/conf_conformance.html" && pass "conformance HTML carries the license review section" || fail "conformance HTML lacks the license review section"
    # The rollup is built by a jq expression that silently yields [] on error, so
    # assert the table is actually populated and ordered like the G7 registry.
    rollup=$(sed -n '/G7 minimum elements by cluster/,/SBOM format requirements/p' "$WORK/conf_conformance.html")
    rows=$(printf '%s' "$rollup" | grep -c '<tr><td class="grow">')
    [ "$rows" -ge 7 ] && pass "the cluster rollup lists every cluster ($rows rows)" || fail "the cluster rollup is empty or short" "$rows"
    want=$(jq -r '[.clusters[].name] | join("|")' "$LIB/g7-registry.json")
    got=$(printf '%s' "$rollup" | grep -o '<tr><td class="grow">[^<]*</td>' | sed 's/<[^>]*>//g' | paste -sd'|' -)
    [ "$got" = "$want" ] && pass "the cluster rollup follows the registry order" || fail "the cluster rollup order drifted" "$got"
    # The profile lists the closable gaps and delegates the fragments to the
    # conformance report, so the two artifacts stay complementary, not duplicated.
    gi=$(jq -r '.g7.gapItems | length' "$PROF"); gc=$(jq -r '.g7.gap' "$PROF")
    [ "$gi" = "$gc" ] && pass "profile gapItems match the gap count ($gc)" || fail "gapItems=$gi but gap=$gc"
    grep -q "How to close the gaps" "$WORK/conf_ai-profile.md" && pass "MD carries the close-the-gaps section" || fail "MD lacks the close-the-gaps section"
    if grep -q '```json' "$WORK/conf_ai-profile.md"; then
        fail "the profile delegates fragments to the conformance report" "it embedded a fragment itself"
    else
        pass "the profile delegates fragments to the conformance report"
    fi
else
    fail "generate-ai-profile.sh produced no profile for an AI SBOM"
fi

echo "== AI compliance profile self-gates on non-AI SBOMs =="
# A plain conformance report (no G7 checks) must yield no profile at all.
printf '{"project":"x","format":"CycloneDX","result":"pass","checks":[{"id":"spec-version","label":"x","required":true,"status":"pass"}]}' > "$WORK/plain_conformance.json"
echo '{"bomFormat":"CycloneDX","components":[]}' > "$WORK/plain_bom.json"
bash "$LIB/generate-ai-profile.sh" "$WORK/plain" "x" >/dev/null 2>&1
[ ! -f "$WORK/plain_ai-profile.json" ] && pass "no profile written for a non-AI SBOM (self-gated)" || fail "profile wrongly written for a non-AI SBOM"

echo "== ai-risk-knowledge.json: registry integrity =="
KBJ="$LIB/ai-risk-knowledge.json"
jq empty "$KBJ" >/dev/null 2>&1 && pass "ai-risk-knowledge.json is valid JSON" || fail "ai-risk-knowledge.json is not valid JSON"
# The registry claims full coverage of the official HF license tag list; a tag
# without a licenseTerms entry would silently fall to review, so fail loudly.
uncov=$(jq -r '
  def norm($s): ($s | ascii_downcase | gsub("[ ._/-]+"; " "));
  [ .licenseTerms[].ids[]? | norm(.) ] as $ids
  | [ .hfLicenseTags[] | select((norm(.)) as $n | ($ids | index($n)) == null) ] | join(" ")' "$KBJ")
[ -z "$uncov" ] && pass "every HF license tag has a licenseTerms entry" || fail "uncovered HF license tag(s)" "$uncov"
badv=$(jq -r '[ (.licenseTerms[].verdict, .datasetTagSignals[].verdict, .customLicensePatterns[].verdict)
                | select(IN("ok","conditional","caution","review") | not) ] | join(" ")' "$KBJ")
[ -z "$badv" ] && pass "every verdict is in the 4-tier enum" || fail "out-of-enum verdict(s)" "$badv"
badc=$(jq -r '(.conditionLabels | keys) as $L
  | [ .licenseTerms[].conditions[]?.id | select(IN($L[]) | not) ] | unique | join(" ")' "$KBJ")
[ -z "$badc" ] && pass "every condition id has a conditionLabels entry" || fail "unlabeled condition id(s)" "$badc"
bada=$(jq -r '[ .licenseTerms[].conditions[]?.appliesTo[]?
                | select(IN("internal","product","redistribute","outputs-only") | not) ] | unique | join(" ")' "$KBJ")
[ -z "$bada" ] && pass "every appliesTo value is a known usage scenario" || fail "unknown appliesTo value(s)" "$bada"
badm=$(jq -r '[ (.licenseTerms[].match // empty), .customLicensePatterns[].pattern ]
  | map(select((try ("probe" | test(.)) catch null) == null)) | join(" ")' "$KBJ")
[ -z "$badm" ] && pass "every match/pattern regex compiles" || fail "broken regex(es)" "$badm"
badsum=$(jq -r '[ .licenseTerms[]
  | select(((.summary // "") == "") or ((.summary_ko // "") == "")
           or ((.sourceUrl // "") | startswith("https://") | not)) | .key ] | join(" ")' "$KBJ")
[ -z "$badsum" ] && pass "every entry carries summary, summary_ko and an https source" || fail "incomplete entries" "$badsum"
# Every license family license-flags.jq flags for review must also be judged
# here, or the badge and the verdict would disagree about the same license.
famcov=$(jq -r '
  def norm($s): ($s | ascii_downcase | gsub("[ ._/-]+"; " "));
  ["openrail", "llama 3 community license", "gemma", "cc by nc 4 0", "falcon llm license"] as $probes
  | [ .licenseTerms[] ] as $T
  | [ $probes[] | . as $n
      | select(([ $T[] | select((any(.ids[]?; norm(.) == $n))
                                or ((.match // "") as $rx | ($rx != "") and ($n | test($rx)))) ] | length) == 0) ]
  | join(" ")' "$KBJ" 2>&1) || famcov="jq failed: $famcov"
[ -z "$famcov" ] && pass "every license_flag family resolves to a registry entry" || fail "flagged family without a registry entry" "$famcov"

echo "== assess-ai-risk.sh stamps verdicts from the license-terms registry =="
for spec in "Apache-2.0:ok" "llama3.1:conditional" "CC-BY-NC-4.0:caution" "Custom-Weird-License-1.0:review"; do
    lic="${spec%%:*}"; want="${spec##*:}"
    jq --arg l "$lic" '(.components[] | select(.type=="machine-learning-model") | .licenses) = [{"license":{"name":$l}}]' \
        "$FIX/aibom-owasp-1_7.json" > "$WORK/as.json"
    bash "$LIB/assess-ai-risk.sh" "$WORK/as.json" >/dev/null 2>&1
    got=$(jq -r '([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[] | select(.name=="bomlens:assessment:overall") | .value' "$WORK/as.json")
    [ "$got" = "$want" ] && pass "license $lic assessed $want" || fail "license $lic assessed '$got', expected $want"
done
# Worst-of: a known blocker (caution) outranks an unknown license (review).
jq '(.components[] | select(.type=="machine-learning-model") | .licenses) = [{"license":{"name":"CC-BY-NC-4.0"}},{"license":{"name":"Custom-Weird-License-1.0"}}]' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/as.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/as.json" >/dev/null 2>&1
worst=$(jq -r '.components[] | select(.type=="machine-learning-model") | .properties[] | select(.name=="bomlens:assessment:overall") | .value' "$WORK/as.json")
[ "$worst" = "caution" ] && pass "worst-of ranks a known blocker above an unknown license" || fail "worst-of verdict='$worst', expected caution"
# No declared license is review — with the reason saying so.
jq '(.components[] | select(.type=="machine-learning-model")) |= del(.licenses)' "$FIX/aibom-owasp-1_7.json" > "$WORK/as.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/as.json" >/dev/null 2>&1
noli=$(jq -r '([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[] | select(.name=="bomlens:assessment:reasons") | .value' "$WORK/as.json")
case "$noli" in *"no license declared"*) pass "a model without a license falls to review with the reason recorded" ;; *) fail "no-license reason='$noli'" ;; esac

# REPORT_LANG=ko localizes the connective wording BomLens writes around the
# reason (axis names, verdict words), never the registry's own license-family
# name or an identifier — same split generate-risk-report.sh makes for its
# tables. Default (unset) must stay byte-identical to the English above; that
# is the case just tested, so this only has to prove ko diverges correctly.
jq --arg l "CC-BY-NC-4.0" '(.components[] | select(.type=="machine-learning-model") | .licenses) = [{"license":{"name":$l}}]' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/as_ko.json"
REPORT_LANG=ko AI_USAGE_CONTEXT=product bash "$LIB/assess-ai-risk.sh" "$WORK/as_ko.json" >/dev/null 2>&1
ko_reason=$(jq -r '.components[] | select(.type=="machine-learning-model") | .properties[] | select(.name=="bomlens:assessment:reasons") | .value' "$WORK/as_ko.json")
case "$ko_reason" in
    *"CC-BY-NC-4.0"*"제품 탑재"*"주의"*) pass "ko reason keeps the license id, localizes usage + verdict words" ;;
    *) fail "ko reason='$ko_reason'" ;;
esac
case "$ko_reason" in
    *"for product use"*|*"(caution"*) fail "ko reason still carries English connective wording" "$ko_reason" ;;
    *) pass "no leftover English connective wording in the ko reason" ;;
esac
# The verdict WORD in the reason text matches the grade badge word the web UI
# renders for "caution" (models.gradeCaution) — so the same finding never
# reads as two different things depending on whether it is seen as a badge or
# as reason text (this is the whole point of routing both through VW/GRADE_TONE
# ordering rather than letting them drift independently). It sits at the close
# of the usage-scenario parenthetical ("... 시 주의)"), not alone in its own.
case "$ko_reason" in *"주의)"*) pass "the ko verdict word matches the web UI's caution grade label" ;; *) fail "ko reason='$ko_reason'" ;; esac
# A model without a license, in ko: same fact, localized.
jq '(.components[] | select(.type=="machine-learning-model")) |= del(.licenses)' "$FIX/aibom-owasp-1_7.json" > "$WORK/as_ko2.json"
REPORT_LANG=ko bash "$LIB/assess-ai-risk.sh" "$WORK/as_ko2.json" >/dev/null 2>&1
ko_noli=$(jq -r '([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[] | select(.name=="bomlens:assessment:reasons") | .value' "$WORK/as_ko2.json")
case "$ko_noli" in *"라이선스 미선언"*"검토 필요"*) pass "ko no-license reason is fully localized" ;; *) fail "ko no-license reason='$ko_noli'" ;; esac
# A garbage REPORT_LANG reads as English, the same normalization
# generate-risk-report.sh applies — never aborts the assessment.
jq '(.components[] | select(.type=="machine-learning-model")) |= del(.licenses)' "$FIX/aibom-owasp-1_7.json" > "$WORK/as_bad.json"
REPORT_LANG=fr bash "$LIB/assess-ai-risk.sh" "$WORK/as_bad.json" >/dev/null 2>&1
bad_reason=$(jq -r '([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[] | select(.name=="bomlens:assessment:reasons") | .value' "$WORK/as_bad.json")
case "$bad_reason" in *"no license declared"*) pass "an unrecognised REPORT_LANG falls back to English" ;; *) fail "bad-lang reason='$bad_reason'" ;; esac

# Dataset (data) components are assessed too; an unresolved dataset without a
# license reads review, never a guessed verdict.
cp "$FIX/aibom-datasets-1_7.json" "$WORK/asds.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/asds.json" >/dev/null 2>&1
dsv=$(jq -r '.components[] | select(.type=="data" and .name=="org/open-ds") | .properties[] | select(.name=="bomlens:assessment:overall") | .value' "$WORK/asds.json")
[ "$dsv" = "conditional" ] && pass "a cc-by-sa dataset assesses conditional (share-alike)" || fail "dataset verdict='$dsv', expected conditional"
unv=$(jq -r '.components[] | select(.type=="data") | select((.properties // []) | any(.name=="bomlens:dataset:unresolved")) | .properties[] | select(.name=="bomlens:assessment:overall") | .value' "$WORK/asds.json")
[ "$unv" = "review" ] && pass "an unresolved dataset assesses review" || fail "unresolved dataset verdict='$unv', expected review"
# Idempotent: a second run leaves exactly one property set.
bash "$LIB/assess-ai-risk.sh" "$WORK/asds.json" >/dev/null 2>&1
ncnt=$(jq '[([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[] | select(.name=="bomlens:assessment:overall")] | length' "$WORK/asds.json")
[ "$ncnt" = "1" ] && pass "assessing twice is idempotent" || fail "after re-run: $ncnt overall properties, expected 1"
# A plain SBOM is untouched (self-gate), so ANALYZE of a non-AI SBOM is a no-op.
printf '{"bomFormat":"CycloneDX","components":[{"type":"library","name":"x","licenses":[{"license":{"id":"MIT"}}]}]}' > "$WORK/asplain.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/asplain.json" >/dev/null 2>&1
pl=$(jq '[.components[].properties[]? | select(.name | startswith("bomlens:assessment:"))] | length' "$WORK/asplain.json")
[ "$pl" = "0" ] && pass "a plain SBOM gets no assessment properties (self-gated)" || fail "plain SBOM gained $pl assessment properties"

echo "== AI profile carries the model risk assessment =="
cp "$WORK/conf_conformance.json" "$WORK/assessprof_conformance.json"
jq '(.components[] | select(.type=="machine-learning-model") | .licenses) = [{"license":{"name":"llama3.1"}}]' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/assessprof_bom.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/assessprof_bom.json" >/dev/null 2>&1
bash "$LIB/generate-ai-profile.sh" "$WORK/assessprof" "demo" >/dev/null 2>&1
APROF="$WORK/assessprof_ai-profile.json"
am=$(jq -r '.riskAssessment.models | length' "$APROF" 2>/dev/null)
[ "$am" = "1" ] && pass "profile JSON carries the assessed model" || fail "riskAssessment.models=$am, expected 1"
ac=$(jq -r '.riskAssessment.counts.conditional' "$APROF")
[ "$ac" = "1" ] && pass "profile counts the conditional verdict" || fail "counts.conditional=$ac, expected 1"
asum=$(jq -r '(.riskAssessment.counts | .ok + .conditional + .caution + .review)' "$APROF")
[ "$asum" = "$am" ] && pass "verdict counts add up to the model count" || fail "counts sum=$asum, models=$am"
grep -q "## Model risk assessment" "$WORK/assessprof_ai-profile.md" && pass "MD carries the assessment section" || fail "MD lacks the assessment section"
grep -q "not legal advice" "$WORK/assessprof_ai-profile.md" && pass "MD opens the section with the disclaimer" || fail "MD lacks the disclaimer"
grep -q "conditions:" "$WORK/assessprof_ai-profile.md" && pass "a non-ok model lists its conditions" || fail "MD lacks the condition list"
grep -q "https://www.llama.com/license/" "$WORK/assessprof_ai-profile.md" && pass "the verdict links its license source" || fail "MD lacks the license source link"
# An SBOM that was never assessed (no bomlens:assessment:*) yields no section.
grep -q "## Model risk assessment" "$WORK/conf_ai-profile.md" && fail "an unassessed SBOM still grew an assessment section" || pass "no assessment section without assessment properties"

echo "== ko AI profile localizes the assessment while the JSON stays English =="
cp "$WORK/assessprof_conformance.json" "$WORK/koassess_conformance.json"
cp "$WORK/assessprof_bom.json" "$WORK/koassess_bom.json"
REPORT_LANG=ko bash "$LIB/generate-ai-profile.sh" "$WORK/koassess" "demo" >/dev/null 2>&1
grep -q "## 모델 위험 판정" "$WORK/koassess_ai-profile.md" && pass "ko assessment heading is Korean" || fail "ko assessment heading not localized"
grep -q "법적 자문이 아닌 안내" "$WORK/koassess_ai-profile.md" && pass "ko disclaimer is Korean" || fail "ko disclaimer not localized"
grep -q "조건부 사용" "$WORK/koassess_ai-profile.md" && pass "ko verdict labels are Korean" || fail "ko verdict labels not localized"
if diff <(jq 'del(.generatedAt)' "$APROF") <(jq 'del(.generatedAt)' "$WORK/koassess_ai-profile.json") >/dev/null 2>&1; then
    pass "ko assessment JSON == en assessment JSON (contract stays English)"
else
    fail "ko assessment JSON diverged from the English JSON"
fi

echo "== a usage scenario tailors the verdict to how the model will be used =="
mkusage() {  # $1 license, $2 ctx -> verdict on stdout
    jq --arg l "$1" '(.components[] | select(.type=="machine-learning-model") | .licenses) = [{"license":{"name":$l}}]' \
        "$FIX/aibom-owasp-1_7.json" > "$WORK/uc.json"
    AI_USAGE_CONTEXT="$2" bash "$LIB/assess-ai-risk.sh" "$WORK/uc.json" >/dev/null 2>&1
    jq -r '([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | .properties[] | select(.name=="bomlens:assessment:overall") | .value' "$WORK/uc.json"
}
[ "$(mkusage CC-BY-NC-4.0 internal)" = "conditional" ] && pass "CC-BY-NC for internal use reads conditional" || fail "CC-BY-NC internal verdict wrong"
[ "$(mkusage CC-BY-NC-4.0 product)" = "caution" ] && pass "CC-BY-NC for product use reads caution" || fail "CC-BY-NC product verdict wrong"
[ "$(mkusage cc-by-4.0 internal)" = "ok" ] && pass "an attribution-only license with no internal conditions reads ok" || fail "CC-BY internal verdict wrong"
uctx=$(jq -r '([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | [.properties[] | select(.name=="bomlens:assessment:usageContext") | .value] | first // "unset"' "$WORK/uc.json")
[ "$uctx" = "internal" ] && pass "the scenario is stamped as usageContext" || fail "usageContext='$uctx'"
[ "$(mkusage CC-BY-NC-4.0 '')" = "caution" ] && pass "no scenario judges the full terms" || fail "unset scenario verdict wrong"
[ "$(mkusage CC-BY-NC-4.0 partytime)" = "caution" ] && pass "an unknown scenario is dropped, not guessed at" || fail "unknown scenario verdict wrong"
uctx2=$(jq -r '([.metadata.component // empty] + [.components[]?])[] | select(.type=="machine-learning-model") | [.properties[] | select(.name=="bomlens:assessment:usageContext") | .value] | first // "unset"' "$WORK/uc.json")
[ "$uctx2" = "unset" ] && pass "an unknown scenario stamps no usageContext" || fail "usageContext='$uctx2' after unknown scenario"

echo "== the profile states the scenario and lists only its binding conditions =="
cp "$WORK/conf_conformance.json" "$WORK/ucprof_conformance.json"
jq '(.components[] | select(.type=="machine-learning-model") | .licenses) = [{"license":{"name":"llama3.1"}}]' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/ucprof_bom.json"
AI_USAGE_CONTEXT=product bash "$LIB/assess-ai-risk.sh" "$WORK/ucprof_bom.json" >/dev/null 2>&1
bash "$LIB/generate-ai-profile.sh" "$WORK/ucprof" "demo" >/dev/null 2>&1
[ "$(jq -r '.riskAssessment.usageContext' "$WORK/ucprof_ai-profile.json")" = "product" ] && pass "profile JSON carries the usage scenario" || fail "profile usageContext missing"
grep -q "Assessed for the product usage scenario" "$WORK/ucprof_ai-profile.md" && pass "MD states the scenario the verdict was judged for" || fail "MD lacks the scenario line"
# naming-rule binds only redistribution, so a product assessment must not list it.
if jq -e '.riskAssessment.models[0].conditions | any(.id == "naming-rule")' "$WORK/ucprof_ai-profile.json" >/dev/null 2>&1; then
    fail "a redistribute-only condition leaked into the product scenario"
else
    pass "conditions are filtered to the ones binding the scenario"
fi
jq -e '.riskAssessment.models[0].conditions | any(.id == "mau-threshold")' "$WORK/ucprof_ai-profile.json" >/dev/null 2>&1 \
    && pass "conditions binding the scenario are kept" || fail "mau-threshold missing from the product scenario"
cp "$WORK/ucprof_conformance.json" "$WORK/koucprof_conformance.json"
cp "$WORK/ucprof_bom.json" "$WORK/koucprof_bom.json"
REPORT_LANG=ko bash "$LIB/generate-ai-profile.sh" "$WORK/koucprof" "demo" >/dev/null 2>&1
grep -q "제품 탑재 사용 기준으로 판정" "$WORK/koucprof_ai-profile.md" && pass "ko MD localizes the scenario line" || fail "ko scenario line not localized"

echo "== the risk report rolls up the assessment counts =="
jq '(.components[] | select(.type=="machine-learning-model") | .licenses) = [{"license":{"name":"llama3.1"}}]' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/rr_bom.json"
bash "$LIB/assess-ai-risk.sh" "$WORK/rr_bom.json" >/dev/null 2>&1
bash "$LIB/generate-risk-report.sh" "$WORK/rr" "demo" >/dev/null 2>&1
grep -q "AI model risk assessment" "$WORK/rr_risk-report.md" && pass "risk report MD carries the assessment section (en default)" || fail "risk report lacks the assessment section"
grep -q "not legal advice" "$WORK/rr_risk-report.md" && pass "risk report repeats the disclaimer (en default)" || fail "risk report lacks the disclaimer"
grep -q "AI model risk assessment" "$WORK/rr_risk-report.html" && pass "risk report HTML carries the assessment section (en default)" || fail "risk report HTML lacks the section"
# REPORT_LANG=ko localizes the same section and disclaimer.
REPORT_LANG=ko bash "$LIB/generate-risk-report.sh" "$WORK/rr" "demo" >/dev/null 2>&1
grep -q "AI 모델 위험 판정" "$WORK/rr_risk-report.md" && pass "ko risk report localizes the assessment section" || fail "ko risk report section not localized"
grep -q "법적 자문이 아닌 안내" "$WORK/rr_risk-report.md" && pass "ko risk report localizes the disclaimer" || fail "ko risk report disclaimer not localized"
grep -q 'lang="ko"' "$WORK/rr_risk-report.html" && pass "ko risk report HTML sets lang=ko" || fail "ko risk report HTML lang not set"
# A plain software SBOM must not grow the section.
printf '{"bomFormat":"CycloneDX","components":[{"type":"library","name":"x"}]}' > "$WORK/plainrr_bom.json"
bash "$LIB/generate-risk-report.sh" "$WORK/plainrr" "x" >/dev/null 2>&1
if grep -q "AI model risk assessment" "$WORK/plainrr_risk-report.md" 2>/dev/null; then
    fail "the assessment section appeared for a plain software SBOM"
else
    pass "no assessment section for a plain software SBOM"
fi

echo "== generate-notice.sh flags AI restrictive licenses for review =="
bash "$LIB/generate-notice.sh" "$FIX/notice-ai-licenses.json" "$WORK/rev" "demo" >/dev/null 2>&1
RTXT="$WORK/rev_NOTICE.txt"
if [ -f "$RTXT" ] && grep -q "License review needed" "$RTXT"; then
    pass "NOTICE has a license-review section"
    grep -q "behavioral-use" "$RTXT" && grep -q "Llama" "$RTXT" && pass "Llama community license flagged behavioral-use" || fail "Llama not flagged behavioral-use"
    grep -q "non-commercial" "$RTXT" && grep -q "CC-BY-NC-4.0" "$RTXT" && pass "CC-BY-NC flagged non-commercial" || fail "CC-BY-NC not flagged non-commercial"
    grep -q "^\[no-derivatives\] CC-BY-ND-4.0" "$RTXT" && pass "CC-BY-ND flagged no-derivatives" || fail "CC-BY-ND not flagged no-derivatives"
    # An ordinary MIT component must NOT land in the review section.
    if awk '/License review needed/{f=1} /SPDX standard/{f=0} f&&/ordinary-lib/{bad=1} END{exit !bad}' "$RTXT"; then
        fail "MIT component wrongly listed for review"
    else
        pass "ordinary MIT component not flagged"
    fi
else
    fail "NOTICE has no license-review section for restrictive licenses"
fi

echo "== a normal (non-AI) NOTICE has no review section =="
bash "$LIB/generate-notice.sh" "$FIX/license-aliases.json" "$WORK/norm" "x" >/dev/null 2>&1
if grep -q "License review needed" "$WORK/norm_NOTICE.txt" 2>/dev/null; then
    fail "review section appeared for a normal software scan"
else
    pass "no review section for a normal software scan"
fi

echo "== enrichment makes the model the document's subject =="
# The generator writes its own scan job into metadata.component and leaves the
# model under components[], so the document claims to describe a generator run.
# Enrichment promotes the model and drops the job; the generator itself stays
# named in metadata.tools, and the dependency root — which the generator keys on
# an id it never defines — folds into the model's own entry.
cp "$FIX/aibom-owasp-1_7.json" "$WORK/promote.json"
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/promote.json" google-bert/bert-base-uncased >/dev/null 2>&1
proot=$(jq -r '.metadata.component | "\(.type)|\(.name)"' "$WORK/promote.json")
[ "$proot" = "machine-learning-model|bert-base-uncased" ] && pass "the model is the document's component" || fail "metadata.component='$proot'"
pjob=$(jq -r '[.. | objects | select(.name? // "" | startswith("job-")) | .name] | length' "$WORK/promote.json")
[ "$pjob" -eq 0 ] && pass "the generator's scan job is gone from the document" || fail "job components left=$pjob"
ptool=$(jq -r '[.metadata.tools.components[]?.name] | join(",")' "$WORK/promote.json")
case "$ptool" in *owasp-aibom-generator*) pass "the generator stays named in metadata.tools" ;; *) fail "tools='$ptool'" ;; esac
pmodelref=$(jq -r '.metadata.component."bom-ref"' "$WORK/promote.json")
pdeps=$(jq -r --arg r "$pmodelref" '[.dependencies[]? | select(.ref==$r)] | length' "$WORK/promote.json")
[ "$pdeps" -eq 1 ] && pass "the subject has its own dependency entry" || fail "dependency entries for the subject=$pdeps, expected 1"
# Every ref must resolve to something the document defines; a dangling ref reads
# as a component the consumer failed to find.
pbad=$(jq -r '([.metadata.component."bom-ref"] + [.components[]?."bom-ref"] | map(select(. != null))) as $defined
  | [ .dependencies[]? | (.ref, (.dependsOn[]? )) ] | map(select(($defined | index(.)) == null)) | length' "$WORK/promote.json")
[ "$pbad" -eq 0 ] && pass "no dependency reference dangles after promotion" || fail "dangling refs=$pbad"
# A model already at the root is left alone.
jq '{bomFormat, specVersion, version, metadata: (.metadata + {component: (.components[0])}), components: [], dependencies: []}' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/already.json"
before=$(jq -S -c '.metadata.component' "$WORK/already.json")
ENRICH_CDXGEN=false PYTHONPATH="$WORK/hfstub" \
    bash "$LIB/enrich-aibom.sh" "$WORK/already.json" google-bert/bert-base-uncased >/dev/null 2>&1
after=$(jq -S -c '.metadata.component | {type, name, "bom-ref": .["bom-ref"]}' "$WORK/already.json")
case "$after" in *bert-base-uncased*) pass "a model already at the root stays the subject" ;; *) fail "root after enrichment='$after' (was $before)" ;; esac

echo "== a document with nothing to relate does not fail the graph check =="
# The dependency-graph check is mandatory, and rightly so for a package SBOM. An
# AI SBOM whose subject is one model and whose card declares no datasets has no
# parts to relate: components[] is empty, so an edge cannot exist. Failing it
# there measures the absence of parts rather than the quality of the document —
# and it used to pass only because the generator emitted a root edge keyed on an
# id nothing defined. A model that does declare datasets still needs its edges.
jq '{bomFormat, specVersion, version,
     metadata: (.metadata + {component: (.components[0])}),
     components: [],
     dependencies: [{"ref": (.components[0]["bom-ref"]), "dependsOn": []}]}' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/solo_bom.json"
bash "$LIB/validate-sbom.sh" "$WORK/solo_bom.json" "$WORK/solo" "solo" >/dev/null 2>&1
sres=$(jq -r '.result' "$WORK/solo_conformance.json")
strans=$(jq -r '.checks[] | select(.id=="transitive") | "\(.status)|\(.detail)"' "$WORK/solo_conformance.json")
[ "$sres" = "pass" ] && pass "a subject with no parts does not fail conformance" || fail "result='$sres', expected pass"
[ "$strans" = "warn|nothing to relate" ] && pass "the graph check warns with nothing to relate" || fail "transitive='$strans'"
# Such a check is marked not-applicable: neither met nor a gap a reader can close,
# and outside the coverage denominator. Crediting it as a pass would rank a
# document that declares no parts above one that declares them and is measured.
snak=$(jq -r '.checks[] | select(.id=="transitive") | .naKind // ""' "$WORK/solo_conformance.json")
[ "$snak" = "not-applicable" ] && pass "an unmeasurable check is marked not-applicable" || fail "naKind='$snak'"
slic=$(jq -r '.checks[] | select(.id=="license") | "\(.status)|\(.naKind // "")"' "$WORK/solo_conformance.json")
shash=$(jq -r '.checks[] | select(.id=="hash") | "\(.status)|\(.naKind // "")"' "$WORK/solo_conformance.json")
{ [ "$slic" = "warn|not-applicable" ] && [ "$shash" = "warn|not-applicable" ]; } && pass "coverage checks with an empty denominator are not-applicable" || fail "license='$slic' hash='$shash'"
# A not-applicable check must not be reported as needing human review either: a
# reviewer has nothing to look at.
snar=$(jq -r '[.checks[] | select((.naKind // "")=="not-applicable")] | length' "$WORK/solo_conformance.json")
[ "$snar" -ge 8 ] && pass "every empty-denominator check is marked ($snar of them)" || fail "not-applicable count=$snar, expected at least 8"
grep -q "해당 없음" "$WORK/solo_conformance.md" 2>/dev/null && fail "the English report should not carry the Korean label" || pass "the English report keeps its own wording"
# The graph check counts package components: a dataset alone is nothing to
# relate, while two packages with no edges still fail.
jq '{bomFormat, specVersion, version,
     metadata: (.metadata + {component: (.components[0])}),
     components: [{"type":"data","name":"org/ds","bom-ref":"dataset:org/ds"}],
     dependencies: []}' "$FIX/aibom-owasp-1_7.json" > "$WORK/dsonly_bom.json"
bash "$LIB/validate-sbom.sh" "$WORK/dsonly_bom.json" "$WORK/dsonly" "dsonly" >/dev/null 2>&1
dtrans=$(jq -r '.checks[] | select(.id=="transitive") | "\(.status)|\(.naKind // "")"' "$WORK/dsonly_conformance.json")
[ "$dtrans" = "warn|not-applicable" ] && pass "a dataset with no edges is not a graph gap" || fail "transitive='$dtrans', expected warn|not-applicable"
jq '{bomFormat, specVersion, version,
     metadata: (.metadata + {component: (.components[0])}),
     components: [{"type":"library","name":"torch","version":"2.5.1","purl":"pkg:pypi/torch@2.5.1","bom-ref":"pkg:pypi/torch@2.5.1"},
                  {"type":"library","name":"numpy","version":"2.1.0","purl":"pkg:pypi/numpy@2.1.0","bom-ref":"pkg:pypi/numpy@2.1.0"}],
     dependencies: []}' "$FIX/aibom-owasp-1_7.json" > "$WORK/parts_bom.json"
bash "$LIB/validate-sbom.sh" "$WORK/parts_bom.json" "$WORK/parts" "parts" >/dev/null 2>&1
ptrans=$(jq -r '.checks[] | select(.id=="transitive") | .status' "$WORK/parts_conformance.json")
[ "$ptrans" = "fail" ] && pass "a document with two packages and no edges still fails" || fail "transitive='$ptrans' with two packages, expected fail"

echo "== performance metrics on a root model satisfy the KPI element =="
# The registry subject reaches both places, but this one element spelled out its
# own path over components[] — so once the model became the document's subject,
# a card with an evaluation table could never satisfy it.
jq '.metadata.component = (.components[0]
      | .modelCard.quantitativeAnalysis.performanceMetrics = [{"type":"accuracy","value":"97.1"}])
    | .components = []
    | .dependencies = [{"ref": .metadata.component["bom-ref"], "dependsOn": []}]' \
    "$FIX/aibom-owasp-1_7.json" > "$WORK/kpi_bom.json"
bash "$LIB/validate-sbom.sh" "$WORK/kpi_bom.json" "$WORK/kpi" "kpi" >/dev/null 2>&1
kst=$(jq -r '.checks[] | select(.id=="g7-kpi-operational") | .status' "$WORK/kpi_conformance.json")
[ "$kst" = "pass" ] && pass "operational KPIs are read from the document subject" || fail "g7-kpi-operational='$kst', expected pass"

echo "== a model named as the document's own component is treated as one =="
# CycloneDX puts the subject of the document in metadata.component. The AIBOM
# generator does not: it leaves the model in components[] and fills the root with
# its scan job. A supplier SBOM that follows the spec used to fall through every
# model lookup, so it got no G7 checks, no risk assessment and no AI profile at
# all. The same fixture, with the model moved to the root, must read the same.
jq '{bomFormat, specVersion, version,
     metadata: (.metadata + {component: (.components[0])}),
     components: []}' "$FIX/aibom-owasp-1_7.json" > "$WORK/rootmodel_bom.json"
bash "$LIB/validate-sbom.sh" "$WORK/rootmodel_bom.json" "$WORK/rootmodel" "rootmodel" >/dev/null 2>&1
rg7=$(jq '[.checks[] | select(.id|startswith("g7-"))] | length' "$WORK/rootmodel_conformance.json")
[ "$rg7" -eq 51 ] && pass "the G7 elements are measured against a root model component" || fail "G7 checks=$rg7, expected 51"
rname=$(jq -r '[.checks[] | select(.id=="g7-model-name") | .status] | first // ""' "$WORK/rootmodel_conformance.json")
[ "$rname" = "pass" ] && pass "the root model satisfies the model-name element" || fail "g7-model-name='$rname', expected pass"
bash "$LIB/assess-ai-risk.sh" "$WORK/rootmodel_bom.json" >/dev/null 2>&1
rov=$(jq -r '[.metadata.component.properties[]? | select(.name=="bomlens:assessment:overall") | .value] | first // ""' "$WORK/rootmodel_bom.json")
[ -n "$rov" ] && pass "the root model carries an assessment verdict ($rov)" || fail "no bomlens:assessment:overall on the root model"
bash "$LIB/generate-ai-profile.sh" "$WORK/rootmodel" "rootmodel" >/dev/null 2>&1
rprof=$(jq -r '.riskAssessment.models | length' "$WORK/rootmodel_ai-profile.json" 2>/dev/null || echo 0)
[ "$rprof" -eq 1 ] && pass "the AI profile lists the root model" || fail "profile models=$rprof, expected 1"
# The AIBOM generator's own shape must keep working unchanged: same fixture, model
# in components[], scan job at the root.
bash "$LIB/validate-sbom.sh" "$FIX/aibom-owasp-1_7.json" "$WORK/genshape" "genshape" >/dev/null 2>&1
gg7=$(jq '[.checks[] | select(.id|startswith("g7-"))] | length' "$WORK/genshape_conformance.json")
[ "$gg7" -eq 51 ] && pass "the generator's own shape still gets the G7 elements" || fail "G7 checks=$gg7 on the generator shape, expected 51"

echo "== G7 registry: Korean labels/cluster names cover every element/cluster =="
# Drift guard mirroring the crosswalk one: the ko reports look up label_ko by id
# and name_ko by cluster id, so a new element/cluster without a Korean string
# would silently render English. Fail here so ko strings cannot drift.
REG="$LIB/g7-registry.json"
miss_lk=$(jq -r '[.clusters[].elements[] | select(has("label") and ((.label_ko // "")==""))] | length' "$REG")
[ "$miss_lk" = "0" ] && pass "every element with a label has a non-empty label_ko" || fail "$miss_lk G7 element(s) missing label_ko"
miss_nk=$(jq -r '[.clusters[] | select(((.name // "")=="") or ((.name_ko // "")==""))] | length' "$REG")
[ "$miss_nk" = "0" ] && pass "every cluster has a name and name_ko" || fail "$miss_nk cluster(s) missing name/name_ko"

echo "== report string catalog is valid and has no unfilled placeholders in ko output =="
CAT="$LIB/i18n/report-strings.ko.json"
jq empty "$CAT" >/dev/null 2>&1 && pass "report-strings.ko.json is valid JSON" || fail "report-strings.ko.json is not valid JSON"

echo "== ko conformance report renders Korean while the JSON stays English =="
REPORT_LANG=ko bash "$LIB/validate-sbom.sh" "$FIX/aibom-owasp-1_7.json" "$WORK/koconf" "bert-base-uncased" >/dev/null 2>&1
# JSON is a contract: it must match the English JSON byte-for-byte (bar the timestamp).
if diff <(jq 'del(.generatedAt)' "$CONF") <(jq 'del(.generatedAt)' "$WORK/koconf_conformance.json") >/dev/null 2>&1; then
    pass "ko conformance JSON == en conformance JSON (contract stays English)"
else
    fail "ko conformance JSON diverged from the English JSON"
fi
grep -q '<html lang="ko">' "$WORK/koconf_conformance.html" && pass "ko conformance HTML sets lang=ko" || fail "ko conformance HTML lang is not ko"
grep -q '<h1>적합성 검사 보고서</h1>' "$WORK/koconf_conformance.html" && pass "ko conformance HTML h1 is Korean" || fail "ko conformance HTML h1 not localized"
grep -q '모델 라이선스' "$WORK/koconf_conformance.md" && pass "ko conformance MD localizes a G7 element label" || fail "ko conformance MD label not localized"
grep -q '사람 검토 필요' "$WORK/koconf_conformance.md" && pass "ko conformance MD localizes a review detail" || fail "ko conformance MD detail not localized"
# Data/identifiers must survive verbatim in the ko report.
grep -q 'Apache-2.0' "$WORK/koconf_conformance.md" && pass "ko conformance keeps the license id verbatim" || fail "ko conformance dropped the license id"
grep -q '✅' "$WORK/koconf_conformance.md" && pass "ko conformance keeps the status emoji" || fail "ko conformance dropped the status emoji"
# The English default must be untouched (same fixture, no REPORT_LANG).
grep -q '<h1>Conformance check report</h1>' "$WORK/conf_conformance.html" && pass "en (default) conformance stays English" || fail "en default conformance drifted"

echo "== ko AI compliance profile renders Korean while the JSON stays English =="
cp "$WORK/conf_bom.json" "$WORK/koconf_bom.json" 2>/dev/null
REPORT_LANG=ko bash "$LIB/generate-ai-profile.sh" "$WORK/koconf" "demo" >/dev/null 2>&1
if [ -f "$WORK/koconf_ai-profile.json" ]; then
    grep -q '클러스터별 G7 최소 요소' "$WORK/koconf_conformance.html" && pass "ko conformance HTML localizes the cluster rollup" || fail "ko cluster rollup not localized"
    grep -q '검토 대상 라이선스' "$WORK/koconf_conformance.html" && pass "ko conformance HTML localizes the license section" || fail "ko license section not localized"
    { grep -q '변경 금지 1, ' "$WORK/koconf_ai-profile.md" && grep -q '| 변경 금지 |' "$WORK/koconf_ai-profile.md"; } \
        && pass "ko profile labels the no-derivatives flag" || fail "ko profile no-derivatives label missing"
    { grep -q '상용 또는 독점 1)' "$WORK/koconf_ai-profile.md" && grep -q '| 상용 또는 독점 |' "$WORK/koconf_ai-profile.md"; } \
        && pass "ko profile labels the proprietary flag" || fail "ko profile proprietary label missing"
    REPORT_LANG=ko bash "$LIB/validate-sbom.sh" "$WORK/conf_bom.json" "$WORK/kond" "demo" >/dev/null 2>&1
    grep -q '<td>변경 금지</td>' "$WORK/kond_conformance.html" \
        && pass "ko conformance labels the no-derivatives flag" || fail "ko conformance no-derivatives label missing"
    grep -q '클러스터별 G7 최소 요소' "$WORK/koconf_ai-profile.md" && pass "ko profile cluster heading is Korean" || fail "ko profile heading not localized"
    grep -qE '^\| (메타데이터|모델|인프라) ' "$WORK/koconf_ai-profile.md" && pass "ko profile localizes cluster display names (name_ko)" || fail "ko profile cluster names not localized"
    if diff <(jq 'del(.generatedAt)' "$WORK/conf_ai-profile.json") <(jq 'del(.generatedAt)' "$WORK/koconf_ai-profile.json") >/dev/null 2>&1; then
        pass "ko profile JSON == en profile JSON (contract stays English)"
    else
        fail "ko profile JSON diverged from the English JSON"
    fi
else
    fail "ko profile produced no output"
fi

echo "== figshare: a published dataset item becomes a data component =="
# Research data lives where the paper put it, which for a lot of science is a
# repository like Figshare rather than a model hub. The mapping is a
# transcription of fields the item already carries, so these cases exercise it
# without the network: the reference forms a person would paste, and the shape
# the item turns into.
FS_PY="$LIB/scan-figshare.py"
fs_call() {
    python3 - "$FS_PY" "$@" <<'PYEOF'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("fs", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
op = sys.argv[2]
if op == "ref":
    try:
        item, version = mod.parse_reference(sys.argv[3])
        print(f"{item}:{version or '-'}")
    except mod.FigshareError:
        print("error")
elif op == "component":
    item = json.load(open(sys.argv[3]))
    print(json.dumps(mod.component(item, "test"), ensure_ascii=False))
PYEOF
}

for pair in \
    "33412285|33412285:-" \
    "https://figshare.com/articles/dataset/Title/33412285|33412285:-" \
    "https://figshare.com/articles/dataset/Title/33412285/2|33412285:2" \
    "10.6084/m9.figshare.33413521.v1|33413521:1" \
    "https://api.figshare.com/v2/articles/33412285|33412285:-" \
    "not-a-reference|error"; do
    ref="${pair%%|*}"; want="${pair##*|}"
    got="$(fs_call ref "$ref")"
    if [ "$got" = "$want" ]; then
        pass "reference '$ref' reads as $want"
    else
        fail "reference '$ref' read as '$got', expected '$want'"
    fi
done

# The item as the public endpoint returns it, trimmed to the fields that map.
cat > "$WORK/fs-item.json" <<'ITEMEOF'
{"id": 33412285, "title": "SS-Cu-Ti study dataset", "version": 1,
 "doi": "10.25916/sut.33412285.v1", "defined_type_name": "dataset",
 "figshare_url": "https://figshare.com/articles/dataset/x/33412285",
 "license": {"value": 1, "name": "CC BY 4.0", "url": "https://creativecommons.org/licenses/by/4.0/"},
 "authors": [{"full_name": "Jiawei Wang"}],
 "files": [{"name": "a.png", "computed_md5": "7b8123ec815a365c6f4d2cd8e8796583"},
           {"name": "b.csv", "computed_md5": "aa8123ec815a365c6f4d2cd8e8796584"}]}
ITEMEOF
fs_call component "$WORK/fs-item.json" > "$WORK/fs-comp.json"

if jq -e '.type == "data" and .name == "SS-Cu-Ti study dataset" and .version == "v1"' \
   "$WORK/fs-comp.json" >/dev/null; then
    pass "the item becomes a data component with its title and version"
else
    fail "component shape wrong: $(jq -c '{type,name,version}' "$WORK/fs-comp.json")"
fi

# A CC deed is placed from its url, which is what says whether the data can be
# used commercially at all.
got=$(jq -r '.licenses[0].license.id // ""' "$WORK/fs-comp.json")
[ "$got" = "CC-BY-4.0" ] && pass "the licence is placed as an SPDX id" \
    || fail "licence read as '$got', expected CC-BY-4.0"

got=$(jq -r '[.hashes[] | select(.alg == "MD5")] | length' "$WORK/fs-comp.json")
[ "$got" = "2" ] && pass "per-file digests are carried as MD5 hashes" \
    || fail "hashes=$got, expected 2"

if jq -e '[.properties[] | select(.name == "bomlens:dataset:collectedBy") | .value] == ["figshare"]
      and ([.properties[] | select(.name == "bomlens:dataset:doi") | .value] | length == 1)' \
   "$WORK/fs-comp.json" >/dev/null; then
    pass "the repository and the DOI are recorded"
else
    fail "collectedBy/doi missing: $(jq -c '[.properties[].name]' "$WORK/fs-comp.json")"
fi

# An institutional instance can offer a licence we cannot place. Guessing an
# SPDX id there would turn "we do not know" into a claim about what is allowed.
jq '.license = {"value": 99, "name": "Institutional terms", "url": "https://example.edu/terms"}' \
   "$WORK/fs-item.json" > "$WORK/fs-item2.json"
fs_call component "$WORK/fs-item2.json" > "$WORK/fs-comp2.json"
if jq -e '.licenses[0].license.name == "Institutional terms"
      and (.licenses[0].license.id // null) == null' "$WORK/fs-comp2.json" >/dev/null; then
    pass "an unplaceable licence is kept verbatim, not guessed at"
else
    fail "unplaceable licence: $(jq -c '.licenses' "$WORK/fs-comp2.json")"
fi

# The pipeline judges a dataset it collected; the marker is what says it did.
cp "$WORK/fs-comp.json" "$WORK/fs-bom-comp.json"
jq -n --slurpfile c "$WORK/fs-comp.json" \
   '{bomFormat: "CycloneDX", specVersion: "1.7", version: 1,
     metadata: {component: $c[0]}, components: []}' > "$WORK/fs-bom.json"
AI_USAGE_CONTEXT=product bash "$LIB/assess-ai-risk.sh" "$WORK/fs-bom.json" >/dev/null 2>&1
got=$(jq -r '[.metadata.component.properties[] | select(.name == "bomlens:assessment:overall") | .value] | first // ""' "$WORK/fs-bom.json")
[ -n "$got" ] && pass "a collected dataset is assessed (overall=$got)" \
    || fail "the dataset was not assessed"

echo "== a HuggingFace dataset on its own becomes the root, with its sources =="
# The same reading a model scan does for each dataset its card names, applied to
# one dataset: the root data component and its traced sources carry the same
# properties, and the assessment reaches the sources the same way.
HFDS_PY="$LIB/scan-hf-dataset.py"
for pair in \
    "hf:org/mix|org/mix" \
    "https://huggingface.co/datasets/org/mix|org/mix" \
    "https://huggingface.co/datasets/org/mix/tree/main/data|org/mix" \
    "huggingface.co/datasets/org/mix|org/mix" \
    "datasets/org/mix|org/mix" \
    "datasets/single|single" \
    "org/mix|-" \
    "https://huggingface.co/org/mix|-" \
    "datasets/../etc|-" \
    "datasets/-x/y|-"; do
    ref="${pair%%|*}"; want="${pair##*|}"
    got=$(python3 -I -c "
import importlib.util, sys
spec = importlib.util.spec_from_file_location('h', sys.argv[1]); m = importlib.util.module_from_spec(spec)
sys.path.insert(0, sys.argv[2]); spec.loader.exec_module(m)
print(m.parse_reference(sys.argv[3]) or '-')" "$HFDS_PY" "$LIB" "$ref")
    [ "$got" = "$want" ] && pass "dataset reference '$ref' -> $want" || fail "dataset reference '$ref' -> '$got', expected '$want'"
done
src_hub hfds
src_ds org/mix odc-by '["extended|org/nc"]'
src_ds org/nc cc-by-nc-4.0 '["original"]'
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$HFDS_PY" "datasets/org/mix" "$WORK/hfds.json" 1.0 >/dev/null 2>"$WORK/hfds.err"
rc=$?
if [ "$rc" -eq 0 ] && jq -e '
      .metadata.component.type == "data" and .metadata.component.name == "org/mix"
      and .metadata.component.version == "1.0"
      and .metadata.component["bom-ref"] == "dataset:huggingface/org/mix"
      and ([.metadata.component.properties[] | select(.name == "bomlens:dataset:revision")] | length == 1)
      and ([.metadata.component.properties[] | select(.name == "bomlens:dataset:derivedFrom") | .value]
           == ["extended dataset:huggingface/org/nc"])
      and ([.components[] | .name] == ["org/nc"])
      and ([.components[0].properties[] | select(.name == "bomlens:dataset:depth") | .value] == ["1"])
      and ([.dependencies[] | select(.ref == "dataset:huggingface/org/mix") | .dependsOn[]]
           == ["dataset:huggingface/org/nc"])' "$WORK/hfds.json" >/dev/null; then
    pass "the dataset is the root data component and its source is linked below it"
else
    fail "standalone dataset SBOM (rc=$rc)" "$(cat "$WORK/hfds.err"; jq -c '{root: .metadata.component.name, comps: [.components[].name], deps: .dependencies}' "$WORK/hfds.json" 2>/dev/null)"
fi
AI_USAGE_CONTEXT=product bash "$LIB/assess-ai-risk.sh" "$WORK/hfds.json" >/dev/null 2>&1
{ [ "$(jq -r '[.metadata.component.properties[] | select(.name=="bomlens:assessment:sources") | .value] | first // ""' "$WORK/hfds.json")" = "caution" ] \
  && [ "$(jq -r '[.metadata.component.properties[] | select(.name=="bomlens:assessment:overall") | .value] | first // ""' "$WORK/hfds.json")" = "caution" ]; } \
    && pass "the non-commercial source reaches the root dataset's verdict" \
    || fail "root verdict: $(jq -c '[.metadata.component.properties[] | select(.name|startswith("bomlens:assessment"))]' "$WORK/hfds.json")"
cp "$WORK/hfds.json" "$WORK/cdx/hf-dataset.json"
AIBOM_DATASET_DEPTH=0 BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$HFDS_PY" "hf:org/mix" "$WORK/hfds0.json" >/dev/null 2>&1
[ "$(jq '.components | length' "$WORK/hfds0.json")" = "0" ] && pass "depth 0 reads the dataset alone" || fail "depth 0 traced sources"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$HFDS_PY" "datasets/org/missing" "$WORK/hfds-miss.json" >/dev/null 2>"$WORK/hfds-miss.err"
rc=$?
{ [ "$rc" -eq 1 ] && [ ! -s "$WORK/hfds-miss.json" ] && grep -q "could not be read (not-readable)" "$WORK/hfds-miss.err" \
  && grep -q "HF_TOKEN" "$WORK/hfds-miss.err"; } \
    && pass "a dataset that cannot be read is an error with the reason, not an empty SBOM" \
    || fail "unreadable dataset rc=$rc" "$(cat "$WORK/hfds-miss.err")"
python3 -I "$HFDS_PY" "org/mix" "$WORK/hfds-bad.json" >/dev/null 2>&1
[ $? -eq 1 ] && pass "a bare owner/name is refused here (it is a model id)" || fail "bare id accepted"
mkdir -p "$SRC/datasets/org"; echo '{"__status": 429}' > "$SRC/datasets/org/busy.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$HFDS_PY" "datasets/org/busy" "$WORK/hfds-busy.json" >/dev/null 2>"$WORK/hfds-busy.err"
{ [ $? -eq 1 ] && grep -q "(rate-limited)" "$WORK/hfds-busy.err" && grep -q "try again later" "$WORK/hfds-busy.err"; } \
    && pass "a rate-limited hub is reported as such" || fail "rate limit" "$(cat "$WORK/hfds-busy.err")"
src_ds org/self odc-by '["extended|org/self", "extended|org/nc"]'
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$HFDS_PY" "datasets/org/self" "$WORK/hfds-self.json" >/dev/null 2>&1
{ jq -e '[.dependencies[] | select(.ref as $r | .dependsOn | index($r))] | length == 0' "$WORK/hfds-self.json" >/dev/null \
  && [ "$(jq -r '[.metadata.component.properties[] | select(.name=="bomlens:dataset:derivedFrom") | .value] | join("|")' "$WORK/hfds-self.json")" = "extended dataset:huggingface/org/nc" ]; } \
    && pass "a card that names itself among its sources gets no self-dependency" || fail "self source" "$(jq -c .dependencies "$WORK/hfds-self.json")"
AIBOM_DATASET_MAX_LOOKUPS=0 BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$HFDS_PY" "datasets/org/mix" "$WORK/hfds-b0.json" >/dev/null 2>&1
{ [ $? -eq 0 ] && [ "$(jq -r .metadata.component.name "$WORK/hfds-b0.json")" = "org/mix" ]; } \
    && pass "a lookup budget of 0 still reads the dataset asked for" || fail "budget 0 failed the scan"

echo "== a model described from its publisher's declaration alone (AIDECLARE) =="
# No hub repository and no file: the declaration names the base models and the
# datasets, which are read from the hub by id the way a model scan reads them.
# Declared values (dates, makers) never enter the CycloneDX SBOM.
DECL_PY="$LIB/declare-ai-model.py"
src_hub decl
mkdir -p "$SRC/models/org"
echo '{"id":"org/base-instruct","cardData":{"license":"llama3.1","base_model":"org/base"}}' > "$SRC/models/org/base-instruct.json"
echo '{"id":"org/base","cardData":{"license":"apache-2.0"}}' > "$SRC/models/org/base.json"
src_ds org/open-ds cc-by-4.0 '["extended|org/upstream"]'
src_ds org/upstream cc-by-nc-4.0 '["original"]'
src_ds org/pii-ds cc-by-4.0 '[]'
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$DECL_PY" "$ROOT_DIR/tests/fixtures/spdx3/declaration-complete.json" "$WORK/decl.json" acme 1.0 >/dev/null 2>"$WORK/decl.err"
rc=$?
if [ "$rc" -eq 0 ] && jq -e '
      .metadata.component.type == "machine-learning-model" and .metadata.component.name == "acme"
      and .metadata.component.version == "1.0"
      and ([.metadata.component.properties[] | select(.name == "bomlens:origin") | .value] == ["declared-input"])
      and ([.metadata.component.properties[] | select(.name == "bomlens:lineage:chain") | .value]
           == ["org/base-instruct:llama3.1 > org/base:apache-2.0"])
      and ([.components[].name] | sort == ["org/open-ds", "org/pii-ds", "org/upstream"])
      and ([.dependencies[] | select(.ref == "dataset:huggingface/org/open-ds") | .dependsOn[]] == ["dataset:huggingface/org/upstream"])' \
      "$WORK/decl.json" >/dev/null; then
    pass "the declared model is the root, its base models are walked and its datasets traced"
else
    fail "declared model SBOM (rc=$rc)" "$(cat "$WORK/decl.err"; jq -c '{root: .metadata.component, comps: [.components[].name]}' "$WORK/decl.json" 2>/dev/null)"
fi
# The chain is written in the model-scan format, so assess-ai-risk.sh reads it alike.
grep -q 'chain.append(f"{cur}:{blic or '"'"'none'"'"'}")' "$LIB/enrich-aibom.sh" \
    && grep -q 'chain.append(f"{cur}:{lic or '"'"'none'"'"'}")' "$DECL_PY" \
    && pass "the lineage chain uses the same id:license format as a model scan" || fail "lineage chain format diverged"
jq -e '[.metadata.component.properties[] | select(.name == "bomlens:lineage:conflict") | .value] == ["true"]' "$WORK/decl.json" >/dev/null \
    && pass "an ancestor whose terms pass to derivatives is flagged on the declared model" || fail "lineage conflict not flagged"
{ ! grep -q "Acme AI Lab" "$WORK/decl.json" && ! grep -q "2025-04-15" "$WORK/decl.json"; } \
    && pass "declared makers and dates stay out of the CycloneDX SBOM" || fail "declared values leaked into the CycloneDX SBOM"
jq -e '.metadata.component | has("licenses") | not' "$WORK/decl.json" >/dev/null \
    && pass "with no licence declared the model has none" || fail "a licence appeared without a declaration"
# The model's own licence is the one declared value the SBOM carries: the whole
# SBOM is the publisher's statement, and without it the model is only "review".
jq '.model.license = "llama3.1"' "$ROOT_DIR/tests/fixtures/spdx3/declaration-complete.json" > "$WORK/decl-lic.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$DECL_PY" "$WORK/decl-lic.json" "$WORK/decl-lic-bom.json" acme 1.0 >/dev/null 2>&1
{ jq -e '.metadata.component.licenses == [{"license": {"name": "llama3.1"}}]' "$WORK/decl-lic-bom.json" >/dev/null \
  && jq -e '[.metadata.component.properties[] | select(.name == "bomlens:lineage:conflict")] | length == 0' "$WORK/decl-lic-bom.json" >/dev/null; } \
    && pass "a declared licence is the model's, and an ancestor under the same terms is no conflict" \
    || fail "declared model licence" "$(jq -c '.metadata.component | {licenses, properties}' "$WORK/decl-lic-bom.json")"
AI_USAGE_CONTEXT=product bash "$LIB/assess-ai-risk.sh" "$WORK/decl-lic-bom.json" >/dev/null 2>&1
lic_axis=$(jq -r '[.metadata.component.properties[] | select(.name=="bomlens:assessment:license") | .value] | first // ""' "$WORK/decl-lic-bom.json")
{ [ -n "$lic_axis" ] && [ "$lic_axis" != "review" ]; } \
    && pass "the declared licence is judged ($lic_axis), not left for review" || fail "declared licence axis=$lic_axis"
cp "$WORK/decl-lic-bom.json" "$WORK/cdx/declared-model-license.json"
jq '.model.license = "apache-2.0"' "$ROOT_DIR/tests/fixtures/spdx3/declaration-complete.json" > "$WORK/decl-lic3.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$DECL_PY" "$WORK/decl-lic3.json" "$WORK/decl-lic3-bom.json" acme 1.0 >/dev/null 2>&1
jq -e '[.metadata.component.properties[] | select(.name == "bomlens:lineage:conflict") | .value] == ["true"]' "$WORK/decl-lic3-bom.json" >/dev/null \
    && pass "a declared licence on other terms than an inheriting ancestor is still flagged" || fail "lineage conflict lost with a declared licence"
jq '.model.license = "  "' "$ROOT_DIR/tests/fixtures/spdx3/declaration-complete.json" > "$WORK/decl-lic4.json"
python3 -I "$DECL_PY" "$WORK/decl-lic4.json" "$WORK/decl-lic4-bom.json" acme 1.0 --offline >/dev/null 2>&1
{ [ $? -eq 0 ] && jq -e '.metadata.component | has("licenses") | not' "$WORK/decl-lic4-bom.json" >/dev/null; } \
    && pass "a licence of only spaces is no licence" || fail "blank declared licence"
jq '.model.license = "apache-2.0"' "$ROOT_DIR/tests/fixtures/spdx3/declaration-complete.json" > "$WORK/decl-lic2.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$DECL_PY" "$WORK/decl-lic2.json" "$WORK/decl-lic2-bom.json" acme 1.0 >/dev/null 2>&1
python3 -I "$LIB/convert-to-spdx3-ai.py" check --bom "$WORK/decl-lic2-bom.json" --declaration "$WORK/decl-lic2.json" > "$WORK/decl-lic2-check.json" 2>/dev/null
jq -e '[.relationships[] | select(.type == "hasDeclaredLicense")] | first | .status == "declared"' "$WORK/decl-lic2-check.json" >/dev/null \
    && pass "the SPDX 3.0.1 document records the licence as declared, not as read" \
    || fail "declared licence status" "$(jq -c '[.relationships[] | select(.type == "hasDeclaredLicense")]' "$WORK/decl-lic2-check.json")"
cp "$WORK/decl.json" "$WORK/cdx/declared-model.json"
python3 -I "$LIB/convert-to-spdx3-ai.py" check --bom "$WORK/decl.json" \
    --declaration "$ROOT_DIR/tests/fixtures/spdx3/declaration-complete.json" > "$WORK/decl-check.json" 2>/dev/null
[ "$(jq -c '[.elements[] | .label as $l | .fields[] | select(.status == "missingRequired") | "\($l):\(.id)"]' "$WORK/decl-check.json")" = '["acme:downloadLocation","acme:suppliedBy"]' ] \
    && pass "the declaration fits the SBOM built from it; only the model's address and supplier stay open" \
    || fail "declaration against its own SBOM" "$(head -c 400 "$WORK/decl-check.json")"
# Who writes the document: in AIDECLARE the declaration's document.createdBy
# already names it, so with no SBOM_AUTHOR it becomes the SBOM author (marked as
# coming from the declaration). An explicit SBOM_AUTHOR wins, and a scanned
# model (AIBOM with --ai-declare) gets no author from the declaration.
DECL_FIX="$ROOT_DIR/tests/fixtures/spdx3/declaration-complete.json"
cp "$WORK/decl.json" "$WORK/decl-author.json"
env -u SBOM_AUTHOR AI_DECLARATION_FILE="$DECL_FIX" bash "$LIB/stamp-document-metadata.sh" "$WORK/decl-author.json" AIDECLARE > "$WORK/decl-author.log" 2>&1
{ jq -e '.metadata.authors == [{"name": "Acme AI Lab"}]
         and ([.metadata.properties[] | select(.name == "bomlens:sbom-author-source") | .value] == ["declaration"])' \
      "$WORK/decl-author.json" >/dev/null \
  && grep -q "SBOM author taken from the declaration's document.createdBy: Acme AI Lab" "$WORK/decl-author.log" \
  && ! grep -q "no SBOM author declared" "$WORK/decl-author.log"; } \
    && pass "AIDECLARE: the declaration's createdBy is the SBOM author, and the log says so" \
    || fail "AIDECLARE author from the declaration" "$(cat "$WORK/decl-author.log"; jq -c '.metadata | {authors, properties}' "$WORK/decl-author.json")"
SBOM_AUTHOR="Example Corp" AI_DECLARATION_FILE="$DECL_FIX" bash "$LIB/stamp-document-metadata.sh" "$WORK/decl-author.json" AIDECLARE >/dev/null 2>&1
jq -e '.metadata.authors == [{"name": "Example Corp"}]
       and ([.metadata.properties[] | select(.name == "bomlens:sbom-author-source")] | length == 0)' "$WORK/decl-author.json" >/dev/null \
    && pass "AIDECLARE: an explicit SBOM_AUTHOR wins over the declaration" \
    || fail "SBOM_AUTHOR did not win in AIDECLARE" "$(jq -c '.metadata | {authors, properties}' "$WORK/decl-author.json")"
jq '.document.createdBy = [{"type": "Organization", "name": "Acme AI Lab"}, {"type": "Person", "name": "  Jane Doe "},
                           {"type": "Person", "name": "   "}, {"type": "Person", "name": "Acme AI Lab"}]' \
    "$DECL_FIX" > "$WORK/decl-two-authors.json"
cp "$WORK/decl.json" "$WORK/decl-author2.json"
env -u SBOM_AUTHOR AI_DECLARATION_FILE="$WORK/decl-two-authors.json" bash "$LIB/stamp-document-metadata.sh" "$WORK/decl-author2.json" AIDECLARE >/dev/null 2>&1
jq -e '.metadata.authors == [{"name": "Acme AI Lab"}, {"name": "Jane Doe"}]' "$WORK/decl-author2.json" >/dev/null \
    && pass "AIDECLARE: every declared author is kept once, trimmed, and a blank name is skipped" \
    || fail "several declared authors" "$(jq -c '.metadata.authors' "$WORK/decl-author2.json")"
cp "$WORK/decl.json" "$WORK/decl-author3.json"
env -u SBOM_AUTHOR AI_DECLARATION_FILE="$DECL_FIX" bash "$LIB/stamp-document-metadata.sh" "$WORK/decl-author3.json" AIBOM > "$WORK/decl-author3.log" 2>&1
{ jq -e '(.metadata.authors | map(.name) | all(startswith("BomLens ")))
         and ([.metadata.properties[] | select(.name == "bomlens:sbom-author-source") | .value] == ["tool"])' "$WORK/decl-author3.json" >/dev/null \
  && grep -q "no SBOM author declared" "$WORK/decl-author3.log"; } \
    && pass "a scanned model (AIBOM with --ai-declare) takes no author from the declaration" \
    || fail "AIBOM took the declaration's author" "$(jq -c '.metadata.authors' "$WORK/decl-author3.json")"
AI_USAGE_CONTEXT=product bash "$LIB/assess-ai-risk.sh" "$WORK/decl.json" >/dev/null 2>&1
[ "$(jq -r '[.metadata.component.properties[] | select(.name=="bomlens:assessment:datasets") | .value] | first // ""' "$WORK/decl.json")" = "caution" ] \
    && pass "the declared model's datasets are judged, sources included" || fail "declared model datasets axis"
# Offline: ids only, nothing read (the web UI checks a declaration this way).
rm -f "$SRC/calls.log"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$DECL_PY" "$ROOT_DIR/tests/fixtures/spdx3/declaration-complete.json" "$WORK/decl-off.json" acme 1.0 --offline >/dev/null 2>&1
{ [ ! -s "$SRC/calls.log" ] && [ "$(jq '.components | length' "$WORK/decl-off.json")" = "3" ] \
  && [ "$(jq -r '[.metadata.component.properties[] | select(.name=="bomlens:lineage:chain") | .value] | first' "$WORK/decl-off.json")" = "org/base-instruct:unread" ]; } \
    && pass "--offline reads nothing and still names every base model and dataset" || fail "--offline read the hub"
python3 -I "$LIB/convert-to-spdx3-ai.py" check --bom "$WORK/decl-off.json" \
    --declaration "$ROOT_DIR/tests/fixtures/spdx3/declaration-complete.json" >/dev/null 2>&1
[ $? -eq 0 ] && pass "an offline SBOM is enough to check a declaration before a scan" || fail "offline check refused"
# A base model the hub cannot open is recorded, not guessed.
echo '{"schema":"bomlens-ai-declaration/1","model":{"baseModels":[{"ref":"org/missing"}]}}' > "$WORK/decl-miss.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$DECL_PY" "$WORK/decl-miss.json" "$WORK/decl-miss-bom.json" acme 1.0 >/dev/null 2>&1
[ "$(jq -r '[.metadata.component.properties[] | select(.name=="bomlens:lineage:chain") | .value] | first' "$WORK/decl-miss-bom.json")" = "org/missing:unreadable" ] \
    && pass "an unreadable base model is recorded as unreadable" || fail "unreadable base model"
# A declared dataset that is a traced source of another declared one is that
# dataset's source, not a direct dependency of the model.
[ "$(jq -c '[.dependencies[] | select(.ref == "model:declared/acme@1.0") | .dependsOn[]] | sort' "$WORK/decl.json")" \
  = '["dataset:huggingface/org/open-ds","dataset:huggingface/org/pii-ds"]' ] \
    && pass "a declared dataset reached as another's source is not a direct dependency" \
    || fail "model dependsOn: $(jq -c '[.dependencies[] | select(.ref == "model:declared/acme@1.0") | .dependsOn]' "$WORK/decl.json")"
# The chain becomes pedigree.ancestors as in a model scan; an ancestor the walk
# reached is not "another parent" even when it is also declared.
echo '{"schema":"bomlens-ai-declaration/1","model":{"baseModels":[{"ref":"org/base-instruct"},{"ref":"org/base"}]}}' > "$WORK/decl-chain.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$DECL_PY" "$WORK/decl-chain.json" "$WORK/decl-chain-bom.json" acme 1.0 >/dev/null 2>&1
{ jq -e '[.metadata.component.pedigree.ancestors[].name] == ["org/base-instruct", "org/base"]' "$WORK/decl-chain-bom.json" >/dev/null \
  && jq -e '[.metadata.component.properties[] | select(.name == "bomlens:lineage:otherParents")] | length == 0' "$WORK/decl-chain-bom.json" >/dev/null; } \
    && pass "the walked chain is the pedigree, and a declared grandparent is not another parent" \
    || fail "pedigree/otherParents" "$(jq -c '{p: .metadata.component.pedigree, props: .metadata.component.properties}' "$WORK/decl-chain-bom.json")"
cp "$WORK/decl-chain-bom.json" "$WORK/cdx/declared-model-pedigree.json"
# Two declared ids the hub answers as one dataset (a renamed repository).
src_ds org/renamed odc-by '[]' org/open-ds
echo '{"schema":"bomlens-ai-declaration/1","datasets":[{"ref":"huggingface:org/open-ds"},{"ref":"huggingface:org/renamed"}]}' > "$WORK/decl-dup.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$DECL_PY" "$WORK/decl-dup.json" "$WORK/decl-dup-bom.json" acme 1.0 >/dev/null 2>"$WORK/decl-dup.err"
{ [ $? -eq 2 ] && grep -q "same hub dataset as another declared one" "$WORK/decl-dup.err"; } \
    && pass "two declared ids that are one hub dataset are refused, not silently merged" \
    || fail "renamed-dataset collision" "$(cat "$WORK/decl-dup.err")"
python3 -I "$DECL_PY" "$ROOT_DIR/tests/fixtures/spdx3/declaration-complete.json" "$WORK/decl-name.json" --offline 1.0 >/dev/null 2>&1
[ "$(jq -r .metadata.component.name "$WORK/decl-name.json" 2>/dev/null)" = "--offline" ] \
    && pass "a project named --offline is still a project name" || fail "--offline as a project name"
for bad in '[]' '{"model":{"baseModels":[{"ref":"../etc"}]}}' '{"datasets":[{"ref":"huggingface:a b"}]}' 'not json' \
           '{"model":{"baseModels":5}}' '{"datasets":7}' '{"model":{"license":"my own terms"}}' '{"model":{"license":5}}' '{"model":{"license":[]}}'; do
    printf '%s' "$bad" > "$WORK/decl-bad.json"
    python3 -I "$DECL_PY" "$WORK/decl-bad.json" "$WORK/decl-bad-bom.json" acme 1.0 --offline >/dev/null 2>&1
    [ $? -eq 2 ] && pass "refused before writing: $bad" || fail "not refused: $bad"
done

echo "== AIDECLARE with a declared service, end to end =="
# The pipeline order of entrypoint.sh: the SBOM from the declaration, the
# declared service written into it, the risk assessment, the G7 checks, then the
# SPDX 3.0.1 document. The service and the model's declared values reach the
# CycloneDX SBOM marked as the publisher's declaration.
SVC_FIX="$ROOT_DIR/tests/fixtures/spdx3/declaration-service.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$DECL_PY" "$SVC_FIX" "$WORK/declsvc.json" acme 1.0 >/dev/null 2>"$WORK/declsvc.err"
[ $? -eq 0 ] && pass "AIDECLARE takes a declaration with a service" || fail "AIDECLARE with a service" "$(cat "$WORK/declsvc.err")"
python3 -I "$LIB/apply-declared-service.py" "$WORK/declsvc.json" "$SVC_FIX" >/dev/null 2>&1
{ jq -e '[.services[] | .["bom-ref"]] == ["service:declared/acme-support-assistant", "service:declared-external/translate"]' "$WORK/declsvc.json" >/dev/null \
  && jq -e '[.dependencies[] | select(.ref == "service:declared/acme-support-assistant") | .dependsOn[]] == ["model:declared/acme@1.0", "service:declared-external/translate"]' "$WORK/declsvc.json" >/dev/null \
  && jq -e '[.metadata.component.properties[] | select(.name == "bomlens:regulatory:adversarialTesting") | .value] == ["yes"]' "$WORK/declsvc.json" >/dev/null; } \
    && pass "the service, its external model and the model's declared values are written; the service depends on the declared model" \
    || fail "declared service in AIDECLARE" "$(jq -c '{services, deps: .dependencies}' "$WORK/declsvc.json")"
AI_USAGE_CONTEXT=product bash "$LIB/assess-ai-risk.sh" "$WORK/declsvc.json" >/dev/null 2>&1
jq -e '[.services[] | .properties[] | select(.name | startswith("bomlens:assessment:"))] | length == 0' "$WORK/declsvc.json" >/dev/null \
    && pass "the risk assessment judges components, not the declared services" || fail "a declared service was assessed"
bash "$LIB/validate-sbom.sh" "$WORK/declsvc.json" "$WORK/declsvc" acme >/dev/null 2>&1
cp "$WORK/decl.json" "$WORK/declnosvc.json"
bash "$LIB/validate-sbom.sh" "$WORK/declnosvc.json" "$WORK/declnosvc" acme >/dev/null 2>&1
slp=$(jq -r '[.checks[] | select(.id == "g7-slp-name" or .id == "g7-slp-producer" or .id == "g7-slp-data-flow" or .id == "g7-slp-data-usage"
              or .id == "g7-slp-io" or .id == "g7-slp-app-area") | "\(.status)/\(.source)"] | unique | join(",")' "$WORK/declsvc_conformance.json")
[ "$slp" = "pass/declared" ] && pass "the six system-level elements a service fills pass as declared" || fail "system-level elements with a service: $slp"
# What moves, against the same model declared without a service: four review
# items (data flow, data usage, input/output, application area) and two gaps
# (system name, system producer) become present, and the model's declared
# input/output kinds fill g7-model-io (a gap before). The declared model had no
# card: the modelCard.modelParameters the step creates to hold those kinds is
# not a model card, so g7-model-card stays a gap. Nothing else changes.
cnt() { jq -r '[.checks[] | select(.id|startswith("g7-"))] | "\(map(select(.status=="pass")) | length) \(map(select(.source=="na")) | length)"' "$1"; }
read -r p_with r_with <<< "$(cnt "$WORK/declsvc_conformance.json")"
read -r p_without r_without <<< "$(cnt "$WORK/declnosvc_conformance.json")"
{ [ $((r_without - r_with)) -eq 4 ] && [ $((p_with - p_without)) -eq 7 ]; } \
    && pass "G7 counts: 7 more present, 4 fewer review items ($p_without/$r_without -> $p_with/$r_with)" \
    || fail "G7 counts with a service: present $p_without -> $p_with, review $r_without -> $r_with" \
       "$(diff <(jq -c '.checks[] | select(.id|startswith("g7-")) | [.id, .status, .source]' "$WORK/declnosvc_conformance.json") \
               <(jq -c '.checks[] | select(.id|startswith("g7-")) | [.id, .status, .source]' "$WORK/declsvc_conformance.json"))"
[ "$(jq -r '.checks[] | select(.id == "g7-model-io") | .status' "$WORK/declsvc_conformance.json")" = "pass" ] \
    && pass "the model's declared input and output kinds satisfy g7-model-io" || fail "g7-model-io with declared kinds"
[ "$(jq -r '.checks[] | select(.id == "g7-model-card") | .status' "$WORK/declsvc_conformance.json")" = "warn" ] \
    && pass "a card created only for the declared kinds does not satisfy g7-model-card" || fail "g7-model-card counted the step-created card"
python3 -I "$LIB/convert-to-spdx3-ai.py" convert --bom "$WORK/declsvc.json" --declaration "$SVC_FIX" \
    --out-dir "$WORK" --prefix=declsvc --stable >/dev/null 2>&1
{ [ "$(jq -r .service.state "$WORK/declsvc_spdx3-check.json")" = "applied" ] \
  && jq -e '[.["@graph"][] | select(.type == "ai_AIPackage" and .software_primaryPurpose == "application")] | length == 1' "$WORK/declsvc_bom.spdx3.json" >/dev/null; } \
    && pass "the SPDX 3.0.1 document has the service and the check reads the CycloneDX SBOM as applied" \
    || fail "SPDX after AIDECLARE with a service" "$(jq -c .service "$WORK/declsvc_spdx3-check.json")"
cp "$WORK/declsvc.json" "$WORK/cdx/declared-service.json"

echo "== sources the publisher declares by hub id are read and judged =="
# A card that lists no sources leaves them unknown; a declaration can name them
# by hub id. They are read from the hub before the assessment, so the verdict
# reflects their recorded licence, and linked as declared.
APPLY_PY="$LIB/apply-declared-sources.py"
src_hub declsrc
src_ds org/plain odc-by '[]'
src_ds org/nc cc-by-nc-4.0 '["original"]'
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$HFDS_PY" "datasets/org/plain" "$WORK/ds-plain.json" 1.0 >/dev/null 2>&1
cat > "$WORK/decl-sources.json" <<'JSON'
{"schema": "bomlens-ai-declaration/1",
 "datasets": [{"ref": "huggingface:org/plain",
               "sources": [{"ref": "huggingface:org/nc", "relation": "extended"},
                           {"name": "Old crawl", "license": "cc-by-4.0", "relation": "other"}]}]}
JSON
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$APPLY_PY" "$WORK/ds-plain.json" "$WORK/decl-sources.json" >/dev/null 2>&1
if jq -e '
      ([.components[].name] == ["org/nc"])
      and ([.components[0].properties[] | select(.name == "bomlens:dataset:depth") | .value] == ["1"])
      and ([.metadata.component.properties[] | select(.name == "bomlens:dataset:derivedFrom:declared") | .value]
           == ["extended dataset:huggingface/org/nc"])
      and ([.metadata.component.properties[] | select(.name == "bomlens:dataset:derivedFrom") | .value]
           == ["extended dataset:huggingface/org/nc"])
      and ([.dependencies[] | select(.ref == "dataset:huggingface/org/plain") | .dependsOn[]] == ["dataset:huggingface/org/nc"])' \
      "$WORK/ds-plain.json" >/dev/null; then
    pass "a source declared by hub id is read, placed one level below, and linked as declared"
else
    fail "declared hub source" "$(jq -c '{comps: [.components[] | {name, properties}], deps: .dependencies}' "$WORK/ds-plain.json")"
fi
AI_USAGE_CONTEXT=product bash "$LIB/assess-ai-risk.sh" "$WORK/ds-plain.json" >/dev/null 2>&1
[ "$(jq -r '[.metadata.component.properties[] | select(.name=="bomlens:assessment:sources") | .value] | first // ""' "$WORK/ds-plain.json")" = "caution" ] \
    && pass "the declared source's licence reaches the dataset's verdict" || fail "declared source not judged"
cp "$WORK/ds-plain.json" "$WORK/cdx/declared-sources.json"
cp "$WORK/ds-plain.json" "$WORK/ds-plain-again.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$APPLY_PY" "$WORK/ds-plain-again.json" "$WORK/decl-sources.json" >/dev/null 2>&1
[ "$(jq '[.metadata.component.properties[] | select(.name == "bomlens:dataset:derivedFrom:declared")] | length' "$WORK/ds-plain-again.json")" = "1" ] \
    && [ "$(jq '.components | length' "$WORK/ds-plain-again.json")" = "1" ] \
    && pass "applying the same declaration twice changes nothing" || fail "declared sources applied twice"
python3 -I "$LIB/convert-to-spdx3-ai.py" check --bom "$WORK/ds-plain.json" --declaration "$WORK/decl-sources.json" > "$WORK/ds-plain-check.json" 2>/dev/null
{ [ $? -eq 0 ] && grep -q "source 'Old crawl' declared by the publisher, not verified" "$WORK/ds-plain-check.json"; } \
    && pass "the converter takes the same declaration: the hub source as read, the named one as declared" \
    || fail "declared sources in the SPDX check" "$(head -c 400 "$WORK/ds-plain-check.json")"
# Through the converter: the source read from the hub is recorded as declared,
# not as something the card said.
python3 -I "$LIB/convert-to-spdx3-ai.py" convert --bom "$WORK/ds-plain.json" --declaration "$WORK/decl-sources.json" \
    --out-dir "$WORK" --prefix=dsplain >/dev/null 2>&1
jq -e '[.relationships[] | select(.type == "descendantOf")] | length == 2 and all(.status == "declared")' "$WORK/dsplain_spdx3-check.json" >/dev/null \
    && grep -q "declared by the publisher: extended" "$WORK/dsplain_bom.spdx3.json" \
    && pass "a declared source read from the hub keeps its declared status in the SPDX document" \
    || fail "declared source status" "$(jq -c '.relationships' "$WORK/dsplain_spdx3-check.json")"
# A declaration the converter refuses is not applied at all.
jq '.datasets[0].sources += [{"name": "Y", "license": "my own terms"}]' "$WORK/decl-sources.json" > "$WORK/decl-src-bad.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$HFDS_PY" "datasets/org/plain" "$WORK/ds-plain-r.json" 1.0 >/dev/null 2>&1
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$APPLY_PY" "$WORK/ds-plain-r.json" "$WORK/decl-src-bad.json" >/dev/null 2>&1
[ "$(jq '.components | length' "$WORK/ds-plain-r.json")" = "0" ] \
    && pass "a refused declaration's sources are not read" || fail "refused declaration was applied"
# A source declared for a dataset this scan does not have is not read.
echo '{"schema":"bomlens-ai-declaration/1","datasets":[{"ref":"huggingface:org/gone","sources":[{"ref":"huggingface:org/nc"}]}]}' > "$WORK/decl-gone.json"
cp "$WORK/ds-plain-r.json" "$WORK/ds-plain-g.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$APPLY_PY" "$WORK/ds-plain-g.json" "$WORK/decl-gone.json" >/dev/null 2>&1
[ "$(jq '.components | length' "$WORK/ds-plain-g.json")" = "0" ] \
    && pass "a source of a dataset not in the scan is not read" || fail "orphan source components added"
# The same dataset under another spelling is not added twice.
src_ds org/mixsrc odc-by '["extended|org/nc"]'
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$HFDS_PY" "datasets/org/mixsrc" "$WORK/ds-mix.json" 1.0 >/dev/null 2>&1
echo '{"schema":"bomlens-ai-declaration/1","datasets":[{"ref":"huggingface:org/mixsrc","sources":[{"ref":"huggingface:org/NC","relation":"extended"}]}]}' > "$WORK/decl-case.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$APPLY_PY" "$WORK/ds-mix.json" "$WORK/decl-case.json" >/dev/null 2>&1
[ "$(jq '[.components[] | select(.name | ascii_downcase == "org/nc")] | length' "$WORK/ds-mix.json")" = "1" ] \
    && pass "a declared source under another spelling is the dataset already read" || fail "case-different source added twice"
# A declared source that closes a loop with a card is marked as a cycle.
src_ds org/loop-a odc-by '[]'
src_ds org/loop-b odc-by '["extended|org/loop-a"]'
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$HFDS_PY" "datasets/org/loop-a" "$WORK/ds-loop.json" 1.0 >/dev/null 2>&1
echo '{"schema":"bomlens-ai-declaration/1","datasets":[{"ref":"huggingface:org/loop-a","sources":[{"ref":"huggingface:org/loop-b"}]}]}' > "$WORK/decl-loop.json"
BOMLENS_HF_API_BASE="file://$SRC" python3 -I "$APPLY_PY" "$WORK/ds-loop.json" "$WORK/decl-loop.json" >/dev/null 2>&1
[ "$(jq '[.metadata.component, .components[] | .properties[]? | select(.name == "bomlens:dataset:sourceTrace" and .value == "cycle")] | length' "$WORK/ds-loop.json")" = "2" ] \
    && pass "a loop through a declared source is marked as a cycle on both datasets" \
    || fail "declared cycle not marked" "$(jq -c '[.metadata.component, .components[] | {name, p: [.properties[]? | select(.name|test("sourceTrace|derivedFrom"))]}]' "$WORK/ds-loop.json")"
printf 'not json' > "$WORK/decl-junk.json"
cp "$WORK/hfds.json" "$WORK/hfds-junk.json"
python3 -I "$APPLY_PY" "$WORK/hfds-junk.json" "$WORK/decl-junk.json"; rc=$?
{ [ "$rc" -eq 0 ] && cmp -s "$WORK/hfds.json" "$WORK/hfds-junk.json"; } \
    && pass "an unreadable declaration leaves the SBOM as it was" || fail "junk declaration changed the SBOM (rc=$rc)"

echo "== what enrichment writes is valid CycloneDX 1.7 =="
# The new properties, the pedigree built from the lineage chain and the traced
# dataset sources must not cost the document its schema validity. Runs with the
# pinned CycloneDX CLI (scripts/check-cdx-schema.sh downloads and verifies it);
# CI sets BOMLENS_CDX_SCHEMA=1 so a missing CLI fails there instead of skipping.
if [ "${BOMLENS_CDX_SCHEMA:-}" = "1" ] || command -v cyclonedx >/dev/null 2>&1 || [ -n "${CYCLONEDX_CLI:-}" ]; then
    if cdxout=$(bash "$ROOT_DIR/scripts/check-cdx-schema.sh" "$WORK"/cdx/*.json 2>&1); then
        pass "enriched and assessed AI SBOMs validate against the CycloneDX 1.7 schema"
    else
        fail "an enriched AI SBOM fails the CycloneDX 1.7 schema" "$cdxout"
    fi
else
    echo "  SKIP: CycloneDX CLI not available (set BOMLENS_CDX_SCHEMA=1 to download the pinned one)"
fi

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
