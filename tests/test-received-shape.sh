#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-received-shape.sh - a received SBOM whose metadata, metadata.component
# or components[] entries are not objects.
#
# No Docker, no network. Runs the conformance check, the AI model assessment,
# the NOTICE, the risk report, the AI profile and scan-aibom.sh (with the
# generator stubbed) on documents with "metadata":"m", with
# "metadata":{"component":"x"} and with a string entry in components[]. Each
# step must write its normal output without a jq error, read the rest of the
# document as it would a well-formed one, and fail the conformance rows the
# missing values break.

set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT_DIR/docker/lib"
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }

command -v jq >/dev/null 2>&1 || { echo "[ERROR] jq is required"; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

LIBA='{"type":"library","name":"liba","version":"1.0","purl":"pkg:npm/liba@1.0","bom-ref":"liba","licenses":[{"license":{"id":"MIT"}}]}'
BAD='{"type":"library","name":"badpkg","version":"2.0","purl":"pkg:npm/badpkg@2.0","bom-ref":"badpkg","properties":[{"name":"bomlens:malicious","value":"true"},{"name":"bomlens:malicious:id","value":"MAL-0000-0001"}]}'
MODEL='{"type":"machine-learning-model","name":"demo-model","version":"1.0","bom-ref":"demo-model","licenses":[{"license":{"id":"Apache-2.0"}}],"modelCard":{"modelParameters":{"task":"text-classification"}}}'

# <name> <document>: runs every step on the document as <name>_1_bom.json.
run_steps() {
    local d="$WORK/$1" p
    mkdir -p "$d"
    p="$d/$1_1"
    printf '%s\n' "$2" > "${p}_bom.json"
    bash "$LIB/validate-sbom.sh" "${p}_bom.json" "$p" "$1" > "$d/validate.log" 2>&1
    bash "$LIB/assess-ai-risk.sh" "${p}_bom.json" > "$d/assess.log" 2>&1
    bash "$LIB/generate-notice.sh" "${p}_bom.json" "$p" "$1" > "$d/notice.log" 2>&1
    bash "$LIB/generate-risk-report.sh" "$p" "$1" > "$d/risk.log" 2>&1
    bash "$LIB/generate-ai-profile.sh" "$p" "$1" > "$d/profile.log" 2>&1
}

# <name>: the common checks on every document.
check_common() {
    local d="$WORK/$1" p="$WORK/$1/$1_1" f
    if grep -l 'jq: error' "$d"/*.log >/dev/null 2>&1; then
        fail "$1: no jq error" "$(grep -h 'jq: error' "$d"/*.log | head -3)"
    else
        pass "$1: no jq error"
    fi
    for f in conformance.json NOTICE.txt NOTICE.html risk-report.md risk-report.html; do
        if [ -s "${p}_$f" ]; then pass "$1: ${f} written"; else fail "$1: ${f} written"; fi
    done
    if [ "$(jq -r '.checks[]? | select(.id == "top-component") | .status' "${p}_conformance.json" 2>/dev/null)" = "fail" ]; then
        pass "$1: the top-component row fails without an object root"
    else
        fail "$1: the top-component row fails without an object root"
    fi
    if grep -q 'liba@1.0' "${p}_NOTICE.txt" 2>/dev/null; then
        pass "$1: the NOTICE lists liba@1.0"
    else
        fail "$1: the NOTICE lists liba@1.0"
    fi
}

echo "== metadata is a string =="
run_steps meta-string '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":"m","components":['"$LIBA"']}'
check_common meta-string
for row in timestamp tools; do
    if [ "$(jq -r --arg r "$row" '.checks[]? | select(.id == $r) | .status' "$WORK/meta-string/meta-string_1_conformance.json" 2>/dev/null)" = "fail" ]; then
        pass "meta-string: the $row row fails"
    else
        fail "meta-string: the $row row fails"
    fi
done

echo "== metadata.component is a string =="
run_steps root-string '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-01-01T00:00:00Z","component":"x","tools":"t"},"components":['"$LIBA"']}'
check_common root-string

echo "== a components entry is a string =="
run_steps entry-string '{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":{"timestamp":"2026-01-01T00:00:00Z","component":"x"},"components":["x",'"$MODEL"','"$LIBA"','"$BAD"',{"type":"library","name":"nested","version":"3.0","purl":"pkg:npm/nested@3.0","components":["y"]}]}'
check_common entry-string
E="$WORK/entry-string/entry-string_1"
if jq -e '[.checks[]?.id | select(startswith("g7-"))] | length > 0' "${E}_conformance.json" >/dev/null 2>&1; then
    pass "entry-string: the G7 rows are added for the model"
else
    fail "entry-string: the G7 rows are added for the model"
fi
if jq -e '[.components[] | objects | select(.name == "demo-model") | .properties[]? | select(.name == "bomlens:assessment:overall")] | length == 1' "${E}_bom.json" >/dev/null 2>&1; then
    pass "entry-string: the model is assessed"
else
    fail "entry-string: the model is assessed" "$(cat "$WORK/entry-string/assess.log")"
fi
if jq -e '.components[0] == "x"' "${E}_bom.json" >/dev/null 2>&1; then
    pass "entry-string: the assessment keeps the string entry in place"
else
    fail "entry-string: the assessment keeps the string entry in place"
fi
if grep -q 'malicious=1' "$WORK/entry-string/risk.log"; then
    pass "entry-string: the risk report counts the malicious package"
else
    fail "entry-string: the risk report counts the malicious package" "$(cat "$WORK/entry-string/risk.log")"
fi
if jq -e '.riskAssessment.models | length == 1' "${E}_ai-profile.json" >/dev/null 2>&1; then
    pass "entry-string: the AI profile reports the assessed model"
else
    fail "entry-string: the AI profile reports the assessed model" "$(cat "$WORK/entry-string/profile.log")"
fi

echo "== scan-aibom.sh on generator output with string entries =="
mkdir -p "$WORK/bin"
cat > "$WORK/bin/aibom" <<MOCK
#!/bin/bash
out=""; prev=""
for a in "\$@"; do [ "\$prev" = "--output" ] && out="\$a"; prev="\$a"; done
[ -n "\$out" ] || exit 1
printf '%s\n' '{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":{"component":"x"},"components":["x",$MODEL]}' > "\${out%.json}_1_7.json"
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "\$out"
exit 0
MOCK
chmod +x "$WORK/bin/aibom"
if AIBOM_DIR="$WORK/no-generator" PATH="$WORK/bin:$PATH" bash "$LIB/scan-aibom.sh" "owner/demo-model" "$WORK/aibom-out.json" "1.0" > "$WORK/aibom.log" 2>&1 \
   && grep -q 'model card present (1 model' "$WORK/aibom.log"; then
    pass "scan-aibom.sh finds the model card"
else
    fail "scan-aibom.sh finds the model card" "$(tail -3 "$WORK/aibom.log")"
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
