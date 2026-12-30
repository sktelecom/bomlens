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
# "metadata":{"component":"x"} and with a string entry in components[]; then
# normalize, the CPE, end-of-life and malicious package steps, the security
# scan (Trivy stubbed), the --fail-on gate, the metadata stamps and the
# document status marks on each of them alone; then entrypoint.sh (ANALYZE)
# end to end. Each step must write its normal output without a jq error, read
# the rest of the document as it would a well-formed one, and fail the
# conformance rows the missing values break. A jq stand-in on PATH records
# every jq error, including the ones a step sends to /dev/null.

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

# Every jq call goes through this stand-in, which writes what jq printed on
# stderr to $JQ_ERRLOG and passes it on.
REAL_JQ="$(command -v jq)"
mkdir -p "$WORK/bin"
cat > "$WORK/bin/jq" <<STANDIN
#!/bin/bash
err="\$(mktemp)"
"$REAL_JQ" "\$@" 2>"\$err"; rc=\$?
if [ -s "\$err" ]; then cat "\$err" >> "\${JQ_ERRLOG:-$WORK/jq-errors.log}"; cat "\$err" >&2; fi
rm -f "\$err"
exit \$rc
STANDIN
chmod +x "$WORK/bin/jq"
export PATH="$WORK/bin:$PATH"

# <log> <label>: passes when the steps that wrote to <log> hit no jq error.
no_jq_error() {
    if [ -s "$1" ] && grep -q 'jq: error' "$1"; then
        fail "$2: no jq error" "$(grep 'jq: error' "$1" | head -3)"
    else
        pass "$2: no jq error"
    fi
}

LIBA='{"type":"library","name":"liba","version":"1.0","purl":"pkg:npm/liba@1.0","bom-ref":"liba","licenses":[{"license":{"id":"MIT"}}]}'
BAD='{"type":"library","name":"badpkg","version":"2.0","purl":"pkg:npm/badpkg@2.0","bom-ref":"badpkg","properties":[{"name":"bomlens:malicious","value":"true"},{"name":"bomlens:malicious:id","value":"MAL-0000-0001"}]}'
MODEL='{"type":"machine-learning-model","name":"demo-model","version":"1.0","bom-ref":"demo-model","licenses":[{"license":{"id":"Apache-2.0"}}],"modelCard":{"modelParameters":{"task":"text-classification"}}}'

# <name> <document>: runs every step on the document as <name>_1_bom.json.
run_steps() {
    local d="$WORK/$1" p
    mkdir -p "$d"
    p="$d/$1_1"
    printf '%s\n' "$2" > "${p}_bom.json"
    export JQ_ERRLOG="$d/jq-errors.log"
    bash "$LIB/validate-sbom.sh" "${p}_bom.json" "$p" "$1" > "$d/validate.log" 2>&1
    bash "$LIB/assess-ai-risk.sh" "${p}_bom.json" > "$d/assess.log" 2>&1
    bash "$LIB/generate-notice.sh" "${p}_bom.json" "$p" "$1" > "$d/notice.log" 2>&1
    bash "$LIB/generate-risk-report.sh" "$p" "$1" > "$d/risk.log" 2>&1
    bash "$LIB/generate-ai-profile.sh" "$p" "$1" > "$d/profile.log" 2>&1
}

# <name>: the common checks on every document.
check_common() {
    local d="$WORK/$1" p="$WORK/$1/$1_1" f
    no_jq_error "$d/jq-errors.log" "$1"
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

EVIL='{"type":"library","name":"evilpkg","version":"1.0","purl":"pkg:npm/evilpkg@1.0","bom-ref":"evilpkg"}'
DOC_META='{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":"m","components":['"$LIBA"']}'
DOC_ROOT='{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-01-01T00:00:00Z","component":"x","tools":"t"},"components":['"$LIBA"']}'
DOC_ENTRY='{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":{"timestamp":"2026-01-01T00:00:00Z","component":"x"},"components":["x",'"$MODEL"','"$LIBA"','"$BAD"',{"type":"library","name":"nested","version":"3.0","purl":"pkg:npm/nested@3.0","components":["y"]}]}'

echo "== metadata is a string =="
run_steps meta-string "$DOC_META"
check_common meta-string
for row in timestamp tools; do
    if [ "$(jq -r --arg r "$row" '.checks[]? | select(.id == $r) | .status' "$WORK/meta-string/meta-string_1_conformance.json" 2>/dev/null)" = "fail" ]; then
        pass "meta-string: the $row row fails"
    else
        fail "meta-string: the $row row fails"
    fi
done

echo "== metadata.component is a string =="
run_steps root-string "$DOC_ROOT"
check_common root-string

echo "== a components entry is a string =="
run_steps entry-string "$DOC_ENTRY"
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
export JQ_ERRLOG="$WORK/aibom-jq-errors.log"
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

no_jq_error "$WORK/aibom-jq-errors.log" "scan-aibom.sh"

# The steps of the pipeline that read or rewrite the SBOM, each alone on a
# fresh copy of every document.
printf '%s\n' '{"snapshot":"t","packages":{"pkg:npm/evilpkg":"MAL-0000-0002"},"versions":{},"ranges":{}}' > "$WORK/malicious-index.json"
cat > "$WORK/bin/trivy" <<'STUB'
#!/bin/bash
if [ "${1:-}" = "version" ]; then
    echo '{"Version":"0.0.0-stub","VulnerabilityDB":{"Version":2,"UpdatedAt":"2026-01-01T00:00:00Z","DownloadedAt":"2026-01-01T01:00:00Z"}}'
    exit 0
fi
out=""
while [ $# -gt 0 ]; do case "$1" in --output) out="$2"; shift 2 ;; *) shift ;; esac; done
[ -z "$out" ] || echo '{"SchemaVersion":2,"Results":[]}' > "$out"
STUB
chmod +x "$WORK/bin/trivy"
# <name> <document>
run_alone() {
    local d="$WORK/alone-$1" s
    mkdir -p "$d"
    export JQ_ERRLOG="$d/jq-errors.log"
    for s in normalize cpe eol malicious security gate docmeta stamp yocto marks; do
        printf '%s\n' "$2" > "$d/$s.json"
    done
    printf '%s\n' "$2" | jq '.components |= (if type == "array" then . + ['"$EVIL"'] else . end)' > "$d/malicious.json"
    cp "$d/malicious.json" "$d/gate.json"
    ( cd "$d" || exit 1
      bash "$LIB/normalize-sbom.sh" "$d/normalize.json" > normalize.log 2>&1; echo "normalize $?"
      bash "$LIB/enrich-cpe.sh" "$d/cpe.json" > cpe.log 2>&1; echo "cpe $?"
      EOL_DATA_FILE="$ROOT_DIR/tests/fixtures/eol-data.json" bash "$LIB/enrich-eol.sh" "$d/eol.json" > eol.log 2>&1; echo "eol $?"
      MODE=ANALYZE MALICIOUS_DATA_FILE="$WORK/malicious-index.json" bash "$LIB/enrich-malicious.sh" "$d/malicious.json" > malicious.log 2>&1; echo "malicious $?"
      MODE=ANALYZE bash "$LIB/scan-security.sh" "$d/security.json" "$d/sec" demo > security.log 2>&1; echo "security $?"
      MODE=ANALYZE MALICIOUS_DATA_FILE="$WORK/malicious-index.json" bash "$LIB/enrich-malicious.sh" "$d/gate.json" > gate-prep.log 2>&1
      bash "$LIB/evaluate-gate.sh" "$d/gate.json" "$d/gate" malicious-package > gate.log 2>&1; echo "gate $?"
      bash "$LIB/stamp-document-metadata.sh" "$d/docmeta.json" SOURCE > docmeta.log 2>&1; echo "docmeta $?"
      bash "$LIB/stamp-metadata.sh" "$d/stamp.json" demo 1.0 > stamp.log 2>&1; echo "stamp $?"
      bash "$LIB/stamp-yocto-root.sh" "$d/yocto.json" > yocto.log 2>&1; echo "yocto $?"
      bash -c '. "$0/pipeline-step.sh"; mark_document_status "$1" bomlens:test-status yes; mark_pipeline_warning "$1" test-step' "$LIB" "$d/marks.json" > marks.log 2>&1; echo "marks $?"
    ) > "$d/rc.txt"
    no_jq_error "$d/jq-errors.log" "$1, each step alone"
    if [ "$(awk '$2 != 0' "$d/rc.txt")" = "" ]; then
        pass "$1: every step exits 0"
    else
        fail "$1: every step exits 0" "$(awk '$2 != 0' "$d/rc.txt" | tr '\n' ' ')"
    fi
    if jq -e '(.metadata | type) == "object" and ((.metadata.component | type) | IN("object", "null"))
              and all(.components[]; type == "object") and any(.components[]; .name == "liba")' "$d/normalize.json" >/dev/null 2>&1; then
        pass "$1: normalize leaves out the values that are not objects and keeps liba"
    else
        fail "$1: normalize leaves out the values that are not objects and keeps liba" "$(jq -c '{metadata, components}' "$d/normalize.json" 2>&1 | head -c 300)"
    fi
    if jq -e '[.components[] | objects | select(.name == "evilpkg") | .properties[]? | select(.name == "bomlens:malicious" and .value == "true")] | length == 1' "$d/malicious.json" >/dev/null 2>&1; then
        pass "$1: the malicious package step flags evilpkg"
    else
        fail "$1: the malicious package step flags evilpkg" "$(tail -n 2 "$d/malicious.log")"
    fi
    if grep -q "^met	malicious-package" "$d/gate_gate.result" 2>/dev/null; then
        pass "$1: --fail-on malicious-package is met"
    else
        fail "$1: --fail-on malicious-package is met" "$(cat "$d/gate_gate.result" 2>/dev/null)"
    fi
    if [ -s "$d/sec_security.json" ] && [ -s "$d/sec_security.md" ]; then
        pass "$1: the security report is written"
    else
        fail "$1: the security report is written" "$(tail -n 3 "$d/security.log")"
    fi
    if jq -e '.metadata.component.name == "demo"' "$d/stamp.json" >/dev/null 2>&1; then
        pass "$1: stamp-metadata.sh writes the root component"
    else
        fail "$1: stamp-metadata.sh writes the root component" "$(tail -n 2 "$d/stamp.log")"
    fi
    if jq -e '[.metadata.properties[]? | .name] | index("bomlens:test-status") != null and index("bomlens:pipeline-step-failed") != null' "$d/marks.json" >/dev/null 2>&1; then
        pass "$1: the document status marks are written"
    else
        fail "$1: the document status marks are written" "$(jq -c '.metadata' "$d/marks.json" 2>&1)"
    fi
}

echo "== each step alone: metadata is a string =="
run_alone meta-string "$DOC_META"
echo "== each step alone: metadata.component is a string =="
run_alone root-string "$DOC_ROOT"
echo "== each step alone: a components entry is a string =="
run_alone entry-string "$DOC_ENTRY"

echo "== entrypoint.sh (ANALYZE) end to end =="
if [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
    echo "  SKIP: entrypoint.sh needs bash 4 or later (this is $BASH_VERSION)"
else
    # <name> <document>
    run_analyze() {
        local d="$WORK/analyze-$1" rc=0
        mkdir -p "$d"
        export JQ_ERRLOG="$d/jq-errors.log"
        printf '%s\n' "$2" | jq '.components |= (if type == "array" then . + ['"$EVIL"'] else . end)' > "$d/in.json"
        ( cd "$d" && env MODE=ANALYZE ANALYZE_SBOM="$d/in.json" PROJECT_NAME=demo PROJECT_VERSION=1.0 \
            HOST_OUTPUT_DIR="$d" BOMLENS_LIBDIR="$LIB" UPLOAD_ENABLED=false GENERATE_SECURITY=true DEEP_CVE=false \
            SECURITY_ENRICH=false ENRICH_EOL=true EOL_DATA_FILE="$ROOT_DIR/tests/fixtures/eol-data.json" \
            ENRICH_MALICIOUS=true MALICIOUS_DATA_FILE="$WORK/malicious-index.json" GENERATE_NOTICE=true \
            FAIL_ON=malicious-package bash "$ROOT_DIR/docker/entrypoint.sh" ) > "$d.log" 2>&1 || rc=$?
        no_jq_error "$d/jq-errors.log" "$1, ANALYZE"
        if [ "$rc" -eq 0 ]; then
            pass "$1, ANALYZE: the run reaches the end (exit $rc)"
        else
            fail "$1, ANALYZE: the run reaches the end (exit $rc)" "$(tail -n 3 "$d.log")"
        fi
        local f missing=""
        for f in bom.json conformance.json NOTICE.txt risk-report.md security.json gate.result; do
            [ -s "$d/demo_1.0_$f" ] || missing="$missing $f"
        done
        if [ -z "$missing" ]; then pass "$1, ANALYZE: every report is written"; else fail "$1, ANALYZE: every report is written" "missing:$missing"; fi
        if grep -q "^met	malicious-package" "$d/demo_1.0_gate.result" 2>/dev/null; then
            pass "$1, ANALYZE: --fail-on malicious-package is met"
        else
            fail "$1, ANALYZE: --fail-on malicious-package is met" "$(cat "$d/demo_1.0_gate.result" 2>/dev/null)"
        fi
        if [ "$(jq -r '.checks[]? | select(.id == "top-component") | .status' "$d/demo_1.0_conformance.json" 2>/dev/null)" = "fail" ]; then
            pass "$1, ANALYZE: the top-component row fails"
        else
            fail "$1, ANALYZE: the top-component row fails"
        fi
    }
    run_analyze meta-string "$DOC_META"
    run_analyze root-string "$DOC_ROOT"
    run_analyze entry-string "$DOC_ENTRY"
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
