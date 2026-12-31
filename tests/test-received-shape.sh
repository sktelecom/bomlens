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
# Only this run's own folder is removed.
trap 'case "$WORK" in "${TMPDIR:-/tmp}"/tmp.*|/tmp/tmp.*) rm -rf -- "$WORK" ;; esac' EXIT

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

# <conformance.json> <label> <status> <path>...: the document-shape row has
# <status> and names every <path>.
shape_row() {
    local f="$1" label="$2" want="$3" got
    shift 3
    got="$(jq -r '.checks[]? | select(.id == "document-shape") | .status' "$f" 2>/dev/null)"
    if [ "$got" = "$want" ] && jq -e '[.checks[] | select(.id == "document-shape") | .missing[]] as $m
            | all($ARGS.positional[]; . as $p | $m | index($p) != null)' "$f" --args "$@" < /dev/null >/dev/null 2>&1; then
        pass "$label: the document-shape row is $want and names $*"
    else
        fail "$label: the document-shape row is $want and names $*" "$(jq -c '.checks[]? | select(.id == "document-shape")' "$f" 2>&1)"
    fi
}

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

shape_row "$WORK/meta-string/meta-string_1_conformance.json" meta-string warn metadata
if jq -e '.checks[] | select(.id == "top-component") | .detail | test("metadata is not an object")' "$WORK/meta-string/meta-string_1_conformance.json" >/dev/null 2>&1; then
    pass "meta-string: the top-component row says metadata is not an object"
else
    fail "meta-string: the top-component row says metadata is not an object"
fi
if grep -q 'WARN: 1 value without the CycloneDX shape left out: metadata (not an object); at metadata' "$WORK/meta-string/validate.log"; then
    pass "meta-string: the conformance check says what it left out"
else
    fail "meta-string: the conformance check says what it left out" "$(grep WARN "$WORK/meta-string/validate.log")"
fi

echo "== metadata.component is a string =="
run_steps root-string "$DOC_ROOT"
check_common root-string

shape_row "$WORK/root-string/root-string_1_conformance.json" root-string warn metadata.component
if jq -e '.checks[] | select(.id == "top-component") | .detail | test("metadata.component is not an object")' "$WORK/root-string/root-string_1_conformance.json" >/dev/null 2>&1; then
    pass "root-string: the top-component row says metadata.component is not an object"
else
    fail "root-string: the top-component row says metadata.component is not an object"
fi

echo "== a components entry is a string =="
run_steps entry-string "$DOC_ENTRY"
check_common entry-string
E="$WORK/entry-string/entry-string_1"
shape_row "${E}_conformance.json" entry-string warn components[0] metadata.component 'components[4].components[0]'
if grep -q 'WARN: 3 values without the CycloneDX shape left out: metadata.component (not an object), 2 components entries (not an object); at metadata.component, components\[0\], components\[4\].components\[0\]' "$WORK/entry-string/validate.log"; then
    pass "entry-string: the conformance check names the count and the positions"
else
    fail "entry-string: the conformance check names the count and the positions" "$(grep WARN "$WORK/entry-string/validate.log")"
fi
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
        # An AI SBOM is checked again from the converted SBOM, which normalize
        # cleaned; the row still reads the document as received.
        shape_row "$d/demo_1.0_conformance.json" "$1, ANALYZE" warn "$3"
        # The step that leaves the value out says so: normalize, or the
        # conformance check for a metadata the status marks replaced before it.
        if grep "^\[$4\] WARN: .* left out: " "$d.log" | grep -qF "$3"; then
            pass "$1, ANALYZE: $4 says what it left out"
        else
            fail "$1, ANALYZE: $4 says what it left out" "$(grep 'WARN' "$d.log" | head -3)"
        fi
    }
    run_analyze meta-string "$DOC_META" metadata validate
    run_analyze root-string "$DOC_ROOT" metadata.component normalize
    run_analyze entry-string "$DOC_ENTRY" 'components[0]' normalize
fi

echo "== a valid root and only string entries, under skt-submission =="
d="$WORK/only-strings"
mkdir -p "$d"
export JQ_ERRLOG="$d/jq-errors.log"
printf '%s\n' '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-01-01T00:00:00Z","tools":[{"name":"t","version":"1"}],"component":{"type":"application","name":"demo","version":"1.0","bom-ref":"demo"}},"components":["x","y"]}' > "$d/in.json"
CONFORMANCE_PROFILE=skt-submission bash "$LIB/validate-sbom.sh" "$d/in.json" "$d/skt" demo > "$d/skt.log" 2>&1
CONFORMANCE_PROFILE=default bash "$LIB/validate-sbom.sh" "$d/in.json" "$d/def" demo > "$d/def.log" 2>&1
no_jq_error "$d/jq-errors.log" "only-strings"
if [ "$(jq -r '.result' "$d/skt_conformance.json" 2>/dev/null)" = "fail" ]; then
    pass "only-strings: the submission does not pass under skt-submission"
else
    fail "only-strings: the submission does not pass under skt-submission" "$(jq -c '{result}' "$d/skt_conformance.json" 2>&1)"
fi
shape_row "$d/skt_conformance.json" "only-strings, skt-submission" fail 'components[0]' 'components[1]'
if jq -e '.checks[] | select(.id == "document-shape") | .required == true' "$d/skt_conformance.json" >/dev/null 2>&1 \
   && jq -e '.checks[] | select(.id == "document-shape") | .required == false' "$d/def_conformance.json" >/dev/null 2>&1; then
    pass "only-strings: document-shape is required under skt-submission only"
else
    fail "only-strings: document-shape is required under skt-submission only"
fi
shape_row "$d/def_conformance.json" "only-strings, default" warn 'components[0]' 'components[1]'

echo "== --analyze: a UTF-16 received SBOM, checked again from the cleaned SBOM =="
d="$WORK/utf16"
mkdir -p "$d/tmp" "$d/out"
export JQ_ERRLOG="$d/jq-errors.log"
U8='{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-01-01T00:00:00Z","tools":[{"name":"t","version":"1"}],"component":{"type":"application","name":"demo","version":"1.0"}},"components":["x",{"type":"library","name":"liba","version":"1.0","purl":"pkg:npm/liba@1.0"}]}'
{ printf '\377\376'; printf '%s\n' "$U8" | iconv -f UTF-8 -t UTF-16LE; } > "$d/received.json"
printf '%s\n' "$U8" | jq "$(cat "$LIB/received-shape.jq")"'
shape_view' > "$d/clean.json"
TMPDIR="$d/tmp" MODE=ANALYZE ANALYZE_SBOM="$d/received.json" bash "$LIB/validate-sbom.sh" "$d/clean.json" "$d/out/rerun" demo > "$d/rerun.log" 2>&1
no_jq_error "$d/jq-errors.log" "utf16"
shape_row "$d/out/rerun_conformance.json" "utf16, the rerun on the cleaned SBOM" warn 'components[0]'
if [ -z "$(ls -A "$d/tmp")" ] && [ -z "$(find "$d/out" -name '.sbom-*' 2>/dev/null)" ]; then
    pass "utf16: the UTF-8 copy of the received SBOM is removed"
else
    fail "utf16: the UTF-8 copy of the received SBOM is removed" "$(ls -A "$d/tmp") $(find "$d/out" -name '.sbom-*')"
fi

echo "== the positions are capped at 50 =="
d="$WORK/cap"
mkdir -p "$d"
export JQ_ERRLOG="$d/jq-errors.log"
"$REAL_JQ" -n '{bomFormat:"CycloneDX",specVersion:"1.6",
    metadata:{timestamp:"2026-01-01T00:00:00Z",tools:[{name:"t",version:"1"}],component:{type:"application",name:"demo",version:"1.0"}},
    components:([range(60) | "x\(.)"] + [{type:"library",name:"liba",version:"1.0",purl:"pkg:npm/liba@1.0"}])}' > "$d/in.json"
bash "$LIB/validate-sbom.sh" "$d/in.json" "$d/cap" demo > "$d/cap.log" 2>&1
no_jq_error "$d/jq-errors.log" "cap"
if jq -e '.checks[] | select(.id == "document-shape")
          | .status == "warn" and (.missing | length) == 50 and .missing[0] == "components[0]" and .missing[49] == "components[49]"
            and (.detail | startswith("60 values without the CycloneDX shape left out: 60 components entries") and endswith("components[19] and 40 more"))' \
        "$d/cap_conformance.json" >/dev/null 2>&1; then
    pass "cap: 60 entries are counted, 50 listed in missing[] and 20 named in the detail"
else
    fail "cap: 60 entries are counted, 50 listed in missing[] and 20 named in the detail" "$(jq -c '.checks[] | select(.id == "document-shape") | {status, n: (.missing | length), detail}' "$d/cap_conformance.json" 2>&1 | head -c 400)"
fi

echo "== properties, licenses and hashes that are not lists of objects =="
VALID='{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-01-01T00:00:00Z","tools":[{"name":"t","version":"1"}],"component":{"type":"application","name":"demo","version":"1.0"}},"components":[{"type":"library","name":"liba","version":"1.0","purl":"pkg:npm/liba@1.0"}]}'
i=0
for case in '.components[0].properties="p"|components[0].properties' \
            '.metadata.properties="p"|metadata.properties' \
            '.metadata.component.properties="p"|metadata.component.properties' \
            '.components[0].licenses="l"|components[0].licenses' \
            '.metadata.component.licenses={}|metadata.component.licenses' \
            '.components[0].hashes="h"|components[0].hashes' \
            '.components[0].properties=["s"]|components[0].properties[0]'; do
    i=$((i + 1))
    expr="${case%%|*}"; at="${case#*|}"
    d="$WORK/field-$i"
    mkdir -p "$d"
    export JQ_ERRLOG="$d/jq-errors.log"
    printf '%s\n' "$VALID" | "$REAL_JQ" "$expr" > "$d/in.json"
    cp "$d/in.json" "$d/norm.json"
    vrc=0; nrc=0
    CONFORMANCE_PROFILE=skt-submission bash "$LIB/validate-sbom.sh" "$d/in.json" "$d/v" demo > "$d/v.log" 2>&1 || vrc=$?
    bash "$LIB/normalize-sbom.sh" "$d/norm.json" > "$d/n.log" 2>&1 || nrc=$?
    no_jq_error "$d/jq-errors.log" "$at"
    if [ "$vrc" -eq 0 ] && [ "$nrc" -eq 0 ]; then
        pass "$at: the conformance check and normalize exit 0"
    else
        fail "$at: the conformance check and normalize exit 0" "validate=$vrc normalize=$nrc"
    fi
    shape_row "$d/v_conformance.json" "$at" fail "$at"
    if grep -qF "WARN: 1 value without the CycloneDX shape left out: 1 properties, licenses or hashes value (not a list of objects); at $at" "$d/n.log"; then
        pass "$at: normalize names the value"
    else
        fail "$at: normalize names the value" "$(grep WARN "$d/n.log")"
    fi
done

echo "== externalReferences, services, metadata.tools and dependencies =="
VALID_DEPS='{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-01-01T00:00:00Z","tools":{"components":[{"type":"application","name":"t","version":"1"}],"services":[{"name":"s"}]},"component":{"type":"application","name":"demo","version":"1.0","bom-ref":"demo"}},"components":[{"type":"library","name":"liba","version":"1.0","purl":"pkg:npm/liba@1.0","bom-ref":"liba","externalReferences":[{"type":"website","url":"https://x.example"}]}],"dependencies":[{"ref":"demo","dependsOn":["liba"]},{"ref":"liba"}],"services":[{"name":"svc","bom-ref":"svc"}]}'
# A well-formed document, tools in the 1.5 object form included, is unchanged.
if printf '%s\n' "$VALID_DEPS" | jq -e "$(cat "$LIB/received-shape.jq")"'. == shape_view and shape_problems == [] and shape_note == ""' >/dev/null 2>&1; then
    pass "a well-formed document, with metadata.tools as an object, is left unchanged"
else
    fail "a well-formed document, with metadata.tools as an object, is left unchanged"
fi
LISTS_OF_OBJECTS="1 externalReferences or services value (not a list of objects)"
TOOLS_VALUE="1 metadata.tools value (not a list of objects, or an object whose components and services are lists of objects)"
FIELD_VALUE="1 properties, licenses or hashes value (not a list of objects)"
DEPENDENCY_VALUE="1 dependencies value (not an object with a string ref, or a dependsOn or provides that is not a list of strings)"
i=0
for case in '.components[0].externalReferences="x"|components[0].externalReferences|'"$LISTS_OF_OBJECTS" \
            '.components[0].externalReferences=["x"]|components[0].externalReferences[0]|'"$LISTS_OF_OBJECTS" \
            '.metadata.component.externalReferences="x"|metadata.component.externalReferences|'"$LISTS_OF_OBJECTS" \
            '.services="x"|services|'"$LISTS_OF_OBJECTS" \
            '.services=["x"]|services[0]|'"$LISTS_OF_OBJECTS" \
            '.services=[{"name":"svc","bom-ref":"svc","properties":["x"]}]|services[0].properties[0]|1 properties, licenses or hashes value (not a list of objects)' \
            '.services=[{"name":"svc","bom-ref":"svc","licenses":"x"}]|services[0].licenses|1 properties, licenses or hashes value (not a list of objects)' \
            '.metadata.tools=["t"]|metadata.tools[0]|'"$TOOLS_VALUE" \
            '.metadata.tools={"components":"x"}|metadata.tools.components|'"$TOOLS_VALUE" \
            '.metadata.tools={"services":["x"]}|metadata.tools.services[0]|'"$TOOLS_VALUE" \
            '.dependencies="x"|dependencies|'"$DEPENDENCY_VALUE" \
            '.metadata.tools="t"|metadata.tools|'"$TOOLS_VALUE" \
            '.metadata.tools=5|metadata.tools|'"$TOOLS_VALUE" \
            '.metadata.tools={"components":[{"name":"t","properties":["x"]}]}|metadata.tools.components[0].properties[0]|'"$FIELD_VALUE" \
            '.metadata.tools=[{"name":"t","externalReferences":"x"}]|metadata.tools[0].externalReferences|'"$LISTS_OF_OBJECTS" \
            '.metadata.tools={"services":[{"name":"t","licenses":"x"}]}|metadata.tools.services[0].licenses|'"$FIELD_VALUE" \
            '.services=[{"name":"svc","bom-ref":"svc","services":[{"name":"in","properties":["x"]}]}]|services[0].services[0].properties[0]|'"$FIELD_VALUE" \
            '.services=[{"name":"svc","bom-ref":"svc","services":"x"}]|services[0].services|'"$LISTS_OF_OBJECTS" \
            '.dependencies[0].provides="x"|dependencies[0].provides|'"$DEPENDENCY_VALUE" \
            '.dependencies[0].provides=["a",2]|dependencies[0].provides[1]|'"$DEPENDENCY_VALUE" \
            '.dependencies[0].ref=7|dependencies[0]|'"$DEPENDENCY_VALUE" \
            '.dependencies=["x"]|dependencies[0]|'"$DEPENDENCY_VALUE" \
            '.dependencies[0].dependsOn="liba"|dependencies[0].dependsOn|'"$DEPENDENCY_VALUE" \
            '.dependencies[0].dependsOn=["liba",1]|dependencies[0].dependsOn[1]|'"$DEPENDENCY_VALUE"; do
    i=$((i + 1))
    expr="${case%%|*}"; rest="${case#*|}"; at="${rest%%|*}"; what="${rest#*|}"
    d="$WORK/lists-$i"
    mkdir -p "$d"
    export JQ_ERRLOG="$d/jq-errors.log"
    printf '%s\n' "$VALID_DEPS" | "$REAL_JQ" "$expr" > "$d/in.json"
    cp "$d/in.json" "$d/norm.json"
    cp "$d/in.json" "$d/doc_1_bom.json"
    vrc=0; nrc=0
    CONFORMANCE_PROFILE=skt-submission bash "$LIB/validate-sbom.sh" "$d/in.json" "$d/v" demo > "$d/v.log" 2>&1 || vrc=$?
    bash "$LIB/normalize-sbom.sh" "$d/norm.json" > "$d/n.log" 2>&1 || nrc=$?
    bash "$LIB/generate-notice.sh" "$d/doc_1_bom.json" "$d/doc_1" demo > "$d/notice.log" 2>&1
    bash "$LIB/generate-risk-report.sh" "$d/doc_1" demo > "$d/risk.log" 2>&1
    bash "$LIB/stamp-document-metadata.sh" "$d/in.json" SOURCE > "$d/stamp.log" 2>&1
    no_jq_error "$d/jq-errors.log" "$at"
    if [ "$vrc" -eq 0 ] && [ "$nrc" -eq 0 ]; then
        pass "$at: the conformance check and normalize exit 0"
    else
        fail "$at: the conformance check and normalize exit 0" "validate=$vrc normalize=$nrc"
    fi
    shape_row "$d/v_conformance.json" "$at" fail "$at"
    if grep -qF "WARN: 1 value without the CycloneDX shape left out: $what; at $at" "$d/n.log"; then
        pass "$at: normalize names the value"
    else
        fail "$at: normalize names the value" "$(grep WARN "$d/n.log")"
    fi
    if [ -s "$d/doc_1_NOTICE.txt" ] && grep -q 'liba@1.0' "$d/doc_1_NOTICE.txt" && [ -s "$d/doc_1_risk-report.md" ]; then
        pass "$at: the NOTICE and the risk report are written and list liba"
    else
        fail "$at: the NOTICE and the risk report are written and list liba" "$(tail -n 2 "$d/notice.log" "$d/risk.log")"
    fi
    if jq -e '.metadata.timestamp != null' "$d/in.json" >/dev/null 2>&1 && ! grep -q 'jq: error' "$d/stamp.log"; then
        pass "$at: the document metadata stamp runs"
    else
        fail "$at: the document metadata stamp runs" "$(tail -n 2 "$d/stamp.log")"
    fi
done

echo "== the dependencies and tools values left out keep what is valid =="
if printf '%s\n' "$VALID_DEPS" | jq -e "$(cat "$LIB/received-shape.jq")"'
        .dependencies = ["x", {"ref":"demo","dependsOn":["liba",1,"svc"]}, {"ref":"liba","dependsOn":"demo"}]
        | .metadata.tools = {"components":[{"name":"t","hashes":"h"},"x"],"services":"y"}
        | .services = [{"name":"s","services":[{"name":"i","properties":["p",{"name":"a","value":"b"}]},3]}]
        | .dependencies += [{"ref":5,"dependsOn":["liba"]},{"ref":"svc","provides":["a",1]}]
        | shape_view
        | .dependencies == [{"ref":"demo","dependsOn":["liba","svc"]}, {"ref":"liba"}, {"ref":"svc","provides":["a"]}]
          and .metadata.tools == {"components":[{"name":"t"}]}
          and .services == [{"name":"s","services":[{"name":"i","properties":[{"name":"a","value":"b"}]}]}]' >/dev/null 2>&1; then
    pass "shape_view keeps the objects and strings, and drops the rest of dependencies and tools"
else
    fail "shape_view keeps the objects and strings, and drops the rest of dependencies and tools"
fi

echo "== the positions of a note are capped at 20 =="
if printf '%s\n' "$VALID_DEPS" | jq -e "$(cat "$LIB/received-shape.jq")"'
        .dependencies = [range(25) | "x\(.)"]
        | shape_note
        | startswith("25 values without the CycloneDX shape left out: 25 dependencies values")
          and endswith("dependencies[19] and 5 more")
          and (split(", ") | length) == 21' >/dev/null 2>&1; then
    pass "a note with 25 values names 20 positions and counts the rest"
else
    fail "a note with 25 values names 20 positions and counts the rest" "$(printf '%s\n' "$VALID_DEPS" | jq -r "$(cat "$LIB/received-shape.jq")"'.dependencies = [range(25) | "x\(.)"] | shape_note' | head -c 300)"
fi

echo "== a component whose properties is not a list of objects, in the NOTICE and the risk report =="
# The NOTICE reads the first-party mark and the source-project marks of every
# component. One entry that is not an object, or a properties that is an
# object, must not empty the counts of the other components.
PROPS_DOC='{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-01-01T00:00:00Z","tools":[{"name":"t","version":"1"}],"component":{"type":"application","name":"demo","version":"1.0"}},"components":[
  {"type":"library","name":"liba","version":"1.0","purl":"pkg:npm/liba@1.0","properties":["x"],"licenses":[{"license":{"id":"MIT"}}]},
  {"type":"library","name":"libb","version":"2.0","purl":"pkg:npm/libb@2.0","properties":{"name":"a","value":"b"},"licenses":[{"license":{"id":"Apache-2.0"}}]},
  {"type":"library","name":"fpown","version":"3.0","properties":["y",{"name":"bomlens:origin","value":"first-party"}],"licenses":[{"license":{"id":"MIT"}}]},
  {"type":"library","name":"proj","version":"1.0","properties":["z",{"name":"bomlens:source-project","value":"true"}],"components":[{"type":"library","name":"inner","version":"4.0","purl":"pkg:npm/inner@4.0","licenses":[{"license":{"id":"MIT"}}]}]}]}'
for mode in SOURCE ANALYZE; do
    d="$WORK/props-$mode"
    mkdir -p "$d"
    export JQ_ERRLOG="$d/jq-errors.log"
    printf '%s\n' "$PROPS_DOC" > "$d/doc_1_bom.json"
    MODE="$mode" bash "$LIB/generate-notice.sh" "$d/doc_1_bom.json" "$d/doc_1" demo > "$d/notice.log" 2>&1
    MODE="$mode" bash "$LIB/generate-risk-report.sh" "$d/doc_1" demo > "$d/risk.log" 2>&1
    no_jq_error "$d/jq-errors.log" "properties, $mode"
    if grep -q 'liba@1.0' "$d/doc_1_NOTICE.txt" && grep -q 'libb@2.0' "$d/doc_1_NOTICE.txt" && grep -q 'inner@4.0' "$d/doc_1_NOTICE.txt" \
       && ! grep -q 'fpown' "$d/doc_1_NOTICE.txt"; then
        pass "properties, $mode: the NOTICE lists liba, libb and inner, and leaves the first-party component out"
    else
        fail "properties, $mode: the NOTICE lists liba, libb and inner, and leaves the first-party component out" "$(grep -c . "$d/doc_1_NOTICE.txt") lines; $(tail -n 2 "$d/notice.log")"
    fi
    # The project mark is honoured in a source scan only.
    if [ "$mode" = SOURCE ]; then want=false; else want=true; fi
    if grep -q 'proj@1.0' "$d/doc_1_NOTICE.txt"; then got=true; else got=false; fi
    if [ "$got" = "$want" ]; then
        pass "properties, $mode: the project mark is honoured only in a source scan (proj listed: $got)"
    else
        fail "properties, $mode: the project mark is honoured only in a source scan (proj listed: $got)"
    fi
    if [ -s "$d/doc_1_risk-report.md" ]; then pass "properties, $mode: the risk report is written"; else fail "properties, $mode: the risk report is written" "$(tail -n 2 "$d/risk.log")"; fi
    # sp_listed alone, without the copy the two scripts read.
    if printf '%s\n' "$PROPS_DOC" | MODE="$mode" jq -e "$(cat "$LIB/source-project.jq")"'
            (sp_listed | map(.name)) as $n
            | all(sp_listed[]; (.properties // []) | type == "array" and all(.[]; type == "object"))
              and ($n | index("liba") != null) and ($n | index("inner") != null)' >/dev/null 2>&1; then
        pass "properties, $mode: sp_listed reads the list and cleans each component's properties"
    else
        fail "properties, $mode: sp_listed reads the list and cleans each component's properties"
    fi
done

echo "== sp_listed keeps a null list as it is, and the reports name the delivered SBOM =="
if printf '%s\n' '{"components":[{"name":"a","properties":null,"licenses":null}]}' | jq -e "$(cat "$LIB/source-project.jq")"'
        sp_listed == [{"name":"a","properties":null,"licenses":null}]' >/dev/null 2>&1; then
    pass "sp_listed leaves a null properties and licenses as received"
else
    fail "sp_listed leaves a null properties and licenses as received"
fi
d="$WORK/name"
mkdir -p "$d/tmpcopy" "$d/fakebin"
printf '%s\n' "$PROPS_DOC" > "$d/doc_1_bom.json"
TMPDIR="$d/tmpcopy" bash "$LIB/generate-notice.sh" "$d/doc_1_bom.json" "$d/doc_1" demo > "$d/notice.log" 2>&1
TMPDIR="$d/tmpcopy" bash "$LIB/generate-risk-report.sh" "$d/doc_1" demo > "$d/risk.log" 2>&1
if ! grep -rqF "$d/tmpcopy" "$d/notice.log" "$d/risk.log" "$d/doc_1_NOTICE.txt" "$d/doc_1_NOTICE.html" "$d/doc_1_risk-report.md" "$d/doc_1_risk-report.html" 2>/dev/null; then
    pass "the NOTICE and the risk report name no temporary file"
else
    fail "the NOTICE and the risk report name no temporary file"
fi
# assess-completeness.sh, handed the cleaned copy, names the delivered SBOM.
printf '%s\n' '{"bomFormat":"CycloneDX","components":[]}' > "$d/c_bom.json"
printf '#!/bin/bash\nfor a in "$@"; do [ "$a" = "--slurpfile" ] && exit 1; done\nexec "%s" "$@"\n' "$REAL_JQ" > "$d/fakebin/jq"
chmod +x "$d/fakebin/jq"
if PATH="$d/fakebin:$PATH" BOMLENS_SBOM_NAME="$d/real_bom.json" bash "$LIB/assess-completeness.sh" "$d/c_bom.json" "$d/c" 2>&1 | grep -qF "could not assess $d/real_bom.json"; then
    pass "the completeness warning names the delivered SBOM when it reads a copy"
else
    fail "the completeness warning names the delivered SBOM when it reads a copy"
fi

echo "== the metadata stamps say what they left out =="
d="$WORK/stamp-note"
mkdir -p "$d"
printf '%s\n' "$DOC_ENTRY" > "$d/s.json"
bash "$LIB/stamp-metadata.sh" "$d/s.json" demo 1.0 > "$d/s.log" 2>&1
if grep -q '\[stamp\] WARN: 3 values without the CycloneDX shape left out: .*; at metadata.component, components\[0\], components\[4\].components\[0\]' "$d/s.log"; then
    pass "stamp-metadata.sh names the count and the positions"
else
    fail "stamp-metadata.sh names the count and the positions" "$(grep WARN "$d/s.log")"
fi

echo "== a document nested deeper than jq can read and write =="
# The checks hold on jq 1.7 (parsing stops at 256 units of nesting) and on jq 1.8
# (the part below is written as "<skipped: too deep>"): each case asserts the
# refusal or the unchanged file, never a version's own wording.
deep_doc() {
    python3 -c '
import json, sys
n = int(sys.argv[1])
node = {"type": "library", "name": "leaf", "version": "1.0"}
for i in range(n):
    node = {"type": "library", "name": "n%d" % i, "version": "1.0", "components": [node]}
print(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [node]}))' "$1"
}
d="$WORK/depth"
mkdir -p "$d"
deep_doc 150 > "$d/deep.json"
deep_doc 60 > "$d/ok.json"
deep_doc 76 > "$d/edge-ok.json"
deep_doc 78 > "$d/edge-deep.json"

rc=0; python3 -I "$LIB/check-sbom-depth.py" "$d/deep.json" > "$d/c.out" 2> "$d/c.err" || rc=$?
if [ "$rc" -eq 1 ] && grep -q 'deep.json is nested too deeply.*opens at depth [0-9]*.*at most 232' "$d/c.err"; then
    pass "check-sbom-depth.py refuses a 150-level document and names the file, the depth and the limit"
else
    fail "check-sbom-depth.py refuses a 150-level document" "rc=$rc $(cat "$d/c.err")"
fi
if python3 -I "$LIB/check-sbom-depth.py" "$d/ok.json" && python3 -I "$LIB/check-sbom-depth.py" "$d/edge-ok.json"; then
    pass "check-sbom-depth.py accepts 60 and 76 levels"
else
    fail "check-sbom-depth.py accepts 60 and 76 levels"
fi
if ! python3 -I "$LIB/check-sbom-depth.py" "$d/edge-deep.json" 2>/dev/null; then
    pass "check-sbom-depth.py refuses 78 levels"
else
    fail "check-sbom-depth.py refuses 78 levels"
fi
# The depth is counted the way jq's parser does: wherever this jq parses a
# document of 256 units of nesting, it must also be one the check measures as 256.
python3 -c 'print("["*256 + "]"*256)' > "$d/a256.json"
python3 -c 'print("["*257 + "]"*257)' > "$d/a257.json"
python3 -c 'print("{\"k\":"*127 + "{}" + "}"*127)' > "$d/o255.json"
if jq empty "$d/a256.json" >/dev/null 2>&1; then
    got256="$(python3 -I -c '
import importlib.util, sys
sp = importlib.util.spec_from_file_location("c", sys.argv[1]); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m)
print(m.max_open_depth(open(sys.argv[2], "rb").read()), m.max_open_depth(open(sys.argv[3], "rb").read()), m.max_open_depth(open(sys.argv[4], "rb").read()))' "$LIB/check-sbom-depth.py" "$d/a256.json" "$d/a257.json" "$d/o255.json")"
    if [ "$got256" = "256 257 255" ]; then
        pass "check-sbom-depth.py measures depth in the units jq's parser counts"
    else
        fail "check-sbom-depth.py measures depth in the units jq's parser counts" "$got256"
    fi
fi

# normalize: a deep file is left as it was, a shallow one is normalized.
cp "$d/deep.json" "$d/n.json"
bash "$LIB/normalize-sbom.sh" "$d/n.json" > "$d/n.log" 2>&1 || true
if cmp -s "$d/deep.json" "$d/n.json" && ! grep -qF 'skipped: too deep' "$d/n.json"; then
    pass "normalize-sbom.sh leaves a 150-level document unchanged"
else
    fail "normalize-sbom.sh leaves a 150-level document unchanged" "$(tail -n 2 "$d/n.log")"
fi
cp "$d/ok.json" "$d/n2.json"
if bash "$LIB/normalize-sbom.sh" "$d/n2.json" > "$d/n2.log" 2>&1 && grep -q '^\[normalize\] normalized: ' "$d/n2.log" \
    && ! cmp -s "$d/ok.json" "$d/n2.json" && [ "$(jq -c '[.. | objects | select(.type? == "library") | .name] | sort' "$d/ok.json")" = "$(jq -c '[.. | objects | select(.type? == "library") | .name] | sort' "$d/n2.json")" ] \
    && ! grep -qF 'skipped: too deep' "$d/n2.json"; then
    pass "normalize-sbom.sh normalizes a 60-level document (rewritten, every component kept)"
else
    fail "normalize-sbom.sh normalizes a 60-level document" "$(tail -n 2 "$d/n2.log")"
fi

# The shared write helpers never replace a document with a damaged one.
cp "$d/ok.json" "$d/w.json"
printf '{"a":' > "$d/w.new"
if ! bash -c '. "$0/pipeline-step.sh"; sbom_swap_in "$1" "$2"' "$LIB" "$d/w.new" "$d/w.json" && cmp -s "$d/ok.json" "$d/w.json"; then
    pass "sbom_swap_in keeps the file when the new copy is not valid JSON"
else
    fail "sbom_swap_in keeps the file when the new copy is not valid JSON"
fi
printf '{"a":1}\n' > "$d/w.new"
if bash -c '. "$0/pipeline-step.sh"; sbom_swap_in "$1" "$2"' "$LIB" "$d/w.new" "$d/w.json" && [ "$(jq -c . "$d/w.json")" = '{"a":1}' ]; then
    pass "sbom_swap_in replaces the file with a good copy"
else
    fail "sbom_swap_in replaces the file with a good copy"
fi
# Text that merely equals the placeholder (a description) is not damage.
printf '{"description":"<skipped: too deep>"}\n' > "$d/w.json"
printf '{"description":"<skipped: too deep>","n":1}\n' > "$d/w.new"
if bash -c '. "$0/pipeline-step.sh"; sbom_swap_in "$1" "$2"' "$LIB" "$d/w.new" "$d/w.json" && [ "$(jq -r .n "$d/w.json")" = 1 ]; then
    pass "sbom_swap_in accepts a copy whose placeholder-like values were already in the file"
else
    fail "sbom_swap_in accepts a copy whose placeholder-like values were already in the file"
fi
printf '{"description":"x"}\n' > "$d/w.json"
printf '{"description":"<skipped: too deep>"}\n' > "$d/w.new"
if bash -c '. "$0/pipeline-step.sh"; sbom_swap_in "$1" "$2"' "$LIB" "$d/w.new" "$d/w.json" && [ "$(jq -r .description "$d/w.json")" = "<skipped: too deep>" ]; then
    pass "sbom_swap_in accepts a copy with a description equal to the placeholder text (it is valid JSON)"
else
    fail "sbom_swap_in accepts a copy with a description equal to the placeholder text (it is valid JSON)"
fi
printf '{"a":[<skipped: too deep>]}\n' > "$d/w.new"
if ! bash -c '. "$0/pipeline-step.sh"; sbom_swap_in "$1" "$2"' "$LIB" "$d/w.new" "$d/w.json" && [ "$(jq -r .description "$d/w.json")" = "<skipped: too deep>" ]; then
    pass "sbom_swap_in keeps the file when the copy holds jq's bare marker"
else
    fail "sbom_swap_in keeps the file when the copy holds jq's bare marker"
fi
cp "$d/deep.json" "$d/w.json"
if bash -c '. "$0/pipeline-step.sh"; mark_pipeline_warning "$1" normalize; mark_document_status "$1" bomlens:t x; clear_document_status "$1" bomlens:t' "$LIB" "$d/w.json" \
    && cmp -s "$d/deep.json" "$d/w.json"; then
    pass "the status stamps leave a 150-level document unchanged and do not fail"
else
    fail "the status stamps leave a 150-level document unchanged and do not fail"
fi
cp "$d/ok.json" "$d/w.json"
bash -c '. "$0/pipeline-step.sh"; mark_pipeline_warning "$1" normalize' "$LIB" "$d/w.json"
if jq -e '.metadata.properties[] | select(.name == "bomlens:pipeline-step-failed" and .value == "normalize")' "$d/w.json" >/dev/null 2>&1; then
    pass "mark_pipeline_warning still stamps a 60-level document"
else
    fail "mark_pipeline_warning still stamps a 60-level document"
fi

# Whole runs through entrypoint.sh.
if [ "${BASH_VERSINFO[0]}" -ge 4 ]; then
    run_depth() {
        # <name> <env assignment>...: runs the entrypoint with MODE and inputs in $d/<name>
        local name="$1" rc=0
        shift
        mkdir -p "$d/run-$name"
        ( cd "$d/run-$name" && env PROJECT_NAME=demo PROJECT_VERSION=1.0 HOST_OUTPUT_DIR="$d/run-$name" \
            BOMLENS_LIBDIR="$LIB" UPLOAD_ENABLED=false GENERATE_SECURITY=false DEEP_CVE=false SECURITY_ENRICH=false \
            "$@" bash "$ROOT_DIR/docker/entrypoint.sh" ) > "$d/run-$name.log" 2>&1 || rc=$?
        echo "$rc" > "$d/run-$name.rc"
    }
    refused() {
        # <name> <file name>: non-zero exit, the clear error, no SBOM written
        if [ "$(cat "$d/run-$1.rc")" -ne 0 ] && grep -q "\[ERROR\] $2 is nested too deeply" "$d/run-$1.log" \
            && ! ls "$d/run-$1"/*_bom.json >/dev/null 2>&1; then
            pass "$3: refused with a clear error and no SBOM written"
        else
            fail "$3: refused with a clear error and no SBOM written" "rc=$(cat "$d/run-$1.rc") $(tail -n 3 "$d/run-$1.log")"
        fi
    }
    run_depth analyze-deep MODE=ANALYZE ANALYZE_SBOM="$d/deep.json"
    refused analyze-deep deep.json "ANALYZE, 150 levels"
    run_depth analyze-ok MODE=ANALYZE ANALYZE_SBOM="$d/ok.json"
    if [ "$(cat "$d/run-analyze-ok.rc")" -eq 0 ] && jq empty "$d/run-analyze-ok/demo_1.0_bom.json" >/dev/null 2>&1 \
        && ! grep -rqF 'skipped: too deep' "$d/run-analyze-ok" && ! grep -q 'WARN: post-process step' "$d/run-analyze-ok.log" \
        && ! grep -qE 'not valid JSON; skipping|jq exit 5|Exceeds depth limit' "$d/run-analyze-ok.log"; then
        pass "ANALYZE, 60 levels: runs to the end, every step ran, no damage"
    else
        fail "ANALYZE, 60 levels: runs to the end, every step ran, no damage" "rc=$(cat "$d/run-analyze-ok.rc") $(grep -E 'WARN|ERROR' "$d/run-analyze-ok.log" | head -3)"
    fi
    python3 -c '
import sys
n = int(sys.argv[1])
s = "<?xml version=\"1.0\"?><bom xmlns=\"http://cyclonedx.org/schema/bom/1.4\" version=\"1\"><components>"
for i in range(n):
    s += "<component type=\"library\"><name>c%d</name><version>1.0</version><components>" % i
s += "</components></component>" * n
print(s + "</components></bom>")' 150 > "$d/deep-xml.xml"
    run_depth analyze-xml MODE=ANALYZE ANALYZE_SBOM="$d/deep-xml.xml"
    refused analyze-xml deep-xml.xml "ANALYZE, CycloneDX XML 150 levels"
    run_depth merge-deep MODE=MERGE MERGE_FILES="$d/ok.json $d/deep.json"
    refused merge-deep deep.json "MERGE, one input of 150 levels"
    # A value equal to the placeholder text is data, not damage.
    jq '.components[0].description = "<skipped: too deep>"' "$d/ok.json" > "$d/text-a.json"
    cp "$d/text-a.json" "$d/text-b.json"
    run_depth analyze-text MODE=ANALYZE ANALYZE_SBOM="$d/text-a.json"
    if [ "$(cat "$d/run-analyze-text.rc")" -eq 0 ] && jq -e '.. | strings | select(. == "<skipped: too deep>")' "$d/run-analyze-text/demo_1.0_bom.json" >/dev/null 2>&1; then
        pass "ANALYZE: a description equal to the placeholder text passes and is kept"
    else
        fail "ANALYZE: a description equal to the placeholder text passes and is kept" "rc=$(cat "$d/run-analyze-text.rc") $(grep ERROR "$d/run-analyze-text.log" | head -2)"
    fi
    run_depth merge-text MODE=MERGE MERGE_FILES="$d/text-a.json $d/text-b.json"
    if [ "$(cat "$d/run-merge-text.rc")" -eq 0 ] && ls "$d/run-merge-text"/*_bom.json >/dev/null 2>&1; then
        pass "MERGE: inputs holding the placeholder text as a value are merged"
    else
        fail "MERGE: inputs holding the placeholder text as a value are merged" "rc=$(cat "$d/run-merge-text.rc") $(grep ERROR "$d/run-merge-text.log" | head -2)"
    fi
    # A step that leaves a damaged SBOM: the run fails, the result is renamed.
    mkdir -p "$d/libcopy"
    for f in "$LIB"/*; do ln -sf "$f" "$d/libcopy/$(basename "$f")"; done
    rm -f "$d/libcopy/normalize-sbom.sh"
    printf '#!/bin/bash\nprintf "{\\"bomFormat\\":" > "$1"\n' > "$d/libcopy/normalize-sbom.sh"
    rc=0; mkdir -p "$d/run-damaged"
    ( cd "$d/run-damaged" && env MODE=ANALYZE ANALYZE_SBOM="$d/ok.json" PROJECT_NAME=demo PROJECT_VERSION=1.0 HOST_OUTPUT_DIR="$d/run-damaged" \
        BOMLENS_LIBDIR="$d/libcopy" UPLOAD_ENABLED=false GENERATE_SECURITY=false DEEP_CVE=false SECURITY_ENRICH=false \
        bash "$ROOT_DIR/docker/entrypoint.sh" ) > "$d/run-damaged.log" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ] && [ -e "$d/run-damaged/demo_1.0_bom.refused.json" ] && [ ! -e "$d/run-damaged/demo_1.0_bom.json" ] \
        && grep -q '\[ERROR\] the SBOM written by this run' "$d/run-damaged.log"; then
        pass "a damaged final SBOM fails the run and leaves no normally named _bom.json"
    else
        fail "a damaged final SBOM fails the run and leaves no normally named _bom.json" "rc=$rc $(ls "$d/run-damaged" | tr '\n' ' ') $(tail -n 2 "$d/run-damaged.log")"
    fi
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
