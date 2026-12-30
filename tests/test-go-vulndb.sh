#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-go-vulndb.sh - the Go vulnerability database match (go-vulndb step).
#
# No Docker, no network. Runs docker/lib/scan-go-vulndb.py against a small
# fixture export (tests/fixtures/go-vulndb/db, also zipped here as vulndb.zip
# is published) and a fixture SBOM, then scan-security.sh with Trivy stubbed,
# then entrypoint.sh (POSTPROCESS) for the step the result manifest records.
#
# The fixture covers: a module recorded with +incompatible versions, an
# advisory on a package path of a module, an advisory Trivy already reports
# under its CVE (written once), a withdrawn record, the standard library with
# a Go release name, a pseudo-version with last_affected, a /v2 module that
# must not match its v1 path, one module in three entries (the fixed version
# is the one no entry still marks as affected), the toolchain with a build
# suffix, a stdlib advisory Trivy reports under another version form, and a
# module whose version cannot be read. The database age checks use a stale
# snapshot and file:// URLs in place of vuln.go.dev.

set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT_DIR/docker/lib"
FIX="$ROOT_DIR/tests/fixtures/go-vulndb"
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }

command -v jq >/dev/null 2>&1 || { echo "[ERROR] jq is required"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "[ERROR] python3 is required"; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# The fixture database is from 2026-11-01: the age checks below set their own
# limit, and a downloaded replacement goes into this folder.
export BOMLENS_GO_VULNDB_MAX_AGE_DAYS=100000
mkdir -p "$WORK/tmp"
export TMPDIR="$WORK/tmp"

# The fixture folder as vulndb.zip is published: index/ and ID/ at the top.
python3 - "$FIX/db" "$WORK/vulndb.zip" <<'PY'
import os, sys, zipfile
root, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w") as z:
    for d, _, files in os.walk(root):
        for f in sorted(files):
            full = os.path.join(d, f)
            z.write(full, os.path.relpath(full, root).replace(os.sep, "/"))
PY
# The age counts from when an export was taken: with no .fetched beside it,
# the file's modification time. Date this one as the fixture's own date.
touch -t 202611010000 "$WORK/vulndb.zip"

summary() {
    jq -r '[.Results[].Vulnerabilities[] | "\(.PkgName) \(.InstalledVersion) \(.VulnerabilityID) \(.Severity) \(.FixedVersion // "-") \(.["bomlens:goVulnDB"].match)"] | sort | .[]' "$1"
}
EXPECTED='github.com/docker/docker v20.10.7+incompatible CVE-2099-1001 HIGH 20.10.11+incompatible module
github.com/example/pseudo v0.0.0-20210601000000-abcdefabcdef GO-2099-0006 UNKNOWN - module
github.com/klauspost/compress/zstd v1.17.0 CVE-2099-1002 UNKNOWN 1.20.2 package
github.com/redis/go-redis/v9 v9.5.3 CVE-2099-1007 UNKNOWN 9.6.3 module
stdlib go1.21.3 CVE-2099-1005 UNKNOWN 1.21.5 module
toolchain go1.21.3 X:boringcrypto CVE-2099-1008 UNKNOWN 1.21.5 module'

echo "== scan-go-vulndb.py: matching rules =="
python3 "$LIB/scan-go-vulndb.py" "$FIX/sbom.json" "$WORK/dir" "$FIX/db" "$FIX/trivy-report.json" > "$WORK/dir.log" 2>&1
rc=$?
[ "$rc" = 0 ] && [ -f "$WORK/dir_security_govulndb.json" ] \
    && pass "a folder export: exit 0 and the sidecar is written" || fail "exit $rc" "$(cat "$WORK/dir.log")"
got="$(summary "$WORK/dir_security_govulndb.json" 2>&1)"
[ "$got" = "$EXPECTED" ] \
    && pass "+incompatible, package path, stdlib and toolchain release names and pseudo-version are matched; go-redis/v9 9.5.3 is fixed in 9.6.3, not 9.5.5; the fixed docker/cli, compress@v1.15.15 and pseudo/v2 are not" \
    || fail "findings differ" "$(diff <(printf '%s\n' "$EXPECTED") <(printf '%s\n' "$got"))"
[ "$(jq -r '[.Results[].Vulnerabilities[] | select(.PkgName == "github.com/aws/aws-sdk-go")] | length' "$WORK/dir_security_govulndb.json")" = 0 ] \
    && [ "$(jq -r '.GoVulnDB.AlreadyReported' "$WORK/dir_security_govulndb.json")" = 2 ] \
    && jq -e '[.Results[].Vulnerabilities[] | .VulnerabilityID] | index("CVE-2099-1009") | not' "$WORK/dir_security_govulndb.json" >/dev/null \
    && pass "an advisory Trivy reports under its CVE for the same module is not written again, also for stdlib v1.21.3 against go1.21.3" \
    || fail "aws-sdk-go: $(jq -c '.GoVulnDB' "$WORK/dir_security_govulndb.json")"
jq -e '[.Results[].Vulnerabilities[] | .VulnerabilityID] | index("CVE-2099-1004") | not' "$WORK/dir_security_govulndb.json" >/dev/null \
    && pass "a withdrawn record is not reported" || fail "the withdrawn GO-2099-0004 was reported"
jq -e '[.Results[].Vulnerabilities[] | select(.VulnerabilityID == "CVE-2099-1001")][0]
       | .VendorIDs == ["GO-2099-0001", "GHSA-aaaa-bbbb-cccc"] and .SeveritySource == "ghsa"
         and .CVSS.ghsa.V3Score == 8.8 and .PrimaryURL == "https://pkg.go.dev/vuln/GO-2099-0001"
         and .DataSource.ID == "go-vulndb" and .PkgIdentifier.BOMRef == "docker" and .Status == "fixed"' \
    "$WORK/dir_security_govulndb.json" >/dev/null \
    && pass "the finding is filed under its CVE, lists its GO and GHSA ids, and takes the rating Trivy gives the CVE on another module" \
    || fail "docker finding: $(jq -c '[.Results[].Vulnerabilities[] | select(.VulnerabilityID == "CVE-2099-1001")][0] | del(.Description)' "$WORK/dir_security_govulndb.json")"
jq -e '.GoVulnDB | .Modified == "2026-11-01T00:00:00Z" and .Records == 8 and .Components == 11 and .New == 6 and .Source == "named" and (.AgeDays | type) == "number"' \
    "$WORK/dir_security_govulndb.json" >/dev/null \
    && pass "the sidecar records the database date, the records read and the counts" \
    || fail "GoVulnDB: $(jq -c '.GoVulnDB' "$WORK/dir_security_govulndb.json")"

grep -qF "[go-vulndb] WARN: 1 Go module(s) skipped: their version is not a semantic version or a Go release (e.g. pkg:golang/example.com/main@(devel))" "$WORK/dir.log" \
    && pass "one WARN line counts the Go modules whose version could not be read" || fail "no WARN line" "$(cat "$WORK/dir.log")"

python3 "$LIB/scan-go-vulndb.py" "$FIX/sbom.json" "$WORK/zip" "$WORK/vulndb.zip" "$FIX/trivy-report.json" > "$WORK/zip.log" 2>&1
[ "$(summary "$WORK/zip_security_govulndb.json" 2>&1)" = "$EXPECTED" ] \
    && pass "vulndb.zip gives the same findings as the unpacked folder" || fail "zip: $(cat "$WORK/zip.log")"

python3 "$LIB/scan-go-vulndb.py" "$FIX/sbom.json" "$WORK/alone" "$FIX/db" > /dev/null 2>&1
jq -e '[.Results[].Vulnerabilities[] | .VulnerabilityID] | (index("CVE-2099-1003") != null) and (index("CVE-2099-1009") != null) and length == 8' "$WORK/alone_security_govulndb.json" >/dev/null \
    && pass "without a report to compare with, the advisory Trivy had is reported here" \
    || fail "no reports: $(summary "$WORK/alone_security_govulndb.json")"

echo "== scan-go-vulndb.py: exit codes and unsafe input =="
jq '.components |= map(select(.purl | startswith("pkg:golang/") | not))' "$FIX/sbom.json" > "$WORK/npm-only.json"
python3 "$LIB/scan-go-vulndb.py" "$WORK/npm-only.json" "$WORK/npm" "$FIX/db" > /dev/null 2>&1
rc=$?
{ [ "$rc" = 11 ] && [ ! -f "$WORK/npm_security_govulndb.json" ]; } \
    && pass "no Go module in the SBOM: exit 11, no sidecar" || fail "exit $rc for an SBOM with no Go module"
jq '.components = [{"type":"library","name":"example.com/main","version":"(devel)","purl":"pkg:golang/example.com/main@(devel)"}]' "$FIX/sbom.json" > "$WORK/devel.json"
python3 "$LIB/scan-go-vulndb.py" "$WORK/devel.json" "$WORK/devel" "$FIX/db" > /dev/null 2>&1
rc=$?
{ [ "$rc" = 0 ] && [ "$(jq -r '.GoVulnDB.Components' "$WORK/devel_security_govulndb.json")" = 0 ]; } \
    && pass "a Go module with no semantic version: the sidecar says no component was matched" || fail "exit $rc for (devel)"
printf 'not a zip' > "$WORK/broken.zip"
python3 "$LIB/scan-go-vulndb.py" "$FIX/sbom.json" "$WORK/broken" "$WORK/broken.zip" > /dev/null 2>&1
rc=$?
{ [ "$rc" = 3 ] && [ ! -f "$WORK/broken_security_govulndb.json" ]; } \
    && pass "an unreadable database: exit 3, no sidecar" || fail "exit $rc for a broken database"
python3 - "$WORK/slip.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("index/db.json", '{"modified":"2026-11-01T00:00:00Z"}')
    z.writestr("../../ID/GO-2099-9999.json", '{"id":"GO-2099-9999","affected":[]}')
    z.writestr("ID/../../escape.json", "{}")
PY
python3 "$LIB/scan-go-vulndb.py" "$FIX/sbom.json" "$WORK/slip" "$WORK/slip.zip" > /dev/null 2>&1
rc=$?
{ [ "$rc" = 3 ] && [ ! -e "$WORK/escape.json" ] && [ ! -e "$ROOT_DIR/../escape.json" ]; } \
    && pass "an archive whose only records have traversal names is read as empty (exit 3) and nothing is written outside" \
    || fail "traversal archive: exit $rc"
mkdir -p "$WORK/linkdb/index" "$WORK/linkdb/ID"
cp "$FIX/db/index/db.json" "$WORK/linkdb/index/"
ln -s "$FIX/db/ID/GO-2099-0001.json" "$WORK/linkdb/ID/GO-2099-0001.json"
python3 "$LIB/scan-go-vulndb.py" "$FIX/sbom.json" "$WORK/link" "$WORK/linkdb" > /dev/null 2>&1
rc=$?
[ "$rc" = 3 ] && pass "a folder record that links outside the folder is refused" || fail "exit $rc for a symbolic link out of the folder"

echo "== scan-go-vulndb.py: version order =="
if python3 - "$LIB/scan-go-vulndb.py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("gv", sys.argv[1])
gv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gv)
p, c = gv.parse_semver, gv.compare
cases = [
    ("v20.10.7+incompatible", "20.10.7", 0),
    ("1.2.3-0", "1.2.3-alpha", -1),
    ("1.2.3-alpha.1", "1.2.3-alpha.beta", -1),
    ("1.2.3-rc.2", "1.2.3-rc.10", -1),
    ("1.2.3-rc.1", "1.2.3", -1),
    ("0.0.0-20210101000000-abcdefabcdef", "0.0.0-20220101000000-0123456789ab", -1),
    ("1.2.4-0.20210101000000-abcdefabcdef", "1.2.3", 1),
]
bad = [(a, b, want, c(p(a), p(b))) for a, b, want in cases if c(p(a), p(b)) != want]
assert gv.stdlib_version("go1.21") == "1.21.0", gv.stdlib_version("go1.21")
assert gv.stdlib_version("go1.22rc1") == "1.22.0-rc.1", gv.stdlib_version("go1.22rc1")
assert p("(devel)") is None and p("latest") is None
for given, want in [("go1.21.3 X:boringcrypto", "1.21.3"), ("go1.21.3-bigcorp", "1.21.3"),
                    ("v1.21.3", "1.21.3"), ("1.21.0-rc.2", "1.21.0-rc.2"), ("1.21.3-bigcorp", "1.21.3"),
                    ("(devel)", None)]:
    assert gv.stdlib_version(given) == want, (given, gv.stdlib_version(given))
assert gv.component_key("stdlib", "go1.21.3") == gv.component_key("stdlib", "v1.21.3") == "stdlib@1.21.3"
assert gv.component_key("toolchain", "go1.21.3 X:boringcrypto") == "toolchain@1.21.3"
if bad:
    print(bad)
    sys.exit(1)
PY
then pass "semver order: build metadata ignored, pre-releases and pseudo-versions in order, Go release names with build suffixes dropped, one stdlib key for every version form"
else fail "version order"
fi

echo "== go-components.py: the standard library as pkg:github/golang/go, a binary's main module on the root =="
# The fixture SBOM as a scan delivers it: go-components.py rewrites stdlib and
# drops the (devel) main module. The Go match still reads stdlib as stdlib, and
# Trivy's finding on it (written back in the delivered form by scan-security.sh)
# still counts as already reported.
jq '.metadata = {component: {type: "application", name: "p", version: "1", "bom-ref": "root"}}' "$FIX/sbom.json" > "$WORK/gc.json"
python3 "$LIB/go-components.py" "$WORK/gc.json" > "$WORK/gc.log" 2>&1
jq -e '[.components[] | select(.name == "stdlib")][0] | .purl == "pkg:github/golang/go@go1.21.3" and .version == "go1.21.3"' "$WORK/gc.json" >/dev/null \
    && jq -e '[.components[] | select(.name == "toolchain")][0] | .purl == "pkg:golang/toolchain@go1.21.3%20X:boringcrypto"' "$WORK/gc.json" >/dev/null \
    && pass "stdlib go1.21.3 is written as pkg:github/golang/go@go1.21.3; the toolchain is left alone" \
    || fail "stdlib: $(jq -c '[.components[] | select(.name == "stdlib" or .name == "toolchain") | {name, version, purl}]' "$WORK/gc.json")"
jq -e '([.components[] | select(.name == "stdlib")][0].properties | [.[] | select(.name == "bomlens:purl-alias") | .value] == ["pkg:golang/stdlib@go1.21.3"])
       and ([.components[] | select(.name != "stdlib") | .properties[]? | select(.name == "bomlens:purl-alias")] | length == 0)' "$WORK/gc.json" >/dev/null \
    && pass "stdlib carries bomlens:purl-alias = the scanner's pkg:golang/stdlib purl; no other component has one" \
    || fail "alias: $(jq -c '[.components[] | {name, p: .properties}]' "$WORK/gc.json")"
cat > "$WORK/gc-alias.json" <<'JSON'
{"bomFormat": "CycloneDX", "specVersion": "1.6",
 "metadata": {"component": {"type": "application", "name": "p", "version": "1", "bom-ref": "root"}},
 "components": [{"type": "library", "name": "stdlib", "version": "1.25.5", "purl": "pkg:golang/stdlib@1.25.5", "bom-ref": "std",
   "properties": [{"name": "bomlens:purl-alias", "value": "pkg:golang/stdlib@1.25.5"}]}]}
JSON
python3 "$LIB/go-components.py" "$WORK/gc-alias.json" > /dev/null 2>&1
jq -e '[.components[0].properties[] | select(.name == "bomlens:purl-alias")] | length == 1 and .[0].value == "pkg:golang/stdlib@1.25.5"' "$WORK/gc-alias.json" >/dev/null \
    && pass "a stdlib component that already carries the same alias gets no second one" || fail "alias duplicated"
jq -e '([.components[] | select(.name == "example.com/main")] | length == 0)
       and ([.metadata.component.properties[]? | select(.name == "bomlens:go-main-module") | .value] == ["example.com/main"])' "$WORK/gc.json" >/dev/null \
    && pass "the (devel) main module leaves components[] and is recorded on the root as bomlens:go-main-module" \
    || fail "main module: $(jq -c '{root: .metadata.component, main: [.components[] | select(.name == "example.com/main")]}' "$WORK/gc.json")"
jq '(.Results[].Vulnerabilities[] | select(.PkgName == "stdlib") | .PkgIdentifier.PURL) = "pkg:github/golang/go@go1.21.3"' \
    "$FIX/trivy-report.json" > "$WORK/gc-trivy.json"
python3 "$LIB/scan-go-vulndb.py" "$WORK/gc.json" "$WORK/gc" "$FIX/db" "$WORK/gc-trivy.json" > "$WORK/gc-vdb.log" 2>&1
[ "$(summary "$WORK/gc_security_govulndb.json" 2>&1)" = "$EXPECTED" ] \
    && jq -e '[.Results[].Vulnerabilities[] | select(.PkgName == "stdlib")][0].PkgIdentifier.PURL == "pkg:github/golang/go@go1.21.3"
              and (.GoVulnDB.AlreadyReported == 2) and (.GoVulnDB.Components == 11)' "$WORK/gc_security_govulndb.json" >/dev/null \
    && pass "the Go match reads pkg:github/golang/go as stdlib: the same findings, filed under the delivered purl, Trivy's stdlib CVE not repeated" \
    || fail "go-vulndb on the rewritten SBOM" "$(summary "$WORK/gc_security_govulndb.json"; jq -c '.GoVulnDB' "$WORK/gc_security_govulndb.json"; cat "$WORK/gc-vdb.log")"
# syft's shape for a Go binary: the main module with version UNKNOWN and no
# version in its purl, named in syft:metadata:mainModule; a main module built
# from a tag keeps its version and stays; cdxgen's bom-ref (the purl itself)
# follows the purl, and the edges with it.
cat > "$WORK/gc-bin.json" <<'JSON'
{"bomFormat": "CycloneDX", "specVersion": "1.6",
 "metadata": {"component": {"type": "file", "name": "p", "version": "1", "bom-ref": "root"}},
 "components": [
  {"type": "library", "name": "example.com/app", "version": "UNKNOWN", "purl": "pkg:golang/example.com/app", "bom-ref": "main",
   "properties": [{"name": "syft:metadata:mainModule", "value": "example.com/app"}]},
  {"type": "library", "name": "example.com/tool", "version": "v1.2.0", "purl": "pkg:golang/example.com/tool@v1.2.0", "bom-ref": "tool",
   "properties": [{"name": "syft:metadata:mainModule", "value": "example.com/tool"}]},
  {"type": "library", "name": "stdlib", "version": "1.25.5", "purl": "pkg:golang/stdlib@1.25.5", "bom-ref": "pkg:golang/stdlib@1.25.5"},
  {"type": "library", "name": "stdlib", "version": "v1.21.0-rc.2", "purl": "pkg:golang/stdlib@v1.21.0-rc.2", "bom-ref": "rc"},
  {"type": "library", "name": "github.com/google/uuid", "version": "v1.6.0", "purl": "pkg:golang/github.com/google/uuid@v1.6.0", "bom-ref": "uuid"}],
 "dependencies": [{"ref": "root", "dependsOn": ["main", "tool"]},
                  {"ref": "main", "dependsOn": ["pkg:golang/stdlib@1.25.5", "uuid"]}]}
JSON
python3 "$LIB/go-components.py" "$WORK/gc-bin.json" > /dev/null 2>&1
jq -e '([.components[].name] == ["example.com/tool", "stdlib", "stdlib", "github.com/google/uuid"])
       and ([.components[] | select(.name == "stdlib") | .purl] == ["pkg:github/golang/go@go1.25.5", "pkg:github/golang/go@go1.21rc2"])
       and ([.components[] | select(.name == "stdlib") | .properties[] | select(.name == "bomlens:purl-alias") | .value] == ["pkg:golang/stdlib@1.25.5", "pkg:golang/stdlib@v1.21.0-rc.2"])
       and ([.components[] | select(.name == "stdlib")][0]["bom-ref"] == "pkg:github/golang/go@go1.25.5")
       and (.dependencies == [{ref: "root", dependsOn: ["pkg:github/golang/go@go1.25.5", "uuid", "tool"]}])
       and ([.metadata.component.properties[] | select(.name == "bomlens:go-main-module") | .value] == ["example.com/app"])' "$WORK/gc-bin.json" >/dev/null \
    && pass "a version-less main module is dropped and its edges go to the root; a tagged main module stays; stdlib release and pre-release forms become golang/go tags, a purl bom-ref follows the purl" \
    || fail "binary shape: $(jq -c '{c: [.components[] | {name, purl, ref: .["bom-ref"]}], d: .dependencies, r: .metadata.component.properties}' "$WORK/gc-bin.json")"

# The main module built from a commit carries a pseudo-version. One of a
# module that was never tagged (v0.0.0-...) is dropped in every mode; in a
# BINARY scan (--binary) the binary is the product, so its main module goes
# whatever its version, while an image keeps a tagged open source program.
cat > "$WORK/gc-pseudo.json" <<'JSON'
{"bomFormat": "CycloneDX", "specVersion": "1.6",
 "metadata": {"component": {"type": "file", "name": "p", "version": "1", "bom-ref": "root"}},
 "components": [
  {"type": "library", "name": "scab-binary-go", "version": "v0.0.0-20260701150924-3c359d138227",
   "purl": "pkg:golang/scab-binary-go@v0.0.0-20260701150924-3c359d138227", "bom-ref": "main",
   "properties": [{"name": "syft:metadata:mainModule", "value": "scab-binary-go"}]},
  {"type": "library", "name": "github.com/prometheus/prometheus", "version": "v0.300.1",
   "purl": "pkg:golang/github.com/prometheus/prometheus@v0.300.1", "bom-ref": "prom",
   "properties": [{"name": "syft:metadata:mainModule", "value": "github.com/prometheus/prometheus"}]},
  {"type": "library", "name": "github.com/google/uuid", "version": "v1.6.0", "purl": "pkg:golang/github.com/google/uuid@v1.6.0", "bom-ref": "uuid",
   "properties": [{"name": "syft:metadata:mainModule", "value": "scab-binary-go"}]}],
 "dependencies": [{"ref": "root", "dependsOn": ["main", "prom"]},
                  {"ref": "main", "dependsOn": ["uuid"]}]}
JSON
cp "$WORK/gc-pseudo.json" "$WORK/gc-pseudo-bin.json"
python3 "$LIB/go-components.py" "$WORK/gc-pseudo.json" > /dev/null 2>&1
jq -e '([.components[].name] == ["github.com/prometheus/prometheus", "github.com/google/uuid"])
       and (.dependencies == [{ref: "root", dependsOn: ["uuid", "prom"]}])
       and ([.metadata.component.properties[] | select(.name == "bomlens:go-main-module") | .value] == ["scab-binary-go"])' "$WORK/gc-pseudo.json" >/dev/null \
    && pass "an untagged pseudo-version main module is dropped and its children reattached; a tagged main module in an image stays" \
    || fail "pseudo-version: $(jq -c '{c: [.components[].name], d: .dependencies, r: .metadata.component.properties}' "$WORK/gc-pseudo.json")"
python3 "$LIB/go-components.py" --binary "$WORK/gc-pseudo-bin.json" > /dev/null 2>&1
jq -e '([.components[].name] == ["github.com/google/uuid"])
       and (.dependencies == [{ref: "root", dependsOn: ["uuid"]}])
       and ([.metadata.component.properties[] | select(.name == "bomlens:go-main-module") | .value] == ["scab-binary-go", "github.com/prometheus/prometheus"])' "$WORK/gc-pseudo-bin.json" >/dev/null \
    && pass "--binary drops every main module syft names, whatever its version" \
    || fail "--binary: $(jq -c '{c: [.components[].name], d: .dependencies, r: .metadata.component.properties}' "$WORK/gc-pseudo-bin.json")"

# The version as purl-spec encodes it (go1.22.1 X:boringcrypto) is decoded
# and the build suffix dropped. A module that is the main module of one binary
# and a dependency (pseudo-version) of another stays: only a component whose
# own syft:metadata:mainModule names itself is a main module.
cat > "$WORK/gc-per.json" <<'JSON'
{"bomFormat": "CycloneDX", "specVersion": "1.6",
 "metadata": {"component": {"type": "container", "name": "p", "version": "1", "bom-ref": "root"}},
 "components": [
  {"type": "library", "name": "stdlib", "version": "go1.22.1 X:boringcrypto", "purl": "pkg:golang/stdlib@go1.22.1%20X%3Aboringcrypto", "bom-ref": "std"},
  {"type": "library", "name": "example.com/a", "version": "v0.0.0-20260701150924-3c359d138227",
   "purl": "pkg:golang/example.com/a@v0.0.0-20260701150924-3c359d138227", "bom-ref": "a-main",
   "properties": [{"name": "syft:metadata:mainModule", "value": "example.com/a"}]},
  {"type": "library", "name": "example.com/a", "version": "v0.0.0-20260601000000-aaaaaaaaaaaa",
   "purl": "pkg:golang/example.com/a@v0.0.0-20260601000000-aaaaaaaaaaaa", "bom-ref": "a-dep",
   "properties": [{"name": "syft:metadata:mainModule", "value": "example.com/b"}]}],
 "dependencies": [{"ref": "root", "dependsOn": ["a-main", "a-dep"]}]}
JSON
python3 "$LIB/go-components.py" "$WORK/gc-per.json" > /dev/null 2>&1
jq -e '([.components[] | .["bom-ref"]] == ["std", "a-dep"])
       and ([.components[] | select(.name == "stdlib") | .purl] == ["pkg:github/golang/go@go1.22.1"])
       and ([.components[] | select(.name == "stdlib") | .properties[] | select(.name == "bomlens:purl-alias") | .value] == ["pkg:golang/stdlib@go1.22.1%20X%3Aboringcrypto"])' "$WORK/gc-per.json" >/dev/null \
    && pass "a percent-encoded stdlib version is decoded; a dependency sharing a main module's path is kept" \
    || fail "per-component: $(jq -c '[.components[] | {ref: .["bom-ref"], purl}]' "$WORK/gc-per.json")"

echo "== drop-go-source-stdlib.jq: the stdlib component cdxgen adds to a source scan is removed =="
# cdxgen 13.9 writes the standard library of the scanner's own Go toolchain
# (go env GOVERSION in its image) with a bom-ref and a CPE but no purl, and an
# edge from the root. It goes, with its edges and the root property naming
# its version source; a stdlib with a purl (syft, a Go binary) stays.
cat > "$WORK/gss.json" <<'JSON'
{"bomFormat": "CycloneDX", "specVersion": "1.6",
 "metadata": {"component": {"type": "application", "name": "cobra", "version": "1", "bom-ref": "pkg:golang/github.com/spf13/cobra@1",
   "properties": [{"name": "cdx:go:resolvedToolchain", "value": "1.24.13"}, {"name": "cdx:go:goDirective", "value": "1.15"},
                  {"name": "cdx:go:stdlibVersionSource", "value": "go-env"}],
   "components": [{"type": "library", "name": "stdlib", "version": "v1.24.13", "bom-ref": "pkg:golang/stdlib@v1.24.13"}]}},
 "components": [
  {"type": "library", "name": "pflag", "version": "v1.0.5", "purl": "pkg:golang/github.com/spf13/pflag@v1.0.5", "bom-ref": "pkg:golang/github.com/spf13/pflag@v1.0.5"},
  {"type": "library", "name": "stdlib", "version": "v1.24.13", "group": "", "bom-ref": "pkg:golang/stdlib@v1.24.13",
   "cpe": "cpe:2.3:a:golang:go:1.24.13:*:*:*:*:*:*:*"},
  {"type": "library", "name": "stdlib", "version": "v1.22.1", "purl": "pkg:golang/stdlib@v1.22.1", "bom-ref": "pkg:golang/stdlib@v1.22.1?package-id=1"}],
 "dependencies": [
  {"ref": "pkg:golang/github.com/spf13/cobra@1", "dependsOn": ["pkg:golang/github.com/spf13/pflag@v1.0.5", "pkg:golang/stdlib@v1.24.13"]},
  {"ref": "pkg:golang/github.com/spf13/pflag@v1.0.5", "dependsOn": []},
  {"ref": "pkg:golang/stdlib@v1.24.13", "dependsOn": []}],
 "compositions": [{"aggregate": "complete", "assemblies": ["pkg:golang/stdlib@v1.24.13", "pkg:golang/github.com/spf13/pflag@v1.0.5"]}]}
JSON
jq -f "$LIB/drop-go-source-stdlib.jq" "$WORK/gss.json" > "$WORK/gss-out.json" 2>"$WORK/gss.err"
jq -e '([.components[] | .["bom-ref"]] == ["pkg:golang/github.com/spf13/pflag@v1.0.5", "pkg:golang/stdlib@v1.22.1?package-id=1"])
       and (.metadata.component.components == [])
       and (.dependencies == [{ref: "pkg:golang/github.com/spf13/cobra@1", dependsOn: ["pkg:golang/github.com/spf13/pflag@v1.0.5"]},
                              {ref: "pkg:golang/github.com/spf13/pflag@v1.0.5", dependsOn: []}])
       and (.compositions[0].assemblies == ["pkg:golang/github.com/spf13/pflag@v1.0.5"])
       and ([.metadata.component.properties[].name] == ["cdx:go:resolvedToolchain", "cdx:go:goDirective"])
       and ([.. | strings | select(. == "pkg:golang/stdlib@v1.24.13")] == [])' "$WORK/gss-out.json" >/dev/null \
    && pass "the purl-less stdlib, its edges and cdx:go:stdlibVersionSource are gone; a stdlib with a purl and the other cdx:go facts stay" \
    || fail "drop-go-source-stdlib: $(jq -c '{c: [.components[]? | .["bom-ref"]], d: .dependencies, p: .metadata.component.properties}' "$WORK/gss-out.json" 2>&1)" "$(head -3 "$WORK/gss.err")"
jq -f "$LIB/drop-go-source-stdlib.jq" "$WORK/gc-per.json" > "$WORK/gss-same.json" 2>/dev/null
jq -S . "$WORK/gc-per.json" > "$WORK/gss-a.json"; jq -S . "$WORK/gss-same.json" > "$WORK/gss-b.json"
cmp -s "$WORK/gss-a.json" "$WORK/gss-b.json" \
    && pass "an SBOM with no purl-less stdlib is left as it is" || fail "drop-go-source-stdlib changed an SBOM it had nothing to remove from"

echo "== scan-go-vulndb.py: an old database =="
# A fresh export (dated now) to download, and the fixture zip as the stale
# bundled snapshot. file:// URLs stand in for vuln.go.dev.
python3 - "$FIX/db" "$WORK/fresh.zip" <<'PY'
import datetime, os, sys, zipfile
root, out = sys.argv[1], sys.argv[2]
now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
with zipfile.ZipFile(out, "w") as z:
    z.writestr("index/db.json", '{"modified":"%s"}' % now)
    for f in sorted(os.listdir(os.path.join(root, "ID"))):
        z.write(os.path.join(root, "ID", f), "ID/" + f)
PY
python3 - "$WORK/evil.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("index/db.json", '{"modified":"2099-01-01T00:00:00Z"}')
    z.writestr("ID/GO-2099-0001.json", '{"id":"GO-2099-0001","affected":[]}')
    z.writestr("../../escape.json", "{}")
PY
gv_age() {  # gv_age <name> [VAR=value ...]: a run with --bundled and a 7-day limit
    local name="$1"; shift
    : > "$WORK/$name.status"
    env BOMLENS_GO_VULNDB_MAX_AGE_DAYS=7 BOMLENS_GO_VULNDB_STATUS_FILE="$WORK/$name.status" "$@" \
        python3 "$LIB/scan-go-vulndb.py" --bundled "$FIX/sbom.json" "$WORK/$name" "$WORK/vulndb.zip" "$FIX/trivy-report.json" > "$WORK/$name.log" 2>&1
}
gv_meta() { jq -r '"\(.GoVulnDB.Source) \(.GoVulnDB.Degraded // "-")"' "$WORK/$1_security_govulndb.json" 2>/dev/null; }
gv_stat() { jq -r '"\(.status) \(.detail)"' "$WORK/$1.status" 2>/dev/null; }

gv_age fresh BOMLENS_GO_VULNDB_URL="file://$WORK/fresh.zip"
{ [ "$(gv_meta fresh)" = "downloaded -" ] && [ "$(gv_stat fresh)" = "ok " ] \
  && [ -z "$(ls "$WORK/tmp")" ] && [ "$(summary "$WORK/fresh_security_govulndb.json")" = "$EXPECTED" ]; } \
    && pass "a stale bundled snapshot is replaced by a download for the scan, the result is ok, and the download is removed afterwards" \
    || fail "refresh: $(gv_meta fresh) / $(gv_stat fresh) / tmp: $(ls "$WORK/tmp")" "$(cat "$WORK/fresh.log")"

gv_age nodl BOMLENS_GO_VULNDB_URL="file://$WORK/no-such.zip"
{ [ "$(gv_meta nodl | cut -d' ' -f1)" = bundled ] && gv_stat nodl | grep -q '^degraded the Go vulnerability database is [0-9]* days old (over 7); the download of a newer one failed: ' \
  && [ "$(summary "$WORK/nodl_security_govulndb.json")" = "$EXPECTED" ] && [ -z "$(ls "$WORK/tmp")" ]; } \
    && pass "the download fails: the old snapshot is read, and the step is degraded with its age and the cause" \
    || fail "failed download: $(gv_stat nodl)" "$(cat "$WORK/nodl.log")"

gv_age evil BOMLENS_GO_VULNDB_URL="file://$WORK/evil.zip"
{ gv_stat evil | grep -q "the download of a newer one failed: unexpected entries in the export" \
  && [ ! -e "$WORK/escape.json" ] && [ -z "$(ls "$WORK/tmp")" ]; } \
    && pass "a downloaded export with a name outside the export's layout is refused, as at image build" \
    || fail "unsafe download: $(gv_stat evil)"

gv_age offline BOMLENS_GO_VULNDB_URL="file://$WORK/fresh.zip" TRIVY_OFFLINE_SCAN=true
gv_age skipupd BOMLENS_GO_VULNDB_URL="file://$WORK/fresh.zip" TRIVY_SKIP_DB_UPDATE=true
{ gv_stat offline | grep -q "not refreshed, the scan is offline" && [ "$(gv_meta offline | cut -d' ' -f1)" = bundled ] \
  && gv_stat skipupd | grep -q "not refreshed, the scan is offline"; } \
    && pass "an offline scan (TRIVY_OFFLINE_SCAN or TRIVY_SKIP_DB_UPDATE) reads the old snapshot and is degraded" \
    || fail "offline: $(gv_stat offline) / $(gv_stat skipupd)"

: > "$WORK/named.status"
BOMLENS_GO_VULNDB_MAX_AGE_DAYS=7 BOMLENS_GO_VULNDB_STATUS_FILE="$WORK/named.status" BOMLENS_GO_VULNDB_URL="file://$WORK/fresh.zip" \
    python3 "$LIB/scan-go-vulndb.py" "$FIX/sbom.json" "$WORK/named" "$WORK/vulndb.zip" > "$WORK/named.log" 2>&1
{ [ "$(gv_meta named | cut -d' ' -f1)" = named ] && gv_stat named | grep -q "BOMLENS_GO_VULNDB_PATH names, so it is not replaced"; } \
    && pass "a database the caller named is never replaced, only degraded" \
    || fail "named: $(gv_stat named)"

# vuln.go.dev republishes the export daily while index/db.json "modified"
# stays at the last advisory change: an export taken today is current however
# old that date is.
cp "$WORK/vulndb.zip" "$WORK/taken.zip"
printf '{"taken":"%s","url":"file:///stand-in"}' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$WORK/taken.zip.fetched"
touch -t 202611010000 "$WORK/taken.zip"
: > "$WORK/taken.status"
BOMLENS_GO_VULNDB_MAX_AGE_DAYS=7 BOMLENS_GO_VULNDB_STATUS_FILE="$WORK/taken.status" BOMLENS_GO_VULNDB_URL="file://$WORK/no-such.zip" \
    python3 "$LIB/scan-go-vulndb.py" --bundled "$FIX/sbom.json" "$WORK/taken" "$WORK/taken.zip" > "$WORK/taken.log" 2>&1
{ [ "$(gv_meta taken)" = "bundled -" ] && [ "$(gv_stat taken)" = "ok " ] \
  && jq -e '.GoVulnDB | .Modified == "2026-11-01T00:00:00Z" and .AgeDays == 0 and (.Taken | test("^20[0-9]{2}-"))' "$WORK/taken_security_govulndb.json" >/dev/null; } \
    && pass "a snapshot taken today is current although its index/db.json date is older than the limit" \
    || fail "taken: $(gv_meta taken) / $(gv_stat taken)" "$(cat "$WORK/taken.log")"

# --fetch (the image build) records when the export was taken: the source's
# Last-Modified, which file:// gives as the file's modification time.
touch -t 202611050000 "$WORK/fresh.zip"
BOMLENS_GO_VULNDB_URL="file://$WORK/fresh.zip" python3 "$LIB/scan-go-vulndb.py" --fetch "$WORK/built.zip" > "$WORK/built.log" 2>&1
{ jq -e --arg u "file://$WORK/fresh.zip" '(.taken | startswith("2026-11-0")) and .url == $u' "$WORK/built.zip.fetched" >/dev/null \
  && cmp -s "$WORK/fresh.zip" "$WORK/built.zip"; } \
    && pass "--fetch keeps the export as published and records when it was taken beside it" \
    || fail "fetch stamp: $(cat "$WORK/built.zip.fetched" 2>&1)" "$(cat "$WORK/built.log")"

# A source that serves an old copy (a stale mirror: an old date, and an old
# Last-Modified) is still old after the download.
cp "$WORK/vulndb.zip" "$WORK/mirror.zip"
touch -t 202611010000 "$WORK/mirror.zip"
gv_age stale BOMLENS_GO_VULNDB_URL="file://$WORK/mirror.zip"
{ [ "$(gv_meta stale | cut -d' ' -f1)" = downloaded ] && gv_stat stale | grep -q '^degraded the downloaded Go vulnerability database is [0-9]* days old (over 7)$'; } \
    && pass "a download from a source that serves an old copy stays degraded" \
    || fail "stale source: $(gv_meta stale) / $(gv_stat stale)" "$(cat "$WORK/stale.log")"

gv_age young BOMLENS_GO_VULNDB_MAX_AGE_DAYS=100000 BOMLENS_GO_VULNDB_URL="file://$WORK/no-such.zip"
[ "$(gv_meta young)" = "bundled -" ] && [ "$(gv_stat young)" = "ok " ] \
    && pass "a snapshot within the limit is read as it is, without a download" || fail "young: $(gv_meta young) / $(gv_stat young)"

# SIGTERM while the download waits: the temporary folder is still removed.
if command -v mkfifo >/dev/null 2>&1; then
    mkfifo "$WORK/stuck.zip"
    env BOMLENS_GO_VULNDB_MAX_AGE_DAYS=7 BOMLENS_GO_VULNDB_URL="file://$WORK/stuck.zip" \
        python3 "$LIB/scan-go-vulndb.py" --bundled "$FIX/sbom.json" "$WORK/stuck" "$WORK/vulndb.zip" > "$WORK/stuck.log" 2>&1 &
    pid=$!
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        [ -n "$(ls "$WORK/tmp")" ] && break
        sleep 0.2
    done
    seen="$(ls "$WORK/tmp")"
    kill -TERM "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    rc=$?
    { [ -n "$seen" ] && [ "$rc" = 143 ] && [ -z "$(ls "$WORK/tmp")" ]; } \
        && pass "SIGTERM during the download: exit 143 and the temporary folder is removed" \
        || fail "SIGTERM: started '$seen', exit $rc, left '$(ls "$WORK/tmp")'"
else
    echo "  SKIP: no mkfifo on this host"
fi

echo "== scan-security.sh: the sidecar is merged and the report names the source =="
mkdir -p "$WORK/bin"
cat > "$WORK/bin/trivy" <<EOF
#!/bin/bash
out=""
while [ \$# -gt 0 ]; do case "\$1" in --output) out="\$2"; shift 2 ;; *) shift ;; esac; done
cp "$FIX/trivy-report.json" "\$out"
EOF
chmod +x "$WORK/bin/trivy"
mkdir -p "$WORK/sec"
cp "$FIX/sbom.json" "$WORK/sec/demo_1.0_bom.json"
( cd "$WORK/sec" && PATH="$WORK/bin:$PATH" SECURITY_ENRICH=false DEEP_CVE=false BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip" \
    bash "$LIB/scan-security.sh" demo_1.0_bom.json "$WORK/sec/demo_1.0" demo ) > "$WORK/sec.log" 2>&1
S="$WORK/sec/demo_1.0_security.json"
jq -e '[.Results[].Vulnerabilities[]] | length == 10' "$S" >/dev/null 2>&1 \
    && jq -e '[.Results[].Vulnerabilities[] | select(.VulnerabilityID == "CVE-2099-1003")] | length == 1' "$S" >/dev/null 2>&1 \
    && [ -f "$WORK/sec/demo_1.0_security_trivy.json" ] \
    && pass "_security.json holds Trivy's four findings and the six new ones, CVE-2099-1003 once, and Trivy's own result is kept apart" \
    || fail "merged report: $(jq -c '[.Results[].Vulnerabilities[] | [.PkgName, .VulnerabilityID]]' "$S" 2>&1)" "$(tail -5 "$WORK/sec.log")"
grep -qF -- "- Engine: Trivy (SBOM scan), Go vulnerability database (snapshot 2026-11-01)" "$WORK/sec/demo_1.0_security.md" \
    && grep -qF "Engine: Trivy, Go vulnerability database (snapshot 2026-11-01)</span></p>" "$WORK/sec/demo_1.0_security.html" \
    && pass "the Markdown and HTML reports name the Go vulnerability database and its date" \
    || fail "report header: $(grep -F 'Engine:' "$WORK/sec/demo_1.0_security.md")"

mkdir -p "$WORK/sec-off"
cp "$FIX/sbom.json" "$WORK/sec-off/demo_1.0_bom.json"
: > "$WORK/sec-off/demo_1.0_security_govulndb.json"
( cd "$WORK/sec-off" && PATH="$WORK/bin:$PATH" SECURITY_ENRICH=false DEEP_CVE=false BOMLENS_GO_VULNDB=false BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip" \
    bash "$LIB/scan-security.sh" demo_1.0_bom.json "$WORK/sec-off/demo_1.0" demo ) > "$WORK/sec-off.log" 2>&1
{ [ ! -e "$WORK/sec-off/demo_1.0_security_govulndb.json" ] \
  && jq -e '[.Results[].Vulnerabilities[]] | length == 4' "$WORK/sec-off/demo_1.0_security.json" >/dev/null 2>&1 \
  && ! grep -qF "Go vulnerability database" "$WORK/sec-off/demo_1.0_security.md"; } \
    && pass "BOMLENS_GO_VULNDB=false: no match, an earlier sidecar is removed, the report is Trivy's alone" \
    || fail "disabled: $(ls "$WORK/sec-off")"

echo "== scan-security.sh: Trivy reads the scanned artifact as the root and stdlib as pkg:golang/stdlib =="
# The delivered form: an image's root named after the product, the image kept
# as a bomlens:scan-target component, stdlib as pkg:github/golang/go. Trivy's
# copy has the image back as the root and pkg:golang/stdlib@v1.21.3; what
# Trivy reports on it comes back under the delivered purl.
cat > "$WORK/bin/trivy-capture" <<EOF
#!/bin/bash
out=""; in=""
while [ \$# -gt 0 ]; do case "\$1" in --output) out="\$2"; shift 2 ;; *) in="\$1"; shift ;; esac; done
cp "\$in" "$WORK/trivy-input.json"
cp "$FIX/trivy-report.json" "\$out"
EOF
mkdir -p "$WORK/bin2" "$WORK/sec-view"
cp "$WORK/bin/trivy-capture" "$WORK/bin2/trivy"; chmod +x "$WORK/bin2/trivy"
jq '.metadata.component = {type: "container", name: "demo", version: "1.0", "bom-ref": "bomlens-root:demo@1.0"}
    | .components = [{type: "container", name: "alpine", version: "3.18", "bom-ref": "img", purl: "pkg:oci/alpine@sha256%3Aabc",
                      properties: [{name: "bomlens:scan-target", value: "true"}]}] + .components
    | .dependencies = [{ref: "bomlens-root:demo@1.0", dependsOn: ["img"]}]' "$WORK/gc.json" > "$WORK/sec-view/demo_1.0_bom.json"
( cd "$WORK/sec-view" && MODE=IMAGE PATH="$WORK/bin2:$PATH" SECURITY_ENRICH=false DEEP_CVE=false BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip" \
    bash "$LIB/scan-security.sh" demo_1.0_bom.json "$WORK/sec-view/demo_1.0" demo ) > "$WORK/sec-view.log" 2>&1
jq -e '(.metadata.component | .name == "alpine" and .purl == "pkg:oci/alpine@sha256%3Aabc" and (has("properties") | not))
       and ([.components[] | select(.name == "alpine")] | length == 0)
       and ([.dependencies[]? | select(.ref == "bomlens-root:demo@1.0")] | length == 0)
       and ([.components[] | select(.name == "stdlib") | .purl] == ["pkg:golang/stdlib@v1.21.3"])' "$WORK/trivy-input.json" >/dev/null 2>&1 \
    && pass "Trivy's copy: the image is the root again, stdlib is pkg:golang/stdlib@v1.21.3" \
    || fail "Trivy input: $(jq -c '{root: .metadata.component, std: [.components[] | select(.name == "stdlib" or .name == "alpine")], deps: .dependencies}' "$WORK/trivy-input.json" 2>&1)" "$(tail -5 "$WORK/sec-view.log")"
SV="$WORK/sec-view/demo_1.0_security.json"
jq -e '([.Results[].Vulnerabilities[] | select(.VulnerabilityID == "CVE-2099-1009") | .PkgIdentifier.PURL] == ["pkg:github/golang/go@go1.21.3"])
       and ([.Results[].Vulnerabilities[] | .PkgIdentifier.PURL | strings | select(startswith("pkg:golang/stdlib"))] | length == 0)
       and ([.Results[].Vulnerabilities[]] | length == 10)' "$SV" >/dev/null 2>&1 \
    && jq -e '.metadata.component.name == "demo" and ([.components[] | select(.name == "stdlib") | .purl] == ["pkg:github/golang/go@go1.21.3"])' "$WORK/sec-view/demo_1.0_bom.json" >/dev/null \
    && pass "Trivy's stdlib finding is written back as pkg:github/golang/go@go1.21.3, matched once with the Go database; the delivered SBOM is unchanged" \
    || fail "written back: $(jq -c '[.Results[].Vulnerabilities[] | [.PkgName, .VulnerabilityID, .PkgIdentifier.PURL]]' "$SV" 2>&1)"

# In a received SBOM (ANALYZE) the scan-target mark is not this run's, so the
# marked component is not put back as Trivy's root.
mkdir -p "$WORK/sec-ana"
cp "$WORK/sec-view/demo_1.0_bom.json" "$WORK/sec-ana/demo_1.0_bom.json"
( cd "$WORK/sec-ana" && MODE=ANALYZE PATH="$WORK/bin2:$PATH" SECURITY_ENRICH=false DEEP_CVE=false BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip" \
    bash "$LIB/scan-security.sh" demo_1.0_bom.json "$WORK/sec-ana/demo_1.0" demo ) > "$WORK/sec-ana.log" 2>&1
jq -e '.metadata.component.name == "demo" and ([.components[] | select(.name == "alpine")] | length == 1)' "$WORK/trivy-input.json" >/dev/null 2>&1 \
    && pass "Trivy's copy of a received SBOM keeps its root: a scan-target mark is not honoured under ANALYZE" \
    || fail "ANALYZE Trivy input: $(jq -c '.metadata.component' "$WORK/trivy-input.json" 2>&1)"

# A firmware scan keeps the firmware file as type file; Trivy's copy gets the
# firmware type back from the root, as the scanner wrote it.
mkdir -p "$WORK/sec-fw"
jq '.metadata.component = {type: "firmware", name: "demo", version: "1.0", "bom-ref": "bomlens-root:demo@1.0"}
    | .components = [{type: "file", name: "rootfs.squashfs", version: "1.0.0", "bom-ref": "fw",
                      properties: [{name: "bomlens:scan-target", value: "true"}]}] + .components
    | .dependencies = [{ref: "bomlens-root:demo@1.0", dependsOn: ["fw"]}]' "$WORK/gc.json" > "$WORK/sec-fw/demo_1.0_bom.json"
( cd "$WORK/sec-fw" && MODE=FIRMWARE PATH="$WORK/bin2:$PATH" SECURITY_ENRICH=false DEEP_CVE=false BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip" \
    bash "$LIB/scan-security.sh" demo_1.0_bom.json "$WORK/sec-fw/demo_1.0" demo ) > "$WORK/sec-fw.log" 2>&1
jq -e '.metadata.component | .type == "firmware" and .name == "rootfs.squashfs"' "$WORK/trivy-input.json" >/dev/null 2>&1 \
    && pass "Trivy's copy of a firmware scan: the firmware file is the root again, of type firmware" \
    || fail "firmware Trivy input: $(jq -c '.metadata.component' "$WORK/trivy-input.json" 2>&1)"

# Two stdlib components whose purls differ only in a qualifier map to one
# Trivy purl; Trivy names each by its bom-ref, so each finding gets its own
# purl back. A pre-release is given to Trivy in semver form.
mkdir -p "$WORK/sec-q" "$WORK/bin3"
cat > "$WORK/trivy-q-report.json" <<'JSON'
{"SchemaVersion":2,"Results":[{"Target":"x","Class":"lang-pkgs","Type":"gobinary","Vulnerabilities":[
 {"VulnerabilityID":"CVE-2099-0001","PkgName":"stdlib","InstalledVersion":"v1.21.3","PkgIdentifier":{"PURL":"pkg:golang/stdlib@v1.21.3","BOMRef":"std-a"},"Severity":"HIGH"},
 {"VulnerabilityID":"CVE-2099-0001","PkgName":"stdlib","InstalledVersion":"v1.21.3","PkgIdentifier":{"PURL":"pkg:golang/stdlib@v1.21.3","BOMRef":"std-b"},"Severity":"HIGH"}]}]}
JSON
cat > "$WORK/bin3/trivy" <<STUB
#!/bin/bash
out=""; in=""
while [ \$# -gt 0 ]; do case "\$1" in --output) out="\$2"; shift 2 ;; *) in="\$1"; shift ;; esac; done
cp "\$in" "$WORK/trivy-input-q.json"
cp "$WORK/trivy-q-report.json" "\$out"
STUB
chmod +x "$WORK/bin3/trivy"
cat > "$WORK/sec-q/q_1_bom.json" <<'JSON'
{"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"type": "application", "name": "q", "version": "1", "bom-ref": "root"}},
 "components": [
  {"type": "library", "name": "stdlib", "version": "go1.21.3", "purl": "pkg:github/golang/go@go1.21.3?arch=amd64", "bom-ref": "std-a"},
  {"type": "library", "name": "stdlib", "version": "go1.21.3", "purl": "pkg:github/golang/go@go1.21.3?arch=arm64", "bom-ref": "std-b"},
  {"type": "library", "name": "stdlib", "version": "go1.21rc2", "purl": "pkg:github/golang/go@go1.21rc2", "bom-ref": "std-rc"}],
 "dependencies": [{"ref": "root", "dependsOn": ["std-a", "std-b", "std-rc"]}]}
JSON
( cd "$WORK/sec-q" && PATH="$WORK/bin3:$PATH" SECURITY_ENRICH=false DEEP_CVE=false BOMLENS_GO_VULNDB=false \
    bash "$LIB/scan-security.sh" q_1_bom.json "$WORK/sec-q/q_1" q ) > "$WORK/sec-q.log" 2>&1
jq -e '[.Results[].Vulnerabilities[] | .PkgIdentifier.PURL] == ["pkg:github/golang/go@go1.21.3?arch=amd64", "pkg:github/golang/go@go1.21.3?arch=arm64"]' \
    "$WORK/sec-q/q_1_security.json" >/dev/null 2>&1 \
    && jq -e '[.components[] | .purl] == ["pkg:golang/stdlib@v1.21.3", "pkg:golang/stdlib@v1.21.3", "pkg:golang/stdlib@v1.21.0-rc.2"]' "$WORK/trivy-input-q.json" >/dev/null 2>&1 \
    && pass "each stdlib finding gets its own purl back by bom-ref; go1.21rc2 is given to Trivy as v1.21.0-rc.2" \
    || fail "stdlib write-back: $(jq -c '[.Results[].Vulnerabilities[] | .PkgIdentifier.PURL]' "$WORK/sec-q/q_1_security.json" 2>&1) $(jq -c '[.components[].purl]' "$WORK/trivy-input-q.json" 2>&1)" "$(tail -5 "$WORK/sec-q.log")"

echo "== entrypoint.sh: the go-vulndb step in bomlens-result.json =="
if [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
    echo "  SKIP: entrypoint.sh needs bash 4 or later (this is $BASH_VERSION)"
else
    cat > "$WORK/bin/trivy" <<EOF
#!/bin/bash
if [ "\${1:-}" = "version" ]; then
    echo '{"Version":"0.0.0-stub","VulnerabilityDB":{"Version":2,"UpdatedAt":"2026-01-01T00:00:00Z","DownloadedAt":"2026-01-01T01:00:00Z"}}'
    exit 0
fi
out=""
while [ \$# -gt 0 ]; do case "\$1" in --output) out="\$2"; shift 2 ;; *) shift ;; esac; done
cp "$FIX/trivy-report.json" "\$out"
EOF
    chmod +x "$WORK/bin/trivy"
    run_engine() {
        local dir="$1" sbom="$2"; shift 2
        mkdir -p "$dir"
        cp "$sbom" "$dir/demo_1.0_bom.json"
        ( cd "$dir" && env PATH="$WORK/bin:$PATH" MODE=POSTPROCESS PROJECT_NAME=demo PROJECT_VERSION=1.0 \
            HOST_OUTPUT_DIR="$dir" BOMLENS_LIBDIR="$LIB" BOMLENS_RUN_INPUT=demo_1.0_bom.json \
            UPLOAD_ENABLED=false GENERATE_SECURITY=true DEEP_CVE=false SECURITY_ENRICH=false \
            ENRICH_EOL=false ENRICH_MALICIOUS=false "$@" bash "$ROOT_DIR/docker/entrypoint.sh" ) > "$dir.log" 2>&1
    }
    gv_step() { jq -r '[.steps[] | select(.id == "go-vulndb")][0] | "\(.status) \(.reason)"' "$1/bomlens-result.json" 2>/dev/null; }

    D="$WORK/e-ok"; run_engine "$D" "$FIX/sbom.json" BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip" BOMLENS_GO_VULNDB_MAX_AGE_DAYS=100000
    { [ "$(gv_step "$D")" = "ok null" ] \
      && jq -e '([.steps[] | select(.id == "go-vulndb")][0].counts == {components: 11, findings: 6, already_reported: 2})
                and (.engines | index("go-vulndb") != null)
                and .data_sources.go_vulndb.updated_at == "2026-11-01T00:00:00Z"
                and ([.outputs[] | select(.path == "demo_1.0_security_govulndb.json")][0].role == "vulnerabilities.other")' \
            "$D/bomlens-result.json" >/dev/null; } \
        && pass "ok, with counts, go-vulndb among the engines, the database date and the sidecar's role" \
        || fail "go-vulndb is $(gv_step "$D"): $(jq -c '{engines, data_sources, s: [.steps[] | select(.id == "go-vulndb")]}' "$D/bomlens-result.json" 2>&1)" "$(grep -i 'go-vulndb\|go vulnerability' "$D.log" | head -3)"

    D="$WORK/e-old"; run_engine "$D" "$FIX/sbom.json" BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip" BOMLENS_GO_VULNDB_MAX_AGE_DAYS=0
    [ "$(gv_step "$D") $(jq -r .run.status "$D/bomlens-result.json")" = "degraded unavailable succeeded_degraded" ] \
        && pass "a database older than BOMLENS_GO_VULNDB_MAX_AGE_DAYS: degraded, unavailable" \
        || fail "go-vulndb is $(gv_step "$D")"

    D="$WORK/e-off"; run_engine "$D" "$FIX/sbom.json" BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip" BOMLENS_GO_VULNDB=false
    { [ "$(gv_step "$D")" = "disabled null" ] && [ ! -f "$D/demo_1.0_security_govulndb.json" ] \
      && jq -e '(.engines | index("go-vulndb") | not) and .data_sources.go_vulndb == null' "$D/bomlens-result.json" >/dev/null; } \
        && pass "BOMLENS_GO_VULNDB=false: disabled" || fail "go-vulndb is $(gv_step "$D")"

    D="$WORK/e-missing"; run_engine "$D" "$FIX/sbom.json" BOMLENS_GO_VULNDB_PATH="$WORK/no-such.zip"
    [ "$(gv_step "$D") $(jq -r .run.status "$D/bomlens-result.json")" = "skipped not_installed succeeded_degraded" ] \
        && grep -qF "BOMLENS_GO_VULNDB_PATH ($WORK/no-such.zip) does not exist" "$D.log" \
        && pass "a database path that does not exist: skipped, not_installed, with the path named" \
        || fail "go-vulndb is $(gv_step "$D")" "$(grep -F 'Go vulnerability' "$D.log" | head -2)"

    D="$WORK/e-broken"; run_engine "$D" "$FIX/sbom.json" BOMLENS_GO_VULNDB_PATH="$WORK/broken.zip"
    [ "$(gv_step "$D")" = "failed failed" ] \
        && pass "an unreadable database: failed" || fail "go-vulndb is $(gv_step "$D")"

    D="$WORK/e-npm"; run_engine "$D" "$WORK/npm-only.json" BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip"
    [ "$(gv_step "$D") $(jq -r .run.status "$D/bomlens-result.json")" = "skipped no_input succeeded" ] \
        && pass "no Go module in the SBOM: skipped, no_input, and the run is not degraded" \
        || fail "go-vulndb is $(gv_step "$D"), run.status $(jq -r .run.status "$D/bomlens-result.json")"

    D="$WORK/e-nosec"; run_engine "$D" "$FIX/sbom.json" BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip" GENERATE_SECURITY=false
    [ "$(gv_step "$D")" = "disabled null" ] && pass "without --security: disabled" || fail "go-vulndb is $(gv_step "$D")"

    D="$WORK/e-gss"; run_engine "$D" "$WORK/gss.json" GENERATE_SECURITY=false
    _gss_bom=$(find "$D" -name 'demo_1.0_bom.json' -newer "$WORK/gss.json" | head -1)
    { [ -n "$_gss_bom" ] \
      && jq -e '([.. | strings | select(. == "pkg:golang/stdlib@v1.24.13")] == [])
                and ([.components[] | select(.name == "pflag")] | length == 1)' "$_gss_bom" >/dev/null; } \
        && pass "POSTPROCESS delivers the source SBOM without the stdlib cdxgen added" \
        || fail "e-gss: $(jq -c '[.components[]? | .["bom-ref"]]' "$_gss_bom" 2>&1)" "$(grep -i 'stdlib\|ERROR' "$D.log" | head -3)"

    D="$WORK/e-devel"; run_engine "$D" "$WORK/devel.json" BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip"
    { [ "$(gv_step "$D")" = "skipped no_input" ] \
      && jq -e '(.engines | index("go-vulndb") | not) and .data_sources.go_vulndb == null' "$D/bomlens-result.json" >/dev/null; } \
        && pass "Go modules with no version it can read: skipped, and go-vulndb is not among the engines" \
        || fail "go-vulndb is $(gv_step "$D"): $(jq -c '{engines, data_sources}' "$D/bomlens-result.json")"

    # No trivy on PATH: scan-security.sh stops before the Go match.
    NOTRIVY_PATH=""
    _old_ifs="$IFS"; IFS=:
    for _d in $PATH; do
        if [ -x "$_d/trivy" ]; then
            _nd="$WORK/notrivy$(printf '%s' "$_d" | tr '/' '_')"; mkdir -p "$_nd"
            for _f in "$_d"/*; do [ "${_f##*/}" = trivy ] || ln -sf "$_f" "$_nd/"; done
            _d="$_nd"
        fi
        NOTRIVY_PATH="$NOTRIVY_PATH:$_d"
    done
    IFS="$_old_ifs"; NOTRIVY_PATH="${NOTRIVY_PATH#:}"
    D="$WORK/e-notrivy"; run_engine "$D" "$FIX/sbom.json" BOMLENS_GO_VULNDB_PATH="$WORK/vulndb.zip" PATH="$NOTRIVY_PATH"
    [ "$(jq -r '[.steps[] | select(.id == "go-vulndb")][0] | "\(.status) \(.reason) \(.detail)"' "$D/bomlens-result.json" 2>/dev/null)" \
        = "skipped no_input the security scan did not run: trivy is not in this image" ] \
        && pass "without trivy the Go match is not reached: skipped, no_input, and the detail says why" \
        || fail "go-vulndb is $(jq -c '[.steps[] | select(.id == "go-vulndb")][0]' "$D/bomlens-result.json" 2>&1)"

    jq -r '[.steps[] | select(.id == "go-vulndb")][0].detail' "$WORK/e-old/bomlens-result.json" 2>/dev/null \
        | grep -q "days old (over 0); it is the one BOMLENS_GO_VULNDB_PATH names, so it is not replaced" \
        && pass "the degraded detail gives the age and the cause" \
        || fail "e-old detail: $(jq -r '[.steps[] | select(.id == "go-vulndb")][0].detail' "$WORK/e-old/bomlens-result.json")"

    JSPY=""
    for py in python3 python3.13 python3.12 python3.11; do
        if command -v "$py" >/dev/null 2>&1 && "$py" -c "import jsonschema" 2>/dev/null; then JSPY="$py"; break; fi
    done
    if [ -n "$JSPY" ]; then
        errs="$("$JSPY" - "$ROOT_DIR/schemas/engine-result-1.json" "$WORK/e-ok/bomlens-result.json" <<'PY'
import json, sys
import jsonschema
schema = json.load(open(sys.argv[1]))
doc = json.load(open(sys.argv[2]))
v = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
print("\n".join(f"{list(e.path)}: {e.message[:200]}" for e in v.iter_errors(doc)))
PY
)"
        [ -z "$errs" ] && pass "the manifest with go-vulndb validates against schemas/engine-result-1.json" || fail "schema" "$errs"
    else
        echo "  SKIP: the jsonschema package is not installed"
    fi
fi

echo ""
echo "go-vulndb: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
