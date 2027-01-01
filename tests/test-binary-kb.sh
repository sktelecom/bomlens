#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-binary-kb.sh — No-Docker tests for the binary knowledge base layer
# (docker/lib/binarykb.py, identify-binary-kb.py and their wiring).
#
# What these guard:
#   - a component is found from the string literals of its releases, and the version is
#     written only when exactly one release fits (several fitting is reported as candidates,
#     never as the first of them)
#   - the newest release the base has is marked, because a version newer than the base comes
#     back as that release and reading it as exact would hide the difference
#   - a library copied into another component is credited to the component it came from,
#     and a background package's strings are never reported
#   - ELF files of every class and byte order are read, so firmware for MIPS and ARM works
#   - a review decision without a reason, or one whose evidence hash no longer matches, is ignored
#   - the base is opened read-only and a damaged or unknown base does not stop the scan
#   - the pass is wired into scan-firmware.sh and the options into bomlens.sh
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT_DIR/docker/lib"
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }

for t in jq python3; do
    command -v "$t" >/dev/null 2>&1 || { echo "[ERROR] $t is required for the binary knowledge base tests"; exit 1; }
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# ---------------------------------------------------------------------------
# Fixture: three releases of `alpha`, one of `beta` (which carries a copy of some of alpha's
# code), one background package. Each release adds string literals to the one before it, and 1.1 has
# three that 1.2 dropped: a binary made of release 1.1 alone can then be told from 1.2.
# ---------------------------------------------------------------------------
python3 - "$TMP" <<'PY'
import io, os, sys, tarfile
tmp = sys.argv[1]
def lits(prefix, n):
    return [f'{prefix} message number {i} for the knowledge base test' for i in range(n)]
def c_file(strings):
    return ('\n'.join(f'const char *s{i} = "{s}";' for i, s in enumerate(strings)) + '\n').encode()
def tarball(path, files):
    with tarfile.open(path, 'w:gz') as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
A, B, C, D = lits('alpha core', 40), lits('alpha extra', 30), lits('alpha late', 30), lits('alpha dropped in 1.2', 3)
SHARED = lits('copied helper', 25)
os.makedirs(f'{tmp}/src'); os.makedirs(f'{tmp}/bg')
tarball(f'{tmp}/src/alpha-1.0.tar.gz', {'alpha-1.0/core.c': c_file(A + SHARED)})
tarball(f'{tmp}/src/alpha-1.1.tar.gz', {'alpha-1.1/core.c': c_file(A + SHARED + B + D)})
tarball(f'{tmp}/src/alpha-1.2.tar.gz', {'alpha-1.2/core.c': c_file(A + SHARED + B + C)})
tarball(f'{tmp}/src/beta-2.0.tar.gz', {'beta-2.0/main.c': c_file(lits('beta own', 50) + SHARED)})
tarball(f'{tmp}/bg/gamma-9.0.tar.gz', {'gamma-9.0/g.c': c_file(lits('gamma only', 40) + lits('alpha late', 5))})
with open(f'{tmp}/kb.csv', 'w') as f:
    for v in ('1.2', '1.0', '1.1'):   # out of order on purpose: the build sorts releases
        f.write(f'alpha,{v},{tmp}/src/alpha-{v}.tar.gz\n')
    f.write(f'beta,2.0,{tmp}/src/beta-2.0.tar.gz\n')
def blob(strings): return b'\0'.join(s.encode() for s in strings) + b'\0'
roots = {
  'only-core':   A,                    # fits all three releases
  'release-1.1': A + SHARED + B + D,   # fits exactly 1.1 (D exists only there)
  'newest':      A + SHARED + B + C,   # fits exactly 1.2, the newest the base has
  'beta-only':   lits('beta own', 50) + SHARED,
  'gamma-only':  lits('gamma only', 40),
  'nothing':     ['unrelated text that no release contains, long enough to be a string'],
}
for name, strings in roots.items():
    os.makedirs(f'{tmp}/root-{name}/usr/bin')
    open(f'{tmp}/root-{name}/usr/bin/prog', 'wb').write(blob(strings) + b'\0' * 64)
os.makedirs(f'{tmp}/root-own-lib/usr/lib')
open(f'{tmp}/root-own-lib/usr/lib/libalpha.so.1', 'wb').write(blob(A + SHARED + B + D) + b'\0' * 64)
os.makedirs(f'{tmp}/root-mixed/usr/lib'); os.makedirs(f'{tmp}/root-mixed/usr/bin')
open(f'{tmp}/root-mixed/usr/lib/libalpha.so.1', 'wb').write(blob(A + D) + b'\0' * 64)            # names 1.1, weakly
open(f'{tmp}/root-mixed/usr/bin/mid', 'wb').write(blob(A + SHARED + B) + b'\0' * 64)            # fits 1.1 and 1.2
open(f'{tmp}/root-mixed/usr/bin/top', 'wb').write(blob(A + SHARED + B + C) + b'\0' * 64)        # fits only 1.2
PY

KB="$TMP/kb/kb.sqlite3"; mkdir -p "$TMP/kb"
if python3 "$LIB/binarykb.py" build --kb "$TMP/kb.csv" --bg "$TMP/bg" --release test-1 --out "$KB" 2>"$TMP/build.err"; then
    pass "the knowledge base builds from release tarballs"
else
    fail "the knowledge base did not build" "$(tail -8 "$TMP/build.err")"
fi

ident() {   # ident <root-name> [extra env...] -> JSON on stdout
    local r="$1"; shift
    env FW_BINKB_NONELF=true "$@" python3 "$LIB/identify-binary-kb.py" "$TMP/root-$r" "$KB" 2>"$TMP/ident.err"
}
prop() { jq -r --arg n "$2" '.[] | select(.name == "alpha") | (.properties[]? | select(.name == $n) | .value)' <<<"$1"; }

# ---- versions ---------------------------------------------------------------
out="$(ident release-1.1)"
if [ "$(jq -r '.[] | select(.name == "alpha") | .version' <<<"$out")" = "1.1" ]; then
    pass "a binary carrying only release 1.1 is reported as alpha 1.1"
else fail "release 1.1 was not read as alpha 1.1" "$out"; fi
if [ -z "$(prop "$out" bomlens:versionMayBeNewer)" ]; then
    pass "a release that is not the newest is not marked as possibly newer"
else fail "a middle release was marked as possibly newer"; fi

out="$(ident newest)"
if [ "$(jq -r '.[] | select(.name == "alpha") | has("version")' <<<"$out")" = "false" ] \
   && [ "$(prop "$out" bomlens:versionMayBeNewer)" = "true" ] && [ "$(prop "$out" bomlens:versionCandidates)" = "1.2" ] \
   && [ "$(prop "$out" bomlens:evidenceGrade)" = "presence-only" ]; then
    pass "the newest release the base has is not written as the version: it may be newer, so the supplier is asked"
else fail "the newest release was written as a version" "$out"; fi
out="$(ident newest FW_BINKB_TRUST_NEWEST=true)"
if [ "$(jq -r '.[] | select(.name == "alpha") | .version' <<<"$out")" = "1.2" ] && [ "$(prop "$out" bomlens:versionMayBeNewer)" = "true" ]; then
    pass "FW_BINKB_TRUST_NEWEST=true writes that version, still marked"
else fail "the override did not write the version" "$out"; fi

out="$(ident only-core)"
if [ "$(jq -r '.[] | select(.name == "alpha") | has("version")' <<<"$out")" = "false" ] \
   && [ "$(prop "$out" bomlens:versionCandidates)" = "1.0,1.1,1.2" ] \
   && [ "$(prop "$out" bomlens:evidenceGrade)" = "presence-only" ]; then
    pass "strings every release has give candidates and no version"
else fail "an ambiguous result was given a version or lost its candidates" "$out"; fi

# ---- shared code and background ------------------------------------------------
out="$(ident beta-only)"
if [ "$(jq -r '[.[] | .name] | join(",")' <<<"$out")" = "beta" ]; then
    pass "code copied from another component is credited to the component it came from"
else fail "shared strings pulled in the wrong component" "$out"; fi
out="$(ident gamma-only)"
if [ "$(jq 'length' <<<"$out")" = "0" ]; then
    pass "a background package's strings are never reported"
else fail "a background package was reported" "$out"; fi
out="$(ident nothing)"
if [ "$(jq 'length' <<<"$out")" = "0" ]; then pass "a binary with no known strings reports nothing"
else fail "an unrelated binary reported a component" "$out"; fi

# ---- output shape ------------------------------------------------------------------
out="$(ident release-1.1)"
if jq -e '.[0] | (.["bom-ref"] | startswith("binary-kb:")) and .type == "library"
          and ([.properties[] | select(.name == "bomlens:identifiedBy" and .value == "binary-kb")] | length == 1)
          and ([.properties[] | select(.name == "bomlens:kbRelease" and .value == "test-1")] | length == 1)
          and (.evidence.occurrences | length >= 1) and (has("purl") | not)' <<<"$out" >/dev/null; then
    pass "a result names its pass, the base release and the files it was found in, and invents no purl"
else fail "the component record is malformed" "$out"; fi

if jq -e --arg sha "$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TMP/root-release-1.1/usr/bin/prog")" \
      '.[0] | ([.properties[] | select(.name == "bomlens:kbEvidenceSha256" and .value == $sha)] | length == 1)
            and ([.properties[] | select(.name == "bomlens:kbEvidenceFile" and .value == "usr/bin/prog")] | length == 1)
            and ([.properties[] | select(.name == "bomlens:kbEvidenceStrings") | .value | fromjson | length >= 1] | all)' <<<"$out" >/dev/null; then
    pass "a result carries the hash of its evidence file and the longest strings that matched, for a reviewer to check"
else fail "the evidence file hash or matched strings are missing" "$out"; fi

# ---- static link relation -------------------------------------------------------------
if [ "$(prop "$out" bomlens:linkage)" = "embedded" ] && [ "$(prop "$out" bomlens:embeddedIn)" = "usr/bin/prog" ]; then
    pass "a component found inside a program that is not its own file is reported as embedded in that program"
else fail "the embedded relation is missing" "$out"; fi
own="$(ident own-lib)"
if [ -z "$(prop "$own" bomlens:linkage)" ] && [ -z "$(prop "$own" bomlens:embeddedIn)" ]; then
    pass "a component found in its own library file is not marked as embedded"
else fail "an own library was marked as embedded" "$own"; fi

# ---- constant names --------------------------------------------------------------------
if python3 - "$LIB" "$TMP" <<'PY'
import io, sys, tarfile
sys.path.insert(0, sys.argv[1]); import binarykb
p = sys.argv[2] + '/const.tar.gz'
body = b'const char *a = "X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY"; const char *b = "unable to get issuer certificate locally";\n'
with tarfile.open(p, 'w:gz') as t:
    i = tarfile.TarInfo('x/a.c'); i.size = len(body); t.addfile(i, io.BytesIO(body))
got = binarykb.source_strings(p)
sys.exit(0 if b'unable to get issuer certificate locally' in got and b'X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY' not in got else 1)
PY
then pass "a literal that is only an upper-case constant name is not stored, a sentence is"
else fail "constant names are stored in the base, or ordinary strings were dropped"; fi

# ---- confidence ---------------------------------------------------------------------
if [ "$(prop "$(ident only-core)" bomlens:kbConfidence)" = "high" ]; then
    pass "a score well above the stored threshold is marked high confidence"
else fail "a strong result was not marked high confidence"; fi
mkdir -p "$TMP/kb-near"
python3 "$LIB/binarykb.py" build --kb "$TMP/kb.csv" --bg "$TMP/bg" --release test-near --rule-score 1500 --out "$TMP/kb-near/kb.sqlite3" 2>/dev/null
near="$(env FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-only-core" "$TMP/kb-near/kb.sqlite3" 2>/dev/null)"
if [ "$(prop "$near" bomlens:kbConfidence)" = "low" ]; then
    pass "a score close to the stored threshold is marked low confidence, for the review page to list first"
else fail "a near-threshold result was not marked low confidence" "$near"; fi

mkdir -p "$TMP/bg-own" "$TMP/kb-own"
cp "$TMP/bg/"* "$TMP/src/alpha-1.1.tar.gz" "$TMP/bg-own/"
python3 "$LIB/binarykb.py" build --kb "$TMP/kb.csv" --bg "$TMP/bg-own" --release test-own --out "$TMP/kb-own/kb.sqlite3" 2>"$TMP/own.err"
own="$(env FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-release-1.1" "$TMP/kb-own/kb.sqlite3" 2>/dev/null)"
if [ "$(jq -r '.[] | select(.name == "alpha") | .version' <<<"$own")" = "1.1" ] && grep -q "skipped: alpha is a component" "$TMP/own.err"; then
    pass "a component's own release given as background is skipped, so the component is still found"
else fail "a component listed as background too was not found" "$own"; fi

mkdir -p "$TMP/wide/src" "$TMP/wide/kb" "$TMP/root-wide/usr/bin"
python3 - "$TMP/wide" "$TMP/root-wide/usr/bin/prog" <<'PY'
import io, sys, tarfile
w, prog = sys.argv[1:3]
core = [f'wide core message number {i} for the knowledge base test' for i in range(40)]
with open(f'{w}/kb.csv', 'w') as kb:
    for r in range(70):   # more releases than a 64-bit version mask holds
        own = [f'wide release {r} only message number {i} for the test' for i in range(3)]
        data = ('\n'.join(f'const char *s{i} = "{s}";' for i, s in enumerate(core + own)) + '\n').encode()
        with tarfile.open(f'{w}/src/wide-1.{r}.tar.gz', 'w:gz') as tf:
            ti = tarfile.TarInfo(f'wide-1.{r}/w.c'); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
        kb.write(f'wide,1.{r},{w}/src/wide-1.{r}.tar.gz\n')
own = [f'wide release 66 only message number {i} for the test' for i in range(3)]
open(prog, 'wb').write(b'\0'.join(s.encode() for s in core + own) + b'\0' * 64)
PY
if python3 "$LIB/binarykb.py" build --kb "$TMP/wide/kb.csv" --release test-wide --out "$TMP/wide/kb/kb.sqlite3" 2>"$TMP/wide.err"; then
    wide="$(env FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-wide" "$TMP/wide/kb/kb.sqlite3" 2>/dev/null)"
    if [ "$(jq -r '.[] | select(.name == "wide") | .version' <<<"$wide")" = "1.66" ]; then
        pass "a component with more than 63 releases builds and its 67th release is read back exactly"
    else fail "a release past the 63rd was not read back" "$wide"; fi
else fail "a component with more than 63 releases did not build" "$(tail -1 "$TMP/wide.err")"; fi
# ---- kernel files -----------------------------------------------------------------------
mkdir -p "$TMP/root-kmod/lib/modules/6.1/kernel" "$TMP/kb-kmod"
cp "$TMP/root-release-1.1/usr/bin/prog" "$TMP/root-kmod/lib/modules/6.1/kernel/drv.ko"
cp "$TMP/root-beta-only/usr/bin/prog" "$TMP/root-kmod/lib/modules/6.1/kernel/other.ko"
kmod="$(ident kmod)"
if [ "$(jq 'length' <<<"$kmod")" = "0" ]; then
    pass "a kernel module is not credited to a user-space component whose strings it carries"
else fail "a kernel module was reported as a user-space component" "$kmod"; fi
python3 "$LIB/binarykb.py" build --kb "$TMP/kb.csv" --bg "$TMP/bg" --kernel-only beta --release test-kmod --out "$TMP/kb-kmod/kb.sqlite3" 2>/dev/null
kmod="$(env FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-kmod" "$TMP/kb-kmod/kb.sqlite3" 2>/dev/null)"
if [ "$(jq -r '[.[].name] | sort | join(",")' <<<"$kmod")" = "beta" ]; then
    pass "a kernel module still reports a kernel-only component"
else fail "a kernel-only component was not reported in a kernel module" "$kmod"; fi

# A decompressed kernel is named after its compression, so only its sections tell it is a kernel.
python3 - "$TMP" <<'PY'
import os, struct, sys
tmp = sys.argv[1]
body = open(f'{tmp}/root-release-1.1/usr/bin/prog', 'rb').read()
def elf(extra):   # ELF64 little-endian with .rodata, one more section and the section names
    names = b'\0.rodata\0' + extra + b'\0.shstrtab\0'
    off = 64; at_names = off + len(body); shoff = at_names + len(names)
    head = bytearray(64); head[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<Q', head, 0x28, shoff); struct.pack_into('<HHH', head, 0x3a, 64, 4, 3)
    def sh(name, typ, o, size): return struct.pack('<IIQQQQIIQQ', name, typ, 0, 0, o, size, 0, 0, 1, 0)
    n_extra = 9; n_str = n_extra + len(extra) + 1
    return bytes(head) + body + names + sh(0, 0, 0, 0) + sh(1, 1, off, len(body)) + sh(n_extra, 1, off, 0) + sh(n_str, 3, at_names, len(names))
for root, extra in (('kimg', b'__ksymtab_strings'), ('kuser', b'.comment')):
    os.makedirs(f'{tmp}/root-{root}/boot')
    open(f'{tmp}/root-{root}/boot/gzip.uncompressed', 'wb').write(elf(extra))
PY
out="$(ident kuser)"; out2="$(ident kimg)"
if [ "$(jq -r '[.[].name] | join(",")' <<<"$out")" = "alpha" ] && [ "$(jq 'length' <<<"$out2")" = "0" ]; then
    pass "a kernel image under another name is told by its sections and not credited to a user-space component"
else fail "the kernel image was not told from a program" "$out $out2"; fi
mkdir -p "$TMP/root-krawbanner/boot"
{ printf 'Linux version 5.10.177 (builder@host) #1 SMP\0'; cat "$TMP/root-release-1.1/usr/bin/prog"; } > "$TMP/root-krawbanner/boot/gzip.uncompressed"
if [ "$(ident krawbanner | jq 'length')" = "0" ]; then
    pass "a kernel unpacked to raw code is told by its banner"
else fail "a raw kernel was credited to a user-space component"; fi

# ---- review decisions -------------------------------------------------------------------
sha="$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TMP/root-release-1.1/usr/bin/prog")"
dec() { printf '%s' "$1" > "$TMP/dec.json"; ident release-1.1 FW_BINARY_KB_DECISIONS="$TMP/dec.json"; }
out="$(dec '[{"component":"alpha","decision":"exclude","reason":"own code, copied the other way","reviewer":"qa"}]')"
if [ "$(jq 'length' <<<"$out")" = "0" ] && grep -q "excluded by review" "$TMP/ident.err"; then
    pass "an exclude decision drops the component and says so"
else fail "exclude did not drop the component" "$out"; fi
out="$(dec '[{"component":"alpha","decision":"exclude","reviewer":"qa"}]')"
if [ "$(jq 'length' <<<"$out")" = "1" ] && grep -q "gives no reason" "$TMP/ident.err"; then
    pass "a decision without a reason is ignored"
else fail "a decision with no reason was applied" "$out"; fi
out="$(dec '[{"component":"alpha","decision":"exclude","reason":"x","evidence_sha256":"deadbeef"}]')"
if [ "$(jq 'length' <<<"$out")" = "1" ]; then pass "a decision whose evidence hash no longer matches is ignored"
else fail "a stale decision was applied" "$out"; fi
out="$(dec "[{\"component\":\"alpha\",\"decision\":\"version\",\"version\":\"1.0.1\",\"reason\":\"banner read\",\"evidence_sha256\":\"$sha\"}]")"
if [ "$(jq -r '.[] | select(.name == "alpha") | .version' <<<"$out")" = "1.0.1" ] \
   && [ "$(prop "$out" bomlens:versionBasis)" = "review" ] && [ -n "$(prop "$out" bomlens:review)" ]; then
    pass "a version decision replaces the version and records the review"
else fail "the version decision was not applied" "$out"; fi
out="$(dec 'not json')"
if [ "$(jq 'length' <<<"$out")" = "1" ]; then pass "an unreadable review file is ignored, not fatal"
else fail "an unreadable review file stopped the pass"; fi

# ---- robustness ------------------------------------------------------------------------------
out="$(python3 "$LIB/identify-binary-kb.py" "$TMP/root-release-1.1" "$TMP/missing" 2>/dev/null)"
if [ "$out" = "[]" ]; then pass "no knowledge base: an empty result, not an error"
else fail "a missing base did not give []" "$out"; fi
echo "not a database" > "$TMP/bad.sqlite3"
out="$(python3 "$LIB/identify-binary-kb.py" "$TMP/root-release-1.1" "$TMP/bad.sqlite3" 2>/dev/null)"
if [ "$out" = "[]" ]; then pass "a damaged base is skipped, the scan goes on"
else fail "a damaged base broke the pass" "$out"; fi
python3 "$LIB/binarykb.py" info "$KB" >"$TMP/info.json" 2>&1
if [ "$(jq -r '.release' "$TMP/info.json")" = "test-1" ] && [ "$(jq -r '.components.alpha.last' "$TMP/info.json")" = "1.2" ]; then
    pass "releases are stored in release order, not in file order (1.2 listed first)"
else fail "info does not show release order" "$(cat "$TMP/info.json")"; fi
# The same inputs give the same base whatever the hash seed: equal file bytes here, and an equal content
# hash that also holds across machines and SQLite versions (the file header records the library version).
PYTHONHASHSEED=7 python3 "$LIB/binarykb.py" build --kb "$TMP/kb.csv" --bg "$TMP/bg" --release test-1 --out "$TMP/kb2/kb.sqlite3" 2>/dev/null
h1="$(python3 "$LIB/binarykb.py" info "$KB" | jq -r .content_sha256)"; h2="$(python3 "$LIB/binarykb.py" info "$TMP/kb2/kb.sqlite3" | jq -r .content_sha256)"
if cmp -s "$KB" "$TMP/kb2/kb.sqlite3" && [ -n "$h1" ] && [ "$h1" = "$h2" ]; then
    pass "two builds from the same inputs give the same file and the same content hash"
else fail "the build is not reproducible" "$h1 vs $h2"; fi
# The thresholds are stored in the base and can be set when it is built.
mkdir -p "$TMP/kb3"
python3 "$LIB/binarykb.py" build --kb "$TMP/kb.csv" --bg "$TMP/bg" --release strict --rule-score 100000 --out "$TMP/kb3/kb.sqlite3" 2>/dev/null
out="$(python3 "$LIB/identify-binary-kb.py" "$TMP/root-release-1.1" "$TMP/kb3/kb.sqlite3" 2>/dev/null; FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-release-1.1" "$TMP/kb3/kb.sqlite3" 2>/dev/null)"
if [ "$(python3 "$LIB/binarykb.py" info "$TMP/kb3/kb.sqlite3" | jq -r .rule.score)" = "100000" ] && [ "$(jq -s 'map(length) | add' <<<"$out")" = "0" ]; then
    pass "a threshold set at build time is stored in the base and applied"
else fail "the stored threshold was not applied" "$out"; fi
# The base is opened read-only: writing through the reader's connection must fail.
if python3 - "$LIB" "$KB" <<'PY' 2>/dev/null
import sys, sqlite3
sys.path.insert(0, sys.argv[1])
import binarykb
kb = binarykb.KnowledgeBase(sys.argv[2])
try:
    kb.con.execute("INSERT INTO meta VALUES ('x','1')")
except sqlite3.OperationalError:
    sys.exit(0)
sys.exit(1)
PY
then pass "the base is opened read-only"
else fail "the base could be written through the reader"; fi

# ---- ELF files of every class and byte order -----------------------------------------------
python3 - "$LIB" "$TMP" <<'PY'
# Build minimal ELF files by hand: class 32/64, little/big endian, one .rodata section holding the strings.
import struct, sys
sys.path.insert(0, sys.argv[1])
tmp = sys.argv[2]
body = open(f'{tmp}/root-release-1.1/usr/bin/prog', 'rb').read()
def elf(path, bits, order):
    e = '<' if order == 'little' else '>'
    shstr = b'\0.rodata\0.shstrtab\0'
    if bits == 64:
        ehsz, shentsize = 64, 64
    else:
        ehsz, shentsize = 52, 40
    off_ro = ehsz; off_str = off_ro + len(body); off_sh = (off_str + len(shstr) + 7) & ~7
    def sh(name, typ, off, size):
        if bits == 64:
            return struct.pack(e + 'IIQQQQIIQQ', name, typ, 0, 0, off, size, 0, 0, 1, 0)
        return struct.pack(e + 'IIIIIIIIII', name, typ, 0, 0, off, size, 0, 0, 1, 0)
    secs = sh(0, 0, 0, 0) + sh(1, 1, off_ro, len(body)) + sh(9, 3, off_str, len(shstr))
    ident = b'\x7fELF' + bytes([1 if bits == 32 else 2, 1 if order == 'little' else 2, 1]) + b'\0' * 9
    if bits == 64:
        hdr = ident + struct.pack(e + 'HHIQQQIHHHHHH', 2, 62, 1, 0, 0, off_sh, 0, ehsz, 0, 0, shentsize, 3, 2)
    else:
        hdr = ident + struct.pack(e + 'HHIIIIIHHHHHH', 2, 8, 1, 0, 0, off_sh, 0, ehsz, 0, 0, shentsize, 3, 2)
    assert len(hdr) == ehsz, len(hdr)
    data = hdr + body + shstr + b'\0' * (off_sh - off_str - len(shstr)) + secs
    import os
    os.makedirs(f'{tmp}/root-elf-{bits}-{order}/bin', exist_ok=True)
    open(path.format(tmp=tmp), 'wb').write(data)
for bits in (32, 64):
    for order in ('little', 'big'):
        elf(f'{{tmp}}/root-elf-{bits}-{order}/bin/prog', bits, order)
PY
for cls in 32-little 32-big 64-little 64-big; do
    out="$(python3 "$LIB/identify-binary-kb.py" "$TMP/root-elf-$cls" "$KB" 2>/dev/null)"
    if [ "$(jq -r '.[] | select(.name == "alpha") | .version' <<<"$out")" = "1.1" ]; then
        pass "an ELF file of class/byte order $cls is read (alpha 1.1)"
    else fail "ELF $cls was not read" "$out"; fi
done
# Only ELF files are read unless asked: the same strings in a text file are not a component.
out="$(python3 "$LIB/identify-binary-kb.py" "$TMP/root-release-1.1" "$KB" 2>/dev/null)"
if [ "$out" = "[]" ]; then pass "a file that is not ELF is not read unless FW_BINKB_NONELF=true"
else fail "a non-ELF file was read by default" "$out"; fi

# ---- review page ---------------------------------------------------------------------------------
REVIEW="$LIB/binary-kb-review.py"
ident release-1.1 > "$TMP/r1.json"; ident only-core > "$TMP/r2.json"
jq -n --slurpfile a "$TMP/r1.json" --slurpfile b "$TMP/r2.json" \
   '{metadata: {component: {name: "device-fw", version: "1.0"}}, components: ($a[0] + $b[0] + [{name: "x</script><img src=x onerror=alert(1)>", properties: [{name: "bomlens:identifiedBy", value: "binary-kb"}]}])}' > "$TMP/bom.json"
if python3 "$REVIEW" "$TMP/bom.json" --lang en > "$TMP/review.html" 2>/dev/null \
   && python3 - "$TMP/review.html" <<'PY'
import json, re, sys
h = open(sys.argv[1]).read()
m = re.search(r'<script id="data" type="application/json">(.*?)</script>', h, re.S)
d = json.loads(m.group(1))
names = [i["name"] for i in d["items"]]
assert d["project"] == "device-fw 1.0", d["project"]
assert len(names) == 3 and names[-1] == "alpha", names   # the ones to decide come first, the one with a single release last
assert d["items"][-1]["version"] == "1.1" and not d["items"][-1]["reasons"]
assert "</script><img" not in h and "innerHTML" not in h
PY
then pass "the review page lists what needs a decision first, escapes hostile names and never uses innerHTML"
else fail "the review page is malformed or unsafe"; fi
if python3 "$REVIEW" "$TMP/bom.json" --lang ko 2>/dev/null | grep -q '바이너리 지식 베이스 검토'; then pass "the review page has a Korean version"
else fail "the Korean review page is missing"; fi
if ! python3 -c 'import re,sys; h=re.sub(r"<script id=\"data\".*?</script>", "", open(sys.argv[1]).read(), flags=re.S); sys.exit(1 if re.search(r"https?://|src=|<link", h) else 0)' "$TMP/review.html"; then fail "the review page references an external resource"
else pass "the review page loads nothing from the network"; fi

# ---- constant tables ---------------------------------------------------------------------------------
# Hand-made ELF files: an unstripped reference with five 1 KiB read-only tables as OBJECT symbols
# (32-bit little endian), and stripped targets of other classes and byte orders carrying the same
# tables with their 4-byte elements reversed on the big-endian ones.
python3 - "$TMP" <<'PY'
import os, random, struct, sys
tmp = sys.argv[1]
rnd = random.Random(5)
tables = [bytes(rnd.randrange(256) for _ in range(1024)) for _ in range(5)]
def swap4(b): return b''.join(b[i:i + 4][::-1] for i in range(0, len(b), 4))
def elf(path, bits, order, tabs, symbols):
    e = '<' if order == 'little' else '>'
    ro = b''.join(tabs)
    shstr = b'\0.rodata\0.symtab\0.strtab\0.shstrtab\0'
    strtab = b'\0' + b''.join(f'tab{i}\0'.encode() for i in range(len(tabs))) if symbols else b'\0'
    syms = b''
    if symbols:
        syms = b'\0' * (16 if bits == 32 else 24)
        off = 0; noff = 1
        for i, t in enumerate(tabs):
            if bits == 32: syms += struct.pack(e + 'IIIBBH', noff, off, len(t), 0x11, 0, 1)
            else: syms += struct.pack(e + 'IBBHQQ', noff, 0x11, 0, 1, off, len(t))
            off += len(t); noff += len(f'tab{i}\0')
    ehsz, shentsize = (52, 40) if bits == 32 else (64, 64)
    o_ro = ehsz; o_sym = o_ro + len(ro); o_str = o_sym + len(syms); o_shs = o_str + len(strtab); o_sh = (o_shs + len(shstr) + 7) & ~7
    def sh(name, typ, off, size, link=0, ent=0):
        if bits == 32: return struct.pack(e + 'IIIIIIIIII', name, typ, 0, 0, off, size, link, 0, 1, ent)
        return struct.pack(e + 'IIQQQQIIQQ', name, typ, 0, 0, off, size, link, 0, 1, ent)
    secs = sh(0, 0, 0, 0) + sh(1, 1, o_ro, len(ro)) + sh(9, 2, o_sym, len(syms), 3, 16 if bits == 32 else 24) + sh(17, 3, o_str, len(strtab)) + sh(25, 3, o_shs, len(shstr))
    ident = b'\x7fELF' + bytes([1 if bits == 32 else 2, 1 if order == 'little' else 2, 1]) + b'\0' * 9
    if bits == 64: hdr = ident + struct.pack(e + 'HHIQQQIHHHHHH', 2, 62, 1, 0, 0, o_sh, 0, ehsz, 0, 0, shentsize, 5, 4)
    else: hdr = ident + struct.pack(e + 'HHIIIIIHHHHHH', 2, 8, 1, 0, 0, o_sh, 0, ehsz, 0, 0, shentsize, 5, 4)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, 'wb').write(hdr + ro + syms + strtab + shstr + b'\0' * (o_sh - o_shs - len(shstr)) + secs)
elf(f'{tmp}/ref/tabcomp', 32, 'little', tables, True)
open(f'{tmp}/tabs.csv', 'w').write(f'tabcomp,{tmp}/ref/tabcomp\n')
elf(f'{tmp}/root-tab-le32/bin/prog', 32, 'little', tables, False)
elf(f'{tmp}/root-tab-be64/bin/prog', 64, 'big', [swap4(t) for t in tables], False)
elf(f'{tmp}/root-tab-be32-part/bin/prog', 32, 'big', [swap4(t) for t in tables[:3]], False)
elf(f'{tmp}/root-tab-be32-four/bin/prog', 32, 'big', [swap4(t) for t in tables[:4]], False)
open(f'{tmp}/bgfile', 'wb').write(b'header ' + tables[4] + b' trailer')
open(f'{tmp}/bg.txt', 'w').write(f'{tmp}/bgfile\n')
PY
mkdir -p "$TMP/kbt"
python3 "$LIB/binarykb.py" build --kb "$TMP/kb.csv" --bg "$TMP/bg" --ref "$TMP/tabs.csv" --release tab-1 --out "$TMP/kbt/kb.sqlite3" 2>"$TMP/tab.err"
mkdir -p "$TMP/kbt2"
python3 "$LIB/binarykb.py" build --kb "$TMP/kb.csv" --bg "$TMP/bg" --ref "$TMP/tabs.csv" --ref-bg "$TMP/bg.txt" --release tab-2 --out "$TMP/kbt2/kb.sqlite3" 2>"$TMP/tab2.err"
tabident() { python3 "$LIB/identify-binary-kb.py" "$TMP/root-$2" "$1" 2>/dev/null; }
for t in tab-le32 tab-be64; do
    out="$(tabident "$TMP/kbt/kb.sqlite3" $t)"
    if [ "$(jq -r '.[0].name' <<<"$out")" = "tabcomp" ] && [ "$(jq -r '.[0].properties[] | select(.name == "bomlens:kbTables") | .value' <<<"$out")" = "5 tables, 5120 bytes" ]; then
        pass "five constant tables found in $t, reported without a version"
    else fail "tables not found in $t" "$out $(tail -2 "$TMP/tab.err")"; fi
done
out="$(tabident "$TMP/kbt/kb.sqlite3" tab-be32-part)"
if [ "$(jq 'length' <<<"$out")" = "0" ]; then pass "three tables are below the threshold and report nothing"
else fail "three tables were enough" "$out"; fi
out="$(tabident "$TMP/kbt/kb.sqlite3" tab-be32-four)"
if [ "$(jq -r '.[0].name' <<<"$out")" = "tabcomp" ]; then pass "four tables of 4 KiB in total reach the threshold"
else fail "four tables were not enough" "$out"; fi
out="$(tabident "$TMP/kbt2/kb.sqlite3" tab-be32-four)"; out2="$(tabident "$TMP/kbt2/kb.sqlite3" tab-be64)"
if [ "$(jq 'length' <<<"$out")" = "1" ] && [ "$(jq -r '.[0].properties[] | select(.name == "bomlens:kbTables") | .value' <<<"$out2")" = "4 tables, 4096 bytes" ]; then
    pass "a table found in a background file is dropped from the signatures"
else fail "the background table was kept" "$out2 $(grep -c background "$TMP/tab2.err")"; fi

# ---- trees beside the rootfs --------------------------------------------------------------------
# One extraction with the rootfs and a second tree: the same path with other content, the same content
# under another path, and the twin directory the carve pass writes.
EX="$TMP/extract"; RFS="$EX/a.squashfs.extracted"
mkdir -p "$RFS/usr/bin" "$EX/a.squashfs_extract/usr/bin" "$EX/b.tar_extract/usr/bin" "$EX/c.tar_extract/opt"
cp "$TMP/root-nothing/usr/bin/prog" "$RFS/usr/bin/prog"
cp "$TMP/root-nothing/usr/bin/prog" "$EX/a.squashfs_extract/usr/bin/prog"
cp "$TMP/root-release-1.1/usr/bin/prog" "$EX/b.tar_extract/usr/bin/prog"
cp "$TMP/root-release-1.1/usr/bin/prog" "$EX/c.tar_extract/opt/copy"
trees() { env FW_BINKB_NONELF=true "$@" python3 "$LIB/identify-binary-kb.py" "$RFS" "$KB" "$EX" 2>"$TMP/trees.err"; }
out="$(env FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$RFS" "$KB" 2>/dev/null)"
if [ "$(jq 'length' <<<"$out")" = "0" ]; then
    pass "without a second tree argument only the rootfs is read"
else fail "a file outside the rootfs was read" "$out"; fi
out="$(trees)"
if [ "$(jq -r '.[] | select(.name == "alpha") | .version' <<<"$out")" = "1.1" ]; then
    pass "a component only in a tree beside the rootfs is found, though the rootfs holds the same path"
else fail "the tree beside the rootfs was not read" "$out"; fi
if [ "$(jq -r '.[] | select(.name == "alpha") | [.evidence.occurrences[].location] | join(",")' <<<"$out")" = "b.tar_extract/usr/bin/prog,opt/copy" ] \
   && [ "$(prop "$out" bomlens:linkage)" = "embedded" ]; then
    pass "one content under two paths lists both"
else fail "the paths of one content were not both listed" "$out"; fi
if grep -q '^\[binary-kb\] 2 file(s) read' "$TMP/trees.err"; then
    pass "the rootfs, its twin directory and repeated content are each analysed once"
else fail "a content was analysed twice" "$(cat "$TMP/trees.err")"; fi
cp "$TMP/root-release-1.1/usr/bin/prog" "$RFS/usr/bin/prog"
cp "$TMP/root-newest/usr/bin/prog" "$EX/b.tar_extract/usr/bin/prog"
out="$(trees FW_BINKB_TRUST_NEWEST=true)"
if [ "$(jq -r '[.[] | select(.name == "alpha") | .version] | sort | join(",")' <<<"$out")" = "1.1,1.2" ]; then
    pass "two releases at one path in two trees are two components"
else fail "one release hid the other" "$out"; fi
if [ "$(jq -r '[.[] | select(.name == "alpha" and .version == "1.2") | .evidence.occurrences[].location] | join(",")' <<<"$out")" = "b.tar_extract/usr/bin/prog" ]; then
    pass "other content at a path the rootfs holds is named by its whole path in the extraction"
else fail "two different files were reported under one name" "$out"; fi
out="$(trees FW_BINKB_MAX_FILES=1)"
if [ "$(jq -r '[.[] | select(.name == "alpha") | .version] | join(",")' <<<"$out")" = "1.1" ] && grep -q 'stopped at 1 distinct files' "$TMP/trees.err"; then
    pass "the rootfs is read first, so the file cap leaves out the trees beside it"
else fail "the cap dropped the rootfs file" "$out $(cat "$TMP/trees.err")"; fi

# A container store scan-firmware.sh moved out of the rootfs to read on its own is given as a
# <tree> <label> pair and named by the place it had in the extraction.
HX="$TMP/held-extract"; HR="$HX/fw.squashfs_extract"; HELD="$TMP/held-store"
mkdir -p "$HR/usr/bin" "$HELD/overlay2/L1/diff/usr/bin"
cp "$TMP/root-nothing/usr/bin/prog" "$HR/usr/bin/prog"
cp "$TMP/root-release-1.1/usr/bin/prog" "$HELD/overlay2/L1/diff/usr/bin/app"
out="$(env FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$HR" "$KB" "$HX" "$HELD" "fw.squashfs_extract/var/lib/docker" 2>/dev/null)"
if [ "$(jq -r '.[] | select(.name == "alpha") | "\(.version) \([.evidence.occurrences[].location] | join(","))"' <<<"$out")" = "1.1 var/lib/docker/overlay2/L1/diff/usr/bin/app" ]; then
    pass "a store read on its own is named by its place in the root filesystem"
else fail "the store given as a tree and label was not read or was misnamed" "$out"; fi

# The rootfs one level below its extraction directory, with the twin the carve pass writes, and links
# that point back into it.
DEEP="$TMP/deep"
mkdir -p "$DEEP/fw_extract/0.squashfs_extract/squashfs-root/usr/bin" "$DEEP/fw.extracted/squashfs-root/usr/bin" "$DEEP/z_extract"
cp "$TMP/root-release-1.1/usr/bin/prog" "$DEEP/fw_extract/0.squashfs_extract/squashfs-root/usr/bin/prog"
cp "$TMP/root-release-1.1/usr/bin/prog" "$DEEP/fw.extracted/squashfs-root/usr/bin/prog"
ln -s "$DEEP/fw_extract/0.squashfs_extract/squashfs-root" "$DEEP/z_extract/dirlink"
ln -s "$DEEP/fw_extract/0.squashfs_extract/squashfs-root/usr/bin/prog" "$DEEP/z_extract/filelink"
out="$(env FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$DEEP/fw_extract/0.squashfs_extract/squashfs-root" "$KB" "$DEEP" 2>/dev/null)"
if [ "$(jq -r '.[] | select(.name == "alpha") | [.evidence.occurrences[].location] | join(",")' <<<"$out")" = "usr/bin/prog" ]; then
    pass "a rootfs below its extraction directory is not listed again from its twin or through links"
else fail "the rootfs was listed twice" "$out"; fi
out="$(env FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-release-1.1" "$KB" "$TMP/root-release-1.1/." 2>/dev/null)"
if python3 - "$LIB" "$TMP/root-release-1.1" <<'PY'
import importlib.util, sys
sys.path.insert(0, sys.argv[1])
spec = importlib.util.spec_from_file_location('ident', f'{sys.argv[1]}/identify-binary-kb.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
sys.exit(0 if len(list(m.walk(sys.argv[2], sys.argv[2] + '/.'))) == len(list(m.walk(sys.argv[2], None))) else 1)
PY
then pass "a rootfs that is the whole extraction is walked once"
else fail "the whole extraction was walked twice"; fi
if [ "$(jq 'length' <<<"$out")" = "1" ]; then
    pass "and its result is the same"
else fail "the result changed when the rootfs is the whole extraction" "$out"; fi
CAP="$TMP/capcopy"; mkdir -p "$CAP/a_extract/rootfs/usr/bin" "$CAP/b_extract"
cp "$TMP/root-release-1.1/usr/bin/prog" "$CAP/a_extract/rootfs/usr/bin/prog"
cp "$TMP/root-newest/usr/bin/prog" "$CAP/b_extract/aaa"
cp "$TMP/root-release-1.1/usr/bin/prog" "$CAP/b_extract/zzz"
out="$(env FW_BINKB_NONELF=true FW_BINKB_MAX_FILES=1 python3 "$LIB/identify-binary-kb.py" "$CAP/a_extract/rootfs" "$KB" "$CAP" 2>/dev/null)"
if [ "$(jq -r '.[] | select(.name == "alpha") | [.evidence.occurrences[].location] | join(",")' <<<"$out")" = "usr/bin/prog,zzz" ]; then
    pass "after the cap, a copy of an analysed content is still listed"
else fail "the cap dropped a copy of an analysed file" "$out"; fi

# Each system tree is judged on its own: a stronger file of another release beside the rootfs neither
# takes over what the rootfs says nor puts its version on the rootfs files.
MT="$TMP/systems"; MTR="$MT/a_extract/rootfs"
mkdir -p "$MTR/usr/lib" "$MT/b_extract/usr/bin" "$MT/c_extract/usr/bin"
cp "$TMP/root-newest/usr/bin/prog" "$MTR/usr/lib/libalpha.so.1"          # newest in the base: no version
cp "$TMP/root-release-1.1/usr/bin/prog" "$MT/b_extract/usr/bin/other"    # names 1.1
mt() { env FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$MTR" "$KB" "$@" 2>/dev/null; }
alone="$(mt)"; out="$(mt "$MT")"
view() { jq -r '[.[] | select(.name == "alpha") | "\(.version // "none"):\([.evidence.occurrences[].location] | join("+"))"] | sort | join(" ")' <<<"$1"; }
if [ "$(view "$alone")" = "none:usr/lib/libalpha.so.1" ] && [ "$(view "$out")" = "1.1:usr/bin/other none:usr/lib/libalpha.so.1" ]; then
    pass "another release beside the rootfs is a result of its own and leaves the rootfs result as it was"
else fail "the tree beside the rootfs changed the rootfs result" "$(view "$alone") | $(view "$out")"; fi
cp "$TMP/root-only-core/usr/bin/prog" "$MT/c_extract/usr/bin/core"       # allows 1.0, 1.1, 1.2
out="$(mt "$MT")"
if [ "$(jq '[.[] | select(.name == "alpha")] | length' <<<"$out")" = "2" ] \
   && [ "$(jq '[.[] | select(.name == "alpha") | .evidence.occurrences[]] | length' <<<"$out")" -ge 3 ]; then
    pass "a file in a third tree that allows a release already found adds only its path"
else fail "a compatible file made a result of its own or was lost" "$(view "$out")"; fi
if python3 - "$LIB" <<'PY'
import importlib.util, itertools, sys
sys.path.insert(0, sys.argv[1])
spec = importlib.util.spec_from_file_location('ident', f'{sys.argv[1]}/identify-binary-kb.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
def f(name, cands, resolved=None, rank=10, outside=True):
    return {"file": name, "sha256": name, "cands": cands, "resolved": resolved, "rank": (rank, 0), "outside": outside}
def view(per):
    return sorted((v or '-', tuple(sorted(x['file'] for x in files))) for v, files, _ in m.results_of(per))
ok = True
# a file is never listed under a release it does not allow
per = [f('r', ['3.0.13'], '3.0.13', outside=False), f('a', ['3.0.12', '3.0.13'], rank=30), f('b', ['3.5.8', '3.5.9'], rank=5)]
ok &= view(per) == [('-', ('b',)), ('3.0.13', ('a', 'r'))]
# the names of the files beside the rootfs do not change the outcome
for names in itertools.permutations('xy'):
    per = [f(names[0], ['1.1', '1.2'], rank=30), f(names[1], ['1.1'], '1.1')]
    ok &= [(v, len(fs)) for v, fs, _ in m.results_of(per)] == [('1.1', 2)]
# lists that overlap are one result, however many files beside the rootfs there are
per = [f(f'p{i:02}', ['2.0', f'2.{i + 1}'], rank=100 - i) for i in range(60)]
ok &= len(m.results_of(per)) == 1
# a rootfs result keeps its files and its evidence
per = [f('r', ['1.2'], outside=False, rank=1), f('o', ['1.1'], '1.1', rank=99)]
ok &= view(per) == [('-', ('r',)), ('1.1', ('o',))]
sys.exit(0 if ok else 1)
PY
then pass "files beside the rootfs go only under releases they allow, in any order, without one result per tree"
else fail "files beside the rootfs were placed wrongly"; fi
rm "$MT/c_extract/usr/bin/core"
cp "$TMP/root-only-core/usr/bin/prog" "$MTR/usr/lib/libalpha.so.1"
cp "$TMP/root-newest/usr/bin/prog" "$MT/b_extract/usr/bin/other"
out="$(mt "$MT")"
if [ "$(jq '[.[] | select(.name == "alpha") | ."bom-ref"] | length == (unique | length)' <<<"$out")" = "true" ]; then
    pass "two results of one name keep different bom-refs"
else fail "bom-refs collide" "$out"; fi

# ---- symbol names -------------------------------------------------------------------------------
mkdir -p "$TMP/sym/src" "$TMP/sym/kb" "$TMP/root-sym-caller/usr/bin" "$TMP/root-sym-copy/usr/bin"
python3 - "$TMP/sym" "$TMP/root-sym-caller/usr/bin/prog" "$TMP/root-sym-copy/usr/bin/prog" <<'PY'
import io, sys, tarfile
w, caller, copy = sys.argv[1:4]
names = [f'delta_context_function_number_{i}' for i in range(30)]
text = [f'delta message number {i} for the knowledge base test' for i in range(30)]
data = ('\n'.join(f'const char *s{i} = "{s}";' for i, s in enumerate(names + text)) + '\n').encode()
with tarfile.open(f'{w}/src/delta-1.0.tar.gz', 'w:gz') as tf:
    ti = tarfile.TarInfo('delta-1.0/d.c'); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
open(f'{w}/kb.csv', 'w').write(f'delta,1.0,{w}/src/delta-1.0.tar.gz\n')
open(caller, 'wb').write(b'\0'.join(s.encode() for s in names) + b'\0' * 64)
open(copy, 'wb').write(b'\0'.join(s.encode() for s in names + text) + b'\0' * 64)
PY
python3 "$LIB/binarykb.py" build --kb "$TMP/sym/kb.csv" --release test-sym --out "$TMP/sym/kb/kb.sqlite3" 2>"$TMP/sym.err"
sym() { env FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-sym-$1" "$TMP/sym/kb/kb.sqlite3" 2>/dev/null; }
out="$(sym caller)"
if [ "$(jq 'length' <<<"$out")" = "0" ]; then
    pass "a program that holds only a library's symbol names is not reported as carrying it"
else fail "symbol names alone were reported as a copy" "$out"; fi
out="$(sym copy)"
if [ "$(jq -r '[.[].name] | join(",")' <<<"$out")" = "delta" ] \
   && [ "$(jq -r '.[0].properties[] | select(.name == "bomlens:kbScore") | .value | tonumber > 2000' <<<"$out")" = "true" ] \
   && [ "$(jq -r '.[0].properties[] | select(.name == "bomlens:kbUniqueStrings") | .value' <<<"$out")" = "60" ]; then
    pass "symbol names together with enough other text are still reported"
else fail "a real copy was lost" "$out"; fi

# ---- wiring -------------------------------------------------------------------------------------
if grep -q 'identify-binary-kb.py' "$LIB/scan-firmware.sh" && grep -q -- '--slurpfile g "\$BINKB_COMPS"' "$LIB/scan-firmware.sh" \
   && grep -q '\$a\[0\] + \$b\[0\] + \$c\[0\] + \$d\[0\] + \$f\[0\] + \$e\[0\] + \$g\[0\]' "$LIB/scan-firmware.sh"; then
    pass "scan-firmware.sh runs the pass and merges its result last (that it is never the base is checked on the merge below)"
else fail "the pass is not wired into the merge in scan-firmware.sh"; fi
if grep -q 'identify-binary-kb.py" "$ROOTFS" "$FW_BINARY_KB" "$binkb_more"' "$LIB/scan-firmware.sh" \
   && grep -q 'binkb_more="$EXTRACT"' "$LIB/scan-firmware.sh" && grep -q 'FW_EXTRA_ROOTS:-true}" != "false" \] || binkb_more=""' "$LIB/scan-firmware.sh"; then
    pass "scan-firmware.sh hands the whole extraction to the pass unless FW_EXTRA_ROOTS=false"
else fail "the pass is not given the extraction tree"; fi
if grep -q 'FW_BINARY_KB' "$LIB/scan-firmware.sh" && grep -q -- '-e FW_BINARY_KB=' "$ROOT_DIR/scripts/bomlens.sh"; then
    pass "bomlens.sh forwards --binary-kb to the container"
else fail "--binary-kb is not forwarded"; fi
out="$("$ROOT_DIR/scripts/bomlens.sh" --project p --version 1 --target "$TMP" --firmware --binary-kb "$TMP/nope" --generate-only 2>&1 | tail -1)"
case "$out" in *"no knowledge base at"*) pass "--binary-kb with no base is refused up front";; *) fail "--binary-kb with no base was not refused" "$out";; esac
out="$("$ROOT_DIR/scripts/bomlens.sh" --project p --version 1 --target "$TMP" --firmware --kb-decisions "$TMP/dec.json" --generate-only 2>&1 | tail -1)"
case "$out" in *"needs --binary-kb"*) pass "--kb-decisions without --binary-kb is refused";; *) fail "--kb-decisions alone was not refused" "$out";; esac
if grep -q 'def cap(name, default)' "$LIB/identify-binary-kb.py"; then
    pass "identify-binary-kb falls back when a cap arrives empty or malformed"
else fail "identify-binary-kb reads its cap with a bare int()"; fi

# ---- defects found in review ----------------------------------------------------------------
# A version newer than the base comes back as the last release of its own series, so the newest of the
# whole base is not enough to mark it.
if python3 - "$LIB" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import binarykb as b
v = ['1.2.11', '1.2.12', '1.3.0']
ok = [b.KnowledgeBase._newest_of_series(v, c) for c in v] == [False, True, True]
sys.exit(0 if ok else 1)
PY
then pass "the last release of a series is marked as possibly newer even when another series follows it"
else fail "the newest-of-series check is wrong"; fi

# Overlapping or oversized section headers cannot expand the bytes read beyond the file.
if python3 - "$LIB" <<'PY'
import struct, sys
sys.path.insert(0, sys.argv[1])
import binarykb as b
body = b'x' * 200000
shstr = b'\0.rodata\0.shstrtab\0'
n = 2000
shoff = 64 + len(body) + len(shstr)
hdr = bytearray(64)
hdr[:4] = b'\x7fELF'; hdr[4] = 2; hdr[5] = 1
struct.pack_into('<Q', hdr, 0x28, shoff); struct.pack_into('<H', hdr, 0x3a, 64)
struct.pack_into('<H', hdr, 0x3c, n + 1); struct.pack_into('<H', hdr, 0x3e, n)
def sh(name, typ, off, size):
    e = bytearray(64); struct.pack_into('<II', e, 0, name, typ); struct.pack_into('<Q', e, 0x18, off); struct.pack_into('<Q', e, 0x20, size); return bytes(e)
secs = b''.join(sh(1, 1, 64, len(body)) for _ in range(n)) + sh(9, 3, 64 + len(body), len(shstr))
data = bytes(hdr) + body + shstr + secs
out, is_elf = b.string_bytes(data)
bad = bytearray(data); struct.pack_into('<H', bad, 0x3c, 65535)
out2, is_elf2 = b.string_bytes(bytes(bad))
sys.exit(0 if is_elf and len(out) <= len(data) and not is_elf2 else 1)
PY
then pass "overlapping sections are read once and a header claiming thousands of sections is not trusted"
else fail "a crafted section table expanded the bytes read"; fi

# Own-file judgement: the name must be the component's, not merely contain it.
if python3 - "$LIB" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location('ibk', sys.argv[1] + '/identify-binary-kb.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
yes = [('zlib', 'usr/lib/libz.so.1'), ('openssl', 'usr/lib/libcrypto.so.1.1'), ('mbedtls', 'lib/libmbedcrypto.so.7'),
       ('iproute2', 'sbin/ip'), ('hostapd', 'usr/sbin/wpad'), ('busybox', 'bin/busybox'), ('alpha', 'usr/lib/libalpha.so.1')]
no = [('zlib', 'usr/lib/libzstd.so.1'), ('ip', 'usr/bin/zip'), ('alpha', 'usr/bin/alphabet'), ('zlib', 'bin/busybox')]
sys.exit(0 if all(m.is_own_file(*x) for x in yes) and not any(m.is_own_file(*x) for x in no) else 1)
PY
then pass "own files are told from hosts by name: libz.so for zlib, wpad for hostapd, but not libzstd for zlib"
else fail "the own-file judgement is wrong"; fi

# Two releases of one component in two files give two components.
mkdir -p "$TMP/root-two/usr/lib" "$TMP/root-two/usr/bin"
cp "$TMP/root-release-1.1/usr/bin/prog" "$TMP/root-two/usr/lib/libalpha.so.1"
cp "$TMP/root-newest/usr/bin/prog" "$TMP/root-two/usr/bin/other"
out="$(ident two FW_BINKB_TRUST_NEWEST=true)"
if [ "$(jq -r '[.[] | select(.name == "alpha") | .version] | sort | join(",")' <<<"$out")" = "1.1,1.2" ]; then
    pass "two releases of one component in two files are two components"
else fail "two releases were merged into one" "$out"; fi

# A file that names one release does not absorb a file that only fits another.
mkdir -p "$TMP/root-named/usr/lib" "$TMP/root-named/usr/bin" "$TMP/root-fits/usr/lib" "$TMP/root-fits/usr/bin"
cp "$TMP/root-release-1.1/usr/bin/prog" "$TMP/root-named/usr/lib/libalpha.so.1"
cp "$TMP/root-newest/usr/bin/prog" "$TMP/root-named/usr/bin/other"
out="$(ident named)"
if [ "$(jq -r '[.[] | select(.name == "alpha") | (.version // ([.properties[] | select(.name == "bomlens:versionRange") | .value][0]))] | sort | join(",")' <<<"$out")" = "1.1,1.2 or later" ]; then
    pass "a release named by one file is kept apart from a file that only fits another release"
else fail "a named release absorbed a file of another release" "$out"; fi
cp "$TMP/root-release-1.1/usr/bin/prog" "$TMP/root-fits/usr/lib/libalpha.so.1"
cp "$TMP/root-only-core/usr/bin/prog" "$TMP/root-fits/usr/bin/other"
out="$(ident fits)"
if [ "$(jq -r '[.[] | select(.name == "alpha") | .version] | join(",")' <<<"$out")" = "1.1" ]; then
    pass "a file that still fits the named release joins it instead of becoming a second component"
else fail "a file that fits the named release was reported apart" "$out"; fi
out="$(ident mixed)"
if [ "$(jq -r '[.[] | select(.name == "alpha") | (.version // ([.properties[] | select(.name == "bomlens:versionRange") | .value][0]))] | sort | join(",")' <<<"$out")" = "1.1,1.2 or later" ] \
   && [ "$(jq '[.[]."bom-ref"] | length == (unique | length)' <<<"$out")" = "true" ]; then
    pass "a version group keeps its version when a stronger file in it only fits, and no two results share a reference"
else fail "a version group lost its version or two results share a reference" "$out"; fi

# The walk is sorted, so the cap keeps the same files on every run.
mkdir -p "$TMP/root-order/a" "$TMP/root-order/b"
cp "$TMP/root-release-1.1/usr/bin/prog" "$TMP/root-order/a/prog"
cp "$TMP/root-beta-only/usr/bin/prog" "$TMP/root-order/b/prog"
out="$(ident order FW_BINKB_MAX_FILES=1)"
if [ "$(jq -r '[.[] | .name] | join(",")' <<<"$out")" = "alpha" ]; then
    pass "the file cap keeps the first files in sorted order"
else fail "the file cap kept files in directory order" "$out"; fi

# The result names the base it came from, and a base that fails midway is reported.
want="$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$KB")"
out="$(ident release-1.1)"
if [ "$(prop "$out" bomlens:kbSha256)" = "$want" ]; then pass "the result carries the hash of the base file"
else fail "the base hash is missing from the result" "$out"; fi
mkdir -p "$TMP/kb4"; cp "$KB" "$TMP/kb4/kb.sqlite3"
python3 - "$TMP/kb4/kb.sqlite3" <<'PY'
import os, sys
p = sys.argv[1]; n = os.path.getsize(p)
with open(p, 'r+b') as f:
    f.seek(4096)
    f.write(os.urandom(max(n - 4096, 0)))
PY
out="$(FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-release-1.1" "$TMP/kb4/kb.sqlite3" 2>"$TMP/dmg.err")"
if jq -e 'type == "array"' <<<"$out" >/dev/null 2>&1 && grep -q "WARN" "$TMP/dmg.err"; then
    pass "a base damaged after the header is reported and the scan goes on"
else fail "a damaged base was not reported" "$(cat "$TMP/dmg.err")"; fi

# A presence-only record whose candidate releases exclude the version found elsewhere is kept by the merge;
# one whose candidates include that version is a repeat and is dropped.
python3 - "$LIB/scan-firmware.sh" "$TMP/merge.jq" <<'PY'
import sys
s = open(sys.argv[1]).read()
k = "--slurpfile g \"$BINKB_COMPS\" '"
open(sys.argv[2], 'w').write(s[s.index(k) + len(k):s.index("' > \"$WORK/merged.json\"")])
PY
echo '[{"name":"openssl","version":"1.1.1","type":"library"},{"name":"zlib","version":"1.2.11","type":"library"}]' > "$TMP/m-a.json"
echo '[]' > "$TMP/m-e.json"
echo '[{"name":"openssl","type":"library","properties":[{"name":"bomlens:evidenceGrade","value":"presence-only"},{"name":"bomlens:versionCandidates","value":"3.0.1,3.0.2"}]},{"name":"zlib","type":"library","properties":[{"name":"bomlens:evidenceGrade","value":"presence-only"},{"name":"bomlens:versionCandidates","value":"1.2.11"}]}]' > "$TMP/m-g.json"
mout="$(jq -n --slurpfile a "$TMP/m-a.json" --slurpfile b "$TMP/m-e.json" --slurpfile c "$TMP/m-e.json" --slurpfile d "$TMP/m-e.json" \
    --slurpfile e "$TMP/m-e.json" --slurpfile f "$TMP/m-e.json" --slurpfile g "$TMP/m-g.json" -f "$TMP/merge.jq" 2>&1)"
if [ "$(jq -r '[.[] | "\(.name)@\(.version // "none")"] | join(",")' <<<"$mout")" = "openssl@none,openssl@1.1.1,zlib@1.2.11" ]; then
    pass "the merge keeps a presence-only record that names other releases and drops one that repeats a version"
else fail "the merge handled presence-only records wrongly" "$mout"; fi

kbrec() { printf '{"name":"openssl","type":"library","bom-ref":"%s","properties":[{"name":"bomlens:identifiedBy","value":"binary-kb"},{"name":"bomlens:evidenceGrade","value":"presence-only"},{"name":"bomlens:versionCandidates","value":"%s"}]}' "$1" "$2"; }
echo "[$(kbrec one 3.0.1),$(kbrec two 3.5.0)]" > "$TMP/m-g.json"
mout="$(jq -n --slurpfile a "$TMP/m-e.json" --slurpfile b "$TMP/m-e.json" --slurpfile c "$TMP/m-e.json" --slurpfile d "$TMP/m-e.json" \
    --slurpfile e "$TMP/m-e.json" --slurpfile f "$TMP/m-e.json" --slurpfile g "$TMP/m-g.json" -f "$TMP/merge.jq" 2>&1)"
echo '[{"name":"openssl","type":"library","bom-ref":"elf","properties":[{"name":"bomlens:evidenceGrade","value":"presence-only"}]}]' > "$TMP/m-c.json"
echo "[$(kbrec one 3.0.1)]" > "$TMP/m-g.json"
mone="$(jq -n --slurpfile a "$TMP/m-e.json" --slurpfile b "$TMP/m-e.json" --slurpfile c "$TMP/m-c.json" --slurpfile d "$TMP/m-e.json" \
    --slurpfile e "$TMP/m-e.json" --slurpfile f "$TMP/m-e.json" --slurpfile g "$TMP/m-g.json" -f "$TMP/merge.jq" 2>&1)"
if [ "$(jq '[.[] | [.properties[] | select(.name == "bomlens:versionCandidates")] | length] == [1, 1]' <<<"$mout")" = "true" ] \
   && [ "$(jq 'length' <<<"$mone")" = "1" ]; then
    pass "the merge keeps two copies with different release lists apart and still joins one with the ELF record"
else fail "the merge joined two copies or split one" "$mout $mone"; fi

# The rootfs copy has no version and allows 1.1; another tree's copy is 1.1. The rootfs record stays.
printf '[%s,{"name":"openssl","version":"1.1","type":"library","bom-ref":"kb11","properties":[{"name":"bomlens:identifiedBy","value":"binary-kb"}]}]' "$(kbrec root 1.1,1.2)" > "$TMP/m-g.json"
mkeep="$(jq -n --slurpfile a "$TMP/m-e.json" --slurpfile b "$TMP/m-e.json" --slurpfile c "$TMP/m-e.json" --slurpfile d "$TMP/m-e.json" \
    --slurpfile e "$TMP/m-e.json" --slurpfile f "$TMP/m-e.json" --slurpfile g "$TMP/m-g.json" -f "$TMP/merge.jq" 2>&1)"
echo "[$(kbrec one 3.0.1),$(kbrec two 3.5.0)]" > "$TMP/m-g.json"
mthree="$(jq -n --slurpfile a "$TMP/m-e.json" --slurpfile b "$TMP/m-e.json" --slurpfile c "$TMP/m-c.json" --slurpfile d "$TMP/m-e.json" \
    --slurpfile e "$TMP/m-e.json" --slurpfile f "$TMP/m-e.json" --slurpfile g "$TMP/m-g.json" -f "$TMP/merge.jq" 2>&1)"
if [ "$(jq 'length' <<<"$mkeep")" = "2" ] && [ "$(jq 'length' <<<"$mthree")" = "2" ]; then
    pass "a versioned result of the base does not drop its own result without a version, and an ELF record adds no third copy"
else fail "the merge dropped a copy or added one" "$mkeep $mthree"; fi
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[%s,%s]}' "$(kbrec one 3.0.1,3.0.2)" "$(kbrec two 3.5.0)" > "$TMP/cv3.json"
printf 'name,version\nopenssl,3.5.0\n' > "$TMP/cv3.csv"
python3 "$LIB/component-versions.py" --no-template "$TMP/cv3.json" "$TMP/cvp3" "$TMP/cv3.csv" >/dev/null 2>&1
if [ "$(jq -r '[.components[] | .version // "none"] | join(",")' "$TMP/cv3.json")" = "none,3.5.0" ]; then
    pass "a declared version goes to the copy whose releases hold it"
else fail "the declared version went to the wrong copies" "$(cat "$TMP/cv3.json")"; fi
printf 'name,version\nopenssl,9.9\n' > "$TMP/cv3.csv"
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[%s,%s]}' "$(kbrec one 3.0.1,3.0.2)" "$(kbrec two 3.5.0)" > "$TMP/cv4.json"
python3 "$LIB/component-versions.py" --no-template "$TMP/cv4.json" "$TMP/cvp4" "$TMP/cv3.csv" >"$TMP/cv4.log" 2>&1
if [ "$(jq -r '[.components[] | .version // "none"] | join(",")' "$TMP/cv4.json")" = "none,none" ] && grep -q 'none lists 9.9' "$TMP/cv4.log"; then
    pass "a declared version no copy lists is not written to all of them, and the log says so"
else fail "a version no copy lists was written or not reported" "$(cat "$TMP/cv4.json" "$TMP/cv4.log")"; fi

printf 'name,version,reason\nopenssl,3.5.0,\nopenssl,3.0.2,\n' > "$TMP/cv5.csv"
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[%s,%s]}' "$(kbrec one 3.0.1,3.0.2)" "$(kbrec two 3.5.0)" > "$TMP/cv5.json"
python3 "$LIB/component-versions.py" --no-template "$TMP/cv5.json" "$TMP/cvp5" "$TMP/cv5.csv" >/dev/null 2>&1
if [ "$(jq -r '[.components[] | .version // "none"] | join(",")' "$TMP/cv5.json")" = "3.0.2,3.5.0" ]; then
    pass "a name found as two copies takes one version for each"
else fail "the two copies could not both be given a version" "$(cat "$TMP/cv5.json")"; fi
printf 'name,version,reason\nopenssl,3.5.0,\nopenssl,,version-unknown\n' > "$TMP/cv6.csv"
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[%s,%s]}' "$(kbrec one 3.0.1,3.0.2)" "$(kbrec two 3.5.0)" > "$TMP/cv6.json"
python3 "$LIB/component-versions.py" --no-template "$TMP/cv6.json" "$TMP/cvp6" "$TMP/cv6.csv" >/dev/null 2>&1
if [ "$(jq -r '[.components[] | "\(.version // "none"):\([.properties[] | select(.name == "bomlens:versionReason") | .value] | join(""))"] | join(",")' "$TMP/cv6.json")" = "none:version-unknown,3.5.0:" ]; then
    pass "the copy left without a version takes the reason"
else fail "the reason did not reach the other copy" "$(cat "$TMP/cv6.json")"; fi
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[%s,%s,{"type":"library","name":"openssl","version":"3.0.13"}]}' "$(kbrec one 3.0.12,3.0.13)" "$(kbrec two 3.5.8,3.5.9)" > "$TMP/cv8.json"
printf 'name,version\nopenssl,3.5.8\nopenssl,3.0.13\n' > "$TMP/cv8.csv"
python3 "$LIB/component-versions.py" --no-template "$TMP/cv8.json" "$TMP/cvp8" "$TMP/cv8.csv" >"$TMP/cv8.log" 2>&1
if [ "$(jq -r '[.components[] | .version] | join(",")' "$TMP/cv8.json")" = "3.0.13,3.5.8,3.0.13" ] && ! grep -q 'the scan read' "$TMP/cv8.log"; then
    pass "a version the scan read that one of the rows declares is not reported as a mismatch"
else fail "a declared version was reported as a mismatch" "$(cat "$TMP/cv8.log")"; fi
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[%s]}' "$(kbrec one 3.0.1,3.0.2)" > "$TMP/cv7.json"
printf 'name,version\nopenssl,3.0.1\nopenssl,3.0.2\n' > "$TMP/cv7.csv"
python3 "$LIB/component-versions.py" --no-template "$TMP/cv7.json" "$TMP/cvp7" "$TMP/cv7.csv" >"$TMP/cv7.log" 2>&1; rc=$?
if [ "$rc" = "3" ] && grep -q 'is given two versions' "$TMP/cv7.log"; then
    pass "two versions for a name found once are still refused"
else fail "two versions for a single record were accepted" "$rc $(cat "$TMP/cv7.log")"; fi

# ---- the base holds no source text -----------------------------------------------------------
# Literals are kept as a hash and a length, tables as one window, a length and a hash, so a base
# can be published without carrying text or bytes from the sources it was built from.
if python3 - "$LIB" "$KB" "$TMP/kbt/kb.sqlite3" "$TMP/tabs.csv" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import binarykb as b
raw = open(sys.argv[2], 'rb').read() + open(sys.argv[3], 'rb').read()
lits = [b'alpha core message number 1 for the knowledge base test', b'copied helper message number 3', b'gamma only message']
blobs = [blob for line in open(sys.argv[4]) if line.strip() for _, blob in b.rodata_objects(line.strip().split(',', 1)[1])]
sys.exit(0 if blobs and not any(x in raw for x in lits) and not any(blob[:64] in raw for blob in blobs) else 1)
PY
then pass "the base keeps no literal text and no table bytes beyond a 16-byte window"
else fail "source text or table bytes are stored in the base"; fi

# A base of the earlier schema, which kept the literals as text and the tables as bytes, is still read and
# gives the same result. The fixture is built by the schema 1 builder itself (binarykb.py as it was before
# schema 2, kept in tests/fixtures/binary-kb), constant tables included.
OLDB="$ROOT_DIR/tests/fixtures/binary-kb/binarykb-schema1.py"
mkdir -p "$TMP/kb-s1" "$TMP/kbt-s1"
python3 "$OLDB" build --kb "$TMP/kb.csv" --bg "$TMP/bg" --release test-1 --out "$TMP/kb-s1/kb.sqlite3" 2>/dev/null
python3 "$OLDB" build --kb "$TMP/kb.csv" --bg "$TMP/bg" --ref "$TMP/tabs.csv" --release tab-1 --out "$TMP/kbt-s1/kb.sqlite3" 2>/dev/null
cmpview() { jq -c '[.[] | {name, version, s: [.properties[] | select(.name | IN("bomlens:kbScore", "bomlens:kbUniqueStrings", "bomlens:kbEvidenceStrings", "bomlens:versionCandidates", "bomlens:versionRange", "bomlens:kbTables", "bomlens:kbConfidence")) | "\(.name)=\(.value)"]}]'; }
s1="" ; s2=""
for r in release-1.1 only-core newest beta-only; do
    s1="$s1$(FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-$r" "$TMP/kb-s1/kb.sqlite3" 2>/dev/null | cmpview)"
    s2="$s2$(ident $r | cmpview)"
done
for r in tab-le32 tab-be64 tab-be32-four; do
    s1="$s1$(tabident "$TMP/kbt-s1/kb.sqlite3" $r | cmpview)"
    s2="$s2$(tabident "$TMP/kbt/kb.sqlite3" $r | cmpview)"
done
if [ "$(sqlite3 "$TMP/kbt-s1/kb.sqlite3" 'select count(*) from tbl' 2>/dev/null || python3 -c 'import sqlite3,sys;print(sqlite3.connect(sys.argv[1]).execute("select count(*) from tbl").fetchone()[0])' "$TMP/kbt-s1/kb.sqlite3")" -gt 0 ] \
   && grep -q 'versionCandidates' <<<"$s1" && grep -q 'kbTables' <<<"$s1" && [ "$s1" = "$s2" ]; then
    pass "a base of the earlier schema, tables included, is read and gives the same result"
else fail "the earlier schema reads differently" "$s1 vs $s2"; fi

# Keys that collide: a row is keyed by the hash and the length, so literals that share a hash but not a
# length keep their rows and are still found, and only literals of the same length are dropped.
if python3 - "$LIB" "$TMP" <<'PY' 2>"$TMP/clash.err"
import io, os, sys, tarfile
sys.path.insert(0, sys.argv[1])
import binarykb as b
tmp = sys.argv[2] + '/clash'; os.makedirs(tmp)
b.string_key = lambda s: b'\0' * 8          # every literal gets the same hash
lits = ['x' * n + ' distinct length literal' for n in range(30)] + ['same length literal ' + 'y' * 60 + 'A', 'same length literal ' + 'y' * 60 + 'B']
src = ('\n'.join(f'const char *s{i} = "{s}";' for i, s in enumerate(lits)) + '\n').encode()
with tarfile.open(f'{tmp}/c-1.0.tar.gz', 'w:gz') as tf:
    ti = tarfile.TarInfo('c-1.0/c.c'); ti.size = len(src); tf.addfile(ti, io.BytesIO(src))
open(f'{tmp}/kb.csv', 'w').write(f'clash,1.0,{tmp}/c-1.0.tar.gz\n')
b.main(['build', '--kb', f'{tmp}/kb.csv', '--release', 'clash', '--out', f'{tmp}/kb.sqlite3'])
kb = b.KnowledgeBase(f'{tmp}/kb.sqlite3')
found = kb.owners_of({s.encode() for s in lits})
same = {lits[-1].encode(), lits[-2].encode()}
sys.exit(0 if len(found) == 30 and not (same & set(found)) else 1)
PY
then
    if grep -q 'string key collision, dropped' "$TMP/clash.err"; then
        pass "literals whose hashes collide keep their rows unless their lengths match too, and the drop is reported"
    else fail "a collision was not reported" "$(cat "$TMP/clash.err")"; fi
else fail "colliding keys were handled wrongly" "$(tail -3 "$TMP/clash.err")"; fi

# The release sources and the package URL are kept in the base and the purl reaches the result.
sed 's|^\(alpha,[^,]*,[^,]*\)$|\1,https://example.org/alpha.tar.gz,pkg:generic/alpha|' "$TMP/kb.csv" > "$TMP/kb-purl.csv"
mkdir -p "$TMP/kb-purl"
python3 "$LIB/binarykb.py" build --kb "$TMP/kb-purl.csv" --bg "$TMP/bg" --release test-purl --out "$TMP/kb-purl/kb.sqlite3" 2>/dev/null
pout="$(FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-release-1.1" "$TMP/kb-purl/kb.sqlite3" 2>/dev/null)"
srcs="$(python3 -c 'import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);print(c.execute("select count(*), sum(url != \"\") from src").fetchone())' "$TMP/kb-purl/kb.sqlite3")"
if [ "$(jq -r '.[] | select(.name == "alpha") | .purl' <<<"$pout")" = "pkg:generic/alpha@1.1" ] \
   && [ "$(jq -r '.[] | select(.name == "alpha") | .properties[] | select(.name == "bomlens:purlSource") | .value' <<<"$pout")" = "binary-kb" ] \
   && [ "$(python3 "$LIB/binarykb.py" info "$TMP/kb-purl/kb.sqlite3" | jq -c .purls)" = '{"alpha":"pkg:generic/alpha"}' ] && [ "$srcs" = "(5, 3)" ]; then
    pass "the base keeps each release's tarball hash and URL, and the purl reaches the result with the version"
else fail "sources or purl are wrong" "$srcs $pout"; fi
# A purl the result could not append a version to is refused, and so is a purl in the URL's place.
bad_ok=true
for bad in 'pkg:generic/alpha@1.0' 'pkg:generic/alpha?arch=x86' 'pkg:generic/alpha#src' 'pkg:generic/alpha/'; do
    sed "s|pkg:generic/alpha\$|$bad|" "$TMP/kb-purl.csv" > "$TMP/kb-badpurl.csv"
    if python3 "$LIB/binarykb.py" build --kb "$TMP/kb-badpurl.csv" --release bad --out "$TMP/kb-bad.sqlite3" 2>"$TMP/bad.err" \
       || ! grep -q "must be a package URL without a version, qualifiers or subpath: $bad" "$TMP/bad.err"; then bad_ok=false; fi
done
sed 's|^\(alpha,[^,]*,[^,]*\),.*$|\1,pkg:generic/alpha|' "$TMP/kb-purl.csv" > "$TMP/kb-purl4.csv"
python3 "$LIB/binarykb.py" build --kb "$TMP/kb-purl4.csv" --release bad --out "$TMP/kb-bad4.sqlite3" 2>"$TMP/bad4.err" && bad_ok=false
grep -q 'the fourth field is the tarball URL; give the purl as the fifth' "$TMP/bad4.err" || bad_ok=false
if $bad_ok; then pass "a purl with a version, qualifiers, a subpath or a trailing slash, or one in the URL's field, is refused with the reason"
else fail "a bad purl was accepted or refused without the reason" "$(cat "$TMP/bad.err" "$TMP/bad4.err")"; fi
# Lines that are wrong in other ways are refused with what is wrong, and a missing tarball is named.
T11="$TMP/src/alpha-1.1.tar.gz"
lines_ok=true
while IFS='|' read -r line want; do
    printf '%s\n' "$line" > "$TMP/kb-line.csv"
    if python3 "$LIB/binarykb.py" build --kb "$TMP/kb-line.csv" --release l --out "$TMP/kb-line.sqlite3" 2>"$TMP/line.err" \
       || ! grep -qF "kb-line.csv:1: $want" "$TMP/line.err" || grep -q Traceback "$TMP/line.err"; then
        lines_ok=false; echo "        [$line] $(cat "$TMP/line.err")"
    fi
done <<EOF2
alpha,1.1,$T11,|the line ends with an empty field
alpha,1.1,$T11,pkg:generic/alpha,|the line ends with an empty field
alpha,1.1,$T11,,|the line ends with an empty field
alpha,1.1,$T11,pkg:generic/a,pkg:generic/alpha|two purls
alpha,1.1|expected component,version,tarball[,url[,purl]]
alpha,1.1,$TMP/none.tar.gz|tarball not found: $TMP/none.tar.gz
alpha,1.1,$TMP/none.tar.gz,https://example.org/a.tgz,pkg:generic/alpha|tarball not found: $TMP/none.tar.gz
EOF2
for line in "alpha,1.1,$T11,FILE://localhost/mirror/alpha-1.1.tar.gz" "alpha,1.1,$T11,Ftp://example.org/a.tgz,pkg:generic/alpha"; do
    printf '%s\n' "$line" > "$TMP/kb-line.csv"
    python3 "$LIB/binarykb.py" build --kb "$TMP/kb-line.csv" --release l --out "$TMP/kb-line.sqlite3" 2>"$TMP/line.err" || { lines_ok=false; echo "        [$line] $(cat "$TMP/line.err")"; }
done
if $lines_ok && [ "$(python3 -c 'import sqlite3,sys;print(sqlite3.connect(sys.argv[1]).execute("select url from src").fetchone()[0])' "$TMP/kb-line.sqlite3")" = "Ftp://example.org/a.tgz" ]; then
    pass "a URL of any scheme in any case is read as the URL; empty trailing fields, two purls, short lines and a missing tarball are refused with the reason"
else fail "a malformed kb.csv line was accepted or refused without the reason"; fi
# A tarball path with a comma reads as it did before the optional fields existed.
mkdir -p "$TMP/com,ma"; cp "$TMP/src/alpha-1.1.tar.gz" "$TMP/com,ma/"
printf 'alpha,1.1,%s\n' "$TMP/com,ma/alpha-1.1.tar.gz" > "$TMP/kb-comma.csv"
printf 'alpha,1.1,%s,https://example.org/a.tar.gz,pkg:generic/alpha\n' "$TMP/com,ma/alpha-1.1.tar.gz" > "$TMP/kb-comma2.csv"
if python3 "$LIB/binarykb.py" build --kb "$TMP/kb-comma.csv" --release c1 --out "$TMP/kb-comma/kb.sqlite3" 2>/dev/null \
   && python3 "$LIB/binarykb.py" build --kb "$TMP/kb-comma2.csv" --release c2 --out "$TMP/kb-comma2/kb.sqlite3" 2>/dev/null \
   && [ "$(python3 "$LIB/binarykb.py" info "$TMP/kb-comma2/kb.sqlite3" | jq -c .purls)" = '{"alpha":"pkg:generic/alpha"}' ]; then
    pass "a tarball path with a comma is read, with and without the URL and purl after it"
else fail "a tarball path with a comma was misread"; fi
# The version in the purl is encoded as container-membership.py encodes it.
if python3 - "$LIB" <<'PY'
import importlib.util, sys
sys.path.insert(0, sys.argv[1])
import binarykb
spec = importlib.util.spec_from_file_location('cm', sys.argv[1] + '/container-membership.py')
cm = importlib.util.module_from_spec(spec); spec.loader.exec_module(cm)
v = '1:2.3+dfsg~1'
want = cm.deb_purl('x', v, ('debian', '12'), '', '').split('@')[1].split('?')[0]
sys.exit(0 if binarykb.purl_version(v) == want == '1%3A2.3%2Bdfsg~1' else 1)
PY
then pass "a version in a base purl is encoded the way container purls encode it"
else fail "the purl version encoding differs from container-membership.py"; fi

# The merge: a base record fills only what the others lack.
# Next to a distribution record with a purl and a CPE, it gives up its purl and its purlSource, so the
# merged component is not offered to the CPE index as a purl BomLens wrote.
echo '[{"bom-ref":"pkg:deb/debian/zlib1g@1.2.11","name":"zlib","version":"1.2.11","type":"library","purl":"pkg:deb/debian/zlib1g@1.2.11","cpe":"cpe:2.3:a:zlib:zlib:1.2.11:*:*:*:*:*:*:*"}]' > "$TMP/m-a2.json"
echo '[{"bom-ref":"binary-kb:zlib@1.2.11","name":"zlib","version":"1.2.11","type":"library","purl":"pkg:generic/zlib@1.2.11","properties":[{"name":"bomlens:identifiedBy","value":"binary-kb"},{"name":"bomlens:purlSource","value":"binary-kb"}]}]' > "$TMP/m-g2.json"
mout="$(jq -n --slurpfile a "$TMP/m-a2.json" --slurpfile b "$TMP/m-e.json" --slurpfile c "$TMP/m-e.json" --slurpfile d "$TMP/m-e.json" \
    --slurpfile e "$TMP/m-e.json" --slurpfile f "$TMP/m-e.json" --slurpfile g "$TMP/m-g2.json" -f "$TMP/merge.jq" 2>&1)"
cand="$(jq -r "$(cat "$LIB/vuln-coverage.jq") .[] | vc_cpe_index_candidate" <<<"$mout" 2>&1)"
if [ "$(jq -r 'length' <<<"$mout")" = "1" ] && [ "$(jq -r '.[0].purl' <<<"$mout")" = "pkg:deb/debian/zlib1g@1.2.11" ] \
   && [ "$(jq -r '.[0]["bom-ref"]' <<<"$mout")" = "pkg:deb/debian/zlib1g@1.2.11" ] \
   && [ "$(jq '[.[0].properties[] | select(.name == "bomlens:purlSource")] | length' <<<"$mout")" = "0" ] && [ "$cand" = "false" ]; then
    pass "next to a distribution record the base record gives up its purl and purlSource, and the CPE index is not asked"
else fail "the base record changed the merged distribution record" "$mout $cand"; fi
# Next to an ELF record with a CPE and no purl it is still not the base: the bom-ref, type and name stay
# the ELF record's, and its purl fills the gap with its purlSource.
echo '[{"bom-ref":"elf:usr/lib/libz.so.1","name":"zlib","version":"1.2.11","type":"application","cpe":"cpe:2.3:a:zlib:zlib:1.2.11:*:*:*:*:*:*:*","properties":[{"name":"bomlens:identifiedBy","value":"elf-presence"}]}]' > "$TMP/m-c3.json"
mout="$(jq -n --slurpfile a "$TMP/m-e.json" --slurpfile b "$TMP/m-e.json" --slurpfile c "$TMP/m-c3.json" --slurpfile d "$TMP/m-e.json" \
    --slurpfile e "$TMP/m-e.json" --slurpfile f "$TMP/m-e.json" --slurpfile g "$TMP/m-g2.json" -f "$TMP/merge.jq" 2>&1)"
if [ "$(jq -c '[.[] | [.["bom-ref"], .type, .purl, .cpe != null, ([.properties[] | select(.name == "bomlens:purlSource") | .value] | join(","))]]' <<<"$mout")" \
     = '[["elf:usr/lib/libz.so.1","application","pkg:generic/zlib@1.2.11",true,"binary-kb"]]' ]; then
    pass "next to an ELF record the base record is not the base, and its purl fills the gap"
else fail "the base record became the base of the merge" "$mout"; fi

# The version masks are looked up by hash and length too: with every hash the same, a literal still gets
# the releases of its own length and not those of another literal that shares its hash.
if python3 - "$LIB" "$TMP" <<'PY' 2>/dev/null
import io, os, sys, tarfile
sys.path.insert(0, sys.argv[1])
import binarykb as b
tmp = sys.argv[2] + '/clashv'; os.makedirs(tmp)
b.string_key = lambda s: b'\0' * 8
def tb(v, lits):
    src = ('\n'.join(f'const char *s{i} = "{s}";' for i, s in enumerate(lits)) + '\n').encode()
    with tarfile.open(f'{tmp}/c-{v}.tar.gz', 'w:gz') as tf:
        ti = tarfile.TarInfo(f'c-{v}/c.c'); ti.size = len(src); tf.addfile(ti, io.BytesIO(src))
A, B = 'literal only in the first release', 'a longer literal only in the second release'
tb('1.0', [A]); tb('2.0', [B])
open(f'{tmp}/kb.csv', 'w').write(f'clash,1.0,{tmp}/c-1.0.tar.gz\nclash,2.0,{tmp}/c-2.0.tar.gz\n')
b.main(['build', '--kb', f'{tmp}/kb.csv', '--release', 'clashv', '--out', f'{tmp}/kb.sqlite3'])
kb = b.KnowledgeBase(f'{tmp}/kb.sqlite3')
c = next(i for i, (n, _) in kb.comps.items() if n == 'clash')
m = kb._masks(c, [A.encode(), B.encode()])
sys.exit(0 if m == {A.encode(): 1, B.encode(): 2} else 1)
PY
then pass "version masks of literals whose hashes collide stay with their own literal"
else fail "colliding hashes mixed the version masks"; fi

# A version filled from the component-versions file reaches the base purl too.
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"alpha","purl":"pkg:generic/alpha","properties":[{"name":"bomlens:identifiedBy","value":"binary-kb"},{"name":"bomlens:purlSource","value":"binary-kb"},{"name":"bomlens:evidenceGrade","value":"presence-only"}]}]}' > "$TMP/cv.json"
printf 'name,version\nalpha,1.1+b\n' > "$TMP/cv.csv"
python3 "$LIB/component-versions.py" --no-template "$TMP/cv.json" "$TMP/cvp" "$TMP/cv.csv" >/dev/null 2>&1
if [ "$(jq -r '.components[0] | "\(.version) \(.purl)"' "$TMP/cv.json")" = "1.1+b pkg:generic/alpha@1.1%2Bb" ]; then
    pass "a version filled from the component-versions file is written into the base purl"
else fail "the base purl kept no version after the fill" "$(cat "$TMP/cv.json")"; fi
printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"alpha","purl":"pkg:generic/alpha@9.9","properties":[{"name":"bomlens:identifiedBy","value":"binary-kb"},{"name":"bomlens:purlSource","value":"binary-kb"}]}]}' > "$TMP/cv2.json"
python3 "$LIB/component-versions.py" --no-template "$TMP/cv2.json" "$TMP/cvp2" "$TMP/cv.csv" >/dev/null 2>&1
if [ "$(jq -r '.components[0] | "\(.version) \(.purl)"' "$TMP/cv2.json")" = "1.1+b pkg:generic/alpha@9.9" ]; then
    pass "a base purl that already has a version is left as it is by the fill"
else fail "the fill rewrote a base purl that had a version" "$(cat "$TMP/cv2.json")"; fi
# A purl stored in a base that the result could not carry is left out with one warning.
cp "$TMP/kb-purl/kb.sqlite3" "$TMP/kb-badstored.sqlite3"
python3 -c 'import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);c.execute("update comp set purl = ? where name = ?", ("pkg:generic/alpha?x=1", "alpha"));c.commit()' "$TMP/kb-badstored.sqlite3"
bout="$(FW_BINKB_NONELF=true python3 "$LIB/identify-binary-kb.py" "$TMP/root-release-1.1" "$TMP/kb-badstored.sqlite3" 2>"$TMP/badstored.err")"
if [ "$(jq -r '.[] | select(.name == "alpha") | .purl // "none"' <<<"$bout")" = "none" ] \
   && [ "$(grep -c 'WARN: the base gives alpha a purl that is not a package URL without a version; left out: pkg:generic/alpha?x=1' "$TMP/badstored.err")" = "1" ]; then
    pass "a malformed purl stored in a base is left out with one warning"
else fail "a malformed stored purl was used or not warned about" "$(cat "$TMP/badstored.err")"; fi
# ---- building from per-release caches ------------------------------------------------------
# One-shot, from caches with one and with four jobs, and in two parts with an interruption: the same
# inputs give the same database.
P="$TMP/parts"; mkdir -p "$P"
cp -R "$TMP/src" "$TMP/bg" "$P/"
sed "s|$TMP/src|$P/src|" "$TMP/kb.csv" >"$P/kb.csv"
kbhash() { python3 "$LIB/binarykb.py" info "$1" | jq -r .content_sha256; }
bkb() { python3 "$LIB/binarykb.py" build --release parts --ref "$TMP/tabs.csv" --ref-bg "$TMP/bg.txt" "$@" 2>>"$P/build.err"; }
bkb --kb "$P/kb.csv" --bg "$P/bg" --out "$P/one/kb.sqlite3"
for j in 1 4; do
    python3 "$LIB/binarykb.py" extract --cache "$P/c$j" --jobs "$j" --kb "$P/kb.csv" --bg "$P/bg" --ref "$TMP/tabs.csv" >"$P/c$j.tsv" 2>>"$P/build.err"
    bkb --cache "$P/c$j" --jobs "$j" --kb "$P/kb.csv" --bg "$P/bg" --out "$P/j$j/kb.sqlite3"
done
want="$(kbhash "$P/one/kb.sqlite3")"
if [ -n "$want" ] && [ "$(kbhash "$P/j1/kb.sqlite3")" = "$want" ] && [ "$(kbhash "$P/j4/kb.sqlite3")" = "$want" ] \
   && cmp -s "$P/one/kb.sqlite3" "$P/j4/kb.sqlite3"; then
    pass "a base built from caches with 1 or 4 jobs is the one-shot base"
else fail "a cached build differs from the one-shot build" "$(tail -3 "$P/build.err")"; fi

# Part 1 stops at a damaged download; the rerun keeps what was read, and its tarballs are then deleted.
head -3 "$P/kb.csv" >"$P/part1.csv"; tail -n +4 "$P/kb.csv" >"$P/part2.csv"
last="$(tail -1 "$P/part1.csv" | cut -d, -f3)"
mv "$last" "$P/held"; head -c 100 "$P/held" >"$last"
if ! python3 "$LIB/binarykb.py" extract --cache "$P/cache" --kb "$P/part1.csv" >/dev/null 2>"$P/cut.err" \
   && grep -q "$(basename "$last")" "$P/cut.err" && [ "$(ls "$P"/cache/v*/* | wc -l | tr -d ' ')" = 2 ]; then
    pass "a damaged tarball stops the extraction and leaves no entry for it"
else fail "a damaged tarball was accepted or lost the finished entries" "$(cat "$P/cut.err"; ls "$P"/cache/v*/*)"; fi
mv "$P/held" "$last"
python3 "$LIB/binarykb.py" extract --cache "$P/cache" --jobs 4 --kb "$P/part2.csv" --bg "$P/bg" --ref "$TMP/tabs.csv" >"$P/part2.tsv" 2>>"$P/build.err"
python3 "$LIB/binarykb.py" extract --cache "$P/cache" --jobs 4 --kb "$P/part1.csv" >"$P/part1.tsv" 2>>"$P/build.err"
python3 - "$P" <<'PY'
import os, sys
p = sys.argv[1]
sha = {path: s for s, path in (l.rstrip('\n').split('\t') for n in ('part1.tsv', 'part2.tsv') for l in open(f'{p}/{n}'))}
with open(f'{p}/cached.csv', 'w') as f:
    for line in open(f'{p}/kb.csv'):
        c, v, path = line.rstrip('\n').split(',')
        f.write(f'{c},{v},{sha[path]}\n')
with open(f'{p}/bg.list', 'w') as f:
    for n in os.listdir(f'{p}/bg'):
        f.write(f'{n},{sha[f"{p}/bg/{n}"]}\n')
PY
ref="$(cut -d, -f2 "$TMP/tabs.csv")"
printf 'tabcomp,%s,%s\n' "$(grep -F "$ref" "$P/part2.tsv" | cut -f1)" "$(basename "$ref")" >"$P/refs.csv"
rm -rf "$P/src" "$P/bg"
python3 "$LIB/binarykb.py" build --release parts --cache "$P/cache" --kb "$P/cached.csv" --bg "$P/bg.list" \
    --ref "$P/refs.csv" --ref-bg "$TMP/bg.txt" --out "$P/two/kb.sqlite3" 2>>"$P/build.err"
if cmp -s "$P/one/kb.sqlite3" "$P/two/kb.sqlite3"; then
    pass "a base built from caches made in two parts, with the sources deleted, is the one-shot base"
else fail "the two-part build differs from the one-shot build" "$(tail -3 "$P/build.err")"; fi
rm "$P"/cache/v*/*.str
if ! python3 "$LIB/binarykb.py" build --release parts --cache "$P/cache" --kb "$P/cached.csv" --out "$P/no.sqlite3" 2>"$P/no.err" \
   && grep -q "no valid cache entry" "$P/no.err"; then
    pass "a build that names a missing cache entry says so"
else fail "a missing cache entry was not reported" "$(cat "$P/no.err")"; fi
# ---- cache entries that do not check out, and what a list expects -----------------------------
E="$TMP/entries"; mkdir -p "$E"
cp -R "$TMP/src" "$TMP/bg" "$E/"
sed "s|$TMP/src|$E/src|" "$TMP/kb.csv" >"$E/kb.csv"
ebuild() { python3 "$LIB/binarykb.py" build --release parts --ref "$TMP/tabs.csv" --ref-bg "$TMP/bg.txt" --bg "$E/bg" --cache "$E/c" "$@" 2>"$E/build.err"; }
ebuild --kb "$E/kb.csv" --out "$E/first.sqlite3"
if cmp -s "$P/one/kb.sqlite3" "$E/first.sqlite3"; then pass "a build into a new cache gives the one-shot file"
else fail "a build into a new cache differs" "$(tail -3 "$E/build.err")"; fi

stamp() { python3 -c 'import os,sys
for d in sys.argv[1:]:
    for f in sorted(os.listdir(d)): s=os.stat(d+"/"+f); print(f, s.st_ino, s.st_mtime_ns)' "$E"/c/v*; }
before="$(stamp)"
ebuild --kb "$E/kb.csv" --out "$E/again.sqlite3"
if [ -n "$before" ] && [ "$(stamp)" = "$before" ] && cmp -s "$P/one/kb.sqlite3" "$E/again.sqlite3"; then
    pass "valid entries are reused, not written again"
else fail "a rebuild rewrote its cache or differs"; fi

sha_of() { python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }
a="$(sha_of "$E/src/alpha-1.0.tar.gz")"; b="$(sha_of "$E/src/alpha-1.1.tar.gz")"
cdir="$E/c/v$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import binarykb; print(binarykb.CACHE_FORMATS["str"])' "$LIB")"
sed "s|,$E/src/alpha-1.0.tar.gz|,sha256:$a|; s|,$E/src/\(.*\)|,sha256:$(printf %064d 0):$E/src/\1|" "$E/kb.csv" >"$E/named.csv"
spoil() {   # spoil copy|header: make the entry of alpha 1.0 wrong
    if [ "$1" = copy ]; then cp "$cdir/$b.str" "$cdir/$a.str"
    else python3 -c 'import sys; p=sys.argv[1]; d=bytearray(open(p,"rb").read()); d[43]^=1; open(p,"wb").write(d)' "$cdir/$a.str"; fi
}
for how in copy header; do
    spoil "$how"
    ebuild --kb "$E/kb.csv" --out "$E/$how.sqlite3"
    if cmp -s "$P/one/kb.sqlite3" "$E/$how.sqlite3"; then pass "a wrong entry ($how) is read again from its source"
    else fail "a wrong entry ($how) changed the base" "$(tail -3 "$E/build.err")"; fi
    spoil "$how"
    printf 'alpha,1.0,sha256:%s\n' "$a" >"$E/only.csv"
    if ! ebuild --kb "$E/only.csv" --out "$E/$how.sqlite3" && grep -q "sha256:$a" "$E/build.err" \
       && cmp -s "$P/one/kb.sqlite3" "$E/$how.sqlite3"; then
        pass "a wrong entry ($how) without its source stops the build, names it and keeps the older base"
    else fail "a wrong entry ($how) without its source was used" "$(tail -3 "$E/build.err")"; fi
    ebuild --kb "$E/kb.csv" --out "$E/$how.sqlite3"
done

printf 'alpha,1.0,sha256:%s:%s\n' "$a" "$E/src/alpha-1.1.tar.gz" >"$E/other.csv"
if ! python3 "$LIB/binarykb.py" extract --cache "$E/none" --kb "$E/other.csv" >/dev/null 2>"$E/other.err" \
   && grep -q "the list says $a" "$E/other.err" && [ -z "$(ls "$E"/none/v*/* 2>/dev/null)" ]; then
    pass "a file that does not have the SHA-256 the list gives is not read"
else fail "a file with another SHA-256 was accepted" "$(cat "$E/other.err")"; fi

while IFS=, read -r c v path; do printf '%s,%s,sha256:%s:%s\n' "$c" "$v" "$(sha_of "$path")" "$path"; done <"$E/kb.csv" >"$E/both.csv"
ebuild --kb "$E/both.csv" --out "$E/both.sqlite3"
rm -rf "$E/src"
ebuild --kb "$E/both.csv" --out "$E/gone.sqlite3"
if cmp -s "$P/one/kb.sqlite3" "$E/both.sqlite3" && cmp -s "$P/one/kb.sqlite3" "$E/gone.sqlite3"; then
    pass "one list with hashes and paths builds the same file before and after its tarballs are deleted"
else fail "the list with hashes and paths differs" "$(tail -3 "$E/build.err")"; fi

# A process killed while it writes an entry leaves no entry.
if python3 - "$LIB" "$TMP/src/alpha-1.0.tar.gz" "$E/killed" <<'PY'
import glob, os, signal, subprocess, sys
lib, tb, cache = sys.argv[1:4]
child = f"""
import os, signal, sys
sys.path.insert(0, {lib!r}); import binarykb as b
real = os.fdopen
def fdopen(fd, mode):
    f = real(fd, mode); write = f.write
    def cut(data):
        write(data[:len(data) // 2]); f.flush(); os.kill(os.getpid(), signal.SIGKILL)
    f.write = cut
    return f
os.fdopen = fdopen
b.main(['extract', '--cache', {cache!r}, '--kb', sys.argv[1]])
"""
os.makedirs(cache)
open(f'{cache}.csv', 'w').write(f'alpha,1.0,{tb}\n')
r = subprocess.run([sys.executable, '-c', child, f'{cache}.csv'], capture_output=True)
ok = r.returncode == -signal.SIGKILL and not glob.glob(f'{cache}/v*/*.str') and len(glob.glob(f'{cache}/v*/*.tmp')) == 1
r = subprocess.run([sys.executable, f'{lib}/binarykb.py', 'extract', '--cache', cache, '--kb', f'{cache}.csv'], capture_output=True)
sys.exit(0 if ok and r.returncode == 0 and len(glob.glob(f'{cache}/v*/*.str')) == 1 else 1)
PY
then pass "a process killed during a write leaves no entry, and the rerun writes it"
else fail "a killed write left an entry or stopped the rerun"; fi

# Several hash ranges: the same file, and no range above the limit.
if python3 - "$LIB" "$E" "$TMP" <<'PY' 2>/dev/null
import sys
sys.path.insert(0, sys.argv[1]); import binarykb as b
e, tmp = sys.argv[2:4]
b.RECORDS_PER_RANGE = 20
sizes, real = [], b.read_range
def seen(groups, ends, first, last):
    sizes.append((sum(ends[s][last - 1] - (ends[s][first - 1] if first else 0) for _, _, entries in groups for s in entries), last - first))
    return real(groups, ends, first, last)
b.read_range = seen
b.main(['build', '--release', 'parts', '--ref', f'{tmp}/tabs.csv', '--ref-bg', f'{tmp}/bg.txt', '--bg', f'{e}/bg',
        '--cache', f'{e}/c', '--kb', f'{e}/both.csv', '--out', f'{e}/ranges.sqlite3'])
sys.exit(0 if len(sizes) > 5 and all(n <= 20 or width == 1 for n, width in sizes)
         and b.record_ranges([30, 5, 5, 30]) == [(0, 1), (1, 3), (3, 4)] else 1)
PY
then
    if cmp -s "$P/one/kb.sqlite3" "$E/ranges.sqlite3"; then pass "a build in many hash ranges gives the one-shot file"
    else fail "a build in many hash ranges differs"; fi
else fail "the hash ranges do not keep to their limit"; fi

# Releases whose versions sort alike, and --bg sources given in either order.
mkdir -p "$E/bg2"; cp "$TMP/src/beta-2.0.tar.gz" "$E/bg2/delta-1.0.tar.gz"
printf 'alpha,1.0,%s\nalpha,1.00,%s\n' "$TMP/src/alpha-1.0.tar.gz" "$TMP/src/alpha-1.1.tar.gz" >"$E/tie.csv"
sed '1!G;h;$!d' "$E/tie.csv" >"$E/eit.csv"
python3 "$LIB/binarykb.py" build --release t --kb "$E/tie.csv" --bg "$E/bg" --bg "$E/bg2" --out "$E/tie1.sqlite3" 2>/dev/null
python3 "$LIB/binarykb.py" build --release t --kb "$E/eit.csv" --bg "$E/bg2" --bg "$E/bg" --out "$E/tie2.sqlite3" 2>/dev/null
if [ -f "$E/tie1.sqlite3" ] && cmp -s "$E/tie1.sqlite3" "$E/tie2.sqlite3"; then
    pass "the order of rows that sort alike and of --bg sources does not change the file"
else fail "the input order changed the base"; fi

# Reference names keep no directories, and a tarball past the bounds is refused.
if python3 - "$LIB" "$TMP" <<'PY'
import sys
sys.path.insert(0, sys.argv[1]); import binarykb as b
tmp = sys.argv[2]
open(f'{tmp}/r.csv', 'w').write('c,sha256:' + '0' * 64 + ',/a/b\\prog\n')
ok = b.read_refs(f'{tmp}/r.csv')[0][2] == 'prog'
for name, value in (('MAX_MEMBERS', 0), ('MAX_MEMBER_BYTES', 10), ('MAX_UNPACKED_BYTES', 10)):
    kept = getattr(b, name); setattr(b, name, value)
    try:
        b.source_strings(f'{tmp}/src/alpha-1.0.tar.gz'); ok = False
    except ValueError:
        pass
    setattr(b, name, kept)
sys.exit(0 if ok else 1)
PY
then pass "a reference name loses its directories and a tarball past a bound is refused"
else fail "a directory stayed in a reference name or a bound was not applied"; fi
# An --out path holding the characters a SQLite URI gives a meaning to.
odd="$E/test#1?x%41/kb.sqlite3"
if python3 "$LIB/binarykb.py" build --release parts --kb "$TMP/kb.csv" --out "$odd" 2>"$E/odd.err" \
   && [ "$(python3 "$LIB/binarykb.py" info "$odd" | jq -r .release)" = "parts" ]; then
    pass "a base is built and read at a path holding # ? and %"
else fail "a path holding # ? or % broke the build" "$(tail -3 "$E/odd.err")"; fi

# A source replaced after its hash was taken does not end up under that hash.
if python3 - "$LIB" "$TMP" "$E/swap" <<'PY'
import os, shutil, sys
sys.path.insert(0, sys.argv[1]); import binarykb as b
tmp, work = sys.argv[2:4]
os.makedirs(work + '/c/v%d' % b.CACHE_FORMATS['str'])
src = work + '/a.tar.gz'
shutil.copy(tmp + '/src/alpha-1.0.tar.gz', src)
want = b.pack_release(src)[1]
real = b.file_sha256
def then_replace(f):
    sha = real(f)
    shutil.copy(tmp + '/src/alpha-1.1.tar.gz', work + '/b')
    os.replace(work + '/b', src)
    return sha
b.file_sha256 = then_replace
sha = b.extract_one((work + '/c', 'str', src))[0]
sys.exit(0 if b.read_entry(work + '/c', sha, 'str')[b.BODY_AT['str']:] == want else 1)
PY
then pass "a source replaced between hashing and reading is not cached under the old hash"
else fail "the replaced source was cached under the old hash"; fi

# A source file that is another component's file one or more folders deeper, or under a folder named after
# it, is a copy: its strings count for that component. A copy of a background package and a vendor folder
# are left out too. Files at the same path in two components (a fork) stay shared, two components with many
# such files keep all they share, and a subfolder with its own license and build files stays the release's own.
CP="$TMP/copies"; mkdir -p "$CP"
if python3 - "$LIB" "$CP" <<'PY' 2>"$CP/test.err"
import io, json, os, subprocess, sys, tarfile
lib, d = sys.argv[1:3]
sys.path.insert(0, lib); import binarykb as b
def lits(prefix, n=40): return [f'{prefix} literal {i} of the copy rule test' for i in range(n)]
def c_file(strings): return ('\n'.join(f'const char *s{i} = "{x}";' for i, x in enumerate(strings)) + '\n').encode()
def tarball(name, files, where=d):
    os.makedirs(where, exist_ok=True)
    with tarfile.open(f'{where}/{name}.tar.gz', 'w:gz') as tf:
        for path, data in files.items():
            data = data if isinstance(data, bytes) else c_file(data)
            ti = tarfile.TarInfo(f'{name}/{path}'); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
    return f'{where}/{name}.tar.gz'
LIBZ, LIBX, APP, OTHER, TOOL, FORK, TREE = (lits(x) for x in ('libz', 'libz extra', 'app own', 'other project', 'app tool', 'fork', 'tree project'))
NEAR = LIBZ[:5]
FBTOOL = lits('fork tool')
TREE10 = {f'{("core", "net")[i % 2]}/fork{i}.c': FORK[4 * i:4 * i + 4] for i in range(10)}   # a source tree two forks share
rows = [('libz', '1.0', tarball('libz-1.0', {'LICENSE': b'libz terms', 'inflate.c': LIBZ, 'src/x.c': LIBX})),
        ('app', '1.0', tarball('app-1.0', {'LICENSE': b'app terms', 'app.c': APP + NEAR})),
        ('app', '2.0', tarball('app-2.0', {
            'LICENSE': b'app terms', 'app.c': APP, 'zlib/inflate.c': LIBZ, 'modules/libz/x.c': LIBX,
            'deps/other/o.c': OTHER,
            'tools/LICENSE': b'tool terms', 'tools/configure': b'#!/bin/sh', 'tools/t.c': TOOL,
            'src/sd-copy/src/basic/u.c': TREE})),
        ('fa', '1.0', tarball('fa-1.0', {**TREE10, 'apps/fb/tool.c': FBTOOL, 'fa.c': lits('fa')})),
        ('fb', '1.0', tarball('fb-1.0', {**TREE10, 'apps/tool.c': FBTOOL, 'fb.c': lits('fb')}))]
with open(f'{d}/kb.csv', 'w') as f:
    f.writelines(f'{c},{v},{p}\n' for c, v, p in rows)
os.makedirs(f'{d}/bg')
os.replace(tarball('sd-1.0', {'src/basic/u.c': TREE}), f'{d}/bg/sd-1.0.tar.gz')
def build(name, csv, *extra):
    r = subprocess.run([sys.executable, f'{lib}/binarykb.py', 'build', '--kb', csv, '--bg', f'{d}/bg', '--release', 'copies',
                        '--out', f'{d}/{name}/kb.sqlite3', *extra], capture_output=True, text=True)
    if r.returncode:
        sys.exit(r.stderr)
    return b.KnowledgeBase(f'{d}/{name}/kb.sqlite3')
kb = build('kb1', f'{d}/kb.csv', '--jobs', '1')
kb3 = build('kb3', f'{d}/kb.csv', '--jobs', '3', '--cache', f'{d}/cache')
name = lambda s: sorted(kb.comps[c][0] for c in kb.owners_of([s.encode()]).get(s.encode(), ()))
# an entry of the format before, which has no files, is still read and taken as all its own
legacy = b.split_input(open(f'{d}/kb.csv').read().splitlines()[2].split(',')[2])[1]
sha = b.file_sha256(open(legacy, 'rb'))
os.remove(b.cache_path(f'{d}/cache', sha, 'str'))
strings = b.source_strings(legacy)
recs = sorted(map(b.string_record, strings))
counts = [0] * b.PARTS
for r in recs:
    counts[r[0]] += 1
import itertools, struct
b.write_entry(f'{d}/cache', sha, 'str2', (struct.pack(f'<{b.PARTS}I', *itertools.accumulate(counts)), b''.join(recs)))
open(f'{d}/old.csv', 'w').write(open(f'{d}/kb.csv').read().replace(legacy, 'sha256:' + sha))
old = build('old', f'{d}/old.csv', '--cache', f'{d}/cache')
oname = lambda s: sorted(old.comps[c][0] for c in old.owners_of([s.encode()]).get(s.encode(), ()))
COPIES = str(kb.con.execute("SELECT id FROM comp WHERE name = 'bg:copies'").fetchone()[0])
checks = {
    'a copied file belongs to its component': name(LIBZ[10]) == ['libz'],
    'a file under a folder named after the component is a copy': name(LIBX[10]) == ['libz'],
    'a string the carrier has in its own file stays shared': name(NEAR[0]) == ['app', 'libz'],
    'the carrier keeps its own strings': name(APP[0]) == ['app'],
    'a vendor folder is left out, its strings no other project has go to a background owner': name(OTHER[0]) == ['bg:copies'],
    'a subfolder with its own license and build files stays': name(TOOL[0]) == ['app'],
    'a copy of a background package is left out': name(TREE[0]) == ['bg:sd'],
    'files at the same path stay shared': name(FORK[0]) == ['fa', 'fb'],
    'a fork keeps a file it moved under a folder named after the other': name(FBTOOL[0]) == ['fa', 'fb'],
    'a file of the library reports the library only': sorted(kb.detected(kb.identify({x.encode() for x in LIBZ}), {})) == ['libz'],
    'jobs and the cache do not change the base': b.content_hash(kb.con) == b.content_hash(kb3.con),
    'bg:copies owns strings and never shares one': (lambda own: bool(own) and all(o == [COPIES] for o in own))(
        [r[0].split(',') for r in kb.con.execute('SELECT owners FROM str') if COPIES in r[0].split(',')]),
    'every literal of the sources keeps an owner': all(name(x.decode()) for _, _, t in rows for x in b.source_strings(t)),
    'an entry without files is read as all its own': oname(LIBZ[10]) == ['app', 'libz'] and oname(OTHER[0]) == ['app'],
    'the top folder name does not change the entry': b.pack_release(tarball('libz-1.0', {'inflate.c': LIBZ, 'src/x.c': LIBX}, f'{d}/mirror'))
        == b.pack_release(tarball('libz-v1.0-mirror', {'inflate.c': LIBZ, 'src/x.c': LIBX}, f'{d}/mirror')),
}
print(json.dumps(checks), file=sys.stderr)
sys.exit(0 if all(checks.values()) else 1)
PY
then pass "copied files and folders count for their own project, files at the same path stay shared"
else fail "the copy rules did not give copied strings to their project" "$(tail -2 "$CP/test.err")"; fi

# The copy rules decide each release on its own and keep what is a release's own; entries are read with every
# count and path checked; build reads exactly the entry extract checked.
CF="$TMP/copy-cases"; mkdir -p "$CF"
python3 - "$LIB" "$CF" >"$CF/results.tsv" 2>"$CF/test.err" <<'PY'
import collections, hashlib, io, itertools, os, struct, subprocess, sys, tarfile, time, tracemalloc
lib, d = sys.argv[1:3]
sys.path.insert(0, lib); import binarykb as b

def lits(prefix, n=3): return [f'{prefix} literal {i} of the copy check' for i in range(n)]
def c_file(strings): return ('\n'.join(f'const char *s{i} = "{x}";' for i, x in enumerate(strings)) + '\n').encode()
def tarball(where, name, files, top=None):
    os.makedirs(where, exist_ok=True)
    top = name if top is None else top
    with tarfile.open(f'{where}/{name}.tar.gz', 'w:gz') as tf:
        for path, data in files.items():
            data = data if isinstance(data, bytes) else c_file(data)
            ti = tarfile.TarInfo(f'{top}/{path}' if top else path); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
    return f'{where}/{name}.tar.gz'
def build(case, rows, bg=None, extra=()):
    w = f'{d}/{case}'
    os.makedirs(w, exist_ok=True)
    with open(f'{w}/kb.csv', 'w') as f:
        f.writelines(f'{c},{v},{p}\n' for c, v, p in rows)
    args = [sys.executable, f'{lib}/binarykb.py', 'build', '--kb', f'{w}/kb.csv', '--release', case, '--out', f'{w}/kb.sqlite3', *extra]
    if bg:
        args += ['--bg', bg]
    r = subprocess.run(args, capture_output=True, text=True)
    return r, (b.KnowledgeBase(f'{w}/kb.sqlite3') if r.returncode == 0 else None)
def owners(kb, s):
    return sorted(kb.comps[c][0] for c in kb.owners_of([s.encode()]).get(s.encode(), ()))
def versions(kb, comp, s):
    cid = next(i for i, (n, _) in kb.comps.items() if n == comp)
    m = kb._masks(cid, [s.encode()]).get(s.encode(), 0)
    return [v for i, v in enumerate(kb.versions[cid]) if m >> i & 1]
checks = {}
def check(name):
    def run(f):
        try:
            checks[name] = bool(f())
        except Exception as why:
            checks[name] = f'{type(why).__name__}: {why}'
    return run

S, U = lits('shared'), lits('own')
TOPS = ('core', 'net', 'util')

@check('a damaged current entry next to an older one stops the build cleanly')
def _():
    out = []
    for case, damage in (('damaged-digest', 'digest'), ('damaged-short', 'short')):
        cache = f'{d}/{case}/cache'
        sha = 'ab' * 32
        for f in set(b.CACHE_FORMATS.values()):
            os.makedirs(f'{cache}/v{f}', exist_ok=True)
        recs = sorted(map(b.string_record, {x.encode() for x in S}))
        counts = [0] * b.PARTS
        for r in recs:
            counts[r[0]] += 1
        b.write_entry(cache, sha, 'str2', (struct.pack(f'<{b.PARTS}I', *itertools.accumulate(counts)), b''.join(recs)))
        b.write_entry(cache, sha, 'str', b.pack_strings(set()))
        p = b.cache_path(cache, sha, 'str')
        data = bytearray(open(p, 'rb').read())
        if damage == 'digest':
            at = b.BODY_AT['str'] - 32
            data[at:at + 3] = b'bad'
        else:
            data = b'broken'
        open(p, 'wb').write(data)
        r, kb = build(case, [('one', '1.0', 'sha256:' + sha)], extra=('--cache', cache))
        out.append(r.returncode != 0 and 'Traceback' not in r.stderr and 'sha256:' + sha in r.stderr
                   and not os.path.exists(f'{d}/{case}/kb.sqlite3'))
    return all(out)

@check('releases of two components read from one tarball are filtered each on its own')
def _():
    w = f'{d}/shared-tar/src'
    h = tarball(w, 'h', {'z/f.c': S})
    r, kb = build('shared-tar', [('a', '1', h), ('z', '1', h), ('z', '2', tarball(w, 'z-2', {'f.c': S}))])
    return owners(kb, S[0]) == ['z'] and versions(kb, 'z', S[0]) == ['1', '2']

@check('two files that each look like the copy of the other both stay')
def _():
    w = f'{d}/mutual/src'
    r, kb = build('mutual', [('a', '1', tarball(w, 'a-1', {'z/f.c': S, 'a.c': lits('a only')})),
                             ('z', '1', tarball(w, 'z-1', {'a/f.c': S, 'z.c': lits('z only')}))])
    return owners(kb, S[0]) == ['a', 'z']

@check('a copy that shares a few strings keeps the strings of its own')
def _():
    w = f'{d}/partial/src'
    tarball(f'{d}/partial/bg', 'pk-1.0', {'main.c': S})
    r, kb = build('partial', [('a', '1', tarball(w, 'a-1', {'src/main.c': S + U, 'other/lib/f.c': lits('lib share') + lits('lib own')})),
                              ('lib', '1', tarball(w, 'lib-1', {'src/f.c': lits('lib share')}))], bg=f'{d}/partial/bg')
    return (owners(kb, S[0]) == ['bg:pk'] and owners(kb, U[0]) == ['a']
            and owners(kb, lits('lib share')[0]) == ['lib'] and owners(kb, lits('lib own')[0]) == ['a'])

@check('the top folder is taken off only when every file is under it')
def _():
    w = f'{d}/top'
    files = lambda t: (lambda h, body: b.entry_files(b.CACHE_MAGIC['str'] + bytes(32) + h + bytes(32) + body))(*b.pack_release(t))[0]
    one = files(tarball(w, 'readme', {'README': b'text', 'deps/a.c': S}, top=''))
    dot = b.pack_release(tarball(w, 'dot', {'./pkg/src/a.c': S, './pkg/lib/b.c': U}, top=''))
    plain = b.pack_release(tarball(w, 'plain', {'pkg/src/a.c': S, 'pkg/lib/b.c': U}, top=''))
    other = b.pack_release(tarball(w, 'other', {'src/a.c': S, 'lib/b.c': U}, top='pkg-1.0'))
    return [p for p, _ in one] == [b'deps/a.c'] and dot == plain == other

@check('an entry of the format before the top folder fix is read again from its source')
def _():
    w = f'{d}/stale'
    src = tarball(w, 'a-1', {'a.c': U})
    sha = b.file_sha256(open(src, 'rb'))
    os.makedirs(f'{w}/cache/v3', exist_ok=True)
    head, body = b.pack_strings({x.encode() for x in S}, [(b'a.c', {x.encode() for x in S})])
    head = b'BLKBSTR3' + bytes.fromhex(sha) + head
    open(f'{w}/cache/v3/{sha}.str', 'wb').write(head + hashlib.sha256(head + body).digest() + body)
    r, kb = build('stale', [('a', '1', src)], extra=('--cache', f'{w}/cache'))
    return owners(kb, U[0]) == ['a'] and owners(kb, S[0]) == []

def entry(cache, body_tail, n_rec=3):
    recs = sorted(map(b.string_record, {x.encode() for x in S[:n_rec]}))
    counts = [0] * b.PARTS
    for r in recs:
        counts[r[0]] += 1
    sha = hashlib.sha256(body_tail).hexdigest()
    b.write_entry(cache, sha, 'str', (struct.pack(f'<{b.PARTS}I', *itertools.accumulate(counts)), b''.join(recs) + body_tail))
    t = time.monotonic()
    got = b.read_entry(cache, sha, 'str')
    return got, time.monotonic() - t
def one_file(path, steps, markers=b'\0\0\0\0'):
    return struct.pack('<I', 1) + struct.pack('<HI', len(path), 3 if steps is None else len(steps)) + path + (
        b'\0\0\0' if steps is None else b''.join(steps)) + markers

@check('an entry with a long, padded or out-of-range position is refused')
def _():
    cache = f'{d}/decode'
    for f in set(b.CACHE_FORMATS.values()):
        os.makedirs(f'{cache}/v{f}', exist_ok=True)
    good, _ = entry(cache, one_file(b'a.c', [b'\0', b'\0', b'\0']))
    padded, t1 = entry(cache, one_file(b'a.c', [b'\x80' * 10000 + b'\0', b'\0', b'\0']))
    padded2, t2 = entry(cache, one_file(b'a.c', [b'\xff' * 40000 + b'\0', b'\0', b'\0']))
    two, _ = entry(cache, one_file(b'a.c', [b'\x80\0', b'\0', b'\0']))
    six, _ = entry(cache, one_file(b'a.c', [b'\x80\x80\x80\x80\x80\x01', b'\0', b'\0']))
    big, _ = entry(cache, struct.pack('<I', 1) + struct.pack('<HI', 3, 0xffffffff) + b'a.c' + b'\0' * 3 + b'\0\0\0\0')
    many, _ = entry(cache, struct.pack('<I', 0xffffffff) + b'\0\0\0\0')
    none, _ = entry(cache, struct.pack('<I', 0) + b'\0\0\0\0')
    return good is not None and padded is None and padded2 is None and t1 + t2 < 0.05 and two is None \
        and six is None and big is None and many is None and none is None

@check('an entry with an absolute path or one that goes up is refused, and a long path is reported')
def _():
    cache = f'{d}/paths'
    for f in set(b.CACHE_FORMATS.values()):
        os.makedirs(f'{cache}/v{f}', exist_ok=True)
    ok = all(entry(cache, one_file(p, None))[0] is None for p in (b'../a.c', b'/a.c', b'x/../../a.c', b'x//a.c'))
    ok = ok and entry(cache, one_file(b'\xffa.c', None))[0] is not None
    for bad in ('../a.c', '/a.c', 'x/../../a.c'):
        try:
            b.source_files(tarball(f'{d}/paths', 'up', {bad: S}, top=''))
            ok = False
        except ValueError:
            pass
    try:
        b.pack_strings({b'x' * 8}, [(b'a' * 65536, {b'x' * 8})])
        return False
    except ValueError as why:
        return ok and 'path' in str(why)

@check('a folder with one copy among files of its own stays')
def _():
    w = f'{d}/folder/src'
    r, kb = build('folder', [('app', '1', tarball(w, 'app-1', {'tools/f.c': S, 'tools/own.c': U, 'tools/extra.c': ['the one string of extra.c'], 'app.c': lits('app')})),
                             ('other', '1', tarball(w, 'other-1', {'f.c': S, 'o.c': lits('other')}))])
    return owners(kb, S[0]) == ['other'] and owners(kb, U[0]) == ['app'] and owners(kb, 'the one string of extra.c') == ['app']

@check('a copied folder with many small headers is left out whole, its strings no one keeps go to a background owner')
def _():
    w = f'{d}/headers/src'
    LIB = lits('library code', 10)
    heads = {f'extlib/h{i}.h': [f'header {i} string of the copied library'] for i in range(8)}
    r, kb = build('headers', [('app', '1', tarball(w, 'app-1', {'extlib/a.c': LIB, **heads, 'app.c': lits('app')})),
                              ('other', '1', tarball(w, 'other-1', {'a.c': LIB}))])
    return owners(kb, LIB[0]) == ['other'] and owners(kb, 'header 3 string of the copied library') == ['bg:copies'] and owners(kb, lits('app')[0]) == ['app']

@check('a folder left out as a copy of a background package gives the strings no one keeps to bg:copies only')
def _():
    w = f'{d}/folder-original'
    SD = {f'src/basic/f{i}.c': lits(f'systemd file {i}', 6) for i in range(4)}
    SHARED = lits('log helper that nm and systemd both spell', 4)
    tarball(f'{w}/bg', 'systemd-1.0', {**SD, 'src/shared/log-util.c': SHARED})
    ADAPT, LIBC = lits('adapter of the copied folder', 4), lits('libc call in the copied folder', 4)
    nm = {f'src/libsd-core/{p}': x for p, x in SD.items()}
    nm.update({'src/libsd-core/adapt.c': ADAPT, 'src/libsd-core/glue.c': LIBC, 'src/main.c': lits('nm'), 'src/log.c': SHARED})
    tars = [tarball(f'{w}/src', 'nm-1', nm), tarball(f'{w}/src', 'libc-1', {'call.c': LIBC})]
    r, kb = build('folder-original', [('nm', '1', tars[0]), ('libc', '1', tars[1])], bg=f'{w}/bg',
                  extra=('--rule-score', '1', '--rule-unique', '1'))
    # a background package other than bg:copies owns only strings of its own sources
    systemd = set(b.source_strings(f'{w}/bg/systemd-1.0.tar.gz'))
    alien = [x for t in tars for x in b.source_strings(t) if 'bg:systemd' in owners(kb, x.decode()) and x not in systemd]
    # a string no one keeps changes no score: bg:copies has no shared string, so it takes none from nm
    seen = {x.encode() for x in [lits('nm')[0], *LIBC, *SHARED]}
    with_lost, without = kb.identify(seen | {x.encode() for x in ADAPT}), kb.identify(seen)
    return (owners(kb, SD['src/basic/f2.c'][0]) == ['bg:systemd'] and owners(kb, ADAPT[0]) == ['bg:copies']
            and owners(kb, SHARED[0]) == ['bg:systemd', 'nm'] and owners(kb, LIBC[0]) == ['libc']
            and owners(kb, lits('nm')[0]) == ['nm'] and not alien
            and with_lost['nm'] == without['nm'] and kb.detected(with_lost, {}) == kb.detected(without, {}) == {'libc', 'nm'})

@check('two forks are one source tree whatever the order of their names')
def _():
    out = []
    for small, case in (('aa', 'fork-1'), ('zz', 'fork-2')):
        w = f'{d}/{case}/src'
        tree = lambda grow: {f'{TOPS[i % 3]}/{i}.c': lits(f'core {i}') + (lits(f'core {i} more', 4) if grow else []) for i in range(10)}
        T = lits('moved tool')
        r, kb = build(case, [('aa', '1', tarball(w, 'aa-1', {**tree(small != 'aa'), 'zz/tool.c': T})),
                             ('zz', '1', tarball(w, 'zz-1', {**tree(small != 'zz'), 'tool.c': T}))])
        out.append(owners(kb, T[0]) == ['aa', 'zz'])
    return all(out)

@check('a small fork is one source tree, two projects that copied one third project are not')
def _():
    w = f'{d}/small-fork/src'
    T = lits('moved tool')
    tree = {f'{TOPS[i % 3]}/{i}.c': lits(f'small {i}') for i in range(9)}
    r, kb = build('small-fork', [('aa', '1', tarball(w, 'aa-1', {**tree, 'zz/tool.c': T})), ('zz', '1', tarball(w, 'zz-1', {**tree, 'tool.c': T}))])
    small = owners(kb, T[0]) == ['aa', 'zz']
    w = f'{d}/third/src'
    third = {f'shared/{i}.c': lits(f'third {i}') for i in range(10)}
    r, kb = build('third', [('aa', '1', tarball(w, 'aa-1', {**third, 'zz/tool.c': T, 'aa.c': lits('aa')})),
                            ('zz', '1', tarball(w, 'zz-1', {**third, 'tool.c': T, 'zz.c': lits('zz')}))])
    return small and owners(kb, T[0]) == ['zz'] and owners(kb, lits('third 4')[0]) == ['aa', 'zz']

@check('two files of one name in folders that say nothing about the way both stay')
def _():
    w = f'{d}/no-way/src'
    r, kb = build('no-way', [('a', '1', tarball(w, 'a-1', {'code/f.c': S})), ('b', '1', tarball(w, 'b-1', {'src/f.c': S}))])
    return owners(kb, S[0]) == ['a', 'b']

@check('a file that matches more releases than the posting cap is still a copy')
def _():
    w = f'{d}/cap/src'
    K = lits('capped')
    rows = [('big', str(v), tarball(w, f'big-{v}', {'f.c': K, 'v.c': lits(f'big {v}')})) for v in range(b.POSTING_CAP + 1)]
    rows.append(('app', '1', tarball(w, 'app-1', {'big/f.c': K, 'app.c': lits('app')})))
    r, kb = build('cap', rows)
    return owners(kb, K[0]) == ['big'] and owners(kb, lits('app')[0]) == ['app']

@check('same-path matches across many releases do not pile up in memory')
def _():
    w = f'{d}/mem'
    os.makedirs(f'{w}/c', exist_ok=True)
    rows = []
    for c in ('a', 'z'):
        for v in range(128):
            rows.append((c, str(v), tarball(f'{w}/src', f'{c}-{v}', {f'{n}/f{n}.c': lits(f'file {n}') for n in 'wxyz'} | {f'{c}.c': lits(c + str(v))})))
    with open(f'{w}/kb.csv', 'w') as f:
        f.writelines(f'{c},{v},{p}\n' for c, v, p in rows)
    done = b.prepare(f'{w}/c', [('str', p) for _, _, p in rows], 1)
    names = {1: 'a', 2: 'z'}
    groups = [(cid, True, [done['str', p][0] for c, _, p in rows if c == n]) for cid, n in names.items()]
    where = {sha: b.cache_path(f'{w}/c', sha, 'str') for _, _, shas in groups for sha in shas}
    work = f'{w}/work'; os.makedirs(work, exist_ok=True)
    tracemalloc.start()
    real = b.match_bucket
    peak = []
    def watched(*a, **k):
        tracemalloc.reset_peak()
        got = real(*a, **k)
        peak.append(tracemalloc.get_traced_memory())
        return got
    b.match_bucket = watched
    try:
        b.find_copies(where, groups, work, names)
    finally:
        b.match_bucket = real
        tracemalloc.stop()
    return max(x for pair in peak for x in pair) < 4 << 20

@check('a release keeps a string it has in its own file next to the copy')
def _():
    w = f'{d}/near/src'
    L, A, NEAR = lits('libz', 8), lits('app'), lits('libz', 8)[:2]
    r, kb = build('near', [('libz', '1', tarball(w, 'libz-1', {'inflate.c': L})),
                           ('app', '1', tarball(w, 'app-1', {'app.c': A})),
                           ('app', '2', tarball(w, 'app-2', {'app.c': A + NEAR, 'zlib/inflate.c': L}))])
    return versions(kb, 'app', NEAR[0]) == ['2'] and versions(kb, 'app', L[5]) == [] and owners(kb, L[5]) == ['libz']

@check('copies that go one way in one release and the other way in another are both copies')
def _():
    w = f'{d}/two-ways/src'
    X, Y = lits('z more', 4), lits('a more', 4)
    r, kb = build('two-ways', [('a', '1', tarball(w, 'a-1', {'z/f.c': S})), ('z', '1', tarball(w, 'z-1', {'a/f.c': S + X})),
                               ('a', '2', tarball(w, 'a-2', {'z/f.c': U + Y})), ('z', '2', tarball(w, 'z-2', {'a/f.c': U}))])
    return owners(kb, S[0]) == ['z'] and owners(kb, X[0]) == ['z'] and owners(kb, U[0]) == ['a'] and owners(kb, Y[0]) == ['a']

@check('a file named after a component that joins several of its files is a copy, and its own string stays')
def _():
    w = f'{d}/joined/src'
    INF, UT, OWN = lits('inflate', 6), lits('zutil', 3), ['the one string of the joined file']
    r, kb = build('joined', [('libz', '1', tarball(w, 'libz-1', {'inflate.c': INF, 'zutil.c': UT, 'libz.h': ['the version of libz']})),
                             ('app', '1', tarball(w, 'app-1', {'lib/libz.c': INF + UT + OWN, 'lib/own.c': U, 'app.c': lits('app')}))])
    return (owners(kb, INF[0]) == ['libz'] and owners(kb, UT[2]) == ['libz'] and owners(kb, OWN[0]) == ['app']
            and owners(kb, U[0]) == ['app'])

@check('a file with another name under a folder named after a component is a copy, and the folder is not left out')
def _():
    w = f'{d}/renamed/src'
    INF = lits('inflate', 6)
    r, kb = build('renamed', [('libz', '1', tarball(w, 'libz-1', {'inflate.c': INF})),
                              ('app', '1', tarball(w, 'app-1', {'ext/libz/inflate_all.c': INF, 'ext/libz/glue.c': ['the one string of glue.c'],
                                                                'app.c': lits('app')}))])
    return owners(kb, INF[0]) == ['libz'] and owners(kb, 'the one string of glue.c') == ['app'] and owners(kb, lits('app')[0]) == ['app']

@check('code of its own named after a component stays when it shares less than NAMED_SHARE')
def _():
    w = f'{d}/wrapper/src'
    API, OWN = lits('libz api', 6), lits('wrapper own', 2)
    r, kb = build('wrapper', [('libz', '1', tarball(w, 'libz-1', {'inflate.c': API})),
                              ('app', '1', tarball(w, 'app-1', {'io/libz.c': API + OWN, 'app.c': lits('app')}))])
    return owners(kb, API[0]) == ['app', 'libz'] and owners(kb, OWN[0]) == ['app']

@check('a file named after a component of the same source tree stays')
def _():
    w = f'{d}/named-fork/src'
    tree = {f'{TOPS[i % 3]}/{i}.c': lits(f'core {i}') for i in range(10)}
    T = lits('fork tool')
    r, kb = build('named-fork', [('aa', '1', tarball(w, 'aa-1', {**tree, 'tools/zz.c': T})), ('zz', '1', tarball(w, 'zz-1', {**tree, 'zz_main.c': T}))])
    return owners(kb, T[0]) == ['aa', 'zz']

@check('two components whose paths name each other keep what they share')
def _():
    w = f'{d}/named-mutual/src'
    r, kb = build('named-mutual', [('a', '1', tarball(w, 'a-1', {'z.c': S, 'a.c': lits('a only')})),
                                   ('z', '1', tarball(w, 'z-1', {'a/g.c': S, 'z.c': lits('z only')}))])
    return owners(kb, S[0]) == ['a', 'z']

@check('a file named after a component keeps the strings that component gives up by the file name rule')
def _():
    w = f'{d}/named-given/src'
    P = lits('json parse')
    r, kb = build('named-given', [('app', '1', tarball(w, 'app-1', {'json.c': S, 'third/json_all.c': P, 'app.c': lits('app')})),
                                  ('json', '1', tarball(w, 'json-1', {'sub/json.c': S, 'parse.c': P}))])
    return owners(kb, S[0]) == ['app'] and owners(kb, P[0]) == ['json'] and owners(kb, lits('app')[0]) == ['app']

@check('a file named after a component keeps the strings that component gives up, whichever has the lower number')
def _():
    w = f'{d}/named-given-2/src'
    r, kb = build('named-given-2', [('zz', '1', tarball(w, 'zz-1', {'aa.c': S, 'zz.c': lits('zz')})),
                                    ('aa', '1', tarball(w, 'aa-1', {'sub/aa.c': S, 'aa.c': lits('aa')}))])
    return owners(kb, S[0]) == ['zz'] and owners(kb, lits('aa')[0]) == ['aa']

@check('a file at the same path in the component it is named after stays')
def _():
    w = f'{d}/named-same/src'
    r, kb = build('named-same', [('app', '1', tarball(w, 'app-1', {'src/json.c': S, 'app.c': lits('app')})),
                                 ('json', '1', tarball(w, 'json-1', {'src/json.c': S, 'src/parse.c': lits('json own')}))])
    return owners(kb, S[0]) == ['app', 'json']

@check('a file named after a component is a copy only when one release of it holds NAMED_SHARE')
def _():
    w = f'{d}/named-release/src'
    r, kb = build('named-release', [('app', '1', tarball(w, 'app-1', {'src/JSON_parser.c': S, 'app.c': lits('app')})),
                                    ('json', '1', tarball(w, 'json-1', {'other.c': S[:2] + lits('json one')})),
                                    ('json', '2', tarball(w, 'json-2', {'other.c': S[2:] + lits('json two')}))])
    split = owners(kb, S[0]) == ['app', 'json'] and owners(kb, S[2]) == ['app', 'json']
    w = f'{d}/named-release-1/src'
    r, kb = build('named-release-1', [('app', '1', tarball(w, 'app-1', {'src/JSON_parser.c': S, 'app.c': lits('app')})),
                                      ('json', '1', tarball(w, 'json-1', {'other.c': S})),
                                      ('json', '2', tarball(w, 'json-2', {'other.c': S[:1] + lits('json two')}))])
    return split and owners(kb, S[0]) == ['json']

@check('a file named after a component is a copy from 3 of 3 strings, not from 8 of 9 or 2 of 2')
def _():
    w = f'{d}/named-edge/src'
    L8, L3, L2 = lits('edge eight', 8), lits('edge three', 3), lits('edge two', 2)
    r, kb = build('named-edge', [('libz', '1', tarball(w, 'libz-1', {'a.c': L8, 'b.c': L3, 'c.c': L2})),
                                 ('app8', '1', tarball(w, 'app8-1', {'lib/libz.c': L8 + ['the one string of app8'], 'app.c': lits('app8')})),
                                 ('app3', '1', tarball(w, 'app3-1', {'lib/libz.c': L3, 'app.c': lits('app3')})),
                                 ('app2', '1', tarball(w, 'app2-1', {'lib/libz.c': L2, 'app.c': lits('app2')}))])
    return (owners(kb, L8[0]) == ['app8', 'libz'] and owners(kb, L3[0]) == ['libz'] and owners(kb, L2[0]) == ['app2', 'libz'])

@check('components whose names are alike after the case fold are all compared, whatever their order')
def _():
    w = f'{d}/named-alike'
    rows = [('app', tarball(f'{w}/src', 'app-1', {'json.c': S, 'app.c': lits('app')})),
            ('json', tarball(f'{w}/src', 'json-1', {'foo.c': S})),
            ('bg:JSON', tarball(f'{w}/bg', 'JSON-1', {'foo.c': U}))]
    done = b.prepare(f'{w}/c', [('str', p) for _, p in rows], 1)
    groups = [(cid, not n.startswith('bg:'), [done['str', p][0]]) for cid, (n, p) in enumerate(rows, 1)]
    where = {shas[0]: b.cache_path(f'{w}/c', shas[0], 'str') for _, _, shas in groups}
    got = []
    for order in ((1, 2, 3), (1, 3, 2)):
        work = f'{w}/work-{len(got)}'; os.makedirs(work, exist_ok=True)
        out, _, _ = b.find_copies(where, groups, work, {c: rows[c - 1][0] for c in order})
        got.append(sorted(ocid for _, _, ocid in out[1, 0][1]))
    return got == [[2], [2]]

K = {i: f'ring literal {i} of the copy check' for i in range(1, 6)}
def ks(*n): return [K[i] for i in n]

@check('a literal that paths naming each other around a ring would leave with no one stays on the ring')
def _():
    w = f'{d}/named-ring/src'
    r, kb = build('named-ring', [('alpha', '1', tarball(w, 'alpha-1', {'beta.c': ks(1, 2, 3)})),
                                 ('alpha', '2', tarball(w, 'alpha-2', {'alpha.c': ks(1, 4, 5)})),
                                 ('beta', '1', tarball(w, 'beta-1', {'gamma.c': ks(1, 2, 3)})),
                                 ('beta', '2', tarball(w, 'beta-2', {'alpha.c': ks(1, 2, 4)})),
                                 ('gamma', '1', tarball(w, 'gamma-1', {'alpha_unit.c': ks(1, 2, 3)}))])
    return (owners(kb, K[3]) == ['alpha', 'beta', 'gamma'] and versions(kb, 'alpha', K[3]) == ['1']
            and versions(kb, 'beta', K[3]) == ['1'] and owners(kb, K[1]) == ['alpha', 'beta'] and owners(kb, K[2]) == ['beta'])

@check('three components whose files name the next one keep what they share')
def _():
    w = f'{d}/named-ring-3/src'
    r, kb = build('named-ring-3', [('alpha', '1', tarball(w, 'alpha-1', {'beta.c': ks(1, 2, 3)})),
                                   ('beta', '1', tarball(w, 'beta-1', {'gamma.c': ks(1, 2, 3)})),
                                   ('gamma', '1', tarball(w, 'gamma-1', {'alpha.c': ks(1, 2, 3)}))])
    return all(owners(kb, K[i]) == ['alpha', 'beta', 'gamma'] for i in (1, 2, 3))

@check('a ring of four keeps what it shares, and a component naming one on it still gives it up')
def _():
    w = f'{d}/named-ring-4/src'
    r, kb = build('named-ring-4', [('alpha', '1', tarball(w, 'alpha-1', {'beta.c': ks(1, 2, 3)})),
                                   ('beta', '1', tarball(w, 'beta-1', {'gamma.c': ks(1, 2, 3)})),
                                   ('gamma', '1', tarball(w, 'gamma-1', {'delta.c': ks(1, 2, 3)})),
                                   ('delta', '1', tarball(w, 'delta-1', {'alpha.c': ks(1, 2, 3)})),
                                   ('omega', '1', tarball(w, 'omega-1', {'lib/alpha_all.c': ks(1, 2, 3), 'omega.c': lits('omega')}))])
    return owners(kb, K[1]) == ['alpha', 'beta', 'delta', 'gamma'] and owners(kb, lits('omega')[0]) == ['omega']

@check('a ring of names keeps a literal that a copy by file name gave to one on it')
def _():
    w = f'{d}/named-ring-copy/src'
    r, kb = build('named-ring-copy', [('alpha', '1', tarball(w, 'alpha-1', {'beta.c': ks(1, 2, 3)})),
                                      ('app', '1', tarball(w, 'app-1', {'third/gamma.c': ks(1, 2, 3), 'app.c': lits('app')})),
                                      ('beta', '1', tarball(w, 'beta-1', {'gamma.c': ks(1, 2, 3)})),
                                      ('gamma', '1', tarball(w, 'gamma-1', {'alpha.c': ks(1, 2, 3)}))])
    return all(owners(kb, K[i]) == ['alpha', 'beta', 'gamma'] for i in (1, 2, 3))

@check('names that end at a background package leave the literal with it')
def _():
    w = f'{d}/named-ring-bg'
    tarball(f'{w}/bg', 'gamma-1.0', {'alpha.c': ks(1, 2, 3)})
    r, kb = build('named-ring-bg', [('alpha', '1', tarball(f'{w}/src', 'alpha-1', {'beta.c': ks(1, 2, 3)})),
                                    ('beta', '1', tarball(f'{w}/src', 'beta-1', {'gamma.c': ks(1, 2, 3)}))], bg=f'{w}/bg')
    return all(owners(kb, K[i]) == ['bg:gamma'] for i in (1, 2, 3))

K10 = {i: f'ring literal {i} of the edge check' for i in range(1, 11)}
def ks10(*n): return [K10[i] for i in n]

def both_orders(case, rows, want):
    """Whether `want(kb)` holds for the rows in their order and in reverse."""
    w = f'{d}/{case}/src'
    rows = [(c, v, tarball(w, f'{c}-{v}', files)) for c, v, files in rows]
    return all(want(build(f'{case}-{o}', rr)[1]) for o, rr in (('fwd', rows), ('rev', rows[::-1])))

def no_ring_for(*n):
    return lambda kb: all(owners(kb, K[i]) == ['alpha', 'beta', 'gamma'] for i in n)

@check('a path that names a component without the share of its literals makes no ring')
def _():
    return both_orders('ring-short-edge', [('alpha', '1', {'omega/beta.c': ks(1, 2, 3, 4, 5)}),
                                           ('beta', '1', {'gamma.c': ks(1, 2, 3, 4, 5)}),
                                           ('gamma', '1', {'alpha.c': ks(1, 2, 3, 4, 5)}),
                                           ('omega', '1', {'alpha_unit.c': ks(1, 2, 3)})], no_ring_for(1, 2, 3, 4, 5))

@check('a path that names no component keeps a component naming one on the ring off it')
def _():
    return both_orders('ring-other-edge', [('alpha', '1', {'other/beta.c': ks(1, 2, 3, 4, 5)}),
                                           ('beta', '1', {'gamma.c': ks(1, 2, 3, 4, 5)}),
                                           ('gamma', '1', {'alpha.c': ks(1, 2, 3, 4, 5)}),
                                           ('omega', '1', {'alpha_unit.c': ks(1, 2, 3)})], no_ring_for(1, 2, 3, 4, 5))

@check('a file naming one on a ring without the share of its literals keeps them')
def _():
    return both_orders('ring-short-into', [('alpha', '1', {'beta.c': ks(1, 2, 3, 4, 5)}),
                                           ('beta', '1', {'gamma.c': ks(1, 2, 3, 4, 5)}),
                                           ('gamma', '1', {'alpha.c': ks(1, 2, 3, 4, 5)}),
                                           ('omega', '1', {'alpha_unit.c': ks(1, 2, 3) + lits('omega', 4)})],
                       lambda kb: all(owners(kb, K[i]) == ['omega'] for i in (1, 2, 3)) and no_ring_for(4, 5)(kb)
                       and owners(kb, lits('omega', 4)[0]) == ['omega'])

@check('a literal goes round a ring only by the components that keep it')
def _():
    # gamma's file matches delta by its first release, which lacks literal 10; delta has it only in a release
    # whose copy goes back to alpha, so delta is off the ring for that literal
    return both_orders('ring-per-literal', [('alpha', '1', {'beta.c': ks10(*range(1, 11))}),
                                            ('beta', '1', {'gamma.c': ks10(*range(1, 11))}),
                                            ('gamma', '1', {'delta/alpha.c': ks10(*range(1, 11))}),
                                            ('delta', '1', {'delta.c': ks10(*range(1, 10))}),
                                            ('delta', '2', {'alpha_y.c': ks10(1, 2, 10)})],
                       lambda kb: owners(kb, K10[10]) == ['alpha', 'beta', 'gamma'] and owners(kb, K10[1]) == ['delta'])

@check('two releases on a ring keep a literal also when one of them names a component off it')
def _():
    return both_orders('ring-two-releases', [('alpha', '1', {'beta.c': ks(1, 2, 3, 4, 5)}),
                                             ('alpha', '2', {'omega/beta.c': ks(1, 2, 3, 4, 5)}),
                                             ('beta', '1', {'gamma.c': ks(1, 2, 3, 4, 5)}),
                                             ('gamma', '1', {'alpha.c': ks(1, 2, 3, 4, 5)}),
                                             ('omega', '1', {'alpha_unit.c': ks(1, 2, 3)})],
                       lambda kb: no_ring_for(1, 2, 3, 4, 5)(kb) and versions(kb, 'alpha', K[1]) == ['1', '2'])

@check('a release of a ring member that names only a component off it gives a literal up')
def _():
    # alpha 2 has too few of the literals of gamma's alpha.c to be on its way round; it names omega only
    return both_orders('ring-release-off', [('alpha', '1', {'beta.c': ks10(*range(1, 11))}),
                                            ('alpha', '2', {'omega.c': ks10(1, 2, 3)}),
                                            ('beta', '1', {'gamma.c': ks10(*range(1, 11))}),
                                            ('gamma', '1', {'alpha.c': ks10(*range(1, 11))}),
                                            ('omega', '1', {'beta_unit.c': ks10(*range(1, 11))})],
                       lambda kb: all(owners(kb, K10[i]) == ['alpha', 'beta', 'gamma'] for i in (1, 5))
                       and versions(kb, 'alpha', K10[1]) == ['1'])

def string_entry2(cache, sha, strings):
    recs = sorted(map(b.string_record, {x.encode() for x in strings}))
    counts = [0] * b.PARTS
    for r in recs:
        counts[r[0]] += 1
    b.write_entry(cache, sha, 'str2', (struct.pack(f'<{b.PARTS}I', *itertools.accumulate(counts)), b''.join(recs)))

@check('releases that share one tarball read one entry whatever the order of the list')
def _():
    w = f'{d}/one-sha'
    h = tarball(f'{w}/src', 'h', {'vendor/f.c': S, 'main.c': U})
    sha = b.file_sha256(open(h, 'rb'))
    out = []
    for broken in (True, False):
        hashes = set()
        for order, jobs in ((0, '1'), (1, '1'), (0, '2'), (1, '2')):
            case = f'one-sha/{broken:d}{order}{jobs}'
            cache = f'{d}/{case}/cache'
            for f in set(b.CACHE_FORMATS.values()):
                os.makedirs(f'{cache}/v{f}', exist_ok=True)
            string_entry2(cache, sha, S + U)
            if broken:
                open(b.cache_path(cache, sha, 'str'), 'wb').write(b'broken')
            rows = [('z', '1', 'sha256:' + sha), ('a', '1', f'sha256:{sha}:{h}')]
            r, kb = build(case, rows[::-1] if order else rows, extra=('--cache', cache, '--jobs', jobs))
            if r.returncode or owners(kb, S[0]) != ['bg:copies'] or owners(kb, U[0]) != ['a', 'z']:
                return False
            hashes.add(tuple(tuple(kb.con.execute(f'SELECT * FROM {t} ORDER BY 1, 2, 3')) for t in ('str', 'strv')))
        out.append(len(hashes) == 1)
    return all(out)

@check('a background package named like the owner of strings no one keeps stops the build, also with no such strings')
def _():
    w = f'{d}/copies-name'
    tarball(f'{w}/bg', 'copies-1.0', {'c.c': lits('background named copies')})
    r, kb = build('copies-name', [('app', '1', tarball(f'{w}/src', 'app-1', {'app.c': lits('app')}))], bg=f'{w}/bg')
    return r.returncode != 0 and 'bg:copies' in r.stderr and 'Traceback' not in r.stderr

@check('a component named like the owner of strings no one keeps stops the build')
def _():
    w = f'{d}/copies-kb-name'
    r, kb = build('copies-kb-name', [('bg:copies', '1', tarball(f'{w}/src', 'copies-1', {'c.c': lits('component named copies')}))])
    return r.returncode != 0 and 'bg:copies' in r.stderr and 'Traceback' not in r.stderr

@check('a folder named in GENERIC_DIRS is generic whatever its case')
def _():
    w = f'{d}/case/src'
    r, kb = build('case', [('a', '1', tarball(w, 'a-1', {'Src/f.c': S + U, 'a.c': lits('a')})), ('z', '1', tarball(w, 'z-1', {'f.c': S}))])
    return owners(kb, S[0]) == ['z'] and owners(kb, U[0]) == ['a']

def bucket(path, files):
    """A match bucket of `files` [(component, bit, path, [literal])]."""
    with open(path, 'wb') as f:
        for no, (cid, bit, fpath, strings) in enumerate(files):
            body = sorted({b.string_key(x.encode()) for x in strings})
            f.write(struct.pack('<IIIHI', cid, bit, no, len(fpath), len(body)) + fpath + b''.join(body))

@check('matches of many releases with different content do not pile up in memory')
def _():
    peaks = {}
    for n in (64, 256):
        p = f'{d}/peak-{n}'
        bucket(p, [(c, v, b'f.c', S + [f'{c} {v} string of its own']) for c in (1, 2) for v in range(n)])
        copies, same = [], collections.defaultdict(set)
        tracemalloc.start()
        b.match_bucket(p, {1: 'a', 2: 'z'}, copies, same)
        peaks[n] = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        if copies or dict(same) != {(1, 2): {b'f.c'}}:
            return False
    print(f'match_bucket peaks: {peaks}', file=sys.stderr)
    return peaks[256] < 6 * peaks[64]

@check('files at one path are compared only with files that share a literal')
def _():
    compared = [0]
    class Literals(frozenset):
        def __and__(self, other):
            compared[0] += 1
            return frozenset.__and__(self, other)
    counts = {}
    b.frozenset = Literals
    try:
        for n in (10, 40):
            p = f'{d}/apart-{n}'
            bucket(p, [(c, v, b'src/f.c', [f'{c} {v} string {i} of its own' for i in range(3)]) for c in range(1, 21) for v in range(n)]
                   + [(c, 0, b'src/f.c', S) for c in (1, 2)])
            compared[0], same = 0, collections.defaultdict(set)
            b.match_bucket(p, {c: f'c{c}' for c in range(1, 21)}, [], same)
            counts[n] = compared[0]
            if dict(same) != {(1, 2): {b'src/f.c'}}:
                return False
    finally:
        del b.frozenset
    print(f'match_bucket comparisons: {counts}', file=sys.stderr)
    return counts[40] == counts[10] <= 4

def declared(case, text):
    os.makedirs(f'{d}/{case}', exist_ok=True)
    open(f'{d}/{case}/copies.tsv', 'w').write(text)
    return ('--declared-copies', f'{d}/{case}/copies.tsv')

@check('a declared file gives up only the literals its original keeps, in the releases of its range')
def _():
    w = f'{d}/declared/src'
    GZ, OWN = lits('gz read', 6), lits('xz own')
    rows = [('zz', '1', tarball(w, 'zz-1', {'gzread.c': GZ, 'zz.c': lits('zz')})),
            ('app', '1', tarball(w, 'app-1', {'xzlib.c': GZ[:4] + OWN, 'app.c': lits('app')})),
            ('app', '2', tarball(w, 'app-2', {'xzlib.c': GZ[:4] + OWN, 'app.c': lits('app')})),
            ('app', '3', tarball(w, 'app-3', {'io/xzlib.c': GZ[:4], 'app.c': lits('app')}))]
    r0, kb0 = build('declared-none', rows)
    r, kb = build('declared', rows, extra=declared('declared', 'component\tpath\toriginal\tversions\napp\txzlib.c\tzz\t>=2\n'))
    return (owners(kb0, GZ[0]) == ['app', 'zz'] and owners(kb, GZ[0]) == ['app', 'zz'] and versions(kb, 'app', GZ[0]) == ['1', '3']
            and owners(kb, OWN[0]) == ['app'] and owners(kb, GZ[5]) == ['zz']
            and 'declared copy app xzlib.c of zz: 4 strings given up in 1 releases; 1 files in 1 of 2 releases checked' in r.stderr)

@check('declared files give up together what they share, keep what another file holds, and a pattern stays in one folder')
def _():
    w = f'{d}/declared-held/src'
    GZ = lits('gz read', 6)
    rows = [('zz', '1', tarball(w, 'zz-1', {'gzread.c': GZ})),
            ('app', '1', tarball(w, 'app-1', {'pppd/zlib.c': GZ, 'common/zlib.c': GZ[:2], 'deep/x/zlib.c': GZ[5:], 'app.c': lits('app')}))]
    r, kb = build('declared-held', rows, extra=declared('declared-held', 'component\tpath\toriginal\napp\t*/zlib.c\tzz\n'))
    r2, kb2 = build('declared-held-2', rows, extra=declared('declared-held-2', 'component\tpath\toriginal\n'
                                                            'app\tpppd/zlib.c\tzz\napp\tcommon/zlib.c\tzz\n'))
    return (all(owners(k, GZ[0]) == ['zz'] and owners(k, GZ[3]) == ['zz'] and owners(k, GZ[5]) == ['app', 'zz'] for k in (kb, kb2))
            and 'declared copy app */zlib.c of zz: 5 strings given up in 1 releases; 2 files in 1 of 1 releases checked' in r.stderr
            and 'declared copy app pppd/zlib.c of zz: 5 strings given up' in r2.stderr
            and 'declared copy app common/zlib.c of zz: 2 strings given up' in r2.stderr)

@check('a declared file gives up nothing its original gave up, so no literal is left with no owner')
def _():
    w = f'{d}/declared-chain/src'
    T = lits('chain', 6)
    rows = [('base', '1', tarball(w, 'base-1', {'t.c': T})),
            ('mid', '1', tarball(w, 'mid-1', {'m.c': T})),
            ('app', '1', tarball(w, 'app-1', {'a.c': T, 'app.c': lits('app')}))]
    r, kb = build('declared-chain', rows, extra=declared('declared-chain', 'component\tpath\toriginal\napp\ta.c\tmid\nmid\tm.c\tbase\n'))
    rows_rev = list(reversed(rows))
    r2, kb2 = build('declared-chain-2', rows_rev, extra=declared('declared-chain-2', 'component\tpath\toriginal\nmid\tm.c\tbase\napp\ta.c\tmid\n'))
    return all(k is not None and owners(k, T[0]) == ['app', 'base'] for k in (kb, kb2))

@check('a declared copy list with a mistake stops the build and says where')
def _():
    w = f'{d}/declared-bad/src'
    GZ = lits('gz read', 6)
    rows = [('zz', '1', tarball(w, 'zz-1', {'gzread.c': GZ})), ('app', '1', tarball(w, 'app-1', {'xzlib.c': GZ, 'sub/zlib.c': GZ}))]
    head = 'component\tpath\toriginal\tversions\n'
    bad = [('is not a component', head + 'app\txzlib.c\tnone\t\n'),
           ('nobody is not a component', head + 'nobody\txzlib.c\tzz\t\n'),
           ('(empty) is not a component', head + '\t\t\t\n'),
           ('(empty) is not a component', head + '\t\t\t\napp\txzlib.c\tzz\t\n'),
           ('no empty, `.` or `..` step', head + 'app\tsub/../xzlib.c\tzz\t\n'),
           ('a path must be relative', head + 'app\t/xzlib.c\tzz\t\n'),
           ('a path must be relative', head + 'app\tC:/xzlib.c\tzz\t\n'),
           ('declared twice', head + 'app\txzlib.c\tzz\t\napp\txzlib.c\tzz\t>=1\n'),
           ('names itself', head + 'app\txzlib.c\tapp\t\n'),
           ('go round in a ring', head + 'app\txzlib.c\tzz\t\nzz\tgzread.c\tapp\t\n'),
           ('must be the header', 'app\txzlib.c\tzz\n'),
           ('expected 4 tab-separated fields, found 2', head + 'app\txzlib.c\n'),
           ('expected 4 tab-separated fields, found 3', head + 'app\txzlib.c\tzz\n'),
           ('expected 3 tab-separated fields, found 4', 'component\tpath\toriginal\napp\txzlib.c\tzz\t\n'),
           ('bounds like', head + 'app\txzlib.c\tzz\tabout 1\n'),
           ('bounds like', head + 'app\txzlib.c\tzz\t>=\n'),
           ('no release of app', head + 'app\txzlib.c\tzz\t>=5\n'),
           ('has the path other.c', head + 'app\tother.c\tzz\t\n')]
    out = []
    for i, (why, text) in enumerate(bad):
        case = f'declared-bad-{i}'
        r, kb = build(case, rows, extra=declared(case, text))
        out.append(r.returncode != 0 and 'Traceback' not in r.stderr and 'copies.tsv:' in r.stderr and why in r.stderr
                   and not os.path.exists(f'{d}/{case}/kb.sqlite3'))
    return all(out)

@check('a declared version range is bounds with a value each, joined by single commas')
def _():
    vs = ['1', '2', '3', '100', '2.0rc1', '1!2.0']
    good = {'': {0, 1, 2, 3, 4, 5}, '>=2,<3': {1, 4}, ' >= 2 , < 3 ': {1, 4}, '=3': {2}, '>2': {2, 3, 4}, '<=2': {0, 1, 5}, '=1!2.0': {5}}
    bad = ['>=', '<', '=', '>=2 <3', '>=1,,<3', '>=1,', ',<3', ',', '>==2', '>=2<3', '>=.', '>=-', '2', '>=2 3', '!=2']
    if any(b.declared_versions(t, vs) != want for t, want in good.items()):
        return False
    refused = 0
    for t in bad:
        try:
            b.declared_versions(t, vs)
        except ValueError:
            refused += 1
    return refused == len(bad)

@check('a declared path takes * and ? within one name, ? for one character, and no drive letter')
def _():
    def hits(pattern, paths):
        p = b.declared_pattern(pattern)
        return [x for x in paths if p.match(x.encode())]
    names = ['zlib.c', 'a/zlib.c', 'a/b/zlib.c', 'zlib.cc', '압축/zlib.c', '압/zlib.c', 'ab/zlib.c']
    for path in ('C:/x.c', 'c:x.c', '/x.c', 'a//b.c', 'a\\b.c', './x.c', 'a/../b.c', ''):
        try:
            b.declared_pattern(path)
            return False
        except ValueError:
            pass
    return (hits('zlib.c', names) == ['zlib.c'] and hits('*', names) == ['zlib.c', 'zlib.cc']
            and hits('*/zlib.c', names) == ['a/zlib.c', '압축/zlib.c', '압/zlib.c', 'ab/zlib.c']
            and hits('?/zlib.c', names) == ['a/zlib.c', '압/zlib.c'] and hits('??/zlib.c', names) == ['압축/zlib.c', 'ab/zlib.c']
            and hits('zlib.c?', names) == ['zlib.cc'] and hits('[ab]/zlib.c', names + ['[ab]/zlib.c']) == ['[ab]/zlib.c'])

@check('literals over the posting cap are counted, also next to a literal of the file alone')
def _():
    got = {}
    for n in (b.POSTING_CAP, b.POSTING_CAP + 1):
        p = f'{d}/capped-{n}'
        bucket(p, [(c, 0, b'src/f.c' if c == 1 else b'f.c', S + [f'{c} string of its own']) for c in range(1, n + 1)])
        copies = []
        got[n] = (len(copies), b.match_bucket(p, {c: f'c{c}' for c in range(1, n + 1)}, copies, collections.defaultdict(set)), copies)
        got[n] = (len(copies), got[n][1])
    return got[b.POSTING_CAP] == (1, (0, 0, 0)) and got[b.POSTING_CAP + 1] == (0, (3, b.POSTING_CAP + 1, b.POSTING_CAP + 1))

@check('an entry with a zero byte in a path or records outside their range is refused')
def _():
    cache = f'{d}/ranges'
    for f in set(b.CACHE_FORMATS.values()):
        os.makedirs(f'{cache}/v{f}', exist_ok=True)
    nul = entry(cache, one_file(b'a\0.c', None))[0] is None
    recs = sorted(map(b.string_record, {x.encode() for x in S}))
    out = []
    for kind, tail in (('str', one_file(b'a.c', [b'\0', b'\0', b'\0'])), ('str2', b'')):
        sha = hashlib.sha256(kind.encode() + tail).hexdigest()
        b.write_entry(cache, sha, kind, (struct.pack(f'<{b.PARTS}I', *([0] * (b.PARTS - 1) + [3])), b''.join(recs) + tail))
        out.append(b.read_entry(cache, sha, kind) is None)
    return nul and all(out)

for name, ok in checks.items():
    print(f'{"PASS" if ok is True else "FAIL"}\t{name}\t{"" if ok is True else ok}')
PY
[ -s "$CF/results.tsv" ] || fail "the copy rule cases did not run" "$(tail -3 "$CF/test.err")"
while IFS=$'\t' read -r verdict name detail; do
    if [ "$verdict" = PASS ]; then pass "$name"; else fail "$name" "$detail"; fi
done <"$CF/results.tsv"

echo
echo "binary knowledge base: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
