#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-java-fingerprint.sh - Java class fingerprints (docker/lib/javafp.py) and
# their wiring. The class files and jars are written by the test itself, so it
# needs no JDK and no network.

set -u
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT_DIR/docker/lib"
FAIL=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; [ -z "${2:-}" ] || echo "$2" | sed 's/^/        /'; FAIL=$((FAIL + 1)); }

for t in jq python3; do
    command -v "$t" >/dev/null 2>&1 || { echo "[ERROR] $t is required for the Java fingerprint tests"; exit 1; }
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if PYTHONDONTWRITEBYTECODE=1 python3 - "$LIB" "$TMP" <<'PY'
import functools, hashlib, http.server, io, json, os, shutil, sqlite3, struct, subprocess, sys, threading, zipfile
LIB, TMP = sys.argv[1], sys.argv[2]
sys.path.insert(0, LIB)
import javafp as J

failures = []


def check(name, ok, detail=""):
    print(("  PASS: " if ok else "  FAIL: ") + name + ("" if ok else f"  [{detail}]"))
    if not ok:
        failures.append(name)


# --------------------------------------------------------------------------- class and jar writers

def make_class(name, strings=(), call=None, number=0, access=0x21):
    """A class with one method that loads each string and calls `call`.number()."""
    pool, index = [], {}

    def add(key, blob):
        if key not in index:
            pool.append(blob)
            index[key] = len(pool)
        return index[key]

    def utf(s):
        b = s.encode()
        return add(("u", s), struct.pack(">BH", 1, len(b)) + b)

    def cls(n):
        return add(("c", n), struct.pack(">BH", 7, utf(n)))

    this, sup = cls(name), cls("java/lang/Object")
    code = b""
    for s in strings:
        i = add(("s", s), struct.pack(">BH", 8, utf(s)))
        code += struct.pack(">BHB", 0x13, i, 0x57)          # ldc_w, pop
    code += struct.pack(">BhB", 0x11, number, 0x57)         # sipush, pop
    nat = add(("n", "m"), struct.pack(">BHH", 12, utf("m"), utf("()V")))
    ref = add(("r", call or name), struct.pack(">BHH", 10, cls(call or name), nat))
    code += struct.pack(">BH", 0xb8, ref) + b"\xb1"          # invokestatic, return
    body = struct.pack(">HHI", 2, 1, len(code)) + code + struct.pack(">HH", 0, 0)
    method = struct.pack(">HHHH", 9, utf("m"), utf("()V"), 1) + struct.pack(">HI", utf("Code"), len(body)) + body
    return (b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 52, len(pool) + 1) + b"".join(pool)
            + struct.pack(">HHHHH", access, this, sup, 0, 0) + struct.pack(">H", 1) + method + struct.pack(">H", 0))


def make_jar(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, data in entries:
            z.writestr(zipfile.ZipInfo(n, (2020, 1, 1, 0, 0, 0)), data)
    return buf.getvalue()


def library(pkg, n, changed=(), prefix="", tag="", pom=None):
    """n classes of a library; the ids in `changed` get another body."""
    out = []
    for i in range(n):
        name = f"{prefix}{pkg}/{tag}C{i}"
        out.append((name + ".class", make_class(name, [f"message {pkg} {i}"], number=1000 + i if i in changed else i)))
    if pom:
        g, a, v = pom
        out.append((f"META-INF/maven/{g}/{a}/pom.properties", f"groupId={g}\nartifactId={a}\nversion={v}\n".encode()))
    return out


# --------------------------------------------------------------------------- spec

def fp(data):
    reloc, name, ninsn, access = J.fingerprint(data)
    return reloc, J.class_key(reloc, name)


def sample(pkg, host, other="some.other.name"):
    return make_class(pkg + "/A", [host, pkg.replace("/", ".") + ".B", other,
                                   "[L" + pkg.replace("/", ".") + ".B;", pkg + "/x.properties"],
                      call=pkg + "/B")


base = fp(sample("org/foo/lib", "safe.example.com"))
check("a relocated copy has the same hash and key", fp(sample("shaded/deep/org/foo/lib", "safe.example.com")) == base)
check("a host name in a string is kept", fp(sample("org/foo/lib", "evil.example.com"))[0] != base[0])
check("a plain string is kept", fp(sample("org/foo/lib", "safe.example.com", "some.third.name"))[0] != base[0])
check("another root package with the same tail has the same key",
      fp(sample("net/foo/lib", "safe.example.com"))[1] == base[1])
check("modified UTF-8 NUL and surrogate pair", J.mutf8(b"a\xc0\x80\xed\xa0\xbd\xed\xb8\x80") == "a\x00\U0001F600")

r = J.scan_jar(make_jar(library("org/foo/lib", 2) + [
    ("META-INF/versions/17/org/foo/lib/C0.class", make_class("org/foo/lib/C0", number=99)),
    ("module-info.class", b"x"), ("org/foo/lib/Bad.class", b"not a class")]))
check("only base classes are fingerprinted", len(r["classes"]) == 2 and r["versioned"] == {"17": 1}, r)
check("a parse failure is counted by kind", r["errors"] == {"magic": 1}, r["errors"])
old = J.MAX_CLASS
J.MAX_CLASS = 10
r = J.scan_jar(make_jar(library("org/foo/lib", 2)))
J.MAX_CLASS = old
check("a class over the size limit is counted", r["errors"] == {"class too large": 2} and not r["classes"], r["errors"])
old = J.MAX_ENTRIES
J.MAX_ENTRIES = 1
r = J.scan_jar(make_jar(library("org/foo/lib", 3)))
J.MAX_ENTRIES = old
check("entries over the limit are counted", r["errors"] == {"too many entries": 1} and len(r["classes"]) == 1, r)
old = J.MAX_TOTAL
J.MAX_TOTAL = len(library("org/foo/lib", 1)[0][1]) + 1
r = J.scan_jar(make_jar(library("org/foo/lib", 3)))
J.MAX_TOTAL = old
check("class bytes over the jar limit are counted", r["errors"] == {"jar too large": 2}, r["errors"])

inner = make_jar(library("org/foo/lib", 1))
errors = {}
names = [n for n, _ in J.walk_archive(make_jar([("WEB-INF/lib/a.jar", inner), ("../../up.jar", inner)]),
                                       "app.war", errors)]
check("nested archives are read in memory", names == ["app.war", "app.war!/WEB-INF/lib/a.jar", "app.war!/../../up.jar"],
      names)
old = J.MAX_NESTED_BYTES
J.MAX_NESTED_BYTES = 10
names = [n for n, _ in J.walk_archive(make_jar([("a.jar", inner)]), "app.war", errors)]
J.MAX_NESTED_BYTES = old
check("a nested archive over the limit is skipped and counted",
      names == ["app.war"] and errors == {"nested archive over limit": 1}, (names, errors))

# --------------------------------------------------------------------------- repository, index

REPO, CACHE = os.path.join(TMP, "repo"), os.path.join(TMP, "cache")
LIB_1 = library("org/acme/lib", 30)
LIB_2 = library("org/acme/lib", 30, changed=range(0, 30, 2))
releases = [("org.acme", "lib", "1.0", LIB_1), ("org.acme", "lib", "1.1", LIB_2),
            ("org.acme", "one", "2.0", library("org/acme/one", 20)),
            ("org.acme", "part", "1.0", library("org/acme/part", 20)),
            ("org.apache.servicemix.bundles", "bundle-of-one", "2.0",
             library("org/acme/one", 20))]
for g, a, v, entries in releases:
    d = os.path.join(REPO, *g.split("."), a, v)
    os.makedirs(d)
    open(os.path.join(d, f"{a}-{v}.jar"), "wb").write(make_jar(entries))
tsv = os.path.join(TMP, "releases.tsv")
with open(tsv, "w") as fh:
    fh.write("groupId\tartifactId\tversion\treleased\tfamily\torigin\tindex\n")
    for g, a, v, _ in releases:
        fh.write(f"{g}\t{a}\t{v}\t2020-01-01\t\t\t\n")
    fh.write("org.acme\tpart\t0.9\t2019-01-01\t\t\tno\n")   # exists, not fetched
    fh.write("org.acme\tone\t1.9\t2019-01-01\t\t\t\n")      # no jar in the repository


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=REPO))
threading.Thread(target=server.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{server.server_address[1]}"


def cli(*args, seed="0"):
    env = dict(os.environ, PYTHONHASHSEED=seed, no_proxy="127.0.0.1", NO_PROXY="127.0.0.1",
               PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, os.path.join(LIB, "javafp.py"), *args], capture_output=True,
                          text=True, env=env)


r = cli("fetch", "--releases", tsv, "--cache", CACHE, "--repository", url)
check("releases are fetched and a missing jar is recorded",
      r.returncode == 0 and json.loads(r.stdout) == {"ok": 5, "no-jar": 1, "failed": 0, "releases": 6},
      r.stdout + r.stderr)
server.shutdown()
server.server_close()
r = cli("fetch", "--releases", tsv, "--cache", CACHE, "--repository", url)
check("a second run reads the cache only", r.returncode == 0 and json.loads(r.stdout)["ok"] == 5, r.stdout + r.stderr)

DB1, DB2 = os.path.join(TMP, "a.db"), os.path.join(TMP, "b.db")
r1 = cli("index", "--releases", tsv, "--cache", CACHE, "--out", DB1, seed="1")
r2 = cli("index", "--releases", tsv, "--cache", CACHE, "--out", DB2, seed="2")
check("the same inputs give a byte-identical database",
      r1.returncode == 0 and r2.returncode == 0 and open(DB1, "rb").read() == open(DB2, "rb").read(),
      r1.stderr + r2.stderr)
con = sqlite3.connect(DB1)
coords = dict((c, (p, s, n, f, full)) for c, p, s, n, f, full in
              con.execute("select coord, planned, succeeded, nojar, failed, full from coord"))
con.close()
check("a coordinate with every release fetched is full",
      coords["org.acme:lib"] == (2, 2, 0, 0, 1) and coords["org.acme:one"] == (2, 1, 1, 0, 1), coords)
check("a coordinate with a release left out is not full", coords["org.acme:part"][4] == 0, coords)

# --------------------------------------------------------------------------- reader

db = J.DB(DB1)


def ask(entries, filename="x.jar"):
    s = J.scan_jar(make_jar(entries))
    return db.query(s["classes"], s["poms"], filename)


def one(res, family):
    return next((x for x in res["candidates"] if x["family"] == family), None)


x = one(ask(LIB_2), "org.acme:lib")
check("the release the classes come from is the candidate",
      x and x["versions"] == [("org.acme:lib", "1.1")] and not x["version_may_be_missing"], x)
x = one(ask(library("org/acme/lib", 30, changed=range(0, 30, 2), prefix="shaded/x/")), "org.acme:lib")
check("a relocated library is found", x and x["versions"] == [("org.acme:lib", "1.1")], x)
x = one(ask(library("org/acme/lib", 30, changed=range(1, 30, 2))), "org.acme:lib")
check("classes no release has raise the version warning",
      x and x["conflict"] > 0 and x["version_may_be_missing"], x)
old_part = [(f"old/{n}", d) for n, d in LIB_1[:12]]
x = one(ask(old_part + LIB_2), "org.acme:lib")
check("an old partial copy beside a new full one is marked as a possible mixture",
      x and x["mixture_possible"] and x["union_matched"] > x["matched"], x)
res = ask(library("org/acme/lib", 30)[:8])
check("fewer than ten own classes report nothing", not res["candidates"], res["candidates"])
# five keys of each release alone: the family union reaches ten, no single release does
res = ask([LIB_1[i] for i in (0, 2, 4, 6, 8)] + [(f"x/{LIB_2[i][0]}", LIB_2[i][1]) for i in (0, 2, 4, 6, 8)])
check("the threshold applies to one release, not to the family union", not res["candidates"], res["candidates"])
x = one(ask(library("org/acme/part", 20)), "org.acme:part")
check("versions of a coordinate that is not full are hidden",
      x and x["versions"] == [] and x["versions_hidden_for"] == ["org.acme:part"] and x["version_may_be_missing"], x)
res = ask(library("org/acme/lib", 30, changed=range(0, 30, 2), pom=("org.acme", "lib", "1.0")), "lib-1.0.jar")
x = one(res, "org.acme:lib")
check("a version the metadata disagrees with is reported next to the candidates",
      x and ("org.acme:lib", "1.0", "pom.properties") in x["declared_version_differs"], x)
check("metadata is kept apart from the candidates",
      {d["source"] for d in res["declared"]} == {"pom.properties", "file name"}, res["declared"])
res = ask(library("org/acme/one", 20))
check("a repackaged copy is listed as suppressed, with the library that keeps the code",
      [c["family"] for c in res["candidates"]] == ["org.acme:one"]
      and res["suppressed"] and res["suppressed"][0]["family"].startswith("org.apache.servicemix")
      and res["suppressed"][0]["kept_by"][0][0] == "org.acme:one", res)

bad = os.path.join(TMP, "bad.db")
shutil.copy(DB1, bad)
con = sqlite3.connect(bad)
con.execute("update meta set value='jfp-0' where key='fingerprint_spec'")
con.commit()
con.close()
try:
    J.DB(bad)
    check("a database of another spec is refused", False)
except ValueError:
    check("a database of another spec is refused", True)
sha = J.read_status(CACHE, "org.acme:lib", "1.0")["sha256"]
import gzip
data = json.loads(gzip.open(J.fp_path(CACHE, sha), "rt").read())
other = os.path.join(TMP, "cache-other")
shutil.copytree(CACHE, other)
with gzip.open(J.fp_path(other, sha), "wt") as fh:
    fh.write(json.dumps(dict(data, spec="jfp-0")))
r = cli("index", "--releases", tsv, "--cache", other, "--out", os.path.join(TMP, "c.db"))
check("a cache of another spec is refused", r.returncode != 0 and "spec" in r.stderr, r.stderr)

# --------------------------------------------------------------------------- SBOM

tree = os.path.join(TMP, "tree")
os.makedirs(os.path.join(tree, "lib"))
open(os.path.join(tree, "app.war"), "wb").write(make_jar(
    [("WEB-INF/lib/renamed.jar", make_jar(LIB_2))]))
open(os.path.join(tree, "lib", "p.jar"), "wb").write(make_jar(library("org/acme/part", 20)))
open(os.path.join(tree, "lib", "o.jar"), "wb").write(make_jar(library("org/acme/one", 20)))
open(os.path.join(tree, "lib", "broken.jar"), "wb").write(b"not a zip")
sbom = os.path.join(TMP, "bom.json")
json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "library", "name": "one", "version": "2.0", "purl": "pkg:maven/org.acme/one@2.0"}]},
    open(sbom, "w"))
r = cli("apply", "--db", DB1, sbom, tree)
doc = json.load(open(sbom))
added = {c["name"]: c for c in doc["components"] if c.get("bom-ref", "").startswith("java-class-fingerprint:")}
check("apply adds what nothing else named", r.returncode == 0 and sorted(added) == ["lib", "part"], r.stderr)
props = {p["name"]: p["value"] for p in added.get("lib", {}).get("properties", [])}
check("one candidate and no warning gives a version",
      added.get("lib", {}).get("version") == "1.1" and added["lib"]["purl"] == "pkg:maven/org.acme/lib@1.1"
      and props.get("bomlens:coordinateVersionCandidates") == "org.acme:lib:1.1", added.get("lib"))
check("the evidence names the technique, a confidence and the file",
      added["lib"]["evidence"]["identity"][0]["methods"][0]["technique"] == "binary-analysis"
      and added["lib"]["evidence"]["occurrences"] == [{"location": "app.war!/WEB-INF/lib/renamed.jar"}],
      added["lib"]["evidence"])
part = added.get("part", {})
pp = {p["name"]: p["value"] for p in part.get("properties", [])}
check("without a unique version there is no version in the component or its purl",
      "version" not in part and part.get("purl") == "pkg:maven/org.acme/part"
      and "version-hidden" in pp.get("bomlens:javaFingerprintWarnings", ""), part)
json.dump(doc, open(os.path.join(TMP, "applied.json"), "w"))
r = cli("apply", sbom, tree)
check("apply does nothing without a database", r.returncode == 0 and json.load(open(sbom)) == doc, r.stderr)
r = cli("scan", "--db", DB1, os.path.join(tree, "app.war"))
out = json.loads(r.stdout)
check("scan reports candidates, declared and suppressed per archive",
      all(set(("candidates", "declared", "suppressed")) <= set(f) for f in out["files"]), r.stdout + r.stderr)

sys.exit(1 if failures else 0)
PY
then :; else FAIL=$((FAIL + 1)); fi

# The security check matches nothing against these components, and says so.
if [ -f "$TMP/applied.json" ]; then
    got="$(jq -c "$(cat "$LIB/vuln-coverage.jq")"' [.components[] | select(vc_class_fingerprint) | vc_unchecked_reason(true)] | unique' "$TMP/applied.json" 2>&1)"
    if [ "$got" = '["class-fingerprint"]' ]; then pass "the components are listed as not checked"
    else fail "vuln-coverage.jq does not list the components as not checked" "$got"; fi
    python3 "$LIB/enrich-maven-cpe.py" "$TMP/applied.json" >/dev/null 2>&1
    if [ "$(jq '[.components[] | select((.["bom-ref"] // "") | startswith("java-class-fingerprint:")) | select(.cpe)] | length' "$TMP/applied.json")" = 0 ]; then
        pass "no CPE is derived for them"
    else fail "a CPE was derived for a fingerprint candidate"; fi
    # Trivy is replaced by a recorder, so the input scan-security.sh hands it can be read.
    mkdir -p "$TMP/bin" "$TMP/out"
    cat > "$TMP/bin/trivy" <<SH
#!/bin/sh
out=""; last=""
while [ \$# -gt 0 ]; do [ "\$1" = "--output" ] && out="\$2"; last="\$1"; shift; done
[ -z "\$out" ] || { cp "\$last" "$TMP/trivy-input.json"; echo '{"Results":[]}' > "\$out"; }
SH
    chmod +x "$TMP/bin/trivy"
    cp "$TMP/applied.json" "$TMP/out/demo_bom.json"
    PATH="$TMP/bin:$PATH" SECURITY_ENRICH=false BOMLENS_GO_VULNDB=false \
        bash "$LIB/scan-security.sh" "$TMP/out/demo_bom.json" "$TMP/out/demo" demo >"$TMP/sec.log" 2>&1
    if [ -s "$TMP/trivy-input.json" ] \
       && [ "$(jq -c '[.components[].name]' "$TMP/trivy-input.json")" = '["one"]' ]; then
        pass "the vulnerability matcher is not given the candidates"
    else fail "the matcher input holds the candidates" "$(cat "$TMP/sec.log" | tail -5)"; fi
else
    fail "no SBOM to check the security wiring with"
fi

# ---- wiring ------------------------------------------------------------------
if grep -q 'javafp.py" apply "\$OUTPUT_FILE"' "$ROOT_DIR/docker/entrypoint.sh" \
   && grep -q 'javafp.py" apply --unpacked-tree' "$LIB/scan-firmware.sh"; then
    pass "source, root filesystem, binary and firmware scans run the step"
else fail "a scan mode does not run the fingerprint step"; fi
if grep -q 'java_fingerprint_env$' "$ROOT_DIR/scripts/scan-sbom.sh"; then
    pass "scan-sbom.sh mounts the database"
else fail "scan-sbom.sh does not hand the database to the container"; fi

echo ""
if [ "$FAIL" -gt 0 ]; then echo "FAILED: $FAIL"; exit 1; fi
echo "All Java fingerprint tests passed."
