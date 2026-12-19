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
check("an archive with too many entries is not listed or read",
      r["errors"] == {"too many entries": 1} and not r["classes"], r)
old = J.MAX_TOTAL
J.MAX_TOTAL = len(library("org/foo/lib", 1)[0][1]) + 1
r = J.scan_jar(make_jar(library("org/foo/lib", 3)))
J.MAX_TOTAL = old
check("class bytes over the jar limit are counted", r["errors"] == {"jar too large": 2}, r["errors"])
pom = "META-INF/maven/g/a/pom.properties"
J.MAX_TOTAL = 40
r = J.scan_jar(make_jar([(pom, b"groupId=g\nartifactId=a\nversion=1\n"),
                         library("org/foo/lib", 1)[0]]))
check("pom.properties counts in the jar limit", r["poms"] == {"g:a": "1"} and r["errors"] == {"jar too large": 1}, r)
blob = make_jar(library("org/foo/lib", 1))
J.MAX_TOTAL = len(library("org/foo/lib", 1)[0][1]) + 1
damaged = bytearray(make_jar(library("org/foo/lib", 3)))
damaged[damaged.index(b"\xca\xfe\xba\xbe") + 9] ^= 0xff          # CRC mismatch on the first class
r = J.scan_jar(bytes(damaged))
J.MAX_TOTAL = old
check("a failed read counts in the jar limit", r["errors"] == {"BadZipFile": 1, "jar too large": 2}, r["errors"])

good = make_class("org/foo/lib/C0", ["x" * 1000] * 3)


def refused(data, **limits):
    saved = {k: getattr(J, k) for k in limits}
    for k, v in limits.items():
        setattr(J, k, v)
    try:
        J.fingerprint(data)
    except J.Bad as e:
        return str(e)
    finally:
        for k, v in saved.items():
            setattr(J, k, v)


check("instructions per class are limited", refused(good, MAX_INSTRUCTIONS=3) == "too many instructions")
check("expanded strings are limited by size", refused(good, MAX_EXPANDED=2000) == "too large when expanded"
      and refused(good) is None)
code = good.index(b"\x00\x02\x00\x01", good.index(b"\xb1\x00\x00") - 40)
longer = good[:code + 4] + struct.pack(">I", struct.unpack(">I", good[code + 4:code + 8])[0] + 4) + good[code + 8:]
check("a code length past its attribute is refused", refused(longer) == "code length", refused(longer))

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

# equal jars fetched side by side write the same cache file
together, errors = threading.Barrier(8), []
real_replace = os.replace


def held_replace(a, b):
    together.wait(timeout=10)
    real_replace(a, b)


def write_once():
    try:
        J.write_atomic(os.path.join(TMP, "same", "file"), b"x")
    except Exception as e:
        errors.append(e)


J.os.replace = held_replace
writers = [threading.Thread(target=write_once) for _ in range(8)]
for w in writers:
    w.start()
for w in writers:
    w.join()
J.os.replace = real_replace
check("threads can write the same cache file", not errors and os.listdir(os.path.join(TMP, "same")) == ["file"], errors)

# --------------------------------------------------------------------------- repository, index

REPO, CACHE = os.path.join(TMP, "repo"), os.path.join(TMP, "cache")
LIB_1 = library("org/acme/lib", 30)
LIB_2 = library("org/acme/lib", 30, changed=range(0, 30, 2))
releases = [("org.acme", "lib", "1.0", LIB_1), ("org.acme", "lib", "1.1", LIB_2),
            ("org.acme", "one", "2.0", library("org/acme/one", 20)),
            ("org.acme", "part", "1.0", library("org/acme/part", 20)),
            ("org.apache.servicemix.bundles", "bundle-of-one", "2.0",
             library("org/acme/one", 20)),
            ("org.acme", "plain", "1.0", library("com/shared/util", 20)),
            ("org.acme", "holder", "3.0", library("com/shared/util", 20) + library("com/shared/more", 2))]
for g, a, v, entries in releases:
    d = os.path.join(REPO, *g.split("."), a, v)
    os.makedirs(d)
    open(os.path.join(d, f"{a}-{v}.jar"), "wb").write(make_jar(entries))
tsv = os.path.join(TMP, "releases.tsv")
with open(tsv, "w") as fh:
    fh.write("groupId\tartifactId\tversion\treleased\tfamily\torigin\tindex\n")
    for g, a, v, _ in releases:
        fh.write(f"{g}\t{a}\t{v}\t2020-01-01\t\t{'yes' if a == 'holder' else ''}\t\n")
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
      r.returncode == 0 and json.loads(r.stdout) == {"ok": 7, "no-jar": 1, "failed": 0, "releases": 8},
      r.stdout + r.stderr)
server.shutdown()
server.server_close()
r = cli("fetch", "--releases", tsv, "--cache", CACHE, "--repository", url)
check("a second run reads the cache only", r.returncode == 0 and json.loads(r.stdout)["ok"] == 7, r.stdout + r.stderr)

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
check("a failed build leaves no database", not os.path.exists(os.path.join(TMP, "c.db")))
for word in ("no-jar", "failed"):
    other = os.path.join(TMP, "cache-" + word)
    shutil.copytree(CACHE, other)
    with open(J.status_path(other, "org.acme:one", "1.9"), "w") as fh:
        json.dump({"spec": "jfp-0", "status": word}, fh)
    kept = os.path.join(TMP, "kept.db")
    shutil.copy(DB1, kept)
    r = cli("index", "--releases", tsv, "--cache", other, "--out", kept)
    check(f"a {word} status of another spec is refused and the old database is kept",
          r.returncode != 0 and "spec" in r.stderr and open(kept, "rb").read() == open(DB1, "rb").read()
          and not [f for f in os.listdir(TMP) if f.endswith(".part")], r.stderr)
check("coordinates cannot share a cache path",
      J.status_path("c", "a__b:c", "1") != J.status_path("c", "a:b__c", "1"))

# the file names a library whose classes are counted for another one
SHARED = library("com/shared/util", 20)


def ask_jar(entries):
    s = J.scan_jar(make_jar(entries))
    return db.query(s["classes"], s["poms"], "x.jar", s["manifest"])


def pom_entry(g, a, v):
    return (f"META-INF/maven/{g}/{a}/pom.properties", f"groupId={g}\nartifactId={a}\nversion={v}\n".encode())


res = ask_jar(SHARED)
check("without a declaration the holder of the classes is the candidate",
      [c["family"] for c in res["candidates"]] == ["org.acme:holder"], res)
res = ask_jar(SHARED + [pom_entry("org.acme", "plain", "1.0")])
x = one(res, "org.acme:plain")
check("the declared library is kept and the holder is suppressed",
      [c["family"] for c in res["candidates"]] == ["org.acme:plain"] and x["versions"] == [("org.acme:plain", "1.0")]
      and not x["declared_coordinate_differs"]
      and any(y["family"] == "org.acme:holder" and y["kept_by"][0][0] == "org.acme:plain" for y in res["suppressed"]),
      res)
mf = ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nImplementation-Vendor-Id: org.acme\r\n"
      b"Implementation-Title: pl\r\n ain\r\n\r\nName: x\r\n")
res = ask_jar(SHARED + [mf])
check("a manifest declaration counts",
      [c["family"] for c in res["candidates"]] == ["org.acme:plain"]
      and [d["source"] for d in res["declared"]] == ["manifest"], res)
x = one(ask_jar(SHARED + library("com/shared/more", 2) + library("org/acme/one", 20)
                + [pom_entry("org.acme", "one", "2.0")]), "org.acme:holder")
check("a candidate the file does not name is marked",
      x and x["declared_coordinate_differs"] == ["org.acme:one"] and x["low_confidence_name"], x)
EXTRA = SHARED + library("com/shared/more", 2)
res = ask_jar(EXTRA + [pom_entry("org.acme", "plain", "1.0")])
check("a holder with two classes of its own stays beside the declared library",
      sorted(c["family"] for c in res["candidates"]) == ["org.acme:holder", "org.acme:plain"]
      and one(res, "org.acme:holder")["low_confidence_name"] and not res["suppressed"], res)
res = ask_jar(SHARED + [pom_entry("org.acme", "plain", "1.0"), pom_entry("org.acme", "holder", "3.0")])
check("two declared libraries are each decided on their own",
      sorted(c["family"] for c in res["candidates"]) == ["org.acme:holder", "org.acme:plain"]
      and not any(c["declared_coordinate_differs"] for c in res["candidates"]), res)
x = one(ask_jar(SHARED[:10] + [pom_entry("org.acme", "plain", "1.0")]), "org.acme:plain")
check("the score of a restored library is kept apart from the per-version score",
      x and x["score"] is None and x["restored_score"] == 1.0, x)
res = ask_jar(SHARED + [mf])
check("a manifest without a version is not a version mismatch",
      not res["candidates"][0]["declared_version_differs"], res)
x = one(ask_jar(LIB_2), "org.acme:lib")
check("a file that declares nothing is not marked",
      x and not x["declared_coordinate_differs"] and not x["low_confidence_name"], x)

check("a cross-build suffix a manifest title leaves out is not another name",
      J.without_build("co.fs2:fs2-io_2.12") == "co.fs2:fs2-io" and J.without_build("org.acme:lib") == "org.acme:lib")

other_name = os.path.join(TMP, "other-name")
os.makedirs(other_name)
open(os.path.join(other_name, "app.war"), "wb").write(make_jar(
    [("WEB-INF/lib/a.jar", make_jar(LIB_2 + [pom_entry("com.other", "thing", "9")]))]))
d = {"components": []}
J.apply(db, d, other_name)
pp = {p["name"]: p["value"] for c in d["components"] for p in c["properties"]}
check("a component the file does not name has no version",
      [c["name"] for c in d["components"]] == ["lib"] and "version" not in d["components"][0]
      and d["components"][0]["purl"] == "pkg:maven/org.acme/lib"
      and "declared-coordinate-differs" in pp["bomlens:javaFingerprintWarnings"]
      and "low-name-confidence" in pp["bomlens:javaFingerprintWarnings"]
      and pp["bomlens:declaredCoordinate"] == "com.other:thing", d)
def applied(name, entries, components=()):
    d = os.path.join(TMP, name)
    os.makedirs(d)
    open(os.path.join(d, "p.jar"), "wb").write(make_jar(entries))
    doc = {"components": list(components)}
    J.apply(db, doc, d)
    return [(c["name"], c.get("version")) for c in doc["components"][len(components):]], doc


got, d = applied("named-tree", SHARED + [pom_entry("org.acme", "plain", "1.0")])
pp = {p["name"]: p["value"] for c in d["components"] for p in c["properties"]}
check("the declared library is added and the holder is not",
      got == [("plain", "1.0")] and pp.get("bomlens:javaFingerprintDeclaredScore") == "1.0"
      and "bomlens:javaFingerprintScore" not in pp, d)
got, d = applied("named-extra", EXTRA + [pom_entry("org.acme", "plain", "1.0")])
check("a holder with classes of its own is added without a version",
      got == [("holder", None), ("plain", "1.0")], d)
got, d = applied("named-present", SHARED + [pom_entry("org.acme", "plain", "1.0")],
                 [{"name": "plain", "purl": "pkg:maven/org.acme/plain@1.0"}])
check("a declared library the SBOM already has is not added again", got == [], d)

got, d = applied("both-declared", SHARED + [pom_entry("org.acme", "plain", "1.0"),
                                            pom_entry("org.acme", "holder", "3.0")])
check("declared libraries the SBOM does not have are all added",
      sorted(n for n, _ in got) == ["holder", "plain"], d)

# classes that only two releases of the declared library have together do not remove the holder
TSV2 = os.path.join(TMP, "releases2.tsv")
CACHE2 = os.path.join(TMP, "cache2")
shutil.copytree(CACHE, CACHE2)
two = make_jar(library("com/shared/util", 16) + library("com/shared/more", 2))
digest = hashlib.sha256(two).hexdigest()
J.write_atomic(J.fp_path(CACHE2, digest),
               gzip.compress(json.dumps(J.scan_jar(two)).encode()))
J.write_atomic(J.status_path(CACHE2, "org.acme:plain", "2.0"),
               json.dumps({"spec": J.SPEC, "status": "ok", "sha256": digest}).encode())
open(TSV2, "w").write(open(tsv).read() + "org.acme\tplain\t2.0\t2021-01-01\t\t\t\n")
DB3 = os.path.join(TMP, "two.db")
r = cli("index", "--releases", TSV2, "--cache", CACHE2, "--out", DB3)
built = r.returncode == 0 and ("org.acme:plain", "2.0") in sqlite3.connect(DB3).execute(
    "select coord.coord, version.version from version join coord on coord.id = version.coord").fetchall()
check("the two-release database is built with plain 2.0", built, r.stderr)
if built:
    first, db = db, J.DB(DB3)
    res = ask_jar(EXTRA + [pom_entry("org.acme", "plain", "1.0")])
    check("a holder stays when no single release of the declared library has all its classes",
          sorted(c["family"] for c in res["candidates"]) == ["org.acme:holder", "org.acme:plain"]
          and one(res, "org.acme:holder")["low_confidence_name"] and not res["suppressed"], res)
    got, d = applied("two-releases", EXTRA + [pom_entry("org.acme", "plain", "1.0")])
    check("that holder is added without a version",
          sorted(n for n, _ in got) == ["holder", "plain"] and ("holder", None) in got, d)
    db = first

# score boundaries, on a database small enough to set the numbers: one release with `own` keys of
# which the jar holds `held`
def scored(own, held):
    d = J.DB(DB1)
    d.versions = lambda f: [(0, "1", own)]
    d.paths = lambda f: set()
    d.coord = {0: ("g:a", 0, True)}
    rows = {i: (2, 1) for i in range(held)}
    res = d.evaluate(0, rows, set(rows), [])
    return res["matched"] >= J.MIN_CLASSES and res["score"] >= J.MIN_SCORE, d.report(0, res)


check("the score threshold is 0.1", scored(100, 10)[0] and not scored(101, 10)[0])
check("a score under 0.2 is marked low",
      scored(100, 19)[1]["low_confidence_name"] and not scored(100, 20)[1]["low_confidence_name"])

# two releases that match the same number of keys, each with one key the other lacks
TIE = os.path.join(TMP, "tie")
os.makedirs(TIE)
d = J.DB(DB1)
d.versions = lambda f: [(0, "1", 12), (0, "2", 12), (1, "3", 12)]
d.paths = lambda f: {"p"}
d.coord = {0: ("g:a", 0, True), 1: ("g:hidden", 0, False)}
d.name = {0: "g:a"}
rows = {i: (2, 0b111) for i in range(12)}
rows[12], rows[13] = (0, 0b001), (0, 0b110)
res = d.report(0, d.evaluate(0, rows, set(range(12)), [(13, "p")]))
check("tied releases keep their own conflict and extra keys, incomplete coordinates left out",
      [(c["version"], c["conflict"] > 0, c["extra_keys"]) for c in res["candidates"]]
      == [("1", True, 1), ("2", False, 1)] and res["versions_hidden_for"] == ["g:hidden"], res)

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
fresh = os.path.join(TMP, "fresh.json")
empty = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []})
open(fresh, "w").write(empty)
os.environ.pop(J.ENV_DB, None)
r = cli("apply", fresh, tree)
check("apply does nothing without a database", r.returncode == 0 and open(fresh).read() == empty, r.stderr)


def names_after(components, root):
    d = {"components": list(components)}
    J.apply(db, d, root)
    return sorted(c["name"] for c in d["components"][len(components):])


check("a component with the group and name is not added again",
      names_after([{"group": "org.acme", "name": "lib", "version": "1"}], tree) == ["one", "part"])
check("the same name in another group is a different library",
      names_after([{"group": "com.other", "name": "lib", "purl": "pkg:maven/com.other/lib@1"}], tree)
      == ["lib", "one", "part"])
other_tree = os.path.join(TMP, "other-tree")
os.makedirs(other_tree)
open(os.path.join(other_tree, "claim.jar"), "wb").write(make_jar(
    [("META-INF/maven/org.acme/lib/pom.properties", b"groupId=org.acme\nartifactId=lib\nversion=1.1\n")]))
open(os.path.join(other_tree, "code.jar"), "wb").write(make_jar(LIB_2))
check("a pom.properties in another archive does not drop a candidate", names_after([], other_tree) == ["lib"])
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
    # Trivy, grype and the CPE step's inputs are recorded, so what each matcher is given can be
    # read. The candidates sit both at the top level and under another component, and one has
    # the name and version of an npm package that does have a finding.
    mkdir -p "$TMP/bin" "$TMP/out"
    cat > "$TMP/bin/trivy" <<SH
#!/bin/sh
out=""; last=""
while [ \$# -gt 0 ]; do [ "\$1" = "--output" ] && out="\$2"; last="\$1"; shift; done
[ -n "\$out" ] || exit 0
cp "\$last" "$TMP/trivy-input.json"
cat > "\$out" <<J
{"Results":[{"Target":"t","Vulnerabilities":[{"VulnerabilityID":"CVE-2000-0001","PkgName":"lib",
"InstalledVersion":"1.1","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:npm/lib@1.1"}}]}]}
J
SH
    cat > "$TMP/bin/grype" <<SH
#!/bin/sh
for a in "\$@"; do case "\$a" in sbom:*) cp "\${a#sbom:}" "$TMP/grype-input.json" ;; esac; done
echo '{"matches":[]}'
SH
    chmod +x "$TMP/bin/trivy" "$TMP/bin/grype"
    jq '.components as $c
        | .components = [$c[] | select(.name == "one")]
          + [{type:"application", name:"app", version:"1", components:[$c[] | select(.name == "lib")]}]
          + [$c[] | select(.name == "part")]
          + [{type:"library", name:"lib", version:"1.1", purl:"pkg:npm/lib@1.1"},
             {type:"library", name:"mv", version:"3", purl:"pkg:maven/g/mv@3"}]
        | .metadata = {component: {type:"application", name:"demo", version:"1"}}' \
        "$TMP/applied.json" > "$TMP/out/demo_bom.json"
    run_security() {
        PATH="$TMP/bin:$PATH" SECURITY_ENRICH=false BOMLENS_GO_VULNDB=false GRYPE_BIN="$TMP/bin/grype" \
            bash "$LIB/scan-security.sh" "$TMP/out/demo_bom.json" "$TMP/out/demo" demo >"$TMP/sec.log" 2>&1
    }
    run_security
    leaked='[.. | objects | select(any(.properties[]?; .value == "java-class-fingerprint"))] | length'
    if [ -s "$TMP/trivy-input.json" ] && [ "$(jq "$leaked" "$TMP/trivy-input.json")" = 0 ] \
       && jq -e 'any(.components[]; .name == "app")' "$TMP/trivy-input.json" >/dev/null; then
        pass "Trivy is not given the candidates, nested ones included"
    else fail "the Trivy input holds the candidates" "$(tail -5 "$TMP/sec.log")"; fi
    if [ -s "$TMP/grype-input.json" ] && [ "$(jq "$leaked" "$TMP/grype-input.json")" = 0 ]; then
        pass "grype is not given the candidates"
    else fail "the grype input holds the candidates" "$(tail -15 "$TMP/sec.log")"; fi
    got="$(jq -c '[.UncheckedComponents.Components[] | select(.Reason == "class-fingerprint") | .Name] | sort' "$TMP/out/demo_security.json")"
    if [ "$got" = '["lib","part"]' ]; then
        pass "a candidate stays listed beside another ecosystem's package of the same name and version"
    else fail "the candidates are missing from the unchecked list" "$got"; fi
    SCAN_MODE=SOURCE bash "$LIB/generate-risk-report.sh" "$TMP/out/demo" demo >"$TMP/risk.log" 2>&1
    if [ -f "$TMP/out/demo_risk-report.md" ] && grep -q 'part.*[Cc]lass fingerprint' "$TMP/out/demo_risk-report.md" \
       && grep -q 'lib.*[Cc]lass fingerprint' "$TMP/out/demo_risk-report.md"; then
        pass "the risk report lists the candidates as not checked"
    else fail "the risk report does not list the candidates" "$(tail -20 "$TMP/risk.log"; grep -i fingerprint "$TMP/out/"*.md)"; fi
    # The mark written with a JSON escape, on the root component and on a nested one.
    cat > "$TMP/out/demo_bom.json" <<'J'
{"bomFormat":"CycloneDX","specVersion":"1.6",
 "metadata":{"component":{"type":"application","name":"root","version":"1",
   "properties":[{"name":"bomlens:identifiedBy","value":"java-class-finger\u0070rint"}]}},
 "components":[{"type":"application","name":"app","version":"1","components":[
   {"type":"library","name":"deep","properties":[{"name":"bomlens:identifiedBy","value":"java-class-finger\u0070rint"}]}]}]}
J
    rm -f "$TMP/trivy-input.json" "$TMP/grype-input.json"
    run_security
    if [ -s "$TMP/trivy-input.json" ] && [ "$(jq "$leaked" "$TMP/trivy-input.json")" = 0 ] \
       && [ -s "$TMP/grype-input.json" ] && [ "$(jq "$leaked" "$TMP/grype-input.json")" = 0 ] \
       && jq -e '.metadata.component == null' "$TMP/trivy-input.json" >/dev/null; then
        pass "an escaped mark and a marked root component are taken out"
    else fail "a marked component reached a matcher" "$(cat "$TMP/trivy-input.json" 2>&1)"; fi
    cp "$TMP/applied.json" "$TMP/out/demo_bom.json"
    # A filter that fails must leave the matchers unrun.
    REAL_JQ="$(command -v jq)"
    cat > "$TMP/bin/jq" <<SH
#!/bin/sh
for a in "\$@"; do case "\$a" in *"def strip:"*) exit 5 ;; esac; done
exec "$REAL_JQ" "\$@"
SH
    chmod +x "$TMP/bin/jq"
    rm -f "$TMP/trivy-input.json" "$TMP/grype-input.json"
    run_security
    rm -f "$TMP/bin/jq"
    if [ ! -e "$TMP/trivy-input.json" ] && [ ! -e "$TMP/grype-input.json" ] \
       && jq -e '.ScanError.Message | test("class fingerprint")' "$TMP/out/demo_security.json" >/dev/null \
       && grep -q 'WARN:.*no vulnerability matcher is run' "$TMP/sec.log"; then
        pass "no matcher runs when the candidates cannot be taken out"
    else fail "a matcher ran on the unfiltered SBOM" "$(tail -5 "$TMP/sec.log")"; fi
    if command -v cyclonedx >/dev/null 2>&1 || [ -n "${CYCLONEDX_CLI:-}" ] || [ "${BOMLENS_CDX_SCHEMA:-}" = 1 ]; then
        if cdxout=$(bash "$ROOT_DIR/scripts/check-cdx-schema.sh" "$TMP/applied.json" 2>&1); then
            pass "an SBOM with candidates validates against the CycloneDX 1.6 schema"
        else fail "an SBOM with candidates fails the CycloneDX schema" "$cdxout"; fi
    else
        echo "  SKIP: CycloneDX CLI not available (set BOMLENS_CDX_SCHEMA=1 to download the pinned one)"
    fi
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
