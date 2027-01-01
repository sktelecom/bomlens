#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Java class fingerprints: find Java libraries in jar, war and ear files by the classes they hold.

This is candidate detection. A result says that a library is present; its versions are a list of
(coordinate, version) candidates, never a statement of which one shipped, and no vulnerability is
matched from them.

Usage:
  javafp.py fingerprint FILE...
  javafp.py fetch --releases TSV --cache DIR [--repository URL] [--workers 4] [--retries 3] [--keep-jars]
  javafp.py discover --releases TSV --cache DIR [--min 3]
  javafp.py index --releases TSV --cache DIR --out DB
  javafp.py scan --db DB FILE...
  javafp.py apply [--db DB] [--unpacked-tree] [--extra-tree DIR LABEL]... SBOM ROOT

`apply` adds the libraries found under ROOT (a folder, or one jar/war/ear) to a CycloneDX SBOM,
leaving out the ones the SBOM or a jar's pom.properties already names. The database is the one
given with --db, or BOMLENS_JAVA_FINGERPRINT_DB.

Order in results: libraries by family name; tied releases by version, release date and coordinate
(database order); `suppressed` by removed keys, most first, then name; `kept_by` by key count,
most first, then name.

The release list (TSV with a header line) has these columns:
  groupId, artifactId, version   the release
  released                       release date (YYYY-MM-DD), may be empty
  family                         optional: a common name for several coordinates of one library
  origin                         optional `yes`: the coordinate is a library others copy
  index                          optional `no`: the release exists but is not fetched; the versions
                                 of a coordinate with such a row are not reported
List every release of a coordinate; versions are only reported for a coordinate whose releases all
have been fetched.

Database (schema 1):
  meta(key, value)                             schema=1, fingerprint_spec=jfp-3
  family(id, name)
  coord(id, family, coord, planned, succeeded, nojar, failed, full)
  version(family, ord, coord, version, released, ndist)     primary key (family, ord)
  cls(rkey, family, flags, versions blob)      primary key (rkey, family), without rowid
  famfile(family, path)                        primary key (family, path), without rowid
cls.flags: 1 eligible (not trivial, generated or JDK), 2 holder after origin preference,
4 eligible, but the key is attributed to another family. versions is a bitmap over version.ord.

Fingerprint spec jfp-3: key of a class = blake2b-64(reloc-hash || last three path segments of the
class name). reloc-hash = blake2b-64 of the NUL-joined token list of the class (constant-pool
indexes resolved, debug data dropped, attributes other than Code, ConstantValue and BootstrapMethods
ignored):
  * type references (class names, descriptors, method types) lose their package;
  * a string constant loses its package only when the whole string is a dotted or slashed name that
    either has three or more segments and starts with a package root (com, org, io, shaded, ...), or
    names a package (or an ancestor) of a type the same class refers to; this includes the
    [Lpkg.Name; array form. Relocation rewrites such strings; host names and messages are kept;
  * dynamic constants and invokedynamic include their bootstrap method.
Only base classes are fingerprinted; META-INF/versions/N layers are counted apart.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import re
import sqlite3
import statistics
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

SPEC = "jfp-3"
SCHEMA = "1"
ENV_DB = "BOMLENS_JAVA_FINGERPRINT_DB"
IDENTIFIED_BY = "java-class-fingerprint"

# parse limits
MAX_ENTRIES = 200_000            # zip entries per jar
MAX_CLASS = 8 << 20              # bytes per class file
MAX_TOTAL = 1 << 30              # decompressed class bytes per jar
MAX_RESOLVE = 1_000_000          # constant resolutions per class
MAX_INSTRUCTIONS = 1_000_000     # instructions per class
MAX_EXPANDED = 64 << 20          # characters produced while resolving constants and tokens, per class
MAX_DIRECTORY = 64 << 20         # central directory of one archive
MAX_MANIFEST = 1 << 20
# nested archives (war, ear, fat jar)
MAX_DEPTH = 3
MAX_NESTED = 5_000               # nested archives per file
MAX_NESTED_BYTES = 256 << 20     # one nested archive
MAX_NESTED_TOTAL = 1 << 30       # all nested archives of one file
MAX_ARCHIVE_FILES = 20_000       # archives read by one `apply`
MAX_DOWNLOAD = 600 << 20

ARCHIVES = (".jar", ".war", ".ear")
# --------------------------------------------------------------------------- fingerprint

CP_OPS = {0x13: 2, 0x14: 2, **{o: 2 for o in range(0xb2, 0xb9)}, 0xb9: 4, 0xba: 4,
          0xbb: 2, 0xbd: 2, 0xc0: 2, 0xc1: 2, 0xc5: 3}
ARGS = {0x10: 1, 0x11: 2, 0x84: 2, 0xa9: 1, 0xbc: 1, **{o: 1 for o in range(0x15, 0x1a)},
        **{o: 1 for o in range(0x36, 0x3b)}}
BRANCH = {*range(0x99, 0xa9), 0xc6, 0xc7}
DESC_PKG = re.compile(r"L(?:[^;<>/\[()]+/)+")
ROOTS = frozenset("com org net io de ch uk fr nl se it jp cn kr ru edu gov me co dev app javax jakarta "
                  "shade shaded shadow relocated repackaged antlr groovy kotlin scala okhttp3 okio".split())
ARRAY_NAME = re.compile(r"^(\[+L)([^;]+)(;)$")
NAME_LIKE = re.compile(r"^(?:[A-Za-z_$][\w$\-]*[./])+(?:[A-Za-z_$*][\w$\-]*)?$")


def h8(b):
    return hashlib.blake2b(b, digest_size=8).digest()


def s64(b):
    return int.from_bytes(b, "big", signed=True)


def class_key(reloc, name):
    """64-bit index key from the reloc hash (signed int) and the internal class name."""
    tail = "/".join(name.split("/")[-3:]).encode("utf-8", "surrogatepass")
    return s64(h8(reloc.to_bytes(8, "big", signed=True) + tail))


def mutf8(b):
    """Class-file modified UTF-8: NUL is C0 80, supplementary characters are two 3-byte surrogates."""
    s = b.replace(b"\xc0\x80", b"\x00").decode("utf-8", "surrogatepass")
    if any("\ud800" <= c <= "\udfff" for c in s):
        s = s.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")
    return s


def strip_type(name):
    """Class constant: a/b/C or [La/b/C;"""
    if name.startswith("["):
        return DESC_PKG.sub("L", name)
    return name.rsplit("/", 1)[-1]


def strip_desc(d):
    return DESC_PKG.sub("L", d)


class Bad(ValueError):
    pass


class Tokens(list):
    """The token list of one class; `charge` counts every token against the expansion limit."""

    def __init__(self, charge):
        super().__init__()
        self.charge = charge

    def append(self, item):
        self.charge(item)
        super().append(item)

    def __iadd__(self, items):
        for item in items:
            self.append(item)
        return self


def parse(d):
    """-> (class name, token list, instruction count, access flags)"""
    n_bytes = len(d)

    def u1(p):
        return d[p]

    def u2(p):
        if p + 2 > n_bytes:
            raise Bad("truncated")
        return (d[p] << 8) | d[p + 1]

    def u4(p):
        if p + 4 > n_bytes:
            raise Bad("truncated")
        return int.from_bytes(d[p:p + 4], "big")

    if d[:4] != b"\xca\xfe\xba\xbe":
        raise Bad("magic")
    n, p, i = u2(8), 10, 1
    cp = [None] * n
    while i < n:
        t = u1(p); p += 1
        if t == 1:
            l = u2(p)
            if p + 2 + l > n_bytes:
                raise Bad("truncated")
            cp[i] = (t, mutf8(d[p + 2:p + 2 + l])); p += 2 + l
        elif t in (3, 4):
            cp[i] = (t, d[p:p + 4].hex()); p += 4
        elif t in (5, 6):
            cp[i] = (t, d[p:p + 8].hex()); p += 8; i += 1
        elif t in (7, 8, 16, 19, 20):
            cp[i] = (t, u2(p)); p += 2
        elif t == 15:
            cp[i] = (t, u1(p), u2(p + 1)); p += 3
        elif t in (9, 10, 11, 12, 17, 18):
            cp[i] = (t, u2(p), u2(p + 2)); p += 4
        else:
            raise Bad("constant tag")
        i += 1

    def utf(i):
        e = cp[i]
        if not e or e[0] != 1:
            raise Bad("utf8 index")
        return e[1]

    def cname(i):
        e = cp[i]
        if not e or e[0] != 7:
            raise Bad("class index")
        return utf(e[1])

    # packages of the types this class refers to, for the string rule
    pkgs = set()
    for e in cp:
        if not e:
            continue
        if e[0] == 7:
            nm = utf(e[1])
            names = [nm] if not nm.startswith("[") else [m[1:] for m in DESC_PKG.findall(nm + ";")]
            pkgs.update(x.rstrip("/").rsplit("/", 1)[0] for x in names if "/" in x)
        elif e[0] == 12:
            pkgs.update(m[1:-1] for m in DESC_PKG.findall(utf(e[2])))
        elif e[0] == 16:
            pkgs.update(m[1:-1] for m in DESC_PKG.findall(utf(e[1])))
    pkgs = {p_ for p_ in pkgs if "/" in p_}

    prefixes = set()
    for q in pkgs:
        seg = q.split("/")
        prefixes.update("/".join(seg[:n]) for n in range(1, len(seg) + 1))

    def string(s):
        if ("." not in s and "/" not in s) or len(s) > 512:
            return s
        m = ARRAY_NAME.match(s)          # Class.forName form of an array type: [Lpkg.Name;
        head, body, tail = m.groups() if m else ("/" if s.startswith("/") else "", s.lstrip("/"), "")
        if not NAME_LIKE.match(body):
            return s
        parts = body.replace(".", "/").rstrip("/").split("/")
        pk = parts if body.endswith((".", "/")) else parts[:-1]
        # a package name starts with a package root (a host name ends with it), or names a package
        # (or an ancestor of one) of a type the class refers to
        if (len(parts) >= 3 and parts[0] in ROOTS) or "/".join(pk) in prefixes:
            return head + parts[-1] + tail
        return s

    bsm_raw = []
    budget = [MAX_RESOLVE, MAX_EXPANDED]

    def charge(text):
        budget[1] -= len(text) + 1
        if budget[1] < 0:
            raise Bad("too large when expanded")
        return text

    def res(i, depth=0, stack=()):
        return charge(resolve(i, depth, stack))

    def resolve(i, depth, stack):
        """Resolved, package-independent text of a constant-pool entry."""
        budget[0] -= 1
        if budget[0] < 0:
            raise Bad("too complex")
        if i == 0:
            return ""
        e = cp[i]
        if e is None:
            raise Bad("constant index")
        if i in stack or depth > 8:
            return "cycle"
        t = e[0]
        if t == 1:
            return e[1]
        if t in (3, 4, 5, 6):
            return e[1]
        if t == 7:
            return strip_type(utf(e[1]))
        if t == 8:
            return "S" + string(utf(e[1]))
        if t == 16:
            return strip_desc(utf(e[1]))
        if t in (19, 20):
            return utf(e[1])
        if t == 15:
            return f"H{e[1]} {res(e[2], depth + 1, stack + (i,))}"
        if t == 12:
            return f"{utf(e[1])} {strip_desc(utf(e[2]))}"
        if t in (9, 10, 11):
            return f"{res(e[1])} {res(e[2])}"
        # 17 dynamic, 18 invokedynamic
        boot = ""
        if e[1] < len(bsm_raw):
            ref, args = bsm_raw[e[1]]
            boot = " ".join(res(a, depth + 1, stack + (i,)) for a in (ref, *args))
        return f"D[{boot}] {res(e[2])}"

    def attrs(p):
        out = []
        c = u2(p); p += 2
        for _ in range(c):
            name, l = utf(u2(p)), u4(p + 2)
            if p + 6 + l > n_bytes:
                raise Bad("attribute length")
            out.append((name, p + 6, l)); p += 6 + l
        return out, p

    access, this, sup, ni = u2(p), u2(p + 2), u2(p + 4), u2(p + 6); p += 8
    ifaces = [u2(p + 2 * k) for k in range(ni)]; p += 2 * ni
    members = []
    for _ in range(2):
        c = u2(p); p += 2
        ms = []
        for _ in range(c):
            f, nm, ds = u2(p), u2(p + 2), u2(p + 4)
            a, p = attrs(p + 6)
            ms.append((f, nm, ds, a))
        members.append(ms)
    cattrs, p = attrs(p)
    for name, q, l in cattrs:
        if name == "BootstrapMethods":
            c = u2(q); q += 2
            for _ in range(c):
                ref, na = u2(q), u2(q + 2); q += 4
                bsm_raw.append((ref, [u2(q + 2 * k) for k in range(na)])); q += 2 * na

    fullname = cname(this)
    # interfaces are ordered by their package-free names, so relocation does not reorder them
    tok = Tokens(charge)
    tok += [str(access), res(this), res(sup)]
    tok += sorted(res(x) for x in ifaces)
    ninsn = 0
    for f, nm, ds, a in members[0]:
        cv = next((res(u2(q)) for name, q, l in a if name == "ConstantValue"), "")
        tok += ["F", str(f), utf(nm), strip_desc(utf(ds)), cv]
    for f, nm, ds, a in members[1]:
        tok += ["M", str(f), utf(nm), strip_desc(utf(ds))]
        for name, q, l in a:
            if name != "Code":
                continue
            clen = u4(q + 4); s = q + 8
            # the code and its exception table lie inside the Code attribute
            if l < 10 or clen > l - 10 or s + clen + 2 + 8 * u2(s + clen) > q + l:
                raise Bad("code length")
            code = d[s:s + clen]
            ins, off = [], 0

            def num(at, width=4):
                if at + width > clen:
                    raise Bad("instruction")
                return int.from_bytes(code[at:at + width], "big", signed=True)

            while off < clen:
                op = code[off]; start = off; off += 1
                arg = None
                if op == 0x12:
                    arg = ("c", code[off]); off += 1; op = 0x13
                elif op in CP_OPS:
                    w = CP_OPS[op]
                    arg = ("c", (code[off] << 8) | code[off + 1])
                    if op == 0xc5:
                        arg = ("cn", arg[1], code[off + 2])
                    off += w
                elif op in BRANCH:
                    arg = ("j", start + num(off, 2)); off += 2
                elif op in (0xc8, 0xc9):
                    arg = ("j", start + num(off)); off += 4
                elif op in (0xaa, 0xab):
                    off += (-off) % 4
                    tg = [start + num(off)]; off += 4
                    keys_ = []
                    if op == 0xaa:
                        lo = num(off); off += 4; hi = num(off); off += 4
                        if hi < lo or (hi - lo + 1) * 4 > clen - off:
                            raise Bad("switch size")
                        keys_ = [lo, hi]
                        for _ in range(hi - lo + 1):
                            tg.append(start + num(off)); off += 4
                    else:
                        c = num(off); off += 4
                        if c < 0 or c * 8 > clen - off:
                            raise Bad("switch size")
                        for _ in range(c):
                            keys_.append(num(off)); off += 4
                            tg.append(start + num(off)); off += 4
                    arg = ("s", tg, keys_)
                elif op == 0xc4:
                    w = 5 if code[off] == 0x84 else 3
                    arg = ("r", code[off:off + w].hex()); off += w
                else:
                    w = ARGS.get(op, 0)
                    arg = ("r", code[off:off + w].hex()) if w else None
                    off += w
                if off > clen:
                    raise Bad("instruction")
                if ninsn + len(ins) >= MAX_INSTRUCTIONS:
                    raise Bad("too many instructions")
                ins.append((start, op, arg))
            pos = {o: k for k, (o, _, _) in enumerate(ins)}
            pos[clen] = len(ins)
            ninsn += len(ins)
            for _, op, arg in ins:
                tok.append(str(op))
                if arg is None:
                    continue
                if arg[0] == "c":
                    tok.append(res(arg[1]))
                elif arg[0] == "cn":
                    tok += [res(arg[1]), str(arg[2])]
                elif arg[0] == "j":
                    tok.append(str(pos.get(arg[1], -1)))
                elif arg[0] == "s":
                    tok.append(f"{[pos.get(x, -1) for x in arg[1]]}{arg[2]}")
                else:
                    tok.append(arg[1])
            e = s + clen
            for k in range(u2(e)):
                b = e + 2 + 8 * k
                tok += ["X", str(pos.get(u2(b), -1)), str(pos.get(u2(b + 2), -1)),
                        str(pos.get(u2(b + 4), -1)), res(u2(b + 6))]
    return fullname, tok, ninsn, access


def fingerprint(d):
    """-> (reloc hash as signed int, class name, instruction count, access flags)"""
    name, tok, ninsn, access = parse(d)
    return s64(h8("\0".join(tok).encode("utf-8", "surrogatepass"))), name, ninsn, access




# --------------------------------------------------------------------------- jars

def pom_properties(z, info):
    """(coordinate, version) of one META-INF/maven/**/pom.properties, or None."""
    p = dict(line.split("=", 1) for line in z.read(info).decode("utf-8", "replace").splitlines()
             if "=" in line and not line.startswith("#"))
    g, a = p.get("groupId", "").strip(), p.get("artifactId", "").strip()
    return (f"{g}:{a}", p.get("version", "").strip()) if g and a else None


def manifest_coordinate(text):
    """(coordinate, version) that the main section of a MANIFEST.MF declares, or None. Only
    Implementation-Vendor-Id (groupId) with Implementation-Title (artifactId) counts."""
    attrs = {}
    for line in re.split(r"\r?\n\r?\n", text, maxsplit=1)[0].replace("\r\n ", "").replace("\n ", "").splitlines():
        key, sep, value = line.partition(":")
        if sep:
            attrs[key.strip().lower()] = value.strip()
    g, a = attrs.get("implementation-vendor-id", ""), attrs.get("implementation-title", "")
    if "." in g and COORD_PART.match(g) and COORD_PART.match(a):
        return f"{g}:{a}", attrs.get("implementation-version", "")
    return None


def open_archive(data):
    """ZipFile of an archive (bytes or path). The entry count is checked on the central directory
    first: ZipFile builds an object for every entry as soon as it is opened."""
    fh = io.BytesIO(data) if isinstance(data, bytes) else open(data, "rb")
    try:
        end = zipfile._EndRecData(fh)
        if end is not None:
            size, location = end[zipfile._ECD_SIZE], end[zipfile._ECD_LOCATION]
            if size > MAX_DIRECTORY:
                raise Bad("too many entries")
            start = max(0, location - size - 128)   # 128: the zip64 end records
            fh.seek(start)
            if fh.read(location - start).count(b"PK\x01\x02") > MAX_ENTRIES:
                raise Bad("too many entries")
    finally:
        if not isinstance(data, bytes):
            fh.close()
    return zipfile.ZipFile(io.BytesIO(data) if isinstance(data, bytes) else data)


def scan_jar(data):
    """data: archive bytes or path.
    -> {"spec", "classes": [[entry path, reloc, class name, ninsn, access]] (base layer, one per path),
        "versioned": {layer: count}, "errors": {kind: count}, "poms": {coord: version},
        "manifest": {coord: version}}"""
    classes, seen, versioned, errors, poms, total = [], set(), {}, {}, {}, 0
    manifest = {}

    def fail(kind):
        errors[kind] = errors.get(kind, 0) + 1

    try:
        archive = open_archive(data)
    except Bad as e:
        fail(str(e))
        return {"spec": SPEC, "classes": classes, "versioned": versioned, "errors": errors, "poms": poms,
                "manifest": manifest}
    with archive as z:
        for info in z.infolist():
            n = info.filename
            pom = n.startswith("META-INF/maven/") and n.endswith("/pom.properties")
            mf = n == "META-INF/MANIFEST.MF"
            if mf:
                if info.file_size > MAX_MANIFEST:
                    continue
            elif not pom:
                if not n.endswith(".class") or n.endswith(("module-info.class", "package-info.class")):
                    continue
                if n.startswith("META-INF/versions/"):
                    layer = n.split("/")[2]
                    versioned[layer] = versioned.get(layer, 0) + 1
                    continue
                if n in seen:
                    continue
                seen.add(n)
                if info.file_size > MAX_CLASS:
                    fail("class too large")
                    continue
            elif info.file_size > 65536:
                continue
            # charged before the read, so a read that fails counts too; a read never returns
            # more than the declared size
            if total + info.file_size > MAX_TOTAL:
                fail("jar too large")
                continue
            total += info.file_size
            try:
                if pom:
                    p = pom_properties(z, info)
                    if p:
                        poms[p[0]] = p[1]
                    continue
                if mf:
                    declared = manifest_coordinate(z.read(info).decode("utf-8", "replace"))
                    if declared:
                        manifest[declared[0]] = declared[1]
                    continue
                with z.open(info) as f:
                    b = f.read(MAX_CLASS + 1)
                if len(b) > MAX_CLASS:
                    fail("class too large")
                    continue
                classes.append([n, *fingerprint(b)])
            except Bad as e:
                fail(str(e))
            except Exception as e:
                fail("pom" if pom else "manifest" if mf else type(e).__name__)
    return {"spec": SPEC, "classes": classes, "versioned": versioned, "errors": errors, "poms": poms,
            "manifest": manifest}


def walk_archive(data, label, errors, depth=0, used=None):
    """Yield (label, bytes) for an archive and every jar, war or ear inside it. Nothing is written
    to disk, so entry names are only labels. Reads that pass a limit are skipped and counted."""
    used = used if used is not None else [0, 0]   # nested archives, nested bytes
    yield label, data
    if depth >= MAX_DEPTH:
        return
    try:
        z = open_archive(data)
    except Exception:   # scan_jar records why the archive cannot be read
        return
    with z:
        for info in z.infolist():
            if info.is_dir() or not info.filename.lower().endswith(ARCHIVES):
                continue
            if used[0] >= MAX_NESTED or info.file_size > MAX_NESTED_BYTES \
                    or used[1] + info.file_size > MAX_NESTED_TOTAL:
                errors["nested archive over limit"] = errors.get("nested archive over limit", 0) + 1
                continue
            used[0] += 1
            used[1] += info.file_size   # charged before the read, so a read that fails counts too
            try:
                with z.open(info) as f:
                    inner = f.read(MAX_NESTED_BYTES + 1)
            except Exception as e:
                errors[type(e).__name__] = errors.get(type(e).__name__, 0) + 1
                continue
            if len(inner) > MAX_NESTED_BYTES:
                errors["nested archive over limit"] = errors.get("nested archive over limit", 0) + 1
                continue
            yield from walk_archive(inner, f"{label}!/{info.filename}", errors, depth + 1, used)


# --------------------------------------------------------------------------- release list and cache

COORD_PART = re.compile(r"^[A-Za-z0-9_+\-][A-Za-z0-9_.+\-]*$")


def read_releases(path):
    """{coord: {"releases": [(version, date, fetch)], "family", "origin"}} from the TSV release list."""
    plan = {}
    with open(path, encoding="utf-8") as fh:
        head = fh.readline().rstrip("\r\n").split("\t")
        missing = [c for c in ("groupId", "artifactId", "version") if c not in head]
        if missing:
            raise ValueError(f"{path}: the header line lacks {', '.join(missing)}")
        for n, line in enumerate(fh, 2):
            if not line.strip():
                continue
            row = dict(zip(head, line.rstrip("\r\n").split("\t")))
            g, a, v = (row.get(c, "").strip() for c in ("groupId", "artifactId", "version"))
            if not all(COORD_PART.match(x) for x in (g, a, v)):
                raise ValueError(f"{path}:{n}: not a release: {g}:{a}:{v}")
            x = plan.setdefault(f"{g}:{a}", {"releases": {}, "family": "", "origin": False})
            x["releases"][v] = (row.get("released", "").strip(), row.get("index", "").strip() != "no")
            x["family"] = row.get("family", "").strip() or x["family"]
            x["origin"] = x["origin"] or row.get("origin", "").strip() == "yes"
    return {c: dict(x, releases=sorted((v, d, f) for v, (d, f) in x["releases"].items()))
            for c, x in plan.items()}


def write_atomic(path, data):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.part"   # downloads of equal jars run side by side
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)


def status_path(cache, coord, version):
    return os.path.join(cache, "status", *coord.split(":"), version + ".json")


def fp_path(cache, sha256):
    return os.path.join(cache, "fp", sha256[:2], sha256 + ".json.gz")


def read_status(cache, coord, version):
    try:
        with open(status_path(cache, coord, version), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def load_fingerprints(cache, sha256):
    with gzip.open(fp_path(cache, sha256), "rt", encoding="utf-8", errors="surrogatepass") as fh:
        r = json.load(fh)
    if r.get("spec") != SPEC:
        raise ValueError(f"fingerprint cache of spec {r.get('spec')}; this reader is {SPEC}")
    return r


def download(url, retries):
    """Body of url, or None when the repository has no such file."""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "bomlens-javafp"})
            with urllib.request.urlopen(req, timeout=120) as r:
                data = r.read(MAX_DOWNLOAD + 1)
            if len(data) > MAX_DOWNLOAD:
                raise ValueError("file over the download limit")
            return data
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if attempt == retries or (e.code < 500 and e.code != 429):
                raise
        except (urllib.error.URLError, OSError):
            if attempt == retries:
                raise
        time.sleep(2 ** attempt)


def fetch_one(job, cache, repository, retries, keep_jars):
    """Fetch and fingerprint one release unless the cache has it. -> status word"""
    coord, version = job
    old = read_status(cache, coord, version)
    if old.get("spec") == SPEC and (old.get("status") == "no-jar"
                                    or old.get("status") == "ok" and os.path.exists(fp_path(cache, old["sha256"]))):
        return old["status"]
    g, a = coord.split(":")
    jar = os.path.join(cache, "jars", g, a, version + ".jar")
    st = {"spec": SPEC}
    try:
        if os.path.exists(jar):
            with open(jar, "rb") as fh:
                data = fh.read()
        else:
            data = download(f"{repository.rstrip('/')}/{g.replace('.', '/')}/{a}/{version}/{a}-{version}.jar", retries)
        if data is None:
            st["status"] = "no-jar"
        else:
            sha = hashlib.sha256(data).hexdigest()
            if not os.path.exists(fp_path(cache, sha)) or old.get("spec") != SPEC:
                r = scan_jar(data)
                body = json.dumps(r, separators=(",", ":")).encode("utf-8", "surrogatepass")
                write_atomic(fp_path(cache, sha), gzip.compress(body, 1))
            if keep_jars:
                write_atomic(jar, data)
            st.update(status="ok", sha256=sha, sha1=hashlib.sha1(data).hexdigest(), size=len(data))
    except Exception as e:  # recorded per release; a later run tries it again
        print(f"[javafp] WARN: {coord}:{version}: {type(e).__name__}: {e}", file=sys.stderr)
        st["status"] = "failed"
    write_atomic(status_path(cache, coord, version), json.dumps(st, sort_keys=True).encode())
    return st["status"]


def cmd_fetch(args):
    plan = read_releases(args.releases)
    jobs = [(c, v) for c, x in sorted(plan.items()) for v, _, fetch in x["releases"] if fetch]
    with ThreadPoolExecutor(max(1, min(args.workers, 8))) as pool:
        results = list(pool.map(lambda j: fetch_one(j, args.cache, args.repository, args.retries,
                                                    args.keep_jars), jobs))
    counts = {s: results.count(s) for s in ("ok", "no-jar", "failed")}
    print(json.dumps(dict(counts, releases=len(jobs))))
    return 1 if counts["failed"] else 0


def cmd_discover(args):
    """Coordinates that pom.properties of at least --min indexed artifacts name and the list lacks."""
    plan = read_releases(args.releases)
    found = defaultdict(set)
    for coord, x in plan.items():
        for v, _, fetch in x["releases"]:
            st = read_status(args.cache, coord, v)
            if fetch and st.get("status") == "ok":
                for other in load_fingerprints(args.cache, st["sha256"])["poms"]:
                    if other not in plan:
                        found[other].add(coord)
    for coord, users in sorted(found.items(), key=lambda x: (-len(x[1]), x[0])):
        if len(users) >= args.min:
            print(f"{coord}\t{len(users)}")
    return 0


# --------------------------------------------------------------------------- index

TRIVIAL, GENERATED, JDK = 1, 2, 4
MAXSET = 6
LIBRARY_JAVAX = tuple(f"javax/{p}/" for p in
                      "servlet mail el persistence validation websocket ws/rs jms inject".split())


def version_key(v):
    return [(0, int(x), "") if x.isdigit() else (-1, 0, x) for x in re.split(r"[.\-_]", v)]


def class_flags(name, ninsn, access):
    return ((TRIVIAL if ninsn == 0 else 0) | (GENERATED if access & 0x1000 or "$$" in name else 0)
            | (JDK if name.startswith(("java/", "javax/")) and not name.startswith(LIBRARY_JAVAX) else 0))


def relocated(name):
    """The class path shows a copy moved under another package (.../shaded/..., .../internal/com/...)."""
    parts = name.split("/")[:-1]
    return (any(p in ("shade", "repackaged", "relocated", "shadow") or "shaded" in p for p in parts)
            or any(p in ("com", "org", "io", "net") for p in parts[2:])
            or any(a == "internal" and b in ("fasterxml", "google", "apache", "okhttp3")
                   for a, b in zip(parts, parts[1:])))


def repackaged(coord):
    g = coord.split(":")[0]
    return g.startswith("org.apache.servicemix.bundles") or ".dependencies" in g or "repackaged" in coord


def load_families(plan, cache):
    by_family = defaultdict(list)
    for c, x in sorted(plan.items()):
        by_family[x["family"] or c].append(c)
    fams = {}
    for f, coords in sorted(by_family.items()):
        vs, shas = [], {}
        for c in coords:
            for v, date, fetch in plan[c]["releases"]:
                st = read_status(cache, c, v) if fetch else {}
                if st and st.get("spec") != SPEC:
                    raise ValueError(f"fingerprint cache of spec {st.get('spec')}; this builder is {SPEC}")
                if st.get("status") == "ok":
                    vs.append((c, v, date))
                    shas[c, v] = st["sha256"]
        vs.sort(key=lambda x: (version_key(x[1]), x[2], x[0]))
        rows, per, moved, inplace, names = {}, [], set(), set(), {}
        for i, (c, v, _) in enumerate(vs):
            classes = load_fingerprints(cache, shas[c, v])["classes"]
            for _, reloc, name, ninsn, access in classes:
                r = class_key(reloc, name)
                (moved if relocated(name) else inplace).add(r)
                row = rows.get(r)
                if row is None:
                    rows[r] = ["/".join(name.split("/")[-3:]), class_flags(name, ninsn, access), 1 << i]
                    names[r] = name
                else:
                    row[2] |= 1 << i
            per.append(len(classes))
        if rows:
            fams[f] = {"versions": vs, "rows": rows, "nclass": per, "moved": moved, "inplace": inplace,
                       "names": names, "coords": coords, "named_family": any(plan[c]["family"] for c in coords),
                       "origin": any(plan[c]["origin"] for c in coords),
                       "repack": all(repackaged(c) for c in coords)}
    return fams


# A cross-build suffix (Scala, native, Scala.js): it and everything after it is dropped.
BUILD_SUFFIX = re.compile(r"_(?:2\.\d|3|native[\d.]|sjs\d)")
VARIANT = re.compile(r"jdk\w+|debug|ext|lts8on|jakarta")


def without_build(coord):
    """coord without a cross-build suffix, which a manifest title usually leaves out."""
    m = BUILD_SUFFIX.search(coord.split(":")[1])
    return coord[:coord.index(":") + 1 + m.start()] if m else coord


def base_name(family):
    """artifactId without JDK, Scala and variant suffixes: only renamed or variant artifacts merge."""
    a = family.split(":")[-1]
    a = a.removeprefix("org.apache.servicemix.bundles.")
    m = BUILD_SUFFIX.search(a)
    if m:
        a = a[:m.start()]
    parts = a.split("-")
    while len(parts) > 1 and VARIANT.fullmatch(parts[-1]):
        parts.pop()
    return "-".join(parts)


def relate(fams):
    """Group renamed or variant artifacts, and record which groups embed a copy of which."""
    inv = defaultdict(list)
    for f, x in fams.items():
        for r in x["rows"]:
            inv[r].append(f)
    shared = defaultdict(int)
    for fs in inv.values():
        if 1 < len(fs) <= 30:
            for i, a in enumerate(fs):
                for b in fs[i + 1:]:
                    shared[a, b] += 1
    size = {f: statistics.median(x["nclass"]) for f, x in fams.items()}
    parent = {}

    def find(x):
        while x in parent:
            x = parent[x]
        return x

    embeds = []
    for (a, b), n in sorted(shared.items()):
        if n < 5:
            continue
        ca, cb = n >= 0.6 * size[a], n >= 0.6 * size[b]
        if ca and cb and base_name(a) == base_name(b) and max(size[a], size[b]) <= 1.3 * min(size[a], size[b]):
            if find(a) != find(b):
                parent[find(b)] = find(a)
        elif cb and size[a] > 1.3 * size[b]:
            embeds.append((a, b))  # a contains a copy of b
        elif ca and size[b] > 1.3 * size[a]:
            embeds.append((b, a))
    group = {f: find(f) for f in fams}
    emb = defaultdict(set)
    for a, b in embeds:
        if group[a] != group[b]:
            emb[group[a]].add(group[b])
    return group, emb


def merge(fams, group):
    members = defaultdict(list)
    for f, g in group.items():
        members[g].append(f)
    out = {}
    for g, ms in members.items():
        g = next((m for m in ms if ":" not in m), g)  # keep the given family name
        if len(ms) == 1:
            out[g] = fams[g]
            continue
        vs = sorted((v + (m, i) for m in ms for i, v in enumerate(fams[m]["versions"])),
                    key=lambda x: (version_key(x[1]), x[2], x[0]))
        pos = {(x[3], x[4]): n for n, x in enumerate(vs)}
        rows = {}
        for m in ms:
            for k, (p, fl, bm) in fams[m]["rows"].items():
                row = rows.setdefault(k, [p, fl, 0])
                i = 0
                while bm:
                    if bm & 1:
                        row[2] |= 1 << pos[m, i]
                    bm >>= 1
                    i += 1
        out[g] = {"versions": [x[:3] for x in vs], "rows": rows}
    return out


def owns_namespace(coord, name):
    """The class path lives in the namespace of the artifact's groupId (or artifactId)."""
    g, a = coord.split(":")

    def norm(s):
        return s.lower().replace("-", "").replace("_", "")

    path = norm(name)
    parts = norm(g).split(".")
    if len(parts) >= 2 and path.startswith("/".join(parts) + "/"):
        return True
    art = norm(a).split(".")[0]
    if len(parts) == 1:   # single-word groupIds such as cglib, ognl
        return f"/{parts[0]}/" in "/" + path and path.split("/")[0] in (parts[0], "net", "org", "com")
    return len(art) >= 5 and art in path.split("/")[:3] and path.startswith("/".join(parts[:2]) + "/")


def attribute(fams, emb):
    """{key: families that keep it} after preferring the library a shared class comes from."""
    hold = defaultdict(list)
    for f, x in fams.items():
        for r in x["rows"]:
            hold[r].append(f)
    owners = {}
    for r, s in hold.items():
        if len(s) > 1:
            s = [f for f in s if not fams[f]["repack"]] or s
            s = [f for f in s if r not in fams[f]["moved"]] or s
            ss = set(s)
            s = [f for f in s if not emb.get(f, set()) & ss] or s
            s = [f for f in s if any(owns_namespace(c, fams[f]["names"][r]) for c in fams[f]["coords"])] or s
            s = [f for f in s if fams[f]["origin"]] or s
        if len(s) <= MAXSET:
            owners[r] = set(s)
    return owners


def write_index(path, plan, cache, fams, owners):
    """Write the database beside path and rename it over path once it is complete."""
    tmp = f"{path}.{os.getpid()}.part"
    if os.path.exists(tmp):
        os.remove(tmp)
    try:
        fill_index(tmp, plan, cache, fams, owners)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def fill_index(path, plan, cache, fams, owners):
    db = sqlite3.connect(path)
    db.executescript("""
      pragma page_size=4096; pragma journal_mode=off; pragma synchronous=off;
      create table meta(key text primary key, value text) without rowid;
      create table family(id integer primary key, name text);
      create table coord(id integer primary key, family integer, coord text unique,
        planned integer, succeeded integer, nojar integer, failed integer, full integer);
      create table version(family integer, ord integer, coord integer, version text, released text,
        ndist integer, primary key(family, ord)) without rowid;
      create table cls(rkey integer, family integer, flags integer, versions blob,
        primary key(rkey, family)) without rowid;
      create table famfile(family integer, path text, primary key(family, path)) without rowid;""")
    db.executemany("insert into meta values(?,?)", [("fingerprint_spec", SPEC), ("schema", SCHEMA)])
    cid = 0
    for fid, name in enumerate(sorted(fams)):
        x = fams[name]
        ids = {}
        for c in sorted({v[0] for v in x["versions"]}):
            releases = plan[c]["releases"]
            st = [read_status(cache, c, v).get("status") for v, _, fetch in releases if fetch]
            ok, nojar = st.count("ok"), st.count("no-jar")
            failed = len(st) - ok - nojar
            full = len(st) == len(releases) and not failed
            db.execute("insert into coord values(?,?,?,?,?,?,?,?)",
                       (cid, fid, c, len(releases), ok, nojar, failed, int(full)))
            ids[c] = cid
            cid += 1
        nd = [0] * len(x["versions"])
        rows, paths = [], set()
        for r, (tail, fl, bm) in sorted(x["rows"].items()):
            out = 0
            if not fl & (TRIVIAL | GENERATED | JDK):
                kept = name in owners.get(r, ())
                out = 1 | (2 if kept else 4)
                if kept and len(owners[r]) == 1:
                    m, i = bm, 0
                    while m:
                        nd[i] += m & 1
                        m >>= 1
                        i += 1
            paths.add(tail)
            rows.append((r, fid, out, bm.to_bytes((bm.bit_length() + 7) // 8, "little")))
        db.execute("insert into family values(?,?)", (fid, name))
        db.executemany("insert into version values(?,?,?,?,?,?)",
                       ((fid, i, ids[c], v, d, nd[i]) for i, (c, v, d) in enumerate(x["versions"])))
        db.executemany("insert into cls values(?,?,?,?)", rows)
        db.executemany("insert into famfile values(?,?)", ((fid, p) for p in sorted(paths)))
    db.commit()
    db.execute("vacuum")
    db.close()


def build_index(releases, cache, out):
    plan = read_releases(releases)
    fams = load_families(plan, cache)
    group, emb = relate(fams)
    named = {g: f for f, g in group.items() if ":" not in f}
    emb = {named.get(k, k): {named.get(v, v) for v in vs} for k, vs in emb.items()}
    g_of = {f: named.get(group[f], group[f]) for f in fams}
    origin = {g_of[f] for f, x in fams.items()
              if not x["repack"] and (x["named_family"] or (x["origin"] and len(emb.get(g_of[f], ())) < 3))}
    repack = {g_of[f] for f, x in fams.items() if x["repack"]} \
        - {g_of[f] for f, x in fams.items() if not x["repack"]}
    inplace, moved, names, coords = defaultdict(set), defaultdict(set), defaultdict(dict), defaultdict(list)
    for f, x in fams.items():
        g = g_of[f]
        inplace[g] |= x["inplace"]
        moved[g] |= x["moved"]
        names[g].update(x["names"])
        coords[g] += x["coords"]
    fams = merge(fams, group)
    for f, x in fams.items():
        x["moved"] = moved[f] - inplace[f]
        x["names"], x["coords"] = names[f], coords[f]
        x["origin"], x["repack"] = f in origin, f in repack
    write_index(out, plan, cache, fams, attribute(fams, emb))
    return {"families": len(fams), "releases": sum(len(x["versions"]) for x in fams.values()),
            "bytes": os.path.getsize(out)}


def cmd_index(args):
    print(json.dumps(build_index(args.releases, args.cache, args.out)))
    return 0


# --------------------------------------------------------------------------- reader

# cross join fixes the order: the jar's keys are looked up in cls by its primary key.
SQL_HITS = "select c.rkey, c.family, c.flags, c.versions from q cross join cls c on c.rkey = q.rkey"
MIN_CLASSES, MIN_SCORE, LOW_NAME = 10, 0.1, 0.2


class DB:
    def __init__(self, path):
        if not os.path.isfile(path):
            raise ValueError(f"no fingerprint database at {path}")
        self.c = sqlite3.connect(f"file:{urllib.parse.quote(os.path.abspath(path))}?mode=ro", uri=True)
        meta = dict(self.c.execute("select key, value from meta"))
        if meta.get("fingerprint_spec") != SPEC or meta.get("schema") != SCHEMA:
            raise ValueError(f"database has schema {meta.get('schema')}, spec {meta.get('fingerprint_spec')}; "
                             f"this reader needs schema {SCHEMA}, spec {SPEC}")
        self.c.execute("create temp table q(rkey integer primary key)")
        self.name = dict(self.c.execute("select id, name from family"))
        self.coord = {i: (c, f, bool(full)) for i, f, c, full in
                      self.c.execute("select id, family, coord, full from coord")}
        self.coord_family = {v[0]: v[1] for v in self.coord.values()}
        self._ver, self._path = {}, {}

    def versions(self, f):
        if f not in self._ver:
            self._ver[f] = self.c.execute(
                "select coord, version, ndist from version where family=? order by ord", (f,)).fetchall()
        return self._ver[f]

    def paths(self, f):
        if f not in self._path:
            self._path[f] = {p for p, in self.c.execute("select path from famfile where family=?", (f,))}
        return self._path[f]

    def evaluate(self, f, rows, take, keys):
        """Best (coordinate, version) candidates of family f. take: keys only f holds;
        rows: key -> (flags, bitmap); keys: the jar's (key, path) pairs."""
        vs = self.versions(f)
        md, ma = [0] * len(vs), [0] * len(vs)
        for r, (_, bm) in rows.items():
            d, i = r in take, 0
            while bm:
                if bm & 1:
                    ma[i] += 1
                    md[i] += d
                bm >>= 1
                i += 1
        if not vs:
            return None
        top = max(zip(md, ma))
        tied = [i for i in range(len(vs)) if (md[i], ma[i]) == top]
        score = {i: md[i] / vs[i][2] if vs[i][2] else 0.0 for i in tied}
        paths = self.paths(f)
        tails = defaultdict(set)
        for r, p in keys:
            if r in rows:
                tails[p].add(r)
        cands = []
        for i in tied:
            bit = 1 << i
            inside = {r for r, (_, bm) in rows.items() if bm & bit}
            # paths the family knows, present in the jar with a key this candidate does not have,
            # whoever owns that key
            bad = sum(1 for r, p in keys if p in paths and r not in inside)
            cands.append({"coord_id": vs[i][0], "version": vs[i][1], "matched": md[i], "score": score[i],
                          "conflict": bad / (bad + len(inside)) if inside else 1.0,
                          "extra_keys": len(rows) - len(inside)})
        return {"matched": top[0], "score": max(score.values()), "union_matched": len(take),
                "candidates": cands, "duplicate_path_keys": sum(1 for s in tails.values() if len(s) > 1)}

    def report(self, f, res):
        """Hide the versions of incomplete coordinates and attach the warnings."""
        coords, versions, hidden = [], [], []
        for x in res["candidates"]:
            coord, _, full = self.coord[x["coord_id"]]
            if coord not in coords:
                coords.append(coord)
            if full:
                versions.append((coord, x["version"]))
            elif coord not in hidden:
                hidden.append(coord)
        best = res.pop("candidates")
        res["family"] = self.name[f]
        # the tied releases one by one, in database order; incomplete coordinates are left out
        res["candidates"] = [{"coordinate": self.coord[x["coord_id"]][0], "version": x["version"],
                              "matched": x["matched"], "score": x["score"], "conflict": x["conflict"],
                              "extra_keys": x["extra_keys"]} for x in best if self.coord[x["coord_id"]][2]]
        res["coords"] = coords
        res["versions"] = versions
        res["versions_hidden_for"] = hidden
        res["conflict"] = min(x["conflict"] for x in best)
        res["low_confidence_name"] = res["score"] < LOW_NAME
        # code the best candidates do not explain: another version, a mixture, or a release not indexed
        res["mixture_possible"] = (res["union_matched"] > res["matched"] or min(x["extra_keys"] for x in best) > 0
                                   or res["duplicate_path_keys"] > 0)
        res["version_may_be_missing"] = bool(res["conflict"] > 0 or res["mixture_possible"] or hidden)
        res["declared_version_differs"] = []
        return res

    def query(self, classes, poms=None, filename=None, manifest=None):
        """classes: [[entry path, reloc, class name, ninsn, access]] from scan_jar.
        -> {"candidates": [...], "declared": [...], "suppressed": [...]}"""
        keys, seen = [], set()
        for path, reloc, name, _, _ in classes:
            if path not in seen:
                seen.add(path)
                keys.append((class_key(reloc, name), "/".join(name.split("/")[-3:])))
        self.c.execute("delete from q")
        self.c.executemany("insert or ignore into q values(?)", ((r,) for r, _ in keys))
        hit, holders = defaultdict(dict), defaultdict(set)
        for r, f, fl, bm in self.c.execute(SQL_HITS):
            hit[f][r] = (fl, int.from_bytes(bm, "little"))
            if fl & 2:
                holders[r].add(f)
        uniq = {f: {r for r in rows if holders.get(r) == {f}} for f, rows in hit.items()}
        done = {}
        for f, rows in sorted(hit.items()):
            if len(uniq[f]) >= MIN_CLASSES:
                res = self.evaluate(f, rows, uniq[f], keys)
                # the threshold applies to the best single (coordinate, version), not the family union
                if res and res["matched"] >= MIN_CLASSES and res["score"] >= MIN_SCORE:
                    done[f] = self.report(f, res)
        poms, manifest = poms or {}, manifest or {}
        named = set(poms) | set(manifest)
        restored, suppressed = self.restore_declared(named, hit, uniq, done, keys)
        # families whose matched code was attributed to other families by origin preference
        for f, rows in sorted(hit.items()):
            removed = [r for r, (fl, _) in rows.items() if fl & 4]
            if f not in done and len(removed) >= MIN_CLASSES \
                    and not any(x["family"] == self.name[f] for x in suppressed):
                kept = defaultdict(int)
                for r in removed:
                    for g in holders.get(r, ()):
                        kept[g] += 1
                suppressed.append({"family": self.name[f], "removed_keys": len(removed), "own_keys": len(uniq[f]),
                                   "kept_by": sorted(((self.name[g], n) for g, n in kept.items()),
                                                     key=lambda x: (-x[1], x[0]))[:3]})
        suppressed.sort(key=lambda x: (-x["removed_keys"], x["family"]))
        claims = self.declared(poms, manifest, filename, hit, uniq, done, keys, restored)
        # The code alone cannot tell an older release apart when a newer one explains every class,
        # so a disagreement with the artifact's own metadata is reported next to the candidates.
        for f, res in done.items():
            res["declared_version_differs"] = [
                (d["coord"], d["version"], d["source"]) for d in claims
                if d["version"] and self.coord_family.get(d["coord"]) == f and d["code"]
                and not d["code"]["declared_version_among_best"]]
            # The artifact names itself and this candidate is none of those names. An archive
            # that declares no coordinate is not marked: a candidate with no warning keeps its version.
            own = set(res["coords"])
            differs = bool(named) and not (named & own or set(manifest) & {without_build(c) for c in own})
            res["declared_coordinate_differs"] = sorted(named) if differs else []
            res["low_confidence_name"] = res["low_confidence_name"] or differs
        return {"candidates": list(done.values()), "declared": claims, "suppressed": suppressed}

    def restore_declared(self, named, hit, uniq, done, keys):
        """A library the archive names, whose classes origin preference gave to another family, is
        reported. Separately, a family the archive does not name is dropped when one best-matching
        release of such a named library has every class it was matched by; otherwise it stays.
        Changes done. -> (restored family ids, suppressed entries)"""
        declared = sorted({self.coord_family[c] for c in named if c in self.coord_family})
        restored = set()
        for f in declared:
            rows = hit.get(f, {})
            if f in done or sum(1 for fl, _ in rows.values() if fl & 4) < MIN_CLASSES:
                continue
            eligible = {r for r, (fl, _) in rows.items() if fl & 1}
            res = self.evaluate(f, rows, eligible, keys)
            if not res or res["matched"] < MIN_CLASSES:
                continue
            # no release counts these classes as its own, so this is not the per-version score:
            # it is the share of the file's classes of this library that the best release has
            res["score"] = res["matched"] / len(eligible)
            for c in res["candidates"]:
                c["score"] = res["score"]
            res = done[f] = self.report(f, res)
            res["restored_score"], res["score"] = res["score"], None
            for c in res["candidates"]:
                c["restored_score"], c["score"] = c["score"], None
            restored.add(f)
        # the classes of each best-matching release of a named library, release by release
        best = {}
        for f in declared:
            if f not in done:
                continue
            rows = hit[f]
            take = {r for r, (fl, _) in rows.items() if fl & 1} if f in restored else uniq[f]
            releases = self.versions(f)
            tied = {(x["coord_id"], x["version"]) for x in self.evaluate(f, rows, take, keys)["candidates"]
                    if self.coord[x["coord_id"]][0] in named}
            best[f] = [{r for r, (_, bm) in rows.items() if bm >> i & 1}
                       for i, v in enumerate(releases) if (v[0], v[1]) in tied]
        suppressed = []
        for g in sorted(done):
            if g in declared:
                continue
            for f in declared:
                rows = hit.get(f, {})
                if uniq[g] and any(uniq[g] <= keys_of for keys_of in best.get(f, ())) \
                        and any(rows[r][0] & 4 for r in uniq[g]):
                    del done[g]
                    suppressed.append({"family": self.name[g], "removed_keys": len(uniq[g]), "own_keys": 0,
                                       "kept_by": [(self.name[f], len(uniq[g]))]})
                    break
        return restored, suppressed

    def declared(self, poms, manifest, filename, hit, uniq, done, keys, restored):
        """Artifacts named by pom.properties, the manifest or the file name, kept apart from what
        the code shows."""
        claims = [(c, v, "pom.properties") for c, v in sorted(poms.items())]
        claims += [(c, v, "manifest") for c, v in sorted(manifest.items()) if c not in poms]
        if filename:
            m = re.match(r"(.+?)-(\d[\w.\-]*?)(?:-(?:sources|jar-with-dependencies|all|shaded))?\.[jwe]ar$",
                         os.path.basename(filename))
            if m:
                named = sorted(c for c in self.coord_family if c.split(":")[1] == m[1])
                claims += [(c, m[2], "file name") for c in named or [f"?:{m[1]}"]]
        out = []
        for c, v, source in claims:
            f = self.coord_family.get(c)
            x = {"coord": c, "version": v, "source": source, "in_index": f is not None, "code": None}
            if f is not None and f in hit:
                rows = hit[f]
                eligible = {r for r, (fl, _) in rows.items() if fl & 1}
                res = self.evaluate(f, rows, uniq[f] if f in done and f not in restored else eligible, keys)
                if res:
                    best = res.get("candidates", [])
                    x["code"] = {"reported": f in done, "eligible_keys_matched": len(eligible),
                                 "own_keys": len(uniq[f]),
                                 "declared_version_among_best": any(
                                     self.coord[y["coord_id"]][0] == c and y["version"] == v for y in best)}
            out.append(x)
        return out


def scan_file(db, path, cache=None, label=None):
    """Results for one archive and the archives inside it: [{"jar", "classes", ..., "candidates",
    "declared", "suppressed", "poms"}]. cache: {sha256: result}, shared between files."""
    cache = {} if cache is None else cache
    label = label or path
    if os.path.getsize(path) > MAX_TOTAL:
        return [{"jar": label, "errors": {"file too large": 1}, "candidates": [], "declared": [],
                 "suppressed": [], "poms": {}, "classes": 0, "versioned_classes": {}}]
    with open(path, "rb") as fh:
        data = fh.read()
    errors, out = {}, []
    for name, blob in walk_archive(data, label, errors):
        sha = hashlib.sha256(blob).hexdigest()
        inner = name.split("!/")[-1]
        key = (sha, os.path.basename(inner))
        if key not in cache:
            try:
                s = scan_jar(blob)
            except Exception as e:  # not a zip file, or a damaged one
                s = {"classes": [], "versioned": {}, "errors": {type(e).__name__: 1}, "poms": {},
                     "manifest": {}}
            r = db.query(s["classes"], s["poms"], inner, s["manifest"]) if s["classes"] or s["poms"] \
                else {"candidates": [], "declared": [], "suppressed": []}
            cache[key] = dict(r, classes=len(s["classes"]), errors=s["errors"], poms=s["poms"],
                              versioned_classes=s["versioned"])
        out.append(dict(cache[key], jar=name))
    if errors and out:
        out[0] = dict(out[0], errors={**out[0]["errors"], **errors})
    return out


def cmd_fingerprint(args):
    for path in args.files:
        print(json.dumps(dict(scan_jar(path), file=path)))
    return 0


def cmd_scan(args):
    db = DB(args.db)
    cache, out = {}, []
    for path in args.files:
        out += scan_file(db, path, cache)
    for x in out:
        del x["poms"]
    print(json.dumps({"spec": SPEC, "files": out}, ensure_ascii=False))
    return 0


# --------------------------------------------------------------------------- SBOM

MARKER = re.compile(r"_extract/|\.extracted/")
SKIP_DIRS = {".git", "node_modules", ".gradle"}
MAX_PROPERTY_ITEMS = 100
MAX_OCCURRENCES = 20


def find_archives(root):
    if os.path.isfile(root):
        return [root] if root.lower().endswith(ARCHIVES) else []
    found = []
    # The container stores a root filesystem scan left out (container-stores.sh),
    # one path per line relative to the scanned root. Split on "\n" only:
    # splitlines() also breaks on \v, \f, \x1c-\x1e, U+0085, U+2028 and U+2029.
    stores = {os.path.normpath(os.path.join(root, rel))
              for rel in os.environ.get("BOMLENS_CONTAINER_STORES_EXCLUDED", "").split("\n") if rel}
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs
                         if d not in SKIP_DIRS and os.path.normpath(os.path.join(base, d)) not in stores)
        for f in sorted(files):
            p = os.path.join(base, f)
            if f.lower().endswith(ARCHIVES) and os.path.isfile(p) and not os.path.islink(p):
                found.append(p)
    return found


def identified(components):
    """(coordinates, artifact names) the SBOM already names. A component with a group is compared
    as group:artifact; a name alone counts only for a Java component with no group."""
    coords, names, todo = set(), set(), list(components)
    while todo:
        c = todo.pop()
        if not isinstance(c, dict):
            continue
        todo += c.get("components") or []
        purl = c.get("purl") or ""
        group, name = c.get("group"), c.get("name")
        java = any(p.get("name") == "syft:package:type" and str(p.get("value", "")).startswith(("java", "jenkins"))
                   for p in c.get("properties") or [] if isinstance(p, dict))
        if purl.startswith("pkg:maven/"):
            parts = re.split(r"[@?#]", purl[len("pkg:maven/"):])[0].split("/")
            if len(parts) == 2:
                coords.add(":".join(urllib.parse.unquote(x) for x in parts))
                continue
            java = True
        elif purl:
            if not java:
                continue
        if group and name:
            coords.add(f"{group}:{name}")
        elif java and name:
            names.add(str(name).lower())
    return coords, names


def warnings_of(res):
    w = []
    for key, word in (("low_confidence_name", "low-name-confidence"), ("mixture_possible", "mixture-possible"),
                      ("version_may_be_missing", "version-may-be-missing"),
                      ("versions_hidden_for", "version-hidden"),
                      ("declared_version_differs", "declared-version-differs"),
                      ("declared_coordinate_differs", "declared-coordinate-differs")):
        if res[key]:
            w.append(word)
    return w


def component(coord, found):
    """One CycloneDX component from every result that names coord first."""
    g, a = coord.split(":")
    results = [r for r, _ in found]
    coords = sorted({c for r in results for c in r["coords"]})
    versions = sorted({tuple(v) for r in results for v in r["versions"]}, key=lambda v: (v[0], version_key(v[1])))
    warnings = sorted({w for r in results for w in warnings_of(r)})
    if len({tuple(tuple(v) for v in r["versions"]) for r in results}) > 1:
        warnings.append("differs-between-files")
    version = versions[0][1] if len(versions) == 1 and len(coords) == 1 and not warnings else None
    def best(key):
        found_scores = [r[key] for r in results if r.get(key) is not None]
        return round(min(1.0, max(found_scores)), 2) if found_scores else None

    score, restored_score = best("score"), best("restored_score")
    confidence = score if score is not None else restored_score

    def listed(items):
        return ",".join(items[:MAX_PROPERTY_ITEMS])

    props = [("bomlens:identifiedBy", IDENTIFIED_BY), ("bomlens:javaFingerprintSpec", SPEC),
             ("bomlens:javaFingerprintMatchedClasses", str(max(r["matched"] for r in results))),
             ("bomlens:javaFingerprintConflict", str(round(max(r["conflict"] for r in results), 3)))]
    for name, value in (("bomlens:javaFingerprintScore", score),
                        ("bomlens:javaFingerprintDeclaredScore", restored_score)):
        if value is not None:
            props.append((name, str(value)))
    if versions:
        props.append(("bomlens:versionCandidates", listed(list(dict.fromkeys(v for _, v in versions)))))
        props.append(("bomlens:coordinateVersionCandidates", listed([f"{c}:{v}" for c, v in versions])))
    if len(coords) > 1:
        props.append(("bomlens:coordinateCandidates", listed(coords)))
    hidden = sorted({c for r in results for c in r["versions_hidden_for"]})
    if hidden:
        props.append(("bomlens:versionsHiddenFor", listed(hidden)))
    declared = sorted({f"{c}:{v} ({s})" for r in results for c, v, s in r["declared_version_differs"]})
    if declared:
        props.append(("bomlens:declaredVersion", listed(declared)))
    other = sorted({c for r in results for c in r["declared_coordinate_differs"]})
    if other:
        props.append(("bomlens:declaredCoordinate", listed(other)))
    if warnings:
        props.append(("bomlens:javaFingerprintWarnings", ",".join(warnings)))
    paths = list(dict.fromkeys(p for _, p in found))
    purl = "pkg:maven/" + "/".join(urllib.parse.quote(x, safe=".-_") for x in (g, a))
    if version:
        purl += "@" + urllib.parse.quote(version, safe=".-_")
    comp = {"bom-ref": f"{IDENTIFIED_BY}:{coord}", "type": "library", "group": g, "name": a, "purl": purl,
            "properties": [{"name": n, "value": v} for n, v in props],
            "evidence": {"identity": [{"field": "purl", "confidence": confidence, "methods": [
                {"technique": "binary-analysis", "confidence": confidence, "value": "class fingerprints"}]}],
                "occurrences": [{"location": p} for p in paths[:MAX_OCCURRENCES]]}}
    if version:
        comp["version"] = version
    return comp


def apply(db, doc, root, unpacked_tree=False, extra_trees=()):
    """Add to doc the libraries found under root, and under each (tree, label) of extra_trees, that
    it does not name. A file of an extra tree is named as if the tree sat at label under root (a
    container store scan-firmware.sh moved out of a root filesystem). -> number added"""
    comps = doc.get("components")
    if comps is None:
        comps = doc["components"] = []
    files = [(p, root, "") for p in find_archives(root)]
    for tree, where in extra_trees or ():
        if os.path.isdir(tree):
            files += [(p, tree, where.strip("/")) for p in find_archives(tree)]
    if len(files) > MAX_ARCHIVE_FILES:
        print(f"[javafp] WARN: {len(files)} archives; the first {MAX_ARCHIVE_FILES} are read", file=sys.stderr)
        files = files[:MAX_ARCHIVE_FILES]
    cache, results, failed = {}, [], 0
    for path, top, where in files:
        label = os.path.relpath(path, top) if os.path.isdir(top) else os.path.basename(path)
        label = label.replace(os.sep, "/")
        if where:
            label = where + "/" + label
        if unpacked_tree:
            label = MARKER.split(label)[-1]
        try:
            results += scan_file(db, path, cache, label)
        except (OSError, MemoryError) as e:
            failed += 1
            print(f"[javafp] WARN: cannot read {label} ({type(e).__name__})", file=sys.stderr)
    coords, names = identified(comps)
    found = defaultdict(list)
    for r in results:
        for res in r["candidates"]:
            # only the SBOM leaves a library out: a declaration in the file does not show
            # that an earlier step listed it
            if any(c in coords or c.split(":")[1].lower() in names for c in res["coords"]):
                continue
            found[res["coords"][0]].append((res, r["jar"]))
    comps.extend(component(c, found[c]) for c in sorted(found))
    errors = sum(n for r in results for n in r["errors"].values())
    print(f"[javafp] {len(files)} archive(s) read, {len(found)} component(s) added from class fingerprints"
          f"{f', {errors} parse failure(s)' if errors else ''}{f', {failed} unreadable' if failed else ''}.",
          file=sys.stderr)
    return len(found)


def cmd_apply(args):
    db_path = args.db or os.environ.get(ENV_DB, "")
    if not db_path:
        return 0
    db = DB(db_path)
    with open(args.sbom, encoding="utf-8") as fh:
        doc = json.load(fh)
    if apply(db, doc, args.root, args.unpacked_tree, args.extra_tree or ()):
        write_atomic(args.sbom, (json.dumps(doc, indent=2) + "\n").encode())
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="javafp.py", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    def command(name, func, *options):
        s = sub.add_parser(name)
        for flags, kwargs in options:
            s.add_argument(*flags, **kwargs)
        s.set_defaults(func=func)

    def opt(*flags, **kwargs):
        return flags, kwargs

    releases = opt("--releases", required=True)
    cache = opt("--cache", required=True)
    files = opt("files", nargs="+")
    command("fingerprint", cmd_fingerprint, files)
    command("fetch", cmd_fetch, releases, cache, opt("--repository", default="https://repo1.maven.org/maven2"),
            opt("--workers", type=int, default=4), opt("--retries", type=int, default=3),
            opt("--keep-jars", action="store_true"))
    command("discover", cmd_discover, releases, cache, opt("--min", type=int, default=3))
    command("index", cmd_index, releases, cache, opt("--out", required=True))
    command("scan", cmd_scan, opt("--db", required=True), files)
    command("apply", cmd_apply, opt("--db"), opt("--unpacked-tree", action="store_true"),
            opt("--extra-tree", nargs=2, action="append", metavar=("DIR", "LABEL")),
            opt("sbom"), opt("root"))
    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, sqlite3.DatabaseError) as e:
        print(f"[javafp] ERROR: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
