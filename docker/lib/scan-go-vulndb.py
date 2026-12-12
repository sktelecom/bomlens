#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# scan-go-vulndb.py: match the Go modules of a CycloneDX SBOM against the Go
# vulnerability database (vuln.go.dev, OSV records with GO- ids) and write the
# findings no other engine reported as a Trivy-shaped sidecar for
# scan-security.sh to merge.
#
# Usage: scan-go-vulndb.py [--bundled] <sbom.json> <out_prefix> <vulndb> [report.json ...]
#        scan-go-vulndb.py --fetch <out.zip>     (image build: bundle the snapshot)
#   --bundled      <vulndb> is the snapshot in the image, which may be replaced
#                  for this scan when it is old (see below)
#   <vulndb>       the database export: vulndb.zip from https://vuln.go.dev, or
#                  a folder holding its index/db.json and ID/GO-*.json
#   report.json    results already in hand (Trivy's _security.json, another
#                  engine's sidecar), in the .Results[].Vulnerabilities[] shape
#   writes <out_prefix>_security_govulndb.json
#
# Exit codes: 0 the sidecar was written (it may list no finding, and
# GoVulnDB.Components is 0 when no Go version could be read), 11 the SBOM has
# no pkg:golang purl with a version (no sidecar), 3 the database could not be
# read (no sidecar), 2 usage or an unreadable SBOM. The outcome also goes to
# the file BOMLENS_GO_VULNDB_STATUS_FILE names, when set, as JSON
# {"status": "ok"|"degraded"|"failed"|"no_input", "detail": ...}.
#
# Database age: a database older than BOMLENS_GO_VULNDB_MAX_AGE_DAYS (7) days
# misses what was published since. The age counts from when the export was
# taken from its source: the time --fetch or a download wrote beside it in
# <export>.fetched (the source's Last-Modified, else the download time), else
# the file's modification time (index/db.json in an unpacked folder). The
# export's own date, index/db.json "modified", is when an advisory last
# changed; vuln.go.dev publishes the export daily even when that date stays
# put, so it only counts when it is the later of the two. When
# it is the bundled snapshot and the scan is not offline (TRIVY_OFFLINE_SCAN or
# TRIVY_SKIP_DB_UPDATE), a newer export is downloaded from BOMLENS_GO_VULNDB_URL
# (default https://vuln.go.dev/vulndb.zip, 60 s) into a temporary folder that
# is removed at exit, checked as the image build checks it, and read instead.
# Otherwise the old database is read and the step is reported as degraded. A
# database the caller named is never replaced.
#
# Matching:
#   - a component is a Go module when its purl is pkg:golang/<module path>@<v>;
#     pkg:github/golang/go@<go release> is the standard library (stdlib), the
#     form go-components.py writes in a generated SBOM;
#     the path is compared with affected[].package.name, ignoring case
#   - a component whose path is one of affected[].ecosystem_specific.imports[]
#     .path is a package of that module and is matched against the module's
#     ranges; a record that lists the component's own path as a module is
#     judged on that entry only
#   - versions are compared as semantic versions, without the leading "v":
#     build metadata such as +incompatible is ignored, as semver orders it,
#     and a pseudo-version is an ordinary pre-release; the standard library
#     (stdlib) and toolchain take Go release names (go1.21.3, go1.22rc1) too,
#     without what a build appends (go1.21.3 X:boringcrypto, -vendor)
#   - a record that lists one module in several entries is judged on all of
#     them; the fixed version given is the smallest one above the installed
#     version that no entry still marks as affected
#   - affected[].ranges are evaluated as OSV specifies (introduced, fixed,
#     last_affected); a withdrawn record is skipped
#
# Merging: a finding's id is the record's CVE alias, else its GHSA alias, else
# its GO id, the same choice assess-reachability.py makes, so a --reachability
# judgement applies to it. A record any of whose ids (GO, CVE, GHSA) a report
# already lists for the same component is not written again, and two records
# that share an id for one component are written once. Go records carry no
# severity: one that another finding in the reports rates under a shared id
# takes that rating, otherwise it is UNKNOWN.
#
# The database is read in place (a zip member or a file under the folder is
# opened by its own name, nothing is extracted). The only network use is the
# download of an old bundled snapshot's replacement described above.
import atexit
import io
import json
import os
import re
import shutil
import signal
import sys
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import unquote

DEFAULT_URL = "https://vuln.go.dev/vulndb.zip"
DEFAULT_MAX_AGE_DAYS = 7
# Beside an export: {"taken": "<UTC time>", "url": "<source>"}.
TAKEN_SUFFIX = ".fetched"
DOWNLOAD_TIMEOUT = 60
BUILD_DOWNLOAD_TIMEOUT = 120
# The export is about 3.6 MB (2026-11).
MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024
EXPORT_NAME = re.compile(r"^(index/(db|modules|vulns)\.json|ID/GO-[0-9]{4}-[0-9]+\.json)$")
GO_VULN_URL = "https://pkg.go.dev/vuln/"
DATA_SOURCE = {"ID": "go-vulndb", "Name": "The Go Vulnerability Database", "URL": GO_VULN_URL}
RECORD_NAME = re.compile(r"^ID/GO-[0-9]{4}-[0-9]+\.json$")
# A record is a few KB; the whole export is about 7 MB unpacked (2026-11).
MAX_RECORD_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
SEMVER = re.compile(r"^v?([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?"
                    r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
GO_RELEASE = re.compile(r"^go([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?(?:(alpha|beta|rc)([0-9]+))?(?:[-+].*)?$")
GO_RELEASE_PRE = re.compile(r"^(alpha|beta|rc)\.[0-9]+$")
# The modules whose versions are Go releases.
GO_RELEASE_PATHS = ("stdlib", "toolchain")


class DatabaseError(Exception):
    pass


# ---- versions ----------------------------------------------------------------

def parse_semver(v):
    """(major, minor, patch, prerelease identifiers or None), or None."""
    m = SEMVER.match(v or "")
    if not m:
        return None
    pre = None
    if m.group(4) is not None:
        pre = []
        for ident in m.group(4).split("."):
            if ident == "":
                return None
            pre.append((0, int(ident), "") if ident.isdigit() else (1, 0, ident))
        pre = tuple(pre)
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0), pre)


def compare(a, b):
    """semver precedence of two parsed versions: -1, 0, 1."""
    if a[:3] != b[:3]:
        return -1 if a[:3] < b[:3] else 1
    pa, pb = a[3], b[3]
    if pa == pb:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    for x, y in zip(pa, pb):
        if x != y:
            return -1 if x < y else 1
    return (len(pa) > len(pb)) - (len(pa) < len(pb))


def stdlib_version(v):
    """A stdlib or toolchain version as the semver the database uses, or None.

    Takes Go release names (go1.21.3, go1.22rc1) and semvers (v1.21.3,
    1.21.0-rc.2). What a build appends is dropped: the part after the first
    space (go1.21.3 X:boringcrypto) and a vendor suffix after the release
    (go1.21.3-bigcorp, 1.21.3-bigcorp), as Go releases have no pre-release
    other than alpha, beta and rc."""
    v = (v or "").strip().split(" ", 1)[0]
    m = GO_RELEASE.match(v)
    if m:
        out = "%s.%s.%s" % (m.group(1), m.group(2) or "0", m.group(3) or "0")
        if m.group(4):
            out += "-%s.%s" % (m.group(4), m.group(5))
        return out
    m = SEMVER.match(v)
    if not m:
        return None
    out = "%s.%s.%s" % (m.group(1), m.group(2) or "0", m.group(3) or "0")
    if m.group(4) and GO_RELEASE_PRE.match(m.group(4)):
        out += "-" + m.group(4)
    return out


def module_version(path, version):
    """The version of a component as compared with the database (a string)."""
    if path in GO_RELEASE_PATHS:
        return stdlib_version(version)
    return version[1:] if version[:1] == "v" else version


def fixed_version(ver, entries):
    """The smallest fixed version above ver that no entry still marks as
    affected, or None. A record can list one module in several entries (one
    range each, GO-2025-3540 for go-redis/v9): a fix in one entry can sit
    inside another entry's range, and that is not a version to move to."""
    cands = {}
    for aff in entries:
        for val in in_ranges(ver, aff)[1]:
            cands.setdefault(val, parse_semver(val))
    for val in sorted(cands, key=lambda x: _Key(cands[x])):
        if not any(in_ranges(cands[val], aff)[0] for aff in entries):
            return val
    return None


def in_ranges(ver, affected):
    """(affected?, [fixed versions above ver in any range]) for one affected[]
    entry."""
    hit = False
    fixes = []
    for r in affected.get("ranges") or []:
        if not isinstance(r, dict) or r.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        events = []
        for e in r.get("events") or []:
            if not isinstance(e, dict) or len(e) != 1:
                continue
            kind, val = next(iter(e.items()))
            if kind not in ("introduced", "fixed", "last_affected") or not isinstance(val, str):
                continue
            pv = (0, 0, 0, ((0, -1, ""),)) if (kind == "introduced" and val == "0") else parse_semver(val)
            if pv is None:
                continue
            events.append((pv, kind, val))
        # OSV evaluation: walk the events in version order.
        events.sort(key=_event_key)
        vulnerable = False
        for pv, kind, _ in events:
            if kind == "introduced" and compare(ver, pv) >= 0:
                vulnerable = True
            elif kind == "fixed" and compare(ver, pv) >= 0:
                vulnerable = False
            elif kind == "last_affected" and compare(ver, pv) > 0:
                vulnerable = False
        if vulnerable:
            hit = True
        fixes += [val for pv, kind, val in events if kind == "fixed" and compare(pv, ver) > 0]
    if not hit and not affected.get("ranges"):
        versions = affected.get("versions") or []
        hit = any(parse_semver(x) is not None and compare(parse_semver(x), ver) == 0
                  for x in versions if isinstance(x, str))
    return hit, fixes


class _Key:
    __slots__ = ("v",)

    def __init__(self, v):
        self.v = v

    def __lt__(self, other):
        return compare(self.v, other.v) < 0


def _event_key(e):
    return _Key(e[0])


# ---- the database --------------------------------------------------------------

def open_database(path):
    """(modified, [records]) from a vulndb.zip or an unpacked folder."""
    records = []
    total = 0
    if os.path.isdir(path):
        root = os.path.realpath(path)
        meta = _read_file(root, "index/db.json")
        id_dir = os.path.join(root, "ID")
        if not os.path.isdir(id_dir):
            raise DatabaseError("no ID folder in %s" % path)
        for name in sorted(os.listdir(id_dir)):
            rel = "ID/" + name
            if not RECORD_NAME.match(rel):
                continue
            blob = _read_file(root, rel)
            total += len(blob)
            if total > MAX_TOTAL_BYTES:
                raise DatabaseError("the database is larger than %d bytes" % MAX_TOTAL_BYTES)
            records.append(_parse(blob, rel))
    elif zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as z:
                infos = {i.filename: i for i in z.infolist()}
                meta = _read_member(z, infos, "index/db.json")
                for name in sorted(infos):
                    if not RECORD_NAME.match(name):
                        continue
                    total += infos[name].file_size
                    if total > MAX_TOTAL_BYTES:
                        raise DatabaseError("the database is larger than %d bytes" % MAX_TOTAL_BYTES)
                    records.append(_parse(_read_member(z, infos, name), name))
        except (zipfile.BadZipFile, OSError) as exc:
            raise DatabaseError("cannot read %s: %s" % (path, exc))
    else:
        raise DatabaseError("%s is neither a zip file nor a folder" % path)
    records = [r for r in records if r is not None]
    if not records:
        raise DatabaseError("no GO- record in %s" % path)
    modified = ""
    try:
        modified = json.loads(meta).get("modified") or ""
    except (ValueError, AttributeError):
        modified = ""
    if not isinstance(modified, str) or not modified:
        modified = max((r.get("modified") or "" for r in records), default="")
    return modified, records


def _read_file(root, rel):
    full = os.path.realpath(os.path.join(root, rel))
    if not full.startswith(root + os.sep) or not os.path.isfile(full):
        raise DatabaseError("missing or outside the database folder: %s" % rel)
    if os.path.getsize(full) > MAX_RECORD_BYTES:
        raise DatabaseError("%s is larger than %d bytes" % (rel, MAX_RECORD_BYTES))
    with open(full, "rb") as f:
        return f.read()


def _read_member(z, infos, name):
    info = infos.get(name)
    if info is None:
        raise DatabaseError("%s is not in the archive" % name)
    if info.file_size > MAX_RECORD_BYTES:
        raise DatabaseError("%s is larger than %d bytes" % (name, MAX_RECORD_BYTES))
    with z.open(info) as f:
        blob = f.read(MAX_RECORD_BYTES + 1)
    if len(blob) > MAX_RECORD_BYTES:
        raise DatabaseError("%s is larger than %d bytes" % (name, MAX_RECORD_BYTES))
    return blob


def _parse(blob, name):
    try:
        rec = json.loads(blob)
    except ValueError:
        print("[go-vulndb] WARN: %s is not valid JSON; skipped" % name, file=sys.stderr)
        return None
    if not isinstance(rec, dict) or not str(rec.get("id", "")).startswith("GO-"):
        return None
    if rec.get("withdrawn"):
        return None
    return rec


def age_days(modified):
    try:
        t = datetime.strptime(re.sub(r"\.[0-9]+", "", modified), "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return None
    return max(0, int((datetime.now(timezone.utc) - t.replace(tzinfo=timezone.utc)).total_seconds() // 86400))


def _utc(t):
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def taken_at(path):
    """When the export at path was taken from its source (see the header), or ""."""
    try:
        with open(path + TAKEN_SUFFIX) as f:
            taken = json.loads(f.read(4096)).get("taken", "")
        if isinstance(taken, str) and age_days(taken) is not None:
            return taken
    except (OSError, ValueError, AttributeError):
        pass
    target = os.path.join(path, "index", "db.json") if os.path.isdir(path) else path
    try:
        return _utc(datetime.fromtimestamp(os.path.getmtime(target), timezone.utc))
    except (OSError, ValueError, OverflowError):
        return ""


def database_age(modified, taken):
    """Days since the later of the export's own date and when it was taken."""
    ages = [a for a in (age_days(modified), age_days(taken)) if a is not None]
    return min(ages) if ages else None


def build_index(records):
    """lower-cased path -> [(record, affected entry, "module" | "package")]."""
    index = {}
    for rec in records:
        for aff in rec.get("affected") or []:
            if not isinstance(aff, dict):
                continue
            pkg = aff.get("package") or {}
            if pkg.get("ecosystem") != "Go" or not isinstance(pkg.get("name"), str):
                continue
            index.setdefault(pkg["name"].lower(), []).append((rec, aff, "module"))
            imports = (aff.get("ecosystem_specific") or {}).get("imports") or []
            for path in {i.get("path") for i in imports if isinstance(i, dict) and isinstance(i.get("path"), str)}:
                if path.lower() != pkg["name"].lower():
                    index.setdefault(path.lower(), []).append((rec, aff, "package"))
    return index


def vuln_ids(rec):
    """(primary id, every id): the CVE when there is one, then GHSA, then GO."""
    go_id = rec.get("id") or ""
    aliases = sorted(a for a in (rec.get("aliases") or []) if isinstance(a, str))
    cves = [a for a in aliases if a.startswith("CVE-")]
    ghsas = [a for a in aliases if a.startswith("GHSA-")]
    primary = (cves or ghsas or [go_id])[0]
    return primary, [go_id] + aliases


# ---- the SBOM and the reports -------------------------------------------------

def walk(components):
    for c in components or []:
        if isinstance(c, dict):
            yield c
            yield from walk(c.get("components"))


GO_PURL = re.compile(r"^(pkg:golang/[^@]+|pkg:github/golang/go)@.", re.IGNORECASE)
# The standard library as go-components.py writes it in a generated SBOM: the
# Go project on GitHub at its release tag (pkg:github/golang/go@go1.25.5). It
# is the module the database calls "stdlib".
GO_STDLIB_GITHUB = "pkg:github/golang/go@"


def has_go_purl(comp):
    """A pkg:golang purl with a version, or the standard library written as
    pkg:github/golang/go; entrypoint.sh makes the same test."""
    return isinstance(comp.get("purl"), str) and bool(GO_PURL.match(comp["purl"]))


def go_purl_parts(purl):
    """(module path, version) of a Go purl, or None. pkg:github/golang/go is
    the standard library, module path "stdlib"."""
    if not isinstance(purl, str):
        return None
    low = purl.lower()
    if low.startswith(GO_STDLIB_GITHUB):
        version = unquote(purl[len(GO_STDLIB_GITHUB):].split("#", 1)[0].split("?", 1)[0])
        return ("stdlib", version) if version else None
    if not low.startswith("pkg:golang/"):
        return None
    body = purl[len("pkg:golang/"):].split("#", 1)[0].split("?", 1)[0]
    if "@" not in body:
        return None
    path, version = body.rsplit("@", 1)
    path = "/".join(unquote(seg) for seg in path.split("/") if seg)
    version = unquote(version)
    if not path or not version:
        return None
    return path, version


def go_component(comp):
    """(module path, version string, parsed version, purl) or None."""
    purl = comp.get("purl")
    parts = go_purl_parts(purl)
    if parts is None:
        return None
    path, version = parts
    parsed = parse_semver(module_version(path, version) or "")
    if parsed is None:
        return None
    return path, version, parsed, purl


def component_key(path, version):
    """The key a component and another engine's finding on it share: the path
    and the version as compared (go1.21.3, v1.21.3 and 1.21.3 agree)."""
    v = module_version(path, version)
    return (path.lower() + "@" + (v if v is not None else version)).lower()


def finding_keys(f):
    keys = set()
    parts = go_purl_parts((f.get("PkgIdentifier") or {}).get("PURL") or "")
    if parts is not None:
        keys.add(component_key(*parts))
    if f.get("PkgName") and f.get("InstalledVersion"):
        keys.add(component_key(str(f["PkgName"]), str(f["InstalledVersion"])))
    return keys


def load_reports(paths):
    """{component key: set of ids} and {id: finding with a severity}."""
    seen, rated = {}, {}
    for path in paths:
        try:
            with open(path) as f:
                doc = json.load(f)
        except (OSError, ValueError):
            continue
        for res in (doc.get("Results") or []) if isinstance(doc, dict) else []:
            for v in (res.get("Vulnerabilities") or []) if isinstance(res, dict) else []:
                if not isinstance(v, dict) or not v.get("VulnerabilityID"):
                    continue
                ids = {v["VulnerabilityID"]} | {x for x in (v.get("VendorIDs") or []) if isinstance(x, str)}
                for k in finding_keys(v):
                    seen.setdefault(k, set()).update(ids)
                if (v.get("Severity") or "UNKNOWN") != "UNKNOWN":
                    for i in ids:
                        rated.setdefault(i, v)
    return seen, rated


# ---- matching -------------------------------------------------------------------

def record_for(rec, aff, how, comp, fixed, rated, comp_ref):
    path, version, _, purl = comp
    primary, ids = vuln_ids(rec)
    out = {
        "VulnerabilityID": primary,
        "VendorIDs": [i for i in ids if i != primary],
        "PkgID": "%s@%s" % (path, version),
        "PkgName": path,
        "PkgIdentifier": {"PURL": purl, **({"BOMRef": comp_ref} if comp_ref else {})},
        "InstalledVersion": version,
        "Status": "fixed" if fixed else "affected",
        "Severity": "UNKNOWN",
        "PrimaryURL": GO_VULN_URL + rec["id"],
        "DataSource": dict(DATA_SOURCE),
        "Title": (rec.get("summary") or "")[:300],
        "Description": rec.get("details") or "",
        "References": [r["url"] for r in (rec.get("references") or [])
                       if isinstance(r, dict) and isinstance(r.get("url"), str)],
        "source": "go-vulndb",
        "bomlens:goVulnDB": {
            "id": rec["id"],
            "module": (aff.get("package") or {}).get("name", ""),
            "match": how,
            "packages": sorted({i.get("path") for i in ((aff.get("ecosystem_specific") or {}).get("imports") or [])
                                if isinstance(i, dict) and isinstance(i.get("path"), str)}),
        },
    }
    if fixed:
        out["FixedVersion"] = fixed
    if rec.get("published"):
        out["PublishedDate"] = rec["published"]
    if rec.get("modified"):
        out["LastModifiedDate"] = rec["modified"]
    for i in [primary] + ids:
        src = rated.get(i)
        if src:
            out["Severity"] = src.get("Severity")
            for key in ("SeveritySource", "VendorSeverity", "CVSS", "CweIDs"):
                if src.get(key):
                    out[key] = src[key]
            break
    return out


def scan(sbom, records, reports):
    index = build_index(records)
    seen, rated = load_reports(reports)
    comps, kept, unreadable = [], [], []
    already = 0
    done = set()
    for c in walk(sbom.get("components")):
        gc = go_component(c)
        if gc is None:
            if has_go_purl(c):
                unreadable.append(c["purl"])
            continue
        path, version, ver, _ = gc
        key = component_key(path, version)
        if key in done:
            continue
        done.add(key)
        comps.append(gc)
        reported = set(seen.get(key, set()))
        # A record that names this path as a module is judged on that entry;
        # one that only lists it as a package of another module, on that one.
        by_record = {}
        for rec, aff, how in index.get(path.lower(), []):
            by_record.setdefault(rec["id"], []).append((rec, aff, how))
        for rid in sorted(by_record):
            entries = by_record[rid]
            if any(h == "module" for _, _, h in entries):
                entries = [e for e in entries if e[2] == "module"]
            # Every entry for this path counts: one record can list a module
            # several times, one range each.
            hits = [e for e in entries if in_ranges(ver, e[1])[0]]
            if not hits:
                continue
            rec, aff, how = hits[0]
            _, ids = vuln_ids(rec)
            if reported & set(ids):
                already += 1
                continue
            fixed = fixed_version(ver, [e[1] for e in entries])
            kept.append(record_for(rec, aff, how, gc, fixed, rated, c.get("bom-ref")))
            reported |= set(ids)
    if unreadable:
        print("[go-vulndb] WARN: %d Go module(s) skipped: their version is not a semantic version or a Go "
              "release (e.g. %s)" % (len(unreadable), unreadable[0]), file=sys.stderr)
    return comps, kept, already


# ---- a newer export -------------------------------------------------------------

def validate_export(blob):
    """(record count, modified) of a vulndb.zip held in memory, or DatabaseError.
    Every name must be one the export publishes (index/db.json, modules.json,
    vulns.json, ID/GO-*.json), so nothing in it can name a path elsewhere."""
    if len(blob) > MAX_DOWNLOAD_BYTES:
        raise DatabaseError("the export is larger than %d bytes" % MAX_DOWNLOAD_BYTES)
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            names = z.namelist()
            bad = [n for n in names if not EXPORT_NAME.match(n)]
            if bad:
                raise DatabaseError("unexpected entries in the export (%s)" % ", ".join(bad[:3]))
            records = [n for n in names if RECORD_NAME.match(n)]
            try:
                modified = json.loads(z.read("index/db.json")).get("modified", "")
            except (KeyError, ValueError, AttributeError):
                modified = ""
            if not records or not isinstance(modified, str) or not modified:
                raise DatabaseError("the export has no records or no date")
            if z.testzip() is not None:
                raise DatabaseError("the export is corrupt")
    except zipfile.BadZipFile as exc:
        raise DatabaseError("not a zip archive: %s" % exc)
    return len(records), modified


def fetch(url, out, timeout):
    """Download vulndb.zip from url, check it and write it to out, with when
    it was taken in out + TAKEN_SUFFIX. Returns (record count, modified,
    taken); DatabaseError when it cannot be used."""
    if not re.match(r"^(https?|file)://", url):
        raise DatabaseError("%s is not an http, https or file URL" % url)
    req = urllib.request.Request(url, headers={"Accept": "application/zip",
                                               "User-Agent": "bomlens-go-vulndb"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (scheme checked above)
            blob = resp.read(MAX_DOWNLOAD_BYTES + 1)
            last_modified = resp.headers.get("Last-Modified", "")
    except (OSError, ValueError) as exc:
        raise DatabaseError("download from %s failed: %s" % (url, exc))
    n, modified = validate_export(blob)
    now = datetime.now(timezone.utc)
    try:
        # A mirror that serves an old copy says so here; never later than now.
        taken = _utc(min(parsedate_to_datetime(last_modified), now))
    except (TypeError, ValueError, IndexError):
        taken = _utc(now)
    tmp = out + ".tmp.%d" % os.getpid()
    with open(tmp, "wb") as f:
        f.write(blob)
    os.replace(tmp, out)
    with open(tmp, "w") as f:
        json.dump({"taken": taken, "url": url}, f)
    os.replace(tmp, out + TAKEN_SUFFIX)
    return n, modified, taken


def _max_age_days():
    raw = os.environ.get("BOMLENS_GO_VULNDB_MAX_AGE_DAYS", "")
    return int(raw) if raw.isdigit() else DEFAULT_MAX_AGE_DAYS


def _offline():
    """True when the scan was set up not to update vulnerability databases."""
    return any(os.environ.get(n, "").lower() == "true"
               for n in ("TRIVY_OFFLINE_SCAN", "TRIVY_SKIP_DB_UPDATE"))


def _write_status(status, detail=""):
    """Tell entrypoint.sh how the match went: BOMLENS_GO_VULNDB_STATUS_FILE."""
    path = os.environ.get("BOMLENS_GO_VULNDB_STATUS_FILE", "")
    if not path:
        return
    try:
        with open(path, "w") as f:
            json.dump({"status": status, "detail": detail}, f)
    except OSError:
        pass


def refresh_if_old(db_path, bundled, modified, records):
    """(db description, modified, taken, records, degraded reason or "").

    A bundled snapshot older than the limit is replaced, for this scan only,
    by a download from BOMLENS_GO_VULNDB_URL, unless the scan is offline. A
    database the caller named is never replaced."""
    max_days = _max_age_days()
    taken = taken_at(db_path)
    age = database_age(modified, taken)
    if age is None or age <= max_days:
        return "bundled" if bundled else "named", modified, taken, records, ""
    old = "the Go vulnerability database is %d days old (over %d)" % (age, max_days)
    if not bundled:
        return "named", modified, taken, records, old + "; it is the one BOMLENS_GO_VULNDB_PATH names, so it is not replaced"
    if _offline():
        return "bundled", modified, taken, records, old + "; not refreshed, the scan is offline (TRIVY_OFFLINE_SCAN or TRIVY_SKIP_DB_UPDATE)"
    url = os.environ.get("BOMLENS_GO_VULNDB_URL") or DEFAULT_URL
    print("[go-vulndb] %s; downloading a newer one from %s" % (old, url))
    try:
        tmpdir = tempfile.mkdtemp(prefix="bomlens-go-vulndb.")
    except OSError as exc:
        return "bundled", modified, taken, records, old + "; no temporary folder for a newer one: %s" % exc
    atexit.register(shutil.rmtree, tmpdir, True)
    try:
        fresh = os.path.join(tmpdir, "vulndb.zip")
        _, _, new_taken = fetch(url, fresh, DOWNLOAD_TIMEOUT)
        new_modified, new_records = open_database(fresh)
    except DatabaseError as exc:
        print("[go-vulndb] WARN: %s; reading the snapshot in the image" % exc, file=sys.stderr)
        return "bundled", modified, taken, records, old + "; the download of a newer one failed: %s" % exc
    print("[go-vulndb] downloaded the Go vulnerability database of %s, taken %s (%d records)"
          % (new_modified, new_taken, len(new_records)))
    new_age = database_age(new_modified, new_taken)
    if new_age is not None and new_age > max_days:
        return "downloaded", new_modified, new_taken, new_records, (
            "the downloaded Go vulnerability database is %d days old (over %d)" % (new_age, max_days))
    return "downloaded", new_modified, new_taken, new_records, ""


def main(argv):
    if len(argv) == 3 and argv[1] == "--fetch":
        # Image build: bundle the snapshot (see docker/Dockerfile).
        url = os.environ.get("BOMLENS_GO_VULNDB_URL") or DEFAULT_URL
        try:
            n, modified, taken = fetch(url, argv[2], BUILD_DOWNLOAD_TIMEOUT)
        except (DatabaseError, OSError) as exc:
            print("[build] Go vulnerability database snapshot skipped: %s" % exc)
            return 1
        print("[build] Go vulnerability database snapshot: %d records, modified %s, taken %s -> %s"
              % (n, modified, taken, argv[2]))
        return 0
    bundled = False
    if len(argv) > 1 and argv[1] == "--bundled":
        bundled = True
        argv = argv[:1] + argv[2:]
    if len(argv) < 4:
        print("usage: scan-go-vulndb.py [--bundled] <sbom.json> <out_prefix> <vulndb.zip|folder> [report.json ...]\n"
              "       scan-go-vulndb.py --fetch <out.zip>", file=sys.stderr)
        return 2
    sbom_path, out_prefix, db_path, reports = argv[1], argv[2], argv[3], argv[4:]
    try:
        with open(sbom_path) as f:
            sbom = json.load(f)
    except (OSError, ValueError) as exc:
        print("[go-vulndb] cannot read the SBOM %s: %s" % (sbom_path, exc), file=sys.stderr)
        _write_status("failed", "cannot read the SBOM")
        return 2
    if not isinstance(sbom, dict) or not any(has_go_purl(c) for c in walk(sbom.get("components"))):
        print("[go-vulndb] no Go module (pkg:golang) in the SBOM; nothing to match.")
        _write_status("no_input", "no Go module (pkg:golang) in the SBOM")
        return 11
    try:
        modified, records = open_database(db_path)
    except DatabaseError as exc:
        print("[go-vulndb] cannot read the Go vulnerability database: %s" % exc, file=sys.stderr)
        _write_status("failed", "could not read the Go vulnerability database at %s: %s" % (db_path, exc))
        return 3
    source, modified, taken, records, degraded = refresh_if_old(db_path, bundled, modified, records)
    comps, kept, already = scan(sbom, records, reports)
    sidecar = {
        "Results": [{
            "Target": "Go modules (Go vulnerability database)",
            "Class": "lang-pkgs",
            "Type": "gomod",
            "Vulnerabilities": kept,
        }],
        "GoVulnDB": {
            "Modified": modified,
            "Taken": taken,
            "AgeDays": database_age(modified, taken),
            "Source": source,
            "Records": len(records),
            "Components": len(comps),
            "New": len(kept),
            "AlreadyReported": already,
        },
    }
    if degraded:
        sidecar["GoVulnDB"]["Degraded"] = degraded
    out = "%s_security_govulndb.json" % out_prefix
    tmp = out + ".tmp.%d" % os.getpid()
    with open(tmp, "w") as f:
        json.dump(sidecar, f, ensure_ascii=False)
    os.replace(tmp, out)
    if not comps:
        _write_status("no_input", "no Go module with a semantic version in the SBOM")
    elif degraded:
        print("[go-vulndb] WARN: %s; Go advisories published since are not reported" % degraded, file=sys.stderr)
        _write_status("degraded", degraded)
    else:
        _write_status("ok")
    print("[go-vulndb] %d Go module(s) checked against %d record(s) (database of %s): %d new finding(s), "
          "%d already reported by another engine -> %s"
          % (len(comps), len(records), modified or "unknown date", len(kept), already, os.path.basename(out)))
    return 0


if __name__ == "__main__":
    # A cancelled scan ends with SIGTERM; exit through sys.exit so the atexit
    # cleanup of a downloaded database runs.
    signal.signal(signal.SIGTERM, lambda _sig, _frame: sys.exit(143))
    sys.exit(main(sys.argv))
