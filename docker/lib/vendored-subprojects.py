#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""List open source copied into a CMake project that cdxgen leaves out.

Usage: vendored-subprojects.py <sbom.json> <source_dir>

cdxgen lists a library copied into a C/C++ tree when its folder holds a license
file with a license other than the project's. Without one it sees only a CMake
subproject, which it nests under the scanned project (metadata.component), and
when it found nothing else it writes an SBOM with neither. This step reads the
folders of a tree with a CMakeLists.txt at its root and adds the copied projects
the SBOM does not list.

A CMake subproject can as well be the scanned project's own part, so a folder is
listed only when it holds C/C++ files and a CMakeLists.txt with a project()
call, and one of these is true:
  - its name ends with a version, as a released archive unpacks (zlib-1.2.13),
    and it lies under a folder for other projects' code (third_party/, external/
    and the like) or the name is in the upstream table (upstream-purl-map.json);
  - it lies under such a folder and its name is in the table (third_party/zlib).
Its project() call must name the same project as the folder: the same name but
for case, punctuation and a leading lib, the same project in the table, or a
name its release is known to use (PROJECT_NAMES). Anything else (libs/net,
external/ourlib, third_party/zlib-1.2.13 with project(InternalTool)) is left out:
nothing tells it from the project's own code. A file that a symlink takes out of
the source folder is not read, and a folder that cannot be read is left out
alone.

The version is the one in the folder name, else the one project() states. When
the two differ (1.2 and 1.2.0 do not), the component gets none. The same release
copied into several folders is one component with each folder's path; two
versions are one release only when the upstream table gives them one tag. The
component has the properties cdxgen gives a copied library (cdx:vendored,
cdx:vendored:path), so vendored-upstream.py sets its upstream purl, and
bomlens:source = cmake-subproject.

A folder is left out when the SBOM has a component for it or for a copied
library around it, or one for the same release: of the same repository in the
table, else of the same name and version without another ecosystem or owner.

The SBOM is changed in place only when something is added.
"""

import importlib.util
import json
import os
import re
import sys
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from cdx_refs import holders  # noqa: E402

OTHERS_CODE = {"third_party", "third-party", "thirdparty", "3rdparty", "3rd_party", "3rd-party",
               "vendor", "vendored", "external", "extern"}
# Package managers' and build trees; what they hold is reported by its own cataloger.
SKIP = {"node_modules", "bower_components", "jspm_packages", "Pods", "Carthage", "site-packages",
        "dist-packages", "__pypackages__", "_deps", "CMakeFiles"}
# Trees that do not ship, as in build-prep.sh (NON_SHIPPED_DIRS).
NON_SHIPPED = set("test tests spec fixtures testdata __tests__ e2e example examples sample samples bench benches "
                  "benchmark benchmarks demo demos playground".split())
SOURCES = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx")
MAX_CMAKE = 256 * 1024
VERSIONED = re.compile(r"^(?P<name>[A-Za-z][A-Za-z0-9_.+-]*?)[-_]v?(?P<version>\d+(?:\.\d+)+[a-z]?(?:[-.]?(?:rc|beta|alpha|p)\d*)?)$")
PROJECT = re.compile(r"^[ \t]*project\s*\(", re.I | re.M)
# A quoted string on one line, a bracket comment's start, or a line comment's.
COMMENT = re.compile(r'"[^"\n]*"|#(?:\[(=*)\[)?')
ARGUMENT = re.compile(r'\s+|"((?:[^"\\]|\\.)*)"|([^\s()"]+)', re.S)
VARIABLE = re.compile(r"\$\{([A-Za-z0-9_]+)\}")
# set() of a variable; no third group when it is not one plain word.
SET = re.compile(r'^[ \t]*set\s*\(\s*([A-Za-z0-9_]+)(?:\s+("?)([^\s"()$;\\]+)\2\s*(?:\)|CACHE\s))?', re.I | re.M)
STATED = re.compile(r"v?(\d+(?:\.\d+)+[a-z]?)", re.I)
# project() names that differ from the name the project is released under, as
# read in the CMakeLists.txt of each release: project() name -> release names.
# Both as plain() writes them.
PROJECT_NAMES = {
    "absl": ("abseilcpp", "abseil"), "awscppsdk": ("awssdkcpp",), "awscppsdkall": ("awssdkcpp",),
    "azureiotsdks": ("azureiotsdkc",), "backward": ("backwardcpp",), "boostasio": ("asio",),
    "bulletphysics": ("bullet3", "bullet"), "capnprotoroot": ("capnproto",), "cpprestsdkroot": ("cpprestsdk",),
    "eclipsepahoc": ("pahomqttc",), "eigen3": ("eigen",), "fastrtps": ("fastdds",),
    "googletestdistribution": ("googletest", "gtest"), "httplib": ("cpphttplib",), "mbedtls": ("mbedcrypto",),
    "nlohmannjson": ("json",), "openal": ("openalsoft",), "ressl": ("resslportable",),
    "s2n": ("s2ntls",), "sdl2": ("sdl",), "srtp2": ("srtp",), "tbb": ("onetbb",), "usb10": ("usb", "usbcmake"),
    "usrsctplib": ("usrsctp",), "utf8cpp": ("utfcpp",), "zeromq": ("zmq",), "zlib": ("zlibng",),
}


def load_vendored():
    spec = importlib.util.spec_from_file_location("vendored_upstream", os.path.join(HERE, "vendored-upstream.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def inside(root, path):
    """True for a regular file that no symlink takes out of root (a real path)."""
    return os.path.isfile(path) and os.path.realpath(path).startswith(os.path.join(root, ""))


def without_comments(text):
    out, pos = [], 0
    for m in iter(lambda: COMMENT.search(text, pos), None):
        if m.group()[0] == '"':
            out.append(text[pos:m.end()])
            pos = m.end()
            continue
        out.append(text[pos:m.start()])
        close = "\n" if m.group(1) is None else "]%s]" % m.group(1)
        end = text.find(close, m.end())
        if end < 0:
            return "".join(out)
        pos = end if close == "\n" else end + len(close)
    return "".join(out) + text[pos:]


def cmake_project(path):
    """(name, version or "") of the file's first project() call, or None when it
    has none that can be read. The time taken grows with the file's size only."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = without_comments(fh.read(MAX_CMAKE))
    except OSError:
        return None
    call = PROJECT.search(text)
    if not call:
        return None
    args, pos = [], call.end()
    while text[pos:pos + 1] != ")":
        m = ARGUMENT.match(text, pos)
        if not m:
            return None
        if m.lastindex:
            args.append(m.group(m.lastindex))
        pos = m.end()
    name = args[0] if args else ""
    if "$" in name:
        values = {}
        for m in SET.finditer(text, 0, call.start()):
            if values.setdefault(m.group(1), m.group(3)) != m.group(3):
                values[m.group(1)] = None
        name = VARIABLE.sub(lambda m: values.get(m.group(1)) or m.group(), name)
    if not plain(name) or "$" in name:
        return None
    v = STATED.fullmatch(args[args.index("VERSION", 1) + 1]) if "VERSION" in args[1:-1] else None
    return name, v.group(1) if v else ""


def plain(name):
    """The name without case, punctuation and a leading lib."""
    name = re.sub(r"[^a-z0-9]", "", name.lower())
    return name[3:] if name.startswith("lib") and len(name) > 3 else name


def project_key(name, table):
    """The repository of a name in the upstream table, else its plain form."""
    entries = table.get(name.lower()) or table.get(plain(name))
    return entries[0]["purl"] if entries else plain(name)


def same_project(folder, project, table):
    return project_key(folder, table) == project_key(project, table) \
        or plain(folder) in PROJECT_NAMES.get(plain(project), ())


def plain_version(version):
    """1.2 for v1.2 and 1.2.0."""
    return re.sub(r"(?:\.0)+$", "", re.sub(r"^v(?=\d)", "", version.strip().lower()))


def managed_vendor(parent, names):
    """vendor/ filled by Composer, Go or Bundler."""
    return "composer.json" in names or "composer.lock" in names \
        or any(os.path.exists(os.path.join(parent, "vendor", p)) for p in ("autoload.php", "modules.txt", "bundle"))


def copied(rel, table):
    """(name, version) when the folder reads as a copied project, else None."""
    parts = rel.split("/")
    m = VERSIONED.match(parts[-1])
    name = m.group("name") if m else parts[-1]
    others = any(p.lower() in OTHERS_CODE for p in parts[:-1])
    known = name.lower() in table
    if (m and (others or known)) or (others and known):
        return name, m.group("version") if m else ""
    return None


def find(root, table):
    root = os.path.realpath(root)
    skip = SKIP if os.environ.get("BOMLENS_INCLUDE_NON_SHIPPED", "").lower() in ("1", "true") else SKIP | NON_SHIPPED
    for cur, dirs, files in os.walk(root):
        rel = os.path.relpath(cur, root).replace(os.sep, "/")
        drop = "vendor" if managed_vendor(cur, files) else None
        dirs[:] = sorted(d for d in dirs if d not in skip and d != drop and not d.startswith("."))
        if "CMakeCache.txt" in files and rel != ".":
            dirs[:] = []
            continue
        if rel == "." or "CMakeLists.txt" not in files:
            continue
        hit = copied(rel, table)
        cmake = os.path.join(cur, "CMakeLists.txt")
        project = cmake_project(cmake) if hit and inside(root, cmake) else None
        if not project or not same_project(hit[0], project[0], table) \
                or not any(f.lower().endswith(SOURCES) and inside(root, os.path.join(d, f))
                           for d, _, fs in os.walk(cur) for f in fs):
            continue
        try:
            rel.encode("utf-8")
        except UnicodeEncodeError:  # a path JSON cannot hold
            continue
        dirs[:] = []  # what lies inside belongs to the copied project
        name, version = hit
        stated = project[1]
        if version and stated and plain_version(version) != plain_version(stated):
            version = ""
        yield rel, name, version or ("" if hit[1] else stated)


def text_of(value):
    return value if isinstance(value, str) else ""


def covered(doc):
    """The folders the SBOM's components stand for, and those of copied libraries."""
    folders, libraries = set(), set()
    for c in doc["components"]:
        if not isinstance(c, dict) or c.get("type") == "file":
            continue
        for p in c.get("properties") or []:
            if isinstance(p, dict) and p.get("name") in ("cdx:vendored:path", "cdx:cmake:sourceDir", "cdx:cmake:subprojectDir"):
                (libraries if p["name"] == "cdx:vendored:path" else folders).add(text_of(p.get("value")).strip("/"))
    return folders | libraries, libraries


def release_key(vendored):
    """A function giving what release a component is: the upstream purl, else name
    and version, or None when its purl or group names another source."""
    up = vendored.load_upstream()
    by_name, by_cpe, _ = up.load_table()
    known = vendored.known_repos(by_name)

    def key(c):
        release = vendored.release_of(up, by_name, by_cpe, known, c)
        if release or not isinstance(c, dict) or c.get("type", "library") not in up.PACKAGE_TYPES:
            return release
        name, purl = text_of(c.get("name")).lower(), text_of(c.get("purl"))
        if c.get("group") or "_url=" in purl or (purl and not re.match(r"pkg:generic/[^/?#]+(?:[?#]|$)", purl)) \
                or (name in by_name and not vendored.cpe_agrees(up, by_name, by_cpe, name, c.get("cpe"))):
            return None
        versions = vendored.stated_versions(c) or {""}
        return (name, versions.pop()) if len(versions) == 1 else None

    return key, by_name


def identity(spec, rel):
    """evidence.identity as the document's CycloneDX version has it: absent before
    1.5, one object in 1.5, a list from 1.6."""
    minor = re.fullmatch(r"1\.(\d+)", spec) if isinstance(spec, str) else None
    minor = int(minor.group(1)) if minor else 6
    if minor < 5:
        return {}
    found = {"field": "name", "confidence": 0.4, "methods": [
        {"technique": "filename", "confidence": 0.4, "value": rel + "/CMakeLists.txt"}]}
    return {"evidence": {"identity": found if minor == 5 else [found]}}


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    path, src = argv[1:]
    if not os.path.isfile(os.path.join(src, "CMakeLists.txt")):
        return 0
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    if not isinstance(doc, dict) or not isinstance(doc.setdefault("components", []), list):
        return 0
    release_of, table = release_key(load_vendored())
    folders, libraries = covered(doc)
    listed = {release_of(c) for c in doc["components"]}
    refs = {c["bom-ref"] for c in holders(doc)}
    added, by_release = [], {}
    for rel, name, version in find(src, table):
        release = release_of({"name": name, "version": version})
        if release in listed or rel in folders or any(rel.startswith(p + "/") for p in libraries):
            continue
        where = {"name": "cdx:vendored:path", "value": rel}
        if version and release in by_release:
            by_release[release]["properties"].append(where)
            continue
        purl = "pkg:generic/%s%s#%s" % (quote(name, safe=""), "@" + quote(version, safe="") if version else "", quote(rel, safe="/"))
        ref, n = purl, 1
        while ref in refs:
            n += 1
            ref = "%s-%d" % (purl, n)
        refs.add(ref)
        by_release[release] = {
            "type": "library", "bom-ref": ref, "name": name, "version": version, "purl": purl,
            **identity(doc.get("specVersion"), rel),
            "properties": [{"name": "bomlens:source", "value": "cmake-subproject"},
                           {"name": "cdx:vendored", "value": "true"}, where]}
        added.append(by_release[release])
    if not added:
        return 0
    doc["components"] += added
    tmp = path + ".subprojects.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, path)
    print("[vendored-subprojects] added %d project(s) copied into the CMake tree: %s"
          % (len(added), ", ".join(p["value"] for c in added for p in c["properties"][2:])))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (OSError, ValueError, KeyError, re.error) as exc:
        print("[vendored-subprojects] WARN: %s; the SBOM is left as it was" % exc, file=sys.stderr)
        sys.exit(1)
