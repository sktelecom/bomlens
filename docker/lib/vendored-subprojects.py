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
Anything else (libs/net, external/ourlib) is left out: nothing tells it from the
project's own code.

The version is the one in the folder name, else the one project() states. When
the two differ, the component gets none. The component has the properties cdxgen
gives a copied library (cdx:vendored, cdx:vendored:path), so vendored-upstream.py
sets its upstream purl, and bomlens:source = cmake-subproject.

The SBOM is changed in place only when something is added.
"""

import importlib.util
import json
import os
import re
import sys
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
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
PROJECT = re.compile(r"^\s*project\s*\(\s*\"?([A-Za-z0-9_.+ -]+?)\"?(?:\s+([^)]*))?\)", re.I | re.M)
STATED = re.compile(r"\bVERSION\s+\"?v?(\d+(?:\.\d+)+[a-z]?)\b", re.I)


def load_table():
    spec = importlib.util.spec_from_file_location("upstream_purl", os.path.join(HERE, "upstream-purl.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.load_table()[0]


def cmake_project(path):
    """(name, version or "") of the file's project() call, or None."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = re.sub(r"#[^\n]*", "", fh.read(MAX_CMAKE))
    except OSError:
        return None
    m = PROJECT.search(text)
    if not m:
        return None
    v = STATED.search(m.group(2) or "")
    return m.group(1).split()[0], v.group(1) if v else ""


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
    root = os.path.abspath(root)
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
        project = cmake_project(os.path.join(cur, "CMakeLists.txt")) if hit else None
        if not project or not any(f.lower().endswith(SOURCES) for _, _, fs in os.walk(cur) for f in fs):
            continue
        dirs[:] = []  # what lies inside belongs to the copied project
        name, version = hit
        stated = project[1]
        if version and stated and version != stated:
            version = ""
        yield rel, name, version or ("" if hit[1] else stated)


def covered(doc):
    """The folders and (name, version) pairs the SBOM's components already list."""
    paths, names = [], set()
    for c in doc.get("components") or []:
        if not isinstance(c, dict):
            continue
        names.add((str(c.get("name") or "").lower(), str(c.get("version") or "").lower()))
        for p in c.get("properties") or []:
            if isinstance(p, dict) and p.get("name") in ("cdx:vendored:path", "cdx:cmake:sourceDir", "cdx:cmake:subprojectDir"):
                paths.append(str(p.get("value") or "").strip("/"))
    return [p for p in paths if p and p != "."], names


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    path, src = argv[1:]
    if not os.path.isfile(os.path.join(src, "CMakeLists.txt")):
        return 0
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    paths, names = covered(doc)
    added = []
    for rel, name, version in find(src, load_table()):
        if (name.lower(), version.lower()) in names \
                or any((rel + "/").startswith(p + "/") or (p + "/").startswith(rel + "/") for p in paths):
            continue
        purl = "pkg:generic/%s%s#%s" % (quote(name, safe=""), "@" + quote(version, safe="") if version else "", quote(rel, safe="/"))
        added.append({
            "type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl,
            "evidence": {"identity": [{"field": "name", "confidence": 0.4, "methods": [
                {"technique": "filename", "confidence": 0.4, "value": rel + "/CMakeLists.txt"}]}]},
            "properties": [{"name": "bomlens:source", "value": "cmake-subproject"},
                           {"name": "cdx:vendored", "value": "true"},
                           {"name": "cdx:vendored:path", "value": rel}]})
    if not added:
        return 0
    doc["components"] = (doc.get("components") or []) + added
    tmp = path + ".subprojects.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, path)
    print("[vendored-subprojects] added %d project(s) copied into the CMake tree: %s"
          % (len(added), ", ".join(c["properties"][2]["value"] for c in added)))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (OSError, ValueError, KeyError, re.error) as exc:
        print("[vendored-subprojects] WARN: %s; the SBOM is left as it was" % exc, file=sys.stderr)
        sys.exit(1)
