#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Read embedded language runtimes and vendored Python packages from their files.

Usage: identify-embedded-runtimes.py <rootfs> <components.json>... > components.json

A runtime's release is read from the file that states it: the Java `release`
file, Python's patchlevel.h or the build string in its library, Node.js
node_version.h, Perl's library directory, PHP's php_version.h. (Go programs are
read from their build information by the package cataloger.) The packages a
wheel or an installed package carries under `_vendor` are read from the
vendor.txt beside them.

The component arrays given are what the other passes reported. A runtime they
already name with a version is not reported again; where a signature checker
alone reported another patch level of the same major.minor, its record is
removed from that file in favour of the version file.
"""
import json
import os
import re
import sys
import zipfile

MAX_BYTES = 64 * 1024 * 1024
MAX_LIST_BYTES = 1024 * 1024
MARKER = re.compile(r".*(?:_extract/|\.extracted/)")
VENDOR_LIST = re.compile(r"(?:^|/)_vendor/vendor(?:ed)?\.txt$")
REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.+!_-]*)")
RUNTIME_NAMES = {
    "python": {"python"}, "node": {"node", "node.js"}, "perl": {"perl"},
    "php": {"php"}, "openjdk": {"openjdk", "jre", "jdk"},
}


def read(path, limit=MAX_BYTES):
    try:
        if os.path.getsize(path) > limit:
            return ""
        with open(path, "rb") as fh:
            return fh.read().decode("latin-1")
    except OSError:
        return ""


def component(name, version, cpe, where, identified_by, extra=()):
    comp = {
        "bom-ref": f"{identified_by}:{name}@{version}",
        "type": "application" if identified_by == "version-file" else "library",
        "name": name,
        "version": version,
        "properties": [{"name": "bomlens:identifiedBy", "value": identified_by}, *extra],
        "evidence": {"occurrences": [{"location": where}]},
    }
    if cpe:
        comp["cpe"] = cpe
    return comp


def cpe23(vendor, product, version, update="*"):
    return f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"


def walk(root):
    """(path inside the firmware, path on disk, name) for files and directories."""
    seen = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames) + list(dirnames):
            path = os.path.join(dirpath, name)
            if os.path.islink(path):
                continue
            rel = MARKER.sub("", os.path.relpath(path, root), count=1)
            if rel not in seen:
                seen.add(rel)
                yield rel, path, name


def java_release(rel, path, name):
    if name != "release":
        return None
    home = os.path.dirname(path)
    if not (os.path.isdir(os.path.join(home, "lib")) or os.path.isdir(os.path.join(home, "bin"))):
        return None
    text = read(path, MAX_LIST_BYTES)
    m = re.search(r'^JAVA_VERSION="([0-9][0-9._]*)"', text, re.M)
    if not m:
        return None
    runtime = re.search(r'^JAVA_RUNTIME_VERSION="([^"]+)"', text, re.M)
    base, _, update = m.group(1).partition("_")
    cpe = cpe23("oracle", "openjdk", base, f"update{update}" if update else "*")
    version = runtime.group(1) if runtime else m.group(1)
    return component("openjdk", version, cpe, rel, "version-file")


def python_release(root, rel, path, name):
    m = re.fullmatch(r"python(\d+)\.(\d+)", name)
    if not m or not os.path.isfile(os.path.join(path, "os.py")):
        return None
    series = f"{m.group(1)}.{m.group(2)}"
    prefix = os.path.dirname(os.path.dirname(path))  # <prefix>/lib/pythonX.Y
    header = os.path.join(prefix, "include", name, "patchlevel.h")
    hit = re.search(r'define\s+PY_VERSION\s+"(\d+\.\d+\.\d+)', read(header, MAX_LIST_BYTES))
    where = os.path.relpath(header, root)
    if not hit:
        build = re.compile(rf"(?<![0-9.])({re.escape(series)}\.\d+) \((?:default|tags/|heads/|main)")
        candidates = [os.path.join(prefix, "bin", name)]
        for lib in ("lib", "lib64"):
            for suffix in (".so.1.0", ".so", "m.so.1.0"):
                candidates.append(os.path.join(prefix, lib, f"lib{name}{suffix}"))
        for candidate in candidates:
            if os.path.isfile(candidate) and not os.path.islink(candidate):
                hit = build.search(read(candidate))
                if hit:
                    where = os.path.relpath(candidate, root)
                    break
    if not hit or not hit.group(1).startswith(series + "."):
        return None
    version = hit.group(1)
    return component("python", version, cpe23("python", "python", version),
                     MARKER.sub("", where, count=1), "version-file")


def node_release(rel, path, name):
    if name != "node_version.h" or not rel.endswith("include/node/node_version.h"):
        return None
    text = read(path, MAX_LIST_BYTES)
    parts = [re.search(rf"#define\s+NODE_{k}_VERSION\s+(\d+)", text) for k in ("MAJOR", "MINOR", "PATCH")]
    if not all(parts):
        return None
    version = ".".join(p.group(1) for p in parts)
    return component("node", version, cpe23("nodejs", "node.js", version), rel, "version-file")


def perl_release(rel, path, name):
    if not re.fullmatch(r"5\.\d+\.\d+", name) \
       or not re.search(r"(?:^|/)lib(?:64)?/perl5?/(?:[^/]+/)?5\.\d+\.\d+$", rel) \
       or not os.path.isfile(os.path.join(path, "strict.pm")):
        return None
    return component("perl", name, cpe23("perl", "perl", name), rel, "version-file")


def php_release(rel, path, name):
    if name != "php_version.h":
        return None
    hit = re.search(r'define\s+PHP_VERSION\s+"(\d+\.\d+\.\d+)"', read(path, MAX_LIST_BYTES))
    if not hit:
        return None
    return component("php", hit.group(1), cpe23("php", "php", hit.group(1)), rel, "version-file")


def vendor_lists(rel, path, name):
    """(where, text) of every _vendor list in this file or inside this wheel."""
    if VENDOR_LIST.search(rel) and os.path.isfile(path):
        yield rel, read(path, MAX_LIST_BYTES)
    elif name.endswith(".whl") and os.path.isfile(path):
        try:
            with zipfile.ZipFile(path) as wheel:
                for info in wheel.infolist():
                    if VENDOR_LIST.search(info.filename) and info.file_size <= MAX_LIST_BYTES:
                        yield f"{rel}!{info.filename}", wheel.read(info).decode("latin-1")
        except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError):
            return


def vendored(rel, path, name, found):
    for where, text in vendor_lists(rel, path, name):
        for line in text.splitlines():
            m = REQUIREMENT.match(line)
            if not m:
                continue
            pkg = re.sub(r"[-_.]+", "-", m.group(1)).lower()
            key = (pkg, m.group(2))
            if key in found:
                found[key]["evidence"]["occurrences"].append({"location": where})
                continue
            comp = component(pkg, m.group(2), None, where, "python-vendor-list")
            comp["purl"] = f"pkg:pypi/{pkg}@{m.group(2).replace('+', '%2B')}"
            found[key] = comp


def signature_only(comp):
    return not comp.get("purl") and not any(
        str(p.get("name", "")).startswith("syft:") or p.get("name") == "bomlens:identifiedBy"
        for p in comp.get("properties") or [])


def series(version):
    return ".".join(re.split(r"[._+-]", version)[:2])


def settle(runtimes, known_files):
    """Drop what is already known; prefer the version file over a signature."""
    out = dict(runtimes)
    for path in known_files:
        try:
            with open(path, encoding="utf-8") as fh:
                comps = json.load(fh)
        except (OSError, ValueError):
            continue
        keep = []
        for c in comps:
            name = (c.get("name") or "").lower()
            version = c.get("version") or ""
            replaced = False
            for key, runtime in list(out.items()):
                kind = runtime["name"]
                if name not in RUNTIME_NAMES[kind] or not version \
                   or series(version) != series(runtime["version"]):
                    continue
                if signature_only(c) and version != runtime["version"] and kind != "openjdk":
                    replaced = True
                else:
                    del out[key]
            if not replaced:
                keep.append(c)
        if len(keep) != len(comps):
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(keep, fh, ensure_ascii=False)
    return list(out.values())


def main():
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    root, known = sys.argv[1], sys.argv[2:]
    runtimes, packages = {}, {}
    for rel, path, name in walk(root) if os.path.isdir(root) else ():
        for comp in (java_release(rel, path, name), python_release(root, rel, path, name),
                     node_release(rel, path, name), perl_release(rel, path, name),
                     php_release(rel, path, name)):
            if comp:
                runtimes.setdefault((comp["name"], comp["version"]), comp)
        vendored(rel, path, name, packages)
    found = settle(runtimes, known) + [packages[k] for k in sorted(packages)]
    print(json.dumps(found, ensure_ascii=False))
    print(f"[embedded] {len(found) - len(packages)} runtime(s) read from version files, "
          f"{len(packages)} vendored Python package(s).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
