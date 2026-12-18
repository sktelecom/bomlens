#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Give open source copied into a C/C++ source tree the identity of its project.

Usage: vendored-upstream.py <sbom.json>

cdxgen finds a library copied into a C/C++ tree (third_party/zlib-1.2.13 with
its zlib.h) and reports it as a component marked cdx:vendored = true. It names
the component after the folder, version suffix included (zlib-1.2.13), and
gives it a pkg:generic purl with the folder as its subpath, which the
submission profile refuses and no vulnerability source knows. When the same
folder is a CMake subproject, cdxgen also reports it a second time, as
pkg:generic/zlib with no version (cdx:cmake:subprojectDir).

For each vendored component this step:
  - drops a trailing -<version> or _<version> from the name when it equals the
    component's version (zlib-1.2.13 -> zlib), keeping the old name in
    bomlens:originalName;
  - sets the purl of the project's upstream repository at the release tag
    (pkg:github/madler/zlib@v1.2.13), from the same closed, checked table as
    upstream-purl.py, when the project is in it. The old purl stays in
    bomlens:originalPurl and the new one is marked bomlens:purlSource =
    upstream-map, as in a firmware scan. A project not in the table keeps its
    purl;
  - removes the unversioned CMake subproject component that names the same
    folder, moving its dependency edges to the vendored component.

The SBOM is changed in place. Prints what it changed.
"""

import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load_upstream():
    spec = importlib.util.spec_from_file_location("upstream_purl", os.path.join(HERE, "upstream-purl.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def prop(c, name):
    for p in c.get("properties") or []:
        if isinstance(p, dict) and p.get("name") == name:
            return p.get("value")
    return None


def is_vendored(c):
    return isinstance(c, dict) and prop(c, "cdx:vendored") == "true"


def norm_dir(value):
    return (value or "").strip().strip("/")


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    path = argv[1]
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    comps = doc.get("components")
    if not isinstance(comps, list) or not any(is_vendored(c) for c in comps):
        return 0
    up = load_upstream()
    by_name, by_cpe, _ = up.load_table()

    renamed = repurled = folded = 0
    by_dir = {}
    for c in comps:
        if not is_vendored(c):
            continue
        version = c.get("version") if isinstance(c.get("version"), str) else ""
        name = c.get("name") if isinstance(c.get("name"), str) else ""
        if version and name:
            m = re.match(r"^(?P<base>.+?)[-_]v?" + re.escape(version) + r"$", name)
            if m:
                c["properties"] = (c.get("properties") or []) + [{"name": "bomlens:originalName", "value": name}]
                c["name"] = name = m.group("base")
                renamed += 1
        if version and name:
            new = up.resolve(by_name, by_cpe, name, version, c.get("cpe"))
            old = c.get("purl") or ""
            if new and new != old and (not old or up.purl_type(old) == "generic"):
                props = [p for p in (c.get("properties") or [])
                         if not (isinstance(p, dict) and p.get("name") in ("bomlens:purlSource", "bomlens:originalPurl"))]
                if old:
                    props.append({"name": "bomlens:originalPurl", "value": old})
                props.append({"name": "bomlens:purlSource", "value": up.PURL_SOURCE})
                c["properties"] = props
                c["purl"] = new
                repurled += 1
        d = norm_dir(prop(c, "cdx:vendored:path"))
        if d:
            by_dir.setdefault(d, c)

    # The CMake subproject entry for a folder a vendored component already
    # stands for: no version, so it says nothing the vendored one does not.
    refmap = {}
    kept = []
    for c in comps:
        d = norm_dir(prop(c, "cdx:cmake:subprojectDir")) if isinstance(c, dict) else ""
        target = by_dir.get(d) if d else None
        if target is not None and c is not target and not is_vendored(c) and not (c.get("version") or "").strip():
            if c.get("bom-ref") and target.get("bom-ref"):
                refmap[c["bom-ref"]] = target["bom-ref"]
            folded += 1
            continue
        kept.append(c)
    doc["components"] = kept
    if refmap:
        deps = []
        merged = {}
        for d in doc.get("dependencies") or []:
            if not isinstance(d, dict):
                continue
            ref = refmap.get(d.get("ref"), d.get("ref"))
            on = []
            for r in d.get("dependsOn") or []:
                r = refmap.get(r, r)
                if r != ref and r not in on:
                    on.append(r)
            if ref in merged:
                for r in on:
                    if r not in merged[ref]["dependsOn"]:
                        merged[ref]["dependsOn"].append(r)
                continue
            entry = dict(d, ref=ref, dependsOn=on)
            merged[ref] = entry
            deps.append(entry)
        doc["dependencies"] = deps

    if renamed or repurled or folded:
        tmp = path + ".vendored.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, path)
        print("[vendored-upstream] %d vendored component(s) renamed, %d given their upstream purl, "
              "%d duplicate CMake subproject entr(ies) folded in" % (renamed, repurled, folded))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (OSError, ValueError, KeyError, re.error) as exc:
        print("[vendored-upstream] WARN: %s; the SBOM is left as it was" % exc, file=sys.stderr)
        sys.exit(1)
