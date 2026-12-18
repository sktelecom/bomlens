#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Correct what the identification passes reported, using the files of the image.

Usage: refine-firmware-identity.py release|confidence <rootfs> <components.json>...

Each component array is edited in place.

`release`: A product listed in
bundled-release-map.json that was identified by the version of one of its own
tools takes the release version its other files state, in the component
version, the CPE and the purl. The tool's version stays in bomlens:toolVersion.

`confidence`: a component a signature checker alone reported from a
`name/version` token (string-only-identity-map.json), with no file of the
product in the root filesystem, is marked low confidence in
evidence.identity. Its CPE moves to bomlens:suppressedCpe, so no advisory is
matched; FW_LOW_CONFIDENCE_CVE=true leaves the CPE where it was.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PRINTABLE = re.compile(rb"[\x20-\x7e\t]{2,}")
MAX_BYTES = 64 * 1024 * 1024


def load_entries(name):
    try:
        with open(os.path.join(HERE, name), encoding="utf-8") as fh:
            return json.load(fh).get("entries") or []
    except (OSError, ValueError) as exc:
        print(f"[identity] WARN: cannot read {name} ({exc}); skipping", file=sys.stderr)
        return []


def walk(root):
    """(path inside the root filesystem, path on disk) of every regular file."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            path = os.path.join(dirpath, fn)
            if not os.path.islink(path) and os.path.isfile(path):
                yield os.path.relpath(path, root), path


def strings_of(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return ""
        with open(path, "rb") as fh:
            blob = fh.read()
    except OSError:
        return ""
    return "\n".join(run.decode("ascii") for run in PRINTABLE.findall(blob))


def find_releases(root, entries):
    """name -> (release, file) for the entries whose sources agree on one."""
    rules = [(e["name"], re.compile(s["path"]), re.compile(s["pattern"]))
             for e in entries for s in e["sources"]]
    found = {}
    for rel, path in walk(root):
        wanted = [(n, p) for n, where, p in rules if where.search(rel)]
        if not wanted:
            continue
        text = strings_of(path)
        for name, pattern in wanted:
            for m in pattern.finditer(text):
                found.setdefault(name, {}).setdefault(m.group(1), rel)
    return {n: next(iter(v.items())) for n, v in found.items() if len(v) == 1}


def cpe_with_version(cpe, version):
    fields = cpe.split(":")
    if cpe.startswith("cpe:2.3:") and len(fields) > 5:
        fields[5] = version
    elif cpe.startswith("cpe:/") and len(fields) > 3:
        fields[3] = version
    return ":".join(fields)


def apply_release(comps, entries, releases):
    tool = {e["name"]: re.compile(e["toolVersion"]) for e in entries}
    changed = 0
    for c in comps:
        name = c.get("name")
        old = c.get("version") or ""
        if name not in releases or not tool[name].match(old):
            continue
        release, source = releases[name]
        if release == old:
            continue
        c["version"] = release
        if c.get("cpe"):
            c["cpe"] = cpe_with_version(c["cpe"], release)
        if c.get("purl"):
            c["purl"] = c["purl"].replace("@" + old, "@" + release, 1)
        props = c.get("properties") or []
        for p in props:
            if p.get("name") == "syft:cpe23":
                p["value"] = cpe_with_version(p.get("value", ""), release)
        props += [{"name": "bomlens:toolVersion", "value": old},
                  {"name": "bomlens:versionEvidence", "value": f"{source}: {release}"}]
        c["properties"] = props
        changed += 1
    return changed


LOW_CONFIDENCE = 0.3


def file_names(root):
    for _, _, filenames in os.walk(root):
        yield from filenames


def signature_only(comp):
    """True when no pass other than a signature checker described it."""
    return not comp.get("purl") and not any(
        str(p.get("name", "")).startswith("syft:") or p.get("name") == "bomlens:identifiedBy"
        for p in comp.get("properties") or [])


def apply_confidence(comps, entries, names, keep_cpe):
    wanted = {e["name"]: re.compile(e["files"]) for e in entries}
    changed = 0
    for c in comps:
        rule = wanted.get(c.get("name"))
        if not rule or not c.get("version") or not signature_only(c) \
           or any(rule.match(n) for n in names):
            continue
        token = f"{c['name']}/{c['version']}"
        c.setdefault("evidence", {})["identity"] = [{
            "field": "name",
            "confidence": LOW_CONFIDENCE,
            "methods": [{"technique": "binary-analysis", "confidence": LOW_CONFIDENCE,
                         "value": f"one version string ({token}); no file of the product"}],
        }]
        props = c.get("properties") or []
        props.append({"name": "bomlens:confidence", "value": "low"})
        if c.get("cpe") and not keep_cpe:
            props += [{"name": "bomlens:suppressedCpe", "value": c.pop("cpe")},
                      {"name": "bomlens:cpeUnmapped", "value": "true"}]
        c["properties"] = props
        changed += 1
        print(f"[identity] {token}: one version string and no file of the product; "
              f"marked low confidence.", file=sys.stderr)
    return changed


def rewrite(path, fn):
    try:
        with open(path, encoding="utf-8") as fh:
            comps = json.load(fh)
    except (OSError, ValueError):
        return
    if isinstance(comps, list) and fn(comps):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(comps, fh, ensure_ascii=False)


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("release", "confidence"):
        print(__doc__, file=sys.stderr)
        return 2
    command, root, files = sys.argv[1], sys.argv[2], sys.argv[3:]
    if not os.path.isdir(root):
        return 0
    if command == "release":
        entries = load_entries("bundled-release-map.json")
        releases = find_releases(root, entries)
        for path in files:
            rewrite(path, lambda comps: apply_release(comps, entries, releases))
    else:
        entries = load_entries("string-only-identity-map.json")
        names = set(file_names(root))
        keep_cpe = os.environ.get("FW_LOW_CONFIDENCE_CVE", "").lower() == "true"
        for path in files:
            rewrite(path, lambda comps: apply_confidence(comps, entries, names, keep_cpe))
    return 0


if __name__ == "__main__":
    sys.exit(main())
