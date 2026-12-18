#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Correct what the identification passes reported, using the files of the image.

Usage: refine-firmware-identity.py release <rootfs> <components.json>...

`release` edits each component array in place. A product listed in
bundled-release-map.json that was identified by the version of one of its own
tools takes the release version its other files state, in the component
version, the CPE and the purl. The tool's version stays in bomlens:toolVersion.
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
    if len(sys.argv) < 3 or sys.argv[1] != "release":
        print(__doc__, file=sys.stderr)
        return 2
    root, files = sys.argv[2], sys.argv[3:]
    entries = load_entries("bundled-release-map.json")
    releases = find_releases(root, entries) if os.path.isdir(root) else {}
    for path in files:
        rewrite(path, lambda comps: apply_release(comps, entries, releases))
    return 0


if __name__ == "__main__":
    sys.exit(main())
