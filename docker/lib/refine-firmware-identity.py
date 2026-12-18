#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Correct what the identification passes reported, using the files of the image.

Usage: refine-firmware-identity.py release|confidence <rootfs> <components.json>...

Each component array is edited in place.

`release`: A product listed in
bundled-release-map.json that was identified by the version of one of its own
tools takes the release version the other files of the same installation state,
in the component version, the CPE and the purl. Nothing changes where a source
or the program itself belongs to another distribution of the product. The tool's version stays in bomlens:toolVersion.

`confidence`: a component a signature checker alone reported from a
`name/version` token (string-only-identity-map.json), with no file of the
product in the root filesystem and no other kind of evidence beside the token,
is marked low confidence in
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
INSTALL_DIR = re.compile(r"/(?:s?bin|libexec|include|lib(?:64)?)/[^/]+(?:/[^/]+)?$")

sys.path.insert(0, HERE)
import firmware_files  # noqa: E402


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
            if firmware_files.is_file(root, path):
                yield os.path.relpath(path, root), path


def strings_of(root, path):
    blob = firmware_files.read_bytes(root, path, MAX_BYTES)
    return "\n".join(run.decode("ascii") for run in PRINTABLE.findall(blob))


def prefix_of(rel):
    """The installation a file belongs to: usr for usr/bin/x and usr/include/x."""
    m = INSTALL_DIR.search("/" + rel)
    return ("/" + rel)[:m.start()].strip("/") if m else None


def find_releases(root, entries):
    """(name, prefix) -> (release, file) where the sources of one installation
    agree and none of them belongs to another distribution."""
    rules = [(e["name"], re.compile(s["path"]), re.compile(s["pattern"]))
             for e in entries for s in e["sources"]]
    others = {e["name"]: re.compile(e["otherDistribution"]) for e in entries
              if e.get("otherDistribution")}
    found, blocked = {}, set()
    for rel, path in walk(root):
        wanted = [(n, p) for n, where, p in rules if where.search(rel)]
        if not wanted:
            continue
        text = strings_of(root, path)
        for name, pattern in wanted:
            key = (name, prefix_of(rel))
            if name in others and others[name].search(text):
                blocked.add(key)
            for m in pattern.finditer(text):
                found.setdefault(key, {}).setdefault(m.group(1), rel)
    return {k: next(iter(v.items())) for k, v in found.items()
            if len(v) == 1 and k not in blocked and k[1] is not None}


def locations(comp):
    out = [o.get("location", "") for o in (comp.get("evidence") or {}).get("occurrences") or []]
    out += [p.get("value", "") for p in comp.get("properties") or []
            if re.match(r"^syft:location:\d+:path$", str(p.get("name", "")))]
    return [loc.lstrip("/") for loc in out if loc]


def cpe_with_version(cpe, version):
    fields = cpe.split(":")
    if cpe.startswith("cpe:2.3:") and len(fields) > 5:
        fields[5] = version
    elif cpe.startswith("cpe:/") and len(fields) > 3:
        fields[3] = version
    return ":".join(fields)


def apply_release(root, comps, entries, releases):
    by_name = {e["name"]: e for e in entries}
    changed = 0
    for c in comps:
        name = c.get("name")
        old = c.get("version") or ""
        entry = by_name.get(name)
        if not entry or not re.match(entry["toolVersion"], old):
            continue
        # Only the release of the installation the component was read from.
        where = locations(c)
        hits = {releases.get((name, prefix_of(loc))) for loc in where}
        if len(hits) != 1 or None in hits:
            continue
        other = entry.get("otherDistribution")
        if other and any(re.search(other, strings_of(root, os.path.join(root, loc))) for loc in where):
            continue
        release, source = hits.pop()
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


def scan_for_products(root, wanted):
    """The file names of the tree, and the (product, version) tokens found in a
    file that also carries another kind of evidence of the product."""
    names, built_in = set(), set()
    marked = [(n, [re.compile(p.encode()) for p in (e.get("signatures") or {}).values()],
               re.compile(re.escape(n.encode()) + rb"/([0-9]+(?:\.[0-9]+)+)", re.I))
              for n, e in wanted.items()]
    for dirpath, _, filenames in os.walk(root):
        names.update(filenames)
        for fn in filenames:
            blob = firmware_files.read_bytes(root, os.path.join(dirpath, fn), MAX_BYTES)
            for name, kinds, token in marked:
                versions = token.findall(blob)
                if versions and any(k.search(blob) for k in kinds):
                    built_in.update((name, v.decode()) for v in versions)
    return names, built_in


def signature_only(comp):
    """True when no pass other than a signature checker described it."""
    return not comp.get("purl") and not any(
        str(p.get("name", "")).startswith("syft:") or p.get("name") == "bomlens:identifiedBy"
        for p in comp.get("properties") or [])


def apply_confidence(comps, entries, names, built_in, keep_cpe):
    wanted = {e["name"]: re.compile(e["files"]) for e in entries}
    changed = 0
    for c in comps:
        rule = wanted.get(c.get("name"))
        if not rule or not c.get("version") or not signature_only(c) \
           or (c["name"], c["version"]) in built_in or any(rule.match(n) for n in names):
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
            rewrite(path, lambda comps: apply_release(root, comps, entries, releases))
    else:
        entries = load_entries("string-only-identity-map.json")
        reported = set()

        def note(comps):
            reported.update(c.get("name") for c in comps if signature_only(c))
            return 0

        for path in files:
            rewrite(path, note)
        if not reported & {e["name"] for e in entries}:
            return 0
        names, built_in = scan_for_products(
            root, {e["name"]: e for e in entries if e["name"] in reported})
        keep_cpe = os.environ.get("FW_LOW_CONFIDENCE_CVE", "").lower() == "true"
        for path in files:
            rewrite(path, lambda comps: apply_confidence(comps, entries, names, built_in, keep_cpe))
    return 0


if __name__ == "__main__":
    sys.exit(main())
