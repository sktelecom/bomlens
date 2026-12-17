#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Carry component hashes into the SPDX 2.3 export.

Usage: spdx-hashes.py <source.cdx.json> <target.spdx.json>

`syft convert` writes no package checksums. A package is matched by purl, or by
name and version where the component has no purl. One listed with differing
hashes gets none, because which SPDX package is which cannot be told.
"""
import json
import os
import re
import sys

ALGORITHMS = {
    "MD5": "MD5", "SHA-1": "SHA1", "SHA-256": "SHA256", "SHA-384": "SHA384",
    "SHA-512": "SHA512", "SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384",
    "SHA3-512": "SHA3-512", "BLAKE2b-256": "BLAKE2b-256", "BLAKE2b-384": "BLAKE2b-384",
    "BLAKE2b-512": "BLAKE2b-512", "BLAKE3": "BLAKE3",
}
HEX = re.compile(r"^[0-9a-fA-F]+$")


def walk(components):
    for component in components or []:
        if not isinstance(component, dict) or component.get("type") == "file":
            continue
        yield component
        yield from walk(component.get("components"))


def sums_of(component):
    return frozenset((ALGORITHMS[h["alg"]], h["content"].lower())
                     for h in component.get("hashes") or []
                     if isinstance(h, dict) and h.get("alg") in ALGORITHMS
                     and isinstance(h.get("content"), str) and HEX.match(h["content"]))


def main():
    if len(sys.argv) < 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    source, target = sys.argv[1], sys.argv[2]
    try:
        with open(source, encoding="utf-8") as fh:
            cdx = json.load(fh)
        with open(target, encoding="utf-8") as fh:
            spdx = json.load(fh)
    except (OSError, ValueError) as err:
        print("[spdx] WARN: could not carry component hashes: %s" % err, file=sys.stderr)
        return 0
    components = list(walk(cdx.get("components")))
    root = (cdx.get("metadata") or {}).get("component")
    if isinstance(root, dict):
        components.append(root)
    sets = {}
    for component in components:
        key = component.get("purl") or (component.get("name") or "", component.get("version") or "")
        sets.setdefault(key, set()).add(sums_of(component))
    changed = False
    for package in spdx.get("packages") or []:
        purl = next((r.get("referenceLocator") for r in package.get("externalRefs") or []
                     if r.get("referenceType") == "purl"), None)
        # A package with a purl is matched by it alone: a component without one
        # that shares its name and version may be something else.
        found = sets.get(purl or (package.get("name") or "", package.get("versionInfo") or ""))
        if not found or len(found) != 1 or not next(iter(found)):
            continue
        package["checksums"] = [{"algorithm": a, "checksumValue": v}
                                for a, v in sorted(next(iter(found)))]
        changed = True
    if not changed:
        return 0
    tmp = target + ".hashes.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(spdx, fh)
        os.replace(tmp, target)
    except OSError as err:
        print("[spdx] WARN: could not write component hashes: %s" % err, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
