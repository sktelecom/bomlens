#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Carry every CycloneDX dependency edge into the SPDX exports.

Usage: spdx_dependencies.py <source.cdx.json> <target.spdx.json>   (SPDX 2.3)

`syft convert` writes the edges between the packages it knows as such and drops
the others: those of a container image or a firmware image, and those of its
files. This adds each missing edge whose two ends are in the SPDX file, as
DEPENDENCY_OF (dependency first), the way syft writes the ones it keeps.

It adds which component holds which (CycloneDX nested components) as
CONTAINS, holder first, since syft has the document root CONTAIN them all.

It also corrects the files. For a file component without a hash syft writes a
SHA-1 of zeros, which is removed. SPDX 2.3 requires a SHA-1 on every file, so
a file without one becomes a package with primaryPackagePurpose FILE under the
same identifier, with the checksums the CycloneDX file does record.

spdx3-software.py uses the matching below for the SPDX 3.0.1 export.
"""
import json
import os
import re
import sys

ID_UNSAFE = re.compile(r"[^A-Za-z0-9.-]")
NOASSERTION = "NOASSERTION"


def all_components(components):
    for component in components or []:
        if isinstance(component, dict):
            yield component
            yield from all_components(component.get("components"))


def match_packages(cdx, packages, described):
    """bom-ref -> identifier of the SPDX package for that component.

    `packages` holds (identifier, purl, name, version). syft and the steps after
    it end a package identifier with the component's bom-ref, which tells apart
    two packages with the same purl. Without that, the purl and then the name
    and version are used where only one package has them.
    """
    components = list(all_components(cdx.get("components")))
    root = (cdx.get("metadata") or {}).get("component")
    if isinstance(root, dict):
        components.append(root)
    components = [c for c in components if c.get("bom-ref") and c.get("type") != "file"]

    suffixes = {}
    for component in components:
        suffixes.setdefault(ID_UNSAFE.sub("-", str(component["bom-ref"])), set()).add(component["bom-ref"])
    found, claimed = {}, set()
    for identifier, _, _, _ in packages:
        # Leftmost separator first, so the longest reference wins.
        for match in re.finditer(r"[-:]", identifier):
            refs = suffixes.get(identifier[match.end():])
            if refs:
                if len(refs) == 1:
                    found.setdefault(next(iter(refs)), identifier)
                    claimed.add(identifier)
                break

    by_purl, by_name = {}, {}
    for identifier, purl, name, version in packages:
        if identifier in claimed:
            continue
        if purl:
            by_purl.setdefault(purl, []).append(identifier)
        by_name.setdefault((name or "", version or ""), []).append(identifier)
    for component in components:
        ref = component["bom-ref"]
        if ref in found:
            continue
        hits = by_purl.get(component.get("purl")) if component.get("purl") else None
        if not hits:
            hits = by_name.get((component.get("name") or "", str(component.get("version") or "")))
        if hits and len(hits) == 1:
            found[ref] = hits[0]
    if isinstance(root, dict) and root.get("bom-ref") and described:
        found.setdefault(root["bom-ref"], described)
    return found


def match_files(cdx, files, algorithms):
    """bom-ref -> identifier of the SPDX file for each file component.

    `files` holds (identifier, name, {(algorithm, value)}), with the algorithm
    named as `algorithms` maps the CycloneDX names. Two components with the same
    path and content are one SPDX file.
    """
    by_name = {}
    for identifier, name, sums in files:
        by_name.setdefault(name.lstrip("/"), []).append((identifier, sums))
    found = {}
    for component in all_components(cdx.get("components")):
        if component.get("type") != "file" or not component.get("bom-ref"):
            continue
        sums = {(algorithms[h["alg"]], h["content"].lower()) for h in component.get("hashes") or []
                if isinstance(h, dict) and h.get("alg") in algorithms and isinstance(h.get("content"), str)}
        names = [component.get("name") or ""] + [
            str(p.get("value")) for p in component.get("properties") or []
            if isinstance(p, dict) and p.get("name") == "bsi:component:filename"]
        hits = [h for n in names for h in by_name.get(n.lstrip("/"), [])]
        best = [i for i, s in hits if s == sums] or [i for i, s in hits if s and s <= sums]
        if not best and len(hits) == 1 and not hits[0][1]:
            best = [hits[0][0]]
        if best:
            found[component["bom-ref"]] = best[0]
    return found


def edges(cdx, ids):
    """The dependency edges as (dependent, dependency) identifier pairs, and how
    many have an end that is not in the SPDX file."""
    pairs, seen, lost = [], set(), 0
    for entry in cdx.get("dependencies") or []:
        if not isinstance(entry, dict):
            continue
        for target in entry.get("dependsOn") or []:
            pair = (ids.get(entry.get("ref")), ids.get(target))
            if None in pair:
                lost += 1
            elif pair[0] != pair[1] and pair not in seen:
                seen.add(pair)
                pairs.append(pair)
    return pairs, lost


def nesting(cdx, ids):
    """The CycloneDX nesting (components[].components[]) as (holder, nested)
    identifier pairs, for the two ends the SPDX file holds. `syft convert`
    writes every nested component as a package that the document root
    CONTAINS, and drops which component held it."""
    pairs, seen = [], set()
    stack = [c for c in cdx.get("components") or [] if isinstance(c, dict)]
    while stack:
        holder = stack.pop()
        for nested in holder.get("components") or []:
            if not isinstance(nested, dict):
                continue
            stack.append(nested)
            pair = (ids.get(holder.get("bom-ref")), ids.get(nested.get("bom-ref")))
            if None not in pair and pair[0] != pair[1] and pair not in seen:
                seen.add(pair)
                pairs.append(pair)
    return pairs


def is_zero(algorithm, value):
    return algorithm.upper() == "SHA1" and bool(value) and not value.strip("0")


def file_package(entry):
    package = {
        "SPDXID": entry["SPDXID"],
        "name": entry.get("fileName") or "",
        "packageFileName": entry.get("fileName") or "",
        "downloadLocation": NOASSERTION,
        "filesAnalyzed": False,
        "licenseConcluded": entry.get("licenseConcluded") or NOASSERTION,
        "licenseDeclared": NOASSERTION,
        "copyrightText": entry.get("copyrightText") or NOASSERTION,
        "primaryPackagePurpose": "FILE",
    }
    if entry.get("checksums"):
        package["checksums"] = entry["checksums"]
    if entry.get("comment"):
        package["comment"] = entry["comment"]
    return package


def complete_spdx2(cdx, spdx):
    """Change the SPDX 2.3 document in place; return how many edges were lost."""
    algorithms = {"SHA-1": "SHA1", "SHA-256": "SHA256", "SHA-384": "SHA384", "SHA-512": "SHA512",
                  "MD5": "MD5", "SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384", "SHA3-512": "SHA3-512",
                  "BLAKE2b-256": "BLAKE2b-256", "BLAKE2b-384": "BLAKE2b-384",
                  "BLAKE2b-512": "BLAKE2b-512", "BLAKE3": "BLAKE3"}
    packages = [p for p in spdx.get("packages") or [] if isinstance(p, dict) and p.get("SPDXID")]
    files = [f for f in spdx.get("files") or [] if isinstance(f, dict) and f.get("SPDXID")]
    relationships = spdx.get("relationships") or []
    for entry in files:
        sums = [s for s in entry.get("checksums") or []
                if not is_zero(s.get("algorithm") or "", s.get("checksumValue") or "")]
        entry["checksums"] = sums

    described = next((r.get("relatedSpdxElement") for r in relationships
                      if r.get("relationshipType") == "DESCRIBES"), None)
    ids = match_packages(cdx, [
        (p["SPDXID"],
         next((r.get("referenceLocator") for r in p.get("externalRefs") or []
               if r.get("referenceType") == "purl"), None),
         p.get("name"), p.get("versionInfo")) for p in packages], described)
    ids.update(match_files(cdx, [
        (f["SPDXID"], f.get("fileName") or "",
         {(s["algorithm"], s["checksumValue"].lower()) for s in f["checksums"]}) for f in files], algorithms))

    have = set()
    for r in relationships:
        if r.get("relationshipType") == "DEPENDENCY_OF":
            have.add((r.get("relatedSpdxElement"), r.get("spdxElementId")))
        elif r.get("relationshipType") == "DEPENDS_ON":
            have.add((r.get("spdxElementId"), r.get("relatedSpdxElement")))
    pairs, lost = edges(cdx, ids)
    relationships.extend({"spdxElementId": dependency, "relatedSpdxElement": dependent,
                          "relationshipType": "DEPENDENCY_OF"}
                         for dependent, dependency in pairs if (dependent, dependency) not in have)
    # Which component holds which, as CONTAINS (the holder first).
    held = {(r.get("spdxElementId"), r.get("relatedSpdxElement")) for r in relationships
            if r.get("relationshipType") == "CONTAINS"}
    relationships.extend({"spdxElementId": holder, "relatedSpdxElement": nested,
                          "relationshipType": "CONTAINS"}
                         for holder, nested in nesting(cdx, ids) if (holder, nested) not in held)
    spdx["relationships"] = relationships

    unhashed = {f["SPDXID"]: f for f in files
                if not any(s.get("algorithm") == "SHA1" for s in f["checksums"])}
    if unhashed:
        spdx["files"] = [f for f in files if f["SPDXID"] not in unhashed]
        if not spdx["files"]:
            del spdx["files"]
        spdx["packages"] = packages + [file_package(f) for f in unhashed.values()]
        for package in packages:
            held = package.get("hasFiles")
            if not isinstance(held, list):
                continue
            kept = [i for i in held if i not in unhashed]
            if len(kept) == len(held):
                continue
            package["hasFiles"] = kept
            if not kept:
                del package["hasFiles"]
            # The verification code was computed over files that have moved.
            package["filesAnalyzed"] = False
            package.pop("packageVerificationCode", None)
            package.pop("licenseInfoFromFiles", None)
    return lost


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
        lost = complete_spdx2(cdx, spdx)
        tmp = target + ".dependencies.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(spdx, fh)
        os.replace(tmp, target)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as err:
        print("[spdx] WARN: the dependencies were not completed in the SPDX file: %r" % err, file=sys.stderr)
        return 0
    if lost:
        print("[spdx] WARN: %d dependency edge(s) name a component the SPDX file does not hold." % lost,
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
