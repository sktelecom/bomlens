#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Prepare one input SBOM of a product merge (merge-sbom.sh, MERGE_LAYER_ROOTS).

Usage: merge-layer.py <sbom.json> <layer-name> <index> <base:true|false>
                      <product-ref> <used-refs.json> <comps-out> <deps-out> <root-out>

A bom-ref is unique within one document, not across documents: two SBOMs can
both call their root "root". Before the inputs are joined, this step
  - gives every component without a bom-ref one: its purl, or
    bomlens-layer:<index>:<name>@<version>. An edge that named the component by
    its purl or by name@version, as older documents do, follows it;
  - gives a new bom-ref (<ref>#bomlens-layer-<index>) to a component whose ref
    an earlier input, the product root or another component of this input has;
  - rewrites the edges of this input the same way. A ref this input does not
    define is left as it is: it can name a component of another input;
  - puts the input's root first in the component list, marked
    bomlens:layerRoot, with the components nested in it beside it and an edge
    to each. <root-out> gets the root's ref. For the base input (its root
    becomes the product root) the root is not listed, and its edges start at
    <product-ref>.
Every listed component is tagged with its layer. <used-refs.json> holds the refs
taken so far and is updated; the caller starts it with the product's own.
"""

import json
import sys


def walk(comp):
    """comp and every component nested in it."""
    stack = [comp]
    while stack:
        c = stack.pop()
        yield c
        stack.extend(x for x in reversed(c.get("components") or []) if isinstance(x, dict))


def text(value):
    return value if isinstance(value, str) else ""


def main(argv):
    if len(argv) != 10:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    path, layer, index, base, product, used_path, comps_out, deps_out, root_out = argv[1:]
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    with open(used_path, encoding="utf-8") as fh:
        used = set(json.load(fh))
    if not isinstance(doc, dict):
        doc = {}
    # A component without a real name is syft's empty "os:unknown" noise.
    comps = [c for c in doc.get("components") or [] if isinstance(c, dict) and c.get("name")]
    root = (doc.get("metadata") or {}).get("component")
    root = root if isinstance(root, dict) and root.get("name") else None

    refs = {}      # ref in this document -> ref in the merged one
    aliases = {}   # purl or name@version of a component without a ref -> its ref
    mine = set()
    if root is not None and base == "true":
        # The base document's root, with what is nested in it, stays as the
        # product root. Its refs were reserved for it by the caller.
        own = text(root.get("bom-ref"))
        for name in (own, text(root.get("purl")), "%s@%s" % (root["name"], root.get("version") or "")):
            if name:
                (refs if name == own else aliases).setdefault(name, product)
        for c in walk(root):
            if c is not root and text(c.get("bom-ref")):
                refs.setdefault(c["bom-ref"], c["bom-ref"])
        root = None

    nested = []
    if root is not None:
        nested = [c for c in root.pop("components", None) or [] if isinstance(c, dict) and c.get("name")]
    listed = ([root] if root is not None else []) + nested + comps

    everything = [c for top in listed for c in walk(top)]
    stated = {text(c.get("bom-ref")) for c in everything}
    # Refs the document states itself are settled first, so that a ref given to
    # a component without one never takes the place of a stated one.
    for c in everything:
        ref = text(c.get("bom-ref"))
        if not ref:
            continue
        new, n = ref, 0
        while new in used or new in mine or (n and new in stated):
            n += 1
            new = "%s#bomlens-layer-%s%s" % (ref, index, "" if n == 1 else ".%d" % n)
        mine.add(new)
        refs.setdefault(ref, new)
        c["bom-ref"] = new
    for c in everything:
        if text(c.get("bom-ref")):
            continue
        purl = text(c.get("purl"))
        called = "%s@%s" % (c.get("name") or "", c.get("version") or "")
        stem = purl if purl and c is not root else "bomlens-layer:%s:%s" % (index, called)
        new, n = stem, 0
        while new in used or new in mine or new in stated:
            n += 1
            new = "%s#bomlens-layer-%s%s" % (stem, index, "" if n == 1 else ".%d" % n)
        mine.add(new)
        c["bom-ref"] = new
        for name in (purl, called):
            if name:
                aliases.setdefault(name, new)

    def final(ref):
        return refs.get(ref) or aliases.get(ref) or ref

    deps = []
    for d in doc.get("dependencies") or []:
        if not isinstance(d, dict) or not text(d.get("ref")):
            continue
        on = d.get("dependsOn")
        deps.append(dict(d, ref=final(d["ref"]),
                         dependsOn=[final(r) for r in (on if isinstance(on, list) else []) if text(r)]))
    if root is not None and nested:
        deps.append({"ref": root["bom-ref"], "dependsOn": [c["bom-ref"] for c in nested]})

    for c in listed:
        tags = [{"name": "bomlens:layer", "value": layer}]
        if c is root:
            c["properties"] = [p for p in c.get("properties") or []
                               if not (isinstance(p, dict) and p.get("name") == "bomlens:layerRoot")]
            tags.append({"name": "bomlens:layerRoot", "value": "true"})
        c["properties"] = (c.get("properties") or []) + tags

    with open(comps_out, "w", encoding="utf-8") as fh:
        json.dump(listed, fh, ensure_ascii=False)
    with open(deps_out, "w", encoding="utf-8") as fh:
        json.dump(deps, fh, ensure_ascii=False)
    with open(root_out, "w", encoding="utf-8") as fh:
        json.dump([root["bom-ref"]] if root is not None else [], fh, ensure_ascii=False)
    with open(used_path, "w", encoding="utf-8") as fh:
        json.dump(sorted(used | mine), fh, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (OSError, ValueError, RecursionError) as exc:
        print("[merge] ERROR: could not prepare a layer: %s" % exc, file=sys.stderr)
        sys.exit(1)
