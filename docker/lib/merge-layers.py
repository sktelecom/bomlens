#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Join the input SBOMs of a product merge (merge-sbom.sh, MERGE_LAYER_ROOTS).

Usage: merge-layers.py <out-dir> <root-meta.json> <product-ref> <purl-keys.json>
                       (<index> <layer-name> <base:true|false> <sbom.json>)...

<root-meta.json> holds the root component kept from an input (MERGE_ROOT_FROM)
or null; base is true for that input. <purl-keys.json> maps each purl to the
form it is compared in. Writes components.json, services.json,
dependencies.json, compositions.json and layer-roots.json to <out-dir>, and
<root-meta.json> again.

A bom-ref is unique within one document, not across documents: two SBOMs can
both call their root "root". So for each input this step
  - gives every component without a bom-ref one: its purl, or
    bomlens-layer:<index>:<name>@<version>. An edge that named the component by
    its purl or by name@version, as older documents do, follows it;
  - gives a new bom-ref (<ref>#bomlens-layer-<index>) to anything whose ref an
    earlier input, the product root or another part of this input has;
  - rewrites the references of this input the same way. A ref this input does
    not define is left as it is: it can name a component of another input;
  - puts the input's root first in the component list, marked
    bomlens:layerRoot, with the components nested in it beside it and an edge
    to each. The base input's root becomes the product root instead: it is not
    listed, and its edges, those to what is nested in it included, start at
    <product-ref>.
Every listed component and service is tagged with its layer. A
bomlens:layerRoot an input carries itself is dropped (the input roots of a
file merged earlier become components, marked bomlens:formerLayerRoot for the
conformance check's hint), and so is a bomlens:scan-target on
anything but an artifact listed at the top of the input that its root depends
on, so the marks in the result are the ones this merge wrote or kept. Both
marks are dropped from what is nested in the root kept from <root-meta.json>.

Then components with the same purl (or name and version) are joined. The first
one stays; what is nested in the others joins what is nested in it the same
way, level by level, and a reference to a dropped one follows the kept one. A
layer root is never joined: it stands for its layer. An edge to a ref nothing
in the result carries is dropped.

compositions keep what the inputs say about a component as long as they agree.
What they disagree about, the product and every other component of the graph are
stated as unknown in the first entry, because the merge itself knows nothing
about completeness. A statement that names no component speaks of its whole
input, not of the product, and is not carried.
"""

import json
import os
import sys
from urllib.parse import quote, unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cdx_refs import holders, rewrite  # noqa: E402


def text(value):
    return value if isinstance(value, str) else ""


def objects(value):
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


TARGET_TYPES = ("container", "firmware", "file", "device", "platform")


def walk(comp):
    """comp and every component nested in it."""
    stack = [comp]
    while stack:
        c = stack.pop()
        yield c
        stack.extend(reversed(objects(c.get("components"))))


def unmark(props, former, target):
    """props without bomlens:layerRoot (marked bomlens:formerLayerRoot when
    `former` and it was set) and, unless `target`, without bomlens:scan-target."""
    props = objects(props)
    was_root = any(p.get("name") == "bomlens:layerRoot" and p.get("value") == "true" for p in props)
    kept = [p for p in props
            if p.get("name") not in ("bomlens:layerRoot", "bomlens:formerLayerRoot")
            and (target or p.get("name") != "bomlens:scan-target")]
    if former and was_root:
        kept.append({"name": "bomlens:formerLayerRoot", "value": "true"})
    return kept


def called(comp):
    return "%s@%s" % (comp.get("name") or "", comp.get("version") or "")


def is_layer_root(comp):
    return any(p.get("name") == "bomlens:layerRoot" and p.get("value") == "true" for p in objects(comp.get("properties")))


class Refs:
    """The bom-refs taken so far, and new ones in linear time."""

    def __init__(self):
        self.used = set()
        self.counters = {}

    def take(self, ref, index, avoid):
        """ref, or the first free ref made from it that is not in avoid."""
        if ref not in self.used and ref not in avoid:
            self.used.add(ref)
            return ref
        n = self.counters.get((ref, index), 0)
        while True:
            n += 1
            new = "%s#bomlens-layer-%s%s" % (ref, index, "" if n == 1 else ".%d" % n)
            if new not in self.used and new not in avoid:
                break
        self.counters[(ref, index)] = n
        self.used.add(new)
        return new


class Merge:
    def __init__(self, meta, product, keys, version=""):
        self.product = product
        self.version = version
        self.meta = meta
        self.keys = keys
        self.refs = Refs()
        self.components, self.services, self.deps, self.compositions, self.roots = [], [], [], [], []
        self.moved = {}      # ref of a joined component -> the kept one's
        self.base_refs, self.base_names = {}, {}
        self.refs.used.add(product)
        if meta is None:
            return
        # The product root's own refs come first: no input takes one of them.
        meta.pop("bom-ref", None)
        for x in holders(meta):
            self.refs.used.add(x["bom-ref"])
            self.base_refs[x["bom-ref"]] = x["bom-ref"]
        for c in walk(meta):
            # What is nested in the kept root carries no input-root or
            # scan-target mark of its own: this merge wrote neither there.
            if c is not meta and isinstance(c.get("properties"), list):
                c["properties"] = unmark(c["properties"], True, False)
            if c is not meta and not text(c.get("bom-ref")):
                c["bom-ref"] = self.refs.take(text(c.get("purl")) or "bomlens-layer:root:" + called(c), "root", ())
                self.name(self.base_names, c)
        meta["bom-ref"] = product

    @staticmethod
    def name(names, comp, ref=None):
        """Let an edge find a component without a ref by its purl or name."""
        for n in (text(comp.get("purl")), called(comp)):
            if n:
                names.setdefault(n, ref or comp["bom-ref"])

    # ------------------------------------------------------------ one input
    def add(self, index, layer, base, doc):
        doc = doc if isinstance(doc, dict) else {}
        # A component without a real name is syft's empty "os:unknown" noise.
        comps = [c for c in objects(doc.get("components")) if c.get("name")]
        services = objects(doc.get("services"))
        meta = doc.get("metadata")
        root = meta.get("component") if isinstance(meta, dict) else None
        root = root if isinstance(root, dict) and root.get("name") else None
        # The scanned artifact an image, binary or firmware scan keeps under its
        # root (bomlens:scan-target, stamp-metadata.sh --keep-target): of an
        # artifact type, listed at the top of the input and named by the root's
        # own dependencies. Settled before the refs change.
        root_ref = text(root.get("bom-ref")) if root is not None else None
        root_deps = set()
        for d in objects(doc.get("dependencies")):
            if root_ref and d.get("ref") == root_ref and isinstance(d.get("dependsOn"), list):
                root_deps.update(r for r in d["dependsOn"] if text(r))
        targets = [c for c in comps + (objects(root.get("components")) if root is not None else [])
                   if c.get("type") in TARGET_TYPES and text(c.get("bom-ref")) in root_deps
                   and any(isinstance(p, dict) and p.get("name") == "bomlens:scan-target" and p.get("value") == "true"
                           for p in objects(c.get("properties")))]
        refs, names = {}, {}   # what this input calls something -> its ref in the result
        if base and root is not None:
            refs.update(self.base_refs)
            names.update(self.base_names)
            if text(root.get("bom-ref")):
                refs[root["bom-ref"]] = self.product
            self.name(names, root, self.product)
            root = None
        nested = []
        if root is not None:
            nested = [c for c in objects(root.pop("components", None)) if c.get("name")]
        listed = ([root] if root is not None else []) + nested + comps
        notes = []
        if root is not None:
            notes += self.fill_version(root)

        # Refs the document states itself are settled first, so that a ref given
        # to a component without one never takes the place of a stated one.
        stated = list(holders([listed, services]))
        taken = {x["bom-ref"] for x in stated}
        for x in stated:
            ref = x["bom-ref"]
            # The first holder may take the ref itself; a changed one never
            # takes a ref the document states elsewhere.
            new = ref if ref not in self.refs.used else self.refs.take(ref, index, taken)
            self.refs.used.add(new)
            refs.setdefault(ref, new)
            x["bom-ref"] = new
        for c in (c for top in listed for c in walk(top)):
            if text(c.get("bom-ref")):
                continue
            purl = text(c.get("purl"))
            stem = purl if purl and c is not root else "bomlens-layer:%s:%s" % (index, called(c))
            c["bom-ref"] = self.refs.take(stem, index, taken)
            self.name(names, c)

        def final(ref):
            return refs.get(ref) or names.get(ref) or ref

        rewrite([listed, services], final)
        for d in objects(doc.get("dependencies")):
            if text(d.get("ref")):
                self.deps.append((final(d["ref"]), {
                    key: [final(r) for r in d[key] if text(r)] for key in ("dependsOn", "provides")
                    if isinstance(d.get(key), list)}))
        if root is not None:
            self.roots.append(root["bom-ref"])
            if nested:
                self.deps.append((root["bom-ref"], {"dependsOn": [c["bom-ref"] for c in nested]}))
        for x in objects(doc.get("compositions")):
            rewrite(x, final)
            x["_index"] = index
            self.compositions.append(x)

        # Only the root of each input of this run is an input root: a mark
        # an input carries itself (the roots of an SBOM merged earlier, or a
        # mark written into any component) is dropped, so what it marked is
        # read as any component. So is a scan-target mark on anything but the
        # artifact the input's root stands on (targets, above).
        # A dropped input-root mark leaves bomlens:formerLayerRoot behind, which
        # no reader honours: the conformance check only names it in a hint.
        for c in (c for top in listed + services for c in walk(top)):
            if isinstance(c.get("properties"), list):
                c["properties"] = unmark(c["properties"], c is not root, any(c is t for t in targets))
        for c in listed + services:
            tags = [{"name": "bomlens:layer", "value": layer}]
            props = c["properties"] if isinstance(c.get("properties"), list) else []
            if c is root:
                tags.append({"name": "bomlens:layerRoot", "value": "true"})
                tags.extend(notes + self.fill_purl(c))
                written = {t["name"] for t in tags}
                props = [p for p in props if not (isinstance(p, dict) and p.get("name") in written)]
            c["properties"] = props + tags
        self.components += listed
        self.services += services

    def fill_version(self, root):
        """Give a layer root that states no version the version of its purl, or
        else the merge's own (merge-sbom.sh VERSION). Returns the properties that
        record what was filled."""
        if text(root.get("version")).strip():
            return []
        tail = text(root.get("purl")).split("#")[0].split("?")[0].rsplit("/", 1)[-1]
        if "@" in tail and unquote(tail.rsplit("@", 1)[1]).strip():
            root["version"] = unquote(tail.rsplit("@", 1)[1])
            return [{"name": "bomlens:version-source", "value": "purl"}]
        root["version"] = self.version
        sys.stderr.write("[merge] WARN: layer root '%s' has no version; it takes the merge version %s\n"
                         % (text(root.get("name")), self.version))
        return [{"name": "bomlens:version-source", "value": "merge-version"}]

    @staticmethod
    def fill_purl(root):
        """Give a layer root that states no purl pkg:generic/<name>@<version>,
        percent-encoded, marked bomlens:purl-source=generated. What the input
        states is kept."""
        if text(root.get("purl")).strip():
            return []
        root["purl"] = "pkg:generic/%s@%s" % (quote(text(root["name"]), safe=""), quote(text(root["version"]), safe=""))
        return [{"name": "bomlens:purl-source", "value": "generated"}]

    # ------------------------------------------------------------ joining
    def key(self, comp):
        purl = comp.get("purl")
        return self.keys.get(purl, purl) if isinstance(purl, str) else called(comp)

    @staticmethod
    def same_file(a, b):
        """False when the two state different content for one hash algorithm."""
        ha = {h.get("alg"): str(h.get("content")).lower() for h in objects(a.get("hashes"))}
        return all(ha.get(h.get("alg"), str(h.get("content")).lower()) == str(h.get("content")).lower()
                   for h in objects(b.get("hashes")))

    def join(self, kept, dropped):
        self.moved[dropped["bom-ref"]] = kept["bom-ref"]
        theirs = objects(dropped.get("components"))
        if not theirs:
            return
        mine = objects(kept.get("components"))
        free = {}
        for c in mine:
            free.setdefault((self.key(c), c.get("type")), []).append(c)
        for c in theirs:
            same = free.get((self.key(c), c.get("type")), [])
            at = next((i for i, x in enumerate(same) if self.same_file(x, c)), None)
            if at is None:
                mine.append(c)
            else:
                self.join(same.pop(at), c)
        kept["components"] = mine

    def result(self):
        first, comps = {}, []
        for c in self.components:
            key = self.key(c)
            if is_layer_root(c):
                comps.append(c)
            elif key in first:
                self.join(first[key], c)
            else:
                first[key] = c
                comps.append(c)
        comps.sort(key=lambda c: text(c.get("purl")) or called(c))

        def moved(ref):
            return self.moved.get(ref, ref)

        rewrite([comps, self.services], moved)
        known = {x["bom-ref"] for x in holders([comps, self.services])} | {self.product}
        if self.meta is not None:
            known.update(x["bom-ref"] for x in holders(self.meta))
        edges = {}
        for ref, lists in self.deps + [(self.product, {"dependsOn": self.roots})]:
            at = moved(ref)
            if at not in known:
                continue
            for key, targets in lists.items():
                have = edges.setdefault(at, {}).setdefault(key, set())
                # Two joined components can have named each other.
                have.update(moved(t) for t in targets if moved(t) in known and (moved(t) != at or t == ref))
        deps = []
        for ref in sorted(edges):
            if any(edges[ref].values()):
                entry = {"ref": ref, "dependsOn": sorted(edges[ref].get("dependsOn", ()))}
                if edges[ref].get("provides"):
                    entry["provides"] = sorted(edges[ref]["provides"])
                deps.append(entry)
        return comps, deps, self.complete(moved, known, [d["ref"] for d in deps])

    def complete(self, moved, known, graph):
        """The inputs' compositions, with what they disagree about as unknown."""
        said = {}
        stated = [x for x in self.compositions if isinstance(x.get("aggregate"), str)]
        for x in stated:
            rewrite(x, moved)
            for field in ("assemblies", "dependencies"):
                x[field] = [r for r in x.get(field) or [] if isinstance(r, str) and r in known and r != self.product]
                for r in x[field]:
                    said.setdefault((field, r), set()).add(x["aggregate"])
        out = []
        for x in stated:
            entry = {"aggregate": x["aggregate"]}
            for field in ("assemblies", "dependencies"):
                refs = [r for r in x[field] if len(said[(field, r)]) == 1]
                if refs:
                    entry[field] = refs
            if len(entry) == 1 or entry in out:
                continue
            if text(x.get("bom-ref")):
                entry["bom-ref"] = self.refs.take(x["bom-ref"], x["_index"], ())
            out.append(entry)
        if not said:
            return []

        def disputed(field):
            return sorted(r for (f, r), values in said.items() if f == field and len(values) > 1)

        silent = [r for r in graph if ("dependencies", r) not in said]
        unknown = {"aggregate": "unknown", "dependencies": sorted(silent + disputed("dependencies")) or [self.product]}
        if disputed("assemblies"):
            unknown["assemblies"] = disputed("assemblies")
        return [unknown] + out


def main(argv):
    if len(argv) < 9 or (len(argv) - 5) % 4:
        print("\n".join(__doc__.strip().splitlines()[2:4]), file=sys.stderr)
        return 2
    out, meta_path, product, keys_path = argv[1:5]

    def load(path):
        with open(path, encoding="utf-8-sig") as fh:
            return json.load(fh)

    def store(path, value):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(value, fh, ensure_ascii=False)

    meta = load(meta_path)
    merge = Merge(meta if isinstance(meta, dict) else None, product, load(keys_path), os.environ.get("MERGE_VERSION", ""))
    for i in range(5, len(argv), 4):
        index, layer, base, path = argv[i:i + 4]
        merge.add(index, layer, base == "true", load(path))
    comps, deps, compositions = merge.result()
    store(meta_path, merge.meta)
    for name, value in (("components", comps), ("services", merge.services), ("dependencies", deps),
                        ("compositions", compositions), ("layer-roots", merge.roots)):
        store(os.path.join(out, name + ".json"), value)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print("[merge] ERROR: could not join the inputs: %s" % exc, file=sys.stderr)
        sys.exit(1)
