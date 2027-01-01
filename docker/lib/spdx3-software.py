#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Complete the SPDX 3.0.1 export of a software SBOM.

Usage: spdx3-software.py <source.cdx.json> <target.spdx3.json> [--stable]

`syft convert` leaves out what the CycloneDX file records and SPDX 3 can hold,
so this adds it to the file it wrote:

  * the document and SBOM get the scanned project's name, and the SBOM's root
    element is the project instead of syft's blank wrapper package;
  * every dependency edge whose two ends are in the file is written, those of
    container images, firmware images and files included;
  * the SHA-1 of zeros syft gives a file without a hash is removed;
  * container images and the distribution become packages, and the packages
    recorded as part of an image are related to it with `contains`;
  * component hashes become `verifiedUsing`;
  * a declared component's build outputs are held by that component, with their
    checksums, file names and supplier;
  * a licence CycloneDX marks "concluded" is a concluded licence, and the
    "concluded: no assertion" relationships syft adds are removed, because the
    CycloneDX file asserts no conclusion for those components.

Element identifiers syft numbers in an order that changes from run to run are
replaced by identifiers derived from the element's content. With --stable the
creation time and the random document namespace are pinned as well, so two runs
over the same input give the same bytes.

Nothing is invented: every added value comes from the CycloneDX file.
"""
import hashlib
import json
import os
import re
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import spdx_creators  # noqa: E402
import spdx_dependencies  # noqa: E402
ROOT_PREFIX = "SPDXRef:DocumentRoot-"
NOASSERTION_LICENSE = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense"
PROP_IMAGE = "bomlens:container:image"
PROP_DECLARED = "bomlens:declared"
ALGORITHMS = {
    "MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256", "SHA-384": "sha384",
    "SHA-512": "sha512", "SHA3-256": "sha3_256", "SHA3-384": "sha3_384",
    "SHA3-512": "sha3_512", "BLAKE2b-256": "blake2b256", "BLAKE2b-384": "blake2b384",
    "BLAKE2b-512": "blake2b512", "BLAKE3": "blake3",
}
PURPOSES = {
    "application": "application", "framework": "framework", "library": "library",
    "container": "container", "platform": "platform", "operating-system": "operatingSystem",
    "device": "device", "device-driver": "deviceDriver", "firmware": "firmware",
    "file": "file", "data": "data",
}
HEX = re.compile(r"^[0-9a-fA-F]+$")
ID_UNSAFE = re.compile(r"[^A-Za-z0-9.-]")
# Identifiers syft assigns in iteration order, which differs between runs.
NUMBERED = re.compile(r"^SPDXRef:(Relationship|ListedLicense|DisjunctiveLicenseSet|"
                      r"ConjunctiveLicenseSet|WithAdditionOperator|OrLaterOperator|Person|Organization|ListedLicenseException)-\d+$")


def props(component, name):
    return [str(p.get("value")) for p in component.get("properties") or []
            if isinstance(p, dict) and p.get("name") == name and p.get("value")]


def walk(components):
    """Every component, nested ones included, except nested files."""
    for component in components or []:
        if not isinstance(component, dict):
            continue
        yield component
        for child in walk(component.get("components")):
            if child.get("type") != "file":
                yield child


def hashes(component):
    found = set()
    for h in component.get("hashes") or []:
        if isinstance(h, dict) and h.get("alg") in ALGORITHMS \
                and isinstance(h.get("content"), str) and HEX.match(h["content"]):
            found.add((ALGORITHMS[h["alg"]], h["content"].lower()))
    return frozenset(found)


def integrity(sums):
    return [{"type": "Hash", "algorithm": a, "hashValue": v} for a, v in sorted(sums)]


def key_of(component):
    return component.get("purl") or (component.get("name") or "", component.get("version") or "")


class Document:
    def __init__(self, data):
        self.data = data
        self.graph = data["@graph"]
        self.creation = next(e["@id"] for e in self.graph if e.get("type") == "CreationInfo")
        self.ids = {e["spdxId"] for e in self.graph if e.get("spdxId")}

    def of_type(self, kind):
        return [e for e in self.graph if e.get("type") == kind]

    def by_id(self, identifier):
        return next((e for e in self.graph if e.get("spdxId") == identifier), None)

    def add(self, element):
        base, n = element["spdxId"], 1
        while element["spdxId"] in self.ids:
            n += 1
            element["spdxId"] = "%s-%d" % (base, n)
        self.ids.add(element["spdxId"])
        element["creationInfo"] = self.creation
        self.graph.append(element)
        return element

    def relate(self, subject, kind, targets):
        if not targets:
            return
        number = "SPDXRef:Relationship-%d" % (len(self.graph) + 1000000)
        self.add({"type": "Relationship", "spdxId": number, "from": subject,
                  "relationshipType": kind, "to": list(targets)})

    def packages(self):
        """Packages by purl, and by (name, version)."""
        index = {}
        for package in self.of_type("software_Package"):
            if package.get("software_packageUrl"):
                index.setdefault(package["software_packageUrl"], []).append(package)
            index.setdefault((package.get("name") or "",
                              package.get("software_packageVersion") or ""), []).append(package)
        return index


def set_root(doc, cdx):
    """Name the document after the project and make the project its root."""
    root = (cdx.get("metadata") or {}).get("component")
    if not isinstance(root, dict) or not root.get("name"):
        return
    name = "-".join(str(v) for v in (root.get("name"), root.get("version")) if v)
    sboms = doc.of_type("software_Sbom")
    for element in doc.of_type("SpdxDocument") + sboms:
        element["name"] = name

    blank = next((e for e in doc.of_type("software_Package")
                  if str(e.get("spdxId", "")).startswith(ROOT_PREFIX)
                  and (e.get("name") or "unknown") == "unknown"), None)
    if blank is None:
        return
    index = doc.packages()
    matches = [p for p in index.get(key_of(root), []) if p is not blank]
    if not matches:
        matches = [p for p in index.get((root.get("name"), str(root.get("version") or "")), [])
                   if p is not blank]
    purpose = PURPOSES.get(root.get("type"))
    if not matches:
        blank["name"] = root["name"]
        if root.get("version"):
            blank["software_packageVersion"] = str(root["version"])
        if str(root.get("purl") or "").startswith("pkg:"):
            blank["software_packageUrl"] = root["purl"]
        if purpose:
            blank["software_primaryPurpose"] = purpose
        return

    real, old = matches[0], blank["spdxId"]
    new = real["spdxId"]
    if purpose:
        real["software_primaryPurpose"] = purpose
    doc.graph.remove(blank)
    doc.ids.discard(old)
    for element in list(doc.graph):
        if element.get("type") == "Relationship":
            # What the wrapper itself was said to be licensed under says nothing
            # about the project.
            if element.get("from") == old and "License" in element.get("relationshipType", ""):
                doc.graph.remove(element)
                continue
            if element.get("from") == old:
                element["from"] = new
            element["to"] = [new if t == old else t for t in element.get("to", [])]
            element["to"] = [t for t in element["to"] if t != element["from"]]
            if not element["to"]:
                doc.graph.remove(element)
    for sbom in sboms:
        sbom["rootElement"] = [new if r == old else r for r in sbom.get("rootElement", [])]


def root_ids(doc):
    return [r for sbom in doc.of_type("software_Sbom") for r in sbom.get("rootElement", [])]


def add_containers(doc, cdx):
    components = list(walk(cdx.get("components")))
    # Top level only, as in the SPDX 2.3 export (spdx-containers.py).
    carried = [c for c in cdx.get("components") or []
               if isinstance(c, dict) and c.get("type") in ("container", "operating-system")]
    if not carried:
        return
    images, added = {}, []
    for number, component in enumerate(carried):
        ident = "SPDXRef:Package-%s-%s-%s" % (
            component["type"], ID_UNSAFE.sub("-", str(component.get("name") or "unnamed")),
            ID_UNSAFE.sub("-", str(component.get("bom-ref") or number)))
        package = {"type": "software_Package", "spdxId": ident,
                   "name": component.get("name") or "unnamed",
                   "software_downloadLocation": "NOASSERTION",
                   "software_copyrightText": "NOASSERTION",
                   "software_primaryPurpose": PURPOSES[component["type"]]}
        if component.get("version"):
            package["software_packageVersion"] = str(component["version"])
        if component.get("purl"):
            package["software_packageUrl"] = component["purl"]
        if hashes(component):
            package["verifiedUsing"] = integrity(hashes(component))
        doc.add(package)
        added.append(package["spdxId"])
        if component["type"] == "container":
            label = component.get("name") or ""
            if component.get("version"):
                label += "@" + str(component["version"])
            images.setdefault(label, package["spdxId"])
    for root in root_ids(doc):
        doc.relate(root, "contains", added)

    index = doc.packages()
    members = {}
    for component in components:
        labels = [lb for lb in props(component, PROP_IMAGE) if lb in images]
        if not labels:
            continue
        found = index.get(component.get("purl")) if component.get("purl") else None
        if not found:
            found = index.get((component.get("name") or "", str(component.get("version") or "")), [])
            if len(found) != 1:
                continue
        for label in labels:
            members.setdefault(images[label], []).append(found[0]["spdxId"])
    for image, held in sorted(members.items()):
        doc.relate(image, "contains", sorted(set(held)))


def add_hashes(doc, cdx):
    sets = {}
    for component in walk(cdx.get("components")):
        if component.get("type") in ("container", "operating-system"):
            continue
        sets.setdefault(key_of(component), set()).add(hashes(component))
    root = (cdx.get("metadata") or {}).get("component")
    if isinstance(root, dict):
        sets.setdefault(key_of(root), set()).add(hashes(root))
    index = doc.packages()
    skipped = 0
    for key, found in sets.items():
        packages = index.get(key, [])
        if isinstance(key, tuple):
            packages = [p for p in packages if not p.get("software_packageUrl")]
        if len(found) != 1:
            # The same package listed with different bytes: which SPDX package
            # is which cannot be told, so neither gets a checksum.
            skipped += 1
            continue
        sums = next(iter(found))
        if sums:
            for package in packages:
                package["verifiedUsing"] = integrity(sums)
    if skipped:
        print("[spdx3] WARN: %d package(s) are listed with differing checksums; "
              "those checksums are not carried." % skipped, file=sys.stderr)


def file_name(component):
    names = props(component, "bsi:component:filename")
    return names[0] if names else None


def add_declared(doc, cdx):
    index = doc.packages()
    suppliers, moved = {}, set()
    for component in walk(cdx.get("components")):
        if props(component, PROP_DECLARED) != ["true"]:
            continue
        found = index.get(key_of(component), [])
        if not found:
            print("[spdx3] WARN: the declared component %s@%s is not in the SPDX file; "
                  "its files are not carried." % (component.get("name"), component.get("version")),
                  file=sys.stderr)
            continue
        package = found[0]
        children = [c for c in component.get("components") or []
                    if isinstance(c, dict) and c.get("type") == "file"]
        held = []
        for child in children:
            name, sums = child.get("name") or "unnamed", hashes(child)
            entry = next((f for f in doc.of_type("software_File")
                          if f["spdxId"] not in moved and f.get("name") == name
                          and (not sums or {(h["algorithm"], h["hashValue"].lower())
                                            for h in f.get("verifiedUsing", [])} <= sums)), None)
            if entry is None:
                entry = doc.add({"type": "software_File", "name": name,
                                 "spdxId": "SPDXRef:File-%s" % ID_UNSAFE.sub(
                                     "-", str(child.get("bom-ref") or name))})
            moved.add(entry["spdxId"])
            entry["name"] = file_name(child) or name
            entry["software_fileKind"] = "file"
            if sums:
                entry["verifiedUsing"] = integrity(sums)
            supplier = child.get("supplier")
            if isinstance(supplier, dict) and supplier.get("name"):
                who = supplier["name"]
                if who not in suppliers:
                    suppliers[who] = doc.add({
                        "type": "Organization", "name": who,
                        "spdxId": "SPDXRef:Organization-%s" % ID_UNSAFE.sub("-", who)})["spdxId"]
                entry["suppliedBy"] = suppliers[who]
            held.append(entry["spdxId"])
        if held:
            doc.relate(package["spdxId"], "contains", held)
        elif file_name(component) and hashes(component):
            built = doc.add({"type": "software_File", "name": file_name(component),
                             "spdxId": "SPDXRef:File-%s" % ID_UNSAFE.sub(
                                 "-", str(component.get("bom-ref") or file_name(component))),
                             "software_fileKind": "file",
                             "verifiedUsing": integrity(hashes(component))})
            doc.relate(package["spdxId"], "hasDistributionArtifact", [built["spdxId"]])
    if not moved:
        return
    # syft related the files to the document root; their component holds them now.
    roots = set(root_ids(doc))
    for element in list(doc.graph):
        if element.get("type") == "Relationship" and element.get("relationshipType") == "contains" \
                and element.get("from") in roots:
            element["to"] = [t for t in element["to"] if t not in moved]
            if not element["to"]:
                doc.graph.remove(element)


def correct_licenses(doc, cdx):
    concluded = set()
    root = (cdx.get("metadata") or {}).get("component")
    for component in list(walk(cdx.get("components"))) + ([root] if isinstance(root, dict) else []):
        entries = [e for e in component.get("licenses") or [] if isinstance(e, dict)]
        acks = [e.get("acknowledgement") or (e.get("license") or {}).get("acknowledgement")
                for e in entries]
        if acks and all(a == "concluded" for a in acks):
            concluded.add(key_of(component))
    index = doc.packages()
    concluded_ids = {p["spdxId"] for key in concluded for p in index.get(key, [])}
    for element in list(doc.graph):
        if element.get("type") != "Relationship":
            continue
        kind = element.get("relationshipType")
        if kind == "hasConcludedLicense" and element.get("to") == [NOASSERTION_LICENSE]:
            doc.graph.remove(element)
        elif kind == "hasDeclaredLicense" and element.get("from") in concluded_ids \
                and element.get("to") != [NOASSERTION_LICENSE]:
            element["relationshipType"] = "hasConcludedLicense"


def drop_zero_hashes(doc):
    """syft gives a file component without a hash a SHA-1 of zeros."""
    for element in doc.of_type("software_File"):
        if "verifiedUsing" not in element:
            continue
        element["verifiedUsing"] = [h for h in element["verifiedUsing"]
                                    if not spdx_dependencies.is_zero(h.get("algorithm") or "",
                                                                     h.get("hashValue") or "")]
        if not element["verifiedUsing"]:
            del element["verifiedUsing"]


def add_dependencies(doc, cdx):
    """The dependency edges syft leaves out, and which component holds which
    (spdx_dependencies.py)."""
    described = next(iter(root_ids(doc)), None)
    ids = spdx_dependencies.match_packages(cdx, [
        (p["spdxId"], p.get("software_packageUrl"), p.get("name"), p.get("software_packageVersion"))
        for p in doc.of_type("software_Package")], described)
    ids.update(spdx_dependencies.match_files(cdx, [
        (f["spdxId"], f.get("name") or "",
         {(h["algorithm"], h["hashValue"].lower()) for h in f.get("verifiedUsing", [])})
        for f in doc.of_type("software_File")], ALGORITHMS))
    have = {(e.get("from"), t) for e in doc.of_type("Relationship")
            if e.get("relationshipType") == "dependsOn" for t in e.get("to", [])}
    pairs, lost = spdx_dependencies.edges(cdx, ids)
    missing = {}
    for dependent, dependency in pairs:
        if (dependent, dependency) not in have:
            missing.setdefault(dependent, []).append(dependency)
    by_dependent = {}
    for element in doc.of_type("Relationship"):
        if element.get("relationshipType") == "dependsOn":
            by_dependent.setdefault(element.get("from"), element)
    for dependent, dependencies in missing.items():
        existing = by_dependent.get(dependent)
        if existing:
            existing["to"] = existing["to"] + dependencies
        else:
            doc.relate(dependent, "dependsOn", dependencies)
    # Which component holds which (spdx_dependencies.nesting), as `contains`.
    held = {(e.get("from"), t) for e in doc.of_type("Relationship")
            if e.get("relationshipType") == "contains" for t in e.get("to", [])}
    by_holder = {}
    for holder, nested in spdx_dependencies.nesting(cdx, ids):
        if (holder, nested) not in held:
            by_holder.setdefault(holder, []).append(nested)
    for holder, nested in by_holder.items():
        doc.relate(holder, "contains", nested)
    if lost:
        print("[spdx3] WARN: %d dependency edge(s) name a component the SPDX file does not hold." % lost,
              file=sys.stderr)


def references(value, mapping):
    if isinstance(value, str):
        return mapping.get(value, value)
    if isinstance(value, list):
        return [references(v, mapping) for v in value]
    if isinstance(value, dict):
        return {k: references(v, mapping) for k, v in value.items()}
    return value


def canonical_ids(doc):
    """Replace run-order identifiers with ones derived from content."""
    numbered = {e["spdxId"]: e for e in doc.graph
                if e.get("spdxId") and NUMBERED.match(e["spdxId"])}
    mapping = {}

    def resolve(ident):
        if ident not in mapping:
            element = numbered[ident]
            body = {k: v for k, v in element.items() if k != "spdxId"}
            for key, value in body.items():
                if isinstance(value, list):
                    items = [resolve(v) if isinstance(v, str) and v in numbered else v for v in value]
                    body[key] = sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
                elif isinstance(value, str) and value in numbered:
                    body[key] = resolve(value)
            digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()
            mapping[ident] = "SPDXRef:%s-%s" % (NUMBERED.match(ident).group(1), digest[:16])
        return mapping[ident]

    for ident in numbered:
        resolve(ident)
    graph, seen = [], set()
    for element in doc.graph:
        element = references(element, mapping)
        ident = element.get("spdxId")
        # Two identical elements (the same licence written twice) are one.
        if ident and ident in seen:
            continue
        seen.add(ident)
        for key in ("to", "expandedlicensing_member"):
            if isinstance(element.get(key), list):
                element[key] = sorted(set(element[key]))
        graph.append(element)
    return graph


def set_creators(doc, cdx):
    """Credit the tools and the author the CycloneDX file records."""
    listed = spdx_creators.tools(cdx)
    info = next(e for e in doc.of_type("CreationInfo"))
    vendor = set(info.get("createdBy") or [])
    used, made_by = [], []

    def add(kind, name):
        ident = "SPDXRef:%s-%s" % (kind, ID_UNSAFE.sub("-", name))
        return doc.add({"type": kind, "spdxId": ident, "name": name})["spdxId"]

    dropped = vendor | set(info.get("createdUsing") or [])
    if listed:
        doc.graph[:] = [e for e in doc.graph if e.get("spdxId") not in dropped]
        doc.ids -= dropped
        for name, version in listed:
            used.append(add("Tool", "-".join(v for v in (name, version) if v)))
        info["createdUsing"] = used
        for author in spdx_creators.authors(cdx):
            made_by.append(add("Agent", str(author["name"])))
        if not made_by:
            name, version = next((t for t in listed if t[0] == "BomLens"), listed[-1])
            made_by.append(add("SoftwareAgent", "-".join(v for v in (name, version) if v)))
        info["createdBy"] = made_by

    # syft's namespace is under its vendor's domain and names the first tool.
    document = next(e for e in doc.of_type("SpdxDocument"))
    own = spdx_creators.namespace(document.get("name")) + "#"
    for entry in document.get("namespaceMap") or []:
        if entry.get("prefix") == "SPDXRef":
            entry["namespace"] = own
    document["spdxId"] = own


def finish(doc, stable):
    graph = canonical_ids(doc)
    # NoAssertionLicense is an individual the SPDX model itself defines, so it is
    # referred to by its IRI. The copy syft writes gives it a second creationInfo,
    # which the model's constraints reject.
    graph = [e for e in graph if e.get("spdxId") != NOASSERTION_LICENSE]

    document = next(e for e in graph if e.get("type") == "SpdxDocument")
    if stable:
        for element in graph:
            if element.get("type") == "CreationInfo":
                element["created"] = "1970-01-01T00:00:00Z"
        name = re.sub(r"[^A-Za-z0-9._@+-]", "-", document.get("name") or "document")
        namespace = spdx_creators.NAMESPACE_BASE + name + "#"
        for entry in document.get("namespaceMap") or []:
            if entry.get("prefix") == "SPDXRef":
                entry["namespace"] = namespace
        document["spdxId"] = namespace

    outside = ("CreationInfo", "SpdxDocument", "software_Sbom")
    elements = sorted(e["spdxId"] for e in graph if e.get("type") not in outside and e.get("spdxId"))
    for element in graph:
        if element.get("type") == "software_Sbom":
            element["element"] = elements
    graph.sort(key=lambda e: (str(e.get("type")), str(e.get("spdxId") or e.get("@id"))))
    doc.data["@graph"] = graph
    return doc.data


def main():
    if len(sys.argv) < 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    source, target, stable = sys.argv[1], sys.argv[2], "--stable" in sys.argv[3:]
    try:
        with open(source, encoding="utf-8") as fh:
            cdx = json.load(fh)
        with open(target, encoding="utf-8") as fh:
            doc = Document(json.load(fh))
        set_root(doc, cdx)
        drop_zero_hashes(doc)
        add_containers(doc, cdx)
        add_hashes(doc, cdx)
        add_declared(doc, cdx)
        add_dependencies(doc, cdx)
        correct_licenses(doc, cdx)
        set_creators(doc, cdx)
        data = finish(doc, stable)
        tmp = target + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            fh.write("\n")
        os.replace(tmp, target)
    except (OSError, ValueError, KeyError, StopIteration, TypeError, AttributeError) as err:
        print("[spdx3] ERROR: could not complete the SPDX 3.0.1 file: %r" % err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
