#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Turn the CVE judgements a supplier recorded into a CycloneDX VEX document.

Usage: export-vex.py <bom.json> <vex-verdicts.json> <output.json>

<vex-verdicts.json> is the `<prefix>_vex.json` sidecar the web UI writes
(POST /vex-verdict): {"verdicts": [{cve, state, detail, purl, pkg, installed,
...}]}. The output is a standalone CycloneDX document whose
`vulnerabilities[]` carry each judgement in the standard `analysis` object, so
another tool can read it without knowing anything about BomLens.

The UI's four states are named after CycloneDX's `analysis.state` but are not
the same words, so they are mapped to the values the CycloneDX schema defines:

    affected             -> exploitable
    not_affected         -> not_affected
    fixed                -> resolved
    under_investigation  -> in_triage

No `justification` is written. CycloneDX restricts it to a fixed list of
values and the UI collects free text, so the note goes into `analysis.detail`
and nothing is invented to fill a field the supplier never chose.

Each verdict is attached to the component of the scanned SBOM it was recorded
against, at any depth (a component nested in another one too), matched by
normalized purl, else by name and version (a Maven
`group:artifact` name is matched too). The referenced components are copied into
the document's own `components[]` (type, bom-ref, group, name, version, purl only) and
`affects[].ref` is the plain bom-ref of that copy, so every reference resolves
inside this document whether or not the SBOM carries a serialNumber (a
byte-stable scan drops it). When the SBOM writes one bom-ref on two different
packages (a nested copy can share one with a top-level component or the root),
the package that comes first keeps it and the other is given a ref of its own
(its purl when no component uses that as a ref, else the bom-ref with a #2
suffix), so a judgement never lands on the other package. The root component stays in `metadata.component`.
A verdict whose component is not in the SBOM (or whose state is not one of the
four above) is left out. Firmware findings are the usual case: their name and
version come from the binary, not from an SBOM component.

Standard output is one JSON line, {"exported": N, "skipped": M}, counted in
judgements, so the caller can tell the user when some did not make it in.

The document is CycloneDX 1.7 when the scanned SBOM is (a scan run with
--spec-version 1.7, or an AI SBOM), and 1.6 otherwise: it carries a full copy
of the SBOM's root component, which a 1.7 SBOM may write with fields 1.6 does
not have. The other components are copied with only type, bom-ref, group,
name, version and purl.

The SBOM and the sidecar are never modified. Exit status is 0 whenever the
document was written, including when it holds no vulnerabilities.
"""
import importlib.util
import json
import os
import sys
import uuid
from datetime import datetime, timezone

CDX_SPEC_VERSION = "1.6"


def spec_version_for(bom):
    """The version the VEX document is written in: the SBOM's own when it is
    1.7, the pipeline default otherwise (see the module docstring)."""
    return "1.7" if bom.get("specVersion") == "1.7" else CDX_SPEC_VERSION

STATE_MAP = {
    "affected": "exploitable",
    "not_affected": "not_affected",
    "fixed": "resolved",
    "under_investigation": "in_triage",
}

# Same advisory namespaces the web UI accepts for a judgement id.
SOURCES = (
    ("CVE-", "NVD", "https://nvd.nist.gov/vuln/detail/"),
    ("GHSA-", "GitHub Advisory Database", "https://github.com/advisories/"),
)
OSV_URL = "https://osv.dev/vulnerability/"


def _load_purl_match():
    """purl_match.py beside this file, or None (an older image): the old
    all-lower-case key is used then."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "purl_match.py")
    try:
        spec = importlib.util.spec_from_file_location("purl_match", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except (OSError, ImportError, AttributeError, SyntaxError):
        return None


PURL = _load_purl_match()


def legacy_purl(purl):
    """The key earlier versions compared by: everything lower case."""
    if not purl:
        return ""
    return purl.split("?", 1)[0].split("#", 1)[0].strip().lower()


def norm_purl(purl):
    """Same normalization as server.py's _norm_purl: qualifiers and subpath
    dropped, cased by the rules of the purl type, so an SBOM purl and a saved
    verdict purl compare equal."""
    if not purl:
        return ""
    return PURL.purl_key(purl) if PURL else legacy_purl(purl)


def load_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as err:
        sys.stderr.write("[vex-export] cannot read %s: %s\n" % (path, err))
        return None


def source_for(vuln_id):
    for prefix, name, base in SOURCES:
        if vuln_id.startswith(prefix):
            return {"name": name, "url": base + vuln_id}
    return {"name": "OSV", "url": OSV_URL + vuln_id}


def nested_components(top):
    """Every component nested in the entries of `top` (`components[]` of a
    component), at any depth, level by level: what sits one level down comes
    before what sits two levels down. Iterative, so a deeply nested document
    does not exhaust the stack. An entry that is not an object is skipped."""
    out = []
    level = [c for c in top if isinstance(c, dict)]
    while level:
        level = [n for c in level if isinstance(c.get("components"), list)
                 for n in c["components"] if isinstance(n, dict)]
        out.extend(level)
    return out


def component_index(bom):
    """Components of the SBOM, at any depth, keyed by normalized purl and by
    (name, version). The root component is included: a judgement can be
    recorded against it. What is nested in the root (metadata.component.
    components, a cdxgen tree's own modules) is not read: the security scan
    does not read it either, so no finding names it. Returns (by_purl,
    by_nv, root_ref); each value is the component itself."""
    by_purl, by_nv = {}, {}
    listed = bom.get("components")
    comps = list(listed) if isinstance(listed, list) else []
    root = (bom.get("metadata") or {}).get("component")
    root_ref = None
    # Nested components are indexed after every top-level one and the root,
    # so a purl or name a nested copy shares with them still resolves to the
    # component it resolved to before.
    nested = nested_components(comps)
    if isinstance(root, dict):
        comps.append(root)
        root_ref = root.get("bom-ref") or root.get("purl")
    for comp in comps + nested:
        if not isinstance(comp, dict) or not (comp.get("bom-ref") or comp.get("purl")):
            continue
        purl = norm_purl(comp.get("purl"))
        if purl:
            by_purl.setdefault(purl, comp)
            # For a verdict saved by an earlier version (an all-lower-case purl).
            by_purl.setdefault("legacy:" + legacy_purl(comp.get("purl")), comp)
        version = comp.get("version") or ""
        name = (comp.get("name") or "").lower()
        if name:
            by_nv.setdefault((name, version), comp)
            group = (comp.get("group") or "").lower()
            if group:
                # Trivy names a Maven finding group:artifact.
                by_nv.setdefault((group + ":" + name, version), comp)
    return by_purl, by_nv, root_ref


def resolve(verdict, by_purl, by_nv):
    """The component a verdict was recorded against. A verdict saved with a
    purl is matched by purl only, never by name, mirroring the web UI."""
    purl = verdict.get("purl")
    if purl:
        hit = by_purl.get(norm_purl(purl))
        if hit is None and purl == purl.lower():
            hit = by_purl.get("legacy:" + legacy_purl(purl))
        return hit
    name = (verdict.get("pkg") or "").lower()
    if name:
        return by_nv.get((name, verdict.get("installed") or ""))
    return None


def embedded(comp):
    """The few fields a VEX consumer needs to recognise the component again."""
    out = {"type": comp.get("type") or "library", "bom-ref": comp.get("bom-ref") or comp.get("purl")}
    for key in ("group", "name", "version", "purl"):
        if comp.get(key):
            out[key] = comp[key]
    return out


def same_package(a, b):
    """Whether two components that carry one bom-ref are the same package: by
    normalized purl (qualifiers and subpath dropped) when both have one, else
    by group, name and version. One package written two ways (a nested copy
    without the group, or with ?type=jar) is still one package."""
    pa, pb = norm_purl(a.get("purl")), norm_purl(b.get("purl"))
    if pa and pb:
        return pa == pb
    def gnv(c):
        return ((c.get("group") or "").lower(), (c.get("name") or "").lower(), c.get("version") or "")
    return gnv(a) == gnv(b)


def ref_owners(bom):
    """The component each ref of the SBOM names: its bom-ref, else its purl,
    taken by the first component that writes it, in the order the index reads
    them (top level, then the root, then what is nested), then the root's own
    nested components."""
    listed = bom.get("components")
    comps = [c for c in listed if isinstance(c, dict)] if isinstance(listed, list) else []
    nested = nested_components(comps)
    root = (bom.get("metadata") or {}).get("component")
    if isinstance(root, dict):
        comps.append(root)
    # What is nested in the root is copied whole into this document's metadata,
    # so its bom-refs are taken too, after every component the index reads: a
    # ref made up here never equals one of them.
    in_root = nested_components([root]) if isinstance(root, dict) else []
    owners = {}
    for comp in comps + nested + in_root:
        ref = comp.get("bom-ref") or comp.get("purl")
        if isinstance(ref, str) and ref:
            owners.setdefault(ref, comp)
    return owners


def ref_for(comp, root, root_ref, owners, minted):
    """The ref a component goes by in this document: its own bom-ref (else its
    purl), unless that ref belongs to another package (the SBOM wrote two
    components with one bom-ref, as a nested copy can be) or names the root
    while this is another package. Then a ref no component of the SBOM has: the
    purl when it is free, else the ref with a #2, #3... suffix, so the
    statement names this package and nothing else."""
    ref = comp.get("bom-ref") or comp.get("purl")
    if comp is root or (ref == root_ref and same_package(comp, root)):
        # The root, or a copy of it in components[]: the product itself.
        return root_ref
    owner = owners.get(ref)
    if ref != root_ref and owner is not None and same_package(owner, comp):
        return ref
    purl = comp.get("purl")
    if purl and purl not in owners and purl not in minted:
        minted.add(purl)
        return purl
    n = 2
    while "%s#%d" % (ref, n) in owners or "%s#%d" % (ref, n) in minted:
        n += 1
    minted.add("%s#%d" % (ref, n))
    return "%s#%d" % (ref, n)


def build(bom, verdicts):
    by_purl, by_nv, root_ref = component_index(bom)
    root = (bom.get("metadata") or {}).get("component")
    owners = ref_owners(bom)
    # The ref each component was given, by id: two components can share a
    # bom-ref. `minted` holds the refs made up for this document.
    assigned, minted = {}, set()
    # One vulnerability entry per (id, state, note): components that share a
    # judgement are listed together under `affects`, and the same id can still
    # appear again with a different state for a different component.
    groups = {}
    used = {}
    exported = skipped = 0
    for v in verdicts:
        vuln_id = v.get("cve")
        state = STATE_MAP.get(v.get("state"))
        comp = resolve(v, by_purl, by_nv) if vuln_id and state else None
        if not comp:
            skipped += 1
            continue
        ref = assigned.get(id(comp))
        if ref is None:
            ref = assigned[id(comp)] = ref_for(comp, root, root_ref, owners, minted)
        if ref != root_ref:
            used.setdefault(ref, dict(embedded(comp), **{"bom-ref": ref}))
        detail = (v.get("detail") or "").strip()
        key = (vuln_id, state, detail)
        entry = groups.get(key)
        if entry is None:
            analysis = {"state": state}
            if detail:
                analysis["detail"] = detail
            entry = {
                "bom-ref": "vex-%d" % (len(groups) + 1),
                "id": vuln_id,
                "source": source_for(vuln_id),
                "analysis": analysis,
                "affects": [],
            }
            groups[key] = entry
        target = {"ref": ref}
        if target not in entry["affects"]:
            entry["affects"].append(target)
        exported += 1

    metadata = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tools": {"components": [{"type": "application", "name": "bomlens"}]},
    }
    if isinstance(root, dict):
        metadata["component"] = root
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version_for(bom),
        "serialNumber": "urn:uuid:%s" % uuid.uuid4(),
        "version": 1,
        "metadata": metadata,
    }
    if used:
        doc["components"] = list(used.values())
    doc["vulnerabilities"] = list(groups.values())
    return doc, exported, skipped


def main(argv):
    if len(argv) != 4:
        sys.stderr.write("usage: export-vex.py <bom.json> <vex-verdicts.json> <output.json>\n")
        return 2
    bom = load_json(argv[1])
    sidecar = load_json(argv[2])
    if not isinstance(bom, dict):
        return 1
    verdicts = sidecar.get("verdicts") if isinstance(sidecar, dict) else None
    verdicts = [v for v in verdicts if isinstance(v, dict)] if isinstance(verdicts, list) else []
    doc, exported, skipped = build(bom, verdicts)
    with open(argv[3], "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(json.dumps({"exported": exported, "skipped": skipped}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
