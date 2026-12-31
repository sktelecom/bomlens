#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Read a CycloneDX VEX document a supplier sent and keep the statements that
apply to the scanned SBOM.

Usage: import-vex.py <bom.json> <vex-input.json> <output.json>

The output (`<prefix>_vex_imported.json`) is kept apart from the judgements the
user recorded themselves (`_vex.json`): a received statement never overwrites
one, and the screen shows the two side by side with their own labels. Importing
again replaces the previous received file; the user's own judgements are never
touched. The SBOM is never modified.

Only what CycloneDX defines is read: `vulnerabilities[].id`,
`analysis.state`/`detail`/`justification` and `affects[].ref`. States are
mapped to the four the screen already uses:

    exploitable                          -> affected
    not_affected, false_positive         -> not_affected
    resolved, resolved_with_pedigree     -> fixed
    in_triage                            -> under_investigation

A statement with any other state is ignored, not guessed at.

A VEX describes one product, and "not affected" depends on how that product
uses a component. So the document is refused outright, and nothing is written,
when its `metadata.component` names a different product or version than the
scanned SBOM's root. An image, binary or firmware scan keeps the scanned
artifact as a component marked bomlens:scan-target under a root named after
the product, and a VEX written for the artifact (the root of such an SBOM
before that change, or a VEX of the image itself) names the artifact: one that
matches the scan target is accepted too, and a ref to the scan target is a
product-level statement. Only when the SBOM holds exactly one scan target: a
merge of several scans holds one per input, and a VEX for one of them is
refused (with a reason) rather than applied to the whole product. Below that, each statement must resolve to a component of
the scanned SBOM, at any depth (by purl, else by name and version); the rest are counted as
unmatched and left out. The Go standard library is matched in both forms,
pkg:golang/stdlib@1.25.5 and pkg:github/golang/go@go1.25.5 (go-components.py
writes the second). `affects[].ref` may be a plain bom-ref or a
`urn:cdx:<serial>/<version>#<bom-ref>` link; either is looked up in the
document's own `components[]` first, then in the scanned SBOM, nested
components included. A ref that two different packages carry (in the
document, or in the SBOM when the document has no copy of it) cannot say
which one it means, and is counted as unmatched; the SBOM's root keeps its
bom-ref over a nested package that reuses it.

A ref that points at the product itself (the document's or the SBOM's root
component) is a product-level statement: it is kept with `scope: "product"` and
no component identity, and the screen applies it to every finding with that CVE
that has no statement of its own. A statement with no `affects` at all names
nothing to apply to and is counted as ignored. A statement that resolves to a
component is stored with the purl (when it has one) and the name and version
both, because a finding the scanner reported without a purl can only be matched
by name and version.

Nothing in the document is trusted for its type: a field of the wrong type makes
that component or statement unusable, and a document that cannot be read at all
is refused as invalid (exit 2), never a traceback. A document that yields more
than MAX_STATEMENTS statements is refused (exit 4).

Standard output is one JSON line. On success: {"imported": N, "unmatched": M,
"ignored": K}. On refusal: {"error": "target_mismatch", "vexProduct": ...,
"scanProduct": ...} (exit 3), {"error": "invalid"} (exit 2) or
{"error": "too_many"} (exit 4).
"""
import importlib.util
import json
import os
import re
import sys
from datetime import datetime, timezone


def _load_sibling(filename, name):
    """A module that sits beside this file."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _go_components():
    """go-components.py beside this file, for its Go release tag rule."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "go-components.py")
    try:
        spec = importlib.util.spec_from_file_location("go_components", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except (OSError, ImportError, AttributeError, SyntaxError):
        return None


GO = _go_components()
try:
    PURL = _load_sibling("purl_match.py", "purl_match")
except (OSError, ImportError, AttributeError, SyntaxError):
    PURL = None  # an older image: the old all-lower-case key
SCAN_TARGET_TYPES = ("container", "firmware", "file", "device", "platform")

MAX_BYTES = 8 * 1024 * 1024
MAX_DETAIL = 2000
MAX_STATEMENTS = 20000  # a real VEX names hundreds; this bounds what one file can add
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

STATE_MAP = {
    "exploitable": "affected",
    "not_affected": "not_affected",
    "false_positive": "not_affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "in_triage": "under_investigation",
}


def text(value):
    """The value when it is a string, else "": a field of the wrong type in a
    document we did not write is unusable, not an error."""
    return value if isinstance(value, str) else ""


def norm_purl(purl):
    """Same normalization as server.py's _norm_purl (purl_match.py)."""
    if PURL is None:
        return text(purl).split("?", 1)[0].split("#", 1)[0].strip().lower()
    return PURL.purl_key(text(purl))


def load_json(path, limit=None):
    """The parsed document, or None. `limit` caps what is read: it applies to
    the received document only, never to the scanned SBOM."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read() if limit is None else fh.read(limit + 1)
        if limit is not None and len(raw) > limit:
            return None
        return json.loads(raw.decode("utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


def stdlib_key(purl):
    """One key for the Go standard library in either purl form, or None."""
    p = norm_purl(purl)
    for prefix in ("pkg:golang/stdlib@", "pkg:github/golang/go@"):
        if p.startswith(prefix):
            version = p[len(prefix):]
            tag = GO.go_tag(GO.decode(version)) if GO else None
            return "go-stdlib@" + tag if tag else None
    return None


def scan_targets(doc):
    """The components an image, binary or firmware scan marked as the scanned
    artifact (bomlens:scan-target=true, of an artifact type). Only in a run
    that wrote the mark (sp_marks_target in source-project.jq): the run's MODE,
    never the document."""
    if os.environ.get("MODE", "") not in ("IMAGE", "BINARY", "FIRMWARE", "MERGE"):
        return []
    listed = doc.get("components")
    return [c for c in (listed if isinstance(listed, list) else [])
            if isinstance(c, dict) and text(c.get("type")) in SCAN_TARGET_TYPES
            and any(isinstance(p, dict) and p.get("name") == "bomlens:scan-target" and p.get("value") == "true"
                    for p in (c.get("properties") if isinstance(c.get("properties"), list) else []))]


def same_product(a, b):
    return a["name"].lower() == b["name"].lower() and (
        not a["version"] or not b["version"] or a["version"] == b["version"])


def root_of(doc):
    meta = doc.get("metadata")
    comp = meta.get("component") if isinstance(meta, dict) else None
    return comp if isinstance(comp, dict) else None


def product(doc, comp=None):
    comp = comp if comp is not None else root_of(doc)
    if not comp or not text(comp.get("name")):
        return None
    return {"name": comp["name"], "version": text(comp.get("version"))}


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


def index_components(doc):
    """(by_ref, by_purl, by_nv) over a document's components at any depth and
    its root. Nested components are indexed after every top-level one and the
    root, so a bom-ref, purl or name a nested copy shares with them still
    resolves to the component it resolved to before. What is nested in the
    root (metadata.component.components, a cdxgen tree's own modules) is not
    read: the security scan does not read it either, so no finding names it."""
    by_ref, by_purl, by_nv, ambiguous = {}, {}, {}, set()
    listed = doc.get("components")
    comps = list(listed) if isinstance(listed, list) else []
    nested = nested_components(comps)
    root = root_of(doc)
    if root:
        comps.append(root)
    for comp in comps + nested:
        if not isinstance(comp, dict):
            continue
        ref = text(comp.get("bom-ref"))
        if ref:
            held = by_ref.setdefault(ref, comp)
            if held is not comp and held is not root and comp is not root and not same_package(held, comp):
                # Two packages written with one bom-ref: a statement naming
                # it cannot say which one it means.
                ambiguous.add(ref)
        purl = norm_purl(comp.get("purl"))
        if purl:
            by_purl.setdefault(purl, comp)
            alias = stdlib_key(purl)
            if alias:
                by_purl.setdefault(alias, comp)
        name = text(comp.get("name")).lower()
        if name:
            version = text(comp.get("version"))
            by_nv.setdefault((name, version), comp)
            group = text(comp.get("group")).lower()
            if group:
                by_nv.setdefault((group + ":" + name, version), comp)
    return by_ref, by_purl, by_nv, ambiguous


def same_package(a, b):
    """Whether two components that carry one bom-ref are the same package: by
    normalized purl (qualifiers and subpath dropped) when both have one, else
    by group, name and version. One package written two ways (a nested copy
    without the group, or with ?type=jar) is still one package."""
    pa, pb = norm_purl(a.get("purl")), norm_purl(b.get("purl"))
    if pa and pb:
        return pa == pb
    def gnv(c):
        return (text(c.get("group")).lower(), text(c.get("name")).lower(), text(c.get("version")))
    return gnv(a) == gnv(b)


def ref_key(ref):
    """The bom-ref part of a plain ref or a urn:cdx link."""
    if isinstance(ref, str) and ref.startswith("urn:cdx:") and "#" in ref:
        return ref.split("#", 1)[1]
    return ref


def match_scanned(comp, scan_purl, scan_nv):
    purl = norm_purl(comp.get("purl"))
    if purl:
        alias = stdlib_key(purl)
        return scan_purl.get(purl) or (scan_purl.get(alias) if alias else None)
    name = text(comp.get("name")).lower()
    group = text(comp.get("group")).lower()
    version = text(comp.get("version"))
    if not name:
        return None
    if group and (group + ":" + name, version) in scan_nv:
        return scan_nv[(group + ":" + name, version)]
    return scan_nv.get((name, version))


def identity(scan_comp):
    """How the web UI keys a finding to this component. Both keys are kept: the
    purl when the component has one, and always the name Trivy reports
    (group:artifact for Maven) with the version, because a finding the scanner
    reported without a purl can only be matched that way."""
    name = text(scan_comp.get("name"))
    group = text(scan_comp.get("group"))
    ident = {
        "pkg": (group + ":" + name) if group else name,
        "installed": text(scan_comp.get("version")),
    }
    purl = text(scan_comp.get("purl"))
    if purl:
        ident["purl"] = purl
    return ident


def run(argv):
    if len(argv) != 4:
        sys.stderr.write("usage: import-vex.py <bom.json> <vex-input.json> <output.json>\n")
        return 2
    bom = load_json(argv[1])
    vex = load_json(argv[2], MAX_BYTES)
    if not isinstance(bom, dict):
        print(json.dumps({"error": "invalid"}))
        return 2
    if (
        not isinstance(vex, dict)
        or vex.get("bomFormat") != "CycloneDX"
        or not isinstance(vex.get("vulnerabilities"), list)
    ):
        print(json.dumps({"error": "invalid"}))
        return 2

    scan_root, vex_root = product(bom), product(vex)
    # The scanned artifact stands for the product only when there is exactly
    # one: a merge of several scans carries one target per input, and a VEX for
    # one of them says nothing about the others, so it is not applied product-wide.
    all_targets = scan_targets(bom)
    targets = all_targets if len(all_targets) == 1 else []
    if scan_root and vex_root:
        matches_target = any(
            t and same_product(t, vex_root) for t in (product(bom, c) for c in targets))
        if not (same_product(scan_root, vex_root) or matches_target):
            refusal = {
                "error": "target_mismatch",
                "vexProduct": "%s %s" % (vex_root["name"], vex_root["version"]),
                "scanProduct": "%s %s" % (scan_root["name"], scan_root["version"]),
            }
            if len(all_targets) > 1 and any(
                    t and same_product(t, vex_root) for t in (product(bom, c) for c in all_targets)):
                refusal["reason"] = (
                    "the VEX describes one of the %d scanned artifacts this merged SBOM holds; "
                    "import it into that artifact's own scan" % len(all_targets))
            print(json.dumps(refusal))
            return 3

    scan_by_ref, scan_purl, scan_nv, scan_ambiguous = index_components(bom)
    vex_by_ref, _, _, vex_ambiguous = index_components(vex)
    product_objects = [c for c in (root_of(vex), root_of(bom)) if c is not None] + targets

    statements = {}
    unmatched = ignored = 0
    for vuln in vex["vulnerabilities"]:
        if not isinstance(vuln, dict):
            ignored += 1
            continue
        vuln_id = vuln.get("id")
        analysis = vuln.get("analysis") if isinstance(vuln.get("analysis"), dict) else {}
        received_state = text(analysis.get("state"))
        state = STATE_MAP.get(received_state)
        if not isinstance(vuln_id, str) or not ID_RE.match(vuln_id) or not state:
            ignored += 1
            continue
        detail = text(analysis.get("detail")).strip()[:MAX_DETAIL]
        justification = text(analysis.get("justification"))
        justification = justification if len(justification) <= 64 else ""
        affects = vuln.get("affects")
        if not isinstance(affects, list) or not affects:
            # Names nothing to apply to; counted so the caller can see it.
            ignored += 1
            continue
        for target in affects:
            key = ref_key(target.get("ref") if isinstance(target, dict) else None)
            comp = None
            if isinstance(key, str):
                # A ref two different packages carry names neither.
                if key in vex_by_ref:
                    comp = None if key in vex_ambiguous else vex_by_ref[key]
                elif key not in scan_ambiguous:
                    comp = scan_by_ref.get(key)
            if comp is None:
                unmatched += 1
                continue
            if any(comp is root for root in product_objects):
                # The product itself: applies to every finding of this CVE
                # without a statement of its own.
                ident, dedupe = {"scope": "product"}, (vuln_id, "product")
            else:
                scan_comp = match_scanned(comp, scan_purl, scan_nv)
                if not scan_comp:
                    unmatched += 1
                    continue
                ident = identity(scan_comp)
                dedupe = (vuln_id, ident.get("purl") or (ident["pkg"], ident["installed"]))
            record = {"cve": vuln_id, "state": state, **ident}
            if received_state in ("false_positive", "resolved_with_pedigree"):
                # Mapped onto the nearest state the screen has; keep the word
                # the sender used.
                record["receivedState"] = received_state
            if detail:
                record["detail"] = detail
            if justification:
                record["justification"] = justification
            statements[dedupe] = record
            if len(statements) > MAX_STATEMENTS:
                print(json.dumps({"error": "too_many"}))
                return 4

    source = {"importedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if vex_root:
        source["product"] = "%s %s" % (vex_root["name"], vex_root["version"])
    if isinstance(vex.get("serialNumber"), str):
        source["serialNumber"] = vex["serialNumber"][:80]
    with open(argv[3], "w", encoding="utf-8") as fh:
        json.dump({"source": source, "statements": list(statements.values())}, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(json.dumps({"imported": len(statements), "unmatched": unmatched, "ignored": ignored}))
    return 0


def main(argv):
    try:
        return run(argv)
    except (RecursionError, TypeError, AttributeError, ValueError, KeyError, IndexError):
        # A document built to break the reader is an invalid document.
        print(json.dumps({"error": "invalid"}))
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
