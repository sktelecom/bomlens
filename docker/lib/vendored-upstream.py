#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Give open source copied into a C/C++ source tree the identity of its project.

Usage: vendored-upstream.py <sbom.json>

cdxgen finds a library copied into a C/C++ tree (third_party/zlib-1.2.13 with
its zlib.h) and reports it as a component marked cdx:vendored = true. It names
the component after the folder, version suffix included (zlib-1.2.13), and
gives it a pkg:generic purl with the folder as its subpath, which the
submission profile refuses and no vulnerability source knows. When the same
folder is a CMake subproject, cdxgen also reports it a second time, as
pkg:generic/zlib with no version (cdx:cmake:subprojectDir).

For each vendored component this step:
  - drops a trailing -<version> or _<version> from the name when it equals the
    component's version (zlib-1.2.13 -> zlib), keeping the old name in
    bomlens:originalName;
  - sets the purl of the project's upstream repository at the release tag
    (pkg:github/madler/zlib@v1.2.13), from the same closed, checked table as
    upstream-purl.py, when the project is in it. The old purl stays in
    bomlens:originalPurl and the new one is marked bomlens:purlSource =
    upstream-map, as in a firmware scan. A project not in the table keeps its
    purl, and so does a component whose CPE names a vendor or product other
    than the project's;
  - folds the unversioned CMake subproject component for the same folder into
    the vendored one when both name the same project. Its licenses, CPE,
    evidence, hashes, external references and properties go with it, and its
    dependency edges move. When the names, the versions (the one in a CPE or
    purl included), the CPEs or the licenses disagree, both components stay;
  - folds any other component for the same release of the same repository into
    the vendored one, however that component spells its name, version or purl
    (madler/zlib v1.2.13 and zlib 1.2.13), so that a package is listed once.
    One that states two releases, a part of the repository or another source
    stays, and so does one whose nested references the joined entry cannot hold.

Every reference to a folded entry, by bom-ref or by purl, moves to the component
that stays.

The SBOM is changed in place. Prints what it changed.
"""

import copy
import importlib.util
import json
import os
import re
import sys
from collections import Counter
from urllib.parse import unquote

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from cdx_refs import holders, rewrite  # noqa: E402


def load_upstream():
    spec = importlib.util.spec_from_file_location("upstream_purl", os.path.join(HERE, "upstream-purl.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def prop(c, name):
    for p in c.get("properties") or []:
        if isinstance(p, dict) and p.get("name") == name:
            return p.get("value")
    return None


def is_vendored(c):
    return isinstance(c, dict) and prop(c, "cdx:vendored") == "true"


def norm_dir(value):
    return (value or "").strip().strip("/")


def cpe_agrees(up, by_name, by_cpe, name, cpe):
    """False when the component's CPE names a vendor or product that is not the
    project the table has for the name."""
    vp = up.cpe_vendor_product(cpe)
    if not vp or vp.startswith("*:"):
        return True
    entries = by_name.get(name.strip().lower(), [])
    if any(vp in [x.lower() for x in e.get("cpe", [])] for e in entries):
        return True
    # An entry with no CPE of its own can only be compared by product name.
    product = vp.split(":", 1)[1]
    return any(not e.get("cpe") and product in [n.lower() for n in e.get("names", [])] for e in entries)


def projects(up, by_name, by_cpe, c):
    """The table's projects a component's name or CPE means."""
    return {e["purl"] for e in up.pick_entries(by_name, by_cpe, [c.get("name")], c.get("cpe"))}


def as_list(value):
    if value is None:
        return []
    return list(value) if isinstance(value, list) else [value]


def union(a, b):
    out = as_list(a)
    out.extend(x for x in as_list(b) if x not in out)
    return out


def has_expression(licenses):
    return any(isinstance(x, dict) and "expression" in x for x in as_list(licenses))


def split_purl(purl):
    """(type and path, version) of a purl, without qualifiers and subpath."""
    base, _, version = re.split("[?#]", purl or "", maxsplit=1)[0].partition("@")
    return base, unquote(version)


def owned(purl):
    """The owner and name a purl states, as owner/name, or "" without an owner."""
    path = unquote(split_purl(purl)[0].partition("/")[2]).lower()
    return path if "/" in path else ""


def cpe_parts(cpe):
    """The fields of a CPE after "cpe:2.3:" or "cpe:/", 11 of them, or None."""
    if not isinstance(cpe, str):
        return None
    if cpe.startswith("cpe:/"):
        parts = cpe[len("cpe:/"):].split(":")
        parts = [x or "*" for x in parts]
    elif cpe.startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", cpe)[2:]
    else:
        return None
    return parts + ["*"] * (11 - len(parts)) if len(parts) <= 11 else None


def cpes_agree(a, b):
    """True when no field of one CPE contradicts the same field of the other.

    "*" (any) states nothing. "-" (not applicable) is a value like any other.
    The encoded characters and packed fields of a cpe:/ name are not decoded,
    so one that has them agrees only with itself.
    """
    pa, pb = cpe_parts(a), cpe_parts(b)
    if pa is None or pb is None or any(x.startswith("cpe:/") and re.search("[%~]", x) for x in (a, b)):
        return a == b
    return all(x.lower() == y.lower() or "*" in (x, y) for x, y in zip(pa, pb))


def cpe_version(c):
    """The version field of a component's CPE, "*" when it has none."""
    return (cpe_parts(c.get("cpe")) or ["*"] * 4)[3]


def stated_versions(c):
    """Every version a component states: its own, its CPE's and that of a
    pkg:generic purl (elsewhere it can be a release tag, as in curl-8_0_1)."""
    found = [c.get("version")]
    purl = (c.get("purl") or "").split("?", 1)[0].split("#", 1)[0]
    if purl.startswith("pkg:generic/") and "@" in purl.rsplit("/", 1)[-1]:
        found.append(unquote(purl.rsplit("@", 1)[1]))
    if cpe_version(c) not in ("*", "-"):
        found.append(cpe_version(c).replace("\\", ""))
    return {re.sub(r"^v(?=\d)", "", v.strip().lower()) for v in found if isinstance(v, str) and v.strip()}


def same_project(up, by_name, by_cpe, extra, target):
    """True when the CMake entry and the vendored component are one project and
    nothing the entry says contradicts the component."""
    names = {(target.get("name") or "").lower(), (prop(target, "bomlens:originalName") or "").lower()} - {""}
    mine, theirs = projects(up, by_name, by_cpe, extra), projects(up, by_name, by_cpe, target)
    if (extra.get("name") or "").lower() not in names and not (mine and mine == theirs):
        return False
    if mine and theirs and mine != theirs:
        return False
    versions = stated_versions(extra)
    if versions and len(versions | stated_versions(target)) > 1:
        return False
    # "-" says the project has no version, which a copy with one contradicts.
    if cpe_version(extra) == "-" != cpe_version(target) and stated_versions(target):
        return False
    if extra.get("cpe") and target.get("cpe") and not cpes_agree(extra["cpe"], target["cpe"]):
        return False
    a, b = up.cpe_vendor_product(extra.get("cpe")), up.cpe_vendor_product(target.get("cpe"))
    if a and b and a != b:
        return False
    if a and not b and up.purl_type(target.get("purl")) != "generic" \
            and not cpe_agrees(up, by_name, by_cpe, target.get("name") or "", extra.get("cpe")):
        return False
    (old, tag), (new, its_tag) = split_purl(extra.get("purl")), split_purl(target.get("purl"))
    if up.purl_type(old) == "generic":
        if owned(old) not in ("", owned(new)):
            return False
    elif old and (old != new or tag not in ("", its_tag)
                  and re.sub(r"^v(?=\d)", "", tag.lower()) not in stated_versions(target)):
        return False
    # A license expression stands alone in a component, so it cannot be joined
    # with a different license.
    for x, y in ((extra, target), (extra.get("evidence") or {}, target.get("evidence") or {})):
        la, lb = as_list(x.get("licenses")), as_list(y.get("licenses"))
        if la and lb and la != lb and (has_expression(la) or has_expression(lb)):
            return False
    return True


def with_version(cpe, version):
    """A CPE 2.3 that states no version, with the vendored component's."""
    parts = re.split(r"(?<!\\):", cpe)
    if len(parts) == 13 and parts[0] == "cpe" and parts[1] == "2.3" and parts[5] == "*" \
            and re.fullmatch(r"[A-Za-z0-9._]+", version or ""):
        parts[5] = version
    return ":".join(parts)


def known_repos(by_name):
    """The table's entries by repository purl."""
    known = {}
    for entries in by_name.values():
        for e in entries:
            known.setdefault(e["purl"], []).append(e)
    return known


def release_of(up, by_name, by_cpe, known, c):
    """The upstream purl a component means, as the table spells it, or None: also
    when what it states of its project or version does not agree."""
    if not isinstance(c, dict) or c.get("type", "library") not in up.PACKAGE_TYPES:
        return None
    name, group, version, purl = (c[k].strip() if isinstance(c.get(k), str) else "" for k in ("name", "group", "version", "purl"))
    base, _, subpath = purl.partition("#")
    base, _, qualifiers = base.partition("?")
    if "_url=" in qualifiers:  # fetched from the address it states
        return None
    repo, _, tag = base.partition("@")
    repo, tag, name = repo.lower(), unquote(tag), name.lower()
    if repo and up.purl_type(repo) != "generic":
        if subpath:  # a part of the repository
            return None
        entries = known.get(repo, [])
    else:
        full = name if "/" in name or not group else "%s/%s" % (group.lower(), name)
        in_purl = unquote(repo.partition("/")[2])
        if "/" in full or "/" in in_purl:
            owned = {x for x in (full, in_purl) if "/" in x}
            entries = known.get("pkg:github/" + owned.pop(), []) if len(owned) == 1 else []
            name = name.rsplit("/", 1)[-1]
        else:
            found = [up.pick_entries(by_name, by_cpe, [n], c.get("cpe")) for n in (name, in_purl) if n in by_name]
            entries = found[0] if found and all(x == found[0] for x in found) else []
        if not cpe_agrees(up, by_name, by_cpe, name if name in by_name else in_purl.rsplit("/", 1)[-1], c.get("cpe")):
            return None
    releases = set()
    for stated in (version, tag, cpe_version(c).replace("\\", "")):
        if stated not in ("", "*", "-"):
            built = (up.build_tag(e, re.sub(r"^v(?=\d)", "", stated)) for e in entries)
            releases.add(next((x for x in built if x), stated))
    return "%s@%s" % (entries[0]["purl"], releases.pop()) if entries and len(releases) == 1 else None


def carry_over(extra, target, one_identity=False):
    """Put what the folded entry says into the component that stays.
    one_identity: evidence.identity is one object (CycloneDX 1.5)."""
    if isinstance(extra.get("cpe"), str) and not target.get("cpe"):
        target["cpe"] = with_version(extra["cpe"], target.get("version"))
    elif isinstance(extra.get("cpe"), str) and cpes_agree(extra["cpe"], target["cpe"]):
        # The two agree, so a field only the entry states completes the CPE.
        mine, theirs = cpe_parts(target["cpe"]), cpe_parts(extra["cpe"])
        if mine and theirs and any(x == "*" != y for x, y in zip(mine, theirs)):
            target["cpe"] = "cpe:2.3:" + ":".join(y if x == "*" else x for x, y in zip(mine, theirs))
    # An expression stands alone. What the entry says of the license beside it is
    # what was seen in the files.
    la, lb = as_list(extra.get("licenses")), as_list(target.get("licenses"))
    if la and lb and la != lb and (has_expression(la) or has_expression(lb)):
        extra = dict(extra, licenses=None)
        if not (extra.get("evidence") or {}).get("licenses"):
            extra["evidence"] = dict(extra.get("evidence") or {}, licenses=la)
    evidence = extra.get("evidence")
    if isinstance(evidence, dict) and evidence:
        have = target.setdefault("evidence", {})
        for key, value in evidence.items():
            if key not in have:
                have[key] = value
            elif (key == "identity" and one_identity) or (
                    key == "licenses" and have[key] != value and (has_expression(have[key]) or has_expression(value))):
                continue
            elif isinstance(have[key], list) or key == "identity":
                merged = union(have[key], value)
                have[key] = merged if isinstance(have[key], list) or len(merged) > 1 else have[key]
    for key in ("licenses", "hashes", "externalReferences", "properties", "components", "authors", "tags"):
        if extra.get(key):
            target[key] = union(target.get(key), extra[key])
    for key, value in extra.items():
        if key not in ("bom-ref", "name", "version", "purl", "cpe", "type", "scope", "evidence") and key not in target:
            target[key] = value


def joined(extra, target, one_identity):
    """target with what extra says, or None when a reference inside one of them
    would be lost."""
    both = copy.deepcopy(target)
    carry_over(extra, both, one_identity)
    inside = {x["bom-ref"] for c in (extra, target) for x in holders(c) if x is not c}
    return both if inside <= {x["bom-ref"] for x in holders(both)} else None


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    path = argv[1]
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    comps = doc.get("components")
    if not isinstance(comps, list) or not any(is_vendored(c) for c in comps):
        return 0
    up = load_upstream()
    by_name, by_cpe, _ = up.load_table()

    named = set()
    rewrite(doc, lambda ref: named.add(ref) or ref)
    uses = Counter(c["bom-ref"] for c in holders(doc))
    refs = set(uses)
    refmap = {}

    def keep_purl(c, purl):
        """An edge can name a component by its purl. Make the purl a reference to c."""
        if purl in named and purl not in refs:
            refs.add(purl)
            if c.get("bom-ref"):
                refmap[purl] = c["bom-ref"]
            else:
                c["bom-ref"] = purl

    one_identity = doc.get("specVersion") == "1.5"
    renamed = repurled = folded = repeated = 0
    by_dir = {}
    for c in comps:
        if not is_vendored(c):
            continue
        version = c.get("version") if isinstance(c.get("version"), str) else ""
        name = c.get("name") if isinstance(c.get("name"), str) else ""
        if version and name:
            m = re.match(r"^(?P<base>.+?)[-_]v?" + re.escape(version) + r"$", name)
            if m:
                c["properties"] = (c.get("properties") or []) + [{"name": "bomlens:originalName", "value": name}]
                c["name"] = name = m.group("base")
                renamed += 1
        if version and name:
            new = up.resolve(by_name, by_cpe, name, version, c.get("cpe"))
            old = c.get("purl") or ""
            if new and new != old and (not old or up.purl_type(old) == "generic") and owned(old) in ("", owned(new)) \
                    and cpe_agrees(up, by_name, by_cpe, name, c.get("cpe")):
                props = [p for p in (c.get("properties") or [])
                         if not (isinstance(p, dict) and p.get("name") in ("bomlens:purlSource", "bomlens:originalPurl"))]
                if old:
                    props.append({"name": "bomlens:originalPurl", "value": old})
                    keep_purl(c, old)
                props.append({"name": "bomlens:purlSource", "value": up.PURL_SOURCE})
                c["properties"] = props
                c["purl"] = new
                repurled += 1
        for p in c.get("properties") or []:
            if isinstance(p, dict) and p.get("name") == "cdx:vendored:path" and norm_dir(p.get("value")):
                by_dir.setdefault(norm_dir(p["value"]), []).append(c)

    # The unversioned CMake subproject entry for a project a vendored component
    # in the same folder already stands for.
    def fold(c, target):
        """True when target now stands for c."""
        both = joined(c, target, one_identity) if uses[c.get("bom-ref")] < 2 else None
        if both is None:
            return False
        target.clear()
        target.update(both)
        for x in (c, target):
            keep_purl(x, x.get("purl"))
        if c.get("bom-ref"):
            if target.setdefault("bom-ref", c["bom-ref"]) != c["bom-ref"]:
                refmap[c["bom-ref"]] = target["bom-ref"]
        return True

    kept = []
    for c in comps:
        d = norm_dir(prop(c, "cdx:cmake:subprojectDir")) if isinstance(c, dict) else ""
        target = None
        if d and not is_vendored(c) and not (c.get("version") or "").strip():
            target = next((t for t in by_dir.get(d, []) if same_project(up, by_name, by_cpe, c, t)), None)
        if target is not None and fold(c, target):
            folded += 1
            continue
        kept.append(c)

    # Another component for a release a vendored one stands for.
    upstream, known = {}, known_repos(by_name)
    for c in kept:
        if is_vendored(c) and prop(c, "bomlens:purlSource") == up.PURL_SOURCE:
            upstream.setdefault(release_of(up, by_name, by_cpe, known, c), c)
    upstream.pop(None, None)
    if upstream:
        comps, kept = kept, []
        for c in comps:
            target = upstream.get(release_of(up, by_name, by_cpe, known, c), c)
            if target is c or not fold(c, target):
                kept.append(c)
            else:
                repeated += 1
    doc["components"] = kept
    if refmap:
        def final(ref):
            # A component can be folded into one that is folded in turn.
            while ref in refmap:
                ref = refmap[ref]
            return ref

        deps = []
        merged = {}
        for d in doc.get("dependencies") or []:
            if not isinstance(d, dict):
                continue
            ref = final(d.get("ref"))
            entry = dict(d, ref=ref)
            for key in ("dependsOn", "provides"):
                if key in d or key == "dependsOn":
                    entry[key] = []
                    for r in as_list(d.get(key)):
                        r = final(r)
                        if r != ref and r not in entry[key]:
                            entry[key].append(r)
            if ref in merged:
                for key in ("dependsOn", "provides"):
                    if key in entry:
                        merged[ref][key] = union(merged[ref].get(key), entry[key])
                continue
            merged[ref] = entry
            deps.append(entry)
        doc["dependencies"] = deps
        rewrite({k: v for k, v in doc.items() if k != "dependencies"}, final)
        for v in as_list(doc.get("vulnerabilities")):
            if isinstance(v, dict) and isinstance(v.get("affects"), list):
                v["affects"] = union([], v["affects"])

    if renamed or repurled or folded or repeated:
        tmp = path + ".vendored.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, path)
        print("[vendored-upstream] %d vendored component(s) renamed, %d given their upstream purl, "
              "%d duplicate CMake subproject entr(ies) and %d repeated component(s) folded in"
              % (renamed, repurled, folded, repeated))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (OSError, ValueError, KeyError, re.error) as exc:
        print("[vendored-upstream] WARN: %s; the SBOM is left as it was" % exc, file=sys.stderr)
        sys.exit(1)
