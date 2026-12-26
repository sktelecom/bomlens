#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Write the Go components of a generated SBOM in their delivered form.

Usage: go-components.py [--binary] <sbom.json>   (CycloneDX JSON, edited in place)

Two changes, both on what syft and cdxgen write for Go:

The Go standard library. The scanners write it as pkg:golang/stdlib@<version>,
which is not a module anyone can fetch: "stdlib" has no module path, and the
golang purl type requires a namespace. The standard library is the Go project
itself, published on GitHub as golang/go and tagged go1.25.5 for release
1.25.5, so it is written as pkg:github/golang/go@go1.25.5. The name stays
"stdlib" and the version takes the same tag form. The purl the scanner wrote
is kept on the component as the property bomlens:purl-alias, for consumers that
join by the purl the vulnerability databases use. A version that is not a Go
release (no digits in the release form) is left as it was. The vulnerability
steps still match it as the standard library: scan-security.sh gives Trivy
pkg:golang/stdlib@v1.25.5 and writes the purls it reports back in this form,
and scan-go-vulndb.py and assess-reachability.py read both forms.

The main module of a Go binary. syft lists the module a binary was built from
as a library, with no version when the build recorded none ("(devel)", which
syft writes as UNKNOWN), or with the pseudo-version Go stamps from the commit.
That module is the binary itself, not an open source component inside it. It
is removed from components[], its dependency edges go to whatever depended on
it, and its module path is recorded on the root component as
bomlens:go-main-module. A main module is one whose own
syft:metadata:mainModule property names its own module path (syft writes on
every module of a binary the main module of that binary, so a module that is
the main module of one binary and a dependency of another is a main module
only where it is listed as the first), or one whose version is "(devel)". Which of them are
removed:
  - with --binary (a BINARY scan, where the binary is the delivered product):
    every main module, whatever its version;
  - otherwise (an image, root filesystem or firmware, which also carries open
    source Go programs such as a tagged release of a monitoring agent): a main
    module with no version, or with a v0.0.0- pseudo-version (a module that was
    never tagged). A main module with a tagged version is kept.

Best-effort: a document it cannot read or write is left unchanged (exit 1).
"""
import json
import re
import sys
from urllib.parse import unquote

STDLIB = re.compile(r"^pkg:golang/stdlib@([^?#]+)", re.IGNORECASE)
GO_PURL = re.compile(r"^pkg:golang/", re.IGNORECASE)
# A Go release as the scanners write it: go1.25.5, v1.25.5, 1.25.5, 1.22,
# go1.22rc1, or a semver pre-release 1.21.0-rc.2. What a build appends after a
# space (X:boringcrypto) is dropped first.
RELEASE = re.compile(r"^(?:go|v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)((?:alpha|beta|rc)[0-9]+)?$")
SEMVER_PRE = re.compile(r"^(?:go|v)?([0-9]+\.[0-9]+)(?:\.0)?-(alpha|beta|rc)\.?([0-9]+)$")
NO_VERSION = {"", "(devel)", "unknown"}
# A pseudo-version of a module with no tag at all: v0.0.0-20260701150924-3c359d138227.
UNTAGGED_PSEUDO = re.compile(r"^v0\.0\.0-(?:[0-9]+\.)?[0-9]{14}-[0-9a-f]{12}$")
MAIN_PROP = "bomlens:go-main-module"
ALIAS_PROP = "bomlens:purl-alias"


def decode(value):
    """A purl version as text: purl-spec percent-encodes it (go1.22.1%20X%3Aboringcrypto)."""
    return unquote(value or "")


def go_tag(version):
    """The golang/go release tag for a stdlib version (go1.25.5), or None."""
    v = (version or "").strip().split(" ", 1)[0]
    m = RELEASE.match(v)
    if m:
        return "go" + m.group(1) + (m.group(2) or "")
    m = SEMVER_PRE.match(v)
    if m:
        return "go%s%s%s" % (m.group(1), m.group(2), m.group(3))
    return None


def walk(components):
    for c in components or []:
        if isinstance(c, dict):
            yield c
            yield from walk(c.get("components"))


def props(comp, name):
    return [p.get("value") for p in comp.get("properties") or []
            if isinstance(p, dict) and p.get("name") == name and isinstance(p.get("value"), str)]


def rewrite_stdlib(bom):
    """Rewrite every stdlib purl; returns {old bom-ref: new bom-ref} for the
    components whose bom-ref was the old purl (cdxgen's form)."""
    renamed = {}
    used = {c.get("bom-ref") for c in walk(bom.get("components")) if c.get("bom-ref")}
    count = 0
    for comp in walk(bom.get("components")):
        purl = comp.get("purl")
        if not isinstance(purl, str):
            continue
        m = STDLIB.match(purl)
        if not m:
            continue
        tag = go_tag(decode(m.group(1)))
        if tag is None:
            continue
        new = "pkg:github/golang/go@" + tag
        comp["purl"] = new
        # The purl the vulnerability databases use, kept so a consumer that
        # joins by it still can: the scanner's purl as it was, qualifiers too.
        have = props(comp, ALIAS_PROP)
        if purl not in have:
            comp["properties"] = list(comp.get("properties") or []) + [
                {"name": ALIAS_PROP, "value": purl}]
        comp["version"] = tag
        count += 1
        ref = comp.get("bom-ref")
        if ref == purl and new not in used:
            comp["bom-ref"] = new
            used.add(new)
            renamed[ref] = new
    return count, renamed


def module_path(comp):
    """The module path of a pkg:golang component: its purl less type and version."""
    body = comp.get("purl", "").split("?", 1)[0].split("#", 1)[0][len("pkg:golang/"):]
    return body.rsplit("@", 1)[0] if "@" in body else body


def is_main_module(comp, binary=False):
    purl = comp.get("purl")
    if not isinstance(purl, str) or not GO_PURL.match(purl):
        return False
    if comp.get("type") not in (None, "library", "application"):
        return False
    version = comp.get("version")
    version = "" if version is None else str(version).strip()
    body = purl.split("?", 1)[0].split("#", 1)[0]
    purl_version = body.rsplit("@", 1)[1] if "@" in body else ""
    mains = set(props(comp, "syft:metadata:mainModule"))
    named = bool(mains) and ((comp.get("name") or "") in mains or module_path(comp) in mains)
    if named and binary:
        return True
    if version.lower() not in NO_VERSION or purl_version.lower() not in NO_VERSION:
        untagged = UNTAGGED_PSEUDO.match(version) or UNTAGGED_PSEUDO.match(purl_version)
        return bool(named and untagged)
    return named or version == "(devel)"


def drop_main_modules(bom, binary=False):
    comps = bom.get("components")
    if not isinstance(comps, list):
        return []
    dropped, kept = [], []
    for comp in comps:
        if isinstance(comp, dict) and is_main_module(comp, binary):
            dropped.append(comp)
        else:
            kept.append(comp)
    if not dropped:
        return []
    bom["components"] = kept
    gone = {c.get("bom-ref") for c in dropped if c.get("bom-ref")}
    deps = bom.get("dependencies")
    if isinstance(deps, list) and gone:
        children = {}
        for d in deps:
            if isinstance(d, dict) and d.get("ref") in gone:
                children.setdefault(d["ref"], []).extend(
                    t for t in d.get("dependsOn") or [] if isinstance(t, str))
        out = []
        for d in deps:
            if not isinstance(d, dict):
                out.append(d)
                continue
            if d.get("ref") in gone:
                continue
            if isinstance(d.get("dependsOn"), list):
                targets = []
                for t in d["dependsOn"]:
                    for x in (children.get(t, []) if t in gone else [t]):
                        if x not in gone and x != d.get("ref") and x not in targets:
                            targets.append(x)
                d["dependsOn"] = targets
            out.append(d)
        bom["dependencies"] = out
    paths = []
    for c in dropped:
        path = module_path(c) or c.get("name")
        if path and path not in paths:
            paths.append(path)
    root = (bom.get("metadata") or {}).get("component")
    if isinstance(root, dict) and paths:
        have = set(props(root, MAIN_PROP))
        root["properties"] = list(root.get("properties") or []) + [
            {"name": MAIN_PROP, "value": p} for p in paths if p not in have]
    return paths


def rename_refs(bom, renamed):
    if not renamed:
        return
    for d in bom.get("dependencies") or []:
        if not isinstance(d, dict):
            continue
        if d.get("ref") in renamed:
            d["ref"] = renamed[d["ref"]]
        if isinstance(d.get("dependsOn"), list):
            d["dependsOn"] = [renamed.get(t, t) for t in d["dependsOn"]]


def main(argv):
    args = argv[1:]
    binary = bool(args) and args[0] == "--binary"
    if binary:
        args = args[1:]
    if len(args) != 1:
        print("usage: go-components.py [--binary] <sbom.json>", file=sys.stderr)
        return 2
    path = args[0]
    try:
        with open(path, encoding="utf-8") as f:
            bom = json.load(f)
    except (OSError, ValueError) as exc:
        print("[go] cannot read %s: %s" % (path, exc), file=sys.stderr)
        return 1
    if not isinstance(bom, dict):
        return 1
    count, renamed = rewrite_stdlib(bom)
    rename_refs(bom, renamed)
    paths = drop_main_modules(bom, binary)
    if not count and not paths:
        return 0
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(bom, f, ensure_ascii=False)
    except OSError as exc:
        print("[go] cannot write %s: %s" % (path, exc), file=sys.stderr)
        return 1
    if count:
        print("[go] Go standard library written as pkg:github/golang/go (%d component(s))" % count)
    if paths:
        print("[go] main module of a Go binary recorded on the root, not listed as a component: %s"
              % ", ".join(paths))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
