#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""snap-distro.py <sbom.json> <root>

A snap is a squashfs mounted under /snap/<name>/<revision> (or
/var/lib/snapd/snap/<name>/<revision>) with its own root filesystem, often from
a different Ubuntu release than the host: the packages of a core22 snap are
Ubuntu 22.04 packages on a 24.04 host. syft labels every package with the
distro of the scanned root, so those packages carried the host's distro in
their purl, and Trivy matched them against the wrong advisories.

For each component found under a snap, this sets the distro of the purl from
the snap's own os-release (etc/os-release, then usr/lib/os-release, read inside
the snap only) and adds bomlens:snap, bomlens:snap-revision and
bomlens:snap-base-distro. A snap with no readable os-release keeps no distro
qualifier, since the host's would be wrong. Every revision is kept: a revision
left on disk after a refresh is installed software with its own versions.
"""
import json
import os
import re
import sys
from urllib.parse import quote

LOC = re.compile(r"^syft:location:\d+:path$")
SNAP = re.compile(r"^/?(?:var/lib/snapd/)?snap/([^/]+)/([^/]+)(?:/|$)")
PURL = re.compile(r"^pkg:(deb|rpm|apk)/([^/@?#]*)/([^?#]*)(?:\?([^#]*))?(#.*)?$")
SAFE = re.compile(r"^[A-Za-z0-9._-]+$")


def snap_of(comp):
    for p in comp.get("properties") or []:
        if LOC.match(p.get("name") or ""):
            m = SNAP.match(p.get("value") or "")
            if m and SAFE.match(m.group(1)) and SAFE.match(m.group(2)):
                return m.group(1), m.group(2), "/" + m.group(0).strip("/")
    return None


def read_os_release(root, snap_dir):
    base = os.path.realpath(os.path.join(root, snap_dir.lstrip("/")))
    for rel in ("etc/os-release", "usr/lib/os-release"):
        path = os.path.realpath(os.path.join(base, rel))
        if not path.startswith(base + os.sep) or not os.path.isfile(path):
            continue
        vals = {}
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    k, sep, v = line.strip().partition("=")
                    if sep and k in ("ID", "VERSION_ID"):
                        vals[k] = v.strip().strip("\"'")
        except OSError:
            continue
        if SAFE.match(vals.get("ID", "")) and SAFE.match(vals.get("VERSION_ID", "")):
            return vals["ID"].lower(), vals["VERSION_ID"]
    return None


def restamp(purl, distro):
    """distro is (id, version) or None (drop the qualifier)."""
    m = PURL.match(purl or "")
    if not m:
        return purl
    typ, ns, rest, query, frag = m.groups()
    quals = [q for q in (query or "").split("&") if q and not q.startswith("distro=")]
    if distro:
        ns = quote(distro[0], safe="")
        quals.append("distro=" + quote(distro[0] + "-" + distro[1], safe=""))
    return "pkg:%s/%s/%s%s%s" % (typ, ns, rest, ("?" + "&".join(quals)) if quals else "", frag or "")


def main():
    path, root = sys.argv[1], sys.argv[2]
    with open(path, encoding="utf-8") as f:
        bom = json.load(f)
    cache, changed = {}, 0
    for comp in bom.get("components") or []:
        hit = snap_of(comp)
        if not hit:
            continue
        name, rev, snap_dir = hit
        if snap_dir not in cache:
            cache[snap_dir] = read_os_release(root, snap_dir)
        distro = cache[snap_dir]
        comp["purl"] = restamp(comp.get("purl"), distro) if comp.get("purl") else comp.get("purl")
        props = [p for p in comp.get("properties") or []
                 if not (p.get("name") or "").startswith("bomlens:snap")]
        props += [{"name": "bomlens:snap", "value": name},
                  {"name": "bomlens:snap-revision", "value": rev}]
        if distro:
            props.append({"name": "bomlens:snap-base-distro", "value": distro[0] + "-" + distro[1]})
        comp["properties"] = props
        changed += 1
    if changed:
        tmp = path + ".snap.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(bom, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp, path)
        print("[INFO] %d package(s) in %d snap revision(s) labelled with the snap's own base distro." % (changed, len(cache)),
              file=sys.stderr)


if __name__ == "__main__":
    main()
