#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""snap-distro.py <sbom.json> <root>

A snap is a squashfs mounted under /snap/<name>/<revision> (or
/var/lib/snapd/snap/<name>/<revision>) with its own root filesystem, often from
a different Ubuntu release than the host: the packages of a core22 snap are
Ubuntu 22.04 packages on a 24.04 host. syft reads a snap's package list (the
snap cataloger reads usr/share/snappy/dpkg.yaml of a base snap and
snap/manifest.yaml of an app snap) and writes purls with no distro, or with the
host's. This sets the distro of the purl from the snap's own base system, and
adds bomlens:snap, bomlens:snap-revision and, when the distro is known,
bomlens:snap-base-distro.

The distro of a snap is, in this order:
  - its own os-release (etc/os-release, then usr/lib/os-release), which a base
    snap has. Ubuntu Core (ID=ubuntu-core, VERSION_ID=N) is Ubuntu N.04;
  - for an app snap, the base named in meta/snap.yaml: the os-release of an
    installed revision of that base snap, else the name (core22 is Ubuntu 22.04);
  - for a snap with no base (snapd) or base "bare", the release it was built on,
    snapcraft-os-release-id and -version-id in snap/manifest.yaml.
A snap with none of these has no distro: its purls lose the distro qualifier. Files are read only inside the snap's own folder, which must
lie inside the scanned root. Every revision is kept: a revision left on disk
after a refresh is installed software with its own versions.

The security scan (scan-security.sh) reads bomlens:snap-base-distro to match
these packages against their own distro.
"""
import json
import os
import re
import sys
from urllib.parse import quote

LOC = re.compile(r"^syft:location:0:path$")
SNAP = re.compile(r"^/?(?:var/lib/snapd/)?snap/([^/]+)/([^/]+)(?:/|$)")
PURL = re.compile(r"^pkg:(deb|rpm|apk)/([^/@?#]*)/([^?#]*)(?:\?([^#]*))?(#.*)?$")
SAFE = re.compile(r"^[A-Za-z0-9._-]+$")
CORE_BASE = re.compile(r"^core(\d\d)?$")
HERE = os.path.dirname(os.path.abspath(__file__))


def known_ids():
    try:
        with open(os.path.join(HERE, "os-distros.json"), encoding="utf-8") as f:
            return set(json.load(f).get("ids", []))
    except (OSError, ValueError):
        return set()


IDS = known_ids()


def snap_of(comp):
    for p in comp.get("properties") or []:
        if LOC.match(p.get("name") or ""):
            m = SNAP.match(p.get("value") or "")
            if m and SAFE.match(m.group(1)) and SAFE.match(m.group(2)):
                return m.group(1), m.group(2), "/" + m.group(0).strip("/")
    return None


def inside(root, rel):
    """Real path of rel under root, or None when it leaves root."""
    rr = os.path.realpath(root)
    path = os.path.realpath(os.path.join(rr, rel.lstrip("/")))
    return path if path == rr or path.startswith(rr + os.sep) else None


def normalize(ident, version):
    """(namespace, version) for a purl distro, or None when not usable."""
    ident = (ident or "").lower()
    if not SAFE.match(ident) or not SAFE.match(version or ""):
        return None
    if ident == "ubuntu-core":
        # Ubuntu Core N is Ubuntu N.04 (core16, 18, 20, 22, 24).
        return ("ubuntu", version + ".04") if re.fullmatch(r"\d\d", version) else None
    ident = {"rhel": "redhat"}.get(ident, ident)
    return (ident, version) if (not IDS or ident in IDS) else None


def os_release(root, snap_dir):
    base = inside(root, snap_dir)
    if not base:
        return None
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
        got = normalize(vals.get("ID"), vals.get("VERSION_ID"))
        if got:
            return got
    return None


def base_of(root, snap_dir):
    base = inside(root, snap_dir)
    path = os.path.realpath(os.path.join(base, "meta/snap.yaml")) if base else ""
    if not base or not path.startswith(base + os.sep) or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^base:\s*['\"]?([A-Za-z0-9._-]+)['\"]?\s*$", line)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return None


def built_on(root, snap_dir):
    """The release the snap was built on, from snap/manifest.yaml."""
    base = inside(root, snap_dir)
    path = os.path.realpath(os.path.join(base, "snap/manifest.yaml")) if base else ""
    if not base or not path.startswith(base + os.sep) or not os.path.isfile(path):
        return None
    vals = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^snapcraft-os-release-(id|version-id):\s*['\"]?([A-Za-z0-9._-]+)['\"]?\s*$", line)
                if m:
                    vals[m.group(1)] = m.group(2)
    except OSError:
        return None
    return normalize(vals.get("id"), vals.get("version-id"))


def snap_distro(root, snap_dir, prefix):
    own = os_release(root, snap_dir)
    if own:
        return own
    return from_base(root, snap_dir, prefix) or built_on(root, snap_dir)


def from_base(root, snap_dir, prefix):
    base = base_of(root, snap_dir)
    if not base or base == "bare":
        return None
    folder = inside(root, prefix + "/" + base)
    if folder and os.path.isdir(folder):
        for rev in sorted(os.listdir(folder)):
            if SAFE.match(rev) and rev != "current":
                got = os_release(root, prefix + "/" + base + "/" + rev)
                if got:
                    return got
    m = CORE_BASE.match(base)
    if m:
        return ("ubuntu", (m.group(1) or "16") + ".04")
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
            prefix = snap_dir.rsplit("/", 2)[0]
            cache[snap_dir] = snap_distro(root, snap_dir, prefix)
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
