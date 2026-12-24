#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""The files a package database of a root filesystem lists, read from its .list files.

Usage: package_lists.py [--names] <cdx.json> <root>

Prints the path of every file listed for a package <cdx.json> holds (with
--names, "<path>TAB<package>TAB<package>TAB<version>", a line for each version
<cdx.json> gives the package):
  - opkg's <name>.list, which syft does not read;
  - dpkg's <name>.list, when the package has no .md5sums, the file syft reads.
A list counts only for a package of its own kind: a list outlives its package,
and a Debian package can have the name of an opkg one. syft reads opkg's status
file as a dpkg one, so what tells the two apart is where the record was read.

The root is untrusted input. Every part of a path is resolved inside it, a
symbolic link as the device itself would see it, and only regular files are
opened.
"""
import json
import os
import re
import stat
import sys

MAX_LINKS = 40
OPKG_DIRS = ("usr/lib/opkg/info", "var/lib/opkg/info", "lib/opkg/info")
DPKG_DIRS = ("var/lib/dpkg/info",)


def resolve(root, rel):
    """The real path of rel inside root, relative to it, or None.

    An absolute link target means the root's own /, as the device sees it. A
    chain that loops or runs past MAX_LINKS is not followed, and .. stops at
    the root.
    """
    # What is left to resolve, last part first.
    parts = [p for p in reversed(rel.split("/")) if p not in ("", ".")]
    done, hops = [], 0
    while parts:
        part = parts.pop()
        if part == "..":
            if done:
                done.pop()
            continue
        cur = os.path.join(root, *done, part)
        try:
            link = os.readlink(cur) if stat.S_ISLNK(os.lstat(cur).st_mode) else None
        except (OSError, ValueError):
            return None
        if link is None:
            done.append(part)
            continue
        hops += 1
        if hops > MAX_LINKS:
            return None
        if link.startswith("/"):
            done = []
        parts.extend(p for p in reversed(link.split("/")) if p not in ("", "."))
    return "/".join(done)


def open_regular(path):
    """Open a regular file for reading; OSError for anything else.

    Opening a named pipe waits for a writer and opening a device can act on it,
    so what the path is gets checked before the open, and again after it.
    """
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise OSError("not a regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("not a regular file")
    return os.fdopen(fd, "rb")


def package_kind(comp):
    """"opkg", "dpkg" or None: the database a component was read from."""
    props = [(p.get("name") or "", p.get("value") or "") for p in comp.get("properties") or []
             if isinstance(p, dict) and isinstance(p.get("value"), str)]
    purls = [comp.get("purl") or ""] + [v for n, v in props if n == "bomlens:originalPurl"]
    types = [v for n, v in props if n == "syft:package:type"]
    if any(re.match(r"pkg:(opkg|openwrt)/", p) for p in purls) or "opkg" in types \
            or any(n.startswith("syft:location:") and re.search(r"(^|/)opkg/(status|info/)", v) for n, v in props):
        return "opkg"
    if any(p.startswith("pkg:deb/") for p in purls) or "deb" in types:
        return "dpkg"
    return None


def installed(bom):
    """{"opkg": {name: architectures}, "dpkg": {...}} of the packages a SBOM holds."""
    out = {"opkg": {}, "dpkg": {}, "version": {}}
    for c in bom.get("components") or []:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str):
            continue
        kind = package_kind(c)
        if kind:
            arch = re.search(r"[?&]arch=([^&#]+)", c.get("purl") or "")
            out[kind].setdefault(c["name"], set()).add(arch.group(1) if arch else "")
            out["version"].setdefault(c["name"], set()).add(str(c.get("version") or ""))
    return out


def listed(root, bom):
    """(package name, path) for every file the lists above give."""
    have = installed(bom)
    for kind, dirs in (("opkg", OPKG_DIRS), ("dpkg", DPKG_DIRS)):
        if not have[kind]:
            continue
        for d in dirs:
            real_dir = resolve(root, d)
            if real_dir is None:
                continue
            try:
                names = set(os.listdir(os.path.join(root, real_dir)))
            except OSError:
                continue
            for fn in sorted(names):
                if not fn.endswith(".list"):
                    continue
                stem = fn[:-len(".list")]
                name, _, arch = stem.partition(":")
                archs = have[kind].get(name)
                if archs is None or (arch and "" not in archs and arch not in archs):
                    continue
                if kind == "dpkg" and stem + ".md5sums" in names:
                    continue
                real = resolve(root, real_dir + "/" + fn)
                if real is None:
                    continue
                try:
                    with open_regular(os.path.join(root, real)) as fh:
                        for line in fh:
                            path = line.decode("utf-8", "replace").rstrip("\r\n")
                            # opkg may add a hash and a mode after a tab.
                            path = path.split("\t", 1)[0] if kind == "opkg" else path
                            if path.strip("/."):
                                yield name, path
                except OSError:
                    continue


def main(argv):
    names = len(argv) > 1 and argv[1] == "--names"
    if names:
        argv = argv[:1] + argv[2:]
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        bom = json.load(fh)
    out = sys.stdout.buffer
    bom = bom if isinstance(bom, dict) else {}
    versions_of = installed(bom)["version"]
    for name, path in listed(os.path.realpath(argv[2]), bom):
        versions = sorted(versions_of.get(name) or {""})
        if names and any(c in f for f in (path, name, *versions) for c in "\t\n\r"):
            continue  # a field with a tab or a line break never enters the list
        lines = [path + "\t" + name + "\t" + name + "\t" + v for v in versions] if names else [path]
        for line in lines:
            out.write(line.encode("utf-8", "replace") + b"\n")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (OSError, ValueError, TypeError) as exc:
        print("[package-lists] WARN: the package file lists could not be read (%s)" % exc.__class__.__name__, file=sys.stderr)
        sys.exit(1)
