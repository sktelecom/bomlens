#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""What the delivered files of a root filesystem say about the SBOM.

Usage:
  delivered-files.py link <bom.json> <root> [syft.json]
  delivered-files.py template <bom.json> <root> <out.cdx.json> [syft.json]
  delivered-files.py tops <bom.json>

A root filesystem, a firmware image or a container image is scanned from the
package database it carries, so the packages it lists are what the device
installed from its distribution. The supplier's own programs sit beside them,
owned by no package, and the scan cannot tell whose they are. A declaration
file (--components) names them; this script works with the files themselves.

link      For every component the declaration step added (bomlens:declared)
          whose build output (bomlens:artifact, or the file components nested
          under it) is an ELF program or library, read the libraries it loads
          (DT_NEEDED), find each one in the root the way the dynamic loader
          would, and add a dependency from the component to the package that
          owns that file, or to the declared component whose file it is. A
          library found nowhere is named on the console. The SBOM is changed in
          place.

template  List the ELF programs and shared libraries in the root that no
          package owns, no declared component names and no other pass
          identified, and write a declaration file for them with bomlens:origin
          left empty, so the supplier marks each one and passes the file back
          with --components. A file left as written is refused, which is the
          point: there is no default origin. Nothing is written when there is
          nothing to list. Prints how many it listed, and says so when it
          stopped at the file limit or could not read a directory.

tops      Make the product (metadata.component) depend on the components it
          does not reach yet: every one no other component depends on, and one
          of each group that only depends on itself in a circle. The SBOM is
          changed in place.

Ownership is read from syft's package records (syft-json, when given), from
opkg's .list files, and from the SBOM's own file components, which syft writes
by their real path. On a merged-/usr root (/lib links to usr/lib) the /usr form
of a listed path is owned too, as in package-owned.sh.
"""

import json
import os
import re
import stat
import struct
import sys

ELF_MAGIC = b"\x7fELF"
DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SONAME, DT_RPATH, DT_RUNPATH = 1, 5, 10, 14, 15, 29
PT_LOAD, PT_DYNAMIC = 1, 2
ET_EXEC, ET_DYN = 2, 3
MAX_FILES = int(os.environ.get("DELIVERED_FILES_MAX", "200000"))
MAX_TEMPLATE = int(os.environ.get("DELIVERED_TEMPLATE_MAX", "1000"))
MAX_LINKS = 40
MERGED_TOPS = ("lib", "bin", "sbin", "lib32", "lib64", "libx32")
# Directories the dynamic loader searches when nothing else names one. The
# multiarch directories (lib/<triplet>) are added from what the root holds.
DEFAULT_DIRS = ["lib", "usr/lib", "lib64", "usr/lib64", "lib32", "usr/lib32", "usr/local/lib"]
SKIP_TOP = {"proc", "sys", "dev", "run"}


def log(msg):
    print("[delivered-files] " + msg, file=sys.stderr)


def props(comp, name):
    return [p.get("value") for p in comp.get("properties") or []
            if isinstance(p, dict) and p.get("name") == name]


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


# ---------------------------------------------------------------- ELF
def read_elf(path):
    """{"type": e_type, "needed": [...], "runpath": [...], "soname": str|None}, or None.

    Reads only the program headers, the dynamic segment and its string table,
    so a damaged or hostile file costs a few reads and never a full parse.
    """
    try:
        with open_regular(path) as fh:
            ident = fh.read(16)
            if len(ident) < 16 or ident[:4] != ELF_MAGIC:
                return None
            cls, data = ident[4], ident[5]
            if cls not in (1, 2) or data not in (1, 2):
                return None
            end = "<" if data == 1 else ">"
            is64 = cls == 2
            hdr = fh.read(48 if is64 else 36)
            if is64:
                e_type, _, _, _, e_phoff, _, _, _, e_phentsize, e_phnum = struct.unpack(end + "HHIQQQIHHH", hdr[:42])
            else:
                e_type, _, _, _, e_phoff, _, _, _, e_phentsize, e_phnum = struct.unpack(end + "HHIIIIIHHH", hdr[:30])
            info = {"type": e_type, "needed": [], "runpath": [], "soname": None}
            if e_phnum == 0 or e_phnum > 512 or e_phentsize < (56 if is64 else 32):
                return info
            loads, dyn = [], None
            for i in range(e_phnum):
                fh.seek(e_phoff + i * e_phentsize)
                ph = fh.read(e_phentsize)
                if is64:
                    p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack(end + "IIQQQQQQ", ph[:56])
                else:
                    p_type, p_offset, p_vaddr, _, p_filesz, _, _, _ = struct.unpack(end + "IIIIIIII", ph[:32])
                if p_type == PT_LOAD:
                    loads.append((p_vaddr, p_offset, p_filesz))
                elif p_type == PT_DYNAMIC:
                    dyn = (p_offset, p_filesz)
            if dyn is None or dyn[1] > (1 << 20):
                return info
            fh.seek(dyn[0])
            raw = fh.read(dyn[1])
            entsize = 16 if is64 else 8
            fmt = end + ("qQ" if is64 else "iI")
            tags = []
            for off in range(0, len(raw) - entsize + 1, entsize):
                tag, val = struct.unpack(fmt, raw[off:off + entsize])
                if tag == 0:
                    break
                tags.append((tag, val))
            strtab = next((v for t, v in tags if t == DT_STRTAB), None)
            strsz = next((v for t, v in tags if t == DT_STRSZ), 0)
            if strtab is None or strsz <= 0 or strsz > (4 << 20):
                return info
            str_off = None
            for vaddr, offset, filesz in loads:
                if vaddr <= strtab < vaddr + filesz:
                    str_off = strtab - vaddr + offset
                    break
            if str_off is None:
                return info
            fh.seek(str_off)
            table = fh.read(strsz)

            def string(i):
                if i >= len(table):
                    return None
                j = table.find(b"\0", i)
                return table[i:j if j >= 0 else len(table)].decode("utf-8", "replace")

            for tag, val in tags:
                s = string(val) if tag in (DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH) else None
                if s is None:
                    continue
                if tag == DT_NEEDED:
                    info["needed"].append(s)
                elif tag == DT_SONAME:
                    info["soname"] = s
                else:
                    info["runpath"].extend(x for x in s.split(":") if x)
            return info
    except (OSError, struct.error, ValueError):
        return None


# ---------------------------------------------------------------- the root
class Root:
    """Paths inside a root filesystem, with symbolic links resolved against it."""

    def __init__(self, path):
        self.path = os.path.realpath(path)
        self.merged = set()
        for top in MERGED_TOPS:
            p = os.path.join(self.path, top)
            if os.path.islink(p) and os.readlink(p).strip("./").rstrip("/") in ("usr/" + top,):
                self.merged.add(top)

    def resolve(self, rel):
        """The real path of rel (relative, no leading slash) inside the root, or None.

        An absolute link target means the root's own /, as the device sees it.
        A chain that leaves the root, loops or runs past MAX_LINKS is not followed.
        """
        parts = [p for p in rel.split("/") if p not in ("", ".")]
        done = []
        hops = 0
        while parts:
            part = parts.pop(0)
            if part == "..":
                if done:
                    done.pop()
                continue
            cur = os.path.join(self.path, *done, part)
            try:
                st = os.lstat(cur)
            except OSError:
                return None
            if stat.S_ISLNK(st.st_mode):
                hops += 1
                if hops > MAX_LINKS:
                    return None
                try:
                    target = os.readlink(cur)
                except OSError:
                    return None
                if target.startswith("/"):
                    done = []
                parts = [p for p in target.split("/") if p not in ("", ".")] + parts
                continue
            done.append(part)
        return "/".join(done)

    def is_file(self, rel):
        try:
            return stat.S_ISREG(os.stat(os.path.join(self.path, rel)).st_mode)
        except OSError:
            return False

    def aliases(self, rel):
        """rel and, on a merged-/usr root, its /usr form."""
        out = [rel]
        top = rel.split("/", 1)[0]
        if top in self.merged:
            out.append("usr/" + rel)
        return out

    def library_dirs(self):
        dirs = list(DEFAULT_DIRS)
        for base in ("lib", "usr/lib"):
            full = os.path.join(self.path, base)
            try:
                for name in sorted(os.listdir(full)):
                    if re.match(r"^[a-z0-9_]+-[a-z0-9_]+-[a-z0-9_]+$", name) and os.path.isdir(os.path.join(full, name)):
                        dirs.append(base + "/" + name)
            except OSError:
                pass
        for conf in self.ld_conf_dirs():
            if conf not in dirs:
                dirs.append(conf)
        return dirs

    def ld_conf_dirs(self):
        out, seen = [], set()

        def read(rel, depth):
            if depth > 4 or rel in seen:
                return
            seen.add(rel)
            real = self.resolve(rel)
            if not real or not self.is_file(real):
                return
            try:
                with open_regular(os.path.join(self.path, real)) as fh:
                    lines = fh.read(65536).decode("utf-8", "replace").splitlines()
            except OSError:
                return
            for line in lines:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                if line.startswith("include "):
                    pattern = line[len("include "):].strip().lstrip("/")
                    d, _, glob = pattern.rpartition("/")
                    rx = re.compile("^" + re.escape(glob).replace(r"\*", ".*") + "$")
                    dreal = self.resolve(d)
                    if dreal is None:
                        continue
                    try:
                        names = sorted(os.listdir(os.path.join(self.path, dreal)))
                    except OSError:
                        continue
                    for n in names:
                        if rx.match(n):
                            read(d + "/" + n, depth + 1)
                elif line.startswith("/"):
                    out.append(line.strip("/"))
        read("etc/ld.so.conf", 0)
        return out


def owned_paths(bom, root, syft_json):
    """path -> list of (purl, name, version) for every file a package lists."""
    owned = {}

    def add(path, who):
        rel = path.strip().lstrip("/")
        if not rel:
            return
        for a in root.aliases(rel):
            owned.setdefault(a, [])
            if who not in owned[a]:
                owned[a].append(who)

    if syft_json:
        try:
            with open(syft_json, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            data = {}
        for art in data.get("artifacts") or []:
            if not isinstance(art, dict):
                continue
            who = (art.get("purl") or "", art.get("name") or "", art.get("version") or "")
            for f in ((art.get("metadata") or {}).get("files") or []):
                if isinstance(f, dict) and isinstance(f.get("path"), str):
                    add(f["path"], who)
    # A .list file can outlive its package, so it counts only for a package the
    # SBOM lists. The directory and the file are both found inside the root.
    installed = {c.get("name") for c in bom.get("components") or [] if isinstance(c, dict)}
    for d in ("usr/lib/opkg/info", "var/lib/opkg/info", "lib/opkg/info"):
        real_dir = root.resolve(d)
        if real_dir is None:
            continue
        try:
            names = sorted(os.listdir(os.path.join(root.path, real_dir)))
        except OSError:
            continue
        for fn in names:
            if not fn.endswith(".list") or fn[:-len(".list")] not in installed:
                continue
            who = ("", fn[:-len(".list")], "")
            real = root.resolve(real_dir + "/" + fn)
            if real is None:
                continue
            try:
                with open_regular(os.path.join(root.path, real)) as fh:
                    for line in fh:
                        add(line.decode("utf-8", "replace").split("\t", 1)[0], who)
            except OSError:
                pass
    # The SBOM's own file components carry no owner, only the fact of one.
    for c in bom.get("components") or []:
        if isinstance(c, dict) and c.get("type") == "file" and isinstance(c.get("name"), str):
            add(c["name"], ("", "", ""))
    return owned


def package_ref(bom, who):
    """The bom-ref of the package component (purl, name, version) names, or None."""
    purl, name, version = who
    comps = [c for c in bom.get("components") or [] if isinstance(c, dict) and c.get("type") != "file"]
    if purl:
        for c in comps:
            if c.get("purl") == purl and c.get("bom-ref"):
                return c["bom-ref"]
        base = purl.split("?", 1)[0].split("#", 1)[0]
        for c in comps:
            if isinstance(c.get("purl"), str) and c["purl"].split("?", 1)[0].split("#", 1)[0] == base and c.get("bom-ref"):
                return c["bom-ref"]
    if name:
        named = [c for c in comps if c.get("name") == name and c.get("bom-ref")]
        if version:
            for c in named:
                if c.get("version") == version:
                    return c["bom-ref"]
        if len(named) == 1:
            return named[0]["bom-ref"]
    return None


def artifacts_of(comp):
    """The build outputs of a declared component: its own, or its nested files'."""
    out = [a for a in props(comp, "bomlens:artifact") if isinstance(a, str)]
    for f in comp.get("components") or []:
        if isinstance(f, dict):
            out.extend(a for a in props(f, "bomlens:artifact") if isinstance(a, str))
    return out


def is_declared(comp):
    return props(comp, "bomlens:declared") == ["true"]


# ---------------------------------------------------------------- link
def find_library(root, soname, runpath, origin_dir, dirs):
    if "/" in soname:
        rel = soname.lstrip("/") if soname.startswith("/") else (origin_dir + "/" + soname if origin_dir else soname)
        real = root.resolve(rel)
        return real if real and root.is_file(real) else None
    search = []
    for rp in runpath:
        rp = rp.replace("${ORIGIN}", "$ORIGIN")
        if rp.startswith("$ORIGIN"):
            rp = (origin_dir + rp[len("$ORIGIN"):]) if origin_dir else rp[len("$ORIGIN"):]
        search.append(rp.strip("/"))
    search.extend(dirs)
    for d in search:
        rel = (d + "/" + soname) if d else soname
        real = root.resolve(rel)
        if real and root.is_file(real):
            return real
    return None


def cmd_link(bom_path, root_path, syft_json):
    with open(bom_path, encoding="utf-8") as fh:
        bom = json.load(fh)
    root = Root(root_path)
    declared = [c for c in bom.get("components") or [] if isinstance(c, dict) and is_declared(c) and c.get("bom-ref")]
    if not declared:
        return 0
    owned = owned_paths(bom, root, syft_json)
    by_artifact = {}
    for c in declared:
        for a in artifacts_of(c):
            real = root.resolve(a)
            if real:
                by_artifact[real] = c["bom-ref"]
    dirs = root.library_dirs()
    deps = bom.setdefault("dependencies", [])
    by_ref = {d.get("ref"): d for d in deps if isinstance(d, dict)}
    linked = 0
    for c in declared:
        targets, missing = [], []
        for a in artifacts_of(c):
            real = root.resolve(a)
            if not real:
                continue
            info = read_elf(os.path.join(root.path, real))
            if not info or info["type"] not in (ET_EXEC, ET_DYN):
                continue
            origin_dir = real.rsplit("/", 1)[0] if "/" in real else ""
            for soname in info["needed"]:
                lib = find_library(root, soname, info["runpath"], origin_dir, dirs)
                ref = None
                if lib is not None:
                    if lib in by_artifact:
                        ref = by_artifact[lib]
                    else:
                        for who in owned.get(lib, []):
                            ref = package_ref(bom, who)
                            if ref:
                                break
                if ref is None:
                    missing.append("%s (%s)" % (soname, "found at /" + lib + ", owned by no package or declared component"
                                                if lib else "not found in the root"))
                elif ref != c["bom-ref"] and ref not in targets:
                    targets.append(ref)
        if targets:
            entry = by_ref.get(c["bom-ref"])
            if entry is None:
                entry = {"ref": c["bom-ref"], "dependsOn": []}
                deps.append(entry)
                by_ref[c["bom-ref"]] = entry
            have = entry.setdefault("dependsOn", [])
            for t in targets:
                if t not in have:
                    have.append(t)
                    linked += 1
        names = {}
        for t in targets:
            for x in bom.get("components") or []:
                if isinstance(x, dict) and x.get("bom-ref") == t:
                    names[t] = x.get("name") or t
                    break
        if targets:
            print("[declared-components] %s loads %s" % (c.get("name"), ", ".join(sorted(names.get(t, t) for t in targets))))
        for m in missing:
            log("WARN: %s needs %s; declare it in the --components file to record the link" % (c.get("name"), m))
    tmp = bom_path + ".link.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, bom_path)
    print("[declared-components] %d dependency link(s) from declared programs to the libraries they load" % linked)
    return 0


# ---------------------------------------------------------------- template
def identified_paths(bom):
    """Files some pass already reported a component from (relative paths)."""
    out = set()

    def visit(c):
        for p in c.get("properties") or []:
            if isinstance(p, dict) and isinstance(p.get("value"), str) and re.match(r"^syft:location:\d+:path$", p.get("name") or ""):
                out.add(p["value"].lstrip("/"))
        for o in ((c.get("evidence") or {}).get("occurrences") or []):
            if isinstance(o, dict) and isinstance(o.get("location"), str):
                out.add(o["location"].lstrip("/"))
        for a in props(c, "bomlens:artifact"):
            if isinstance(a, str):
                out.add(a.lstrip("/"))
        for sub in c.get("components") or []:
            if isinstance(sub, dict):
                visit(sub)
    for c in bom.get("components") or []:
        if isinstance(c, dict):
            visit(c)
    return out


def cmd_template(bom_path, root_path, out_path, syft_json):
    with open(bom_path, encoding="utf-8") as fh:
        bom = json.load(fh)
    root = Root(root_path)
    owned = owned_paths(bom, root, syft_json)
    seen = identified_paths(bom)
    seen_real = {root.resolve(p) or p for p in seen}
    found, total, capped, unread = [], 0, False, []
    for dirpath, dirnames, filenames in os.walk(root.path, onerror=unread.append):
        rel_dir = os.path.relpath(dirpath, root.path)
        rel_dir = "" if rel_dir == "." else rel_dir
        if rel_dir == "":
            dirnames[:] = [d for d in dirnames if d not in SKIP_TOP]
        # The unpacker writes what it found inside a file of the image (an
        # initramfs, a nested archive) beside it as <name>_extract/ or
        # <name>.extracted/. Those are contents of a delivered file, not
        # files the device installs, and the file itself is listed if it is ELF.
        dirnames[:] = [d for d in dirnames if not d.endswith(("_extract", ".extracted"))]
        dirnames.sort()
        for fn in sorted(filenames):
            total += 1
            if total > MAX_FILES:
                capped = True
                break
            rel = (rel_dir + "/" + fn) if rel_dir else fn
            full = os.path.join(dirpath, fn)
            if os.path.islink(full) or fn.endswith((".ko", ".o", ".ko.xz", ".ko.zst")):
                continue
            if rel in owned or rel in seen or rel in seen_real:
                continue
            info = read_elf(full)
            if not info or info["type"] not in (ET_EXEC, ET_DYN):
                continue
            found.append((rel, info))
        if capped:
            break
    if capped:
        print("[delivered-files] the root holds more than %d files; only the first %d were checked for programs "
              "that belong to no package" % (MAX_FILES, MAX_FILES))
    if unread:
        print("[delivered-files] %d director(ies) could not be read, so the programs in them were not checked" % len(unread))
    if not found:
        return 0
    listed = found[:MAX_TEMPLATE]
    comps = []
    names = {}
    for rel, info in listed:
        name = os.path.basename(rel)
        is_lib = bool(info["soname"]) or re.search(r"\.so(\.|$)", name) is not None
        if is_lib:
            name = re.sub(r"\.so(\..*)?$", "", info["soname"] or name)
        n = names.get(name, 0)
        names[name] = n + 1
        if n:
            name = "%s-%d" % (name, n + 1)
        comps.append({
            "type": "library" if is_lib else "application",
            "name": name,
            "supplier": {"name": ""},
            "properties": [
                {"name": "bomlens:origin", "value": ""},
                {"name": "bomlens:artifact", "value": rel},
            ],
        })
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    more = len(found) - len(listed)
    print("[delivered-files] %d program(s) and librar(ies) belong to no package and were not identified; "
          "they are listed in %s for you to mark%s"
          % (len(found), os.path.basename(out_path),
             " (the first %d; %d more not listed)" % (len(listed), more) if more else ""))
    return 0


# ---------------------------------------------------------------- tops
def cmd_tops(bom_path):
    with open(bom_path, encoding="utf-8") as fh:
        bom = json.load(fh)
    product = bom.setdefault("metadata", {}).setdefault("component", {})
    root = product.get("bom-ref") or "bomlens-root:%s@%s" % (product.get("name") or "rootfs", product.get("version") or "")
    product["bom-ref"] = root
    refs = [c["bom-ref"] for c in bom.get("components") or []
            if isinstance(c, dict) and c.get("type") != "file" and c.get("bom-ref") and c["bom-ref"] != root]
    deps = bom.setdefault("dependencies", [])
    edges = {}
    for d in deps:
        if isinstance(d, dict) and d.get("ref"):
            edges.setdefault(d["ref"], []).extend(d.get("dependsOn") or [])
    reached = set()

    def reach(start):
        """Mark what start reaches; its refs in the order they were finished."""
        order, stack = [], []
        if start not in reached:
            reached.add(start)
            stack.append((start, iter(edges.get(start, []))))
        while stack:
            node, rest = stack[-1]
            nxt = next((x for x in rest if x not in reached), None)
            if nxt is None:
                stack.pop()
                order.append(node)
            else:
                reached.add(nxt)
                stack.append((nxt, iter(edges.get(nxt, []))))
        return order

    reach(root)
    known = set(refs)
    has_parent = {x for ref, on in edges.items() if ref in known for x in on if x != ref}
    tops = [r for r in refs if r not in reached and r not in has_parent]
    for r in tops:
        reach(r)
    # What is left is reached only from a circle. Taken from the last one
    # finished back, the first unreached ref of the list is always in a circle
    # nothing else leads to.
    before = set(reached)
    order = []
    for r in refs:
        order.extend(reach(r))
    reached.clear()
    reached.update(before)
    for r in reversed(order):
        if r in known and r not in reached:
            tops.append(r)
            reach(r)
    if not tops:
        return 0
    entry = next((d for d in deps if isinstance(d, dict) and d.get("ref") == root), None)
    if entry is None:
        entry = {"ref": root}
        deps.append(entry)
    entry["dependsOn"] = sorted(set(entry.get("dependsOn") or []) | set(tops))
    tmp = bom_path + ".tops.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, bom_path)
    return 0


def main(argv):
    if len(argv) >= 4 and argv[1] == "link":
        return cmd_link(argv[2], argv[3], argv[4] if len(argv) > 4 else "")
    if len(argv) >= 5 and argv[1] == "template":
        return cmd_template(argv[2], argv[3], argv[4], argv[5] if len(argv) > 5 else "")
    if len(argv) == 3 and argv[1] == "tops":
        return cmd_tops(argv[2])
    print("\n".join(__doc__.strip().splitlines()[2:6]), file=sys.stderr)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (OSError, ValueError, RecursionError) as exc:
        log("ERROR: %s" % exc.__class__.__name__)
        sys.exit(1)
