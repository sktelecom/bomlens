#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Read embedded language runtimes and vendored Python packages from their files.

Usage: identify-embedded-runtimes.py <rootfs> <components.json>... > components.json

A runtime's release is read from the file that states it: the Java `release`
file, Python's patchlevel.h or the build string in its library, Node.js
node_version.h, Perl's library directory, PHP's php_version.h. (Go programs are
read from their build information by the package cataloger.)

The packages a wheel or an installed package carries under `_vendor` are read
from the vendor.txt beside them, or else, without running any code, from their
dist-info metadata or the version constant in their source. A package whose
version neither states is named in a warning.

The component arrays given are what the other passes reported. A record of the
same version is left to the merge. Where one installation has two patch levels,
the version file replaces a signature checker's record and gives way to a
package record. Another installation's record is left alone.

Files are opened only inside the root filesystem, never through a link, with
bounded reads (firmware_files.py). Wheels have entry and size limits.
"""
import json
import os
import re
import struct
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import firmware_files  # noqa: E402

MARKER = re.compile(r".*(?:_extract/|\.extracted/)")
VENDOR_LISTS = ("vendor.txt", "vendored.txt")
VERSION_FILES = ("__init__.py", "__version__.py", "__about__.py", "_version.py",
                 "version.py", "package_data.py")
REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.+!_-]*)")
CONSTANT = re.compile(r"^(?:__version__|VERSION)\s*=\s*[ub]?['\"]([0-9][A-Za-z0-9.+!_-]*)['\"]", re.M)
# Import names whose distribution is published under another name.
DISTRIBUTIONS = {"yaml": "pyyaml"}
RUNTIME_NAMES = {
    "python": {"python"}, "node": {"node", "node.js"}, "perl": {"perl"},
    "php": {"php"}, "openjdk": {"openjdk", "jre", "jdk"},
}

MAX_LIST_BYTES = 1024 * 1024
MAX_WHEEL_BYTES = 64 * 1024 * 1024
MAX_WHEEL_ENTRIES = 10000
MAX_DIRECTORY_BYTES = 2 * 1024 * 1024
MAX_WHEEL_READ = 8 * 1024 * 1024
MAX_ALL_WHEELS_READ = 64 * 1024 * 1024
MAX_VENDOR_FILES = 5000


def warn(message):
    print(f"[embedded] WARN: {message}", file=sys.stderr)


def inside(path):
    return MARKER.sub("", path, count=1)


def read_text(root, path, limit=MAX_LIST_BYTES):
    return firmware_files.read_bytes(root, path, limit).decode("latin-1")


def cpe23(vendor, product, version, update="*"):
    return f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"


def component(name, version, cpe, where, identified_by):
    comp = {
        "bom-ref": f"{identified_by}:{name}@{version}",
        "type": "application" if identified_by == "version-file" else "library",
        "name": name,
        "version": version,
        "properties": [{"name": "bomlens:identifiedBy", "value": identified_by}],
        "evidence": {"occurrences": [{"location": where}]},
    }
    if cpe:
        comp["cpe"] = cpe
    return comp


def under(prefix, pattern):
    """A regular expression for paths of one installation."""
    return re.compile("^" + (re.escape(prefix + "/") if prefix else "") + pattern)


def runtime(kind, version, cpe, where, install):
    return {"kind": kind, "component": component(kind, version, cpe, where, "version-file"),
            "install": [install]}


def walk(root):
    """(path relative to the root, path on disk, name) of files and directories."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames) + list(dirnames):
            path = os.path.join(dirpath, name)
            if not os.path.islink(path):
                yield os.path.relpath(path, root), path, name


def java_release(root, rel, path, name):
    if name != "release" or not firmware_files.is_file(root, path):
        return None
    home = os.path.dirname(path)
    if not any(firmware_files.is_dir(root, os.path.join(home, d)) for d in ("lib", "bin")):
        return None
    text = read_text(root, path)
    m = re.search(r'^JAVA_VERSION="([0-9][0-9._]*)"', text, re.M)
    if not m:
        return None
    build = re.search(r'^JAVA_RUNTIME_VERSION="([^"]+)"', text, re.M)
    base, _, update = m.group(1).partition("_")
    return runtime("openjdk", build.group(1) if build else m.group(1),
                   cpe23("oracle", "openjdk", base, f"update{update}" if update else "*"),
                   inside(rel), under(os.path.dirname(inside(rel)), ""))


def python_release(root, rel, path, name):
    m = re.fullmatch(r"python(\d+)\.(\d+)", name)
    if not m or not firmware_files.is_file(root, os.path.join(path, "os.py")):
        return None
    series = f"{m.group(1)}.{m.group(2)}"
    prefix = os.path.dirname(os.path.dirname(path))  # <prefix>/lib/pythonX.Y
    header = os.path.join(prefix, "include", name, "patchlevel.h")
    hit = re.search(r'define\s+PY_VERSION\s+"(\d+\.\d+\.\d+)', read_text(root, header))
    where = header
    if not hit:
        build = re.compile(rf"(?<![0-9.])({re.escape(series)}\.\d+) \((?:default|tags/|heads/|main)")
        candidates = [os.path.join(prefix, "bin", name)]
        for lib in ("lib", "lib64"):
            for suffix in (".so.1.0", ".so", "m.so.1.0"):
                candidates.append(os.path.join(prefix, lib, f"lib{name}{suffix}"))
        for candidate in candidates:
            hit = build.search(read_text(root, candidate, firmware_files.MAX_BYTES))
            if hit:
                where = candidate
                break
    if not hit or not hit.group(1).startswith(series + "."):
        return None
    version = hit.group(1)
    home = inside(os.path.relpath(prefix, root))
    home = "" if home == "." else home
    return runtime("python", version, cpe23("python", "python", version),
                   inside(os.path.relpath(where, root)),
                   under(home, rf"(?:bin/python{re.escape(series)}|lib(?:64)?/(?:lib)?python{re.escape(series)})"))


def node_release(root, rel, path, name):
    where = inside(rel)
    if name != "node_version.h" or not ("/" + where).endswith("/include/node/node_version.h"):
        return None
    text = read_text(root, path)
    parts = [re.search(rf"#define\s+NODE_{k}_VERSION\s+(\d+)", text) for k in ("MAJOR", "MINOR", "PATCH")]
    if not all(parts):
        return None
    version = ".".join(p.group(1) for p in parts)
    home = where[:-len("include/node/node_version.h")].rstrip("/")
    return runtime("node", version, cpe23("nodejs", "node.js", version), where,
                   under(home, r"(?:bin/node(?:js)?$|include/node/)"))


def perl_release(root, rel, path, name):
    where = inside(rel)
    m = re.match(r"^(?:(.*)/)?lib(?:64)?/(?:[^/]+/)?perl5?/(?:[^/]+/)?5\.\d+\.\d+$", where)
    if not m or not re.fullmatch(r"5\.\d+\.\d+", name) \
       or not firmware_files.is_file(root, os.path.join(path, "strict.pm")):
        return None
    return runtime("perl", name, cpe23("perl", "perl", name), where,
                   under(m.group(1) or "", r"(?:bin/perl[0-9.]*$|lib(?:64)?/(?:[^/]+/)?perl)"))


def php_release(root, rel, path, name):
    if name != "php_version.h":
        return None
    hit = re.search(r'define\s+PHP_VERSION\s+"(\d+\.\d+\.\d+)"', read_text(root, path))
    if not hit:
        return None
    where = inside(rel)
    m = re.match(r"^(?:(.*)/)?include/", where)
    return runtime("php", hit.group(1), cpe23("php", "php", hit.group(1)), where,
                   under((m.group(1) or "") if m else "",
                         r"(?:s?bin/php|lib(?:64)?/.*(?:libphp|mod_php)|include/php)"))


def dist_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def add_package(found, name, version, where):
    key = (dist_name(name), version)
    if key in found:
        found[key]["evidence"]["occurrences"].append({"location": where})
        return
    comp = component(key[0], version, None, where, "python-vendor-list")
    comp["purl"] = f"pkg:pypi/{key[0]}@{version.replace('+', '%2B')}"
    found[key] = comp


def read_vendor_dir(where, members, read, found):
    """One `_vendor` directory: its list, or else what each package states.

    `members` are paths inside the directory; `read` returns a member's text.
    """
    listed = False
    for name in VENDOR_LISTS:
        if name in members:
            for line in read(name).splitlines():
                m = REQUIREMENT.match(line)
                if m:
                    listed = True
                    add_package(found, m.group(1), m.group(2), f"{where}/{name}")
    if listed:
        return
    described, packages = set(), {}
    for member in sorted(members):
        parts = member.split("/")
        if parts[0].endswith((".dist-info", ".egg-info")):
            if len(parts) == 2 and parts[1] in ("METADATA", "PKG-INFO"):
                text = read(member)
                name = re.search(r"^Name:\s*([A-Za-z0-9._-]+)", text, re.M)
                version = re.search(r"^Version:\s*([0-9][A-Za-z0-9.+!_-]*)", text, re.M)
                if name and version:
                    add_package(found, name.group(1), version.group(1), f"{where}/{member}")
                    described.add(dist_name(name.group(1)))
            continue
        if len(parts) == 1:
            stem, ext = os.path.splitext(parts[0])
            if ext == ".py" and stem.isidentifier() and stem != "__init__":
                packages.setdefault(stem, []).append(member)
        elif parts[0].isidentifier() and parts[0] != "__pycache__" and member.endswith(".py"):
            packages.setdefault(parts[0], [])
            if len(parts) == 2 and parts[1] in VERSION_FILES:
                packages[parts[0]].append(member)
    unknown = []
    for package, files in sorted(packages.items()):
        name = DISTRIBUTIONS.get(package, package)
        if dist_name(name) in described:
            continue
        files.sort(key=lambda f: VERSION_FILES.index(os.path.basename(f))
                   if os.path.basename(f) in VERSION_FILES else 0)
        for member in files:
            m = CONSTANT.search(read(member))
            if m:
                add_package(found, name, m.group(1), f"{where}/{member}")
                break
        else:
            unknown.append(package)
    if unknown:
        warn(f"{where}: no version could be read for vendored {', '.join(unknown)}; "
             "they are not listed.")


def installed_vendor(root, rel, path, found):
    members = {}
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames.sort()
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            if len(members) < MAX_VENDOR_FILES and firmware_files.is_file(root, full):
                members[os.path.relpath(full, path)] = full
    if len(members) >= MAX_VENDOR_FILES:
        warn(f"{inside(rel)}: more than {MAX_VENDOR_FILES} files; the rest are not read.")
    read_vendor_dir(inside(rel), members, lambda m: read_text(root, members[m]), found)


class OverLimit(Exception):
    pass


def directory_size(handle, size):
    """Check the end record before zipfile loads the central directory.

    Returns the directory's size, read the way zipfile reads it.
    """
    handle.seek(max(0, size - (65535 + 22)))
    tail = handle.read()
    if tail[-22:-18] == b"PK\x05\x06" and tail[-2:] == b"\0\0":
        at = len(tail) - 22
    else:
        at = tail.rfind(b"PK\x05\x06")
    record = tail[at:at + 22] if at >= 0 else b""
    if len(record) < 22:
        raise zipfile.BadZipFile("no end record")
    if tail[max(0, at - 20):at][:4] == b"PK\x06\x07":
        raise OverLimit("it uses ZIP64 records")
    entries, length = struct.unpack("<HL", record[10:16])
    if entries > MAX_WHEEL_ENTRIES:
        raise OverLimit("it has too many entries")
    if length > MAX_DIRECTORY_BYTES:
        raise OverLimit("its directory is too large")
    handle.seek(0)
    return length


def wheel_vendor(root, rel, path, found, budget):
    """The `_vendor` directories inside one wheel. `budget` is shared by all."""
    handle = firmware_files.open_file(root, path)
    if handle is None:
        return
    where = inside(rel)
    used = [0]
    packages = {}

    def remaining():
        return min(MAX_WHEEL_READ - used[0], MAX_ALL_WHEELS_READ - budget[0])
    try:
        with handle:
            size = os.fstat(handle.fileno()).st_size
            if size > MAX_WHEEL_BYTES:
                raise OverLimit("the file is too large")
            if remaining() <= 0:
                raise OverLimit("the unpacked size limit is reached")
            length = directory_size(handle, size)
            if length > remaining():
                raise OverLimit("the unpacked size limit is reached")
            used[0] += length
            budget[0] += length
            with zipfile.ZipFile(handle) as wheel:
                infos = wheel.infolist()
                if len(infos) > MAX_WHEEL_ENTRIES:
                    raise OverLimit("it has too many entries")
                dirs = {}
                for info in infos:
                    m = re.match(r"^((?:.*?/)?_vendor)/(.+)$", info.filename)
                    if m and not info.filename.endswith("/"):
                        dirs.setdefault(m.group(1), {})[m.group(2)] = info

                def read(members, member):
                    info = members[member]
                    if info.file_size > MAX_LIST_BYTES:
                        return ""
                    if info.file_size > remaining():
                        raise OverLimit("the unpacked size limit is reached")
                    with wheel.open(info) as stream:
                        data = stream.read(min(MAX_LIST_BYTES, remaining()) + 1)
                    used[0] += len(data)
                    budget[0] += len(data)
                    if remaining() < 0:
                        raise OverLimit("the unpacked size limit is reached")
                    return data.decode("latin-1") if len(data) <= MAX_LIST_BYTES else ""

                for directory, members in sorted(dirs.items()):
                    read_vendor_dir(f"{where}!{directory}", members,
                                    lambda m, members=members: read(members, m), packages)
    except OverLimit as exc:
        warn(f"{where}: {exc}; the wheel is skipped.")
        return
    except Exception as exc:  # a damaged archive raises many types
        warn(f"{where}: cannot be read ({type(exc).__name__}); the wheel is skipped.")
        return
    for key, comp in packages.items():
        if key in found:
            found[key]["evidence"]["occurrences"] += comp["evidence"]["occurrences"]
        else:
            found[key] = comp


def signature_only(comp):
    return not comp.get("purl") and not any(
        str(p.get("name", "")).startswith("syft:") or p.get("name") == "bomlens:identifiedBy"
        for p in comp.get("properties") or [])


def locations(comp):
    out = [o.get("location", "") for o in (comp.get("evidence") or {}).get("occurrences") or []]
    out += [p.get("value", "") for p in comp.get("properties") or []
            if re.match(r"^syft:location:\d+:path$", str(p.get("name", "")))]
    return [loc.lstrip("/") for loc in out if loc]


def series(version):
    return ".".join(re.split(r"[._+-]", version)[:2])


def base_version(kind, version):
    return re.split(r"[+-]", version)[0] if kind == "openjdk" else version


def settle(runtimes, known_files):
    """Reconcile the version files with what the other passes reported."""
    out = list(runtimes)
    for path in known_files:
        try:
            with open(path, encoding="utf-8") as fh:
                comps = json.load(fh)
        except (OSError, ValueError):
            continue
        keep = []
        for c in comps:
            name = (c.get("name") or "").lower()
            version = c.get("version") or ""
            replaced = False
            for r in list(out):
                kind, comp = r["kind"], r["component"]
                if name not in RUNTIME_NAMES[kind] or not version \
                   or series(version) != series(comp["version"]):
                    continue
                where = locations(c)
                here = any(p.match(loc) for p in r["install"] for loc in where)
                if base_version(kind, version) == base_version(kind, comp["version"]):
                    if kind == "openjdk":
                        if here or not where:
                            out.remove(r)  # one JVM, its build spelled two ways
                    else:
                        comp["name"] = c["name"]  # so that the merge joins them
                elif here:
                    if signature_only(c):
                        replaced = True
                    else:
                        out.remove(r)
            if not replaced:
                keep.append(c)
        if len(keep) != len(comps):
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(keep, fh, ensure_ascii=False)
    joined = {}
    for r in out:
        comp = r["component"]
        first = joined.setdefault((comp["name"], comp["version"]), comp)
        if first is not comp:
            seen = first["evidence"]["occurrences"]
            seen += [o for o in comp["evidence"]["occurrences"] if o not in seen]
    return list(joined.values())


def main():
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    root, known = sys.argv[1], sys.argv[2:]
    runtimes, packages, budget = {}, {}, [0]
    readers = (java_release, python_release, node_release, perl_release, php_release)
    for rel, path, name in walk(root) if os.path.isdir(root) else ():
        for reader in readers:
            hit = reader(root, rel, path, name)
            if not hit:
                continue
            # One entry per installation; they join by version after settle().
            key = (hit["kind"], hit["component"]["version"], hit["install"][0].pattern)
            if key not in runtimes:
                runtimes[key] = hit
                continue
            seen = runtimes[key]["component"]["evidence"]["occurrences"]
            seen += [o for o in hit["component"]["evidence"]["occurrences"] if o not in seen]
        if name == "_vendor" and firmware_files.is_dir(root, path):
            installed_vendor(root, rel, path, packages)
        elif name.endswith(".whl") and firmware_files.is_file(root, path):
            wheel_vendor(root, rel, path, packages, budget)
    found = settle(runtimes.values(), known)
    print(json.dumps(found + [packages[k] for k in sorted(packages)], ensure_ascii=False))
    print(f"[embedded] {len(found)} runtime(s) read from version files, "
          f"{len(packages)} vendored Python package(s).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
