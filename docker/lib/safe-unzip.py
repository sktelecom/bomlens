#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Extract a zip-format archive (jar, war, ear, zip, whl, aar, nupkg) into a directory.

Usage: safe-unzip.py <archive> <dest> <max-KiB>

The archive is untrusted input, and the scanner image has no unzip. Members
are written only below <dest>:
  - a member with an absolute path, a drive letter, a backslash separator or a
    ".." component is skipped;
  - symbolic links and anything that is not a directory or a regular file
    (device nodes, fifos) are skipped, so no link can point out of <dest>;
  - an encrypted member is skipped;
  - the sizes the archive declares are checked up front, and the bytes actually
    written are counted while copying, so a member that lies about its size
    cannot exceed <max-KiB> in total;
  - an archive may have UNPACK_MAX_ENTRIES members (1,000,000, as for images).

Skipped members are named on stderr. Exits 1 and prints the reason when the
archive is unreadable or over a limit; the caller removes <dest>.
"""

import os
import stat
import sys
import zipfile

MAX_ENTRIES = int(os.environ.get("UNPACK_MAX_ENTRIES") or 1000000)
CHUNK = 1 << 20


def refuse(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)


def safe_parts(name):
    """Path components of a member name, or None when it is not safe."""
    if not name or "\\" in name or "\0" in name or name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return parts


def main():
    if len(sys.argv) != 4:
        refuse("usage: safe-unzip.py <archive> <dest> <max-KiB>")
    archive, dest, max_kib = sys.argv[1], os.path.realpath(sys.argv[2]), int(sys.argv[3])
    limit = max_kib * 1024
    try:
        zf = zipfile.ZipFile(archive)
    except (zipfile.BadZipFile, OSError) as exc:
        refuse("not a readable zip archive: %s" % exc)
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            refuse("archive has %d entries (over the %d limit)" % (len(infos), MAX_ENTRIES))
        if sum(i.file_size for i in infos) > limit:
            refuse("archive unpacks to more than %d MiB" % (max_kib // 1024))
        total = 0
        for info in infos:
            mode = info.external_attr >> 16
            parts = safe_parts(info.filename)
            if parts is None:
                print("[unpack] skipped unsafe member name: %r" % info.filename, file=sys.stderr)
                continue
            fmt = stat.S_IFMT(mode)
            if fmt not in (0, stat.S_IFREG, stat.S_IFDIR):
                print("[unpack] skipped link or special member: %r" % info.filename, file=sys.stderr)
                continue
            if info.flag_bits & 0x1:
                print("[unpack] skipped encrypted member: %r" % info.filename, file=sys.stderr)
                continue
            target = os.path.join(dest, *parts)
            # Every directory above the file must be a real directory inside dest.
            parent = os.path.dirname(target)
            os.makedirs(parent, exist_ok=True)
            if os.path.commonpath([os.path.realpath(parent), dest]) != dest:
                print("[unpack] skipped member outside the target: %r" % info.filename, file=sys.stderr)
                continue
            if info.is_dir() or fmt == stat.S_IFDIR:
                os.makedirs(target, exist_ok=True)
                continue
            if os.path.lexists(target) and (os.path.islink(target) or os.path.isdir(target)):
                continue
            try:
                with zf.open(info) as src, open(target, "wb") as out:
                    while True:
                        buf = src.read(CHUNK)
                        if not buf:
                            break
                        total += len(buf)
                        if total > limit:
                            refuse("archive unpacks to more than %d MiB" % (max_kib // 1024))
                        out.write(buf)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError) as exc:
                refuse("a member could not be read: %s" % exc)


if __name__ == "__main__":
    main()
