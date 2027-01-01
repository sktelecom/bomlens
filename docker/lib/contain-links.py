#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Point the symbolic links of an unpacked tree back into that tree.

Usage: contain-links.py <tree> <key_base> <what> [<targets.jsonl>]

<tree> is a root filesystem as unpacked, and its own root: an absolute link
target is read from <tree>, as the device reads it from /, and is written back
as a relative target, so the link keeps working when the tree is moved and a
reader that resolves links inside the root (package_lists.resolve) follows it.
A leading /.. stays at the root, as it does at / on the device. A relative link
whose target leaves <tree> is removed. Then every link left is followed through
the links it passes, and one that still ends outside <tree> is removed too.

Writes to stdout, for each absolute link found, its path relative to
<key_base> and its original target, each ending in a NUL. With
<targets.jsonl>, appends one JSON line for each absolute link rewritten and
kept: {"path": <full path>, "written": <new target>, "target": <original>}, so
the file snapshot can report the target the device sees. Messages go to stderr,
naming the tree as <what>.
"""
import json
import os
import stat
import sys


def links_under(tree):
    """Every symbolic link under tree, without following any."""
    for dirpath, dirnames, filenames in os.walk(tree):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            try:
                if stat.S_ISLNK(os.lstat(path).st_mode):
                    yield path
            except OSError:
                continue


def inside(path, root):
    return path == root or path.startswith(root + b"/")


def change(path, new_target):
    """Replace (new_target set) or remove the link at path; True when done."""
    for attempt in (0, 1):
        try:
            os.unlink(path)
            if new_target is not None:
                os.symlink(new_target, path)
            return True
        except FileNotFoundError:
            if new_target is None:
                return True
            try:
                os.symlink(new_target, path)
                return True
            except OSError:
                return False
        except OSError:
            if attempt:
                return False
            # An unpacked filesystem can have read-only folders.
            parent = os.path.dirname(path)
            try:
                os.chmod(parent, stat.S_IMODE(os.stat(parent).st_mode) | stat.S_IWUSR | stat.S_IXUSR)
            except OSError:
                return False
    return False


def from_root(target):
    """An absolute target's parts under the root, .. stopping at the root."""
    parts = []
    for part in target.split(b"/"):
        if part in (b"", b"."):
            continue
        if part == b"..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return parts


def main():
    if len(sys.argv) not in (4, 5):
        sys.stderr.write(__doc__)
        return 2
    tree = os.path.normpath(os.fsencode(sys.argv[1]))
    key_base = os.path.normpath(os.fsencode(sys.argv[2]))
    what = sys.argv[3]
    record_path = sys.argv[4] if len(sys.argv) == 5 else ""
    if not os.path.isdir(tree) or os.path.islink(tree) or not inside(tree, key_base):
        return 0
    out = sys.stdout.buffer
    removed = failed = 0
    written = {}
    for link in list(links_under(tree)):
        try:
            target = os.readlink(link)
        except OSError:
            continue
        here = os.path.dirname(link)
        if target.startswith(b"/"):
            key = os.path.relpath(link, key_base)
            out.write(key + b"\0" + target + b"\0")
            dest = os.path.join(tree, *from_root(target))
            new = os.path.relpath(dest, here)
            # One that cannot be rewritten still leads out, and the pass below
            # removes it.
            if change(link, new):
                written[link] = (new, target)
            continue
        if not inside(os.path.normpath(os.path.join(here, target)), tree):
            if change(link, None):
                removed += 1
            else:
                failed += 1
    # A link in the middle of a path can turn it around: follow each one.
    real_tree = os.path.realpath(tree)
    for link in list(links_under(tree)):
        if inside(os.path.realpath(link), real_tree):
            continue
        written.pop(link, None)
        if change(link, None):
            removed += 1
        else:
            failed += 1
    if record_path and written:
        with open(record_path, "a", encoding="utf-8") as rec:
            for link, (new, target) in written.items():
                rec.write(json.dumps({"path": os.fsdecode(link), "written": os.fsdecode(new),
                                      "target": os.fsdecode(target)}) + "\n")
    if removed:
        sys.stderr.write(f"[firmware] removed {removed} symbolic link(s) that point outside {what}.\n")
    if failed:
        sys.stderr.write(f"[firmware] WARN: {failed} symbolic link(s) in {what} could not be pointed"
                         " inside it and may lead outside it.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
