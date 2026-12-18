#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Open files of an unpacked firmware tree without leaving it.

A path is used only when no part of it below the root is a symbolic link and it
ends at a regular file (or a directory, for is_dir). Reads are bounded by the
bytes actually returned, not by the size the file system reports.
"""
import os
import stat

MAX_BYTES = 64 * 1024 * 1024


def _lstat_inside(root, path):
    """lstat of `path`, or None when it is outside `root` or passes a link."""
    rel = os.path.relpath(path, root)
    if rel == os.pardir or rel.startswith(os.pardir + os.sep):
        return None
    current, info = root, None
    for part in rel.split(os.sep):
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except OSError:
            return None
        if stat.S_ISLNK(info.st_mode):
            return None
    return info


def is_file(root, path):
    info = _lstat_inside(root, path)
    return info is not None and stat.S_ISREG(info.st_mode)


def is_dir(root, path):
    info = _lstat_inside(root, path)
    return info is not None and stat.S_ISDIR(info.st_mode)


def open_file(root, path):
    """A binary file object for a regular file inside the tree, or None."""
    if not is_file(root, path):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        return None
    return os.fdopen(fd, "rb")


def read_bytes(root, path, limit=MAX_BYTES):
    """The file's bytes, or b"" when it cannot be read or is over the limit."""
    handle = open_file(root, path)
    if handle is None:
        return b""
    try:
        with handle:
            data = handle.read(limit + 1)
    except OSError:
        return b""
    return data if len(data) <= limit else b""
