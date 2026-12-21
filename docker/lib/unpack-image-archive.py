#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Write the filesystem of a saved container image into a directory.

Usage: unpack-image-archive.py <docker-archive|oci-archive|oci-dir> <path> <dest> <max-KiB>

An image saved with `docker save` (or in the OCI layout) is a tar of layer
tars. The layers are applied in order, as a container runtime does: a later
file replaces an earlier one, .wh.<name> removes <name>, and .wh..wh..opq
empties its directory. Both remove only what lower layers brought, wherever the
marker stands in its own layer. No Docker daemon is needed.

The archive is untrusted input. Every path is resolved inside <dest>, with a
symbolic link followed as the image itself would see it, so no entry is written
outside, and the files of an OCI directory are found inside that directory the
same way. Only directories, regular files, and symbolic and hard links are
written; ownership, permissions other than "executable" and device nodes are
not. The files of all layers together may take <max-KiB>, and an image may have
UNPACK_MAX_ENTRIES entries (1,000,000). Both limits, and the free space, are
checked before each entry is written.

Prints the reason and exits 1 when the image cannot be read.
"""

import json
import os
import shutil
import stat
import sys
import tarfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from package_lists import MAX_LINKS, open_regular, resolve  # noqa: E402

MAX_JSON = 16 << 20
MAX_HEADER = 1 << 20    # a long name or an extended header, which tarfile reads whole
MAX_PATH = 4096
MAX_LAYERS = 1000
MAX_ARCHIVE = 100000    # files of the saved archive: layers and their records
MAX_ENTRIES = int(os.environ.get("UNPACK_MAX_ENTRIES") or 1000000)
BLOCK = 4096            # what a file or directory takes at least
KEEP_FREE = 64 << 20    # left for the rest of the scan


class Refused(Exception):
    pass


class Member(tarfile.TarInfo):
    """A tar entry whose long name or extended header has a bounded size."""

    def _proc_member(self, archive):
        if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                         tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK) and self.size > MAX_HEADER:
            raise Refused("an entry of the archive has a header that is too large")
        return super()._proc_member(archive)


def members(archive):
    """The entries of a tar, one at a time and without keeping them."""
    while True:
        member = archive.next()
        if member is None:
            return
        archive.members = []
        if len(member.name) > MAX_PATH or len(member.linkname) > MAX_PATH:
            raise Refused("an entry of the archive has a path that is too long")
        yield member


class Source:
    """The files of an archive or an OCI directory, by name."""

    def __init__(self, kind, path):
        self.dir = os.path.realpath(path) if kind == "oci-dir" else None
        self.names = {}
        if self.dir:
            return
        if not os.path.isfile(path):
            raise Refused("the image archive is not a regular file")
        self.tar = tarfile.open(path, tarinfo=Member)
        for member in members(self.tar):
            if len(self.names) >= MAX_ARCHIVE:
                raise Refused("the archive has more than %d entries" % MAX_ARCHIVE)
            self.names[self.norm(member.name)] = member

    def inside(self, name):
        """The path of a regular file of an OCI directory, or None."""
        real = resolve(self.dir, name)
        path = os.path.join(self.dir, real) if real else ""
        return path if path and stat.S_ISREG(os.lstat(path).st_mode) else None

    @staticmethod
    def norm(name):
        return "/".join(p for p in name.split("/") if p not in ("", "."))

    def open(self, name):
        name = self.norm(name)
        if ".." in name.split("/"):
            raise Refused("the archive names a file outside itself")
        if self.dir:
            path = self.inside(name)
            if path is None:
                raise Refused("%s is not in the image" % name)
            return open_regular(path)
        # Older docker save output links a layer another image shares.
        member = self.names.get(name)
        for _ in range(MAX_LINKS):
            if member is None or not (member.issym() or member.islnk()):
                break
            target = member.linkname
            if member.issym():
                target = os.path.normpath(os.path.join(os.path.dirname(self.norm(member.name)), target))
            member = self.names.get(self.norm(target))
        if member is None or not member.isfile():
            raise Refused("%s is not in the archive" % name)
        return self.tar.extractfile(member)

    def json(self, name):
        with self.open(name) as fh:
            raw = fh.read(MAX_JSON + 1)
        if len(raw) > MAX_JSON:
            raise Refused("%s is too large" % name)
        return json.loads(raw)

    def has(self, name):
        return self.inside(name) is not None if self.dir else name in self.names


def blob(digest):
    algo, _, value = digest.partition(":")
    if not algo.isalnum() or not value.isalnum():
        raise Refused("a layer digest is not valid")
    return "blobs/%s/%s" % (algo, value)


def layer_names(src, kind):
    """The layer files of the one image the archive holds, lowest first."""
    if kind == "docker-archive" or (not src.has("index.json") and src.has("manifest.json")):
        images = src.json("manifest.json")
        if len(images) != 1:
            raise Refused("the archive holds %d images; save one image" % len(images))
        return images[0]["Layers"]
    index = src.json("index.json")
    for _ in range(4):
        if "layers" in index:
            return [blob(x["digest"]) for x in index["layers"]]
        # A build attestation is listed beside the image as platform "unknown".
        found = [m for m in index.get("manifests") or []
                 if (m.get("platform") or {}).get("os") != "unknown"]
        if len(found) != 1:
            raise Refused("the archive holds %d images; save one image for one platform" % len(found))
        index = src.json(blob(found[0]["digest"]))
    raise Refused("the image index is nested too deeply")


class Tree:
    def __init__(self, dest, limit):
        self.dest = os.path.realpath(dest)
        self.left = limit
        self.entries = MAX_ENTRIES

    def entry(self):
        """Count one entry against the limit."""
        self.entries -= 1
        if self.entries < 0:
            raise Refused("the image has more than %d entries" % MAX_ENTRIES)

    def reserve(self, size):
        """Take the space of a file or directory before it is written."""
        size = max(-(-size // BLOCK), 1) * BLOCK
        self.left -= size
        if self.left < 0:
            raise Refused("the image is over the size limit")
        if size + KEEP_FREE > shutil.disk_usage(self.dest).free:
            raise Refused("there is not enough free space for the files of the image")

    def mkdir(self, path):
        self.reserve(0)
        os.mkdir(path, 0o700)

    def directory(self, parts, create):
        """The real path of a directory of the image, or None."""
        todo, done, hops = [p for p in reversed(parts) if p not in ("", ".")], [], 0
        while todo:
            part = todo.pop()
            if part == "..":
                if done:
                    done.pop()
                continue
            cur = os.path.join(self.dest, *done, part)
            try:
                mode = os.lstat(cur).st_mode
            except OSError:
                if not create:
                    return None
                self.mkdir(cur)
                done.append(part)
                continue
            if stat.S_ISLNK(mode):
                hops += 1
                if hops > MAX_LINKS:
                    return None
                target = os.readlink(cur)
                if target.startswith("/"):
                    done = []
                todo.extend(p for p in reversed(target.split("/")) if p not in ("", "."))
                continue
            if not stat.S_ISDIR(mode):
                if not create:
                    return None
                os.unlink(cur)
                self.mkdir(cur)
            done.append(part)
        return os.path.join(self.dest, *done)

    @staticmethod
    def is_dir(path):
        """True for a directory itself; a link is not followed, wherever it leads."""
        try:
            return stat.S_ISDIR(os.lstat(path).st_mode)
        except OSError:
            return False

    @staticmethod
    def remove(path):
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            return
        if stat.S_ISDIR(mode):
            shutil.rmtree(path)
        else:
            os.unlink(path)

    def hide(self, path, written):
        """Remove what lower layers put at a path, and keep what this one wrote."""
        if path not in written:
            self.remove(path)
        elif self.is_dir(path):
            self.empty(path, written)

    def empty(self, where, written):
        for name in os.listdir(where):
            self.hide(os.path.join(where, name), written)

    def apply(self, layer):
        written = set()  # a whiteout hides lower layers, not this one
        for member in members(layer):
            self.entry()
            parts = [p for p in member.name.split("/") if p not in ("", ".")]
            if not parts or ".." in parts:
                continue
            name = parts.pop()
            if any(p.startswith(".wh.") for p in parts):
                continue  # AUFS's own records, not files of the image
            if name.startswith(".wh."):
                where = self.directory(parts, False)
                if where is None:
                    continue
                if name == ".wh..wh..opq":
                    self.empty(where, written)
                elif name[4:] not in ("", ".", ".."):
                    self.hide(os.path.join(where, name[4:]), written)
                continue
            if not (member.isdir() or member.isfile() or member.issym() or member.islnk()):
                continue
            where = self.directory(parts, True)
            if where is None:
                continue
            path = os.path.join(where, name)
            if member.isdir():
                if not self.is_dir(path):
                    self.remove(path)
                    self.mkdir(path)
            elif member.issym():
                self.remove(path)
                os.symlink(member.linkname, path)
            elif member.islnk():
                source = [p for p in member.linkname.split("/") if p not in ("", ".")]
                base = self.directory(source[:-1], False) if source and ".." not in source else None
                old = os.path.join(base, source[-1]) if base else ""
                if not old or old == path or not os.path.lexists(old) or self.is_dir(old):
                    continue
                self.remove(path)
                os.link(old, path, follow_symlinks=False)
            else:
                self.reserve(member.size)
                self.remove(path)
                with layer.extractfile(member) as data, open(path, "xb") as out:
                    shutil.copyfileobj(data, out, 1 << 20)
                os.chmod(path, 0o700 if member.mode & 0o111 else 0o600)
            while path != self.dest and path not in written:
                written.add(path)
                path = os.path.dirname(path)


def main(argv):
    if len(argv) != 5:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    kind, path, dest, limit = argv[1], argv[2], argv[3], int(argv[4])
    try:
        src = Source(kind, path)
        tree = Tree(dest, limit * 1024)
        layers = layer_names(src, kind)
        if len(layers) > MAX_LAYERS:
            raise Refused("the image has more than %d layers" % MAX_LAYERS)
        for name in layers:
            with src.open(name) as fh, tarfile.open(fileobj=fh, tarinfo=Member) as layer:
                tree.apply(layer)
    except Refused as exc:
        print("[unpack] %s." % exc, file=sys.stderr)
        return 1
    except (tarfile.TarError, OSError, RecursionError, EOFError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print("[unpack] the image archive could not be read (%s)." % exc.__class__.__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
