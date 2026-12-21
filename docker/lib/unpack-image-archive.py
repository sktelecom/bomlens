#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Write the filesystem of a saved container image into a directory.

Usage: unpack-image-archive.py <docker-archive|oci-archive|oci-dir> <path> <dest> <max-KiB>

An image saved with `docker save` (or in the OCI layout) is a tar of layer
tars. The layers are applied in order, as a container runtime does: a later
file replaces an earlier one, .wh.<name> removes <name>, and .wh..wh..opq
empties its directory. No Docker daemon is needed.

The archive is untrusted input. Every path is resolved inside <dest>, with a
symbolic link followed as the image itself would see it, so no entry is written
outside. Only directories, regular files, and symbolic and hard links are
written; ownership, set-id bits and device nodes are not. An image larger than
<max-KiB> is refused.

Prints the reason and exits 1 when the image cannot be read.
"""

import json
import os
import shutil
import stat
import sys
import tarfile

MAX_LINKS = 40
MAX_JSON = 16 << 20


class Refused(Exception):
    pass


class Source:
    """The files of an archive or an OCI directory, by name."""

    def __init__(self, kind, path):
        self.dir = path if kind == "oci-dir" else None
        self.tar = None if self.dir else tarfile.open(path)
        self.names = {} if self.dir else {self.norm(m.name): m for m in self.tar}

    @staticmethod
    def norm(name):
        return "/".join(p for p in name.split("/") if p not in ("", "."))

    def open(self, name):
        name = self.norm(name)
        if ".." in name.split("/"):
            raise Refused("the archive names a file outside itself")
        if self.dir:
            path = os.path.join(self.dir, name)
            if not os.path.isfile(path):
                raise Refused("%s is not in the image" % name)
            return open(path, "rb")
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
        return os.path.isfile(os.path.join(self.dir, name)) if self.dir else name in self.names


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

    def directory(self, parts, create):
        """The real path of a directory of the image, or None."""
        todo, done, hops = [p for p in parts if p not in ("", ".")], [], 0
        while todo:
            part = todo.pop(0)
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
                os.mkdir(cur, 0o755)
                done.append(part)
                continue
            if stat.S_ISLNK(mode):
                hops += 1
                if hops > MAX_LINKS:
                    return None
                target = os.readlink(cur)
                if target.startswith("/"):
                    done = []
                todo = [p for p in target.split("/") if p not in ("", ".")] + todo
                continue
            if not stat.S_ISDIR(mode):
                if not create:
                    return None
                os.unlink(cur)
                os.mkdir(cur, 0o755)
            done.append(part)
        return os.path.join(self.dest, *done)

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

    def hide(self, where, written):
        """Remove what lower layers put in a directory this layer replaces."""
        for name in os.listdir(where):
            path = os.path.join(where, name)
            if path not in written:
                self.remove(path)
            elif os.path.isdir(path) and not os.path.islink(path):
                self.hide(path, written)

    def apply(self, layer):
        written = set()  # an opaque marker hides lower layers, not this one
        for member in layer:
            parts = [p for p in member.name.split("/") if p not in ("", ".")]
            if not parts or ".." in parts:
                continue
            name = parts.pop()
            if name.startswith(".wh."):
                where = self.directory(parts, False)
                if where is None:
                    continue
                if name == ".wh..wh..opq":
                    self.hide(where, written)
                elif name[4:] not in ("", ".", ".."):
                    self.remove(os.path.join(where, name[4:]))
                continue
            if not (member.isdir() or member.isfile() or member.issym() or member.islnk()):
                continue
            where = self.directory(parts, True)
            if where is None:
                continue
            path = os.path.join(where, name)
            if member.isdir():
                if os.path.islink(path) or not os.path.isdir(path):
                    self.remove(path)
                    os.mkdir(path, 0o755)
            elif member.issym():
                self.remove(path)
                os.symlink(member.linkname, path)
            elif member.islnk():
                source = [p for p in member.linkname.split("/") if p not in ("", ".")]
                base = self.directory(source[:-1], False) if source and ".." not in source else None
                old = os.path.join(base, source[-1]) if base else ""
                if not old or old == path or not os.path.lexists(old) or os.path.isdir(old):
                    continue
                self.remove(path)
                os.link(old, path, follow_symlinks=False)
            else:
                self.left -= member.size
                if self.left < 0:
                    raise Refused("the image is over the size limit")
                self.remove(path)
                with layer.extractfile(member) as data, open(path, "xb") as out:
                    shutil.copyfileobj(data, out, 1 << 20)
                os.chmod(path, 0o755 if member.mode & 0o111 else 0o644)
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
        for name in layer_names(src, kind):
            with src.open(name) as fh, tarfile.open(fileobj=fh) as layer:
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
