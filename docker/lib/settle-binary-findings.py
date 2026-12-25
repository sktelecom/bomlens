#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Settle the components cve-bin-tool's signature checkers identified in a firmware rootfs.

Usage: settle-binary-findings.py <bin.cdx.json> <record.json> <owners.tsv> <packages.cdx.json> <root> [<names.tsv>]

<bin.cdx.json>  cve-bin-tool's CycloneDX output; rewritten in place.
<record.json>   cve-bin-tool-checkers.py's record: each finding with the file it
                was read from, as a path inside <root>.
<owners.tsv>    "<path>TAB<package>TAB<name>TAB<version>" for each file an
                installed package owns (package-owned.sh owner_names); empty or
                missing when there is no package database or FW_DROP_OWNED=false.
<packages.cdx.json>  syft's components of the same rootfs.
<names.tsv>     the same list, made also with FW_DROP_OWNED=false, used only to
                tell a file of gcc or binutils (the compiler rule) when
                <owners.tsv> is empty.

Each finding is decided file by file. A file it was read from is accounted
for when one of these applies to it:

  doc       the file is documentation (usr/share/doc, usr/share/info,
            usr/share/man, or an archive there): a version quoted in a manual
            is not a program.
  crate     the version occurs in the file only inside a Rust crate's source
            path (.../cargo/registry/<crate>-<version>/ or
            .../.cargo/registry/src/<index>/<crate>-<version>/): that is the
            version of a Rust crate of the same name, not of the C library.
  jpeg      the finding is libjpeg 6b and the file says "libjpeg-turbo
            version": libjpeg-turbo carries "6b" as the version of the API it
            implements.
  go        the finding is the go toolchain and syft lists the file as stdlib
            of the same Go release.
  kernel    the finding is binutils and the file is a kernel image whose own
            banner names that version of the linker that built it ("GNU ld
            (...) 2.44", as identify-kernel-version.py reads it, the version
            compared as a whole). For a member of an archive cve-bin-tool
            unpacked (a compressed kernel image), the record gives the linker
            versions the member's banner names.
  compiler  the finding is binutils, and the file was read only through the
            linker a kernel names in its banner ("GNU ld (GNU Binutils for
            Debian) 2.44)", also in a piece of a kernel image whose banner has
            no build number), with no other text of the checker in the file
            (compiler_marks.py): a linker adds no code of its own.
  package   an installed package owns the file, its name is the same project
            (the package's name, its source package, its apk origin, or its
            purl's upstream qualifier), and its version agrees with the
            finding's: with the epoch and the distribution revision removed,
            the finding's components are the package's or a leading part of
            them (5.23 for 5.23.2 agrees; 1.2.3 for 1.2.13, or 1.2.3 for 1.2,
            does not), and two pN suffixes that differ do not agree. For a deb package the
            +suffix of a repacked upstream (+dfsg, +ds, +20250216) is removed
            too, and for a +really version the release after it is used. The package is already
            listed, with the distribution's own version.
            This rule applies only where the installed packages are matched
            against their distribution's own vulnerability data: the rootfs's
            os-release (ID and VERSION_ID) and the purls of the installed
            packages name the same release, one enrich-os-context.py lists in
            KNOWN_RELEASES within its security support, and the owning package's
            purl is of that release. Elsewhere (OpenWrt, an opkg database, a
            distribution with no advisory data, a release whose data is no
            longer updated, or one that cannot be determined) no file is accounted for by a
            package; bomlens:insidePackage is still set.

A finding is left out when every file it was read from is accounted for. A
finding kept lists, as its evidence, only the files that are not, as paths
inside the firmware; when packages of another project own them, it is a copy
built into those packages, and bomlens:insidePackage names them.

A gcc finding whose files left are all read only through gcc's mark "GCC:
(GNU) 4.4.6" (the .comment section of an object it compiled, with no other
text of the checker in the file) is kept, with bomlens:evidenceGrade =
compiler-mark: the mark names the compiler that built the file, which matters
for a CVE in the code gcc generates and for a gcc runtime linked in
statically, but does not show that gcc itself is shipped. When some of its
files are not such a mark, the property is not set.

The compiler rule and the gcc mark do not apply to a file of that project: by
its name or directory (libgcc_s, libstdc++, usr/lib/gcc/..., libbfd, ld,
objdump) or when a package of that project owns it (<owners.tsv>, else
<names.tsv>; an unpacked file as its archive, or as the installed file with
the same bytes). For a member of an archive cve-bin-tool unpacked, the record
says whether the member was read only through the mark. Both apply only when
the record says cve-bin-tool's gcc and binutils checkers are the ones
compiler_marks.py copies.
cve-bin-tool's own location field is a path on the machine running it and is
not kept.

A file unblob unpacked from an archive (<archive>_extract/...) is given as the
archive, when the archive is a file of the rootfs and no package owns the path
as it stands; a directory that happens to carry that name is an ordinary path.
crate, jpeg and compiler read up to READ_LIMIT; a longer file stays. A file
unpacked from an archive no package owns (an initramfs written at install
time) counts, for the package rule, as the installed file whose bytes it
equals, when a package owns that file.

A file that cannot be read (a member of an archive cve-bin-tool unpacked) is
accounted for only by its archive's owner, a documentation path, or what the
record says of the member (kernel, compiler).

The record is checked as a whole first. If it is not what
cve-bin-tool-checkers.py writes, or anything else fails, <bin.cdx.json> is left
as it was and the script exits 1.
"""
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from package_lists import open_regular, resolve  # noqa: E402
import compiler_marks  # noqa: E402

DOC_PREFIXES = ("usr/share/doc/", "usr/share/info/", "usr/share/man/")
READ_LIMIT = compiler_marks.READ_LIMIT

# cve-bin-tool's product name -> the name distributions give the project, where
# the two are not forms of each other. Keys are in the form norm() and bare()
# give. Only pairs seen in scanned images, and cve-bin-tool products that are
# one project under two names (acpid and acpid2, grub and grub2).
ALIAS = {
    "berkeleydb": "db",
    "kerberos5": "krb",
    "networksecurityservices": "nss",
    "pointtopointprotocol": "ppp",
    "procpsng": "procps",
    "qt": "qt6base",
    "zstandard": "zstd",
    "dropbearssh": "dropbear",
    "dhcp": "iscdhcp",
    "internationalcomponentsforunicode": "icu",
    "linuxkernel": "linux",
    "acpid2": "acpid",
    "grub2": "grub",
}

# cve-bin-tool products that are different projects although one name is the
# other with "lib" before it or a number after it: (shorter, longer). A package
# whose name begins with the longer is not the shorter's, and the longer's
# package must begin with its own name.
KEEP_APART = (
    ("pcre", "pcre2"),
    ("libssh", "libssh2"),
    ("git", "libgit2"),
    ("memcached", "libmemcached"),
    ("rsync", "librsync"),
)


def norm(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def bare(n):
    return n[3:] if n.startswith("lib") and len(n) > 3 else n


def starts(n, product):
    p = norm(product)
    return n.startswith(p) or n.startswith("lib" + p)


def same_project(product, name):
    """Whether a package called name is the project cve-bin-tool calls product.

    Compared without case, punctuation or a leading "lib"; the package name may
    add a number (a library's soname or series: libgcrypt20, lua5.1, db5.3,
    krb5, glib2.0). The version test tells one series from another."""
    n = norm(name)
    b, p = bare(n), bare(norm(product))
    if not any(b == w or (b.startswith(w) and b[len(w):].isdigit()) for w in {p, ALIAS.get(p, p)}):
        return False
    for short, long in KEEP_APART:
        if norm(product) == norm(short) and starts(n, long):
            return False
        if norm(product) == norm(long) and not starts(n, long):
            return False
    return True


def upstream(version):
    """A package version without its epoch and its distribution revision."""
    v = re.sub(r"^[0-9]+:", "", version or "")
    return v.rsplit("-", 1)[0] if "-" in v else v


def split_pn(version):
    """(the version without a trailing pN, the pN or None): 10.0p2 -> (10.0, p2).
    Alpine writes it as _pN (9.9_p2), ISC as -PN (4.4.3-P1)."""
    m = re.fullmatch(r"(.*?)[-_]?(p[0-9]+)?", version.lower())
    return m.group(1), m.group(2)


# OpenSSH portable 10.0p1 states itself as 10.0p2: version.h at the tag
# V_10_0_P1 of openssh-portable defines SSH_PORTABLE "p2", and the release notes
# list the one release as "OpenSSH 10.0/10.0p2 (2025-04-09)"
# (https://www.openssh.com/releasenotes.html). (product, found, packaged).
SAME_RELEASE = {("openssh", "10.0p2", "10.0p1")}


def deb_upstream(version):
    """A deb package's upstream release: the part after +really when there is
    one (the packager's mark for a release older than the version says), and
    without the +suffix a packager adds to a repacked upstream (+dfsg, +dfsg2,
    +ds, +20250216, +openresty...)."""
    if "+really" in version:
        version = version.split("+really", 1)[1]
    return version.split("+", 1)[0]


def agrees(product, found, packaged, deb=False):
    """Whether the finding's version and the package's are the same release.

    The finding's components must be the package's, or a leading part of them
    (5.23 for 5.23.2, 257 for 257.13); a package version that says less than
    the finding does not agree. Two pN suffixes that differ do not agree."""
    if not found or not packaged:
        return False
    # Oracle states Berkeley DB 5.3.28 as 11.2.5.3.28; only that full form.
    if bare(norm(product)) == "berkeleydb":
        m = re.fullmatch(r"11\.2\.([0-9]+\.[0-9]+\.[0-9]+)", found)
        if m:
            found = m.group(1)
    packaged = upstream(packaged)
    if deb:
        packaged = deb_upstream(packaged)
    (fbase, fpn), (pbase, ppn) = split_pn(found), split_pn(packaged)
    if fpn and ppn and fpn != ppn and (bare(norm(product)), fbase + fpn, pbase + ppn) not in SAME_RELEASE:
        return False
    a, b = fbase.split("."), pbase.split(".")
    if "" in a or "" in b:
        return False
    return len(a) <= len(b) and b[:len(a)] == a


class Tree:
    """Paths of the firmware root."""

    def __init__(self, root, owned=()):
        self.root, self.owned = root, owned

    def full(self, path):
        return os.path.join(self.root, path.lstrip("/"))

    def archive_of(self, path):
        """The firmware path of a file: the archive for something unblob unpacked.

        A path a package owns as it stands is that path."""
        p = path.lstrip("/")
        if p in self.owned:
            return p
        at = 0
        while True:
            i = p.find("_extract/", at)
            if i < 0:
                return p
            if regular_size(self.full(p[:i])) is not None:
                return p[:i]
            at = i + 1


def read(path, limit=None):
    """(the file's first bytes, whether that is all of it), or (None, False)
    when it cannot be read as a regular file."""
    limit = READ_LIMIT if limit is None else limit
    try:
        with open_regular(path) as fh:
            data = fh.read(limit + 1)
    except OSError:
        return None, False
    return data[:limit], len(data) <= limit


PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")


def os_context():
    """enrich-os-context.py, for the distributions it can match and how it reads a purl."""
    spec = importlib.util.spec_from_file_location("enrich_os_context", os.path.join(HERE, "enrich-os-context.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def os_release(root):
    """(ID, VERSION_ID) the rootfs's os-release states, ID lowercased; None for either it lacks."""
    for rel in ("etc/os-release", "usr/lib/os-release"):
        real = resolve(root, rel)
        if not real:
            continue
        data, _ = read(os.path.join(root, real), 64 * 1024)
        if data is None:
            continue
        fields = {}
        for line in data.decode("utf-8", "replace").splitlines():
            k, sep, v = line.partition("=")
            if sep and k in ("ID", "VERSION_ID"):
                fields[k] = v.strip().strip("\"'") or None
        return (fields.get("ID") or "").lower() or None, fields.get("VERSION_ID")
    return None, None


def release_of(ctx, purl):
    """(distribution, release) a package's purl names, in KNOWN_RELEASES' form, or None."""
    key = ctx._classify(purl)
    return (key[0], ctx.release_key(key[0], key[1])) if key else None


def matched_distribution(root, purls, ctx):
    """The (distribution, release) the installed packages are matched against, or (None, why).

    Both sides must name the same release: os-release (which the firmware
    writes itself, ID and VERSION_ID) and the packages' purls, read as
    enrich-os-context.py reads them for the vulnerability scanner. The release
    must be one it lists in KNOWN_RELEASES, within its security support."""
    names = {**ctx.NS_TO_OS, **ctx.APK_TO_OS, **ctx.DEB_TO_OS}
    rid, rver = os_release(root)
    voted = {r for r in (release_of(ctx, p) for p in purls) if r}
    if not voted:
        return None, "no installed package names a distribution with vulnerability data"
    if rid is None or rver is None:
        return None, "the rootfs does not state its distribution and release"
    stated = (names.get(rid), ctx.release_key(names.get(rid), rver))
    if voted != {stated}:
        return None, (f"os-release says {rid} {rver} and the packages say "
                      + ", ".join(sorted(f"{d} {r}" for d, r in voted)))
    if not ctx.release_is_matched(*stated):
        return None, f"{stated[0]} {stated[1]} is not a release whose vulnerability data is still updated"
    return stated, None


def kernel_linkers():
    """identify-kernel-version.py's banner_linkers: (path) -> the linker versions a kernel banner names."""
    spec = importlib.util.spec_from_file_location("identify_kernel_version",
                                                  os.path.join(HERE, "identify-kernel-version.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.banner_linkers


def regular_size(path):
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st.st_size if stat.S_ISREG(st.st_mode) else None


def digest(path):
    h = hashlib.sha256()
    try:
        with open_regular(path) as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
    except OSError:
        return None
    return h.hexdigest()


class InstalledCopies:
    """The owned files of the rootfs, found by content.

    A file unpacked from an archive no package owns (an initramfs written at
    install time) is the installed copy when its bytes equal a file a package
    owns. Sizes are compared first. The owned files of one size are hashed once,
    the first time a member of that size is looked up, and each member's result
    is kept by its path; nothing but digests and paths is held. Every owned path
    is resolved inside the root, so a link is followed as the device would
    follow it and never out of the root.
    """

    def __init__(self, root, owners):
        self.root, self.owners = root, owners
        self.by_size = None
        self.by_digest = {}
        self.members = {}
        self.hashed = 0
        self.seconds = 0.0

    def _index(self):
        self.by_size = {}
        for path in self.owners:
            real = resolve(self.root, path)
            if not real:
                continue
            size = regular_size(os.path.join(self.root, real))
            if size:
                self.by_size.setdefault(size, set()).add(real)

    def _bucket(self, size):
        if size not in self.by_digest:
            table = {}
            for real in self.by_size.pop(size, ()):
                d = digest(os.path.join(self.root, real))
                self.hashed += 1
                if d is not None:
                    for pkg, entry in (self.owners.get(real) or {}).items():
                        mine = table.setdefault(d, {}).setdefault(pkg, (entry[0], set()))
                        mine[1].update(entry[1])
            self.by_digest[size] = table
        return self.by_digest[size]

    def owners_of(self, path):
        """The owners ({package: (version, names)}) of the owned file whose bytes path's equal, or None."""
        if path in self.members:
            return self.members[path]
        start = time.monotonic()
        try:
            if self.by_size is None:
                self._index()
            full = os.path.join(self.root, path.lstrip("/"))
            size = regular_size(full)
            out = None
            if size and (size in self.by_size or size in self.by_digest):
                mine = digest(full)
                if mine is not None:
                    out = self._bucket(size).get(mine) or None
            self.members[path] = out
            return out
        finally:
            self.seconds += time.monotonic() - start


def crate_only(data, version):
    """True when the version occurs in data, and only inside a cargo registry path."""
    v = version.encode("ascii", "replace")
    if v not in data:
        return False
    crate = re.compile(rb"cargo/registry/(?:src/[^/\s]+/)?[^/\s]*-" + re.escape(v) + rb"/")
    seen = False
    for m in PRINTABLE.finditer(data):
        run = m.group(0)
        if v not in run:
            continue
        seen = True
        if v in crate.sub(b"", run):
            return False
    return seen


def valid_record(record):
    """Whether the record is what cve-bin-tool-checkers.py writes for a run that finished."""
    def text(v):
        return isinstance(v, str)
    return (isinstance(record, dict)
            and isinstance(record.get("findings"), list)
            and all(isinstance(f, dict) and text(f.get("product")) and text(f.get("version"))
                    and text(f.get("file")) and (f.get("member") is None or text(f.get("member")))
                    and (f.get("kernel_linkers") is None
                         or (isinstance(f["kernel_linkers"], list) and all(map(text, f["kernel_linkers"]))))
                    and (f.get("compiler_mark_only") is None or isinstance(f["compiler_mark_only"], bool))
                    for f in record["findings"])
            and (record.get("compiler_patterns_match") is None or isinstance(record["compiler_patterns_match"], bool))
            and isinstance(record.get("skipped"), list)
            and record.get("last_file") is None
            and record.get("parser_called") is None)


class Rules:
    """The content rules, each (finding, file) -> bool. Order is the order they are tried."""

    def __init__(self, tree, stdlib, kernel_members=(), compiler_members=(), owned_by=None):
        self.tree, self.stdlib, self.is_kernel = tree, stdlib, None
        self.kernel_members = set(kernel_members)
        # None: the compiler rule is off (the checkers are not the ones compiler_marks.py copies).
        self.compiler_members = None if compiler_members is None else set(compiler_members)
        self.owned_by = owned_by or (lambda path, member: {})
        self.marks = {}

    def doc(self, name, version, path, member, data):
        return self.tree.archive_of(path).startswith(DOC_PREFIXES)

    # crate and jpeg need the whole file: one longer than READ_LIMIT stays.
    def crate(self, name, version, path, member, data):
        whole, complete = data()
        return whole is not None and complete and crate_only(whole, version)

    def jpeg(self, name, version, path, member, data):
        if name != "libjpeg" or version != "6b":
            return False
        whole, complete = data()
        return whole is not None and complete and b"libjpeg-turbo version" in whole

    def go(self, name, version, path, member, data):
        return name == "go" and path.lstrip("/") in self.stdlib.get(version, set())

    def kernel(self, name, version, path, member, data):
        if name != "binutils":
            return False
        if member:
            return (name, version, path, member) in self.kernel_members
        if self.is_kernel is None:
            self.is_kernel = kernel_linkers()
        return version in self.is_kernel(self.tree.full(path))

    def compiler(self, name, version, path, member, data):
        return name == "binutils" and self.mark_only(name, version, path, member, data)

    def gcc_mark(self, name, version, path, member, data):
        """Not a rule: a gcc file read only through gcc's mark, kept and marked."""
        return name == "gcc" and self.mark_only(name, version, path, member, data)

    def mark_only(self, name, version, path, member, data):
        if name not in compiler_marks.PRODUCTS or self.compiler_members is None:
            return False
        if compiler_marks.part_of(name, path) or (member and compiler_marks.part_of(
                name, compiler_marks.member_name(member))):
            return False
        if member:
            if (name, version, path, member) not in self.compiler_members:
                return False
        else:
            # Each file is read once for all its gcc and binutils findings.
            if path not in self.marks:
                whole, complete = data()
                self.marks[path] = compiler_marks.marks(whole if complete else None)
            if version not in self.marks[path][name]:
                return False
        # Who owns the file is looked up last: it can hash files of the rootfs.
        return not any(same_project(name, n) for _, names in self.owned_by(path, member).values() for n in names)


CONTENT_RULES = (
    "doc",
    "crate",
    "jpeg",
    "go",
    "kernel",
    "compiler",
)
MESSAGES = {"doc": "read from documentation", "crate": "a Rust crate's version",
            "kernel": "the linker named in a kernel image's banner",
            "compiler": "the linker named in a kernel banner, outside a kernel image",
            "gcc-mark": "gcc finding(s) whose only evidence is the compiler mark",
            "jpeg": "libjpeg-turbo's API version", "go": "the Go release syft lists as stdlib"}


def main(argv):
    if len(argv) not in (6, 7):
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    bin_path, record_path, owners_path, pkg_path, root = argv[1:6]
    names_path = argv[6] if len(argv) == 7 else None
    with open(bin_path, encoding="utf-8") as fh:
        bom = json.load(fh)
    with open(record_path, encoding="utf-8") as fh:
        record = json.load(fh)
    if not valid_record(record):
        print("[firmware] WARN: the record of the files binary findings were read from is not complete",
              file=sys.stderr)
        return 1
    def owner_table(path):
        table = {}
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) == 4:
                        entry = table.setdefault(parts[0], {}).setdefault(parts[1], (parts[3], set()))
                        entry[1].add(parts[2])
        return table
    owners = owner_table(owners_path)
    stdlib, purl_of = {}, {}
    try:
        with open(pkg_path, encoding="utf-8") as fh:
            for c in json.load(fh).get("components") or []:
                if isinstance(c, dict) and isinstance(c.get("purl"), str):
                    purl_of[(c.get("name"), str(c.get("version") or ""))] = c["purl"]
                if isinstance(c, dict) and c.get("name") == "stdlib" and str(c.get("version", "")).startswith("go"):
                    locs = {p.get("value", "").lstrip("/") for p in c.get("properties") or []
                            if isinstance(p, dict) and re.match(r"syft:location:\d+:path$", p.get("name") or "")}
                    stdlib.setdefault(c["version"][2:], set()).update(locs)
    except (OSError, ValueError, AttributeError):
        pass

    files = {}
    for f in record["findings"]:
        files.setdefault((f["product"], f["version"]), set()).add((f["file"], f.get("member")))
    # Members the record says are kernel images whose banner names this version of the linker.
    kernel_members = {(f["product"], f["version"], f["file"], f["member"]) for f in record["findings"]
                      if f.get("member") and f["version"] in (f.get("kernel_linkers") or ())}

    # Members the record says were read only through a compiler's or linker's mark.
    compiler_members = {(f["product"], f["version"], f["file"], f["member"]) for f in record["findings"]
                        if f.get("member") and f.get("compiler_mark_only") is True}
    if record.get("compiler_patterns_match") is not True:
        compiler_members = None
        if record.get("compiler_patterns_match") is False:
            print("[firmware] WARN: cve-bin-tool's gcc or binutils checker is not the one this scan was checked "
                  "against; no binutils finding is left out for a linker's mark, and no gcc finding is marked "
                  "compiler-mark.", file=sys.stderr)

    ctx = os_context()
    distribution, unmatched = matched_distribution(root, purl_of.values(), ctx) if owners else (None, None)

    def is_deb(pkg, ver):
        return (purl_of.get((pkg, ver)) or "").startswith("pkg:deb/")

    def matched(pkg, ver):
        return distribution is not None and release_of(ctx, purl_of.get((pkg, ver))) == distribution

    def owners_lookup(table, tree, copies):
        def owners_of(path, member):
            archive = tree.archive_of(path)
            own = table.get(archive)
            if not own and archive != path.lstrip("/") and not member:
                own = copies.owners_of(path)
            return own or {}
        return owners_of

    tree = Tree(root, owners)
    copies = InstalledCopies(root, owners)
    owners_of = owners_lookup(owners, tree, copies)
    # Who owns a file, for the compiler rule: the same list, else <names.tsv>
    # (FW_DROP_OWNED=false), never used to leave a finding out for its owner.
    names = owner_table(names_path) if not owners else {}
    owned_by = owners_of if owners or not names else owners_lookup(names, Tree(root, names), InstalledCopies(root, names))
    rules = Rules(tree, stdlib, kernel_members, compiler_members, owned_by)

    kept, counts, inside_count, trimmed, gcc_marked = [], {}, 0, 0, 0
    for comp in bom.get("components") or []:
        if not isinstance(comp, dict):
            continue
        name, version = comp.get("name"), comp.get("version")
        found = sorted({(p, m) for p, m in files.get((name, version), set()) if p},
                       key=lambda pm: (pm[0], pm[1] or ""))
        if not found:
            kept.append(comp)
            continue
        left, foreign, reasons, marked = [], set(), {}, 0
        for path, member in found:
            cache = []

            def data():
                if not cache:
                    cache.append((None, False) if member else read(tree.full(path)))
                return cache[0]
            reason = None
            if version:
                reason = next((r for r in CONTENT_RULES
                               if getattr(rules, r)(name, version, path, member, data)), None)
            own = owners_of(path, member) if owners else {}
            if reason is None and version:
                if any(agrees(name, version, ver, deb=is_deb(pkg, ver)) and any(same_project(name, n) for n in names)
                       and matched(pkg, ver) for pkg, (ver, names) in own.items()):
                    reason = "package"
            if reason is None and version and rules.gcc_mark(name, version, path, member, data):
                marked += 1
            cache.clear()
            if reason:
                reasons[reason] = reasons.get(reason, 0) + 1
                continue
            left.append(path)
            foreign.update(pkg for pkg, (_, names) in own.items()
                           if not any(same_project(name, n) for n in names))
        if not left:
            reason = max(reasons, key=lambda r: (reasons[r], r == "package"))
            counts[reason] = counts.get(reason, 0) + 1
            continue
        if len(left) < len(found):
            trimmed += 1
        comp["evidence"] = {"occurrences": [{"location": "/" + a}
                                            for a in sorted({tree.archive_of(p) for p in left})]}
        props = [p for p in comp.get("properties") or []
                 if isinstance(p, dict) and p.get("name") != "bomlens:insidePackage"
                 and not (p.get("name") == "bomlens:evidenceGrade" and p.get("value") == "compiler-mark")]
        if marked == len(left) and not any(p.get("name") == "bomlens:evidenceGrade" for p in props):
            props.append({"name": "bomlens:evidenceGrade", "value": "compiler-mark"})
            gcc_marked += 1
        if foreign:
            props.append({"name": "bomlens:insidePackage", "value": ",".join(sorted(foreign))})
            inside_count += 1
        if props or "properties" in comp:
            comp["properties"] = props
        kept.append(comp)
    bom["components"] = kept
    tmp = bin_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(bom, fh)
    os.replace(tmp, bin_path)

    if unmatched:
        print(f"[firmware] no binary finding is left out for an installed package: {unmatched}, "
              "so the packages are not matched against that distribution's vulnerability data.")
    if copies.by_size is not None:
        print(f"[firmware] compared unpacked archive members with the installed files "
              f"({copies.hashed} hashed, {copies.seconds:.1f}s).")
    if counts.get("package"):
        print(f"[firmware] left out {counts['package']} binary finding(s) whose files an installed package "
              "of the same project and release owns; the package is listed instead.")
    if inside_count:
        print(f"[firmware] {inside_count} binary finding(s) are built into a package of another project "
              "and are listed with bomlens:insidePackage.")
    if gcc_marked:
        print(f"[firmware] kept {gcc_marked} {MESSAGES['gcc-mark']} (bomlens:evidenceGrade=compiler-mark); "
              "their CVEs are still matched.")
    if trimmed:
        print(f"[firmware] {trimmed} binary finding(s) are kept for some of their files and list only those.")
    other = {k: v for k, v in counts.items() if k != "package"}
    if other:
        print("[firmware] left out " + ", ".join(f"{v} binary finding(s) that are {MESSAGES[k]}"
                                                 for k, v in sorted(other.items())) + ".")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print(f"[firmware] WARN: binary findings could not be settled ({exc.__class__.__name__})", file=sys.stderr)
        sys.exit(1)
