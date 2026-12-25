#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Whether a gcc or binutils finding was read only from the mark of the compiler
or linker that built a file.

cve-bin-tool 3.4 (cve_bin_tool/checkers/gcc.py, binutils.py) runs each checker
on the file's printable strings (runs of three or more, one per line). A file
matches when one of CONTAINS_PATTERNS or VERSION_PATTERNS occurs in it, and the
version is the first VERSION_PATTERNS match. (gcc's FILENAME_PATTTERN is
misspelt and binutils' FILENAME_PATTERNS are matched against the whole path,
so neither selects a file.)

  gcc       VERSION_PATTERNS is "GCC: (GNU) x.y[.z]", the mark gcc writes into
            the .comment section of every object it compiles; CONTAINS_PATTERNS
            are two option descriptions of the compiler itself.
  binutils  VERSION_PATTERNS is "GNU Binutils...) x.y[.z]" (and the BFD header
            text); CONTAINS_PATTERNS are "(GNU Binutils) " and texts of bfd, ld,
            as and the other programs. A kernel names the linker that built it
            in its banner and in linux_proc_banner, inside the compiler part
            of the banner: "(gcc ... 14.2.0, GNU ld (GNU Binutils for Debian)
            2.44) #1 SMP" and "... 2.44) %s".

The patterns are applied to the file's bytes as they are, not to a list of its
strings. A match of any of them in the strings is a match in the bytes: no
pattern used here matches a line break (of the BFD header pattern, which does,
only its first line is used), so a match lies within one printable run, which
is a stretch of the bytes. The reverse holds for every pattern that matches
only printable characters (the marks, "GNU Binutils" and all but the two
below), since such a match is itself a printable run of three or more. Two
binutils texts (".bundle_lock ...", "%s: gmon.out ...") have an unescaped "."
that can match an unprintable byte in the bytes and not in the strings; that
can only find one more checker text, which keeps a finding.

marks() gives, for one file, the versions of each product the file was read
only through such a mark: no other pattern of the checker occurs, every "GNU
Binutils" is inside a linker mark "GNU ld (GNU Binutils...) <version>)", and a
mark gives the version. part_of() is true for a file of gcc or binutils by its
name or directory (the GCC runtime libraries carry nothing but the mark, and
stay).
"""
import re

PRODUCTS = ("gcc", "binutils")
# How much of a file the firmware settle step and this module read; a longer
# file keeps its findings. settle-binary-findings.py uses this value.
READ_LIMIT = 256 * 1024 * 1024

# The checkers' own patterns, as cve-bin-tool 3.4 has them (the release
# VERIFIED_VERSION in cve-bin-tool-checkers.py names). Read them again from
# cve_bin_tool/checkers/gcc.py and binutils.py when that release changes;
# cve-bin-tool-checkers.py compares them with the installed checkers and turns
# the compiler rule off, with a warning, when they differ.
CHECKER_PATTERNS = {
    "gcc": {
        "contains": [
            r"Do not predefine system-specific and GCC-specific macros\.",
            r"Dump detailed information on GCC's internal representation of source code locations\.",
        ],
        "version": [
            r"GCC: \(GNU\) ([0-9]+\.[0-9]+(\.[0-9]+)?)",
        ],
    },
    "binutils": {
        "contains": [
            r"\(GNU Binutils\) ",
            r"\(GNU Binutils for Ubuntu\) ",
            r"Auxiliary filter for shared object symbol table",
            r"Do not copy DT_NEEDED links mentioned inside DSOs that follow",
            r"%F%P:%S: error: memory region `%s' for alias `%s' does not exist",
            r"can't mix positional and keyword arguments",
            r".bundle_lock sequence at %u bytes but .bundle_align_mode limit is %u bytes",
            r"%s: error: too many @-files encountered",
            r"Warning: '%s' has negative size, probably it is too large",
            r"Cannot convert existing library %s to thin format",
            r"Internal error: no symbol alphabet for current style",
            r"restart link with --incremental-full",
            r"%s: gmon.out file is missing histogram",
            r"Using the --size-sort and --undefined-only options together",
            r"alloc, load, noload, readonly, debug, code, data, rom, share, contents, merge, strings",
            r"can't set BFD default target to `%s': %s",
        ],
        "version": [
            r"GNU Binutils[a-zA-Z ]*\) ([0-9]+\.[0-9]+\.?[0-9]*)",
            r"BFD header file version %s\r?\nversion ([0-9]+\.[0-9]+\.?[0-9]*)",
        ],
    },
}

_BINUTILS = b"GNU Binutils"
_GCC_MARK = re.compile(CHECKER_PATTERNS["gcc"]["version"][0].encode())
_GCC_OTHER = tuple(re.compile(p.encode()) for p in CHECKER_PATTERNS["gcc"]["contains"])
# The binutils texts other than "GNU Binutils" (which must be inside a linker
# mark), and the BFD header text, which a kernel does not have.
_BINUTILS_OTHER = tuple(re.compile(p.encode()) for p in CHECKER_PATTERNS["binutils"]["contains"]
                        if "GNU Binutils" not in p) + (re.compile(rb"BFD header file version"),)
# The linker as a kernel names it, closed by the banner's ")". Group 1 is the
# version as cve-bin-tool's pattern reads it.
_LD_MARK = re.compile(rb"GNU ld \(GNU Binutils[a-zA-Z ]*\) ([0-9]+\.[0-9]+\.?[0-9]*)[0-9A-Za-z.+~-]*\)")

# Files of gcc: its runtime libraries, its programs (also with a target prefix
# such as x86_64-linux-gnu- or a version suffix), and what it installs under a
# gcc directory.
_PREFIX = r"(?:[\w.+-]+-)?"
_GCC_LIB = re.compile(r"lib(?:gcc_s(?:_[a-z0-9]+)?|gcc|stdc\+\+|supc\+\+|gomp|atomic|quadmath|gfortran"
                      r"|objc|itm|ssp|asan|tsan|lsan|ubsan|hwasan|gphobos|gdruntime|go|gm2|cc1"
                      r"|lto_plugin|gccjit|vtv|gnat|gnarl|mudflap\w*|gcj(?:_bc)?)(?:[.-].*)?")
_GCC_PROG = re.compile(_PREFIX + r"(?:gcc|g\+\+|c\+\+|cpp|gfortran|gccgo|gdc|gm2|gnat\w*|gcov(?:-dump|-tool)?"
                       r"|gcc-ar|gcc-nm|gcc-ranlib|lto-dump)(?:-[0-9][0-9.]*)?(?:\.exe)?"
                       r"|(?:cc1(?:plus|obj|objplus|gm2)?|collect2|lto1|lto-wrapper|f951|go1|gnat1|d21|jc1)(?:\.exe)?")
_GCC_DIRS = {"gcc", "gcc-lib", "gcc-cross"}
# Files of binutils: its libraries and programs.
_BINUTILS_LIB = re.compile(r"lib(?:bfd|opcodes|ctf|ctf-nobfd|sframe|gprofng)(?:[.-].*)?")
_BINUTILS_PROG = re.compile(_PREFIX + r"(?:ld(?:\.bfd|\.gold)?|gold|as|addr2line|ar|c\+\+filt|dlltool|dllwrap"
                            r"|elfedit|gprof|gprofng|nm|objcopy|objdump|ranlib|readelf|size|strings|strip"
                            r"|windmc|windres)(?:-[0-9][0-9.]*)?(?:\.exe)?")
_BINUTILS_DIRS = {"binutils"}


def _ascii(versions):
    return frozenset(v.decode("ascii") for v in versions)


def marks(data):
    """{product: the versions data was read as only through a compiler's or
    linker's mark}. Empty sets when data is None."""
    out = {p: frozenset() for p in PRODUCTS}
    if data is None:
        return out
    if not any(p.search(data) for p in _GCC_OTHER):
        out["gcc"] = _ascii(m.group(1) for m in _GCC_MARK.finditer(data))
    if not any(p.search(data) for p in _BINUTILS_OTHER):
        found = list(_LD_MARK.finditer(data))
        inside = {m.start() + len(b"GNU ld (") for m in found}
        at, alone = data.find(_BINUTILS), False
        while at >= 0 and not alone:
            alone = at not in inside
            at = data.find(_BINUTILS, at + 1)
        if not alone:
            out["binutils"] = _ascii(m.group(1) for m in found)
    return out


def part_of(product, path):
    """Whether the file at path (a path inside the firmware, or an archive
    member's name) is one of product's own files."""
    parts = [p for p in re.split(r"[\\/]", path or "") if p]
    if not parts:
        return False
    name, dirs = parts[-1], set(parts[:-1])
    if product == "gcc":
        return bool(dirs & _GCC_DIRS or _GCC_LIB.fullmatch(name) or _GCC_PROG.fullmatch(name))
    if product == "binutils":
        return bool(dirs & _BINUTILS_DIRS or _BINUTILS_LIB.fullmatch(name) or _BINUTILS_PROG.fullmatch(name))
    return False


def member_name(member):
    """The innermost name of an archive member as cve-bin-tool names it
    (" contains <path>" for each level)."""
    return (member or "").rsplit(" contains ", 1)[-1].strip()


def read_whole(path):
    """The file's bytes, or None when it is longer than READ_LIMIT or cannot be read."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(READ_LIMIT + 1)
    except OSError:
        return None
    return data if len(data) <= READ_LIMIT else None


def checkers_differ(checkers):
    """The products whose installed checker patterns are not CHECKER_PATTERNS.

    checkers: {product: checker class}. cve-bin-tool compiles the patterns and
    appends VERSION_PATTERNS to CONTAINS_PATTERNS when the class is made."""
    def texts(seq):
        return [getattr(p, "pattern", p) for p in seq or ()]
    differ = []
    for product in PRODUCTS:
        cls, want = checkers.get(product), CHECKER_PATTERNS[product]
        version = texts(getattr(cls, "VERSION_PATTERNS", None))
        contains = texts(getattr(cls, "CONTAINS_PATTERNS", None))
        if version != want["version"] or contains not in (want["contains"], want["contains"] + want["version"]):
            differ.append(product)
    return differ
