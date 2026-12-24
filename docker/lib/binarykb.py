#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Binary knowledge base: find open-source components in binaries from what their releases leave behind.

Two kinds of evidence, both read out of the release sources rather than out of a package manager:

  strings    The printable parts of every C string literal in a release. A binary that carries
             many literals only one component has is that component. A literal shared between
             components counts for less (length / 5^(owners - 1)) and goes to the owner that
             already scores highest, so a library copied into several programs is credited to the
             package it came from. The sources another project's code was copied into leave that
             code out of their own strings (find_copies), so the project keeps them. The same literals
             say which releases contain them, which gives the version as a set of candidates.
  tables     Large read-only data objects (CRC, Huffman and cipher tables). They survive static
             linking and function-level garbage collection when the strings do not. Tables that
             also occur in a background file are dropped, and each table is stored in both byte
             orders so a signature built on one architecture is found on the other.

A component is reported when its strings score at least `score` with at least `unique` strings
only it has, both with and without the strings that are only a symbol name, or when at least `table_count` distinct tables totalling `table_bytes` bytes are found.

Usage:
  binarykb.py extract --cache DIR [--jobs N] [--kb kb.csv] [--bg DIR|LIST]... [--ref refs.csv]
  binarykb.py build --kb kb.csv [--bg DIR|LIST]... [--ref refs.csv] [--ref-bg files.txt]
                    [--cache DIR] [--jobs N] [--kernel-only NAME]... [--declared-copies copies.tsv]
                    --release ID --out kb.sqlite3
      kb.csv     lines `component,version,tarball[,url[,purl]]`. Every release of a component belongs
                 here; a version missing from the list is reported as the nearest release that is there.
                 `url` is where the tarball was published, `purl` the package URL of the component
                 without a version (`pkg:generic/busybox`); both are optional and kept in the base.
      DIR        tarballs of packages that are not reported. Their strings only lower the weight
                 of strings they share with a reported component.
      refs.csv   lines `component,path` of unstripped ELF files; each large read-only object with a
                 symbol becomes a table signature.
      files.txt  one path per line; a table found in one of these files is not a signature.
      --kernel-only NAME   report NAME only for kernel images and modules.
      copies.tsv tab-separated rows `component, path, original[, versions]` under a header line of those
                 names: files of a component that hold code of another component where no rule of
                 find_copies can tell the way (declared_drop). Every row has a field for every column of the
                 header, an empty one too. `path` is relative to the release's top folder; `*` matches any
                 characters, also none, and `?` one character, both within one folder or file name, so neither
                 matches `/` and `*/zlib.c` is a zlib.c one folder down. Other characters match themselves.
                 `versions` is empty for every release, else bounds such as `>=1.2,<2` (>=, <=, >, <, =),
                 each with a version, joined by commas.
      --rule-score N, --rule-unique N, --rule-table-count N, --rule-table-bytes N
                 the detection thresholds stored in the base (defaults 300, 10, 4, 4096). The right values
                 depend on the base: measure false positives on binaries that hold none of its components
                 and raise the score until they stop.
  binarykb.py info kb.sqlite3

`extract` reads each release tarball, background tarball and reference ELF file once and writes what
`build` needs from it under DIR, in a file named after the SHA-256 of the input, in a subdirectory per
cache format. It prints one `sha256:<hex><TAB>path` line per input; that output names local files and
is a working file, not something to publish with a database. A string entry keeps the paths of the
source files with the literals each holds, and the paths and SHA-256 of license and build files, so
`build` can tell code copied from one project into another (find_copies); it keeps no text of a file.
Background releases take part as the projects a copy may come from, so a project that is not a
component can still be found in a component's sources. A valid entry that is already there is
kept, so an interrupted run can be repeated; an entry that does not check out is read again from its
source, and one without a source to read it from stops the run. `build` reads the very entry that was
checked. `--jobs` inputs are read at the same time.

Wherever kb.csv, LIST or refs.csv take a path they also take
  sha256:<hex>:<path>   the file must have this SHA-256 or it is not read, so a cut-off download is
                        never cached. Once it is deleted, the entry in DIR is used.
  sha256:<hex>          the entry in DIR
where LIST is a file of `tarball-file-name,path` lines given to --bg in place of a directory, and a
reference without a path is written `component,sha256:<hex>,elf-file-name`. Sources too large for one
disk can so be downloaded, extracted and deleted in parts, then built in one run. The files of
`--ref-bg` are read by `build` itself. Lists are UTF-8.

The same inputs give the same database bytes with or without a cache, whatever `--jobs` is and in
whatever order the parts were extracted. Releases are ordered by component, version and SHA-256,
`--bg` sources by their names and then their files by name, and references by component and file name.
The names of the `--bg` directories or LIST files are therefore part of the input: they set the order of
the background groups, so number them (01.list, 02.list) to keep that order.
`build` without `--cache` keeps the entries next to the output while it runs, and the output replaces
an older database only when it is complete.

The database is SQLite, opened read-only, and holds no code and no text from the sources: a literal is
kept as the first 8 bytes of its SHA-256 and its length, and a table as one 16-byte window, its length
and its SHA-256. This keeps the base from redistributing the sources' text; it does not keep anything
secret, since anyone with the public tarballs can compute the same hashes. The tarball each release
was read from is recorded by its SHA-256 (and URL when given); the reference ELF files given with
--ref are not recorded.
"""
import argparse
import collections
import concurrent.futures
import hashlib
import itertools
import json
import operator
import os
import pathlib
import re
import sqlite3
import struct
import sys
import tarfile
import tempfile
import urllib.parse

SCHEMA = 2
READABLE_SCHEMAS = (1, 2)   # schema 1 keeps literals and tables as text and bytes
STRING_KEY_BYTES = 8
MIN_LEN = 6
SRC_EXT = ('.c', '.h', '.cc', '.cpp', '.cxx', '.hh', '.hpp')
TABLE_MIN_SIZE, TABLE_KEY = 256, 16
# What one tarball may hold. Far above any real release; past them the tarball is refused.
MAX_MEMBERS, MAX_MEMBER_BYTES, MAX_UNPACKED_BYTES = 1_000_000, 256 << 20, 16 << 30
DEFAULT_RULE = {'score': 300, 'unique': 10, 'table_count': 4, 'table_bytes': 4096}
KERNEL_FILE = re.compile(r'(\.ko(\.[a-z0-9]+)?$|^(vmlinu|zImage|bzImage|uImage|Image)[^/]*$)')

TOKEN = re.compile(rb'//[^\n]*|/\*.*?\*/|\'(?:[^\'\\\n]|\\.){1,4}\'|("(?:[^"\\\n]|\\.)*"(?:\s*"(?:[^"\\\n]|\\.)*")*)', re.S)
LITERAL = re.compile(rb'"((?:[^"\\\n]|\\.)*)"')
ESCAPE = re.compile(rb'\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)', re.S)
SIMPLE = {b'n': b'\n', b't': b'\t', b'r': b'\r', b'a': b'\a', b'b': b'\b', b'f': b'\f', b'v': b'\v'}
PRINTABLE_RUN = re.compile(rb'[\x20-\x7e\t]{%d,}' % MIN_LEN)


# --------------------------------------------------------------------------- ELF

MAX_SECTIONS = 4096   # real images stay far below this; a header claiming more is crafted or damaged

def elf_header(data):
    """(is64, byte order) of an ELF file, or None."""
    if data[:4] != b'\x7fELF' or len(data) < 64 or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    return data[4] == 2, 'little' if data[5] == 1 else 'big'


def elf_sections(data):
    """[(name, type, addr, offset, size, link, entsize)] of an ELF file of either class and byte order, or None."""
    h = elf_header(data)
    if h is None:
        return None
    is64, order = h
    i = lambda off, n: int.from_bytes(data[off:off + n], order)
    shoff, shentsize, shnum, shstrndx = (i(0x28, 8), i(0x3a, 2), i(0x3c, 2), i(0x3e, 2)) if is64 \
        else (i(0x20, 4), i(0x2e, 2), i(0x30, 2), i(0x32, 2))
    if shentsize < (64 if is64 else 40) or shnum > MAX_SECTIONS:
        return None
    if not shoff or shstrndx >= shnum or shoff + shnum * shentsize > len(data):
        return None
    secs = []
    for k in range(shnum):
        b = shoff + k * shentsize
        if is64:
            secs.append((i(b, 4), i(b + 4, 4), i(b + 0x10, 8), i(b + 0x18, 8), i(b + 0x20, 8), i(b + 0x28, 4), i(b + 0x38, 8)))
        else:
            secs.append((i(b, 4), i(b + 4, 4), i(b + 0x0c, 4), i(b + 0x10, 4), i(b + 0x14, 4), i(b + 0x18, 4), i(b + 0x24, 4)))
    names = secs[shstrndx][3]

    def name_at(o):
        e = data.find(b'\0', names + o)
        return data[names + o:e if e >= 0 else names + o]
    return [(name_at(s[0]),) + s[1:] for s in secs]


# Sections only a kernel image or module has. An unpacker names a decompressed kernel after the compression
# (gzip.uncompressed), so the file name alone does not say what it is.
KERNEL_SECTIONS = (b'__ksymtab_strings', b'.modinfo')
# The banner of a kernel unpacked to raw code, which has no ELF header (read only with FW_BINKB_NONELF).
KERNEL_BANNER = re.compile(rb'Linux version \d+\.\d+\.\d+[^\n\0]{0,64} \([^\n\0]{1,128}@')


def is_kernel_file(data, path=''):
    """True for a kernel image or module, by its name, its ELF sections or, without an ELF header, its banner."""
    if KERNEL_FILE.search(os.path.basename(path)):
        return True
    try:
        secs = elf_sections(data)
    except (ValueError, IndexError):
        return False
    if secs is None:
        return data[:4] != b'\x7fELF' and KERNEL_BANNER.search(data) is not None
    return any(s[0] in KERNEL_SECTIONS for s in secs)


def string_bytes(data):
    """The bytes strings are read from: .rodata*, .data and .modinfo of an ELF file, else the whole file."""
    try:
        secs = elf_sections(data)
    except (ValueError, IndexError):
        secs = None
    if secs is None:
        return data, False
    spans = sorted((off, min(off + size, len(data))) for name, typ, _, off, size, _, _ in secs
                   if typ != 8 and off < len(data) and (name.startswith(b'.rodata') or name in (b'.data', b'.modinfo')))   # 8 = NOBITS
    parts, end = [], 0
    for a, b in spans:   # sections that overlap are read once, so the result never exceeds the file
        a = max(a, end)
        if b > a:
            parts.append(data[a:b]); end = b
    return b'\0'.join(parts), True


def rodata_objects(source):
    """(symbol name, bytes) of every large read-only data object of an ELF file (a path or an open binary
    file) that has a .symtab."""
    if isinstance(source, (str, os.PathLike)):
        with open(source, 'rb') as f:
            data = f.read()
    else:
        data = source.read()
    h = elf_header(data)
    try:
        secs = elf_sections(data) if h else None
    except (ValueError, IndexError):
        secs = None
    if secs is None:
        return []
    is64, order = h
    i = lambda off, n: int.from_bytes(data[off:off + n], order)
    rodata = {k for k, s in enumerate(secs) if s[0].startswith(b'.rodata') and s[1] != 8}
    out = []
    for _, typ, _, off, size, link, ent in secs:
        if typ != 2:   # SHT_SYMTAB
            continue
        stroff = secs[link][3]
        for e in range(off, off + size, ent or (24 if is64 else 16)):
            if is64:
                nm, info, shndx, value, ssize = i(e, 4), data[e + 4], i(e + 6, 2), i(e + 8, 8), i(e + 16, 8)
            else:
                nm, value, ssize, info, shndx = i(e, 4), i(e + 4, 4), i(e + 8, 4), data[e + 12], i(e + 14, 2)
            if info & 0xf != 1 or shndx not in rodata or ssize < TABLE_MIN_SIZE:   # 1 = STT_OBJECT
                continue
            s = secs[shndx]
            blob = data[s[3] + value - s[2]:s[3] + value - s[2] + ssize]
            if len(blob) == ssize and len(set(blob)) >= 16:
                end = data.find(b'\0', stroff + nm)
                out.append((data[stroff + nm:end].decode('latin-1'), blob))
    return out


def byte_order_variants(blob):
    """The table as stored on a little-endian target and, with the element bytes reversed, on a big-endian one.

    The element size of a table is not known from its symbol, so the 2, 4 and 8 byte reversals are all kept.
    A table of single bytes has one form.
    """
    out = [blob]
    for n in (2, 4, 8):
        if len(blob) % n == 0:
            v = b''.join(blob[j:j + n][::-1] for j in range(0, len(blob), n))
            if v not in out:
                out.append(v)
    return out


# --------------------------------------------------------------------------- sources

def _unescape(m):
    e = m.group(1)
    if e in SIMPLE:
        return SIMPLE[e]
    if e[:1] == b'x' and len(e) > 1:
        return bytes([int(e[1:], 16)])
    if e[:1] in b'01234567':
        return bytes([int(e, 8) & 0xff])
    return e


# A literal that is only an upper-case constant name (X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT, CKR_SESSION_COUNT)
# says nothing about which package it came from: the package that defines the constant writes it through a
# macro, so it never appears as a literal in that package's own source, while every other package that
# prints the name does carry it. Such names would be credited to whichever release spells them out.
CONSTANT_NAME = re.compile(rb'^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){2,}$')


# A string that is only a symbol name (SSL_CTX_new, ENGINE_by_id) is also carried by a wrapper or by a program
# that keeps a table of the names it loads, so a component must reach the rule without such strings too.
SYMBOL_NAME = re.compile(rb'[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+\Z')


# A source tree keeps the license and the build files of a project it bundles next to that project's sources.
LICENSE_FILE = re.compile(r'^(licen[cs]e|copying|copyright)([._-][^/]*)?$', re.I)
BUILD_FILE = re.compile(r'^(configure(\.ac|\.in)?|cmakelists\.txt|meson\.build|makefile\.am|build\.gn|sconstruct|wscript|[^/]+\.gyp)$', re.I)


def literals(data):
    """Printable runs of every C string literal of one source file (adjacent literals joined, as the compiler does)."""
    out = set()
    for t in TOKEN.finditer(data):
        if t.group(1) is None:
            continue
        text = b''.join(ESCAPE.sub(_unescape, x) for x in LITERAL.findall(t.group(1)))
        out.update(r for r in PRINTABLE_RUN.findall(text) if not CONSTANT_NAME.match(r))
    return out


def member_path(name):
    """A tarball member's path without `./` and empty steps. One that is absolute or goes up is refused."""
    parts = [x for x in name.split('/') if x not in ('', '.')]
    if name.startswith('/') or '..' in parts:
        raise ValueError(f'{name}: an absolute member path or one that goes up')
    return '/'.join(parts)


def source_files(tarball):
    """([(member path, literals)], [(member path, SHA-256)]) of a tarball given as a path or an open binary file:
    the literals of each source file, and the license and build files by their content hash. Paths are bytes,
    sorted, without the folder every regular file of the tarball is under (`name-1.0/`), so two tarballs of
    one release (an archive of a tag, a mirror) give the same paths. A member that occurs twice counts as its
    last copy, as when the tarball is unpacked."""
    files, markers, regular = {}, {}, set()
    total = 0
    by_path = isinstance(tarball, (str, os.PathLike))
    with tarfile.open(tarball) if by_path else tarfile.open(fileobj=tarball) as tf:
        for count, m in enumerate(tf, 1):
            total += m.size if m.isfile() else 0
            if count > MAX_MEMBERS or total > MAX_UNPACKED_BYTES:
                raise ValueError(f'more than {MAX_MEMBERS} members or {MAX_UNPACKED_BYTES} bytes unpacked')
            if not m.isfile():
                continue
            name = member_path(m.name)
            path = name.encode('utf-8', 'surrogateescape')
            regular.add(path)
            base = name.rsplit('/', 1)[-1]
            src, mark = name.endswith(SRC_EXT), bool(LICENSE_FILE.match(base) or BUILD_FILE.match(base))
            if not (src or mark):
                continue
            if m.size > MAX_MEMBER_BYTES:
                raise ValueError(f'{m.name} is larger than {MAX_MEMBER_BYTES} bytes')
            data = tf.extractfile(m).read()
            if mark:
                markers[path] = hashlib.sha256(data).digest()
            if src:
                files[path] = literals(data)
    top = strip_top(regular)
    return sorted((p[top:], x) for p, x in files.items()), sorted((p[top:], d) for p, d in markers.items())


def source_strings(tarball):
    """Printable runs of every C string literal of a tarball, given as a path or an open binary file."""
    return set().union(*(s for _, s in source_files(tarball)[0]))


def version_key(v):
    """Release order of a version string: digit runs compare as numbers, so 2.28.10 follows 2.28.9."""
    return [(0, int(t), '') if t.isdigit() else (1, 0, t) for t in re.findall(r'\d+|[A-Za-z]+', v)]


# --------------------------------------------------------------------------- tables

def string_key(s):
    """The key a literal is stored under: the first 8 bytes of its SHA-256."""
    return hashlib.sha256(s).digest()[:STRING_KEY_BYTES]


def table_entry(blob, k, c, name):
    """(length, SHA-256, window offset, component, name): what a table signature is matched by."""
    return len(blob), hashlib.sha256(blob).digest(), k, c, name


def table_key(blob):
    """Offset of the first 16-byte window with at least 8 distinct values, so runs of zeros do not flood the index."""
    return next((k for k in range(len(blob) - TABLE_KEY + 1) if len(set(blob[k:k + TABLE_KEY])) >= 8), None)


def tables_in(index, data):
    """{table name: component id} for every signature table whose bytes occur in data."""
    found, get, sha = {}, index.get, hashlib.sha256
    for p in range(len(data) - TABLE_KEY + 1):
        cand = get(data[p:p + TABLE_KEY])
        if cand:
            for n, digest, k, c, name in cand:
                if name not in found and p >= k and p - k + n <= len(data) and sha(data[p - k:p - k + n]).digest() == digest:
                    found[name] = c
    return found


# --------------------------------------------------------------------------- database

SCHEMA_SQL = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE comp (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, purl TEXT);
CREATE TABLE ver (comp INTEGER NOT NULL, idx INTEGER NOT NULL, version TEXT NOT NULL, PRIMARY KEY (comp, idx));
CREATE TABLE src (comp INTEGER NOT NULL, version TEXT NOT NULL, sha256 TEXT NOT NULL, url TEXT NOT NULL, PRIMARY KEY (comp, version, sha256)) WITHOUT ROWID;
CREATE TABLE str (h BLOB NOT NULL, n INTEGER NOT NULL, owners TEXT NOT NULL, PRIMARY KEY (h, n)) WITHOUT ROWID;
CREATE TABLE strv (h BLOB NOT NULL, n INTEGER NOT NULL, comp INTEGER NOT NULL, mask INTEGER NOT NULL, PRIMARY KEY (h, n, comp)) WITHOUT ROWID;
CREATE TABLE tbl (id INTEGER PRIMARY KEY, comp INTEGER NOT NULL, name TEXT NOT NULL, koff INTEGER NOT NULL, key BLOB NOT NULL, size INTEGER NOT NULL, sha256 BLOB NOT NULL);
CREATE INDEX tbl_key ON tbl (key);
"""


# A purl the result can append `@version` to: type, optional namespace, name, and nothing after them.
PURL_BASE = re.compile(r'^pkg:[a-z][a-z0-9.+-]*/(?:[^/@?#\s]+/)*[^/@?#\s]+$')
URL_FIELD = re.compile(r'^[a-z][a-z0-9+.-]*://\S+$', re.I)   # any scheme: https, ftp, file, ...


class KbLineError(ValueError):
    pass


def parse_kb_line(line):
    """[component, version, tarball, url, purl] of a kb.csv line; KbLineError says what is wrong with it.

    The tarball path may hold commas, as it always could: the URL and purl are recognised only at the
    end of the line, by their form, so a path with a comma reads as it did before they existed. A purl
    after such a path needs the URL field before it, empty if there is no URL."""
    f = line.strip().split(',')
    if len(f) < 3 or not f[0] or not f[1]:
        raise KbLineError('expected component,version,tarball[,url[,purl]]')
    if len(f) > 3 and f[-1] == '':
        raise KbLineError('the line ends with an empty field; leave out a trailing field that has no value')
    url = purl = ''
    if f[-1][:4].lower() == 'pkg:':
        purl = f.pop()
        if len(f) >= 4 and (f[-1] == '' or URL_FIELD.match(f[-1])):
            url = f.pop()
        elif len(f) >= 4 and f[-1][:4].lower() == 'pkg:':
            raise KbLineError('two purls; give the URL as the fourth field and one purl as the fifth')
        else:
            raise KbLineError(f'the fourth field is the tarball URL; give the purl as the fifth (component,version,tarball,,{purl})')
    elif len(f) >= 4 and URL_FIELD.match(f[-1]):
        url = f.pop()
    tarball = ','.join(f[2:])
    if not tarball:
        raise KbLineError('the tarball path is empty')
    return [f[0], f[1], tarball, url, purl]


def purl_version(version):
    """A version as a purl carries it, encoded as container-membership.py encodes it."""
    return urllib.parse.quote(version, safe='')


def file_sha256(f):
    """SHA-256 of what is left to read of an open binary file."""
    h = hashlib.sha256()
    for b in iter(lambda: f.read(1 << 20), b''):
        h.update(b)
    return h.hexdigest()


def mask_value(mask):
    """A version bitmask as SQLite stores it: an integer while it fits in 63 bits, big-endian bytes beyond
    that (a component with more than 63 releases). Readers accept both, so older bases read unchanged."""
    return mask if mask < 1 << 63 else mask.to_bytes((mask.bit_length() + 7) // 8, 'big')


# --------------------------------------------------------------------------- per-release cache

# An entry is a magic that names its kind, the SHA-256 of its source, for strings 256 record counts (the
# running total for each first hash byte), the SHA-256 of all of that and the body, and the body. A string
# record is key (8), length (4, big-endian) and 4 further bytes of the SHA-256 that tell apart two literals
# with the same key and length; records are in byte order. After the records a string body lists the source
# files in path order (path as source_files gives it, then the positions of its literals among the records as
# increasing varint steps) and the license and build files (path and SHA-256 of the content); it keeps no text
# of a file. A table body is, per table, two lengths, the symbol name and the bytes. Raise a kind's format when
# its layout or what is read out of a source changes: format 3 cut the top folder off by part of the files,
# so its paths are read again. A string entry of format 2 (str2: records only, no files) is still read when
# there is no current one; such a release is taken as all its own.
CACHE_FORMATS = {'str': 4, 'tbl': 2, 'str2': 2}
CACHE_MAGIC = {'str': b'BLKBSTR4', 'tbl': b'BLKBTBL2', 'str2': b'BLKBSTR2'}
CACHE_SUFFIX = {'str': 'str', 'tbl': 'tbl', 'str2': 'str'}
CACHE_FORMAT = CACHE_FORMATS['str']
RECORD_BYTES, PARTS = 16, 256
RECORDS_PER_RANGE = 16_000_000   # records a build holds at once; a single hash byte with more is its own range
COUNTS_AT = 8 + 32
BODY_AT = {'str': COUNTS_AT + 4 * PARTS + 32, 'str2': COUNTS_AT + 4 * PARTS + 32, 'tbl': COUNTS_AT + 32}
INPUT_SPEC = re.compile(r'^sha256:([0-9a-fA-F]{64})(?::(.+))?$')


class CacheError(Exception):
    pass


def string_record(s):
    return string_key(s) + len(s).to_bytes(4, 'big') + hashlib.sha256(s).digest()[STRING_KEY_BYTES:STRING_KEY_BYTES + 4]


def varint(n):
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7f | 0x80); n >>= 7
    out.append(n)
    return bytes(out)


def entry_path_bytes(path):
    if len(path) > 0xffff:
        raise ValueError(f'{path[:80].decode("utf-8", "replace")}...: a path of {len(path)} bytes, more than an entry keeps (65535)')
    return struct.pack('<H', len(path)) + path


def pack_strings(strings, files=None, markers=()):
    """(header fields, body) of a string entry: the records of `strings`, then `files` [(path, literals)] and
    `markers` [(path, SHA-256)]. Without files the strings are kept as one file with no path."""
    record = {x: string_record(x) for x in strings}
    records = sorted(record.values())
    counts = [0] * PARTS
    for r in records:
        counts[r[0]] += 1
    at = {r: i for i, r in enumerate(records)}
    if files is None:
        files = [(b'', strings)]
    body = [b''.join(records), struct.pack('<I', len(files))]
    for path, lits in files:
        steps, last = [], -1
        for i in sorted(at[record[x]] for x in lits):
            steps.append(varint(i - last - 1)); last = i
        size = entry_path_bytes(path)[:2]
        body += [size + struct.pack('<I', len(steps)), path] + steps
    body.append(struct.pack('<I', len(markers)))
    body += [entry_path_bytes(path) + digest for path, digest in markers]
    return struct.pack(f'<{PARTS}I', *itertools.accumulate(counts)), b''.join(body)


def pack_release(tarball):
    """A string entry of a tarball."""
    files, markers = source_files(tarball)
    return pack_strings(set().union(*(x for _, x in files)), files, markers)


def entry_path(data, p, end, size):
    """(path, next position) of a path of `size` bytes at `p` of a string entry. A path is relative and does not
    go up; the one file of an entry made without files has the empty path."""
    if p + size > end:
        raise ValueError('path past the end of the entry')
    path = bytes(data[p:p + size])
    if path and any(x in (b'', b'.', b'..') for x in path.split(b'/')):
        raise ValueError('an absolute path or one that goes up in the entry')
    if b'\0' in path:
        raise ValueError('a zero byte in a path of the entry')
    return path, p + size


def entry_files(data):
    """([(path, [record positions])], {path: SHA-256}) of a string entry, or None for an entry of the format before.
    Every count is checked against the bytes left before it is used, a position step is a varint of at most
    5 bytes in its shortest form, and every record must belong to a file, so a damaged or crafted entry is
    refused before it costs time or memory."""
    if data[:8] != CACHE_MAGIC['str']:
        return None
    n_rec, end = entry_counts(data)[-1], len(data)
    p = BODY_AT['str'] + RECORD_BYTES * n_rec
    if p + 4 > end:
        raise ValueError('file count past the end of the entry')
    (n,) = struct.unpack_from('<I', data, p); p += 4
    if n > (end - p) // 6:
        raise ValueError('more files than the entry has bytes for')
    files, held, last_path = [], bytearray(n_rec), None
    for _ in range(n):
        if p + 6 > end:
            raise ValueError('file past the end of the entry')
        size, k = struct.unpack_from('<HI', data, p)
        path, p = entry_path(data, p + 6, end, size)
        if last_path is not None and path <= last_path:
            raise ValueError('file paths out of order in the entry')
        last_path = path
        if k > n_rec or k > end - p:
            raise ValueError('more positions than the entry has records or bytes for')
        pos, last = [], -1
        for _ in range(k):
            c = data[p] if p < end else -1
            if c < 0:
                raise ValueError('position past the end of the entry')
            p += 1
            v, shift = c & 0x7f, 7
            while c >= 0x80:
                if shift == 35 or p >= end:
                    raise ValueError('position longer than 5 bytes or past the end of the entry')
                c = data[p]; p += 1
                if c == 0:
                    raise ValueError('position not in its shortest form')
                v |= (c & 0x7f) << shift; shift += 7
            last += v + 1
            if last >= n_rec:
                raise ValueError('position past the last record')
            held[last] = 1
            pos.append(last)
        files.append((path, pos))
    if n_rec and held.count(0):
        raise ValueError('a record that no file holds')
    if p + 4 > end:
        raise ValueError('marker count past the end of the entry')
    (n,) = struct.unpack_from('<I', data, p); p += 4
    if n > (end - p) // 34:
        raise ValueError('more markers than the entry has bytes for')
    markers = {}
    for _ in range(n):
        if p + 2 > end:
            raise ValueError('marker past the end of the entry')
        path, p = entry_path(data, p + 2, end, struct.unpack_from('<H', data, p)[0])
        if path in markers or p + 32 > end:
            raise ValueError('a marker twice or past the end of the entry')
        markers[path] = bytes(data[p:p + 32]); p += 32
    if p != end:
        raise ValueError('bytes after the end of the entry')
    return files, markers


def pack_tables(objects):
    """(header fields, body) of a table entry."""
    return b'', b''.join(struct.pack('<II', len(n), len(b)) + n + b for n, b in ((name.encode('latin-1'), blob) for name, blob in objects))


def entry_counts(data):
    return struct.unpack_from(f'<{PARTS}I', data, COUNTS_AT)


def unpack_tables(data):
    """[(symbol name, bytes)] of a table entry."""
    out, p = [], BODY_AT['tbl']
    while p < len(data):
        n, size = struct.unpack_from('<II', data, p)
        p += 8
        if p + n + size > len(data):
            raise ValueError('table length past the end of the entry')
        out.append((data[p:p + n].decode('latin-1'), data[p + n:p + n + size]))
        p += n + size
    return out


def cache_path(cache, sha, kind):
    return os.path.join(cache, f'v{CACHE_FORMATS[kind]}', f'{sha}.{CACHE_SUFFIX[kind]}')


def entry_digest(data, kind):
    at = BODY_AT[kind]
    h = hashlib.sha256(data[:at - 32])
    h.update(memoryview(data)[at:])
    return h.digest()


def read_entry(cache, sha, kind):
    """The bytes of the complete entry of this source and kind, or None."""
    return load_entry(cache_path(cache, sha, kind), sha, kind)


def load_entry(path, sha, kind):
    """The bytes of the entry at `path` if it is a complete entry of this source and kind, or None."""
    try:
        with open(path, 'rb') as f:
            data = f.read()
    except FileNotFoundError:
        return None
    return data if check_entry(data, sha, kind) is not None else None


def check_entry(data, sha, kind):
    """What the body holds if `data` is a complete entry of this source and kind, or None: for strings of
    the current format (files, markers), of format 2 the record count, for tables [(name, bytes)]."""
    at = BODY_AT[kind]
    if len(data) < at or data[:8] != CACHE_MAGIC[kind] or data[8:COUNTS_AT] != bytes.fromhex(sha):
        return None
    if data[at - 32:at] != entry_digest(data, kind):
        return None
    try:
        if kind == 'tbl':
            return unpack_tables(data)
        counts = entry_counts(data)
        if any(a > b for a, b in zip(counts, counts[1:])) or not in_ranges(data, at, counts):
            return None
        if kind == 'str2':
            return counts[-1] if len(data) == at + RECORD_BYTES * counts[-1] else None
        return entry_files(data)
    except (ValueError, struct.error):
        return None


def in_ranges(data, at, counts):
    """Whether each record at `at` starts with the hash byte whose range of `counts` holds its position."""
    firsts, a = data[at:at + RECORD_BYTES * counts[-1]:RECORD_BYTES], 0
    for part, b in enumerate(counts):
        if firsts[a:b].count(part) != b - a:
            return False
        a = b
    return True


def write_entry(cache, sha, kind, packed):
    """Written under another name and renamed, so an entry is either complete or absent."""
    path = cache_path(cache, sha, kind)
    head = CACHE_MAGIC[kind] + bytes.fromhex(sha) + packed[0]
    body = packed[1]
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix='.tmp')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(head + hashlib.sha256(head + body).digest())
            f.write(body)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def split_input(spec):
    """(expected SHA-256 or None, path or None) of a path, `sha256:<hex>` or `sha256:<hex>:<path>`."""
    m = INPUT_SPEC.match(spec)
    return (m.group(1).lower(), m.group(2)) if m else (None, spec)


def extract_one(job):
    """(sha256, number of strings or tables, path of the entry) of one input, reading it into the cache unless
    it is there. Build reads the entry at that path and no other."""
    cache, kind, spec = job
    expected, path = split_input(spec)
    try:
        if path and os.path.isfile(path):
            # Hashed and read through one handle: a file put at this path meanwhile is not the one read.
            with open(path, 'rb') as source:
                sha = file_sha256(source)
                if expected and sha != expected:
                    raise CacheError(f'{path}: SHA-256 is {sha}, the list says {expected}; not read')
                data = read_entry(cache, sha, kind)
                if data is None:
                    source.seek(0)
                    write_entry(cache, sha, kind, pack_release(source) if kind == 'str' else pack_tables(rodata_objects(source)))
                    data = read_entry(cache, sha, kind)
                    if data is None:
                        raise CacheError(f'the cache entry for sha256:{sha} does not read back')
        elif expected:
            sha, data = expected, read_entry(cache, expected, kind)
            if data is None and os.path.exists(cache_path(cache, sha, kind)):
                raise CacheError(f'the cache entry for sha256:{sha} in {cache} is damaged; extract it again from its source')
            if data is None and kind == 'str':
                kind, data = 'str2', read_entry(cache, expected, 'str2')
            if data is None:
                raise CacheError(f'no valid cache entry for sha256:{sha} in {cache}')
        else:
            raise CacheError(f'tarball not found: {spec}')
    except (OSError, EOFError, ValueError, IndexError, tarfile.TarError) as why:
        raise CacheError(f'{spec}: {why}')
    return sha, (len(unpack_tables(data)) if kind == 'tbl' else entry_counts(data)[-1]), cache_path(cache, sha, kind)


def prepare(cache, inputs, jobs):
    """{(kind, input spec): (sha256, count, entry path)} for the inputs, each read once, `jobs` at a time.
    Inputs with a source are read first, so an entry they write or repair serves the inputs that give only
    the SHA-256 of that source whatever the order of the list, and all inputs of one source read one entry."""
    for f in sorted(set(CACHE_FORMATS.values())):
        os.makedirs(os.path.join(cache, f'v{f}'), exist_ok=True)
    inputs = list(dict.fromkeys(inputs))
    sourced = {x for x in inputs if (lambda path: path and os.path.isfile(path))(split_input(x[1])[1])}
    done = {}
    for part in ([x for x in inputs if x in sourced], [x for x in inputs if x not in sourced]):
        work = [(cache, kind, spec) for kind, spec in part]
        if jobs <= 1 or len(work) <= 1:
            done.update(zip(part, map(extract_one, work)))
        else:
            with concurrent.futures.ProcessPoolExecutor(jobs) as pool:
                done.update(zip(part, pool.map(extract_one, work)))
    # A source read as format 2 by one input and as the current format by another is read as the current one.
    entry = {}
    for (kind, _), (sha, count, path) in done.items():
        if kind == 'str' and (sha not in entry or path == cache_path(cache, sha, 'str')):
            entry[sha] = (sha, count, path)
    return {x: entry[done[x][0]] if x[0] == 'str' else done[x] for x in inputs}


# --------------------------------------------------------------------------- inputs

def open_list(path):
    return open(path, encoding='utf-8-sig')


def check_input(spec, cached, where):
    expected, path = split_input(spec)
    if not (path and os.path.isfile(path)) and not (cached and expected):
        sys.exit(f'{where}: tarball not found: {spec}')


def read_kb(path, cached):
    """The rows of kb.csv."""
    rows = []
    for n, line in enumerate(open_list(path), 1):
        if not line.strip() or line.startswith('#'):
            continue
        try:
            f = parse_kb_line(line)
        except KbLineError as why:
            sys.exit(f'{path}:{n}: {why}')
        check_input(f[2], cached, f'{path}:{n}')
        rows.append(f)
    return rows


def read_background(source, cached):
    """[(tarball file name, input spec)] of a --bg directory or list file, in file name order."""
    if os.path.isdir(source):
        return [(f, os.path.join(source, f)) for f in sorted(os.listdir(source))]
    out = []
    for n, line in enumerate(open_list(source), 1):
        if not line.strip() or line.startswith('#'):
            continue
        name, _, spec = line.strip().partition(',')
        if not name or not spec:
            sys.exit(f'{source}:{n}: expected tarball-file-name,path')
        check_input(spec, cached, f'{source}:{n}')
        out.append((name, spec))
    return sorted(out)


def read_refs(path):
    """[(component, input spec, ELF file name)] of refs.csv. The name, stored in the database, has no directories."""
    out = []
    for line in (open_list(path) if path else []):
        if not line.strip():
            continue
        comp, rest = line.rstrip('\n').split(',', 1)
        named = re.match(r'^(sha256:[0-9a-fA-F]{64}),(.+)$', rest)
        spec, name = named.groups() if named else (rest, split_input(rest)[1] or '')
        name = re.split(r'[\\/]', name)[-1]
        if not name:
            sys.exit(f'{path}: {comp}: a reference without a path needs its file name: component,sha256:<hex>,name')
        out.append((comp, spec, name))
    return out


DECLARED_HEADER = ('component', 'path', 'original', 'versions')
VERSION_BOUND = re.compile(r'\s*(>=|<=|>|<|=)\s*([^\s<>=,]+)\s*')
# one UTF-8 character other than `/`
DECLARED_CHAR = rb'(?:[\x00-\x2e\x30-\x7f]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3})'


def declared_pattern(path):
    """The regular expression of a declared path, relative to the release's top folder: `*` stands for any
    characters and `?` for one, within one folder or file name."""
    parts = path.split('/')
    if path.startswith('/') or re.match(r'[A-Za-z]:', path) or any(p in ('', '.', '..') for p in parts) or re.search(r'[\\\0]', path):
        raise ValueError(f'{path}: a path must be relative, with no drive letter, no empty, `.` or `..` step and no backslash')
    def name(p):
        return b''.join(rb'[^/]*' if c == '*' else DECLARED_CHAR if c == '?' else re.escape(c.encode()) for c in p)
    return re.compile(b'/'.join(name(p) for p in parts) + rb'\Z')


def declared_versions(text, versions):
    """The version bits of `versions` that a range `>=1.2,<2` holds; every one for an empty range."""
    bounds = []
    for part in text.split(',') if text.strip() else ():
        m = VERSION_BOUND.fullmatch(part)
        if not m or not version_key(m[2]):
            raise ValueError(f'{text}: a version range is bounds like >=1.2,<2, each with a version, joined by commas')
        bounds.append((m[1], version_key(m[2])))
    test = {'>=': operator.ge, '<=': operator.le, '>': operator.gt, '<': operator.lt, '=': operator.eq}
    return {bit for bit, v in enumerate(versions) if all(test[op](version_key(v), b) for op, b in bounds)}


def read_declared(path, names, versions):
    """{component id: [(`list:line`, (component, path, original), pattern, original id, version bits)]} of a declared
    copy list. Every mistake stops the build, so a row is never skipped without a word."""
    rows, seen, edges = collections.defaultdict(list), set(), collections.defaultdict(set)
    header = None
    for n, line in enumerate(open_list(path), 1):
        line = line.rstrip('\r\n')
        # a line of tabs is a row with empty fields, not a blank line
        if (not line.strip() and '\t' not in line) or line.startswith('#'):
            continue
        fields = line.split('\t')
        where = f'{path}:{n}'
        if header is None:
            if tuple(fields) not in (DECLARED_HEADER[:3], DECLARED_HEADER):
                sys.exit(f'{where}: the first line must be the header {chr(9).join(DECLARED_HEADER)} (tab-separated, versions optional)')
            header = fields
            continue
        if len(fields) != len(header):
            sys.exit(f'{where}: expected {len(header)} tab-separated fields, found {len(fields)}')
        comp, fpath, orig = fields[:3]
        for name in (comp, orig):
            if name not in names or names[name][1] != 'kb':
                sys.exit(f'{where}: {name or "(empty)"} is not a component of the kb list')
        if comp == orig:
            sys.exit(f'{where}: {comp} names itself as the original')
        if (comp, fpath) in seen:
            sys.exit(f'{where}: {comp} {fpath} is declared twice')
        seen.add((comp, fpath))
        try:
            pattern = declared_pattern(fpath)
            bits = declared_versions(fields[3] if len(fields) == 4 else '', versions[comp])
        except ValueError as why:
            sys.exit(f'{where}: {why}')
        if not bits:
            sys.exit(f'{where}: no release of {comp} is in the range {fields[3]}')
        cid, ocid = names[comp][0], names[orig][0]
        edges[cid].add(ocid)
        rows[cid].append((where, (comp, fpath, orig), pattern, ocid, bits))
    if header is None:
        sys.exit(f'{path}: no header line')
    # a ring of declared originals would let each give up the literals the next keeps, leaving them with none
    state = {}

    def visit(c, trail):
        state[c] = 1
        for o in sorted(edges.get(c, ())):
            if state.get(o) == 1:
                ring = trail[trail.index(o):] + [o]
                sys.exit(f'{path}: declared originals go round in a ring: {" -> ".join(next(k for k, v in names.items() if v[0] == x) for x in ring)}')
            if o not in state:
                visit(o, trail + [o])
        state[c] = 2
    for c in sorted(edges):
        if c not in state:
            visit(c, [c])
    return dict(rows)


def extract(args):
    rows = read_kb(args.kb, True) if args.kb else []
    inputs = [('str', r[2]) for r in rows]
    inputs += [('str', spec) for source in args.bg or [] for _, spec in read_background(source, True)]
    inputs += [('tbl', spec) for _, spec, _ in read_refs(args.ref)]
    done = prepare(args.cache, inputs, args.jobs)
    for (kind, spec), (sha, count, _) in done.items():
        print(f'sha256:{sha}\t{spec}')
        print(f'{os.path.basename(spec)}: {count} {"strings" if kind == "str" else "tables"}', file=sys.stderr)


# --------------------------------------------------------------------------- build

def record_ranges(counts):
    """[(first, past the last) first hash byte] ranges of at most RECORDS_PER_RANGE records, given the number
    per byte. A byte with more than that is a range of its own."""
    out, first, size = [], 0, 0
    for part, n in enumerate(counts):
        if part > first and size + n > RECORDS_PER_RANGE:
            out.append((first, part))
            first, size = part, 0
        size += n
    out.append((first, len(counts)))
    return out


def read_range(groups, ends, first, last):
    """{record: [(component id, version mask)]} for the first hash bytes in [first, last) over the groups
    [(component id, has versions, [entry path])]."""
    records = {}
    for cid, versioned, entries in groups:
        masks = {}
        for bit, entry in enumerate(entries):
            a, b = ends[entry][first - 1] if first else 0, ends[entry][last - 1]
            if a == b:
                continue
            with open(entry, 'rb') as f:
                f.seek(BODY_AT['str'] + RECORD_BYTES * a)
                chunk = f.read(RECORD_BYTES * (b - a))
            value = 1 << bit if versioned else 0
            for i in range(0, len(chunk), RECORD_BYTES):
                r = chunk[i:i + RECORD_BYTES]
                masks[r] = masks.get(r, 0) | value
        for r, mask in masks.items():
            records.setdefault(r, []).append((cid, mask))
    return records


def insert_range(con, records):
    """Fill str and strv with one range in key order; returns the number of distinct literals in it."""
    # A row is keyed by the hash and the length together, so two literals whose hashes collide but whose
    # lengths differ keep their own rows. Two of the same length would credit each other's owners;
    # neither is kept.
    keys = sorted(records)
    clash = {b[:12] for a, b in zip(keys, keys[1:]) if a[:12] == b[:12]}
    for k in sorted(clash):
        print(f'string key collision, dropped: {k[:8].hex()} length {int.from_bytes(k[8:], "big")}', file=sys.stderr)
    for r in keys:
        if r[:12] in clash:
            continue
        h, n = r[:8], int.from_bytes(r[8:12], 'big')
        owners = sorted(records[r])
        # One literal at a time, so the order of the inserts, and with it the file, does not depend on the ranges.
        con.execute('INSERT INTO str VALUES (?,?,?)', (h, n, ','.join(str(c) for c, _ in owners)))
        con.executemany('INSERT INTO strv VALUES (?,?,?,?)', [(h, n, c, mask_value(m)) for c, m in owners if m])
    return len(keys)


# Folders that hold the sources of other projects by convention.
VENDOR_DIRS = frozenset(b'deps third_party third-party thirdparty 3rdparty vendor vendored bundled external extern subprojects'.split())
# Folder names a project uses for its own code; a match below one of them does not make the folder a copy.
GENERIC_DIRS = frozenset(b'src source sources lib libs include inc common'.split())
FILE_MIN_STRINGS = 3      # a source file with fewer literals is never matched with another
FILE_SHARE = 0.5          # part of a file's literals that another file must have for the two to match
NAMED_SHARE = 0.9         # part of a file's literals that the component its path names must have when no file of its name matches
FOLDER_SHARE = 0.5        # part of the literals of a folder's files that its copies give up for the whole folder to be a copy
POSTING_CAP = 256         # a literal that files of one name have in more components than this proposes no match
FORK_FILES = 10           # two components with this many matching files at the same path share a source tree,
FORK_SHARE = 0.5          # and so do two with this part of the files of the smaller one's largest release
MATCH_BUCKETS = 64


def strip_top(paths):
    """The length of the folder every path starts with (`name-1.0/`), or 0."""
    first = {p.split(b'/', 1)[0] for p in paths if b'/' in p}
    return len(next(iter(first))) + 1 if len(first) == 1 and all(b'/' in p for p in paths) else 0


def copy_folders(files):
    """Folders of one release named as a vendor folder."""
    out = set()
    for path, _ in files:
        parts = path.split(b'/')[:-1]
        for k, part in enumerate(parts):
            if part.lower() in VENDOR_DIRS:
                out.add(b'/'.join(parts[:k + 1]) + b'/'); break
    return out


def under(path, folders):
    return any(path.startswith(f) for f in folders)


def read_release_files(path, sha):
    """(files [(path, positions)], markers, record keys) of the string entry at `path`, or None for an entry of
    format 2, which has no files. The entry is checked again, as it is read again."""
    with open(path, 'rb') as f:
        data = f.read()
    if data[:8] == CACHE_MAGIC['str2']:
        return None
    got = check_entry(data, sha, 'str')
    if got is None:
        raise CacheError(f'the cache entry {path} changed after it was checked; extract it again')
    files, markers = got
    at, n = BODY_AT['str'], entry_counts(data)[-1]
    keys = [data[at + RECORD_BYTES * i:at + RECORD_BYTES * i + 8] for i in range(n)]
    return files, markers, keys


def find_copies(where, groups, work, names, declared=None):
    """({(component id, version bit): (folders, [(file, copy folder, other component)])} of what each release
    holds of other projects, {(component id, version bit): entry path} to read each release's own records from).

    A source file of one component is a copy of a file of another component or background package when the other's
    path is the end of its path below more folders (`mbedtls/library/ssl_tls.c` against `library/ssl_tls.c`), or
    it sits under a folder named after the other, and the other has at least FILE_SHARE of its literals. A file
    whose path names another component, with no file of that name in it (zlib joined into `lib/zlib.c`), is a copy
    when a release of that component keeps NAMED_SHARE of its literals by the rules above (match_named); a literal
    that this would leave with none of the components that kept it stays with those whose paths name each other in
    a ring (ring_owners). The path says which way the code went: a project keeps its own files where its own
    release has them. Two files that each are the other's copy by that rule are neither. Files at the same path in
    two components (a fork, a renamed project, two projects of one source tree) are no copy either way, so their
    shared strings stay shared. Two components with FORK_FILES such paths, or with FORK_SHARE of the files of the
    smaller one, share a source tree and keep all they share, unless the paths all sit in one folder not named in
    GENERIC_DIRS, which is a third project both copied. A copy gives up the literals the file it copies has; a
    literal only the copy has (a local change, or code of its own next to the copied lines) stays. A folder whose
    copies give up FOLDER_SHARE of the literals of all its files, or one named as a vendor folder, is left out,
    but gives up only the literals the projects its files copy have, or for a vendor folder another component
    has (give_back). Literals rather than files are counted, so many small headers neither hide a
    copied library nor make a few copied files outweigh the code of its own beside them. A literal a release has
    in a file it keeps stays. Every release is decided on its own, also when two releases are read from one
    tarball. Releases of format 2, which have no files, are taken as all their own. Then the files of a
    `declared` row (read_declared) give up the literals the original component keeps (declared_drop); the
    original is decided first. Last, a literal that every release holding it gave up goes back to the releases
    on the ring of ways it went round, so every literal keeps an owner."""
    releases = [(cid, versioned, bit, sha) for cid, versioned, shas in groups for bit, sha in enumerate(shas)]
    own = {(cid, bit): where[sha] for cid, _, bit, sha in releases}
    buckets = [open(os.path.join(work, f'match-{i:02d}'), 'wb') for i in range(MATCH_BUCKETS)]
    named = [open(os.path.join(work, f'named-{i:02d}'), 'wb') for i in range(MATCH_BUCKETS)]
    by_name = collections.defaultdict(list)
    for c in sorted(names):
        by_name[names[c].split(':')[-1].lower().encode()].append(c)
    found, largest = {}, collections.Counter()
    try:
        for cid, versioned, bit, sha in releases:
            got = read_release_files(where[sha], sha)
            if got is None:
                continue
            files, _, keys = got
            folders = copy_folders(files)
            if versioned:
                found[cid, bit] = [folders, {}]
            matchable = 0
            for no, (path, pos) in enumerate(files):
                if len(pos) < FILE_MIN_STRINGS or under(path, folders):
                    continue
                matchable += 1
                base = path.rsplit(b'/', 1)[-1]
                body = sorted({keys[i] for i in pos})
                buckets[hashlib.sha256(base).digest()[0] % MATCH_BUCKETS].write(
                    struct.pack('<IIIHI', cid, bit, no, len(path), len(body)) + path + b''.join(body))
                if versioned:
                    for ocid in sorted({o for n in named_parts(path) for o in by_name.get(n, ())} - {cid}):
                        named[ocid % MATCH_BUCKETS].write(struct.pack('<IIIIHI', ocid, cid, bit, no, len(path), len(body)) + path + b''.join(body))
            largest[cid] = max(largest[cid], matchable)
            del keys
    finally:
        for f in buckets + named:
            f.close()
    # A file's matches are all in the bucket of its name, so each bucket is reduced to its result at once.
    copies, same, capped = [], collections.defaultdict(set), [0, 0, 0]
    for i in range(MATCH_BUCKETS):
        bucket = os.path.join(work, f'match-{i:02d}')
        capped = [a + b for a, b in zip(capped, match_bucket(bucket, names, copies, same))]
        os.remove(bucket)
    if capped[0]:
        print(f'copies: {capped[0]} literals are in files of their name in more than {POSTING_CAP} components and '
              f'propose no match; {capped[1]} files hold one, {capped[2]} of them were compared with no other file', file=sys.stderr)
    forks = {pair for pair, paths in same.items() if one_tree(paths, min(largest[pair[0]], largest[pair[1]]))}
    for a, b in sorted(forks):
        print(f'same source tree: {names[a]} and {names[b]} ({len(same[a, b])} files at the same path)', file=sys.stderr)
    take(copies, forks, found, False)
    of_release = collections.defaultdict(list)
    for cid, _, bit, sha in releases:
        of_release[cid].append((bit, sha))
    named_copies = []
    for i in range(MATCH_BUCKETS):
        bucket = os.path.join(work, f'named-{i:02d}')
        match_named(bucket, of_release, where, found, forks, named_copies)
        os.remove(bucket)
    # two components whose paths each name the other (z/ in a, a.c in z) say nothing about the way
    pairs = {(cid, o[0][1]) for cid, _, o in named_copies}
    merged = collections.defaultdict(list)
    for cid, members, options in named_copies:
        if (options[0][1], cid) not in pairs:
            merged[cid, tuple(members)] += options
    earlier = {r: set(copied) for r, (_, copied) in found.items()}
    # a match by file name comes first, so the one by the name of a folder or file only adds files
    take([(cid, list(members), options) for (cid, members), options in sorted(merged.items())], forks, found, True)
    # the releases each option that passed took the file's literals for, each with its own mask
    passed = collections.defaultdict(dict)
    for (cid, members), options in merged.items():
        options = [(o[1], o[4]) for o in options if (min(cid, o[1]), max(cid, o[1])) not in forks]
        for bit, no in members:
            if (cid, bit) in found and no not in earlier[cid, bit]:
                passed[cid, bit][no] = options
    restore = ring_owners(releases, where, found, earlier, passed)
    out, sha_of = {}, {(cid, bit): sha for cid, _, bit, sha in releases}
    declared = declared or {}
    # the original of a declared row is decided first, so a copy gives up only what the original keeps at the end
    depth, owned, tally = {}, {}, {}
    def deep(c):
        if c not in depth:
            depth[c] = 1 + max((deep(o) for *_, o, _ in declared.get(c, ())), default=-1)
        return depth[c]
    for c in declared:
        deep(c)
        for _, _, _, o, _ in declared[c]:
            owned.setdefault(o, set())
    for cid, _, bit, sha in releases:
        if cid in owned and (cid, bit) not in found:
            owned[cid] |= release_keys(where[sha])
    origin_of = {row: ocid for c in declared for row, _, _, ocid, _ in declared[c]}
    drops = {}
    for (cid, bit), (folders, copied) in sorted(found.items(), key=lambda x: (depth.get(x[0][0], 0), x[0])):
        sha = sha_of[cid, bit]
        files, _, keys = read_release_files(where[sha], sha)
        vendor = set(folders)
        if (cid, bit) in restore:
            back = restore[cid, bit]
            before = release_keep(files, keys, folders, {no: c for no, c in copied.items() if no in earlier[cid, bit]})[1]
        folders, keep = release_keep(files, keys, folders, copied)
        held = set()
        if (cid, bit) in restore:
            held = {i for i in before if keys[i] in back}
            keep.update(held)
            print(f'copies: {names[cid]} {bit}: {len(back)} strings kept on a ring of names', file=sys.stderr)
        mine = [(row, {no for no, (p, _) in enumerate(files) if pattern.match(p)}, owned[ocid])
                for row, _, pattern, ocid, bits in declared.get(cid, ()) if bit in bits]
        given = {}
        if mine:
            given = declared_drop(files, keys, folders, copied, keep, held, mine)
            for row, nos, _ in mine:
                t = tally.setdefault(row, [0, 0, 0, 0, 0])
                t[0] += 1; t[1] += bool(nos); t[2] += len(nos); t[3] += bool(given[row]); t[4] += len(given[row])
                keep -= given[row]
        if cid in owned:
            owned[cid].update(keys[i] for i in keep)
        out[cid, bit] = (sorted(folders), sorted((no, root, ocid) for no, (root, ocid, _) in copied.items()))
        if len(keep) == len(keys):
            continue
        drops[cid, bit] = drop_origins(files, keys, vendor, folders, copied, keep,
                                       [(nos, origin_of[row], given[row]) for row, nos, _ in mine])
        own[cid, bit] = os.path.join(work, f'{cid}-{bit}.own')
        write_own(where[sha], own[cid, bit], keep)
        whom = collections.Counter(names[y] for _, y, _ in copied.values())
        print(f'copies: {names[cid]} {bit}: {len(keep)} of {len(keys)} strings kept; folders '
              f'{b" ".join(sorted(folders)).decode("utf-8", "replace") or "-"}; files of '
              f'{", ".join(f"{k} {v}" for k, v in sorted(whom.items())) or "-"}', file=sys.stderr)
    for c in sorted(declared):
        for row, (comp, fpath, orig), _, _, bits in declared[c]:
            checked, with_files, files_in, giving, given = tally.get(row, (0, 0, 0, 0, 0))
            if not files_in:
                sys.exit(f'{row}: no file of the {len(bits)} releases of {comp} in its range has the path {fpath}')
            print(f'declared copy {comp} {fpath} of {orig}: {given} strings given up in {giving} releases; '
                  f'{files_in} files in {with_files} of {checked} releases checked', file=sys.stderr)
    back = give_back(releases, where, own, drops)
    for (cid, bit), ks in sorted(back.items()):
        sha = sha_of[cid, bit]
        kept = release_keys(own[cid, bit]) | ks
        write_own(where[sha], own[cid, bit], [i for i, k in enumerate(read_release_files(where[sha], sha)[2]) if k in kept])
        print(f'copies: {names[cid]} {bit}: {len(ks)} strings given back, as no project they went to has them '
              f'or keeps them', file=sys.stderr)
    return out, own


def declared_drop(files, keys, folders, copied, keep, held, rows):
    """{row: positions in `keep` its files give up} of one release and its declared rows [(row, files, literal keys
    the original keeps)]. A declared file gives up the literals its original keeps; a literal stays when another
    file the release keeps has it too, or a ring of names holds it (`held`). A literal in the files of two rows
    counts for both."""
    def kept(no):
        pos = files[no][1]
        if no not in copied:
            return set(pos)
        gone = given_keys(files, keys, no, copied[no][2])
        return {i for i in pos if keys[i] not in gone}
    out = {row: set() for row, _, _ in rows}
    held = set(held)
    gives = collections.defaultdict(list)
    for row, nos, owned in rows:
        for no in nos:
            gives[no].append((row, owned))
    for no, (p, pos) in enumerate(files):
        if not pos or under(p, folders):
            continue
        if no not in gives:
            held |= kept(no)
            continue
        for i in kept(no):
            if not any(keys[i] in owned for _, owned in gives[no]):
                held.add(i)
    for no in sorted(gives):
        if under(files[no][0], folders):
            continue
        for i in kept(no):
            if i in keep and i not in held:
                for row, owned in gives[no]:
                    if keys[i] in owned:
                        out[row].add(i)
    return out


def write_own(entry, path, positions):
    """Write to `path` the string entry `entry` with only the records at `positions`."""
    with open(entry, 'rb') as f:
        data = f.read()
    at = BODY_AT['str']
    records = [data[at + RECORD_BYTES * i:at + RECORD_BYTES * (i + 1)] for i in sorted(positions)]
    counts = [0] * PARTS
    for r in records:
        counts[r[0]] += 1
    with open(path, 'wb') as f:
        f.write(data[:COUNTS_AT] + struct.pack(f'<{PARTS}I', *itertools.accumulate(counts)) + bytes(32) + b''.join(records))


def drop_origins(files, keys, vendor, folders, copied, keep, rows):
    """{components the literals were given up to: their keys joined} of one release, for every literal not in
    `keep`. A folder left out gives its literals up to the components its copied files copy, a vendor folder to
    any other (0); a copied file to the component it copies; a file of a declared row [(files, original, positions
    given up)] to the original."""
    gives = {f: frozenset([0]) if f in vendor else frozenset(o for root, o, _ in copied.values() if root == f) for f in folders}
    origins = collections.defaultdict(set)
    for no, (p, pos) in enumerate(files):
        if not pos:
            continue
        inside = [gives[f] for f in folders if p.startswith(f)]
        if inside:
            for i in pos:
                if i not in keep:
                    origins[i].update(*inside)
            continue
        if no in copied:
            gone = given_keys(files, keys, no, copied[no][2])
            for i in pos:
                if i not in keep and keys[i] in gone:
                    origins[i].add(copied[no][1])
        for nos, o, given in rows:
            if no in nos:
                for i in pos:
                    if i in given:
                        origins[i].add(o)
    by = collections.defaultdict(list)
    for i in range(len(keys)):
        if i not in keep:
            by[frozenset(origins.get(i, ()))].append(keys[i])
    return {to: b''.join(sorted(ks)) for to, ks in by.items()}


def split_keys(blob):
    return [blob[i:i + 8] for i in range(0, len(blob), 8)]


def give_back(releases, where, own, drops):
    """{(component id, version bit): literal keys} to give back so that a release gives up only literals a component
    it gave them up to has, and every literal still has a component that keeps it. `drops` {(component id, version
    bit): drop_origins of the release}, `own` the entry each release's records are read from.

    A literal given up to components none of whose releases has it (a file of a folder left out that is not in the
    project the folder copies) goes back to that release. A literal given up to any other component (a vendor
    folder) goes back unless another component has it. A literal no component keeps after that, as every release
    that has it gave it up to another that has it, goes back to the releases of each ring of such ways that leads
    nowhere else."""
    of_comp = collections.defaultdict(list)
    for cid, _, bit, _ in releases:
        of_comp[cid].append(bit)
    sha_of = {(cid, bit): sha for cid, _, bit, sha in releases}
    by_origin, anywhere = collections.defaultdict(set), set()
    for groups in drops.values():
        for to, blob in groups.items():
            for o in to:
                if o:
                    by_origin[o].update(split_keys(blob))
                else:
                    anywhere.update(split_keys(blob))
    has = {}
    for o in sorted(by_origin):
        has[o] = set()
        for bit in of_comp[o]:
            has[o] |= by_origin[o] & release_keys(where[sha_of[o, bit]])
    del by_origin
    holders = collections.defaultdict(set)
    for cid, _, bit, sha in releases if anywhere else ():
        for k in release_keys(where[sha]).intersection(anywhere):
            holders[k].add(cid)
    del anywhere
    def held(k, to, cid):
        return any(k in has[o] for o in to if o) or (0 in to and bool(holders[k] - {cid}))
    out, lost = collections.defaultdict(set), set()
    for r, groups in sorted(drops.items()):
        for to, blob in groups.items():
            for k in split_keys(blob):
                if held(k, to, r[0]):
                    lost.add(k)
                else:
                    out[r].add(k)
    for cid, _, bit, _ in releases:
        if not lost:
            break
        lost.difference_update(release_keys(own[cid, bit]))
        lost.difference_update(out.get((cid, bit), ()))
    if lost:
        ways = collections.defaultdict(list)
        for r, groups in sorted(drops.items()):
            for to, blob in groups.items():
                for k in split_keys(blob):
                    if k in lost:
                        ways[k].append((r, to))
        for k in sorted(ways):
            for r in ring_ends(ways[k]):
                out[r].add(k)
    return dict(out)


def ring_ends(ways):
    """The releases of [(release, components it gave a literal up to, 0 for any other)] on a ring of ways that
    leads to no release off it: every release that has the literal gave it up, so each way ends on the ring."""
    edges = {r: {x for x, _ in ways if x[0] != r[0] and (0 in to or x[0] in to)} for r, to in ways}
    def reach(r):
        seen, todo = set(), list(edges[r])
        while todo:
            x = todo.pop()
            if x not in seen:
                seen.add(x); todo.extend(edges[x])
        return seen
    seen = {r: reach(r) for r in edges}
    return sorted(r for r in edges if r in seen[r] and all(r in seen[x] for x in seen[r]))


def take(copies, forks, found, after):
    """Record in `found` the copies [(component, [(version bit, file)], options)] of match_bucket or match_named,
    each as the copy of its best option; with `after`, a file already taken stays as it was."""
    for cid, members, options in copies:
        options = [o for o in options if (min(cid, o[1]), max(cid, o[1])) not in forks]
        if not options:
            continue
        best = min(options, key=lambda o: (-o[0], o[1], o[2]))
        ocid, root = best[1], best[2]
        mask = 0
        for o in options:
            mask |= o[3]
        for bit, no in members:
            if (cid, bit) in found:
                if after:
                    found[cid, bit][1].setdefault(no, (root, ocid, mask))
                else:
                    found[cid, bit][1][no] = (root, ocid, mask)


def given_keys(files, keys, no, mask):
    """The literal keys file `no` gives up by its mask."""
    bits = bin(mask)[:1:-1]
    return {k for j, k in enumerate(sorted({keys[i] for i in files[no][1]})) if j < len(bits) and bits[j] == '1'}


def release_keep(files, keys, folders, copied):
    """(folders left out, positions of the records kept) of one release with its vendor folders and its copied
    files {file: (copy folder, other component, mask)}."""
    folders = set(folders)
    roots = collections.defaultdict(set)
    for no, (root, _, _) in copied.items():
        if root and root.rstrip(b'/').rsplit(b'/', 1)[-1].lower() not in GENERIC_DIRS:
            roots[root].add(no)
    gone = {no: given_keys(files, keys, no, mask) for no, (_, _, mask) in copied.items()}
    for root, nos in sorted(roots.items()):
        inside = [no for no, (p, pos) in enumerate(files) if pos and p.startswith(root) and not under(p, folders)]
        held = {keys[i] for no in inside for i in files[no][1]}
        given = set().union(*(gone[no] for no in inside if no in nos))
        if held and len(given) >= FOLDER_SHARE * len(held):
            folders.add(root)
    keep = set()
    for no, (p, pos) in enumerate(files):
        if under(p, folders):
            continue
        if no in copied:
            keep.update(i for i in pos if keys[i] not in gone[no])
        else:
            keep.update(pos)
    return folders, keep


def release_keys(path):
    """The literal keys of the string entry at `path`, of either format."""
    with open(path, 'rb') as f:
        data = f.read()
    at = BODY_AT['str']
    return {data[at + RECORD_BYTES * i:at + RECORD_BYTES * i + 8] for i in range(entry_counts(data)[-1])}


def ring_owners(releases, where, found, earlier, passed):
    """{(component id, version bit): literal keys} to give back to releases so that every literal the rules
    before the name rule leave with a component still has one after it.

    A literal is lost only when every component that kept it gave it up by the name rule to another that kept
    it, so the paths that name each other close a ring (a.c in b, b.c in c, c.c in a). Like two components whose
    paths name each other, a ring says nothing about the way: every release on it keeps the literal. A ring goes
    from release to release: a file of one release leads to each release of the component its path names that
    has the share of the file's literals and keeps the literal. A release that only names one on the ring still
    gives it up, and so does one whose path names a component on it that does not have the share, also when
    another release of its component is on the ring.
    `earlier` {(component id, version bit): files copied before the name rule}; `passed` {(component id, version
    bit): {file: [(other component, [(version bit, mask)])]}} every release a file copied by the name rule
    matched, with the literals of the file that release keeps."""
    def before(files, keys, folders, copied, r):
        return release_keep(files, keys, folders, {no: c for no, c in copied.items() if no in earlier[r]})[1]

    givers = sorted(r for r, (_, copied) in found.items() if set(copied) - earlier[r])
    sha_of = {(cid, bit): sha for cid, _, bit, sha in releases}
    # every literal given up by name, a release that keeps it elsewhere included; those go below
    lost, targets = set(), set()
    for r in givers:
        files, _, keys = read_release_files(where[sha_of[r]], sha_of[r])
        for no, (_, ocid, mask) in found[r][1].items():
            if no not in earlier[r]:
                lost.update(given_keys(files, keys, no, mask))
                targets.add(ocid)
        del files, keys
    # the releases that took a literal mostly still keep it, so they go first and the loop ends early
    for cid, _, bit, sha in sorted(releases, key=lambda x: (x[0] not in targets, x[0], x[2])):
        if not lost:
            return {}
        held = release_keys(where[sha])
        if lost.isdisjoint(held):
            continue
        if (cid, bit) in found and (found[cid, bit][0] or found[cid, bit][1]):
            files, _, keys = read_release_files(where[sha], sha)
            held = {keys[i] for i in release_keep(files, keys, *found[cid, bit])[1]}
            del files, keys
        lost.difference_update(held)
    if not lost:
        return {}
    holders, ways = collections.defaultdict(set), collections.defaultdict(lambda: collections.defaultdict(set))
    for r in givers:
        files, _, keys = read_release_files(where[sha_of[r]], sha_of[r])
        folders, copied = found[r]
        for i in before(files, keys, folders, copied, r):
            if keys[i] in lost:
                holders[keys[i]].add(r)
        for no, options in passed[r].items():
            for ocid, each in options:
                for bit, mask in each:
                    for k in given_keys(files, keys, no, mask) & lost:
                        ways[k][r].add((ocid, bit))
        del files, keys
    out = collections.defaultdict(set)
    for k in sorted(lost):
        nodes = holders[k]
        edges = {r: ways[k][r] & nodes for r in nodes}
        ring = set()
        for r in sorted(nodes):
            seen, todo = set(), list(edges[r])
            while todo:
                x = todo.pop()
                if x not in seen:
                    seen.add(x); todo.extend(edges[x])
            if r in seen:
                ring.add(r)
        for r in ring or nodes:
            out[r].add(k)
    return dict(out)


def match_named(path, releases, where, found, forks, copies):
    """Match the files of one bucket with the literals of the component their path names.

    A file under a folder named after another component, or named after it itself (`lib/zlib.c` against zlib),
    is a copy of that component when one of its releases has NAMED_SHARE of the file's literals, also when no
    file of theirs has the same name: a library joined into one file, or files renamed or split. The name gives
    the way. Code of its own that only uses the component (`cups.c` of a printing tool) shares less, as its
    messages and names are its own, so the share asked for is higher than for a file of the same name. Only the
    literals a release keeps by the rules of match_bucket, as recorded in `found`, count, so a literal the other
    gave up to this file stays here; a file at a path where the other has one of its literals is no copy.
    `releases` {component: [(version bit, entry)]}. Adds to `copies` as match_bucket does, with the copy folder
    b'' and in the mask the literals of every release that has the share: a match by name alone leaves no
    folder out whole. Each option ends with [(version bit, mask)] of those releases one by one."""
    files = collections.defaultdict(list)
    with open(path, 'rb') as f:
        data = f.read()
    p = 0
    while p < len(data):
        ocid, cid, bit, no, size, n = struct.unpack_from('<IIIIHI', data, p); p += 22
        fpath = data[p:p + size]; p += size
        files[ocid, cid, fpath, data[p:p + 8 * n]].append((bit, no)); p += 8 * n
    del data
    for ocid, group in itertools.groupby(sorted(files.items()), key=lambda e: e[0][0]):
        group = [(cid, fpath, [keys[i:i + 8] for i in range(0, len(keys), 8)], members)
                 for (_, cid, fpath, keys), members in group if (min(cid, ocid), max(cid, ocid)) not in forks]
        if not group:
            continue
        wanted = {k for _, _, ks, _ in group for k in ks}
        at = {fpath for _, fpath, _, _ in group}
        # bit r of in_release[k]: the r-th release of the other keeps literal k; at_path: literals it has at a path
        in_release, at_path = collections.defaultdict(int), collections.defaultdict(set)
        for r, (bit, sha) in enumerate(releases[ocid]):
            got = read_release_files(where[sha], sha)
            if got is None:
                continue
            ofiles, _, okeys = got
            for opath, pos in ofiles:
                if opath in at:
                    at_path[opath].update(okeys[i] for i in pos)
            if (ocid, bit) in found:
                kept = {okeys[i] for i in release_keep(ofiles, okeys, *found[ocid, bit])[1]}
            else:
                kept = okeys
            for k in wanted.intersection(kept):
                in_release[k] |= 1 << r
            del got, ofiles, okeys, kept
        for cid, fpath, ks, members in group:
            need = max(FILE_MIN_STRINGS, NAMED_SHARE * len(ks))
            if not at_path[fpath].isdisjoint(ks) or sum(1 for k in ks if in_release.get(k)) < need:
                continue
            per = collections.Counter()
            for k in ks:
                m = in_release.get(k, 0)
                while m:
                    per[(m & -m).bit_length() - 1] += 1
                    m &= m - 1
            close = [r for r, n in per.items() if n >= need]
            if not close:
                continue
            these = sum(1 << r for r in close)
            mask = int(''.join('1' if in_release.get(k, 0) & these else '0' for k in reversed(ks)), 2)
            each = tuple((releases[ocid][r][0], int(''.join('1' if in_release.get(k, 0) >> r & 1 else '0' for k in reversed(ks)), 2))
                         for r in sorted(close))
            copies.append((cid, sorted(members), [(max(per[r] for r in close), ocid, b'', mask, each)]))


def one_tree(paths, smaller):
    """Whether two components with matching files at these paths share a source tree; `smaller` is the number of
    files the smaller one's largest release could match."""
    if len(paths) < FORK_FILES and (len(paths) < FILE_MIN_STRINGS or len(paths) < FORK_SHARE * smaller):
        return False
    # files that all sit in one folder (zlib/ in two programs) are a project both copied, not one tree
    common = itertools.takewhile(lambda parts: len(set(parts)) == 1, zip(*(p.split(b'/')[:-1] for p in paths)))
    return all(parts[0].lower() in GENERIC_DIRS for parts in common)


def named_parts(path):
    """The names a path gives to a project it may hold: every folder (`zlib/`, `expat-2.5.0/`) and the file name
    without its extension (`zlib.c`), whole and up to each `-` or `_`, in lower case."""
    parts = path.lower().split(b'/')
    parts[-1] = parts[-1].rsplit(b'.', 1)[0]
    return {part[:i] for part in parts for i in range(1, len(part) + 1) if i == len(part) or part[i:i + 1] in (b'-', b'_')}


def named_after(path, name):
    """The folder of `path` named after component `name` (`zlib/`, `expat-2.5.0/`), or None."""
    name = name.lower().encode()
    parts = path.split(b'/')[:-1]
    for k, part in enumerate(parts):
        part = part.lower()
        if part == name or (part.startswith(name) and part[len(name):len(name) + 1] in (b'-', b'_')):
            return b'/'.join(parts[:k + 1]) + b'/'
    return None


def copy_root(path, other, name):
    """The folder under which `path` holds a copy of the file `other` of component `name`, or None: the path
    ends with the other path below more folders, or sits under a folder named after the component.
    The same path in both is no copy."""
    if path == other:
        return None
    if path.endswith(b'/' + other):
        return path[:len(path) - len(other)]
    return named_after(path, name)


def match_bucket(path, names, copies, same):
    """Match the files of one bucket with the files of the same name in other components.

    Files with the same component, path and literals (one file in many releases) are matched once. Adds to
    `copies` [(component, [(version bit, file)], [(shared, other component, copy folder, mask)])] each file that
    is a copy, with one option per component it may be a copy of; bit j of the mask is set when the other has
    the j-th of the file's literal keys in byte order. Adds to `same` {(component, component): {path}} the
    paths at which two components have matching files of which neither is a copy. Returns (literals in files
    of the name in more than POSTING_CAP components, files that hold one, files of those compared with no
    file of another component), as such a literal proposes no match."""
    reps = collections.defaultdict(list)
    with open(path, 'rb') as f:
        data = f.read()
    p = 0
    while p < len(data):
        cid, bit, no, size, n = struct.unpack_from('<IIIHI', data, p); p += 18
        fpath = data[p:p + size]; p += size
        reps[fpath.rsplit(b'/', 1)[-1], cid, fpath, data[p:p + 8 * n]].append((bit, no)); p += 8 * n
    del data
    capped_keys = capped_files = alone = 0
    for _, group in itertools.groupby(sorted(reps.items()), key=lambda e: e[0][0]):
        group = [(cid, fpath, [keys[i:i + 8] for i in range(0, len(keys), 8)], members)
                 for (_, cid, fpath, keys), members in group]
        sets = [frozenset(g[2]) for g in group]
        holders = collections.defaultdict(list)
        for j, ks in enumerate(sets):
            for k in ks:
                holders[k].append(j)
        capped = {k for k, js in holders.items() if len({group[j][0] for j in js}) > POSTING_CAP}
        capped_keys += len(capped)

        def copy_of(j, o, shared):
            """The copy folder if file j is a copy of file o: the other file has FILE_SHARE of this file's
            literals and the path says this one is below the other. None for the same path."""
            if group[j][1] == group[o][1] or shared < FILE_MIN_STRINGS or shared < FILE_SHARE * len(group[j][2]):
                return None
            return copy_root(group[j][1], group[o][1], names[group[o][0]].split(':')[-1])

        best = collections.defaultdict(dict)
        for j, (cid, fpath, ks, members) in enumerate(group):
            seen = set()
            for k in ks:
                if k not in capped:
                    seen.update(holders[k])
            others = [o for o in sorted(seen) if group[o][0] != cid]
            if not capped.isdisjoint(ks):
                capped_files += len(members)
                alone += 0 if others else len(members)
            for o in others:
                shared = len(sets[j] & sets[o])
                root = copy_of(j, o, shared)
                # two files that each look like the copy of the other (a/f.c in z, z/f.c in a) say nothing about the way
                if root is None or copy_of(o, j, shared) is not None:
                    continue
                ocid = group[o][0]
                mask = int(''.join('1' if k in sets[o] else '0' for k in reversed(ks)), 2)
                have = best[j].get(ocid)
                if have is None:
                    best[j][ocid] = (shared, root, mask)
                else:
                    top = min((have[0], have[1]), (shared, root), key=lambda x: (-x[0], x[1]))
                    best[j][ocid] = (top[0], top[1], have[2] | mask)
        for j, options in sorted(best.items()):
            copies.append((group[j][0], sorted(group[j][3]), sorted((sh, oc, root, mask) for oc, (sh, root, mask) in options.items())))
        # Same-path matches are found once copies are known and kept per path, not per pair of files.
        at = collections.defaultdict(list)
        for j, g in enumerate(group):
            if j not in best:
                at[g[1]].append(j)
        for fpath, js in at.items():
            if len(js) < 2:
                continue
            here = set(js)
            for j in js:
                # A match needs a shared literal under the cap, so only files holding one are compared.
                partners = set()
                for k in group[j][2]:
                    if k not in capped:
                        partners.update(o for o in holders[k] if o > j and o in here)
                for o in sorted(partners):
                    pair = tuple(sorted((group[j][0], group[o][0])))
                    if pair[0] == pair[1] or fpath in same.get(pair, ()):
                        continue
                    shared = sets[j] & sets[o]
                    # Either file has FILE_SHARE of its literals in the other, so the answer is the same from both sides.
                    if (len(shared) >= FILE_MIN_STRINGS and len(shared) >= FILE_SHARE * min(len(sets[j]), len(sets[o]))
                            and not capped.issuperset(shared)):
                        same[pair].add(fpath)
    return capped_keys, capped_files, alone


def write_strings(con, groups):
    """Fill str and strv from the groups [(component id, has versions, [entry path])]; returns the number of
    distinct literals."""
    ends = {}
    for _, _, entries in groups:
        for entry in entries:
            with open(entry, 'rb') as f:
                ends[entry] = entry_counts(f.read(BODY_AT['str']))
    totals = [sum(column) for column in zip(*(ends[e] for _, _, entries in groups for e in entries))]
    counts = [b - a for a, b in zip([0] + totals, totals)] if totals else [0] * PARTS
    # The records of a range are released when insert_range returns, before the next range is read.
    return sum(insert_range(con, read_range(groups, ends, first, last)) for first, last in record_ranges(counts))


def build(args):
    folder = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(folder, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder) as work:
        new = os.path.join(work, 'kb.sqlite3')
        assemble(args, args.cache or os.path.join(work, 'cache'), new)
        check_database(new)
        os.replace(new, args.out)


def check_database(path):
    """Stop unless the file just written is a sound database that the reader opens."""
    kb = KnowledgeBase(path)
    result = kb.con.execute('PRAGMA quick_check').fetchone()[0]
    kb.con.close()
    if result != 'ok':
        sys.exit(f'the database just written is damaged: {result}')


def assemble(args, cache, out):
    """Write the database to `out`, reading into the cache first whatever it does not hold yet."""
    rows = read_kb(args.kb, bool(args.cache))
    purls, sources = {}, []
    for comp, _, _, _, purl in rows:
        if not purl:
            continue
        if not PURL_BASE.match(purl):
            sys.exit(f'{args.kb}: purl of {comp} must be a package URL without a version, qualifiers or subpath: {purl}')
        if purls.setdefault(comp, purl) != purl:
            sys.exit(f'{args.kb}: {comp} has two purls: {purls[comp]} and {purl}')
    components = {r[0] for r in rows}
    if args.declared_copies:
        # checked before the sources are read, so a mistake in the list costs no extraction
        early = collections.defaultdict(list)
        for r in rows:
            early[r[0]].append(r[1])
        read_declared(args.declared_copies, {c: (i, 'kb') for i, c in enumerate(sorted(components), 1)}, early)
    background = []
    for source in sorted(args.bg or [], key=lambda x: (os.path.basename(os.path.normpath(x)), x)):
        for name, spec in read_background(source, bool(args.cache)):
            base = re.split(r'-\d', name, maxsplit=1)[0]
            if base in components:
                # A component's own release in the background would make every one of its strings shared,
                # so it could never score unique strings and would never be reported.
                print(f'background {name} skipped: {base} is a component', file=sys.stderr)
                continue
            background.append((base, spec))
    refs = read_refs(args.ref)
    done = prepare(cache, [('str', r[2]) for r in rows] + [('str', s) for _, s in background]
                   + [('tbl', s) for _, s, _ in refs], args.jobs)

    names, kinds = {}, {}
    versions = collections.defaultdict(list)
    releases = collections.defaultdict(list)          # component id -> [sha256], one per version bit

    def comp_id(name, kind):
        if name not in names:
            names[name] = len(names) + 1; kinds[name] = kind
        return names[name]

    rows.sort(key=lambda r: (r[0], version_key(r[1]), r[1], done['str', r[2]][0], r[3]))
    refs.sort(key=lambda r: (r[0], r[2], done['tbl', r[1]][0]))
    for comp, ver, tb, url, _ in rows:
        cid = comp_id(comp, 'kb')
        sha, count, _ = done['str', tb]
        sources.append((cid, ver, sha, url))
        versions[comp].append(ver)
        releases[cid].append(sha)
        print(f'{comp} {ver}: {count} strings', file=sys.stderr)
    versioned = set(releases)
    for base, spec in background:
        name = 'bg:' + base
        cid = comp_id(name, 'bg')
        sha, count, _ = done['str', spec]
        sources.append((cid, '', sha, ''))
        releases[cid].append(sha)
        print(f'{name}: {count} strings', file=sys.stderr)

    # Table signatures from unstripped reference builds.
    tcomp, tname = collections.defaultdict(set), {}
    for comp, spec, filename in refs:
        objs = unpack_tables(read_entry(cache, done['tbl', spec][0], 'tbl'))
        if not objs:
            print(f'no tables (stripped or not an ELF file): {spec}', file=sys.stderr)
        for name, blob in objs:
            tcomp[blob].add(comp_id(comp, 'kb')); tname.setdefault(blob, f'{comp}:{filename}:{name}')
    index, per = collections.defaultdict(list), collections.Counter()
    for blob, cs in tcomp.items():
        if len(cs) != 1:
            continue   # a table two components carry says nothing about either
        c = next(iter(cs))
        for v in byte_order_variants(blob):
            k = table_key(v)
            if k is not None:
                index[v[k:k + TABLE_KEY]].append(table_entry(v, k, c, tname[blob]))
        per[c] += 1
    dropped = collections.Counter()
    for path in (l.strip() for l in open_list(args.ref_bg)) if args.ref_bg else []:
        if not path:
            continue
        for name, c in tables_in(index, open(path, 'rb').read()).items():
            for key in list(index):
                index[key] = [e for e in index[key] if e[4] != name]
                if not index[key]:
                    del index[key]
            dropped[c] += 1
            print(f'background {os.path.basename(path)}: {name}', file=sys.stderr)

    con = sqlite3.connect(out)
    con.executescript(SCHEMA_SQL)
    rule = dict(DEFAULT_RULE)
    for k in rule:
        if getattr(args, 'rule_' + k, None) is not None:
            rule[k] = getattr(args, 'rule_' + k)
    meta = {'schema': SCHEMA, 'release': args.release, 'rule': rule, 'kernel_only': sorted(args.kernel_only or [])}
    con.executemany('INSERT INTO meta VALUES (?,?)', [(k, json.dumps(v)) for k, v in meta.items()])
    con.executemany('INSERT INTO comp VALUES (?,?,?,?)', [(i, n, kinds[n], purls.get(n)) for n, i in sorted(names.items(), key=lambda x: x[1])])
    con.executemany('INSERT OR IGNORE INTO src VALUES (?,?,?,?)', sorted(sources))
    con.executemany('INSERT INTO ver VALUES (?,?,?)', [(names[c], j, v) for c in sorted(versions) for j, v in enumerate(versions[c])])
    # Rows go in sorted, so the same inputs give the same file bytes whatever the hash seed or the machine.
    groups = [(cid, cid in versioned, shas) for cid, shas in releases.items()]
    where = {sha: entry for (kind, _), (sha, _, entry) in done.items() if kind == 'str'}
    declared = read_declared(args.declared_copies, {n: (i, kinds[n]) for n, i in names.items()}, versions) if args.declared_copies else None
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(out))) as work:
        _, own = find_copies(where, groups, work, {i: n for n, i in names.items()}, declared)
        distinct = write_strings(con, [(cid, v, [own[cid, bit] for bit in range(len(shas))]) for cid, v, shas in groups])
    rows_t = sorted((key, k, c, name, n, digest) for key, ents in index.items() for n, digest, k, c, name in ents)
    for i, (key, k, c, name, n, digest) in enumerate(rows_t, 1):
        con.execute('INSERT INTO tbl VALUES (?,?,?,?,?,?,?)', (i, c, name, k, key, n, digest))
    con.commit(); con.close()
    print(f'db: {distinct} distinct strings, {sum(1 for _ in per)} components with table signatures '
          f'({sum(per.values())} tables, {sum(dropped.values())} dropped as background)', file=sys.stderr)


# --------------------------------------------------------------------------- reading

class KnowledgeBase:
    """A built database, opened read-only."""

    def __init__(self, path):
        self.path = path
        self.con = sqlite3.connect(pathlib.Path(path).absolute().as_uri() + '?mode=ro', uri=True)
        self.meta = {k: json.loads(v) for k, v in self.con.execute('SELECT key, value FROM meta')}
        self.schema = self.meta.get('schema')
        if self.schema not in READABLE_SCHEMAS:
            raise ValueError(f'unsupported knowledge base schema {self.schema!r} (this reader knows {", ".join(map(str, READABLE_SCHEMAS))})')
        hashed = self.schema >= 2
        self._key = (lambda s: (string_key(s), len(s))) if hashed else bytes
        self.rule = dict(DEFAULT_RULE, **self.meta.get('rule', {}))
        self.release = self.meta.get('release', '')
        self.kernel_only = set(self.meta.get('kernel_only', []))
        self.comps = {i: (n, k) for i, n, k in self.con.execute('SELECT id, name, kind FROM comp')}
        self.purls = dict(self.con.execute('SELECT name, purl FROM comp WHERE purl IS NOT NULL')) if hashed else {}
        self.versions = collections.defaultdict(list)
        for c, _, v in self.con.execute('SELECT comp, idx, version FROM ver ORDER BY comp, idx'):
            self.versions[c].append(v)
        self.index = collections.defaultdict(list)
        self.table_size = {}
        if hashed:
            for c, name, k, key, n, digest in self.con.execute('SELECT comp, name, koff, key, size, sha256 FROM tbl'):
                self.index[bytes(key)].append((n, bytes(digest), k, c, name)); self.table_size[name] = n
        else:
            for c, name, k, key, data in self.con.execute('SELECT comp, name, koff, key, data FROM tbl'):
                self.index[bytes(key)].append(table_entry(bytes(data), k, c, name)); self.table_size[name] = len(data)
        self._owners = {}

    def owners_of(self, strings):
        """{string: tuple of component ids} for the strings the database knows."""
        need = [s for s in strings if s not in self._owners]
        hashed = self.schema >= 2
        for i in range(0, len(need), 500):
            chunk = need[i:i + 500]
            by_key = {self._key(s): s for s in chunk}
            if hashed:   # a row counts only when its length is the string's too
                hs = sorted({h for h, _ in by_key})
                rows = (((bytes(h), n), o) for h, n, o in self.con.execute(f'SELECT h, n, owners FROM str WHERE h IN ({",".join("?" * len(hs))})', hs))
            else:
                rows = ((bytes(k), o) for k, o in self.con.execute(f'SELECT s, owners FROM str WHERE s IN ({",".join("?" * len(by_key))})', list(by_key)))
            for k, o in rows:
                if k in by_key:
                    self._owners[by_key[k]] = tuple(int(x) for x in o.split(','))
            for s in chunk:
                self._owners.setdefault(s, ())
        return {s: self._owners[s] for s in strings if self._owners[s]}

    def _masks(self, comp, strings):
        out = {}
        for i in range(0, len(strings), 500):
            by_key = {self._key(s): s for s in strings[i:i + 500]}
            if self.schema >= 2:
                hs = sorted({h for h, _ in by_key})
                rows = (((bytes(h), n), m) for h, n, m in self.con.execute(
                    f'SELECT h, n, mask FROM strv WHERE comp = ? AND h IN ({",".join("?" * len(hs))})', [comp] + hs))
            else:
                rows = ((bytes(k), m) for k, m in self.con.execute(
                    f'SELECT s, mask FROM strv WHERE comp = ? AND s IN ({",".join("?" * len(by_key))})', [comp] + list(by_key)))
            for k, m in rows:
                if k in by_key:
                    out[by_key[k]] = int.from_bytes(m, 'big') if isinstance(m, bytes) else m
        return out

    @staticmethod
    def _credit(owners):
        """(score, unique, assigned) per component id: a string with one owner counts in full, a shared one
        goes in part to the owner that leads so far."""
        score = collections.Counter(); unique = collections.Counter(); assigned = collections.defaultdict(list); shared = []
        for s, o in owners.items():
            if len(o) == 1:
                score[o[0]] += len(s); unique[o[0]] += 1; assigned[o[0]].append(s)
            else:
                shared.append((s, o))
        for s, o in sorted(shared, key=lambda x: (len(x[1]), -len(x[0]), x[0])):
            p = max(o, key=lambda q: (score[q], -q))
            score[p] += len(s) / 5 ** (len(o) - 1); assigned[p].append(s)
        return score, unique, assigned

    def identify(self, strings):
        """{component name: {score, unique, plain_score, plain_unique, versions, n, best, latest}} for the reported
        components found in the strings. The plain_ figures leave out the strings that are only a symbol name."""
        owners = self.owners_of(strings)
        score, unique, assigned = self._credit(owners)
        plain_score, plain_unique, _ = self._credit({s: o for s, o in owners.items() if not SYMBOL_NAME.match(s.strip())})
        result = {}
        for p in score:
            name, kind = self.comps[p]
            if kind != 'kb':
                continue
            vers = self.versions[p]
            counts = [0] * len(vers)
            for s, m in self._masks(p, assigned[p]).items():
                for b in range(len(counts)):
                    if m >> b & 1:
                        counts[b] += 1
            best = max(counts) if counts else 0
            cands = [vers[b] for b in range(len(vers)) if counts[b] == best] if best else []
            result[name] = {'score': round(score[p], 1), 'unique': unique[p], 'plain_score': round(plain_score[p], 1),
                            'plain_unique': plain_unique[p], 'versions': cands, 'n': len(assigned[p]), 'best': best,
                            # the candidates reach the newest release the database has: the shipped one may be newer
                            'latest': any(self._newest_of_series(vers, c) for c in cands),
                            # the longest strings that matched, as evidence a person can check against the file
                            'sample': [t[:80] for t in (x.decode('latin-1').strip() for x in sorted(assigned[p], key=lambda x: (-len(x), x))[:12]) if t][:8]}
        return result

    @staticmethod
    def _newest_of_series(vers, cand):
        """True when no later release of the same series (every number but the last: 1.2.x) is in the database.
        A version newer than the database comes back as the last release of its own series, so the single newest
        release of the whole database is not enough to tell: 1.2.13 would read as 1.2.12 while 1.3.0 exists."""
        def series(v):   # every number but the last: 1.2.12 -> (1, 2), 1.2 -> (1,)
            nums = tuple(t[1] for t in version_key(v) if t[0] == 0)
            return nums[:max(1, len(nums) - 1)]
        i = vers.index(cand)
        return not any(series(v) == series(cand) for v in vers[i + 1:])

    def table_hits(self, data):
        """{component name: [distinct tables found, their total bytes]}."""
        hits = collections.defaultdict(lambda: [0, 0])
        for name, c in tables_in(self.index, data).items():
            n = self.comps[c][0]
            hits[n][0] += 1; hits[n][1] += self.table_size[name]
        return dict(hits)

    def strings_pass(self, h):
        """True when one identify() entry meets the string thresholds, with and without the symbol names."""
        r = self.rule
        return min(h['unique'], h['plain_unique']) >= r['unique'] and min(h['score'], h['plain_score']) >= r['score']

    def detected(self, hits, tables, kernel_file=False):
        """Names of the components reported for one file under the rule stored in the database; the string
        thresholds hold both with and without the symbol names.
        A kernel image or module reports only kernel-only components: drivers spell many messages and
        counter names through macros, so the sources do not carry them as literals and they cannot be
        put in the background, while a user-space project that shares the driver code (DPDK with the
        Intel and Broadcom drivers) has them as literals and would be credited with the kernel module."""
        r = self.rule
        out = {n for n, h in hits.items() if self.strings_pass(h)}
        out.update(n for n, (cnt, size) in tables.items() if cnt >= r['table_count'] and size >= r['table_bytes'])
        return {n for n in out if (n in self.kernel_only) == kernel_file}

    def scan_bytes(self, data, path=''):
        """(hits, tables) for the bytes of one file."""
        body, _ = string_bytes(data)
        hits = self.identify(set(PRINTABLE_RUN.findall(body)))
        tables = self.table_hits(body) if self.index else {}
        return hits, tables


def content_hash(con):
    """SHA-256 of the rows of every table in key order. Two builds from the same inputs agree on it even when
    the SQLite library that wrote them differs, which changes the file bytes but not the content."""
    h = hashlib.sha256()
    schema = json.loads(con.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()[0])
    tables = (('meta', 'key'), ('comp', 'id'), ('ver', 'comp, idx'), ('str', 's'), ('strv', 's, comp'), ('tbl', 'id')) if schema < 2 else \
        (('meta', 'key'), ('comp', 'id'), ('ver', 'comp, idx'), ('src', 'comp, version, sha256'), ('str', 'h, n'), ('strv', 'h, n, comp'), ('tbl', 'id'))
    for table, order in tables:
        h.update(table.encode())
        for row in con.execute(f'SELECT * FROM {table} ORDER BY {order}'):
            h.update(repr(row).encode())
    return h.hexdigest()


def info(args):
    kb = KnowledgeBase(args.db)
    print(json.dumps({'release': kb.release, 'content_sha256': content_hash(kb.con), 'rule': kb.rule, 'kernel_only': sorted(kb.kernel_only),
                      'components': {kb.comps[c][0]: {'versions': len(v), 'first': v[0], 'last': v[-1]} for c, v in kb.versions.items()},
                      'background': sum(1 for n, k in kb.comps.values() if k == 'bg'), 'table_signatures': len(kb.table_size),
                      'schema': kb.schema, 'purls': kb.purls,
                      'sources': kb.con.execute('SELECT count(*) FROM src').fetchone()[0] if kb.schema >= 2 else 0},
                     indent=2, ensure_ascii=False))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    e = sub.add_parser('extract'); e.add_argument('--cache', required=True); e.add_argument('--jobs', type=int, default=1)
    e.add_argument('--kb'); e.add_argument('--bg', action='append'); e.add_argument('--ref')
    b = sub.add_parser('build'); b.add_argument('--kb', required=True); b.add_argument('--bg', action='append')
    b.add_argument('--cache'); b.add_argument('--jobs', type=int, default=1)
    b.add_argument('--ref'); b.add_argument('--ref-bg'); b.add_argument('--kernel-only', action='append')
    b.add_argument('--declared-copies')
    b.add_argument('--release', required=True); b.add_argument('--out', required=True)
    for k, v in DEFAULT_RULE.items():
        b.add_argument('--rule-' + k.replace('_', '-'), dest='rule_' + k, type=int, help=f'detection threshold stored in the base (default {v})')
    i = sub.add_parser('info'); i.add_argument('db')
    args = ap.parse_args(argv)
    try:
        {'extract': extract, 'build': build, 'info': info}[args.cmd](args)
    except CacheError as why:
        sys.exit(str(why))
    return 0


if __name__ == '__main__':
    sys.exit(main())
