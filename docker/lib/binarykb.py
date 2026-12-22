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
                    [--cache DIR] [--jobs N] [--kernel-only NAME]... --release ID --out kb.sqlite3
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
source. `--jobs` inputs are read at the same time.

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


def source_files(tarball):
    """([(member path, literals)], [(member path, SHA-256)]) of a tarball given as a path or an open binary file:
    the literals of each source file, and the license and build files by their content hash. Paths are bytes,
    sorted; a member that occurs twice counts as its last copy, as when the tarball is unpacked."""
    files, markers = {}, {}
    total = 0
    by_path = isinstance(tarball, (str, os.PathLike))
    with tarfile.open(tarball) if by_path else tarfile.open(fileobj=tarball) as tf:
        for count, m in enumerate(tf, 1):
            total += m.size if m.isfile() else 0
            if count > MAX_MEMBERS or total > MAX_UNPACKED_BYTES:
                raise ValueError(f'more than {MAX_MEMBERS} members or {MAX_UNPACKED_BYTES} bytes unpacked')
            if not m.isfile():
                continue
            base = m.name.rsplit('/', 1)[-1]
            src, mark = m.name.endswith(SRC_EXT), bool(LICENSE_FILE.match(base) or BUILD_FILE.match(base))
            if not (src or mark):
                continue
            if m.size > MAX_MEMBER_BYTES:
                raise ValueError(f'{m.name} is larger than {MAX_MEMBER_BYTES} bytes')
            data = tf.extractfile(m).read()
            path = m.name.encode('utf-8', 'surrogateescape')
            if mark:
                markers[path] = hashlib.sha256(data).digest()
            if src:
                files[path] = literals(data)
    return sorted(files.items()), sorted(markers.items())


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
# files (path without the folder all paths start with, then the positions of its literals among the records as increasing varint steps) and the
# license and build files (path and SHA-256 of the content); it keeps no text of a file. A table body is, per
# table, two lengths, the symbol name and the bytes. Raise a kind's format when its layout or what is read
# out of a source changes. A string entry of the format before (str2: records only, no files) is still
# read when there is no newer one; such a release is taken as all its own.
CACHE_FORMATS = {'str': 3, 'tbl': 2, 'str2': 2}
CACHE_MAGIC = {'str': b'BLKBSTR3', 'tbl': b'BLKBTBL2', 'str2': b'BLKBSTR2'}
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
        body += [struct.pack('<HI', len(path), len(steps)), path] + steps
    body.append(struct.pack('<I', len(markers)))
    body += [struct.pack('<H', len(path)) + path + digest for path, digest in markers]
    return struct.pack(f'<{PARTS}I', *itertools.accumulate(counts)), b''.join(body)


def pack_release(tarball):
    """A string entry of a tarball. Paths are kept without the folder they all start with, so two tarballs of
    one release (an archive of a tag, a mirror) give the same entry."""
    files, markers = source_files(tarball)
    top = strip_top([p for p, _ in files] + [p for p, _ in markers])
    files, markers = [(p[top:], x) for p, x in files], [(p[top:], d) for p, d in markers]
    return pack_strings(set().union(*(x for _, x in files)), files, markers)


def entry_files(data):
    """([(path, [record positions])], {path: SHA-256}) of a string entry, or None for an entry of the format before."""
    if data[:8] != CACHE_MAGIC['str']:
        return None
    n_rec = entry_counts(data)[-1]
    p = BODY_AT['str'] + RECORD_BYTES * n_rec
    (n,) = struct.unpack_from('<I', data, p); p += 4
    files = []
    for _ in range(n):
        size, k = struct.unpack_from('<HI', data, p); p += 6
        path = data[p:p + size]; p += size
        pos, last = [], -1
        for _ in range(k):
            v = shift = 0
            while True:
                c = data[p]; p += 1
                v |= (c & 0x7f) << shift; shift += 7
                if c < 0x80:
                    break
            last += v + 1
            pos.append(last)
        if len(path) != size or (pos and pos[-1] >= n_rec):
            raise ValueError('file past the end of the entry')
        files.append((path, pos))
    (n,) = struct.unpack_from('<I', data, p); p += 4
    markers = {}
    for _ in range(n):
        (size,) = struct.unpack_from('<H', data, p); p += 2
        markers[data[p:p + size]] = data[p + size:p + size + 32]; p += size + 32
    if p != len(data):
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


def read_entry(cache, sha, kind, older=True):
    """The bytes of the complete entry of this source, or None. For strings, an entry of the format before is
    read when there is no current one, unless `older` is false."""
    if kind == 'str' and older:
        return read_entry(cache, sha, 'str', False) or read_entry(cache, sha, 'str2')
    try:
        with open(cache_path(cache, sha, kind), 'rb') as f:
            data = f.read()
    except FileNotFoundError:
        return None
    at = BODY_AT[kind]
    if len(data) < at or data[:8] != CACHE_MAGIC[kind] or data[8:COUNTS_AT] != bytes.fromhex(sha):
        return None
    if data[at - 32:at] != entry_digest(data, kind):
        return None
    if kind in ('str', 'str2'):
        counts = entry_counts(data)
        if any(a > b for a, b in zip(counts, counts[1:])):
            return None
        if kind == 'str2' and len(data) != at + RECORD_BYTES * counts[-1]:
            return None
        if kind == 'str':
            try:
                entry_files(data)
            except (ValueError, IndexError, struct.error):
                return None
    else:
        try:
            unpack_tables(data)
        except (ValueError, struct.error):
            return None
    return data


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
    """(sha256, number of strings or tables) of one input, reading it into the cache unless it is there."""
    cache, kind, spec = job
    expected, path = split_input(spec)
    try:
        if path and os.path.isfile(path):
            # Hashed and read through one handle: a file put at this path meanwhile is not the one read.
            with open(path, 'rb') as source:
                sha = file_sha256(source)
                if expected and sha != expected:
                    raise CacheError(f'{path}: SHA-256 is {sha}, the list says {expected}; not read')
                data = read_entry(cache, sha, kind, older=False)
                if data is None:
                    source.seek(0)
                    write_entry(cache, sha, kind, pack_release(source) if kind == 'str' else pack_tables(rodata_objects(source)))
                    data = read_entry(cache, sha, kind, older=False)
                    if data is None:
                        raise CacheError(f'the cache entry for sha256:{sha} does not read back')
        elif expected:
            sha, data = expected, read_entry(cache, expected, kind)
            if data is None:
                raise CacheError(f'no valid cache entry for sha256:{sha} in {cache}')
        else:
            raise CacheError(f'tarball not found: {spec}')
    except (OSError, EOFError, ValueError, IndexError, tarfile.TarError) as why:
        raise CacheError(f'{spec}: {why}')
    return sha, (entry_counts(data)[-1] if kind == 'str' else len(unpack_tables(data)))


def prepare(cache, inputs, jobs):
    """{(kind, input spec): (sha256, count)} for the inputs, each read once, `jobs` at a time."""
    for f in sorted(set(CACHE_FORMATS.values())):
        os.makedirs(os.path.join(cache, f'v{f}'), exist_ok=True)
    inputs = list(dict.fromkeys(inputs))
    work = [(cache, kind, spec) for kind, spec in inputs]
    if jobs <= 1:
        return dict(zip(inputs, map(extract_one, work)))
    with concurrent.futures.ProcessPoolExecutor(jobs) as pool:
        return dict(zip(inputs, pool.map(extract_one, work)))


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


def extract(args):
    rows = read_kb(args.kb, True) if args.kb else []
    inputs = [('str', r[2]) for r in rows]
    inputs += [('str', spec) for source in args.bg or [] for _, spec in read_background(source, True)]
    inputs += [('tbl', spec) for _, spec, _ in read_refs(args.ref)]
    done = prepare(args.cache, inputs, args.jobs)
    for (kind, spec), (sha, count) in done.items():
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


def read_range(where, groups, ends, first, last):
    """{record: [(component id, version mask)]} for the first hash bytes in [first, last) over the groups
    [(component id, has versions, [sha256])]."""
    records = {}
    for cid, versioned, shas in groups:
        masks = {}
        for bit, sha in enumerate(shas):
            a, b = ends[sha][first - 1] if first else 0, ends[sha][last - 1]
            if a == b:
                continue
            with open(where[sha], 'rb') as f:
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
FILE_SHARE = 0.5          # part of a file's literals that another component's file must have for a copy
FOLDER_SHARE = 0.5        # part of a folder's files that must be copies for the whole folder to be one
POSTING_CAP = 256         # a literal in more files of one name than this does not propose a match
FORK_FILES = 10           # two components with this many matching files at the same path share a source tree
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


def read_release_files(where, sha):
    """(files [(path, positions)], markers, record keys) of a current entry, or None."""
    with open(where[sha], 'rb') as f:
        data = f.read()
    got = entry_files(data)
    if got is None:
        return None
    files, markers = got
    at, n = BODY_AT['str'], entry_counts(data)[-1]
    keys = [data[at + RECORD_BYTES * i:at + RECORD_BYTES * i + 8] for i in range(n)]
    return files, markers, keys


def find_copies(where, groups, work, names):
    """{(component id, version bit): (folders, files)} of what each release holds of other projects, and
    the sha256 -> entry path to read each release's own records from.

    A source file of one component is a copy of a file of another component or background package when the
    other's path is the end of its path below more folders (`mbedtls/library/ssl_tls.c` against
    `library/ssl_tls.c`), or it sits under a folder named after the other, and the other has at least
    FILE_SHARE of its literals. The path says which way the code went: a project keeps its own files where
    its own release has them. Files at the same path in two components (a fork, a renamed project, two
    projects of one source tree) are no copy either way, so their shared strings stay shared. A folder of
    which FOLDER_SHARE of the files are copies, or one named as a vendor folder, is left out whole, whatever
    project it holds. What a release holds of other projects is left out of its strings; a string it also
    has in its own files stays. Releases of the format before, which have no files, are taken as all their own."""
    kb = [(cid, bit, sha) for cid, versioned, shas in groups if versioned for bit, sha in enumerate(shas)]
    background = [(cid, bit, sha) for cid, versioned, shas in groups if not versioned for bit, sha in enumerate(shas)]
    kb_set = set(kb)
    buckets = [open(os.path.join(work, f'match-{i:02d}'), 'wb') for i in range(MATCH_BUCKETS)]
    found = {}
    try:
        for cid, bit, sha in kb + background:
            got = read_release_files(where, sha)
            if got is None:
                continue
            files, markers, keys = got
            folders = copy_folders(files)
            if (cid, bit, sha) in kb_set:
                found[cid, bit] = [folders, {}]
            for no, (path, pos) in enumerate(files):
                if len(pos) < FILE_MIN_STRINGS or under(path, folders):
                    continue
                base = path.rsplit(b'/', 1)[-1]
                body = b''.join(keys[i] for i in pos)
                buckets[hashlib.sha256(base).digest()[0] % MATCH_BUCKETS].write(
                    struct.pack('<IIIHI', cid, bit, no, len(path), len(pos)) + path + body)
            del keys
    finally:
        for f in buckets:
            f.close()
    candidates, pairs = {}, []
    for i in range(MATCH_BUCKETS):
        match_bucket(os.path.join(work, f'match-{i:02d}'), names, candidates, pairs)
    # files that both copy a third project (zlib/ in two programs) do not make a shared source tree
    same = collections.defaultdict(set)
    for one, other, path in pairs:
        if one not in candidates and other not in candidates:
            same[one[0], other[0]].add(path)
    forks = {pair for pair, paths in same.items() if len(paths) >= FORK_FILES}
    for (cid, bit, no), cands in sorted(candidates.items()):
        cands = [c for c in cands if (min(cid, c[1]), max(cid, c[1])) not in forks]
        if (cid, bit) in found and cands:
            _, ocid, root = min(cands)
            found[cid, bit][1][no] = (root, ocid)
    for a, b in sorted(forks):
        print(f'same source tree: {names[a]} and {names[b]} ({len(same[a, b])} files at the same path)', file=sys.stderr)
    # files to leave out per release, with the folders of which most files are copies
    out, own = {}, dict(where)
    for (cid, bit, sha) in kb:
        if (cid, bit) not in found:
            continue
        folders, copies = found[cid, bit]
        files, _, _ = read_release_files(where, sha)
        roots = collections.defaultdict(set)
        for no, (root, _) in copies.items():
            if root.rstrip(b'/').rsplit(b'/', 1)[-1] not in GENERIC_DIRS:
                roots[root].add(no)
        for root, nos in sorted(roots.items()):
            inside = [no for no, (p, pos) in enumerate(files) if p.startswith(root) and len(pos) >= FILE_MIN_STRINGS and not under(p, folders)]
            if inside and len(nos) >= FOLDER_SHARE * len(inside):
                folders.add(root)
        drop = {no for no, (p, _) in enumerate(files) if under(p, folders)} | set(copies)
        out[cid, bit] = (sorted(folders), sorted(copies.items()))
        if not drop:
            continue
        keep = sorted({i for no, (_, pos) in enumerate(files) if no not in drop for i in pos})
        own[sha] = os.path.join(work, f'{sha}.own')
        with open(where[sha], 'rb') as f:
            data = f.read()
        at = BODY_AT['str']
        records = [data[at + RECORD_BYTES * i:at + RECORD_BYTES * (i + 1)] for i in keep]
        counts = [0] * PARTS
        for r in records:
            counts[r[0]] += 1
        with open(own[sha], 'wb') as f:
            f.write(data[:COUNTS_AT] + struct.pack(f'<{PARTS}I', *itertools.accumulate(counts)) + bytes(32) + b''.join(records))
        whom = collections.Counter(names[y] for _, (_, y) in copies.items())
        print(f'copies: {names[cid]} {bit}: {len(records)} of {entry_counts(data)[-1]} strings kept; folders '
                  f'{b" ".join(sorted(folders)).decode("utf-8", "replace") or "-"}; files of '
                  f'{", ".join(f"{k} {v}" for k, v in sorted(whom.items())) or "-"}', file=sys.stderr)
    return out, own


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


def match_bucket(path, names, candidates, pairs):
    """Add to `candidates` {(component, bit, file): [(-shared, other component, copy folder)]} the files of one
    bucket that are copies of a file of another component, and to `pairs` the matching files at the same
    path in two components."""
    entries = []
    with open(path, 'rb') as f:
        data = f.read()
    p = 0
    while p < len(data):
        cid, bit, no, size, n = struct.unpack_from('<IIIHI', data, p); p += 18
        fpath = data[p:p + size]; p += size
        keys = frozenset(data[p + 8 * i:p + 8 * i + 8] for i in range(n)); p += 8 * n
        entries.append((fpath.rsplit(b'/', 1)[-1], fpath, cid, bit, no, keys))
    del data
    entries.sort(key=lambda e: (e[0], e[1], e[2], e[3], e[4]))
    for base, group in itertools.groupby(entries, key=lambda e: e[0]):
        group = list(group)
        postings = collections.defaultdict(list)
        for j, e in enumerate(group):
            for k in e[5]:
                postings[k].append(j)
        for j, (_, fpath, cid, bit, no, keys) in enumerate(group):
            seen = set()
            for k in sorted(keys):
                ps = postings[k]
                if len(ps) <= POSTING_CAP:
                    seen.update(ps)
            for o in sorted(seen):
                _, opath, ocid, obit, ono, okeys = group[o]
                if ocid == cid:
                    continue
                shared = len(keys & okeys)
                if shared < FILE_MIN_STRINGS or shared < FILE_SHARE * len(keys):
                    continue
                if opath == fpath:
                    if cid < ocid:
                        pairs.append(((cid, bit, no), (ocid, obit, ono), fpath))
                    continue
                root = copy_root(fpath, opath, names[ocid].split(':')[-1])
                if root is not None:
                    candidates.setdefault((cid, bit, no), []).append((-shared, ocid, root))


def write_strings(con, where, groups):
    """Fill str and strv; returns the number of distinct literals."""
    ends = {}
    for _, _, shas in groups:
        for sha in shas:
            with open(where[sha], 'rb') as f:
                ends[sha] = entry_counts(f.read(BODY_AT['str']))
    totals = [sum(column) for column in zip(*(ends[sha] for _, _, shas in groups for sha in shas))]
    counts = [b - a for a, b in zip([0] + totals, totals)] if totals else [0] * PARTS
    # The records of a range are released when insert_range returns, before the next range is read.
    return sum(insert_range(con, read_range(where, groups, ends, first, last)) for first, last in record_ranges(counts))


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
        sha, count = done['str', tb]
        sources.append((cid, ver, sha, url))
        versions[comp].append(ver)
        releases[cid].append(sha)
        print(f'{comp} {ver}: {count} strings', file=sys.stderr)
    versioned = set(releases)
    for base, spec in background:
        name = 'bg:' + base
        cid = comp_id(name, 'bg')
        sha, count = done['str', spec]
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
    # prepare() checked the entries: a current one where it exists, else the one of the format before
    where = {sha: next((p for p in (cache_path(cache, sha, 'str'), cache_path(cache, sha, 'str2')) if os.path.exists(p)))
             for _, _, shas in groups for sha in shas}
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(out))) as work:
        _, own = find_copies(where, groups, work, {i: n for n, i in names.items()})
        distinct = write_strings(con, own, groups)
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
