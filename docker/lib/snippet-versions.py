#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Name the releases a matched code fragment can come from.

A snippet engine reports one file of its knowledge base and the releases that hold that exact file.
A fragment copied from it is usually in other releases too, in files that differ elsewhere. This reads
the matched lines again and keeps the releases whose file of that path holds the most of them.

Usage:
  snippet-versions.py build --kb kb.csv --out index.sqlite3
      kb.csv   lines `component,version,tarball`, in release order per component
  snippet-versions.py resolve index.sqlite3 scanned-file component kb-path lines
      lines    the matched lines of the scanned file, as the engine writes them: `6-45` or `1-5,8-20`

The index holds a hash per source line, no source text.
"""
import argparse, collections, hashlib, json, os, re, sqlite3, sys, tarfile

SRC_EXT = ('.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh')
MIN_LINE = 8          # shorter lines (braces, `else`) say nothing about a release
MIN_REGION = 3        # fewer telling lines than this are not enough to choose
MIN_SHARE = 0.5       # under this the file of that path is not where the fragment came from
MAX_FILE = 4 << 20
SPACE = re.compile(rb'\s+')


def line_hashes(data):
    """Hashes of the telling lines, white space removed."""
    out = []
    for line in data.split(b'\n'):
        t = SPACE.sub(b'', line)
        if len(t) >= MIN_LINE:
            out.append(hashlib.sha256(t).digest()[:8])
    return out


def build(args):
    if os.path.exists(args.out):
        sys.exit(f'{args.out} already exists')
    con = sqlite3.connect(args.out)
    con.executescript('CREATE TABLE release(component TEXT, idx INTEGER, version TEXT, PRIMARY KEY(component, idx));'
                      'CREATE TABLE variant(component TEXT, path TEXT, digest BLOB, lines BLOB, releases TEXT,'
                      ' PRIMARY KEY(component, path, digest));')
    count = collections.Counter()
    with open(args.kb) as fh:
        for row in fh:
            if not row.strip() or row.startswith('#'):
                continue
            component, version, tarball = row.rstrip('\n').split(',')[:3]
            idx = count[component]; count[component] += 1
            con.execute('INSERT INTO release VALUES (?,?,?)', (component, idx, version))
            with tarfile.open(tarball) as tf:
                for m in tf:
                    if not m.isfile() or m.size > MAX_FILE or not m.name.lower().endswith(SRC_EXT) or '/' not in m.name:
                        continue
                    data = tf.extractfile(m).read()
                    path = m.name.split('/', 1)[1]
                    digest = hashlib.sha256(data).digest()[:16]
                    old = con.execute('SELECT releases FROM variant WHERE component=? AND path=? AND digest=?',
                                      (component, path, digest)).fetchone()
                    if old:
                        con.execute('UPDATE variant SET releases=? WHERE component=? AND path=? AND digest=?',
                                    (f'{old[0]},{idx}', component, path, digest))
                    else:
                        con.execute('INSERT INTO variant VALUES (?,?,?,?,?)',
                                    (component, path, digest, b''.join(sorted(set(line_hashes(data)))), str(idx)))
    con.commit(); con.close()


def parse_ranges(text, limit):
    out = []
    for part in str(text).split(','):
        a, _, b = part.partition('-')
        if a.isdigit():
            out.extend(range(int(a), min(int(b) if b.isdigit() else int(a), limit) + 1))
    return out


class Index:
    def __init__(self, path):
        self.con = sqlite3.connect(f'file:{path}?mode=ro', uri=True)

    def resolve(self, data, component, path, lines):
        """{versions, share, lines} for the matched lines of `data`, or None when the index cannot tell."""
        all_lines = data.split(b'\n')
        region = set(line_hashes(b'\n'.join(all_lines[n - 1] for n in parse_ranges(lines, len(all_lines)) if n > 0)))
        if len(region) < MIN_REGION:
            return None
        best = collections.Counter()      # release index -> most region lines one of its files holds
        for blob, releases in self.con.execute('SELECT lines, releases FROM variant WHERE component=? AND path=?',
                                               (component, path)):
            n = len(region & {blob[i:i + 8] for i in range(0, len(blob), 8)})
            for r in releases.split(','):
                best[int(r)] = max(best[int(r)], n)
        top = max(best.values(), default=0)
        if top < MIN_SHARE * len(region):
            return None
        names = dict(self.con.execute('SELECT idx, version FROM release WHERE component=?', (component,)))
        return {'versions': [names[i] for i in sorted(best) if best[i] == top], 'share': round(top / len(region), 3),
                'lines': len(region)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    b = sub.add_parser('build'); b.add_argument('--kb', required=True); b.add_argument('--out', required=True)
    r = sub.add_parser('resolve')
    for name in ('index', 'file', 'component', 'path', 'lines'):
        r.add_argument(name)
    args = ap.parse_args()
    if args.cmd == 'build':
        return build(args)
    with open(args.file, 'rb') as fh:
        print(json.dumps(Index(args.index).resolve(fh.read(), args.component, args.path, args.lines)))


if __name__ == '__main__':
    sys.exit(main())
