#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Name the releases a matched code fragment can come from.

A snippet engine reports one file of its knowledge base and the releases that hold that exact file.
A fragment copied from it is usually in other releases too, in files that differ elsewhere. This reads
the matched lines again and keeps the releases whose file of that path holds the most of them.

Usage:
  snippet-versions.py build --kb kb.csv --out index.sqlite3
      kb.csv   lines `component,version,tarball`, in release order per component; a relative tarball
               path is read from the current directory
  snippet-versions.py resolve index.sqlite3 scanned-file component kb-path lines
      lines    the matched lines of the scanned file, as the engine writes them: `6-45` or `1-5,8-20`
  snippet-versions.py annotate index.sqlite3 raw.json source-root
      add `version_candidates` to the partial matches of a raw scan result, in place

The index holds a hash per source line, no source text.
"""
import argparse, collections, hashlib, json, os, re, sqlite3, sys, tarfile, urllib.parse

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
    part = args.out + '.part'      # renamed when complete, so a failed build leaves nothing to mistake for an index
    if os.path.exists(part):
        os.remove(part)
    con = sqlite3.connect(part)
    con.executescript('CREATE TABLE release(component TEXT, idx INTEGER, version TEXT, PRIMARY KEY(component, idx));'
                      'CREATE TABLE variant(component TEXT, path TEXT, digest BLOB, lines BLOB, releases TEXT,'
                      ' PRIMARY KEY(component, path, digest));')
    count = collections.Counter()
    with open(args.kb, encoding='utf-8-sig') as fh:
        for row in fh:
            if not row.strip() or row.startswith('#'):
                continue
            component, version, tarball = row.rstrip('\n').split(',')[:3]
            idx = count[component]; count[component] += 1
            con.execute('INSERT INTO release VALUES (?,?,?)', (component, idx, version))
            with tarfile.open(tarball) as tf:
                for m in tf:
                    name = m.name[2:] if m.name.startswith('./') else m.name
                    if not m.isfile() or m.size > MAX_FILE or not name.lower().endswith(SRC_EXT) or '/' not in name:
                        continue
                    data = tf.extractfile(m).read()
                    path = name.split('/', 1)[1]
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
    os.rename(part, args.out)


def parse_ranges(text, limit):
    out = set()
    number = re.compile(r'[0-9]{1,9}')
    for part in str(text).split(',')[:1000]:
        a, _, b = part.strip().partition('-')
        if number.fullmatch(a):
            out.update(range(max(int(a), 1), min(int(b) if number.fullmatch(b) else int(a), limit) + 1))
    return sorted(out)


class Index:
    def __init__(self, path):
        self.con = sqlite3.connect(f'file:{urllib.parse.quote(os.path.abspath(path))}?mode=ro', uri=True)

    def variants(self, component, path):
        """The files of that path. An engine may keep the archive's top folder (`name-1.2/lib/a.c`),
        which the index leaves out."""
        query = 'SELECT lines, releases FROM variant WHERE component=? AND path=?'
        rows = self.con.execute(query, (component, path)).fetchall()
        top, _, rest = path.partition('/')
        if not rows and rest and re.search(r'[-_]v?[0-9]', top):      # `lib-6/` is a release folder, `ipv6/` is not
            rows = self.con.execute(query, (component, rest)).fetchall()
        return rows

    def resolve(self, data, component, path, lines):
        """{versions, share, lines} for the matched lines of `data`, or None when the index cannot tell."""
        all_lines = data.split(b'\n')
        region = set(line_hashes(b'\n'.join(all_lines[n - 1] for n in parse_ranges(lines, len(all_lines)))))
        if len(region) < MIN_REGION:
            return None
        best = collections.Counter()      # release index -> most region lines one of its files holds
        for blob, releases in self.variants(component, path):
            n = len(region & {blob[i:i + 8] for i in range(0, len(blob), 8)})
            for r in releases.split(','):
                best[int(r)] = max(best[int(r)], n)
        top = max(best.values(), default=0)
        if top < MIN_SHARE * len(region):
            return None
        names = dict(self.con.execute('SELECT idx, version FROM release WHERE component=?', (component,)))
        return {'versions': [names[i] for i in sorted(best) if best[i] == top], 'share': round(top / len(region), 3),
                'lines': len(region)}


def annotate(index_path, raw_path, root):
    """Add version_candidates to the partial matches the index can tell about; returns how many."""
    index = Index(index_path)
    with open(raw_path, encoding='utf-8-sig') as fh:
        raw = json.load(fh)
    base = os.path.realpath(root)
    done = 0
    for rel, matches in raw.items():
        path = os.path.realpath(os.path.join(base, rel.lstrip('/')))
        if not path.startswith(base + os.sep) or not os.path.isfile(path) or os.path.getsize(path) > MAX_FILE:
            continue
        with open(path, 'rb') as fh:
            data = fh.read()
        for m in matches if isinstance(matches, list) else []:
            if not isinstance(m, dict) or m.get('id') != 'snippet':
                continue
            got = index.resolve(data, str(m.get('component') or ''), str(m.get('file') or ''), m.get('lines') or '')
            if got:
                m['version_candidates'] = got['versions']; done += 1
    with open(raw_path, 'w', encoding='utf-8') as fh:
        json.dump(raw, fh)
    return done


def main():
    for stream in (sys.stdout, sys.stderr):   # the page declares utf-8 whatever the console's code page is
        stream.reconfigure(encoding='utf-8', errors='replace')
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    b = sub.add_parser('build'); b.add_argument('--kb', required=True); b.add_argument('--out', required=True)
    r = sub.add_parser('resolve')
    for name in ('index', 'file', 'component', 'path', 'lines'):
        r.add_argument(name)
    n = sub.add_parser('annotate')
    for name in ('index', 'raw', 'root'):
        n.add_argument(name)
    args = ap.parse_args()
    if args.cmd == 'build':
        return build(args)
    if args.cmd == 'annotate':
        print(f'[snippet-versions] {annotate(args.index, args.raw, args.root)} partial match(es) given version candidates', file=sys.stderr)
        return 0
    with open(args.file, 'rb') as fh:
        print(json.dumps(Index(args.index).resolve(fh.read(), args.component, args.path, args.lines)))


if __name__ == '__main__':
    sys.exit(main())
