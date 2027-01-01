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
  snippet-versions.py components index.sqlite3 raw.json source-root
      print, as one JSON object, the releases that hold the most of the whole-file matches of each component:
      `{"lower-cased name": {"versions": [...], "files": n, "indexed": m}}`. A component the index holds
      no matched file of is left out.

The index holds a hash per source line, no source text.
"""
import argparse, collections, hashlib, json, os, posixpath, re, sqlite3, sys, tarfile, urllib.parse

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
                    name = posixpath.normpath(m.name) if m.name.strip('/.') else ''
                    if (not m.isfile() or m.size > MAX_FILE or m.name.startswith('/') or '..' in m.name.split('/')
                            or not name.lower().endswith(SRC_EXT) or '/' not in name):
                        continue
                    data = tf.extractfile(m).read()
                    path = name.split('/', 1)[1]
                    digest = hashlib.sha256(data).digest()[:16]
                    old = con.execute('SELECT releases FROM variant WHERE component=? AND path=? AND digest=?',
                                      (component, path, digest)).fetchone()
                    if old:
                        if old[0].split(',')[-1] == str(idx):      # the same path twice in one archive
                            continue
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

    @staticmethod
    def paths(path):
        """The paths to look a file up by. An engine may keep the archive's top folder (`name-1.2/lib/a.c`),
        which the index leaves out."""
        top, _, rest = path.partition('/')
        return [path, rest] if rest and re.search(r'[-_]v?[0-9]', top) else [path]      # `lib-6/` is a release folder, `ipv6/` is not

    def variants(self, component, path):
        """The files of that path."""
        for p in self.paths(path):
            rows = self.con.execute('SELECT lines, releases FROM variant WHERE component=? AND path=?', (component, p)).fetchall()
            if rows:
                return rows
        return []

    def holders(self, component, path, digest):
        """The release indexes that hold exactly this file, [] when the index does not know it. A top
        folder named after the component (`unrar/rar.cpp`, `hnetd-a6b4b6f/src/a.c`) is left out too."""
        top, _, rest = path.partition('/')
        for p in [path, rest] if rest and re.match(re.escape(ascii_lower(component)) + '(?:[-_]|$)', ascii_lower(top)) else self.paths(path):
            row = self.con.execute('SELECT releases FROM variant WHERE component=? AND path=? AND digest=?',
                                   (component, p, digest)).fetchone()
            if row:
                return [int(r) for r in row[0].split(',')]
        return []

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


def read_source(base, rel):
    """The bytes of a scanned file, None when it is not a regular file of the source tree or is too large."""
    try:
        path = os.path.realpath(os.path.join(base, rel.lstrip('/')))
        if not path.startswith(base + os.sep) or not os.path.isfile(path) or os.path.getsize(path) > MAX_FILE:
            return None
        with open(path, 'rb') as fh:
            return fh.read()
    except (OSError, ValueError):
        return None


def annotate(index_path, raw_path, root):
    """Add version_candidates to the partial matches the index can tell about; returns how many."""
    index = Index(index_path)
    with open(raw_path, encoding='utf-8-sig') as fh:
        raw = json.load(fh)
    base = os.path.realpath(root)
    done = 0
    for rel, matches in raw.items():
        data = read_source(base, rel)
        if data is None:
            continue
        for m in matches if isinstance(matches, list) else []:
            if not isinstance(m, dict) or m.get('id') != 'snippet':
                continue
            got = index.resolve(data, str(m.get('component') or ''), str(m.get('file') or ''), m.get('lines') or '')
            if got:
                m['version_candidates'] = got['versions']; done += 1
    with open(raw_path, 'w', encoding='utf-8') as fh:
        json.dump(raw, fh)
    return done


def ascii_lower(text):
    """The lower case `ascii_downcase` of jq gives."""
    return ''.join(c.lower() if c < '\x80' else c for c in text)


def component_releases(index_path, raw_path, root):
    """{lower-cased component name: {versions, files, indexed}} for the whole-file matches of a raw scan
    result. versions are the releases that hold the most of the component's files."""
    index = Index(index_path)
    with open(raw_path, encoding='utf-8-sig') as fh:
        raw = json.load(fh)
    base = os.path.realpath(root)
    names = {}
    found = collections.defaultdict(lambda: {'files': 0, 'indexed': 0, 'held': collections.Counter()})
    for rel, matches in raw.items() if isinstance(raw, dict) else []:
        holding = collections.defaultdict(set)         # group -> (component, release index) the file is in
        digest = None                                  # of the scanned file, b'' when it cannot be read
        for m in matches if isinstance(matches, list) else []:
            if not isinstance(m, dict) or m.get('id') != 'file':
                continue
            purl = m.get('purl')
            name = m.get('component')
            if not name and isinstance(purl, list) and purl and isinstance(purl[0], str):
                name = re.sub('^pkg:[^/]+/', '', purl[0])
            if not isinstance(name, str) or not name or not isinstance(m.get('file'), str):
                continue
            group = ascii_lower(name)
            holding[group]                             # a match counts as a file even when nothing is known of it
            if digest is None:
                data = read_source(base, rel)
                digest = hashlib.sha256(data).digest()[:16] if data else b''
            if not digest:
                continue
            for r in index.holders(name, m['file'], digest):
                holding[group].add((name, r))
        for group, held in holding.items():
            found[group]['files'] += 1
            if held:
                found[group]['indexed'] += 1
                found[group]['held'].update(held)
    out = {}
    for group, f in found.items():
        top = max(f['held'].values(), default=0)
        if not f['indexed'] or not top:
            continue
        versions = []
        for name, r in sorted(k for k, n in f['held'].items() if n == top):
            row = index.con.execute('SELECT version FROM release WHERE component=? AND idx=?', (name, r)).fetchone()
            if row and row[0] not in versions:
                versions.append(row[0])
        out[group] = {'versions': versions, 'files': f['files'], 'indexed': f['indexed']}
    return out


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
    c = sub.add_parser('components')
    for name in ('index', 'raw', 'root'):
        c.add_argument(name)
    args = ap.parse_args()
    if args.cmd == 'build':
        return build(args)
    if args.cmd == 'annotate':
        print(f'[snippet-versions] {annotate(args.index, args.raw, args.root)} partial match(es) given version candidates', file=sys.stderr)
        return 0
    if args.cmd == 'components':
        print(json.dumps(component_releases(args.index, args.raw, args.root)))
        return 0
    with open(args.file, 'rb') as fh:
        print(json.dumps(Index(args.index).resolve(fh.read(), args.component, args.path, args.lines)))


if __name__ == '__main__':
    sys.exit(main())
