#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""The installed line index, asked from a short container.

A scan that runs inside the web UI's container cannot mount the index volume, so
identify-vendored.sh runs `remote` and this script starts a container of the
same image that holds the volume read only. It has no network, no socket, no key
and a read-only file system. It gets the raw match result and, for each file the
index is asked about, only what the index needs (the digest of a file copied
whole, the hashes of the matched lines of a partial match), never the source
itself, as one tar on standard input, and answers on standard output. The
lookup is snippet-versions.py, and what it reads of the source tree is decided
on the scan side by the same functions, so the answer equals the direct one.

  remote   (in the scan)       pack, run the container, apply the answer
  serve    (in the container)  read the tar, look the matches up, print JSON
"""
import argparse
import collections
import importlib.util
import io
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LABEL = 'com.sktelecom.bomlens.match'
MAX_RAW = 128 << 20            # the raw match result
MAX_DOC = 256 << 20            # the digests, and the line hashes of the partial matches
MAX_ANSWER = 64 << 20
DEFAULT_SECONDS = 300


def limit(name, default):
    """A size limit; the variable is for tests."""
    try:
        return int(os.environ.get(name, '') or default)
    except ValueError:
        return default

VOLUME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
IMAGE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,255}')
RUN_RE = re.compile(r'[0-9]{1,12}-[0-9]{1,12}-[0-9]{1,12}')
UI_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')


def load_versions():
    spec = importlib.util.spec_from_file_location('snippet_versions', os.path.join(HERE, 'snippet-versions.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---- in the container ---------------------------------------------------------------

def hex_region(text):
    return {bytes.fromhex(text[i:i + 16]) for i in range(0, len(text), 16)}


def serve(index_path, snippets):
    sv = load_versions()
    raw_bytes = digests = regions = None
    with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as tar:
        for member in tar:
            if not member.isreg() or member.name not in ('raw.json', 'digests.json', 'regions.json'):
                continue
            if member.size > (MAX_RAW if member.name == 'raw.json' else MAX_DOC):
                raise SystemExit('input too large: ' + member.name)
            data = tar.extractfile(member).read()
            if member.name == 'raw.json':
                raw_bytes = data
            elif member.name == 'digests.json':
                digests = {k: bytes.fromhex(v) for k, v in json.loads(data.decode('utf-8')).items()}
            else:
                regions = json.loads(data.decode('utf-8'))
    if raw_bytes is None or digests is None or (snippets and regions is None):
        raise SystemExit('input incomplete')
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        raw_path = os.path.join(tmp, 'raw.json')
        with open(raw_path, 'wb') as fh:
            fh.write(raw_bytes)
        del raw_bytes
        out = {'versions': sv.component_releases(index_path, raw_path, '/src', digests=digests), 'candidates': {}}
        if snippets:
            out['annotated'] = sv.annotate(index_path, raw_path, '/src', regions=(
                (rel, {int(i): hex_region(h) for i, h in by.items()}) for rel, by in regions.items()))
            with open(raw_path, encoding='utf-8') as fh:
                raw = json.load(fh)
            for rel, matches in raw.items():
                for i, m in enumerate(matches if isinstance(matches, list) else []):
                    if isinstance(m, dict) and m.get('id') == 'snippet' and 'version_candidates' in m:
                        out['candidates'].setdefault(rel, {})[str(i)] = m['version_candidates']
    sys.stdout.write(json.dumps(out))
    return 0


# ---- in the scan ---------------------------------------------------------------------

def pack(raw_path, root, snippets, dest):
    """Writes the tar for the container and returns the number of files it tells about. The source
    is read here, by the functions the direct lookup uses, so a link out of the tree, a missing or a
    large file is decided the same way; the container gets only what came of it."""
    sv = load_versions()
    with open(raw_path, 'rb') as fh:
        raw_bytes = fh.read()
    if len(raw_bytes) > limit('BOMLENS_MATCH_LOOKUP_MAX_RAW', MAX_RAW):
        raise ValueError('the raw result is too large')
    raw = json.loads(raw_bytes.decode('utf-8-sig'))
    if not isinstance(raw, dict):
        raise ValueError('the raw result is not the one expected')
    base = os.path.realpath(root)
    max_doc = limit('BOMLENS_MATCH_LOOKUP_MAX_DOC', MAX_DOC)
    digests = {rel: d.hex() for rel, d in sv.whole_digests(raw, base).items()}
    regions, size = {}, 0
    if snippets:
        for rel, by in sv.snippet_regions(raw, base):
            regions[rel] = {}
            for i, region in by.items():
                regions[rel][str(i)] = b''.join(sorted(region)).hex()
                size += 16 * len(region)
                if size > max_doc:
                    raise ValueError('the matched lines of the partial matches are too many to send')
    docs = [('raw.json', raw_bytes.decode('utf-8-sig').encode('utf-8')), ('digests.json', json.dumps(digests).encode('utf-8'))]
    if snippets:
        docs.append(('regions.json', json.dumps(regions).encode('utf-8')))
    with tarfile.open(dest, 'w', format=tarfile.USTAR_FORMAT) as tar:
        for name, data in docs:
            if name != 'raw.json' and len(data) > max_doc:
                raise ValueError('the list of files to look up is too large')
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return len(digests) + len(regions)


def docker_ok(*args, timeout=30):
    try:
        res = subprocess.run(['docker'] + list(args), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout.strip() if res.returncode == 0 else None


STATE = {'name': None, 'tar': None}


def remove_container(name):
    docker_ok('rm', '-f', name)


def on_signal(signum, _frame):
    """A cancel: the container and the work file go at once."""
    try:
        if STATE['name']:
            remove_container(STATE['name'])
    finally:
        if STATE['tar']:
            try:
                os.unlink(STATE['tar'])
            except OSError:
                pass
        os._exit(128 + signum)


def run_container(settings, tar_path, snippets):
    """Runs the lookup container; returns the answer as text. The name, labels and limits are fixed here;
    nothing that came from the scanned source reaches the command."""
    name = 'bomlens-match-lookup-%s-%s' % (settings['run'], secrets.token_hex(4))
    cmd = ['docker', 'run', '--rm', '-i', '--name', name,
           '--label', '%s.kind=scan' % LABEL, '--label', '%s.run=%s' % (LABEL, settings['run']),
           '--label', '%s.ui=%s' % (LABEL, settings['ui']),
           '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
           '--user', '10001:10001', '--memory', '3g', '--pids-limit', '64',
           '--tmpfs', '/tmp:rw,noexec,nosuid,size=700m', '-e', 'PYTHONDONTWRITEBYTECODE=1',
           '-v', '%s:/index:ro' % settings['volume'],
           '--entrypoint', 'python3', settings['image'], '/usr/local/lib/sbom/match-index-lookup.py',
           'serve', '/index/versions.sqlite3']
    if snippets:
        cmd.append('--snippets')
    STATE['name'] = name

    def remove():
        remove_container(name)

    with open(tar_path, 'rb') as tar:
        proc = subprocess.Popen(cmd, stdin=tar, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    chunks, size, over = [], 0, [False]
    end = time.monotonic() + settings['seconds']

    def drain():
        nonlocal size
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                return
            size += len(chunk)
            if size > MAX_ANSWER:
                over[0] = True
                return
            chunks.append(chunk)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    errbox = []
    threading.Thread(target=lambda: errbox.append(proc.stderr.read(4000)), daemon=True).start()
    while proc.poll() is None and not over[0] and time.monotonic() < end:
        time.sleep(0.1)
    if proc.poll() is None:
        remove()
        proc.kill()
        proc.wait()
        raise RuntimeError('the answer was too large' if over[0] else 'the lookup took longer than %d seconds' % settings['seconds'])
    reader.join(timeout=5)
    if over[0]:
        raise RuntimeError('the answer was too large')
    if proc.returncode != 0:
        err = (errbox[0].decode('utf-8', 'replace').strip().splitlines() or [''])[-1] if errbox else ''
        raise RuntimeError('the lookup container failed (%s)' % (err[:200] or 'exit %d' % proc.returncode))
    return b''.join(chunks).decode('utf-8')


def remote(args):
    began = time.monotonic()
    volume = os.environ.get('BOMLENS_MATCH_INDEX_VOLUME', '')
    image = os.environ.get('BOMLENS_MATCH_LOOKUP_IMAGE', '')
    run = os.environ.get('BOMLENS_MATCH_RUN_ID', '')
    ui = os.environ.get('BOMLENS_MATCH_UI_ID', '')
    try:
        seconds = int(os.environ.get('BOMLENS_MATCH_LOOKUP_SECONDS', '') or DEFAULT_SECONDS)
    except ValueError:
        seconds = DEFAULT_SECONDS
    seconds = max(5, min(seconds, 3600))
    if not (VOLUME_RE.fullmatch(volume) and IMAGE_RE.fullmatch(image) and RUN_RE.fullmatch(run) and UI_RE.fullmatch(ui)):
        raise RuntimeError('the settings for the lookup are not valid')
    settings = {'volume': volume, 'image': image, 'run': run, 'ui': ui, 'seconds': seconds}
    if docker_ok('volume', 'inspect', '-f', '{{index .Labels "%s.kind"}}' % LABEL, volume) != 'index':
        raise RuntimeError('the line index volume is not there any more')
    tar_path = os.path.join(args.work or tempfile.mkdtemp(), 'match-index-lookup.tar')
    STATE['tar'] = tar_path
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        count = pack(args.raw, args.root, args.snippets, tar_path)
        try:
            answer = json.loads(run_container(settings, tar_path, args.snippets))
        finally:
            # A volume that vanished while the container started is made empty by Docker: that is not an index.
            if docker_ok('volume', 'inspect', '-f', '{{len .Labels}}', volume) == '0':
                docker_ok('volume', 'rm', volume)
    finally:
        try:
            os.unlink(tar_path)
        except OSError:
            pass
    if not isinstance(answer, dict) or not isinstance(answer.get('versions'), dict):
        raise RuntimeError('the answer is not the one expected')
    with open(args.out, 'w', encoding='utf-8') as fh:
        json.dump(answer['versions'], fh)
    if args.snippets:
        with open(args.raw, encoding='utf-8-sig') as fh:
            raw = json.load(fh)
        cands = answer.get('candidates')
        for rel, by_index in (cands.items() if isinstance(cands, dict) else []):
            matches = raw.get(rel)
            for i, value in (by_index.items() if isinstance(by_index, dict) else []):
                if isinstance(matches, list) and i.isdigit() and int(i) < len(matches) and isinstance(matches[int(i)], dict) \
                        and matches[int(i)].get('id') == 'snippet':
                    matches[int(i)]['version_candidates'] = value
        with open(args.raw, 'w', encoding='utf-8') as fh:
            json.dump(raw, fh)
    print('[vendored] line index looked up for %d source file(s) in %.1f s.' % (count, time.monotonic() - began), file=sys.stderr)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('serve')
    s.add_argument('index')
    s.add_argument('--snippets', action='store_true')
    r = sub.add_parser('remote')
    r.add_argument('--raw', required=True)
    r.add_argument('--root', required=True)
    r.add_argument('--out', required=True)
    r.add_argument('--snippets', action='store_true')
    r.add_argument('--work', default='')
    args = ap.parse_args()
    if args.cmd == 'serve':
        return serve(args.index, args.snippets)
    try:
        return remote(args)
    except Exception as exc:  # noqa: BLE001 - whatever went wrong, the engine's versions stay
        print('[vendored] WARN: the line index could not be used (%s); versions are as the engine gave them.' % exc, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
