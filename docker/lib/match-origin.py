#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Fetch the original open source file a source match points at.

A match result names the file only by the MD5 of its content (`file_hash`), the path inside the component,
the version and the component's addresses. The original is looked for, in this order, at

  file_url     the address the match service gave for the content
  archive      the release archive at `url`, when it is an archive; read in memory, never extracted
  repository   for a GitHub component, the file at the tag of the matched version

and is accepted only when its MD5 equals `file_hash`.

The addresses come from the match result, never from a caller of the web UI. Even so, only https on port 443
to a public address is followed, on every redirect too, and the connection goes to the address that was
checked. HTTPS_PROXY and NO_PROXY apply; a proxy resolves names itself, so behind one the check covers the
literal address and whatever this machine can resolve; a name it cannot resolve must be the match service or
one of the known public hosts.

One request has one deadline for everything it tries, and gives up early when its client has gone.
"""
import base64
import bz2
import gzip
import hashlib
import http.client
import io
import ipaddress
import json
import lzma
import os
import re
import secrets
import socket
import ssl
import sys
import tarfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanoss_client import host_of  # noqa: E402

MAX_FILE = 4 << 20            # one original, as for the review's other texts
MAX_ARCHIVE = 64 << 20        # a downloaded release archive
MAX_UNPACKED = 256 << 20      # what an archive may expand to while it is read
MAX_MEMBERS = 100_000
MAX_CACHE = 32 << 20          # all originals kept for one scan, as stored
MAX_REDIRECTS = 5
SOCKET_TIMEOUT = 15
DEADLINE = 60                 # seconds for everything one request tries
SLOT_WAIT = 20                # seconds a request waits for a download slot
CACHE_SUFFIX = "_match_originals.json"
DEFAULT_SERVICE_HOST = "api.osskb.org"
COMMERCIAL_SERVICE_HOST = "api.scanoss.com"
# The public service answers HTTP 410 since it was suspended; a host set by SCANOSS_API_URL is not affected.
SUSPENDED_MESSAGE = ("the public OSSKB service is suspended; scan again with SCANOSS_API_URL set for a self-hosted SCANOSS engine "
                     "or SCANOSS_API_KEY for the SCANOSS commercial service (if SCANOSS_API_URL names the public service, "
                     "remove it before adding a key)")
# Names a proxy could resolve inside the network it serves.
LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".intranet", ".lan", ".corp", ".home", ".home.arpa",
                  ".svc", ".cluster", ".consul", ".private")
# What a proxy may be asked for when this machine cannot resolve the name itself.
PUBLIC_HOSTS = frozenset((
    "api.osskb.org", "github.com", "codeload.github.com", "raw.githubusercontent.com",
    "objects.githubusercontent.com", "release-assets.githubusercontent.com", "gitlab.com",
    "files.pythonhosted.org", "registry.npmjs.org", "repo1.maven.org", "repo.maven.apache.org",
    "static.crates.io", "rubygems.org", "proxy.golang.org", "downloads.sourceforge.net"))
ARCHIVES = (".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar", ".zip", ".jar", ".whl")
STATUS = {"disabled": 403, "not_found": 404, "too_large": 422, "hash_mismatch": 422, "blocked": 422,
          "offline": 502, "suspended": 502, "upstream": 502, "busy": 503}
# Which failure to report when several places were tried, most useful first. "refused" is a host that denies
# access (the public service does so for every file without a key), which says less than what else was found.
# "suspended" names a cause the user can act on, so a later 404 from another place does not hide it.
RANK = ("hash_mismatch", "too_large", "offline", "suspended", "upstream", "not_found", "refused", "blocked")
_SLOTS = threading.BoundedSemaphore(2)   # downloads are held in memory
_KEY_LOCKS = {}                          # cache file: [lock, requests using it]
_KEY_LOCKS_GUARD = threading.Lock()


class OriginError(Exception):
    def __init__(self, code, message, rank=None):
        super().__init__(message)
        self.code, self.message, self.status = code, message, STATUS[code]
        self.rank = RANK.index(rank or code) if (rank or code) in RANK else len(RANK)


def enabled(env=os.environ):
    """False when fetching is switched off; EXTERNAL_LOOKUP=false, the switch for a closed network, does too."""
    return all(env.get(k, "").strip().lower() != "false" for k in ("BOMLENS_FETCH_ORIGINALS", "EXTERNAL_LOOKUP"))


# ---- time ----

class Guard:
    """The deadline of one request. A watcher thread shuts the sockets down when the time is up or the client
    has gone, so that no read, handshake or header can outlast it, however slowly the bytes arrive."""

    def __init__(self, seconds=None, gone=None):
        self.end = time.monotonic() + (DEADLINE if seconds is None else seconds)
        self.gone, self.stopped = gone or (lambda: False), ""
        self._sockets, self._lock, self._done = [], threading.Lock(), threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._done.set()
        self._thread.join()
        for sock in self._sockets:
            sock.close()

    def _run(self):
        while not self._done.wait(0.1):
            if self._over():
                break
        else:
            return
        with self._lock:
            for sock in self._sockets:
                _shutdown(sock)

    def _over(self):
        if not self.stopped:
            if time.monotonic() >= self.end:
                self.stopped = "slow"
            elif self.gone():
                self.stopped = "gone"
        return bool(self.stopped)

    def left(self):
        return max(self.end - time.monotonic(), 0.01)

    def check(self):
        if self._over():
            raise OriginError("upstream", "the request was abandoned" if self.stopped == "gone"
                              else "the original could not be fetched in time")

    def watch(self, sock):
        # a duplicate descriptor still reaches the connection after TLS has taken over the original
        with self._lock:
            copy = sock.dup()
            self._sockets.append(copy)
            if self.stopped:
                _shutdown(copy)


def _shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def resolve(host, guard):
    """The addresses of a name, [] when it has none. A resolver that hangs is left behind at the deadline."""
    found, done = [], threading.Event()

    def look():
        try:
            found.extend(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError):
            pass
        finally:
            done.set()

    threading.Thread(target=look, daemon=True).start()
    while not done.wait(0.05):
        guard.check()
    return list(dict.fromkeys(a[4][0] for a in found))


# ---- the network ----

def public_address(text):
    """True for an address on the public internet."""
    try:
        ip = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return False
    if ip.version == 6:
        inner = ip.ipv4_mapped or ip.sixtofour
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            inner = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            ip = inner
    return ip.is_global and not ip.is_multicast


def proxy_for(host):
    """The proxy's parts for a request to `host`, or None to connect directly."""
    proxy = urllib.request.getproxies_environment().get("https")
    if not proxy or urllib.request.proxy_bypass_environment(host):
        return None
    parts = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
    return parts if parts.hostname else None


def service_host(env):
    """The host the scan sent fingerprints to, chosen as identify-vendored.sh has scanoss-py choose it:
    SCANOSS_API_URL, then the commercial service when a key is set, else the public service. SCANOSS_SCAN_URL
    is not used by the scan, so it is not used here either."""
    url = env.get("SCANOSS_API_URL")
    if not url:
        url = COMMERCIAL_SERVICE_HOST if env.get("SCANOSS_API_KEY") else DEFAULT_SERVICE_HOST
    return host_of(url)


def check_url(url, guard, env=os.environ):
    """(host, path with query, addresses, proxy) of a URL that may be fetched. Raises OriginError."""
    refused = OriginError("blocked", "the address of the original is not a public https address")
    if not isinstance(url, str) or len(url) > 2048 or any(c <= " " or c >= "\x7f" for c in url):
        raise refused
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise refused from None
    if parts.scheme != "https" or not host or "@" in parts.netloc or port not in (None, 443):
        raise refused
    proxy = proxy_for(host)
    try:
        addresses = [str(ipaddress.ip_address(host))]
    except ValueError:
        addresses = resolve(host, guard)
    if any(not public_address(a) for a in addresses):
        raise refused
    if not addresses:
        if not proxy:
            raise OriginError("offline", "the host %s could not be resolved" % host)
        name = host.rstrip(".")
        # the proxy would resolve it, so only names known to be public
        if name.endswith(LOCAL_SUFFIXES) or (name not in PUBLIC_HOSTS and name != service_host(env)):
            raise refused
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, path, addresses, proxy


def _connection(host, addresses, proxy, guard):
    """A connection to `host`: to an address that was checked, or through the proxy's tunnel. The certificate
    is verified for the host name either way."""
    context = ssl.create_default_context()
    if proxy:
        conn = http.client.HTTPSConnection(proxy.hostname, proxy.port or 80, context=context)
        targets = [(proxy.hostname, proxy.port or 80)]
        headers = {}
        if proxy.username:
            pair = "%s:%s" % (urllib.parse.unquote(proxy.username), urllib.parse.unquote(proxy.password or ""))
            headers["Proxy-Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        conn.set_tunnel(host, 443, headers)
    else:
        conn = http.client.HTTPSConnection(host, 443, context=context)
        targets = [(address, 443) for address in addresses]

    def connect(*_):
        error = OSError("no address")
        for target in targets:
            guard.check()
            try:
                sock = socket.create_connection(target, min(SOCKET_TIMEOUT, guard.left()))
            except OSError as err:
                error = err
                continue
            guard.watch(sock)
            return sock
        raise error

    conn._create_connection = connect   # http.client's own hook for opening the socket
    return conn


def download(url, limit, guard, headers=None, env=os.environ):
    """The body of `url`, at most `limit` bytes. `headers` (credentials) go to the first host only."""
    first = None
    for _ in range(MAX_REDIRECTS + 1):
        guard.check()
        host, path, addresses, proxy = check_url(url, guard, env)
        first = first or host
        conn = None
        try:
            conn = _connection(host, addresses, proxy, guard)
            send = {"User-Agent": "BomLens", "Accept-Encoding": "identity"}
            if headers and host == first:
                send.update(headers)
            conn.request("GET", path, headers=send)
            reply = conn.getresponse()
            if reply.status in (301, 302, 303, 307, 308):
                try:
                    url = urllib.parse.urljoin(url, reply.getheader("Location") or "")
                except ValueError:
                    raise OriginError("blocked", "%s redirects to an address that cannot be used" % host) from None
                continue
            if reply.status == 410 and host_of(host) == DEFAULT_SERVICE_HOST:
                raise OriginError("suspended", SUSPENDED_MESSAGE)
            if reply.status in (404, 410):
                raise OriginError("not_found", "%s has no such file" % host)
            if reply.status != 200:
                raise OriginError("upstream", "%s answered HTTP %d" % (host, reply.status),
                                  "refused" if reply.status in (401, 403) else None)
            length = reply.getheader("Content-Length")
            if length and length.isdigit() and int(length) > limit:
                raise OriginError("too_large", "the download from %s is over the size limit" % host)
            chunks, size = [], 0
            while True:
                chunk = reply.read1(65536)
                guard.check()   # a connection shut down at the deadline reads as ended
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise OriginError("too_large", "the download from %s is over the size limit" % host)
                chunks.append(chunk)
            if reply.length:   # the connection closed before the announced length
                raise OriginError("upstream", "the download from %s was cut off" % host)
            return b"".join(chunks)
        except ssl.SSLError:
            guard.check()
            raise OriginError("upstream", "the TLS certificate of %s could not be verified" % host) from None
        except http.client.HTTPException:
            guard.check()
            raise OriginError("upstream", "%s did not answer properly" % host) from None
        except (OSError, ValueError):
            guard.check()
            raise OriginError("offline", "%s could not be reached" % host) from None
        finally:
            if conn:
                conn.close()
    raise OriginError("upstream", "too many redirects")


# ---- reading an archive ----

class _Capped(io.RawIOBase):
    """A decompressed stream that stops at MAX_UNPACKED, headers included."""

    def __init__(self, stream, guard=None):
        super().__init__()
        self.stream, self.left, self.guard = stream, MAX_UNPACKED, guard

    def readable(self):
        return True

    def read(self, size=-1):
        if self.guard:
            self.guard.check()
        data = self.stream.read(min(size if size >= 0 else self.left + 1, self.left + 1))
        self.left -= len(data)
        if self.left < 0:
            raise OriginError("too_large", "the release archive expands over the size limit")
        return data


def _names_file(member, wanted):
    """True when an archive member is `wanted`, with or without a top folder on either side."""
    member = member[2:] if member.startswith("./") else member
    return member == wanted or member.endswith("/" + wanted) or ("/" in wanted and member == wanted.split("/", 1)[1])


def _members(data, name, guard=None):
    """(member name, size, reader) of each file in an archive held in memory."""
    if name.endswith((".zip", ".jar", ".whl")):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_MEMBERS:
                raise OriginError("too_large", "the release archive holds too many files")
            for info in infos:
                if not info.is_dir():
                    yield info.filename, info.file_size, lambda i=info: zf.open(i).read(MAX_FILE + 1)
        return
    raw = io.BytesIO(data)
    if name.endswith((".tar.gz", ".tgz")):
        raw = gzip.GzipFile(fileobj=raw)
    elif name.endswith((".tar.bz2", ".tbz2")):
        raw = bz2.BZ2File(raw)
    elif name.endswith((".tar.xz", ".txz")):
        raw = lzma.LZMAFile(raw)
    with tarfile.open(fileobj=_Capped(raw, guard), mode="r|") as tf:
        for count, member in enumerate(tf):
            if count >= MAX_MEMBERS:
                raise OriginError("too_large", "the release archive holds too many files")
            if member.isfile():   # links are never followed
                yield member.name, member.size, lambda m=member: tf.extractfile(m).read(MAX_FILE + 1)


def from_archive(data, name, wanted, md5, guard=None):
    """The content of the member that is `wanted` and has this MD5."""
    seen = too_large = False
    try:
        for member, size, read in _members(data, name.lower(), guard):
            if guard:
                guard.check()
            if not _names_file(member, wanted):
                continue
            if size > MAX_FILE:
                too_large = True
                continue
            content = read()
            if len(content) > MAX_FILE:
                too_large = True
            elif hashlib.md5(content, usedforsecurity=False).hexdigest() == md5:
                return content
            else:
                seen = True
    except (tarfile.TarError, zipfile.BadZipFile, zlib.error, lzma.LZMAError, OSError, EOFError,
            RuntimeError, NotImplementedError, ValueError):
        raise OriginError("upstream", "the release archive could not be read") from None
    if seen:
        raise OriginError("hash_mismatch", "the file in the release archive is not the matched one")
    if too_large:
        raise OriginError("too_large", "the original file is over the size limit")
    raise OriginError("not_found", "the release archive does not hold this file")


# ---- where to look ----

def inner_path(path):
    """The path inside the component as safe segments, or None."""
    parts = str(path or "").split("/")
    if parts and parts[0] == ".":
        parts = parts[1:]
    if not parts or any(p in ("", ".", "..") or "\\" in p or "\0" in p for p in parts):
        return None
    return parts


def repository_urls(purl, version, path):
    """Addresses of the file at the tag of the matched version, for a GitHub component."""
    got = re.match(r"pkg:github/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:[@?#]|$)", str(purl or ""))
    parts = inner_path(path)
    if not got or not parts or not version or {".", ".."} & set(got.groups()):
        return []
    owner, repo = got.groups()
    paths = [parts]
    # the path may start with the release archive's top folder, which the repository does not have
    if len(parts) > 1 and (parts[0].startswith(repo + "-") or parts[0].endswith(str(version).lstrip("v"))):
        paths.insert(0, parts[1:])
    tags = [str(version)]
    if not tags[0].startswith("v"):
        tags.append("v" + tags[0])
    return ["https://raw.githubusercontent.com/%s/%s/%s/%s" % (
        owner, repo, urllib.parse.quote(tag, safe=""), "/".join(urllib.parse.quote(p, safe="") for p in p_))
        for tag in tags if tag not in (".", "..") for p_ in paths]


def _service_headers(url, env):
    """The key, only for an address on the host it belongs to, and never for the public service."""
    key = env.get("SCANOSS_API_KEY")
    if not key:
        return {}
    host = host_of(url)
    if not host or host == DEFAULT_SERVICE_HOST or host != service_host(env):
        return {}
    return {"x-api-key": key, "X-Session": key}


def _wait(acquire, seconds, gone):
    """Whether `acquire` succeeded within `seconds` while the client was still there."""
    end = time.monotonic() + seconds
    while not gone():
        if acquire(timeout=0.1):
            return True
        if time.monotonic() >= end:
            break
    return False


def fetch(match, env=os.environ, gone=None):
    """(bytes, source) of the original of one match: a dict with hash, file, version, purl, url, file_url."""
    if not enabled(env):
        raise OriginError("disabled", "fetching original files is turned off on this server")
    gone = gone or (lambda: False)
    md5 = str(match.get("hash") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{32}", md5):
        raise OriginError("not_found", "the match result does not identify the original file")
    wanted = inner_path(match.get("file"))
    wanted = "/".join(wanted) if wanted else ""
    failures = []

    def plain(url, guard, headers=None):
        content = download(url, MAX_FILE, guard, headers, env)
        if hashlib.md5(content, usedforsecurity=False).hexdigest() != md5:
            raise OriginError("hash_mismatch", "the downloaded file is not the matched one")
        return content

    tries = []
    # The engine writes a single space when it knows no address.
    file_url = str(match.get("file_url") or "").strip()
    # A scan made with the local match database sent nothing to any service, and the originals are not fetched
    # from one now: no key is sent, and the public and commercial services are not asked.
    local = env.get("BOMLENS_MATCH_SOURCE") == "local"
    if local and host_of(file_url) in (DEFAULT_SERVICE_HOST, COMMERCIAL_SERVICE_HOST):
        file_url = ""
    if file_url:
        tries.append(("file_url", lambda g: plain(file_url, g, _service_headers(file_url, env))))
    url = match.get("url")
    if url and wanted and isinstance(url, str):
        try:
            name = urllib.parse.urlsplit(url).path
        except ValueError:
            name = ""
            failures.append(OriginError("blocked", "the component's address cannot be used"))
        if name.lower().endswith(ARCHIVES):
            tries.append(("archive", lambda g: from_archive(
                download(url, MAX_ARCHIVE, g, env=env), name, wanted, md5, g)))
    for address in repository_urls(match.get("purl"), match.get("version"), match.get("file")):
        tries.append(("repository", lambda g, address=address: plain(address, g)))

    if tries:
        if not _wait(_SLOTS.acquire, SLOT_WAIT, gone):
            raise OriginError("busy", "other original files are still being fetched")
        try:
            with Guard(gone=gone) as guard:   # the wait for a slot is not counted
                for source, attempt in tries:
                    try:
                        guard.check()
                        return attempt(guard), source
                    except OriginError as err:
                        failures.append(err)
                        if guard.stopped:
                            break
        finally:
            _SLOTS.release()
    if not failures:
        if local:
            raise OriginError("not_found", "this scan used the local match database, which holds no file contents, "
                              "and the match names no other place to get the original from")
        raise OriginError("not_found", "the match result names no place to get the original from")
    raise min(failures, key=lambda e: e.rank)


# ---- what one scan has already fetched ----
# One file per original, named by its MD5, so a request reads only what it asks for.

def cache_file(cache, md5):
    """The file that keeps the original with this MD5, beside `cache` (<prefix>_match_originals.json)."""
    return "%s_%s%s" % (cache[:-len(CACHE_SUFFIX)], md5, CACHE_SUFFIX)


def _read_kept(path):
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read(MAX_CACHE + 1))
        return (doc["text"], str(doc["source"])) if isinstance(doc["text"], str) else None
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return None


def _keep(cache, path, text, source):
    data = json.dumps({"schema": 1, "source": source, "text": text}).encode()
    folder, tail = os.path.dirname(path), os.path.basename(cache)[:-len(CACHE_SUFFIX)] + "_"
    tmp = "%s.%s.tmp" % (path, secrets.token_hex(4))
    try:
        used = sum(e.stat().st_size for e in os.scandir(folder)
                   if e.name.startswith(tail) and e.name.endswith(CACHE_SUFFIX))
        if used + len(data) > MAX_CACHE:
            return
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except OSError:
        pass
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def original(match, cache, env=os.environ, gone=None):
    """(text, source, cached) of the original of one match, kept beside `cache` for the next time. Requests for
    the same content wait for the one that is downloading it."""
    gone = gone or (lambda: False)
    md5 = str(match.get("hash") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{32}", md5):
        raise OriginError("not_found", "the match result does not identify the original file")
    path = cache_file(cache, md5)
    kept = _read_kept(path)
    if kept:
        return kept[0], kept[1], True
    with _KEY_LOCKS_GUARD:
        entry = _KEY_LOCKS.setdefault(path, [threading.Lock(), 0])
        entry[1] += 1
    try:
        if not _wait(entry[0].acquire, SLOT_WAIT + DEADLINE, gone):
            raise OriginError("busy", "this original file is still being fetched")
        try:
            kept = _read_kept(path)
            if kept:
                return kept[0], kept[1], True
            content, source = fetch(match, env, gone)
            text = content.decode("utf-8", "replace")
            _keep(cache, path, text, source)
            return text, source, False
        finally:
            entry[0].release()
    finally:
        with _KEY_LOCKS_GUARD:
            entry[1] -= 1
            if not entry[1]:
                _KEY_LOCKS.pop(path, None)
