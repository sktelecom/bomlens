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
literal address and whatever this machine can resolve.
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
import tarfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile
import zlib

MAX_FILE = 4 << 20            # one original, as for the review's other texts
MAX_ARCHIVE = 64 << 20        # a downloaded release archive
MAX_UNPACKED = 256 << 20      # what an archive may expand to while it is read
MAX_MEMBERS = 100_000
MAX_CACHE = 32 << 20          # all originals kept for one scan, as stored
MAX_REDIRECTS = 5
SOCKET_TIMEOUT = 15
DEADLINE = 60                 # seconds for everything one request tries
CACHE_SUFFIX = "_match_originals.json"
DEFAULT_SERVICE_HOST = "api.osskb.org"
# Names a proxy could resolve inside the network it serves.
LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".intranet", ".lan", ".corp", ".home.arpa")
ARCHIVES = (".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar", ".zip", ".jar", ".whl")
STATUS = {"disabled": 403, "not_found": 404, "too_large": 422, "hash_mismatch": 422, "blocked": 422,
          "offline": 502, "upstream": 502}
# Which failure to report when several places were tried: the one that says most.
RANK = ("hash_mismatch", "too_large", "upstream", "offline", "blocked", "not_found")
_SLOTS = threading.BoundedSemaphore(2)   # downloads are held in memory
_CACHE_LOCK = threading.Lock()


class OriginError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message, self.status = code, message, STATUS[code]


def enabled(env=os.environ):
    """False when fetching is switched off; EXTERNAL_LOOKUP=false, the switch for a closed network, does too."""
    return all(env.get(k, "").strip().lower() != "false" for k in ("BOMLENS_FETCH_ORIGINALS", "EXTERNAL_LOOKUP"))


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


def check_url(url):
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
        try:
            found = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            addresses = list(dict.fromkeys(a[4][0] for a in found))
        except (OSError, UnicodeError):
            addresses = []
    if any(not public_address(a) for a in addresses):
        raise refused
    if not addresses:
        if not proxy:
            raise OriginError("offline", "the host %s could not be resolved" % host)
        name = host.rstrip(".")
        # a proxy resolves it: only an ordinary public name, never a number in another spelling
        if not re.search(r"\.[a-z][a-z0-9-]+$", name) or name.endswith(LOCAL_SUFFIXES):
            raise refused
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, path, addresses, proxy


class _Pinned(http.client.HTTPSConnection):
    """Connects to an address that was checked, and verifies the certificate for the host name."""

    def __init__(self, host, addresses, context):
        super().__init__(host, 443, context=context, timeout=SOCKET_TIMEOUT)
        self._addresses, self._tls = addresses, context

    def connect(self):
        error = OSError("no address")
        for address in self._addresses:
            try:
                sock = socket.create_connection((address, 443), self.timeout)
                break
            except OSError as err:
                error = err
        else:
            raise error
        self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)


def _connection(host, addresses, proxy):
    context = ssl.create_default_context()
    if not proxy:
        return _Pinned(host, addresses, context)
    conn = http.client.HTTPSConnection(proxy.hostname, proxy.port or 80, context=context, timeout=SOCKET_TIMEOUT)
    headers = {}
    if proxy.username:
        pair = "%s:%s" % (urllib.parse.unquote(proxy.username), urllib.parse.unquote(proxy.password or ""))
        headers["Proxy-Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    conn.set_tunnel(host, 443, headers)
    return conn


def download(url, limit, deadline, headers=None):
    """The body of `url`, at most `limit` bytes. `headers` (credentials) go to the first host only."""
    first = None
    for _ in range(MAX_REDIRECTS + 1):
        host, path, addresses, proxy = check_url(url)
        first = first or host
        conn = None
        try:
            conn = _connection(host, addresses, proxy)
            send = {"User-Agent": "BomLens", "Accept-Encoding": "identity"}
            if headers and host == first:
                send.update(headers)
            conn.request("GET", path, headers=send)
            reply = conn.getresponse()
            if reply.status in (301, 302, 303, 307, 308):
                url = urllib.parse.urljoin(url, reply.getheader("Location") or "")
                continue
            if reply.status in (404, 410):
                raise OriginError("not_found", "%s has no such file" % host)
            if reply.status != 200:
                raise OriginError("upstream", "%s answered HTTP %d" % (host, reply.status))
            length = reply.getheader("Content-Length")
            if length and length.isdigit() and int(length) > limit:
                raise OriginError("too_large", "the download from %s is over the size limit" % host)
            chunks, size = [], 0
            while True:
                chunk = reply.read(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise OriginError("too_large", "the download from %s is over the size limit" % host)
                if time.monotonic() > deadline:
                    raise OriginError("upstream", "%s was too slow" % host)
                chunks.append(chunk)
            if reply.length:   # the connection closed before the announced length
                raise OriginError("upstream", "the download from %s was cut off" % host)
            return b"".join(chunks)
        except ssl.SSLError:
            raise OriginError("upstream", "the TLS certificate of %s could not be verified" % host) from None
        except http.client.HTTPException:
            raise OriginError("upstream", "%s did not answer properly" % host) from None
        except (OSError, ValueError):
            raise OriginError("offline", "%s could not be reached" % host) from None
        finally:
            if conn:
                conn.close()
    raise OriginError("upstream", "too many redirects")


# ---- reading an archive ----

class _Capped(io.RawIOBase):
    """A decompressed stream that stops at MAX_UNPACKED, headers included."""

    def __init__(self, stream):
        super().__init__()
        self.stream, self.left = stream, MAX_UNPACKED

    def readable(self):
        return True

    def read(self, size=-1):
        data = self.stream.read(min(size if size >= 0 else self.left + 1, self.left + 1))
        self.left -= len(data)
        if self.left < 0:
            raise OriginError("too_large", "the release archive expands over the size limit")
        return data


def _names_file(member, wanted):
    """True when an archive member is `wanted`, with or without a top folder on either side."""
    member = member[2:] if member.startswith("./") else member
    return member == wanted or member.endswith("/" + wanted) or ("/" in wanted and member == wanted.split("/", 1)[1])


def _members(data, name):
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
    with tarfile.open(fileobj=_Capped(raw), mode="r|") as tf:
        for count, member in enumerate(tf):
            if count >= MAX_MEMBERS:
                raise OriginError("too_large", "the release archive holds too many files")
            if member.isfile():   # links are never followed
                yield member.name, member.size, lambda m=member: tf.extractfile(m).read(MAX_FILE + 1)


def from_archive(data, name, wanted, md5):
    """The content of the member that is `wanted` and has this MD5."""
    seen = too_large = False
    try:
        for member, size, read in _members(data, name.lower()):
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
    """The match service's key, only for an address on that service."""
    key = env.get("SCANOSS_API_KEY")
    if not key:
        return {}
    try:
        host = urllib.parse.urlsplit(url).hostname
        service = urllib.parse.urlsplit(env.get("SCANOSS_API_URL") or "https://" + DEFAULT_SERVICE_HOST).hostname
    except ValueError:
        return {}
    return {"x-api-key": key, "X-Session": key} if host and host == service else {}


def fetch(match, env=os.environ):
    """(bytes, source) of the original of one match: a dict with hash, file, version, purl, url, file_url."""
    if not enabled(env):
        raise OriginError("disabled", "fetching original files is turned off on this server")
    md5 = str(match.get("hash") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{32}", md5):
        raise OriginError("not_found", "the match result does not identify the original file")
    wanted = inner_path(match.get("file"))
    wanted = "/".join(wanted) if wanted else ""
    failures = []

    def plain(url, headers=None):
        content = download(url, MAX_FILE, deadline, headers)
        if hashlib.md5(content, usedforsecurity=False).hexdigest() != md5:
            raise OriginError("hash_mismatch", "the downloaded file is not the matched one")
        return content

    tries = []
    file_url = match.get("file_url")
    if file_url:
        tries.append(("file_url", lambda: plain(file_url, _service_headers(file_url, env))))
    url = match.get("url")
    if url and wanted and isinstance(url, str):
        name = urllib.parse.urlsplit(url).path if "[" not in url else ""
        if name.lower().endswith(ARCHIVES):
            tries.append(("archive", lambda: from_archive(
                download(url, MAX_ARCHIVE, deadline), name, wanted, md5)))
    for address in repository_urls(match.get("purl"), match.get("version"), match.get("file")):
        tries.append(("repository", lambda address=address: plain(address)))

    with _SLOTS:
        deadline = time.monotonic() + DEADLINE   # not counting the wait for a slot
        for source, attempt in tries:
            if time.monotonic() > deadline:
                failures.append(OriginError("upstream", "the original could not be fetched in time"))
                break
            try:
                return attempt(), source
            except OriginError as err:
                failures.append(err)
    if not failures:
        raise OriginError("not_found", "the match result names no place to get the original from")
    raise min(failures, key=lambda e: RANK.index(e.code))


# ---- what one scan has already fetched ----

def _read_cache(path):
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read(MAX_CACHE + 1))
        texts = doc.get("texts")
        return texts if isinstance(texts, dict) else {}
    except (OSError, ValueError, AttributeError, RecursionError):
        return {}


def original(match, cache, env=os.environ):
    """(text, source, cached) of the original of one match, kept in the file `cache` for the next time."""
    md5 = str(match.get("hash") or "").lower()
    with _CACHE_LOCK:
        kept = _read_cache(cache).get(md5)
    if isinstance(kept, dict) and isinstance(kept.get("text"), str):
        return kept["text"], str(kept.get("source") or ""), True
    content, source = fetch(match, env)
    text = content.decode("utf-8", "replace")
    with _CACHE_LOCK:
        texts = _read_cache(cache)
        texts[md5] = {"text": text, "source": source}
        data = json.dumps({"schema": 1, "texts": texts}).encode()
        if len(data) <= MAX_CACHE:
            tmp = "%s.%s.tmp" % (cache, secrets.token_hex(4))
            try:
                with open(tmp, "wb") as fh:
                    fh.write(data)
                os.replace(tmp, cache)
            except OSError:
                pass
            finally:
                if os.path.exists(tmp):
                    os.remove(tmp)
    return text, source, False
