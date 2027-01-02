#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""How BomLens addresses the SCANOSS service, shared by identify-vendored.sh and match-origin.py.

  scanoss_client.py host <url>     print the host of an address as host_of() gives it
  scanoss_client.py public <url>   print yes when requests would send the address to the public OSSKB host
  scanoss_client.py run <args>     run scanoss-py <args> with the key in SCANOSS_API_KEY; no request to the
                                   public OSSKB service, and no redirect to another host, gets the key headers
                                   and no folder named in BOMLENS_SKIP_PATHS (one path per line, relative to
                                   the scanned folder) is read

scanoss-py sends its key in the x-api-key and X-Session headers, and requests keeps such headers when it
follows a redirect. `run` checks every request as it is sent, the first one and each redirect, by the host of
the address requests is about to contact: a request to the public OSSKB service goes without the two headers.
On a redirect it also drops them wherever requests drops an Authorization header: on a redirect to another
host or port, or from https to http.
"""
import os
import sys
import urllib.parse

KEY_HEADERS = ("x-api-key", "X-Session")
# scanoss-py gives one time limit (180 s) for the connection and the answer, and tries six times. An address
# that does not answer at all then holds a scan for a quarter of an hour, so the connection gets its own limit.
CONNECT_SECONDS = 10
PUBLIC_HOST = "api.osskb.org"


def host_of(url):
    """The host of a URL in lower case without a trailing dot, with its port unless it is the scheme's default.
    An IPv6 address is in brackets. A value without a scheme is read as https; None when there is no host."""
    try:
        parts = urllib.parse.urlsplit(url if "://" in url else "https://" + url)
        host, port = parts.hostname, parts.port
    except (ValueError, TypeError, AttributeError):
        return None
    host = (host or "").rstrip(".")
    if not host:
        return None
    if ":" in host:
        host = "[%s]" % host
    if port is None or port == {"https": 443, "http": 80}.get(parts.scheme):
        return host
    return "%s:%d" % (host, port)


def may_carry_key(url):
    """False for an address on the public OSSKB host, whatever its port, and for one whose host cannot be read."""
    try:
        host = urllib.parse.urlsplit(url).hostname
    except (ValueError, TypeError, AttributeError):
        return False
    host = (host or "").rstrip(".")
    return bool(host) and host != PUBLIC_HOST


def is_public(url):
    """True when the address is on the public OSSKB host. It is read the way requests builds the request that is
    sent (percent-encoding, case, spaces), or by urlsplit alone where requests is not installed."""
    url = (url or "").strip()
    try:
        from requests import Request
        url = Request("POST", url).prepare().url
    except ImportError:
        pass
    except Exception:
        return False
    try:
        host = urllib.parse.urlsplit(url if "://" in url else "https://" + url).hostname
    except ValueError:
        return False
    return (host or "").rstrip(".") == PUBLIC_HOST


def guard_key_headers():
    """Make every requests session send the key headers only where may_carry_key() allows it, and remove them
    where it removes Authorization on a redirect."""
    from requests.sessions import Session

    send = Session.send
    rebuild_auth = Session.rebuild_auth

    def checked_send(self, request, **kwargs):
        if not may_carry_key(request.url):
            for name in KEY_HEADERS:
                request.headers.pop(name, None)
        return send(self, request, **kwargs)

    def rebuild(self, prepared_request, response):
        rebuild_auth(self, prepared_request, response)
        if self.should_strip_auth(response.request.url, prepared_request.url):
            for name in KEY_HEADERS:
                prepared_request.headers.pop(name, None)

    Session.send = checked_send
    Session.rebuild_auth = rebuild


def limit_connect():
    """Give every request CONNECT_SECONDS to connect; the time to wait for the answer stays as the caller set it."""
    from requests.sessions import Session

    send = Session.send

    def limited_send(self, request, **kwargs):
        timeout = kwargs.get("timeout")
        if timeout is None or isinstance(timeout, (int, float)):
            kwargs["timeout"] = (CONNECT_SECONDS if timeout is None else min(CONNECT_SECONDS, timeout), timeout)
        return send(self, request, **kwargs)

    Session.send = limited_send


def skip_paths():
    """Make scanoss-py leave out the folders BOMLENS_SKIP_PATHS names, by their path relative to the scanned
    folder. Its own --skip-folder matches a folder name at any depth."""
    paths = set()
    for line in os.environ.pop("BOMLENS_SKIP_PATHS", "").split("\n"):
        parts = tuple(p for p in line.split("/") if p not in ("", "."))
        if parts and ".." not in parts:
            paths.add(parts)
    if not paths:
        return
    try:
        from scanoss.file_filters import FileFilters
        should_skip_dir = FileFilters.should_skip_dir
    except (ImportError, AttributeError):
        sys.stderr.write("[vendored] WARN: this SCANOSS client cannot leave out folders by path; earlier scan results in the tree are read too.\n")
        return

    def checked_skip_dir(self, dir_rel_path, *args, **kwargs):
        rel = str(dir_rel_path).replace(os.sep, "/")
        if tuple(p for p in rel.split("/") if p not in ("", ".")) in paths:
            return True
        return should_skip_dir(self, dir_rel_path, *args, **kwargs)

    FileFilters.should_skip_dir = checked_skip_dir


def main(argv):
    if len(argv) == 2 and argv[0] == "host":
        print(host_of(argv[1]) or "")
        return 0
    if len(argv) == 2 and argv[0] == "public":
        print("yes" if is_public(argv[1]) else "no")
        return 0
    if argv and argv[0] == "run":
        guard_key_headers()
        limit_connect()
        skip_paths()
        from scanoss.cli import main as scanoss_main
        # scanoss-py has read SCANOSS_API_KEY on import; the processes it starts do not get it.
        os.environ.pop("SCANOSS_API_KEY", None)
        sys.argv = ["scanoss-py"] + argv[1:]
        return scanoss_main()
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
