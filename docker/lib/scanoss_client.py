#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""How BomLens addresses the SCANOSS service, shared by identify-vendored.sh and match-origin.py.

  scanoss_client.py host <url>     print the host of an address as host_of() gives it
  scanoss_client.py run <args>     run scanoss-py <args> with the key in SCANOSS_API_KEY; a redirect to
                                   another host gets no key headers

scanoss-py sends its key in the x-api-key and X-Session headers, and requests keeps such headers when it
follows a redirect. `run` makes requests drop them whenever it would drop an Authorization header: on a
redirect to another host or port, or from https to http.
"""
import os
import sys
import urllib.parse

KEY_HEADERS = ("x-api-key", "X-Session")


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


def drop_key_on_redirect():
    """Make every requests session remove the key headers where it removes Authorization on a redirect."""
    from requests.sessions import Session

    rebuild_auth = Session.rebuild_auth

    def rebuild(self, prepared_request, response):
        rebuild_auth(self, prepared_request, response)
        if self.should_strip_auth(response.request.url, prepared_request.url):
            for name in KEY_HEADERS:
                prepared_request.headers.pop(name, None)

    Session.rebuild_auth = rebuild


def main(argv):
    if len(argv) == 2 and argv[0] == "host":
        print(host_of(argv[1]) or "")
        return 0
    if argv and argv[0] == "run":
        drop_key_on_redirect()
        from scanoss.cli import main as scanoss_main
        # scanoss-py has read SCANOSS_API_KEY on import; the processes it starts do not get it.
        os.environ.pop("SCANOSS_API_KEY", None)
        sys.argv = ["scanoss-py"] + argv[1:]
        return scanoss_main()
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
