#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""registry-auth-check.py <file> - the content check of registry-auth.sh.

Reads a Docker config file the way syft and Trivy do (Go's encoding/json):
an object key matches a field whatever its case, and of two keys for one
field the last wins, or for an object field the two are merged. So every
key is compared case-folded, and a file where two keys of one object fold
to the same name is refused, as is one whose credsStore or credHelpers is
set under any spelling. Go also folds some non-ASCII letters to ASCII ones
(U+0131 and U+017F, U+212A), so a key with any non-ASCII character is refused.

Prints "<status> <reason>", and for applied "applied -" and on the next line
the hosts as a JSON array. Never prints a value from the file.
"""

import base64
import binascii
import json
import re
import sys

HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


class Conflict(Exception):
    pass


class NonAscii(Exception):
    pass


def pairs(items):
    seen = set()
    for key, _ in items:
        if not key.isascii():
            raise NonAscii()
        folded = key.casefold()
        if folded in seen:
            raise Conflict()
        seen.add(folded)
    return dict(items)


def field(obj, name):
    """The value of a field, matched as Go matches it (case-folded)."""
    for key, value in obj.items():
        if key.casefold() == name:
            return value
    return None


def nonempty(value):
    return isinstance(value, str) and value != ""


def good_auth(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value) or len(value) % 4:
        return False
    try:
        text = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    user, sep, password = text.partition(":")
    return bool(sep and user and password)


def has_credential(entry):
    return (nonempty(field(entry, "auth"))
            or (nonempty(field(entry, "username")) and nonempty(field(entry, "password")))
            or nonempty(field(entry, "identitytoken")) or nonempty(field(entry, "registrytoken")))


def host_of(key):
    return SCHEME_RE.sub("", key).split("/", 1)[0]


def verdict(path):
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read().decode("utf-8"), object_pairs_hook=pairs)
    except Conflict:
        return "refused registry-auth-key-conflict"
    except NonAscii:
        return "refused registry-auth-key-non-ascii"
    except (ValueError, UnicodeDecodeError, RecursionError):
        return "refused registry-auth-not-json"
    if not isinstance(doc, dict):
        return "refused registry-auth-not-json"
    store = field(doc, "credsstore")
    if store not in (None, ""):
        return "refused registry-auth-creds-store"
    helpers = field(doc, "credhelpers")
    if helpers not in (None, {}):
        return "refused registry-auth-cred-helpers"
    auths = field(doc, "auths")
    if not isinstance(auths, dict) or not auths:
        return "refused registry-auth-no-auths"
    if len(auths) > 256 or not all(HOST_RE.fullmatch(host_of(k)) for k in auths):
        return "refused registry-auth-host-invalid"
    if not all(isinstance(e, dict) for e in auths.values()):
        return "refused registry-auth-no-credentials"
    for entry in auths.values():
        auth = field(entry, "auth")
        if auth not in (None, "") and not good_auth(auth):
            return "refused registry-auth-auth-invalid"
    hosts = sorted({host_of(k).lower() for k, e in auths.items() if has_credential(e)})
    if not hosts:
        return "refused registry-auth-no-credentials"
    return "applied -\n" + json.dumps(hosts, separators=(",", ":"))


if __name__ == "__main__":
    print(verdict(sys.argv[1]))
