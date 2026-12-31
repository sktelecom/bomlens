# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""The key two purls are compared by, shared by the web server and the VEX scripts.

purl_key() drops the qualifiers and the subpath, then applies the case rule of
the purl type: the type is always lower case, and the namespace and name are
lowered only for the types whose registry treats them case-insensitively (the
rest keep their case, so golang github.com/Foo/bar and github.com/foo/bar, or
two maven artifacts that differ in case, stay two packages). pypi names are
also normalised (runs of "-", "_" and "." become "-"). A version is lowered, as
the scanners agree on its case. golang is lowered because Trivy writes Go purls
in lower case while cdxgen keeps the module's case. Percent-escapes are kept as
written, only their hex digits go to lower case (so %2F and %2f agree), which
keeps a key stable when it is applied again to a key.
This only builds a comparison key; no purl written to an SBOM goes through it.
"""
import re

_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")

# Namespace and name are case-insensitive for these types.
LOWER_NAME_NAMESPACE = frozenset((
    "alpm", "apk", "bitbucket", "bitnami", "composer", "deb", "github", "gitlab",
    "golang", "hex", "luarocks", "npm", "nuget", "oci", "pub", "pypi",
))
# Only the namespace is case-insensitive for these.
LOWER_NAMESPACE = frozenset(("rpm",))


def purl_key(purl):
    """The comparison key of a purl, or "" for an empty value."""
    if not isinstance(purl, str) or not purl.strip():
        return ""
    text = purl.split("#", 1)[0].split("?", 1)[0].strip()
    if text[:4].lower() != "pkg:":
        return text
    rest = text[4:].lstrip("/")
    ptype, sep, rest = rest.partition("/")
    ptype = ptype.lower()
    if not sep:
        return "pkg:" + ptype
    path, at, version = rest.rpartition("@") if "@" in rest else (rest, "", "")
    segments = [_ESCAPE.sub(lambda m: m.group().lower(), s) for s in path.split("/") if s != ""]
    if segments:
        if ptype in LOWER_NAME_NAMESPACE:
            segments = [s.lower() for s in segments]
        elif ptype in LOWER_NAMESPACE:
            segments = [s.lower() for s in segments[:-1]] + segments[-1:]
        if ptype == "pypi":
            segments[-1] = re.sub(r"[-_.]+", "-", segments[-1])
    key = "pkg:" + ptype + "/" + "/".join(segments)
    return key + "@" + version.lower() if at else key


def legacy_key(purl):
    """The key earlier versions compared by: everything lowered. Used only to
    find a verdict saved before the type rules, whose purl is entirely lower case."""
    if not isinstance(purl, str):
        return ""
    return purl.split("?", 1)[0].split("#", 1)[0].strip().lower()
