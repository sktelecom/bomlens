#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Who and what made an exported SPDX document, read from the CycloneDX file.

Usage: spdx_creators.py <source.cdx.json> <target.spdx.json>   (SPDX 2.3)

`syft convert` records one of the tools only, names its own vendor as the
creating organisation and writes a namespace under its own domain. The export
lists every tool in metadata.tools, the author the scan was given, and a BomLens
namespace. spdx3-software.py uses the same readers for SPDX 3.0.1.
"""
import json
import os
import re
import sys
import uuid

NAMESPACE_BASE = "https://github.com/sktelecom/bomlens/spdxdocs/"


def tools(cdx):
    """(name, version) of each tool, from either shape of metadata.tools."""
    listed = (cdx.get("metadata") or {}).get("tools") or []
    if isinstance(listed, dict):
        listed = listed.get("components") or []
    return [(str(t["name"]), str(t.get("version") or ""))
            for t in listed if isinstance(t, dict) and t.get("name")]


def authors(cdx):
    """Named authors. Empty when the tool recorded itself for want of one."""
    metadata = cdx.get("metadata") or {}
    if any(p.get("name") == "bomlens:sbom-author-source" and p.get("value") == "tool"
           for p in metadata.get("properties") or [] if isinstance(p, dict)):
        return []
    return [a for a in metadata.get("authors") or []
            if isinstance(a, dict) and a.get("name")]


def namespace(name):
    safe = re.sub(r"[^A-Za-z0-9._@+-]", "-", name or "document")
    return "%s%s-%s" % (NAMESPACE_BASE, safe, uuid.uuid4())


def main():
    if len(sys.argv) < 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    source, target = sys.argv[1], sys.argv[2]
    try:
        with open(source, encoding="utf-8") as fh:
            cdx = json.load(fh)
        with open(target, encoding="utf-8") as fh:
            spdx = json.load(fh)
        creators = ["Organization: %s%s" % (a["name"], " (%s)" % a["email"] if a.get("email") else "")
                    for a in authors(cdx)]
        creators += ["Tool: %s%s" % (n, "-" + v if v else "") for n, v in tools(cdx)]
        if creators:
            spdx["creationInfo"]["creators"] = creators
        spdx["documentNamespace"] = namespace(spdx.get("name"))
        tmp = target + ".creators.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(spdx, fh)
        os.replace(tmp, target)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as err:
        print("[spdx] WARN: could not record the creating tools: %s" % err, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
