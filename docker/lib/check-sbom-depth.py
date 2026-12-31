#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# check-sbom-depth.py - report how deeply a JSON document is nested.
#
# Usage: check-sbom-depth.py <file> [limit]
#   exit 0  nesting depth is within the limit (default 256)
#   exit 1  nesting is deeper than the limit; prints "<depth>" on stdout
#   exit 2  the file could not be read
#
# jq prints the literal string "<skipped: too deep>" in place of everything
# nested deeper than about 256 levels and still exits 0, so a step that
# rewrites a whole document with jq would silently corrupt it. This check
# walks the text with a regular expression (strings skipped, brackets
# counted), so it needs no recursion and cannot hit that limit itself.
import re
import sys

TOKEN = re.compile(rb'"(?:[^"\\]|\\.)*"|[\[\]{}]')


def depth_of(data):
    depth = deepest = 0
    for m in TOKEN.finditer(data):
        c = m.group()[0]
        if c in b"[{":
            depth += 1
            if depth > deepest:
                deepest = depth
        elif c in b"]}":
            depth -= 1
    return deepest


def main():
    if len(sys.argv) < 2:
        return 2
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 256
    try:
        with open(sys.argv[1], "rb") as fh:
            data = fh.read()
    except OSError:
        return 2
    deepest = depth_of(data)
    if deepest > limit:
        print(deepest)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
