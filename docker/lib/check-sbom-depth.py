#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# check-sbom-depth.py - refuse a JSON document nested too deeply for jq.
#
# Usage: check-sbom-depth.py <file> [label [limit]]
#   exit 0  the nesting is within the limit
#   exit 1  too deep (limit defaults to LIMIT below); the error (file, depth, limit, what to do) is on stderr
#   exit 2  the file could not be read
#
# Why: jq 1.7 (the one in the image) stops parsing at 256 units of nesting
# ("Exceeds depth limit for parsing"), and jq 1.8 writes the bare text
# "<skipped: too deep>" in place of anything below about 257 levels and still
# exits 0. Either way a step that reads or rewrites the whole document fails or
# damages it. Measured on jq 1.7.1, an open bracket is checked against the
# units of the brackets around it, an array counting 1 and an object 2 (an
# object holds a key while its value is read), so
#   open depth = sum of the enclosing units + 1, and it must stay <= 256.
# A CycloneDX component nested in another one (an object holding a components
# array) costs 3 units, so the parser alone stops at about 84 levels.
#
# The pipeline adds to the document after this check (properties, licenses,
# evidence and externalReferences on each component; the deepest of these, a
# hash list inside an external reference, opens PIPELINE_RESERVE units below
# the component that holds it, measured by running a document at the limit
# through the whole pipeline), so the input limit is LIMIT = 256 - RESERVE and
# every document that passes still parses after the pipeline's own additions.
#
# The text is scanned with a regular expression (strings skipped, brackets
# counted), so the check needs no recursion and cannot hit the limit itself.
import re
import sys

PARSE_LIMIT = 256
PIPELINE_RESERVE = 24
LIMIT = PARSE_LIMIT - PIPELINE_RESERVE

TOKEN = re.compile(rb'"(?:[^"\\]|\\.)*"|[\[\]{}]')


def max_open_depth(data):
    stack = []
    total = deepest = 0
    for m in TOKEN.finditer(data):
        c = m.group()[0]
        if c == 0x5B or c == 0x7B:  # [ {
            if total + 1 > deepest:
                deepest = total + 1
            cost = 1 if c == 0x5B else 2
            stack.append(cost)
            total += cost
        elif c == 0x5D or c == 0x7D:  # ] }
            if stack:
                total -= stack.pop()
    return deepest


def main():
    if len(sys.argv) < 2:
        return 2
    label = sys.argv[2] if len(sys.argv) > 2 else sys.argv[1].rsplit("/", 1)[-1]
    try:
        with open(sys.argv[1], "rb") as fh:
            data = fh.read()
    except OSError:
        return 2
    limit = int(sys.argv[3]) if len(sys.argv) > 3 else LIMIT
    deepest = max_open_depth(data)
    if deepest > limit:
        sys.stderr.write(
            "[ERROR] %s is nested too deeply to process: its deepest part opens at depth %d "
            "(counted the way jq reads JSON), and at most %d is accepted, about %d levels of "
            "components inside components.\n"
            "        Nesting this deep is not meaningful in an SBOM. Flatten the nested components "
            "into one list, or regenerate the SBOM, and run again.\n"
            % (label, deepest, limit, (limit - 4) // 3)
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
