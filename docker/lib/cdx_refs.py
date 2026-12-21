#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Rewrite the bom-refs a CycloneDX document names, and nothing else.

Only the fields the CycloneDX 1.6 and 1.7 schemas define as a reference are
changed. A name, a description or an annotation text can hold the same words as
a bom-ref and stays as it is.
"""

# Fields that hold one reference.
ONE = {"ref", "algorithmRef", "signatureAlgorithmRef", "subjectPublicKeyRef"}
# Fields that hold a list of references. The same names hold lists of objects
# elsewhere (metadata.tools, evidence, a document's dependencies); an object in
# such a list is walked like any other.
MANY = {"dependsOn", "provides", "assemblies", "dependencies", "vulnerabilities", "subjects",
        "tools", "cryptoRefArray", "algorithms", "encr", "prf", "integ", "ke", "auth"}


def rewrite(node, new):
    """Change every reference under node in place; new(ref) gives its value."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, list):
            stack.extend(x for x in cur if isinstance(x, (dict, list)))
            continue
        if not isinstance(cur, dict):
            continue
        for key, value in cur.items():
            if key in ONE and isinstance(value, str):
                cur[key] = new(value)
            elif isinstance(value, list) and key in MANY and any(isinstance(x, str) for x in value):
                changed = [new(x) if isinstance(x, str) else x for x in value]
                seen, kept = set(), []
                for x in changed:
                    if isinstance(x, str):
                        if x in seen:
                            continue
                        seen.add(x)
                    kept.append(x)
                cur[key] = kept
                stack.append(kept)
            elif isinstance(value, (dict, list)):
                stack.append(value)


def holders(node):
    """Every object under node that carries a bom-ref, node included, in order."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            if isinstance(cur.get("bom-ref"), str) and cur["bom-ref"]:
                yield cur
            stack.extend(v for v in reversed(list(cur.values())) if isinstance(v, (dict, list)))
        elif isinstance(cur, list):
            stack.extend(v for v in reversed(cur) if isinstance(v, (dict, list)))
