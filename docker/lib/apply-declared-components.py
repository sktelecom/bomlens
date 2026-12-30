#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Add the components a declaration file lists to a source or Yocto SBOM.

Usage: apply-declared-components.py <bom.json> <scan-root> <declaration.json>...

A declaration file (sbom-declared.cdx.json by default, or each --components
file) is a CycloneDX document that lists what a scan cannot find: the
supplier's own build outputs, and third-party parts added by hand (a chip
vendor's binary, a HAL copied into the tree). Every component says which of
the two it is in the property bomlens:origin (first-party or third-party), and
the value is kept as it is.

The file is someone else's input, so a component may carry only the CycloneDX
1.6 fields listed in ALLOWED, each checked against the shape the schema gives
it. Anything else is refused with the field's name rather than copied into the
SBOM unseen.

A component may name its build outputs in bomlens:artifact, a path relative to
the scan root (the property may repeat). The file is read here, and its
SHA-512 and SHA-256 hashes, its file name (bsi:component:filename) and what
kind of file it is (bsi:component:executable, bsi:component:archive and
bsi:component:structured, from the file's own bytes) are filled in. A value
for one of the three kinds that the declaration gives itself is kept instead
of the one read from the file. A hash the declaration gives for a component
with one build output is computed from the file and must match; an algorithm
the standard library cannot compute (BLAKE3) is refused, since it cannot be
checked. With one artifact these go on the component
itself. With several, each file becomes a nested component of type "file"
under the declared one (a CycloneDX assembly), carrying its own hashes and
properties, and the declared component carries none: one set of hashes cannot
describe several files.

Each build output is also named on an externalReferences entry of type
"distribution" carrying its SHA-512, which is where BSI TR-03183-2 v2.1.0
(section 8) puts the hash of the deployable component. Its url is the
component's bomlens:distribution-url when the declaration gives one (an
http(s) URL or a relative path), otherwise the build output's path relative
to the scan root. A component with several build outputs gets one entry per
nested file, each with its own path, so it cannot give one
bomlens:distribution-url for all of them. The component's own hashes stay as
they are.

A licence the declaration gives without an acknowledgement is marked
"concluded": it is the licence the supplier distributes the component under,
the distribution licence of BSI TR-03183-2. An acknowledgement it does give
is kept.

A first-party component with no version takes the product's version
(metadata.component.version). A file that has `dependencies` keeps them, and
the product depends on each of its components that nothing else in the file
depends on; a file without them makes the product depend on each component.
Any declared component still not reachable from the product afterwards is
linked from it too.

A build output that is missing because --exclude left its folder out of the
scanned copy (SCAN_EXCLUDE_PATHS, one path per line) is reported as such. When
the file is the one found at the scan target root rather than one given with
--components (DECLARED_COMPONENTS_DEFAULT=1), a missing build output says how
to scan without it (--no-components).

The labels the user knows the files by (the paths given on the command line)
come from DECLARED_COMPONENTS_LABELS, one per line in the order of the
arguments; without it the path is used.

A Yocto build (DECLARED_COMPONENTS_YOCTO=1: the SBOM was read from the
build's SPDX document or its manifests) has no build output folder to name a
file in, and a package's files sit in a different work directory for every
machine. There a component names its recipe instead, in bomlens:yocto-recipe
(the recipe name, PN), and does not add a component: the declaration is
applied to every package installed in the image that the recipe built: the
packages whose recipe the build recorded as PN, in the list the reader wrote
in this run (YOCTO_FILES_OUT, read through DECLARED_COMPONENTS_YOCTO_FILES)
or in bomlens:yocto:recipe. A package whose recipe the build did not record is
not matched by its name, and is named in the refusal or a warning. The
variants bitbake builds for another multilib or the SDK (lib32-PN, lib64-PN,
libx32-PN, nativesdk-PN) are recipes of their own; a warning names any the
image installs. Each gets the declared type, supplier, manufacturer, authors,
licences (concluded), copyright, description, external references and
properties, bomlens:origin and the mark, and keeps its name, version, purl,
CPE and hashes. Its files and their hashes, as the build recorded them, are
nested under it as type "file" components with their file names, when the
reader listed them (DECLARED_COMPONENTS_YOCTO_FILES, written by
parse-yocto-spdx.py from its YOCTO_FILES_OUT). No package hash is made up:
Yocto hashes files, SHA-256 and from 6.1 also SHA-512. A recipe that built no
installed package, a recipe declared twice, a version that is not the one the
build recorded, a field the build decides (hashes, purl, cpe, bom-ref, group,
mime-type), bomlens:artifact or bomlens:distribution-url beside the recipe, or
a recipe declaration outside a Yocto build are refused. In a Yocto build a
component without bomlens:yocto-recipe is added as anywhere else, but cannot
name a bomlens:artifact, nor take the name of a package the image installs
(that one is declared by its recipe). A declaration may not carry the
properties only the readers write (READER_OWNED: bomlens:identifiedBy,
bomlens:yocto:recipe, bomlens:layer, bomlens:yocto:arch), or the marks the
scan writes on the parts of the product (SCAN_MARKS: bomlens:source-project,
bomlens:layerRoot, bomlens:scan-target), in any scan.

Every component added here carries bomlens:declared = true. Any component
of the input SBOM that carries a bomlens:declared property at all (what an
earlier run added, or a component claiming the mark) is removed first, so
applying the same files twice gives the same SBOM and every marked component
afterwards is one this run wrote.

Exit 0 when applied, 3 when a file is refused (every problem is printed, and
the SBOM is left as it was), 1 when the SBOM itself cannot be read or written.
"""
import bz2
import copy
import hashlib
import json
import lzma
import os
import re
import sys
import urllib.parse
import zlib

MAX_DECLARATION_BYTES = 4 * 1024 * 1024
MAX_COMPONENTS = 10000
MAX_PROBLEMS = 50
# Enough of a file to see an ISO 9660 volume descriptor (at 0x8001).
HEAD_BYTES = 0x8800
# A PE header further into the file than this is not looked for.
MAX_PE_OFFSET = 16 * 1024 * 1024
ORIGIN = "bomlens:origin"
ARTIFACT = "bomlens:artifact"
RECIPE = "bomlens:yocto-recipe"
# The recipe the Yocto readers record on a package built from a recipe of
# another name, and the readers' own marks.
BUILT_FROM = "bomlens:yocto:recipe"
YOCTO_READERS = ("yocto-spdx", "yocto-manifest")
# Properties only the readers write: a declaration that carries one could pass
# a component of its own off as a package the build recorded.
READER_OWNED = ("bomlens:identifiedBy", BUILT_FROM, "bomlens:layer", "bomlens:yocto:arch")
# Marks the scan writes on the parts of the product (a project of a source
# tree, the root a merge keeps for an input, the scanned artifact). A component
# carrying one is set aside as a part, so a declaration cannot carry one.
SCAN_MARKS = ("bomlens:source-project", "bomlens:layerRoot", "bomlens:scan-target")
# A recipe name (PN) as bitbake allows it.
RECIPE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")
# Fields the build decides for a package declared by recipe.
FROM_BUILD = ("hashes", "purl", "cpe", "bom-ref", "group", "mime-type")
# Fields a recipe declaration sets on each package of the recipe.
TO_PACKAGES = ("type", "supplier", "manufacturer", "authors", "author", "publisher",
               "licenses", "copyright", "description", "scope", "tags")
MARK = "bomlens:declared"
DIST_URL = "bomlens:distribution-url"
ORIGINS = ("first-party", "third-party")
FILENAME = "bsi:component:filename"
EXECUTABLE = "bsi:component:executable"
ARCHIVE = "bsi:component:archive"
STRUCTURED = "bsi:component:structured"
# The values BSI TR-03183-2 v2.1.0 gives each file property.
KIND_VALUES = {
    EXECUTABLE: ("executable", "non-executable"),
    ARCHIVE: ("archive", "no archive"),
    STRUCTURED: ("structured", "unstructured"),
}
FILLED_HASHES = ("SHA-512", "SHA-256")

# CycloneDX 1.6 component types.
TYPES = ("application", "framework", "library", "container", "platform",
         "operating-system", "device", "device-driver", "firmware", "file",
         "machine-learning-model", "data", "cryptographic-asset")
HASH_ALGS = ("MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256",
             "SHA3-384", "SHA3-512", "BLAKE2b-256", "BLAKE2b-384", "BLAKE2b-512", "BLAKE3")
HASH_CONTENT = re.compile(r"^([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{96}|[a-fA-F0-9]{128})$")
EXTREF_TYPES = (
    "vcs", "issue-tracker", "website", "advisories", "bom", "mailing-list", "social",
    "chat", "documentation", "support", "source-distribution", "distribution",
    "distribution-intake", "license", "build-meta", "build-system", "release-notes",
    "security-contact", "model-card", "log", "configuration", "evidence", "formulation",
    "attestation", "threat-model", "adversary-model", "risk-assessment",
    "vulnerability-assertion", "exploitability-statement", "pentest-report",
    "static-analysis-report", "dynamic-analysis-report", "runtime-analysis-report",
    "component-analysis-report", "maturity-report", "certification-report",
    "codified-infrastructure", "quality-metrics", "poam", "electronic-signature",
    "digital-signature", "rfc-9116", "other")
SCOPES = ("required", "optional", "excluded")
SPDX_ID = re.compile(r"^[A-Za-z0-9.+-]+$")
PURL = re.compile(r"^pkg:[A-Za-z.+-][A-Za-z0-9.+-]*/.+")
MIME = re.compile(r"^[-+a-z0-9.]+/[-+a-z0-9.]+$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# A '%' that does not start a percent escape (%XX).
BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
HTTP_URL = re.compile(r"^https?://[^\s<>\"{}|\\^`]+$", re.IGNORECASE)
# Characters left as they are when a build output path becomes a relative
# reference (RFC 3987 iri-reference); the rest are percent-encoded.
PATH_SAFE = "/-._~!$&'()*+,;=:@"

STRING_FIELDS = ("name", "version", "bom-ref", "group", "description", "copyright",
                 "cpe", "purl", "publisher", "author", "mime-type")
# Single-line identifiers: a control character in one is a mistake, not text.
LINE_FIELDS = ("name", "version", "bom-ref", "group", "cpe", "purl", "publisher", "author")
ALLOWED = set(STRING_FIELDS) | {"type", "scope", "tags", "supplier", "manufacturer", "authors",
                                "hashes", "licenses", "externalReferences", "properties"}


class Refused(Exception):
    pass


def log(msg):
    print("[declared-components] " + msg, file=sys.stderr)


def props(comp, name):
    return [p.get("value") for p in comp.get("properties") or []
            if isinstance(p, dict) and p.get("name") == name]


# ---------------------------------------------------------------- field shapes
def _str_list(value):
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def _string_map(value, keys):
    """A JSON object whose keys are among `keys` and whose values are strings."""
    return isinstance(value, dict) and set(value) <= set(keys) \
        and all(isinstance(v, str) for v in value.values())


def _contact(value):
    return _string_map(value, ("name", "email", "phone", "bom-ref"))


def _entity(value):
    """CycloneDX organizationalEntity (supplier, manufacturer)."""
    if not isinstance(value, dict) or not set(value) <= {"name", "url", "contact", "address", "bom-ref"}:
        return False
    if "name" in value and not isinstance(value["name"], str):
        return False
    if "bom-ref" in value and not isinstance(value["bom-ref"], str):
        return False
    if "url" in value and not _str_list(value["url"]):
        return False
    if "contact" in value and not (isinstance(value["contact"], list) and all(_contact(c) for c in value["contact"])):
        return False
    if "address" in value and not _string_map(value["address"], (
            "bom-ref", "country", "region", "locality", "postOfficeBoxNumber", "postalCode", "streetAddress")):
        return False
    return True


def _hashes(value):
    return isinstance(value, list) and all(
        isinstance(h, dict) and set(h) == {"alg", "content"}
        and h["alg"] in HASH_ALGS and isinstance(h["content"], str) and HASH_CONTENT.match(h["content"])
        for h in value)


def _license(value):
    if not isinstance(value, dict) or not set(value) <= {"id", "name", "text", "url", "acknowledgement", "bom-ref"}:
        return False
    if ("id" in value) == ("name" in value):
        return False
    if "id" in value and not (isinstance(value["id"], str) and SPDX_ID.match(value["id"])):
        return False
    if "name" in value and not (isinstance(value["name"], str) and value["name"].strip()):
        return False
    if "text" in value and not (_string_map(value["text"], ("content", "contentType", "encoding"))
                                and "content" in value["text"]
                                and value["text"].get("encoding", "base64") == "base64"):
        return False
    for key in ("url", "bom-ref"):
        if key in value and not isinstance(value[key], str):
            return False
    return value.get("acknowledgement", "declared") in ("declared", "concluded")


def _licenses(value):
    """A list of {"license": ...} objects, or one {"expression": ...}."""
    if not isinstance(value, list):
        return False
    if any(isinstance(x, dict) and "expression" in x for x in value):
        return len(value) == 1 and isinstance(value[0], dict) \
            and set(value[0]) <= {"expression", "acknowledgement", "bom-ref"} \
            and isinstance(value[0]["expression"], str) and value[0]["expression"].strip() != "" \
            and value[0].get("acknowledgement", "declared") in ("declared", "concluded") \
            and isinstance(value[0].get("bom-ref", ""), str)
    return all(isinstance(x, dict) and set(x) == {"license"} and _license(x["license"]) for x in value)


def _extrefs(value):
    return isinstance(value, list) and all(
        isinstance(r, dict) and set(r) <= {"url", "type", "comment", "hashes"}
        and isinstance(r.get("url"), str) and r["url"].strip() != ""
        and r.get("type") in EXTREF_TYPES
        and isinstance(r.get("comment", ""), str)
        and ("hashes" not in r or _hashes(r["hashes"]))
        for r in value)


def _properties(value):
    return isinstance(value, list) and all(
        isinstance(p, dict) and set(p) <= {"name", "value"}
        and isinstance(p.get("name"), str) and isinstance(p.get("value", ""), str)
        for p in value)


_SPDX_IDS = []


def spdx_ids():
    """The SPDX ids the CycloneDX 1.6 schema accepts in license.id
    (cdx-spdx-ids.json, from its spdx.schema.json), or None when the list is
    missing, in which case only the shape of an id is checked."""
    if not _SPDX_IDS:
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cdx-spdx-ids.json"),
                      encoding="utf-8") as fh:
                ids = json.load(fh).get("ids")
            _SPDX_IDS.append(set(ids) if isinstance(ids, list) else None)
        except (OSError, ValueError, AttributeError):
            _SPDX_IDS.append(None)
    return _SPDX_IDS[0]


SHAPES = {
    "supplier": (_entity, 'an organization ({"name": ..., "url": [...], "contact": [...]})'),
    "manufacturer": (_entity, 'an organization ({"name": ..., "url": [...], "contact": [...]})'),
    "authors": (lambda v: isinstance(v, list) and all(_contact(c) for c in v),
                'a list of {"name": ..., "email": ..., "phone": ...}'),
    "hashes": (_hashes, 'a list of {"alg": ..., "content": ...} with a CycloneDX algorithm and a hex digest'),
    "licenses": (_licenses, 'a list of {"license": {"id": ...}} or {"license": {"name": ...}}, '
                            'or a single {"expression": ...}'),
    "externalReferences": (_extrefs, 'a list of {"url": ..., "type": ...} with a CycloneDX reference type'),
    "properties": (_properties, 'a list of {"name": ..., "value": ...}'),
    "tags": (_str_list, "a list of strings"),
}


# ---------------------------------------------------------------- file type
# How much of a compressed file is fed to its decompressor to see whether a
# tar is inside. A bzip2 block is decompressed only once it is read whole, and
# one block of incompressible data is close to 1 MB, so the first bytes alone
# are not enough.
MAX_INNER_INPUT = 2 * 1024 * 1024
INNER_BYTES = 512


def _new_decompressor(head):
    if head[:2] == b"\x1f\x8b":
        return "zlib", zlib.decompressobj(16 + zlib.MAX_WBITS)
    if head[:3] == b"BZh":
        return "bz2", bz2.BZ2Decompressor()
    if head[:6] == b"\xfd7zXZ\x00":
        return "lzma", lzma.LZMADecompressor()
    return None, None


def inner_head(fh, head):
    """The first bytes inside a gzip, bzip2 or xz file, or None.

    The file is fed in pieces until INNER_BYTES come out, at most
    MAX_INNER_INPUT bytes of it; the output is bounded the same way.
    """
    kind, dec = _new_decompressor(head)
    if dec is None:
        return None
    out = b""
    fed = 0
    fh.seek(0)
    try:
        while len(out) < INNER_BYTES:
            if kind == "zlib":
                data = dec.unconsumed_tail
                if not data:
                    if fed >= MAX_INNER_INPUT:
                        break
                    data = fh.read(64 * 1024)
                    fed += len(data)
                    if not data:
                        break
                out += dec.decompress(data, INNER_BYTES - len(out))
            else:
                data = b""
                if dec.needs_input:
                    if fed >= MAX_INNER_INPUT:
                        break
                    data = fh.read(64 * 1024)
                    fed += len(data)
                    if not data:
                        break
                out += dec.decompress(data, INNER_BYTES - len(out))
            if dec.eof:
                break
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError):
        return out or None
    return out


def file_kind(head, pe_signature=b"", inner=None):
    """(executable, archive, structured) from the first bytes of a file, the
    four bytes where its PE header would be, and the first bytes inside it
    when it is a compressed stream.

    structured follows BSI TR-03183-2 v2.1.0 (8.1.6): an archive that holds
    metadata about what it contains (zip, tar, also compressed, 7z, rar, rpm,
    deb and other ar archives, cpio, ISO 9660) is structured; a plain
    executable, a firmware image and a single compressed stream that is not a
    tar are not. zstd and lz4 cannot be opened with the standard library, so a
    tar inside one is not seen and the file counts as unstructured.
    """
    executable = False
    if head[:4] == b"\x7fELF" and len(head) >= 18:
        # e_type: 2 executable, 3 shared object or position-independent
        # executable. A relocatable object (1) or a core dump (4) is not.
        order = "little" if head[5:6] == b"\x01" else "big"
        executable = int.from_bytes(head[16:18], order) in (2, 3)
    elif head[:2] == b"MZ":
        executable = pe_signature == b"PE\x00\x00"
    elif head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                      b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        executable = True
    elif head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8:
        # A universal Mach-O binary and a Java class file share this magic.
        # The next word is the number of architectures in the first, a small
        # number, and the class file version in the second (45 or more).
        executable = int.from_bytes(head[4:8], "big") < 45
    tar = head[257:262] == b"ustar"
    with_index = (head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
                  or head[:6] == b"7z\xbc\xaf\x27\x1c"
                  or head[:7] == b"Rar!\x1a\x07"
                  or head[:8] == b"!<arch>\n"
                  or head[:4] == b"\xed\xab\xee\xdb"
                  or head[:6] in (b"070701", b"070702", b"070707")
                  or head[0x8001:0x8006] == b"CD001"
                  or tar)
    stream = (head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\x00"
              or head[:4] == b"\x28\xb5\x2f\xfd" or head[:4] == b"\x04\x22\x4d\x18")
    compressed_tar = stream and inner is not None and inner[257:262] == b"ustar"
    archive = with_index or stream
    structured = with_index or compressed_tar
    return executable, archive, structured


# Declared hash algorithms the standard library can compute, so a declared
# value can be checked against the file. BLAKE3 is not among them.
HASHLIB = {
    "MD5": lambda: hashlib.md5(), "SHA-1": lambda: hashlib.sha1(),
    "SHA-256": lambda: hashlib.sha256(), "SHA-384": lambda: hashlib.sha384(),
    "SHA-512": lambda: hashlib.sha512(), "SHA3-256": lambda: hashlib.sha3_256(),
    "SHA3-384": lambda: hashlib.sha3_384(), "SHA3-512": lambda: hashlib.sha3_512(),
    "BLAKE2b-256": lambda: hashlib.blake2b(digest_size=32),
    "BLAKE2b-384": lambda: hashlib.blake2b(digest_size=48),
    "BLAKE2b-512": lambda: hashlib.blake2b(digest_size=64),
}


def read_artifact(path, algs=()):
    """Hashes (SHA-512, SHA-256 and each of `algs`) and kinds of a file."""
    wanted = ["SHA-512", "SHA-256"] + [a for a in algs if a not in ("SHA-512", "SHA-256")]
    digests = {a: HASHLIB[a]() for a in wanted}
    head = b""
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            if len(head) < HEAD_BYTES:
                head += chunk[:HEAD_BYTES - len(head)]
            for d in digests.values():
                d.update(chunk)
        signature = b""
        if head[:2] == b"MZ" and len(head) >= 64:
            # The PE header sits where e_lfanew says, which can be past the
            # bytes kept above; read the four signature bytes there.
            offset = int.from_bytes(head[60:64], "little")
            if 64 <= offset <= MAX_PE_OFFSET:
                fh.seek(offset)
                signature = fh.read(4)
        inner = inner_head(fh, head)
    executable, archive, structured = file_kind(head, signature, inner)
    return {
        "hashes": [{"alg": "SHA-512", "content": digests["SHA-512"].hexdigest()},
                   {"alg": "SHA-256", "content": digests["SHA-256"].hexdigest()}],
        "computed": {a: d.hexdigest() for a, d in digests.items()},
        "kinds": {
            EXECUTABLE: "executable" if executable else "non-executable",
            ARCHIVE: "archive" if archive else "no archive",
            STRUCTURED: "structured" if structured else "unstructured",
        },
    }


def excluded_paths():
    """The paths --exclude took out of the scanned copy (SCAN_EXCLUDE_PATHS,
    one relative path per line), so a missing artifact under one of them is
    reported as excluded rather than as not built."""
    out = []
    for line in os.environ.get("SCAN_EXCLUDE_PATHS", "").split("\n"):
        p = "/".join(x for x in line.strip().split("/") if x not in ("", "."))
        if p:
            out.append(p)
    return out


def resolve_artifact(root, value):
    """The real path of an artifact inside root, or raise Refused with why."""
    if not isinstance(value, str) or not value.strip():
        raise Refused("bomlens:artifact is empty")
    if CONTROL.search(value):
        raise Refused("bomlens:artifact '%s' holds a control character" % value.encode("unicode_escape").decode())
    if "\\" in value:
        raise Refused("bomlens:artifact '%s' uses a backslash; write the path with forward slashes" % value)
    if value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        raise Refused("bomlens:artifact '%s' is an absolute path; give the path relative to the scan target root" % value)
    parts = [p for p in value.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise Refused("bomlens:artifact '%s' contains '..'; it must stay inside the scan target" % value)
    if not parts:
        raise Refused("bomlens:artifact '%s' names the scan target itself, not a file" % value)
    candidate = os.path.join(root, *parts)
    real = os.path.realpath(candidate)
    if os.path.commonpath([root, real]) != root:
        raise Refused("bomlens:artifact '%s' leads outside the scan target through a symbolic link" % value)
    if not os.path.exists(real):
        rel = "/".join(parts)
        # An exact match first. Whether the scanned folder's file system tells
        # case apart is not known here, so a match that holds only without
        # regard to case says so instead of claiming the --exclude did it.
        excluded = excluded_paths()
        for ex in excluded:
            if rel == ex or rel.startswith(ex + "/"):
                raise Refused("bomlens:artifact '%s' is under '%s', which --exclude leaves out of the scan; "
                              "drop that --exclude or list the file elsewhere" % (value, ex))
        for ex in excluded:
            if rel.lower() == ex.lower() or rel.lower().startswith(ex.lower() + "/"):
                raise Refused("bomlens:artifact '%s' does not exist in the scan target. It matches --exclude '%s' "
                              "if letter case is ignored, as it is on macOS and Windows; if that is the folder "
                              "you meant, drop that --exclude or list the file elsewhere, otherwise build it "
                              "before the scan or fix the path" % (value, ex))
        hint = "build it before the scan, or fix the path"
        if os.environ.get("DECLARED_COMPONENTS_DEFAULT") == "1":
            hint += ("; this file was read because it is at the scan target root, "
                     "so pass --no-components to scan without it")
        raise Refused("bomlens:artifact '%s' does not exist in the scan target; %s" % (value, hint))
    if not os.path.isfile(real):
        raise Refused("bomlens:artifact '%s' is not a regular file" % value)
    return real, "/".join(parts)


# ---------------------------------------------------------------- reading
def load_declaration(path, label):
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise Refused("%s: cannot be read (%s)" % (label, exc.strerror or exc))
    if size > MAX_DECLARATION_BYTES:
        raise Refused("%s: larger than %d MiB" % (label, MAX_DECLARATION_BYTES // (1024 * 1024)))
    try:
        with open(path, encoding="utf-8-sig") as fh:
            doc = json.load(fh)
    except UnicodeDecodeError:
        raise Refused("%s: not UTF-8 text" % label)
    except json.JSONDecodeError as exc:
        raise Refused("%s: not valid JSON (line %d, column %d: %s)" % (label, exc.lineno, exc.colno, exc.msg))
    except (OSError, ValueError, RecursionError) as exc:
        raise Refused("%s: cannot be read (%s)" % (label, exc.__class__.__name__))
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise Refused('%s: not a CycloneDX document (it needs "bomFormat": "CycloneDX")' % label)
    if "specVersion" in doc and not isinstance(doc.get("specVersion"), str):
        raise Refused("%s: specVersion is not a string" % label)
    if not isinstance(doc.get("components"), list):
        raise Refused('%s: has no "components" array' % label)
    if len(doc["components"]) > MAX_COMPONENTS:
        raise Refused("%s: lists more than %d components" % (label, MAX_COMPONENTS))
    deps = doc.get("dependencies")
    if deps is not None:
        ok = isinstance(deps, list) and all(
            isinstance(d, dict) and set(d) <= {"ref", "dependsOn"} and isinstance(d.get("ref"), str)
            and isinstance(d.get("dependsOn", []), list)
            and all(isinstance(x, str) for x in d.get("dependsOn", []))
            for d in deps)
        if not ok:
            raise Refused('%s: "dependencies" is not a CycloneDX dependency list ({"ref": ..., "dependsOn": [...]})' % label)
    return doc


def check_recipe(comp, where, yocto, problems):
    """The rules for bomlens:yocto-recipe, and for bomlens:artifact in a Yocto
    build. Returns the recipe name, or "" when the component names none."""
    recipes = props(comp, RECIPE)
    if not recipes:
        if yocto and props(comp, ARTIFACT):
            problems.append("%s: bomlens:artifact names a file of a build output folder, which a Yocto build scan "
                            "does not read; name the recipe that installs it in bomlens:yocto-recipe instead" % where)
        return ""
    recipe = recipes[0]
    if len(recipes) > 1:
        problems.append("%s: has bomlens:yocto-recipe more than once; declare each recipe in its own component" % where)
    elif not RECIPE_NAME.match(recipe):
        problems.append("%s: bomlens:yocto-recipe '%s' is not a recipe name (PN, such as media-daemon)"
                        % (where, recipe.encode("unicode_escape").decode()))
    if props(comp, ARTIFACT):
        problems.append("%s: names both bomlens:artifact and bomlens:yocto-recipe; a package of a Yocto build is "
                        "named by its recipe only" % where)
    if not yocto:
        problems.append("%s: bomlens:yocto-recipe applies to a Yocto build scan only (a build directory, or its "
                        "SPDX document given with --analyze); for a source scan name the build output in "
                        "bomlens:artifact" % where)
    for key in FROM_BUILD:
        if key in comp:
            problems.append("%s: %s is taken from the Yocto build for the packages of recipe '%s'; remove it"
                            % (where, key, recipe))
    if props(comp, DIST_URL):
        problems.append("%s: %s names one file, and recipe '%s' installs packages of files; remove it"
                        % (where, DIST_URL, recipe))
    for key in KIND_VALUES:
        if props(comp, key):
            problems.append("%s: %s describes one file, and recipe '%s' installs packages of files; remove it"
                            % (where, key, recipe))
    return recipe


def check_component(comp, where, product_version, problems, yocto=False):
    """A cleaned copy of a declared component, or None when it is refused."""
    if not isinstance(comp, dict):
        problems.append("%s: is not a JSON object" % where)
        return None
    name = comp.get("name")
    if not isinstance(name, str) or not name.strip():
        problems.append("%s: has no name" % where)
        return None
    name = name.strip()
    where = "%s '%s'" % (where, name)
    bad = len(problems)
    if "components" in comp:
        problems.append("%s: nested components are not read; list each one at the top level of the file" % where)
    for key in sorted(set(comp) - ALLOWED - {"components"}):
        problems.append("%s: field '%s' is not read from a declaration file (allowed: %s)"
                        % (where, key, ", ".join(sorted(ALLOWED))))
    if comp.get("type") not in TYPES:
        problems.append("%s: type '%s' is not a CycloneDX component type (%s)" % (where, comp.get("type"), ", ".join(TYPES)))
    for key in STRING_FIELDS:
        if key in comp and not isinstance(comp[key], str):
            problems.append("%s: %s is not a string" % (where, key))
        elif key in LINE_FIELDS and key in comp and CONTROL.search(comp[key]):
            problems.append("%s: %s holds a control character" % (where, key))
    if isinstance(comp.get("bom-ref"), str) and not comp["bom-ref"].strip():
        problems.append("%s: bom-ref is empty" % where)
    if isinstance(comp.get("purl"), str) and not PURL.match(comp["purl"]):
        problems.append("%s: purl '%s' is not a package URL (pkg:type/name@version)" % (where, comp["purl"]))
    if isinstance(comp.get("mime-type"), str) and not MIME.match(comp["mime-type"]):
        problems.append("%s: mime-type '%s' is not a media type" % (where, comp["mime-type"]))
    if "scope" in comp and comp["scope"] not in SCOPES:
        problems.append("%s: scope must be one of %s" % (where, ", ".join(SCOPES)))
    for key, (check, shape) in SHAPES.items():
        if key in comp and not check(comp[key]):
            problems.append("%s: %s is not %s" % (where, key, shape))
    known = spdx_ids()
    if known is not None and SHAPES["licenses"][0](comp.get("licenses", [])):
        for entry in comp.get("licenses", []):
            lid = (entry.get("license") or {}).get("id")
            if lid is not None and lid not in known:
                problems.append("%s: license id '%s' is not on the SPDX license list; name it LicenseRef-<name> "
                                "in a license name ({\"license\": {\"name\": \"LicenseRef-%s\"}}) or in an "
                                "expression, which BSI TR-03183-2 reads where a plain name is not"
                                % (where, lid, re.sub(r"[^A-Za-z0-9.-]", "-", lid)))
    if len(problems) > bad:
        return None
    origin = props(comp, ORIGIN)
    if not origin:
        problems.append("%s: has no bomlens:origin property; add one with the value first-party or third-party" % where)
    elif len(origin) > 1:
        problems.append("%s: has bomlens:origin more than once" % where)
    elif origin[0] not in ORIGINS:
        problems.append("%s: bomlens:origin is '%s'; it must be first-party or third-party" % (where, origin[0]))
    for key, values in KIND_VALUES.items():
        given = props(comp, key)
        if len(given) > 1 or any(v not in values for v in given):
            problems.append("%s: %s must be given once, as %s" % (where, key, " or ".join("'%s'" % v for v in values)))
    dist = props(comp, DIST_URL)
    if len(dist) > 1:
        problems.append("%s: has %s more than once" % (where, DIST_URL))
    elif dist and not distribution_url_ok(dist[0]):
        problems.append("%s: %s '%s' is neither an http(s) URL nor a relative path inside the delivery "
                        "(no spaces, control characters, backslashes, '..', leading '/', scheme, or '%%' "
                        "that is not a %%XX escape)"
                        % (where, DIST_URL, dist[0].encode("unicode_escape").decode()))
    elif dist and len(props(comp, ARTIFACT)) > 1:
        problems.append("%s: has several bomlens:artifact files, so it cannot give one %s for all of them; "
                        "each file is named by its own path" % (where, DIST_URL))
    if len(props(comp, ARTIFACT)) > 1 and any(props(comp, key) for key in KIND_VALUES):
        problems.append("%s: has several bomlens:artifact files, so it cannot give one %s value for all of them"
                        % (where, "/".join(KIND_VALUES)))
    for key in READER_OWNED + SCAN_MARKS:
        if props(comp, key):
            problems.append("%s: %s is written by the scan, not by a declaration; remove it" % (where, key))
    recipe = check_recipe(comp, where, yocto, problems)
    version = comp.get("version", "").strip()
    # A package declared by recipe has the version the build recorded.
    if not version and origin == ["third-party"] and not recipe:
        problems.append("%s: is third-party and has no version; write the version the supplier gave" % where)
    if len(problems) > bad:
        return None
    out = copy.deepcopy(comp)
    out["name"] = name
    out["version"] = version if recipe else (version or product_version)
    if recipe:
        out["_recipe"] = recipe
    for entry in out.get("licenses", []):
        target = entry["license"] if "license" in entry else entry
        target.setdefault("acknowledgement", "concluded")
    # The mark is this step's own; one written in the file is not trusted.
    out["properties"] = [p for p in out.get("properties", []) if p.get("name") != MARK] \
        + [{"name": MARK, "value": "true"}]
    return out


def distribution_url_ok(value):
    """An http(s) URL, or a relative path that stays inside the delivery."""
    if not value or CONTROL.search(value) or re.search(r"\s", value) or BAD_ESCAPE.search(value):
        return False
    if HTTP_URL.match(value):
        return True
    if value.startswith("/") or "\\" in value or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value):
        return False
    return ".." not in value.split("/")


def add_distribution(comp, url, hashes):
    """Name the deployable file on a distribution reference, with its SHA-512."""
    refs = comp.setdefault("externalReferences", [])
    sha512 = [h for h in hashes if h.get("alg") == "SHA-512"]
    for ref in refs:
        if ref.get("type") == "distribution" and ref.get("url") == url:
            if sha512:
                ref["hashes"] = [h for h in ref.get("hashes") or [] if h.get("alg") != "SHA-512"] + sha512
            return
    entry = {"type": "distribution", "url": url}
    if sha512:
        entry["hashes"] = sha512
    refs.append(entry)


def path_reference(rel, keep_escapes=False):
    """A relative path as a relative reference (iri-reference): characters
    outside PATH_SAFE are percent-encoded (escapes a declaration already
    wrote are kept when keep_escapes), and a colon in the first segment is
    put behind "./" so the reference never reads as a scheme."""
    ref = urllib.parse.quote(rel, safe=PATH_SAFE + ("%" if keep_escapes else ""))
    if ":" in ref.split("/", 1)[0]:
        ref = "./" + ref
    return ref


def distribution_reference(value):
    """The url of a declared bomlens:distribution-url (already checked)."""
    return value if HTTP_URL.match(value) else path_reference(value, keep_escapes=True)


def is_declared(comp):
    """A component that carries this step's mark at all, with any value and
    any number of times: one an earlier run added, or one that claims to be.
    Either way it is taken out, so after this step every marked component in
    the SBOM is one this run wrote (the first-party exemption of the
    conformance check relies on that)."""
    if not isinstance(comp, dict):
        return False
    properties = comp.get("properties")
    return isinstance(properties, list) and any(
        isinstance(p, dict) and p.get("name") == MARK for p in properties)


def read_files(files, labels, root, given_root, product, product_version, existing_refs, existing_purls, problems,
               yocto=False):
    seen = {}          # (name, version) -> label
    declared = []      # (label, component)
    by_recipe = []     # (label, component) declared by bomlens:yocto-recipe
    recipes_seen = {}  # recipe -> label
    file_deps = []     # (label, dependencies or None, [refs of the file])
    refs_seen = {}
    for path, label in zip(files, labels):
        # A declaration that sits in the scanned tree (the default file) is
        # read only when it really is there, not through a link out of it.
        lexical = os.path.abspath(path)
        if os.path.commonpath([given_root, lexical]) == given_root \
                and os.path.commonpath([root, os.path.realpath(lexical)]) != root:
            problems.append("%s: leads outside the scan target through a symbolic link" % label)
            continue
        before = len(problems)
        try:
            doc = load_declaration(path, label)
            if not doc["components"]:
                log("WARN: %s lists no components" % label)
            file_refs = []
            for i, raw in enumerate(doc["components"]):
                comp = check_component(raw, "%s: component #%d" % (label, i + 1), product_version, problems, yocto)
                if comp is None:
                    continue
                where = "%s: component '%s'" % (label, comp["name"])
                if "_recipe" in comp:
                    recipe = comp["_recipe"]
                    if recipe in recipes_seen:
                        problems.append("recipe '%s' is declared twice (%s and %s); keep it in one place"
                                        % (recipe, recipes_seen[recipe], label))
                        continue
                    recipes_seen[recipe] = label
                    by_recipe.append((label, comp))
                    continue
                key = (comp["name"], comp["version"])
                if key in seen:
                    problems.append("%s@%s is declared twice (%s and %s); keep it in one place"
                                    % (comp["name"], comp["version"], seen[key], label))
                    continue
                seen[key] = label
                ref = comp.get("bom-ref") or "declared:%s@%s" % key
                comp["bom-ref"] = ref
                if ref in existing_refs or ref == product.get("bom-ref"):
                    problems.append("%s: bom-ref '%s' is already used by a component the scan found; choose another" % (where, ref))
                    continue
                if ref in refs_seen:
                    problems.append("%s: bom-ref '%s' is used twice (%s and %s)" % (where, ref, refs_seen[ref], label))
                    continue
                refs_seen[ref] = label
                artifacts = props(comp, ARTIFACT)
                resolved = []
                for value in artifacts:
                    try:
                        resolved.append(resolve_artifact(root, value))
                    except Refused as exc:
                        problems.append("%s: %s" % (where, exc))
                if len(resolved) != len(artifacts):
                    continue
                rels = [rel for _, rel in resolved]
                twice = sorted({rel for rel in rels if rels.count(rel) > 1})
                if twice:
                    problems.append("%s: lists bomlens:artifact '%s' more than once" % (where, twice[0]))
                    continue
                facts = artifact_facts(comp, resolved, where, problems)
                if facts is None:
                    continue
                comp["_artifacts"] = resolved
                comp["_facts"] = facts
                if comp.get("purl") in existing_purls:
                    log("WARN: %s: the scan already lists %s; both are kept" % (where, comp["purl"]))
                declared.append((label, comp))
                file_refs.append(ref)
            file_deps.append((label, doc.get("dependencies"), file_refs))
        except Refused as exc:
            problems.append(str(exc))
        except (RecursionError, AttributeError, TypeError, KeyError, ValueError) as exc:
            del problems[before:]
            problems.append("%s: could not be read as a declaration file (%s); check it against the CycloneDX 1.6 component format"
                            % (label, exc.__class__.__name__))
    return declared, file_deps, refs_seen, by_recipe


def artifact_facts(comp, resolved, where, problems):
    """What each build output says about itself, with the hashes the
    declaration gives checked against the file; None when refused."""
    declared = comp.get("hashes") or []
    if not resolved:
        return []
    if declared and len(resolved) > 1:
        problems.append("%s: gives hashes but has several bomlens:artifact files, which one set of hashes "
                        "cannot describe; remove the hashes (each file gets its own)" % where)
        return None
    algs = [h["alg"] for h in declared]
    unverifiable = sorted({a for a in algs if a not in HASHLIB})
    if unverifiable:
        problems.append("%s: gives a %s hash, which cannot be computed here to check it against %s; remove it"
                        % (where, "/".join(unverifiable), resolved[0][1]))
        return None
    try:
        facts = [read_artifact(real, algs) for real, _ in resolved]
    except OSError as exc:
        problems.append("%s: a build output could not be read (%s)" % (where, exc.strerror or exc))
        return None
    for h in declared:
        actual = facts[0]["computed"][h["alg"]]
        if actual != h["content"].lower():
            problems.append("%s: the %s hash it gives does not match %s (the file has %s)"
                            % (where, h["alg"], resolved[0][1], actual))
            return None
    return facts


def check_refs(declared, file_deps, refs_seen, existing_refs, problems):
    """Graph and reference checks that need every file read first."""
    all_refs = existing_refs | set(refs_seen)
    for label, fdeps, file_refs in file_deps:
        for d in fdeps or []:
            if d["ref"] not in file_refs:
                problems.append("%s: dependencies names '%s', which is not a component of this file" % (label, d["ref"]))
            for target in d.get("dependsOn", []):
                if target not in all_refs:
                    problems.append("%s: dependencies of '%s' name '%s', which is neither a declared component nor one the scan found"
                                    % (label, d["ref"], target))
    # The nested file components of a multi-artifact component get
    # <ref>#<path>; such a reference must not be one already in use.
    children = {}
    for label, comp in declared:
        if len(comp["_artifacts"]) < 2:
            continue
        for _, rel in comp["_artifacts"]:
            child = "%s#%s" % (comp["bom-ref"], rel)
            if child in all_refs or child in children:
                problems.append("%s: component '%s': the reference '%s' its file %s would get is already used; "
                                "give the component another bom-ref" % (label, comp["name"], child, rel))
            children[child] = label
    return all_refs


def fill_artifacts(declared):
    """Fill what the build outputs say about themselves."""
    for _, comp in declared:
        resolved = comp.pop("_artifacts")
        all_facts = comp.pop("_facts")
        dist = props(comp, DIST_URL)
        if not resolved:
            if dist:
                add_distribution(comp, distribution_reference(dist[0]), [])
            continue
        origin = props(comp, ORIGIN)[0]
        if len(resolved) == 1:
            _, rel = resolved[0]
            facts = all_facts[0]
            kinds = facts["kinds"]
            for key in KIND_VALUES:
                given = props(comp, key)
                if given:
                    kinds[key] = given[0]
            comp["hashes"] = [h for h in comp.get("hashes") or [] if h.get("alg") not in FILLED_HASHES] + facts["hashes"]
            comp["properties"] = [p for p in comp["properties"] if p.get("name") not in (FILENAME,) + tuple(KIND_VALUES)] \
                + [{"name": FILENAME, "value": os.path.basename(rel)}] \
                + [{"name": key, "value": kinds[key]} for key in KIND_VALUES]
            add_distribution(comp, distribution_reference(dist[0]) if dist else path_reference(rel), facts["hashes"])
            continue
        files_out = []
        for (_, rel), facts in zip(resolved, all_facts):
            child = {
                "type": "file",
                "bom-ref": "%s#%s" % (comp["bom-ref"], rel),
                "name": rel,
                "version": comp["version"],
                "hashes": facts["hashes"],
                "properties": [{"name": ORIGIN, "value": origin}, {"name": ARTIFACT, "value": rel},
                               {"name": MARK, "value": "true"},
                               {"name": FILENAME, "value": os.path.basename(rel)}]
                + [{"name": key, "value": facts["kinds"][key]} for key in KIND_VALUES],
            }
            if isinstance(comp.get("supplier"), dict):
                child["supplier"] = copy.deepcopy(comp["supplier"])
            add_distribution(child, path_reference(rel), facts["hashes"])
            files_out.append(child)
        comp["components"] = files_out
        comp["properties"] = [p for p in comp["properties"] if p.get("name") != FILENAME]
        comp["hashes"] = [h for h in comp.get("hashes") or [] if h.get("alg") not in FILLED_HASHES]
        if not comp["hashes"]:
            del comp["hashes"]


def is_build_package(comp):
    """A component one of the Yocto readers wrote (the step only runs on an
    SBOM a reader wrote in this run, and a declaration cannot carry these
    properties)."""
    return isinstance(comp, dict) and _properties(comp.get("properties", [])) \
        and any(r in YOCTO_READERS for r in props(comp, "bomlens:identifiedBy"))


def recipe_of(comp, recipes):
    """The recipe (PN) the build recorded for a package, or None when it
    recorded none: the readers' list by bom-ref, else bomlens:yocto:recipe."""
    ref = comp.get("bom-ref")
    known = recipes.get(ref) if isinstance(ref, str) else None
    if isinstance(known, str) and known:
        return known
    built = props(comp, BUILT_FROM)
    return built[0] if built and isinstance(built[0], str) and built[0] else None


def load_yocto_facts(path):
    """({package bom-ref: [{"name", "hashes"}]}, {package bom-ref: recipe}) the
    Yocto reader listed (YOCTO_FILES_OUT), or two empty maps."""
    if not path:
        return {}, {}
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        files, recipes = doc.get("files"), doc.get("recipes")
    except (OSError, ValueError, AttributeError, RecursionError) as exc:
        log("WARN: the package list of the Yocto build could not be read (%s); only packages that name "
            "their recipe in bomlens:yocto:recipe can be declared, without their files" % exc.__class__.__name__)
        return {}, {}
    return (files if isinstance(files, dict) else {}), (recipes if isinstance(recipes, dict) else {})


def package_file_entries(listed):
    """The listed files of one package that are usable: a path, each once,
    with the hashes in their CycloneDX shape."""
    out, seen = [], set()
    for f in listed if isinstance(listed, list) else []:
        if not isinstance(f, dict):
            continue
        path = f.get("name")
        if not isinstance(path, str) or not path or CONTROL.search(path) or path in seen:
            continue
        seen.add(path)
        hashes = f.get("hashes") if _hashes(f.get("hashes", [])) else []
        out.append((path, hashes))
    return out


# The prefixes bitbake gives the variants of a recipe built for another
# multilib or for the SDK (lib32-zlib, nativesdk-zlib). They are recipes of
# their own, and a declaration of zlib does not cover them.
VARIANT = re.compile(r"^(lib32|lib64|libx32|nativesdk)-(.+)$")


def match_recipes(comps, by_recipe, yocto_files, yocto_recipes, all_refs, problems):
    """[(declaration, [package components])] for each recipe declared, with
    every refusal (no package, another version, a reference in use) noted.
    A package matches only when the build recorded its recipe."""
    out = []
    child_refs = set()
    known = [(c, recipe_of(c, yocto_recipes)) for c in comps if is_build_package(c)]
    for label, decl in by_recipe:
        recipe = decl["_recipe"]
        where = "%s: component '%s'" % (label, decl["name"])
        matched = [c for c, r in known if r == recipe]
        unknown = sorted(str(c.get("name")) for c, r in known if r is None and c.get("name") == recipe)
        if not matched:
            if unknown:
                problems.append("%s: the build did not record which recipe built the installed package '%s', so "
                                "recipe '%s' (bomlens:yocto-recipe) cannot be matched to it. Build with create-spdx, "
                                "or keep license.manifest beside the image manifest, so the recipe is recorded"
                                % (where, unknown[0], recipe))
                continue
            hint = ""
            named = [r for c, r in known if r and c.get("name") == recipe]
            if named:
                hint = "; the package named '%s' comes from recipe '%s'" % (recipe, named[0])
            problems.append("%s: recipe '%s' (bomlens:yocto-recipe) built no package installed in this image%s. "
                            "Give the recipe name (PN) of a package the image installs, or remove the component"
                            % (where, recipe, hint))
            continue
        if unknown:
            log("WARN: %s: the build did not record the recipe of the installed package '%s', so recipe '%s' "
                "is not declared on it" % (where, unknown[0], recipe))
        variants = sorted({r for _, r in known if r and VARIANT.match(r) and VARIANT.match(r).group(2) == recipe})
        if variants:
            log("WARN: %s: %s also installed packages in this image; a declaration of '%s' does not cover "
                "them, so declare %s separately"
                % (where, ", ".join("recipe '%s'" % v for v in variants), recipe,
                   "those recipes" if len(variants) > 1 else "that recipe"))
        version = decl.get("version")
        if version:
            recorded = sorted({str(c.get("version") or "") for c in matched} - {version})
            if recorded:
                problems.append("%s: version '%s' is not the one the build recorded for recipe '%s' (%s); "
                                "remove the version, the packages keep theirs"
                                % (where, version, recipe, ", ".join(recorded)))
                continue
        for c in matched:
            ref = c.get("bom-ref")
            if not isinstance(ref, str):
                continue
            for path, _ in package_file_entries(yocto_files.get(ref)):
                child = "%s#%s" % (ref, path)
                if child in all_refs or child in child_refs:
                    problems.append("%s: the reference '%s' the file %s of package '%s' would get is already used"
                                    % (where, child, path, c.get("name")))
                child_refs.add(child)
        out.append((decl, matched))
    return out


def check_build_names(comps, declared, yocto_recipes, problems):
    """In a Yocto build, a component added by name only must not be a package
    the image already installs: that one is declared by its recipe."""
    installed = {}
    for c in comps:
        if is_build_package(c) and isinstance(c.get("name"), str):
            installed.setdefault(c["name"], recipe_of(c, yocto_recipes))
    for label, comp in declared:
        if comp["name"] in installed:
            recipe = installed[comp["name"]]
            problems.append("%s: component '%s': a package of that name is installed in the image%s; declare it "
                            "by its recipe (bomlens:yocto-recipe%s) rather than adding it again"
                            % (label, comp["name"], " by recipe '%s'" % recipe if recipe else "",
                               " = %s" % recipe if recipe else ""))


def apply_recipes(recipe_matches, yocto_files):
    """Put each recipe declaration on the packages of the recipe, with their
    files nested under them."""
    # The package keeps every property the reader wrote (bomlens:identifiedBy,
    # bomlens:yocto:recipe and the rest, which later steps read); only the
    # three this step writes are replaced. The declaration's own properties
    # never bring a reader-owned one (refused earlier, and left out here).
    replaced = (ORIGIN, RECIPE, MARK)
    reserved = replaced + READER_OWNED + SCAN_MARKS
    for decl, matched in recipe_matches:
        origin = props(decl, ORIGIN)[0]
        extra = [p for p in decl.get("properties", []) if p.get("name") not in reserved]
        for c in matched:
            for key in TO_PACKAGES:
                if key in decl:
                    c[key] = copy.deepcopy(decl[key])
            if decl.get("externalReferences"):
                refs = c.get("externalReferences") if isinstance(c.get("externalReferences"), list) else []
                c["externalReferences"] = refs + [r for r in copy.deepcopy(decl["externalReferences"]) if r not in refs]
            kept = [p for p in c.get("properties") or [] if p.get("name") not in replaced]
            c["properties"] = (kept + [copy.deepcopy(p) for p in extra if p not in kept]
                               + [{"name": ORIGIN, "value": origin}, {"name": RECIPE, "value": decl["_recipe"]},
                                  {"name": MARK, "value": "true"}])
            ref = c.get("bom-ref")
            entries = package_file_entries(yocto_files.get(ref)) if isinstance(ref, str) else []
            if not entries:
                continue
            children = []
            for path, hashes in entries:
                child = {"type": "file", "bom-ref": "%s#%s" % (ref, path), "name": path}
                if c.get("version"):
                    child["version"] = c["version"]
                if isinstance(c.get("supplier"), dict):
                    child["supplier"] = copy.deepcopy(c["supplier"])
                if hashes:
                    child["hashes"] = copy.deepcopy(hashes)
                child["properties"] = [{"name": ORIGIN, "value": origin}, {"name": MARK, "value": "true"},
                                       {"name": FILENAME, "value": path.rsplit("/", 1)[-1]}]
                children.append(child)
            c["components"] = children


def link_graph(product, product_version, deps, declared, file_deps, all_refs):
    if not product.get("bom-ref"):
        base = "%s@%s" % (product.get("name") or "product", product_version)
        ref, n = base, 1
        while ref in all_refs:
            n += 1
            ref = "%s-%d" % (base, n)
        product["bom-ref"] = ref
    root_ref = product["bom-ref"]
    by_ref = {d["ref"]: d for d in deps if isinstance(d.get("ref"), str)}

    def entry(ref):
        if ref not in by_ref:
            by_ref[ref] = {"ref": ref, "dependsOn": []}
            deps.append(by_ref[ref])
        by_ref[ref].setdefault("dependsOn", [])
        return by_ref[ref]

    def link(src, dst):
        e = entry(src)
        if dst not in e["dependsOn"]:
            e["dependsOn"].append(dst)

    entry(root_ref)
    for _, fdeps, file_refs in file_deps:
        for ref in file_refs:
            entry(ref)
        if fdeps:
            depended = set()
            for d in fdeps:
                for target in d.get("dependsOn", []):
                    link(d["ref"], target)
                    depended.add(target)
            for ref in file_refs:
                if ref not in depended:
                    link(root_ref, ref)
        else:
            for ref in file_refs:
                link(root_ref, ref)

    # A cycle in a file's own graph has no component nothing depends on: link
    # whatever the product still cannot reach.
    reach = set()

    def walk(start):
        stack = [start]
        while stack:
            cur = stack.pop()
            if cur in reach:
                continue
            reach.add(cur)
            stack.extend((by_ref.get(cur) or {}).get("dependsOn") or [])

    walk(root_ref)
    for _, comp in declared:
        if comp["bom-ref"] not in reach:
            link(root_ref, comp["bom-ref"])
            walk(comp["bom-ref"])


def sbom_problem(bom):
    """Why the SBOM is not one this step can add to, or None."""
    if not isinstance(bom, dict):
        return "it is not a JSON object"
    if not isinstance(bom.get("metadata", {}), dict) \
            or not isinstance((bom.get("metadata") or {}).get("component", {}), dict):
        return "metadata.component is not an object"
    for key in ("components", "dependencies"):
        value = bom.get(key)
        if value is not None and not (isinstance(value, list) and all(isinstance(x, dict) for x in value)):
            return "%s is not a list of objects" % key
    for d in bom.get("dependencies") or []:
        if not isinstance(d.get("ref"), str) or not _str_list(d.get("dependsOn", [])):
            return "dependencies holds an entry that is not {\"ref\": ..., \"dependsOn\": [...]}"
    return None


def main(argv):
    if len(argv) < 4:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 1
    bom_path, root, files = argv[1], argv[2], argv[3:]
    given = os.environ.get("DECLARED_COMPONENTS_LABELS", "").split("\n")
    labels = [given[i] if i < len(given) and given[i].strip() else f for i, f in enumerate(files)]
    given_root = os.path.abspath(root)
    root = os.path.realpath(root)
    if not os.path.isdir(root):
        log("ERROR: the scan target root %s is not a folder" % root)
        return 1
    try:
        with open(bom_path, encoding="utf-8") as fh:
            bom = json.load(fh)
    except (OSError, ValueError, RecursionError) as exc:
        log("ERROR: cannot read the SBOM %s: %s" % (bom_path, exc.__class__.__name__))
        return 1
    why = sbom_problem(bom)
    if why:
        log("ERROR: the SBOM %s cannot take declared components: %s" % (bom_path, why))
        return 1

    meta = bom.setdefault("metadata", {})
    product = meta.setdefault("component", {})
    product_version = product.get("version") if isinstance(product.get("version"), str) else ""
    product_version = product_version or os.environ.get("PROJECT_VERSION", "")

    # What an earlier run added is taken out first, so the result is the same
    # however many times the files are applied.
    old = bom.get("components") or []
    comps = [c for c in old if not is_declared(c)]
    dropped = {c.get("bom-ref") for c in old if is_declared(c) and c.get("bom-ref")}
    deps = [d for d in (bom.get("dependencies") or []) if d.get("ref") not in dropped]
    for d in deps:
        if isinstance(d.get("dependsOn"), list):
            d["dependsOn"] = [r for r in d["dependsOn"] if r not in dropped]

    existing_refs = set()

    def collect(items):
        for c in items:
            if isinstance(c, dict):
                if isinstance(c.get("bom-ref"), str):
                    existing_refs.add(c["bom-ref"])
                if isinstance(c.get("components"), list):
                    collect(c["components"])
    try:
        collect(comps)
    except RecursionError:
        log("ERROR: the SBOM %s nests components too deeply to read" % bom_path)
        return 1
    existing_purls = {c.get("purl") for c in comps if isinstance(c.get("purl"), str)}

    yocto = os.environ.get("DECLARED_COMPONENTS_YOCTO") == "1"
    problems = []
    declared, file_deps, refs_seen, by_recipe = read_files(files, labels, root, given_root, product, product_version,
                                                           existing_refs, existing_purls, problems, yocto)
    all_refs = check_refs(declared, file_deps, refs_seen, existing_refs, problems)
    yocto_files, yocto_recipes = load_yocto_facts(os.environ.get("DECLARED_COMPONENTS_YOCTO_FILES", "")) \
        if yocto else ({}, {})
    recipe_matches = match_recipes(comps, by_recipe, yocto_files, yocto_recipes, all_refs, problems)
    if yocto:
        check_build_names(comps, declared, yocto_recipes, problems)
    if problems:
        for p in problems[:MAX_PROBLEMS]:
            log("ERROR: " + p)
        if len(problems) > MAX_PROBLEMS:
            log("ERROR: ... and %d more" % (len(problems) - MAX_PROBLEMS))
        return 3

    try:
        fill_artifacts(declared)
    except OSError as exc:
        log("ERROR: a build output could not be read: %s" % exc)
        return 1
    # Packages declared by recipe are already in the graph the build recorded;
    # a file of recipe declarations alone adds nothing to it.
    if declared or not by_recipe:
        link_graph(product, product_version, deps, declared, file_deps, all_refs)
    apply_recipes(recipe_matches, yocto_files)

    bom["components"] = comps + [comp for _, comp in declared]
    bom["dependencies"] = deps
    tmp = bom_path + ".declared.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(bom, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, bom_path)
    except OSError as exc:
        log("ERROR: cannot write the SBOM %s: %s" % (bom_path, exc))
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return 1
    first = sum(1 for _, c in declared if props(c, ORIGIN) == ["first-party"])
    if declared or not by_recipe:
        print("[declared-components] added %d declared component(s) (%d first-party, %d third-party) from %d file(s)"
              % (len(declared), first, len(declared) - first, len(files)))
    for decl, matched in recipe_matches:
        nested = sum(len(c.get("components") or []) for c in matched)
        print("[declared-components] recipe '%s' (%s): declared on %d package(s): %s; %d file(s) with their hashes"
              % (decl["_recipe"], props(decl, ORIGIN)[0], len(matched),
                 ", ".join(sorted(str(c.get("name")) for c in matched)), nested))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
