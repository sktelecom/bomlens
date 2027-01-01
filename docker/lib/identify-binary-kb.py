#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Identify open-source components in the binaries of a root filesystem from a binary knowledge base.

Usage: identify-binary-kb.py <rootfs> [kb.sqlite3 | kb-directory [more-tree [<tree> <label>]...]] > components.json

With `more-tree` (the whole extraction of a firmware image), the rootfs is read first and then
everything else under that tree: an image can carry a second system tree, a container store or a
driver archive beside the rootfs, and a component linked into a program there has no other record.
A file is reported by its path inside its tree; when another tree already holds other content at that
path, by its path inside `more-tree`.

Each `<tree> <label>` pair after `more-tree` is read last, as if the tree sat at `<label>` inside
`more-tree`: scan-firmware.sh moves a container store out of a root filesystem to read it on its
own, and its files are named by the place the store had in the extraction.

The knowledge base is built from the sources of each release (see binarykb.py), so this finds
components that left no version string and no package record behind: a library linked into a
program, a daemon whose banner was compiled out. It never overrides another judgement; the merge
in scan-firmware.sh keeps whichever record already carries a version.

What a result says, and how far to trust it:

  version        Written only when exactly one release of the component fits the strings found.
                 When several fit (mbed TLS builds that leave the version out, for one), the
                 component is reported without a version and `bomlens:versionCandidates` lists them,
                 so nothing is matched against a release nobody could pick.
  newer          When the one release that fits is the newest the database has, the shipped version
                 can be newer, and a version that is not in the database comes back as its nearest
                 neighbour (a measured failure: zlib 1.2.13 read as 1.2.11 and matched against four
                 vulnerabilities it does not have). The component is then reported without a version,
                 with `bomlens:versionMayBeNewer` and the release as `bomlens:versionCandidates`, and
                 lands in the component-versions template for the supplier to fill. Set
                 FW_BINKB_TRUST_NEWEST=true to write the version anyway, with the same marker.
  presence only  A component found by constant tables alone has no version.

A review file (FW_BINARY_KB_DECISIONS, a JSON list) records what a person decided about a result:
  {"component": "busybox", "decision": "exclude" | "confirm" | "version",
   "version": "1.36.1", "reason": "...", "reviewer": "...", "evidence_sha256": "..."}
`exclude` drops the component, `version` replaces the version, `confirm` marks the result reviewed.
A decision without a reason is ignored. With `evidence_sha256` it applies only while the file the
result was found in still has that hash, so a changed file goes back to review.
"""
import hashlib
import json
import os
import re
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import binarykb  # noqa: E402

def walk(root, more, extra=()):
    """(path, path inside its tree, path inside `more` or None for a file of root) of every file under
    root, then of every file under more outside root, then of every file of each (tree, label) in
    extra, named as if the tree sat at label inside more.

    The order decides which files fall under the cap, so the rootfs comes first."""
    skip = os.path.realpath(root)
    if more and os.path.realpath(more) == skip:
        more = None   # the rootfs is the whole extraction: there is nothing else to read
    yield from _walk_tops(root, more, skip)
    for tree, label in extra:
        label = label.strip("/")
        for dirpath, dirnames, filenames in os.walk(tree):
            dirnames.sort()
            for fn in sorted(filenames):
                p = os.path.join(dirpath, fn)
                full = os.path.relpath(p, tree)
                full = label + "/" + full if label else full
                yield p, MARKER.sub("", full, count=1), full


def _walk_tops(root, more, skip):
    for top in (root, more):
        if not top:
            continue
        for dirpath, dirnames, filenames in os.walk(top):
            if top != root:
                dirnames[:] = [d for d in dirnames if os.path.realpath(os.path.join(dirpath, d)) != skip]
                if os.path.realpath(dirpath) == skip:
                    dirnames[:] = []
                    continue
            dirnames.sort()   # the order decides which files fall under the cap and which copy of a file is listed first
            for fn in sorted(filenames):
                p = os.path.join(dirpath, fn)
                full = os.path.relpath(p, top)
                yield p, MARKER.sub("", full, count=1), (None if top == root else full)


# unblob names each nesting level `<something>_extract/`, and the carve pass adds
# `<image>.extracted/`. The same rootfs lands under both, so one file is seen twice.
MARKER = re.compile(r".*(?:_extract/|\.extracted/)")
MAX_EVIDENCE_FILES = 10
BAD_PURL_WARNED = set()   # components whose stored purl was left out, warned once each
WEAK_FACTOR = 2.5   # a score under this multiple of the stored threshold is reported as low confidence


def cap(name, default):
    """A positive integer from the environment, or the default.

    The caller forwards these as `-e NAME=` whether or not the user set one, so an unset cap
    arrives as an empty string and `int("")` raises. Anything that is not a positive integer
    falls back to the default: a cap is a safety limit, and a malformed one must not stop the
    pass or be read as zero and silently examine nothing.
    """
    raw = os.environ.get(name, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


MAX_FILES = cap("FW_BINKB_MAX_FILES", 50000)
MAX_BYTES = cap("FW_BINKB_MAX_BYTES", 64 * 1024 * 1024)


# Files that are a component's own although the name does not carry the component's name.
OWN_NAMES = {
    "zlib": ("libz",), "openssl": ("libcrypto", "libssl", "openssl"), "mbedtls": ("libmbedcrypto", "libmbedtls", "libmbedx509"),
    "iproute2": ("ip", "tc", "ss", "bridge"), "hostapd": ("hostapd", "wpad"), "wpa_supplicant": ("wpa_supplicant", "wpad"),
    "libpng": ("libpng",), "expat": ("libexpat",), "libcurl": ("libcurl",), "curl": ("curl", "libcurl"),
}


def is_own_file(component, rel):
    """True when a file is the component itself (libz.so.1 for zlib, bin/busybox for busybox).

    A hit in any other file means the component's code is inside a program that was built
    from it or linked it statically, which is the case a package record never shows.
    The name must start with the component's name or a known own name, followed by the end of the
    name, a dot, a dash or a digit; a name that only contains it (libzstd for zlib) is another file.
    """
    base = os.path.basename(rel).lower()
    comp = component.lower()
    names = {re.sub(r"[^a-z0-9_]", "", comp), re.sub(r"[^a-z0-9]", "", comp)}
    names.update(OWN_NAMES.get(comp, ()))
    for key in names:
        for stem in (key, "lib" + key):
            if re.match(re.escape(stem) + r"(?:$|[.\-_0-9])", base):
                return True
    return False


def split_by_version(per):
    """[(version or None, files)] for the files of one component in the rootfs.

    One result per name, unless the files disagree on the version: a library of one release next to a
    program that carries another release is two components, and one of them must not hide the other.
    A file that could not name a single version joins the groups whose version it still allows. When the
    strongest file of all allows none of the named versions, the files that allow none of them are one
    more component: a weaker copy that names its release must not hide the main copy of another release.
    Weaker disagreeing files are left as they were, since files of one package often disagree a little."""
    versions = sorted({x["resolved"] for x in per if x["resolved"]})
    rest = [x for x in per if not x["resolved"] and x["cands"] and not any(v in x["cands"] for v in versions)]
    apart = bool(versions) and bool(rest) and max(per, key=lambda x: x["rank"]) in rest
    if len(versions) < 2 and not apart:
        return [(versions[0] if versions else None, per)]
    out = [(v, [x for x in per if x["resolved"] == v or (not x["resolved"] and v in x["cands"])]) for v in versions]
    if apart:   # files found by tables alone name no version and stay with the strongest copy
        out.append((None, rest + [x for x in per if not x["cands"]]))
    return out


def candidates(per):
    """The releases the strongest file of a result without a version allows."""
    return set(max(per, key=lambda x: x["rank"])["cands"])


def results_of(per):
    """[(version or None, files, the files the evidence is taken from)] for one component.

    The rootfs is judged first and on its own, so what is read beside it never changes its versions.
    Beside it there can be many systems (a second filesystem, container layers) that ship different
    releases, so each of those files is placed on its own, and only under a release it allows: it adds
    its path to the result of the release it names, or to every result whose release it allows, or to a
    result without a version whose releases overlap its own. Otherwise it is a result of its own.
    Files that name a release come first and stronger files before weaker ones, so the outcome does not
    depend on what the directories are called."""
    rootfs = [x for x in per if not x["outside"]]
    out = [[v, list(files), list(files)] for v, files in split_by_version(rootfs)] if rootfs else []
    beside = sorted((x for x in per if x["outside"]),
                    key=lambda x: (not x["resolved"], not x["cands"], -x["rank"][0], -x["rank"][1], x["sha256"], x["file"]))
    for x in beside:
        v = x["resolved"]
        if v:
            same = [r for r in out if r[0] == v]
        elif x["cands"]:
            same = [r for r in out if r[0] in x["cands"]] \
                or [r for r in out if r[0] is None and candidates(r[2]) & set(x["cands"])][:1]
        else:   # found by tables alone: no release to disagree on, so it goes with the first result
            same = out[:1]
        if same:
            for r in same:
                r[1].append(x)
        else:
            out.append([v, [x], [x]])
    return out


def locate(arg):
    """The database file named by a path or a directory holding kb.sqlite3, or None."""
    if not arg:
        return None
    if os.path.isdir(arg):
        arg = os.path.join(arg, "kb.sqlite3")
    return arg if os.path.isfile(arg) else None


def load_decisions(path):
    if not path or not os.path.isfile(path):
        return []
    try:
        raw = json.load(open(path))
    except (OSError, ValueError) as exc:
        print(f"[binary-kb] WARN: cannot read the review file {path} ({exc}); ignoring it", file=sys.stderr)
        return []
    out = []
    for d in raw if isinstance(raw, list) else []:
        if not isinstance(d, dict) or d.get("decision") not in ("exclude", "confirm", "version") or not d.get("component"):
            print(f"[binary-kb] WARN: skipping a malformed review entry: {str(d)[:80]}", file=sys.stderr); continue
        if not str(d.get("reason", "")).strip():
            print(f"[binary-kb] WARN: skipping the review entry for {d['component']}: it gives no reason", file=sys.stderr); continue
        if d["decision"] == "version" and not str(d.get("version", "")).strip():
            print(f"[binary-kb] WARN: skipping the review entry for {d['component']}: no version given", file=sys.stderr); continue
        out.append(d)
    return out


def main():
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    root = sys.argv[1]
    more = sys.argv[3] if len(sys.argv) > 3 and os.path.isdir(sys.argv[3]) else None
    pairs = sys.argv[4:]
    extra = [(pairs[i], pairs[i + 1]) for i in range(0, len(pairs) - 1, 2) if os.path.isdir(pairs[i])]
    db_path = locate(sys.argv[2] if len(sys.argv) > 2 else os.environ.get("FW_BINARY_KB", ""))
    if not db_path or not os.path.isdir(root):
        print("[]")
        print("[binary-kb] no knowledge base given; skipping.", file=sys.stderr)
        return 0
    try:
        kb = binarykb.KnowledgeBase(db_path)
    except Exception as exc:   # a damaged or newer database must not stop the scan
        print(f"[binary-kb] WARN: cannot open {db_path} ({exc}); skipping", file=sys.stderr)
        print("[]")
        return 0
    h256 = hashlib.sha256()
    with open(db_path, "rb") as fh:
        for blk in iter(lambda: fh.read(1 << 20), b""):
            h256.update(blk)
    kb_sha = h256.hexdigest()
    include_other = os.environ.get("FW_BINKB_NONELF", "") == "true"
    trust_newest = os.environ.get("FW_BINKB_TRUST_NEWEST", "") == "true"
    decisions = load_decisions(os.environ.get("FW_BINARY_KB_DECISIONS", ""))

    # component -> best result and the files it was found in
    found = {}
    # The same file lands in more than one extraction directory, so a path with the same content is read
    # once. One content under several paths is listed under each and analysed once; the cap counts contents.
    seen, results, scanned, capped, unreadable, damaged = set(), {}, 0, False, 0, False
    shown = {}   # reported path -> the content first reported under it
    sizes = set()   # sizes of the contents analysed: past the cap only a file of such a size can be a copy
    # Where the rootfs sits below its extraction directory. The twin directory holds it at the same place.
    below = MARKER.sub("", os.path.relpath(os.path.abspath(root), os.path.abspath(more)), count=1) if more else "."
    prefix = "" if below.startswith(".") else below + "/"
    for p, rel, full in walk(root, more, extra):
        if os.path.islink(p) or not os.path.isfile(p):
            continue
        try:
            size = os.path.getsize(p)
            if size > MAX_BYTES or size < 64 or (capped and size not in sizes):
                continue
            with open(p, "rb") as fh:
                head = fh.read(4)
                if head != b"\x7fELF" and not include_other:
                    continue
                data = head + fh.read()
        except OSError:
            continue
        sha = hashlib.sha256(data).hexdigest()
        if (rel, sha) in seen or (full and prefix and rel.startswith(prefix) and (rel[len(prefix):], sha) in seen):
            continue
        seen.add((rel, sha))
        # Two trees can hold one path with different contents; the later one is named by its whole path.
        where = full if full and shown.get(rel, sha) != sha else rel
        shown.setdefault(where, sha)
        # What is reported depends on the content and on whether the file is a kernel image or module.
        kernel = binarykb.is_kernel_file(data, rel)
        key = (sha, kernel)
        if key not in results:
            if scanned >= MAX_FILES:
                capped = True
                continue   # a copy of a content already analysed is still listed
            scanned += 1
            sizes.add(len(data))
            results[key] = []
            try:
                hits, tables = kb.scan_bytes(data, rel)
            except sqlite3.DatabaseError as exc:   # the base itself is damaged: every later file would fail the same way
                print(f"[binary-kb] WARN: the knowledge base cannot be read ({exc}); the result is incomplete", file=sys.stderr)
                damaged = True
                break
            except (ValueError, IndexError, OverflowError, MemoryError) as exc:
                unreadable += 1
                print(f"[binary-kb] WARN: cannot read {where} ({exc})", file=sys.stderr)
                continue
            for name in kb.detected(hits, tables, kernel):
                h = hits.get(name)
                by_strings = bool(h) and kb.strings_pass(h)
                cands = h["versions"] if by_strings else []
                resolved = cands[0] if len(cands) == 1 and (trust_newest or not h["latest"]) else None
                results[key].append((name, {"rank": (h["score"] if by_strings else 0, tables.get(name, [0, 0])[1]),
                                            "hit": h if by_strings else None, "tables": tables.get(name),
                                            "resolved": resolved, "cands": cands}))
        for name, r in results[key]:
            found.setdefault(name, {"per": []})["per"].append(dict(r, file=where, sha256=sha, outside=bool(full)))
    if capped:
        print(f"[binary-kb] WARN: stopped at {MAX_FILES} distinct files; raise FW_BINKB_MAX_FILES to cover the rest.", file=sys.stderr)

    def group(per, own, version):
        files = [(x["file"], x["sha256"]) for x in per]
        # A version group takes its evidence from a file that named that version, so the result keeps it.
        # `own` are the files of the tree the result was first judged in.
        best = max([x for x in own if version and x["resolved"] == version] or own, key=lambda x: x["rank"])
        return {"files": files, "best": {"hit": best["hit"], "tables": best["tables"], "file": best["file"], "sha256": best["sha256"]}}

    entries = []
    for name in sorted(found):
        for version, per, own in results_of(found[name]["per"]):
            entries.append((name, group(per, own, version)))

    components, dropped, refs = [], 0, {}
    for name, e in entries:
        b = e["best"]; hit = b["hit"]
        props = [{"name": "bomlens:identifiedBy", "value": "binary-kb"},
                 {"name": "bomlens:kbRelease", "value": kb.release},
                 {"name": "bomlens:kbSha256", "value": kb_sha}]
        if damaged or unreadable:
            props.append({"name": "bomlens:kbResultIncomplete", "value": "true"})
        version = None
        if hit:
            props.append({"name": "bomlens:kbScore", "value": str(hit["score"])})
            props.append({"name": "bomlens:kbUniqueStrings", "value": str(hit["unique"])})
            # A score only a little above the base's threshold is where neighbouring packages that
            # share source strings show up, so such a result is marked for a person to look at.
            props.append({"name": "bomlens:kbConfidence", "value": "high" if hit["score"] >= WEAK_FACTOR * kb.rule["score"] else "low"})
            cands = hit["versions"]
            if len(cands) == 1 and (trust_newest or not hit["latest"]):
                version = cands[0]
                props.append({"name": "bomlens:versionBasis", "value": "kb-release-strings"})
                if hit["latest"]:
                    props.append({"name": "bomlens:versionMayBeNewer", "value": "true"})
            elif cands:
                # Several releases fit, or the one that fits is the newest the base has. In the second
                # case the shipped version can be newer, and a version nobody read would be matched
                # against vulnerabilities that a newer release has already fixed.
                props.append({"name": "bomlens:versionCandidates", "value": ",".join(cands)})
                props.append({"name": "bomlens:versionRange", "value": f"{cands[0]}..{cands[-1]}" if len(cands) > 1 else f"{cands[0]} or later"})
                if hit["latest"]:
                    props.append({"name": "bomlens:versionMayBeNewer", "value": "true"})
        props.append({"name": "bomlens:kbEvidenceFile", "value": b["file"]})
        props.append({"name": "bomlens:kbEvidenceSha256", "value": b["sha256"]})
        if hit and hit.get("sample"):
            props.append({"name": "bomlens:kbEvidenceStrings", "value": json.dumps(hit["sample"], ensure_ascii=False)})
        if b["tables"]:
            props.append({"name": "bomlens:kbTables", "value": f"{b['tables'][0]} tables, {b['tables'][1]} bytes"})
        if version is None:
            # A component with no single version is a presence finding, and the merge drops it
            # when another pass already gave the same component a version.
            props.append({"name": "bomlens:evidenceGrade", "value": "presence-only"})

        verdict = None
        for d in decisions:
            if d["component"] != name:
                continue
            if d.get("evidence_sha256") and d["evidence_sha256"] != b["sha256"]:
                continue
            verdict = d
        if verdict:
            if verdict["decision"] == "exclude":
                dropped += 1
                print(f"[binary-kb] {name}: excluded by review ({verdict.get('reviewer', 'unknown')}): {verdict['reason']}", file=sys.stderr)
                continue
            if verdict["decision"] == "version":
                version = str(verdict["version"]).strip()
                props = [p for p in props if p["name"] not in ("bomlens:versionCandidates", "bomlens:versionRange", "bomlens:versionMayBeNewer",
                                                              "bomlens:evidenceGrade", "bomlens:versionBasis")]
                props.append({"name": "bomlens:versionBasis", "value": "review"})
            props.append({"name": "bomlens:review", "value": f"{verdict['decision']}: {verdict['reason']}"})
            if verdict.get("reviewer"):
                props.append({"name": "bomlens:reviewer", "value": str(verdict["reviewer"])})

        paths = list(dict.fromkeys(f for f, _ in e["files"]))   # two trees can hold one path
        hosts = sorted(f for f in paths if not is_own_file(name, f))
        if hosts:
            # The component's code was found inside other files: a static link or a copied source file.
            props.append({"name": "bomlens:linkage", "value": "embedded" if len(hosts) == len(paths) else "own-file-and-embedded"})
            props.append({"name": "bomlens:embeddedIn", "value": ",".join(hosts[:MAX_EVIDENCE_FILES])})
        occurrences = [{"location": f} for f in paths[:MAX_EVIDENCE_FILES]]
        ref = f"binary-kb:{name}@{version or 'unversioned'}"
        refs[ref] = refs.get(ref, 0) + 1
        if refs[ref] > 1:   # two releases that could not be named
            ref += f"#{refs[ref]}"
        comp = {"bom-ref": ref, "type": "library", "name": name,
                "properties": props, "evidence": {"occurrences": occurrences}}
        if version:
            comp["version"] = version
        purl = kb.purls.get(name)
        if purl and not binarykb.PURL_BASE.match(purl):
            if name not in BAD_PURL_WARNED:
                BAD_PURL_WARNED.add(name)
                print(f"[binary-kb] WARN: the base gives {name} a purl that is not a package URL without a version; left out: {purl}",
                      file=sys.stderr)
            purl = None
        if purl:
            # The base names the package, not the ecosystem that shipped it: the merge does not let
            # this purl keep a distribution's record of the same component apart, and keeps it only
            # when no other record of the component has one.
            comp["purl"] = purl + ("@" + binarykb.purl_version(version) if version else "")
            props.append({"name": "bomlens:purlSource", "value": "binary-kb"})
        components.append(comp)

    print(json.dumps(components, ensure_ascii=False))
    print(f"[binary-kb] {scanned} file(s) read against release {kb.release}; {len(components)} component(s) identified"
          f"{f', {dropped} excluded by review' if dropped else ''}"
          f"{f', {unreadable} file(s) unreadable' if unreadable else ''}{', INCOMPLETE: knowledge base damaged' if damaged else ''}.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
