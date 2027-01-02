#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Review what a source-code match scan found: an offline review page, a pending list, and the decisions applied.

Usage:
  snippet-review.py page  <scan-raw.json> [--lang en|ko] [--root <source dir>] [--origin <release sources dir>] [--decisions file.json] > review.html
  snippet-review.py queue <scan-raw.json> [--decisions file.json]
  snippet-review.py counts <scan-raw.json> [--decisions file.json]
  snippet-review.py apply <components.json> <scan-raw.json> <decisions.json> [--root <source dir>] [--quiet] > components.json
  snippet-review.py stamp <scan-raw.json> --root <source dir>
  snippet-review.py drop-build-files <scan-raw.json>    (in place; prints the number of files left out)
  snippet-review.py apply-bom <bom.json> <scan-raw.json> <decisions.json> [--out reviewed-bom.json] [--quiet] > reviewed-bom.json
  snippet-review.py index <scan-raw.json> --root <source dir> [--origin <release sources dir>] [--texts-out texts.json] > review.json
  snippet-review.py texts <scan-raw.json> --root <source dir> [--origin <release sources dir>] > texts.json
  snippet-review.py state <review.json> [--decisions d.json] [--quiet]
  snippet-review.py validate <decisions.json> [--review review.json] [--file-errors]
  snippet-review.py resolve <review.json> --entry e.json [--at <timestamp>]    (exit 3: it matches no item;
                                                                                  without --at the entry keeps its own `at`)
  snippet-review.py carry <review.json> --from <earlier decisions.json> [--decisions d.json] --source-id <id> [--quiet]
  snippet-review.py merge <decisions.json> <new.json>    (new entries are cleaned as the web server does; the ones dropped are listed)

The last five print JSON on stdout and are what the web server calls as functions: the decision logic lives here.
`--quiet` (apply, apply-bom, state, carry) names a component left out by its decision only, without the reason or
the declared name, and quotes no decision it skips. `validate --file-errors` reports a file that is not UTF-8, not
JSON or not a list in the document (`file_error`: not_utf8, not_json or not_a_list, with no entries) instead of
failing.

`page` writes one self-contained HTML file: the web UI's review screen (review.js and review.css, built by
`npm run build` in docker/web/frontend and carried by the scanner image; BOMLENS_REVIEW_BUNDLE names
another folder) with the queue and the file texts inside. Decisions are kept in the browser and downloaded
as a decisions file. Without the bundle it fails and says where to find it.

`index` and `texts` hold what the web app's review screen reads: the queue without any file text, and the
file texts by key. Both quote or describe the scanned sources and are internal to the scan folder.

<scan-raw.json> is the raw result of a match scan: an object keyed by file path whose values are lists of
matches ({"id": "file" | "snippet" | "none", "matched": "87%", "lines": "10-52", "oss_lines": "100-142",
"purl": [...], "component": "...", "version": "...", "licenses": [{"name": "..."}], "file_hash": "...", ...}).

With --root the page shows the user's own matched lines. With --origin, a folder holding the release sources
the knowledge base was built from (tarballs named <component>-<version>*), it shows the original lines next to
them. A scan against a public service sends only hashes, so there the original is just the address and the
line numbers the service returned.

Matches are grouped by the component they came from, so one decision covers every file of the group.
Each group lands in one of three tiers:

  auto       every file is a whole-file match from one source with a known license that carries no
             copyleft obligation
  decide     a partial copy (11 lines or more and 40% or more of the file), files that several sources
             claim, a license nobody found, or versions that disagree
  reference  small partial matches (10 lines or fewer, or under 40%); shown, never asked for

Decisions (a JSON list): {"component": <purl or name>, "decision": "add" | "ours" | "coincidence" |
"declared" | "version" | "later", "reason": "...", "reviewer": "...", "version": "...", "declared_as": "...",
"files": [{"hash": "...", "lines": "..."}]}. `ours` needs a reason (where the code comes from), `version`
needs a version and `declared` the name it is declared under. When `files` is given, the decision holds only
while the group still matches exactly those file contents and regions; anything else goes back to the
queue. `later` only marks an item to come back to: `queue`, `apply` and `apply-bom` treat it as still
waiting for a decision. `apply` drops what was decided to be ours, a coincidence or already declared, corrects versions, and
marks every component still waiting for a decision with bomlens:review=pending, so an unreviewed match is
never silently left out of the SBOM.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import sys
import tarfile
import urllib.parse

MIN_LINES = 11       # a partial copy shorter than this is shown for information only
MIN_PERCENT = 40.0   # ... unless it covers this share of the file
BIG_LINES = 50       # ... or is this long, however large the file: a long copy inside a big file still counts
MAX_TEXT_CHARS = 400_000   # the largest file (bytes of source) whose text the offline page carries
MAX_PAGE_TEXT = 8_000_000  # all file text in the offline page, in bytes of source
MAX_TREE = 5000            # paths in one tree
MAX_REVIEW_FILE = 4 << 20  # one file's text kept for the web app's review screen
MAX_REVIEW_TEXTS = 64 << 20  # all file text kept for it, in source bytes
# `apply`, `apply-bom`, `state` and `carry` with --quiet name a component they leave out by its decision only, not by the reason
# or declared name a person wrote, and quote no decision they skip: the engine's REVIEW mode runs them so, as its log goes to the program that
# runs it.
QUIET = False
DECISIONS = ("add", "ours", "coincidence", "declared", "version", "origin", "later")
CLASS_RANK = {"unknown": 0, "permissive": 1, "weak": 2, "strong": 3}

# The page is the web UI's review screen, built to review.js and review.css (npm run build in
# docker/web/frontend; the image carries them in review/). It speaks the language it is built for.
TITLES = {"en": "Source match review", "ko": "소스 일치 검토"}


def percent(value):
    try:
        return float(str(value).rstrip("%"))
    except ValueError:
        return 0.0


def line_count(lines, whole):
    """Number of lines a match covers; a whole-file match (`all`) counts as the file."""
    if lines in ("all", "", None):
        return whole
    total = 0
    for part in str(lines).split(","):
        a, _, b = part.partition("-")
        try:
            total += (int(b) if b else int(a)) - int(a) + 1
        except ValueError:
            pass
    return total


def _load_build_files():
    """The names in build-tool-files.json, ready to test a path against; None when the list cannot be read."""
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "build-tool-files.json"), encoding="utf-8") as fh:
            d = json.load(fh)
        return {"names": frozenset(d["names"]), "po": frozenset(d["po_names"]),
                "patterns": re.compile("(?:" + "|".join(d["patterns"]) + ")"),
                "licence": re.compile("(?:" + "|".join(d["licence_patterns"]) + ")")}
    except (OSError, ValueError, KeyError, TypeError, re.error) as exc:
        print(f"[snippet-review] cannot read build-tool-files.json: {exc}", file=sys.stderr)
        return None


BUILD_FILES = _load_build_files()


def is_build_file(path):
    """True for a file that a build tool copies into every project (or an unchanged GNU licence text): its
    match says nothing about what a project copied. Used once at scan time (drop-build-files); a result
    written before that is read as it is."""
    if not BUILD_FILES or not isinstance(path, str):
        return False
    parts = path.replace("\\", "/").split("/")
    base = parts[-1]
    return (base in BUILD_FILES["names"] or bool(BUILD_FILES["patterns"].fullmatch(base))
            or bool(BUILD_FILES["licence"].fullmatch(base)) or (base in BUILD_FILES["po"] and "po" in parts[:-1]))


def without_build_files(raw):
    """(raw result without the files is_build_file names, how many files were left out)."""
    if not isinstance(raw, dict):
        return raw, 0
    kept = {k: v for k, v in raw.items() if not is_build_file(k)}
    return kept, len(raw) - len(kept)


def name_key(m):
    """What identify-vendored.sh groups by: the component name in lower case."""
    purl = (m.get("purl") or [""])[0]
    return (m.get("component") or re.sub(r"^pkg:[^/]+/", "", purl)).lower()


def license_class(names):
    """strong, weak, permissive or unknown for a set of license names; the strictest one wins."""
    best = "unknown"
    for n in names:
        u = str(n).upper()
        if re.search(r"LGPL|MPL|EPL|CDDL|CLASSPATH|GCC-EXCEPTION|LINKING-EXCEPTION", u):
            c = "weak"
        elif re.search(r"GPL|SSPL|EUPL|OSL", u):
            c = "strong"
        elif re.search(r"MIT|BSD|APACHE|ISC|ZLIB|UNLICENSE|CC0|PYTHON|OPENSSL|BOOST|BSL|X11|WTFPL", u):
            c = "permissive"
        else:
            continue
        if CLASS_RANK[c] > CLASS_RANK[best]:
            best = c
    return best


def parse_regions(spec):
    """[(first, last)] of a line spec such as `10-60,100-190`; `all` covers the whole file."""
    if not spec or spec == "all":
        return [(1, 10 ** 9)]
    out = []
    for part in str(spec).split(","):
        a, _, b = part.partition("-")
        try:
            lo, hi = int(a), int(b or a)
        except ValueError:
            continue
        if 0 < lo <= hi:
            out.append((lo, hi))
    return out or [(1, 10 ** 9)]


def overlap(r1, r2):
    return any(a1 <= b2 and a2 <= b1 for a1, b1 in r1 for a2, b2 in r2)


def read_local(root, rel):
    """Bytes of one of the user's files, or None. A path that leaves the tree is never read."""
    base = os.path.realpath(root)
    p = os.path.realpath(os.path.join(base, rel))
    if not p.startswith(base + os.sep) or not os.path.isfile(p):
        return None
    try:
        with open(p, "rb") as fh:
            return fh.read(16_000_000)
    except OSError:
        return None


def local_keys(root, f):
    """Hash of the user's file and of the matched lines, so a decision follows the content, not the path or the scan."""
    data = read_local(root, f["path"]) if root else None
    if data is None:
        base = f.get("source_hash") or f.get("hash") or ""
        return base, f"{base}:{f['lines']}"
    lines = data.decode("utf8", "replace").splitlines()
    region = "\n".join("\n".join(lines[a - 1:b]) for a, b in parse_regions(f["lines"]))
    return hashlib.sha256(data).hexdigest(), hashlib.sha256(region.encode()).hexdigest()


MAX_ORIGIN_FILE = 4 << 20


def release_key(v):
    return [(0, int(t), "") if t.isdigit() else (1, 0, t) for t in re.findall(r"\d+|[A-Za-z]+", v)]


def fitting_versions(files):
    """{version: files} for the releases that hold every file's match, in release order; {} when no file
    names one, None when the files name releases that do not meet."""
    sets = [set(f["candidates"] or ([f["version"]] if f["version"] else [])) for f in files]
    sets = [x for x in sets if x]
    if not sets:
        return {}
    both = set.intersection(*sets)
    return {v: len(sets) for v in sorted(both, key=release_key)} if both else None


def groups_of(raw, root=None):
    """Group the matches of a raw scan by source component and judge each group.

    Returns groups and contests. A contest is one file whose matched lines overlap between two or more
    sources: the sources compete for the same code, so a person picks the origin instead of approving each.
    Sources that match different regions of one file are a combination, not a contest.
    """
    by = collections.OrderedDict()
    per_path = collections.defaultdict(list)
    for path in sorted(raw):
        for m in raw[path] if isinstance(raw[path], list) else []:
            if not isinstance(m, dict) or m.get("id") not in ("file", "snippet"):
                continue
            nk = name_key(m)
            if not nk:
                continue
            g = by.setdefault(nk, {"name": m.get("component") or nk, "purls": collections.Counter(), "versions": collections.Counter(),
                                   "licenses": set(), "files": [], "urls": set()})
            if m.get("purl"):
                g["purls"][m["purl"][0]] += 1
            cands = [v for v in m.get("version_candidates") or [] if isinstance(v, str)]
            for v in cands or ([m["version"]] if m.get("version") else []):
                g["versions"][v] += 1
            lic = [l.get("name") for l in m.get("licenses") or [] if isinstance(l, dict) and isinstance(l.get("name"), str) and l["name"]]
            g["licenses"].update(lic)
            if m.get("url"):
                g["urls"].add(m["url"])
            f = {"path": path, "id": m["id"], "matched": percent(m.get("matched")), "lines": m.get("lines") or "all",
                 "oss_lines": m.get("oss_lines") or "", "hash": m.get("file_hash") or "", "source_hash": m.get("source_hash") or "",
                 "version": m.get("version") or "", "candidates": cands, "origin_file": m.get("file") or "", "component": m.get("component") or "",
                 "origin_tree": "", "name_key": nk, "licenses": lic, "class": license_class(lic),
                 "url": m.get("url") or "",
                 "purl": (m.get("purl") or [""])[0]}
            f["file_hash"], f["rkey"] = local_keys(root, f)
            if not root and isinstance(m.get("bomlens_file_hash"), str) and isinstance(m.get("bomlens_region_key"), str):
                f["file_hash"], f["rkey"] = m["bomlens_file_hash"], m["bomlens_region_key"]   # kept by `stamp`
            # The scan's own hash of the user's file (source_hash, an MD5) plus the lines: a second key that
            # needs no --root, so a decision made on a page built with --root still matches an apply without it.
            f["akey"] = f"{f['source_hash']}:{f['lines']}" if f["source_hash"] else ""
            g["files"].append(f)
            per_path[path].append(f)

    # contests: files whose matched regions overlap between different sources
    contested = set()
    contests = []
    for path, fs in per_path.items():
        parent = list(range(len(fs)))
        def find(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]; i = parent[i]
            return i
        for i in range(len(fs)):
            for j in range(i + 1, len(fs)):
                if fs[i]["name_key"] != fs[j]["name_key"] and overlap(parse_regions(fs[i]["lines"]), parse_regions(fs[j]["lines"])):
                    parent[find(i)] = find(j)
        clusters = collections.defaultdict(list)
        for i in range(len(fs)):
            clusters[find(i)].append(fs[i])
        for members in clusters.values():
            if len({m["name_key"] for m in members}) < 2:
                continue
            for m in members:
                contested.add(id(m))
            cid = hashlib.sha256("|".join(sorted({m["rkey"] for m in members})).encode()).hexdigest()[:24]
            classes = sorted({m["class"] for m in members})
            c = {"kind": "contest", "key": "contest:" + cid, "name": path, "purl": "", "versions": {}, "licenses": [], "urls": [],
                 "tier": "decide", "reasons": ["contest"], "best": max(m["matched"] for m in members), "small": 0,
                 "files": sorted(members, key=lambda m: (-m["matched"], m["name_key"])), "classes": classes,
                 "differs": len(classes) > 1}
            contests.append(c)

    out = []
    for nk, g in by.items():
        files = [f for f in g["files"] if id(f) not in contested]
        versions = fitting_versions(files)
        key = g["purls"].most_common(1)[0][0] if g["purls"] else nk
        small = [f for f in files if f["id"] == "snippet" and line_count(f["lines"], 0) < MIN_LINES]
        big = [f for f in files if f["id"] == "snippet" and (line_count(f["lines"], 0) >= BIG_LINES or
                                                              (line_count(f["lines"], 0) >= MIN_LINES and f["matched"] >= MIN_PERCENT))]
        small_total = sum(line_count(f["lines"], 0) for f in files if f["id"] == "snippet")
        reasons = []
        if big or (files and small_total >= BIG_LINES and any(f["id"] == "snippet" for f in files)):
            reasons.append("partial")
        if not g["licenses"] and any(f["id"] == "file" for f in files):
            reasons.append("license")
        if versions is None:      # no one release holds every file
            reasons.append("versions")
        if license_class(g["licenses"]) in ("strong", "weak"):
            reasons.append("copyleft")     # a match that carries a copyleft obligation is never settled without a person
        if not files:
            continue    # every file of this source is in a contest; the contests carry the decision
        tier = "decide" if reasons else ("auto" if all(f["id"] == "file" for f in files) else "reference")
        item = {"kind": "group", "key": key, "name": g["name"], "name_key": nk, "purl": key if key.startswith("pkg:") else "",
                "versions": versions if versions else dict(g["versions"].most_common()), "licenses": sorted(g["licenses"]), "urls": sorted(g["urls"])[:3],
                "tier": tier, "reasons": reasons, "best": max((f["matched"] for f in files), default=0), "files": files, "small": len(small),
                "class": license_class(g["licenses"])}
        out.append(item)
    uses = collections.Counter(i["key"] for i in out)
    for item in out:
        if uses[item["key"]] > 1:    # two names, one purl: a decision's files tell them apart
            item["shared"] = True
    out.extend(contests)
    out.sort(key=lambda i: ({"decide": 0, "auto": 1, "reference": 2}[i["tier"]], i["kind"] != "contest", -len(i["files"]), i["name"].lower()))
    return out


def source_tree(base, matched):
    """The paths of the scanned tree, the matched files first, capped at MAX_TREE and sorted."""
    tree, seen = list(dict.fromkeys(matched)), set(matched)
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for fn in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, fn), base)
            if rel not in seen and len(tree) < MAX_TREE:
                tree.append(rel); seen.add(rel)
        if len(tree) >= MAX_TREE:
            break
    return sorted(tree)


def release_name(tarball):
    return re.sub(r"\.(tar(\.\w+)?|tgz)$", "", tarball)


def release_tarballs(names, files):
    """{tarball name: {origin path: our path}} for the matches whose release sources are among `names`;
    sets each such match's origin_tree."""
    wanted = collections.defaultdict(dict)
    for f in files:
        if not (f["origin_file"] and f["component"] and f["version"]):
            continue
        prefix = f"{f['component']}-{f['version']}".lower()
        # the name must end right after the version (libfoo-1.2 is not libfoo-1.2.10)
        name = next((n for n in names if re.match(re.escape(prefix) + r"([._-](src|source|orig|dfsg)[\w.+-]*)?\.(tar(\.\w+)?|tgz)$", n.lower())), None)
        if name:
            wanted[name][f["origin_file"]] = f["path"]
            f["origin_tree"] = release_name(name)
    return wanted


def text_key(side, ref):
    """The key a file's text is stored under. It names an entry of the texts file, never a path to open."""
    return hashlib.sha256(f"{side}:{ref}".encode("utf-8", "replace")).hexdigest()[:24]


def review_data(raw, root=None, origin=None, max_file=MAX_REVIEW_FILE, max_total=MAX_REVIEW_TEXTS):
    """(index, texts) for the web app's review screen. The index is the queue without any file text;
    every match in it carries textKey and originKey (None when no text was kept) with the reason in
    textOmitted and originOmitted: no_source, unreadable, file_too_large, total_limit or no_original.
    Both come from this one function, so they always agree."""
    items = groups_of(raw, root)
    files = [f for i in items for f in i["files"]]
    texts, reasons, left = {}, {}, [max_total]

    def keep(key, size, read):
        if key in texts or key in reasons:
            return
        if size > max_file:
            reasons[key] = "file_too_large"
        elif size > left[0]:
            reasons[key] = "total_limit"
        else:
            data = read()
            if data is None:
                reasons[key] = "unreadable"
            else:
                left[0] -= size
                texts[key] = data.decode("utf8", "replace")

    base = os.path.realpath(root) if root else None
    for f in files:
        key = text_key("ours", f["path"])
        f["textKey"], f["originKey"] = key, None
        if base is None:
            reasons[key] = "no_source"
            continue
        p = os.path.realpath(os.path.join(base, f["path"]))
        if not p.startswith(base + os.sep) or not os.path.isfile(p):
            reasons[key] = "unreadable"
            continue
        try:
            size = os.path.getsize(p)
        except OSError:
            reasons[key] = "unreadable"
            continue
        keep(key, size, lambda f=f: read_local(base, f["path"]))

    trees, origin_reasons = {}, {}
    if origin:
        folder = os.path.realpath(origin)
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            names = []
        for name, need in release_tarballs(names, files).items():
            tree = release_name(name)
            try:
                with tarfile.open(os.path.join(folder, name)) as tf:
                    paths = []
                    for m in tf:
                        parts = m.name.split("/", 1)
                        if not m.isfile() or len(parts) < 2:
                            continue
                        paths.append(parts[1])
                        if parts[1] in need:
                            key = text_key("origin", f"{tree}:{parts[1]}")
                            origin_reasons[(tree, parts[1])] = key
                            keep(key, m.size, lambda m=m: tf.extractfile(m).read())
                    trees[tree] = sorted(paths)[:MAX_TREE]
            except (tarfile.TarError, OSError):
                pass

    for f in files:
        key = f["textKey"]
        f["textOmitted"] = reasons.get(key)
        if f["textOmitted"]:
            f["textKey"] = None
        key = origin_reasons.get((f["origin_tree"], f["origin_file"]))
        f["originOmitted"] = reasons.get(key) if key else "no_original"
        f["originKey"] = None if f["originOmitted"] else key
    index = {"schema": 1, "items": items, "tree": source_tree(base, [f["path"] for f in files]) if base else [],
             "originTrees": trees}
    return index, {"schema": 1, "texts": texts}


def covers(d, item):
    """True when a decision still holds for the group or contest as it is now."""
    if item.get("kind") == "contest":
        if d.get("contest") != item["key"]:
            return False
        if d["decision"] != "origin":
            return True
        cands = {(c["purl"] or c["name_key"]): c for c in item["files"]}
        choice = d.get("choice")
        if choice not in cands:
            return False                                   # the chosen source is no longer a candidate
        known = {choice} | {o.get("purl") for o in d.get("others") or [] if isinstance(o, dict)}
        for k, c in cands.items():
            if k not in known and c["class"] != cands[choice]["class"]:
                return False                               # a new candidate with a different obligation: ask again
        return True
    if d.get("component") != item["key"]:
        return False
    pinned = d.get("files")
    if not pinned:
        return True
    entries = [p for p in pinned if isinstance(p, dict)]
    if sorted(f["rkey"] for f in item["files"]) == sorted(str(p.get("key", "")) for p in entries):
        return True
    alts = [f["akey"] for f in item["files"]]
    return all(alts) and sorted(alts) == sorted(str(p.get("alt", "")) for p in entries)


# What counts as blank in a decision's texts (reason, version, declared_as, choice): these characters and no
# others. The same set is written out in schemas/match-decisions-1.json as an explicit character class, so the
# engine and the schema agree whatever a regular expression engine calls white space.
BLANK_CHARS = " \t\n\r\x0b\x0c\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"
_NOT_BLANK = re.compile("[^" + BLANK_CHARS + "]")


def filled(value):
    """True when the text has a character that is not blank (see BLANK_CHARS)."""
    return bool(_NOT_BLANK.search(str(value)))


def malformed(d):
    """A field of the wrong type: the file was not written by the review page."""
    if not isinstance(d, dict):
        return True
    if any(k in d and not isinstance(d[k], str) for k in ("component", "contest", "choice", "decision", "reason", "reviewer", "version", "declared_as", "at", "carried_from")):
        return True
    if "needs_sample" in d and not isinstance(d["needs_sample"], bool):
        return True
    for k in ("files", "others"):
        if k in d and not (isinstance(d[k], list) and all(isinstance(x, dict) and all(isinstance(v, str) for v in x.values()) for x in d[k])):
            return True
    return False


def shape_reason(d):
    """Why a decision is not complete, as a code, or None when it is: malformed, unknown_decision,
    missing_target, missing_reason, missing_version, missing_declared_as or missing_choice. Sizes are not
    looked at here (see invalid_reason)."""
    if malformed(d):
        return "malformed"
    if d.get("decision") not in DECISIONS:
        return "unknown_decision"
    if d["decision"] == "later":
        return None if d.get("contest") or d.get("component") else "missing_target"
    if d["decision"] == "origin":
        if not d.get("contest"):
            return "missing_target"
        if not filled(d.get("choice", "")):
            return "missing_choice"
        return None if filled(d.get("reason", "")) else "missing_reason"
    if d.get("decision") in ("ours", "coincidence") and d.get("contest"):
        return "missing_reason" if d["decision"] == "ours" and not filled(d.get("reason", "")) else None
    if not d.get("component"):
        return "missing_target"
    need = {"ours": "reason", "version": "version", "declared": "declared_as", "add": "reason"}.get(d["decision"])
    if need and not filled(d.get(need, "")):
        return {"reason": "missing_reason", "version": "missing_version", "declared_as": "missing_declared_as"}[need]
    return None


def valid(d):
    return shape_reason(d) is None


# What a stored decision may carry, and how long each text may be.
TEXT_LIMITS = {"component": 1000, "contest": 100, "choice": 1000, "decision": 20, "reason": 2000, "reviewer": 200,
               "version": 200, "declared_as": 500, "at": 40, "carried_from": 200}
MAX_PINS = 20000


def size_reason(d):
    """too_long when a text of the decision is over its limit in TEXT_LIMITS (or a pinned file's or other
    candidate's field is over 1000), too_many_pins when files or others hold more than MAX_PINS entries.
    Judged on the known fields only; None when the sizes are within the limits."""
    if any(len(d[k]) > n for k, n in TEXT_LIMITS.items() if k in d):
        return "too_long"
    for k in ("files", "others"):
        if k in d:
            if len(d[k]) > MAX_PINS:
                return "too_many_pins"
            if any(len(v) > 1000 for x in d[k] for v in x.values()):
                return "too_long"
    return None


def invalid_reason(d):
    """Why clean_decision would refuse a decision, as a code, or None when it accepts it. The codes are
    malformed, unknown_decision, missing_target, missing_reason, missing_version, missing_declared_as,
    missing_choice, too_long and too_many_pins. valid() is the same check without the size codes."""
    reason = shape_reason(d)
    if reason:
        return reason
    return size_reason({k: d[k] for k in (*TEXT_LIMITS, "files", "others") if k in d})


def clean_decision(d):
    """The known fields of a valid decision whose texts are within TEXT_LIMITS, else None."""
    if not isinstance(d, dict):
        return None
    out = {k: d[k] for k in (*TEXT_LIMITS, "files", "others") if k in d}
    if invalid_reason(out):
        return None
    for k, fields in (("files", ("key", "alt")), ("others", ("purl", "version", "license"))):
        if k in out:
            out[k] = [{f: x[f] for f in fields if f in x} for x in out[k]]
    if d.get("needs_sample") is True:
        out["needs_sample"] = True
    return out


def same_key(d, item):
    """True when a decision names this item, whether or not it still holds."""
    if item.get("kind") == "contest":
        return d.get("contest") == item["key"]
    return not d.get("contest") and d.get("component") == item["key"]


def pinned_in(d, item):
    """How many of the files a decision is pinned to the item still matches."""
    keys, alts = {f["rkey"] for f in item["files"]}, {f["akey"] for f in item["files"] if f["akey"]}
    return sum(1 for p in d.get("files") or [] if isinstance(p, dict) and (p.get("key") in keys or p.get("alt") in alts))


def item_of(d, items):
    """The item a decision is about: one it holds for, else the one it shares the most files with."""
    named = [i for i in items if same_key(d, i)]
    return next((i for i in named if covers(d, i)), max(named, key=lambda i: pinned_in(d, i), default=None))


def complete_decision(d, item):
    """Fill what the item itself determines: the files the decision is pinned to and, for the origin of a
    contest, the chosen candidate's version and the other candidates."""
    d = dict(d)
    if not d.get("files"):
        d["files"] = [{"key": f["rkey"], "alt": f["akey"]} for f in item["files"]]
    if d["decision"] == "origin" and item.get("kind") == "contest":
        cands = {(f["purl"] or f["name_key"]): f for f in item["files"]}
        win = cands.get(d.get("choice"))
        if win:
            d["component"], d["version"] = d["choice"], win["version"]
            d["others"] = [{"purl": k, "version": f["version"], "license": ", ".join(f["licenses"])}
                           for k, f in cands.items() if k != d["choice"]]
            d.pop("needs_sample", None)
            if any(CLASS_RANK[f["class"]] > CLASS_RANK[win["class"]] for f in cands.values()):
                d["needs_sample"] = True
    return d


def previous_decision(item, decisions):
    """The last decision made for this item that no longer holds, with what changed since, or None."""
    for d in reversed(decisions):
        if d["decision"] == "later" or not same_key(d, item):
            continue
        if item.get("shared") and d.get("files") and not pinned_in(d, item):
            continue    # it was made for the other item of this key
        if covers(d, item):
            break
        else:
            pins = [p for p in d.get("files") or [] if isinstance(p, dict)]
            keys, alts = {p.get("key") for p in pins}, {p.get("alt") for p in pins if p.get("alt")}
            new = [f for f in item["files"] if f["rkey"] not in keys and f["akey"] not in alts]
            # a file that is gone has no path in the decision, so only their number is known
            return {"decision": d, "newFiles": [f["path"] for f in new],
                    "missingFiles": max(0, len(pins) - (len(item["files"]) - len(new)))}
    return None


def item_state(item, decisions):
    """(state, decision, previous). state is decided, recheck (decided before, but the matched files or
    candidates changed), or the tier: decide, auto, reference. decision may be a `later` mark."""
    d = last_entry(item, decisions, quiet=True)
    if d and d["decision"] != "later":
        return "decided", d, None
    previous = previous_decision(item, decisions)    # a `later` mark does not hide it
    return ("recheck" if previous else item["tier"]), d, previous


def tally(items, done):
    """The numbers of the queue. `decide`, `auto` and `reference` count the items with no decision that
    holds, by tier, and `recheck` says how many of those were decided before the files changed. `total` is
    what needs a decision before any is made."""
    out = {"decide": 0, "auto": 0, "reference": 0, "decided": 0, "total": 0, "recheck": 0}
    reasons = collections.Counter()
    for i in items:
        out["total"] += i["tier"] == "decide"
        state = item_state(i, done)[0]
        if state == "decided":
            out["decided"] += 1
            continue
        out[i["tier"]] += 1
        out["recheck"] += state == "recheck"
        if i["tier"] == "decide":
            reasons.update(i["reasons"])
    out["reasons"] = dict(reasons)
    return out


def item_id(item):
    """The id of an item of the queue. key is what a decision names; id is each item's own, since two
    groups can share a key."""
    ident = item.get("key")
    if item.get("shared"):
        files = [f for f in item.get("files") or [] if isinstance(f, dict)] if isinstance(item.get("files"), list) else []
        own = (item.get("name_key") or item.get("name")
               or next((f.get("rkey") for f in files if f.get("rkey")), ""))
        ident = "%s|%s" % (ident, own)
    return ident


def item_view(item, done):
    """An item of the queue with its id, state, decision and previous decision."""
    state, decision, previous = item_state(item, done)
    return dict(item, id=item_id(item), state=state, decision=decision, previous=previous)


def state_tabs(items, done):
    """How many items each tab of the review screen holds: each item once, by its state."""
    tabs = {k: 0 for k in ("decide", "recheck", "decided", "auto", "reference")}
    for item in items:
        tabs[item_state(item, done)[0]] += 1
    return tabs


def decision_body(d):
    """A decision without when it was made."""
    return {k: v for k, v in d.items() if k != "at"}


def same_target(a, b):
    """True when two decisions can be about the same item: one key, and the same pinned files unless one
    of them pins none."""
    if (a.get("contest") or a.get("component")) != (b.get("contest") or b.get("component")):
        return False
    pins = [sorted((p.get("key", ""), p.get("alt", "")) for p in d.get("files") or []) for d in (a, b)]
    return not all(pins) or pins[0] == pins[1]


def merge_decisions(entries, new):
    """`entries` with `new` appended in order, leaving out one that repeats what already stands last for
    its item. Returns the number appended."""
    added = 0
    for d in new:
        last = next((e for e in reversed(entries) if same_target(e, d)), None)
        if last is None or decision_body(last) != decision_body(d):
            entries.append(d)
            added += 1
    return added


def resolve_decision(entry, items):
    """(the entry completed against the item it holds for, that item) for a cleaned decision, or
    (None, None) when it holds for none of the items."""
    for candidate in (i for i in items if same_key(entry, i)):
        full = complete_decision(entry, candidate)
        if covers(full, candidate):
            return full, candidate
    return None, None


CARRY_REASONS = ("invalid", "no_match", "later", "superseded", "needs_recheck", "already_decided", "marked_later", "ambiguous")
_CARRY_RANK = {r: n for n, r in enumerate(("needs_recheck", "already_decided", "marked_later", "superseded", "ambiguous"))}


def carry_detail(items, previous, current_done, source_id):
    """carry_plan with a fifth part: for every entry of `previous` that is not carried, {"index", "reason"}
    with the entry's position in `previous`. The reasons follow what the counters count, item by item:
    invalid (not a complete decision), no_match (it names no item of this scan), later (a `later` mark
    carries nothing), needs_recheck (the earlier decision of an item that no longer covers it, counted in
    needsRecheck), already_decided (this scan has a decision for the item), marked_later (this scan only
    marked the item `later`: nothing is counted for it), superseded (a later entry of the earlier file
    stands for the item) and ambiguous (the entry is pinned to the other item that shares the key). An
    entry that names several items gets the first of these reasons that applies, in the order
    needs_recheck, already_decided, marked_later, superseded, ambiguous."""
    kept = [(n, clean_decision(d)) for n, d in enumerate(previous)]
    before = [c for _, c in kept if c]
    index_of = {id(c): n for n, c in kept if c}
    usable = recheck = decided = 0
    picked = []   # (position of the earlier entry, the entry for this item)
    why = {}      # position of an earlier entry -> reason, for the items it names

    def note(c, reason):
        n = index_of[id(c)]
        if n not in why or _CARRY_RANK[reason] < _CARRY_RANK[why[n]]:
            why[n] = reason

    for item in items:
        here = last_entry(item, current_done, quiet=True)
        hit = last_entry(item, before, quiet=True)
        prev = None
        if hit is not None:
            if hit["decision"] != "later":
                if here is not None:
                    decided += here["decision"] != "later"
                else:
                    usable += 1
                    full = dict(complete_decision(hit, item), carried_from=source_id)
                    picked.append((next(n for n, d in enumerate(before) if d is hit), full))
                    index_of[id(full)] = index_of[id(hit)]
        elif here is None:
            prev = previous_decision(item, before)
            recheck += bool(prev)
        for c in (c for c in before if same_key(c, item) and c["decision"] != "later"):
            if c is hit and here is None and hit["decision"] != "later":
                continue      # carried
            if here is not None and c is hit or (hit is None and here is not None):
                note(c, "marked_later" if here["decision"] == "later" else "already_decided")
            elif prev is not None and c is prev["decision"]:
                note(c, "needs_recheck")
            elif covers(c, item) or not (item.get("shared") and c.get("files") and not pinned_in(c, item)):
                note(c, "superseded")
            else:
                note(c, "ambiguous")
    carried = {index_of[id(f)] for _, f in picked}
    missed = []
    for n, c in kept:
        if n in carried:
            continue
        if c is None:
            reason = "invalid"
        elif c["decision"] == "later":
            reason = "later"
        elif not any(same_key(c, i) for i in items):
            reason = "no_match"
        else:
            reason = why.get(n, "superseded")
        missed.append({"index": n, "reason": reason})
    return usable, recheck, decided, [d for _, d in sorted(picked, key=lambda p: p[0])], missed


def carry_plan(items, previous, current_done, source_id):
    """What the decisions of an earlier scan do for the items of this one:
    (usable, needs recheck, already decided, the entries to carry). An entry is usable when it still covers
    an item that has no entry of its own here (not even a `later` mark), by the same rule the review screen
    uses. It is completed again against the item as it is now. An item whose earlier decision no longer
    covers it is counted for another look and carries nothing."""
    return carry_detail(items, previous, current_done, source_id)[:4]


def import_check(listed, items, cleaned=None):
    """Why a decisions file cannot be imported for these items: "malformed" (not a list, or an entry of the
    wrong type), "no_match" (no decision that survives cleaning names an item, whether or not it still
    holds), else None. With items None only the first is checked. `cleaned` is the list of decisions that
    survive clean_decision when the caller has it already."""
    if not isinstance(listed, list) or any(malformed(d) for d in listed):
        return "malformed"
    if items is None:
        return None
    if cleaned is None:
        cleaned = [c for c in map(clean_decision, listed) if c]
    if not any(same_key(d, i) for d in cleaned for i in items):
        return "no_match"
    return None


def load_decisions(path):
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8-sig") as fh:
            raw = json.load(fh)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"[snippet-review] WARN: cannot read {path} ({exc}); ignoring it", file=sys.stderr)
        return []
    good = []
    for d in raw if isinstance(raw, list) else []:
        clean = clean_decision(d)    # as the web UI stores a decision: known fields, texts within TEXT_LIMITS
        if clean:
            good.append(clean)
        else:
            print("[snippet-review] WARN: skipping a malformed or incomplete decision" + ("" if QUIET else f": {str(d)[:80]}"), file=sys.stderr)
    return good


def last_entry(item, decisions, quiet=False):
    """The entry that holds for the item, including a `later` mark."""
    hits = [d for d in decisions if covers(d, item)]
    if not quiet and len({(d["decision"], d.get("choice", ""), d.get("version", "")) for d in hits if d["decision"] != "later"}) > 1:
        print(f"[snippet-review] WARN: {item['key']} has conflicting decisions; the last one is used", file=sys.stderr)
    return hits[-1] if hits else None


def verdict_of(item, decisions):
    """The decision that holds for the item; None while it is still waiting, which includes `later`."""
    d = last_entry(item, decisions)
    return None if d and d["decision"] == "later" else d


BUNDLE_FILES = ("review.js", "review.css")


def missing_in(path):
    """The bundle files a folder lacks."""
    return [name for name in BUNDLE_FILES if not os.path.isfile(os.path.join(path, name))]


def bundle_dir():
    """(folder, problem): the folder that holds the page's script and stylesheet, else None and what is wrong.
    BOMLENS_REVIEW_BUNDLE, when set, is the only place looked in, so a wrong value is never silently ignored;
    else the image's copy beside this script, then a checkout's build (docker/web/frontend/dist-offline)."""
    here = os.path.dirname(os.path.abspath(__file__))
    given = os.environ.get("BOMLENS_REVIEW_BUNDLE")
    if given:
        lacking = missing_in(given)
        if lacking:
            return None, f"BOMLENS_REVIEW_BUNDLE={given} lacks {', '.join(lacking)}."
        return given, None
    for path in (os.path.join(here, "review"), os.path.join(here, "..", "web", "frontend", "dist-offline")):
        if not missing_in(path):
            return path, None
    return None, "the review page's script and stylesheet (review.js, review.css) were not found."


def read_text(path, name):
    with open(os.path.join(path, name), encoding="utf-8") as fh:
        return fh.read()


# One HTML file, no request: the policy refuses everything the page itself does not carry.
PAGE = """<!DOCTYPE html>
<html lang="__LANG__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'">
<title>__TITLE__</title>
<script>if (window.matchMedia("(prefers-color-scheme: dark)").matches) document.documentElement.classList.add("dark");</script>
<style>
__CSS__
</style>
</head>
<body>
<div id="root"></div>
<script type="application/json" id="bl-review-data">__DATA__</script>
<script>
__JS__
</script>
<script type="text/plain" id="bl-notices">
__NOTICES__
</script>
</body>
</html>
"""


def inline_safe(text, tag):
    """Text for a script or style element: nothing in it may end the element or open a comment."""
    text = re.sub(r"</(" + tag + ")", r"<\\/\1", text, flags=re.I)
    # \x21 is "!" in a string, a template and a regular expression alike, with or without the u and v flags
    return text.replace("<!--", "<\\x21--") if tag == "script" else text



def read_raw(path):
    try:
        with open(path, encoding="utf-8-sig") as fh:
            raw = json.load(fh)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"[snippet-review] cannot read {path}: {exc}", file=sys.stderr)
        return None
    return raw if isinstance(raw, dict) else None


def scanner_image():
    """The scanner image that wrote the page, tag included when it is a release (BOMLENS_VERSION is X.Y.Z or vX.Y.Z);
    the page names it in the command it shows for applying decisions. Untagged otherwise."""
    version = os.environ.get("BOMLENS_VERSION", "").strip()
    version = version[1:] if version.startswith("v") else version
    ok = re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
    return "ghcr.io/sktelecom/bomlens" + (f":{version}" if ok else "")


def cmd_page(args):
    raw = read_raw(args.raw)
    if raw is None:
        return 1
    bundle, problem = bundle_dir()
    if bundle is None:
        print(f"[snippet-review] {problem} Build them with `npm run build` in docker/web/frontend (the checkout's build is "
              "found by itself), or set BOMLENS_REVIEW_BUNDLE to the folder that holds them. The scanner image carries them.",
              file=sys.stderr)
        return 1
    index, texts = review_data(raw, args.root, args.origin, MAX_TEXT_CHARS, MAX_PAGE_TEXT)
    base = os.path.basename(args.raw)
    index["name"] = base[:-len("_vendored_raw.json")] if base.endswith("_vendored_raw.json") else ""
    index["image"] = scanner_image()
    items = index["items"]
    # What the page keeps its decisions under: the same queue gives the same page.
    ident = hashlib.sha256("|".join(sorted(i["key"] + ":" + ",".join(sorted(f["rkey"] for f in i["files"])) for i in items)).encode()).hexdigest()[:16]
    data = {"lang": args.lang, "id": ident, "index": index, "texts": texts["texts"], "decisions": load_decisions(args.decisions)}
    # Every '<' is escaped: neither '</script' nor '<!--' in quoted source can change how the element ends.
    data = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    notices = os.path.join(bundle, "third-party-licenses.txt")
    notice = read_text(bundle, "third-party-licenses.txt") if os.path.isfile(notices) else ""
    out = PAGE.replace("__LANG__", args.lang).replace("__TITLE__", TITLES[args.lang])
    # Filled last and by position, so text in one part can never be read as a marker of another.
    parts = {"__CSS__": inline_safe(read_text(bundle, "review.css"), "style"), "__DATA__": data,
             "__JS__": inline_safe(read_text(bundle, "review.js"), "script"), "__NOTICES__": notice.replace("</", "<\\/").replace("<!--", "<\\!--")}
    pieces = re.split("(" + "|".join(parts) + ")", out)
    sys.stdout.write("".join(parts.get(p, p) for p in pieces))
    print(f"[snippet-review] {len(items)} group(s), {sum(1 for i in items if i['tier'] == 'decide')} to decide.", file=sys.stderr)
    return 0


def cmd_queue(args):
    raw = read_raw(args.raw)
    if raw is None:
        return 1
    done = load_decisions(args.decisions)
    pending = [i for i in groups_of(raw) if i["tier"] == "decide" and not verdict_of(i, done)]
    for i in pending:
        print(f"{i['key']}\t{i['kind']}\t{len(i['files'])} file(s)\t{','.join(i['reasons'])}")
    print(f"[snippet-review] {len(pending)} item(s) waiting for a decision.", file=sys.stderr)
    return 0


def count_matches(raw_path, decisions=None):
    """The numbers of `tally` for a raw result and a decisions file, or None when the raw result cannot be
    read. The web server calls this."""
    raw = read_raw(raw_path)
    if raw is None:
        return None
    return tally(groups_of(raw), load_decisions(decisions))


def cmd_counts(args):
    out = count_matches(args.raw, args.decisions)
    if out is None:
        return 1
    print(json.dumps(out))
    return 0


def component_of(item, review):
    """A component for a source a person accepted although the scan's own list did not carry it."""
    vers = item.get("versions") or {}
    props = [{"name": "bomlens:layer", "value": "vendored"}, {"name": "bomlens:identifiedBy", "value": "scanoss"},
             {"name": "bomlens:scanoss:files", "value": str(len(item["files"]))},
             {"name": "bomlens:scanoss:match", "value": f"{int(item['best'])}%"},
             {"name": "bomlens:scanoss:purl", "value": item["key"] if item["key"].startswith("pkg:") else ""},
             {"name": "bomlens:evidenceGrade", "value": "reviewed-match"}, {"name": "bomlens:review", "value": review}]
    if len(vers) > 1:   # no version rather than one picked among several: the candidates are listed
        props.append({"name": "bomlens:versionCandidates", "value": ",".join(sorted(vers, key=release_key))})
    c = {"type": "library", "name": item["name"], "version": next(iter(vers)) if len(vers) == 1 else "", "purl": item["purl"] or None,
         "licenses": [{"license": {"name": n}} for n in item.get("licenses") or []],
         "properties": [p for p in props if p["value"]]}
    return {k: v for k, v in c.items() if v not in (None, "", [])}


def write_review_data(args, which):
    raw = read_raw(args.raw)
    if raw is None:
        return 1
    index, texts = review_data(raw, args.root, args.origin)
    if which == "index":
        base = os.path.basename(args.raw)
        index["name"] = base[:-len("_vendored_raw.json")] if base.endswith("_vendored_raw.json") else ""
    if which == "index" and args.texts_out:    # both from one pass over the sources
        with open(args.texts_out, "w", encoding="utf-8", errors="replace") as fh:
            json.dump(texts, fh, ensure_ascii=False)
    json.dump(index if which == "index" else texts, sys.stdout, ensure_ascii=False)
    return 0


def cmd_index(args):
    return write_review_data(args, "index")


def cmd_texts(args):
    return write_review_data(args, "texts")


def cmd_drop_build_files(args):
    """Take the files of build-tool-files.json out of a raw result, in place; prints how many file or snippet
    matches were left out. Fails, leaving the result as it is, when the list cannot be read or the write fails."""
    if BUILD_FILES is None:
        return 1
    raw = read_raw(args.raw)
    if raw is None:
        return 1
    kept, _ = without_build_files(raw)
    dropped = sum(1 for k in raw if k not in kept and any(isinstance(m, dict) and m.get("id") in ("file", "snippet")
                                                           for m in (raw[k] if isinstance(raw[k], list) else [])))
    if len(kept) != len(raw):
        tmp = args.raw + ".part"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(kept, fh)
            os.replace(tmp, args.raw)
        except OSError as exc:
            print(f"[snippet-review] cannot write {args.raw}: {exc}", file=sys.stderr)
            try:
                os.remove(tmp)
            except OSError:
                pass
            return 1
    print(dropped)
    return 0


def cmd_stamp(args):
    """Write the content keys into the raw result while the sources are at hand, so that decisions made on
    a page built with --root still match when they are applied after the sources are gone."""
    raw = read_raw(args.raw)
    if raw is None:
        return 1
    for path, matches in raw.items():
        for m in matches if isinstance(matches, list) else []:
            if isinstance(m, dict) and m.get("id") in ("file", "snippet"):
                f = {"path": path, "lines": m.get("lines") or "all", "source_hash": m.get("source_hash") or "", "hash": m.get("file_hash") or ""}
                m["bomlens_file_hash"], m["bomlens_region_key"] = local_keys(args.root, f)
    with open(args.raw, "w", encoding="utf-8") as fh:
        json.dump(raw, fh)
    return 0


def refs_of(comps):
    out = set()
    for c in comps:
        if isinstance(c, dict):
            if c.get("bom-ref"):
                out.add(c["bom-ref"])
            out |= refs_of(c.get("components") or [])
    return out


def drop_refs(bom, gone):
    """Take the references to removed components out of every part of the SBOM that names them."""
    def keep(refs):
        return [r for r in refs if r not in gone]
    if "dependencies" in bom:
        bom["dependencies"] = [d for d in bom["dependencies"] or [] if d.get("ref") not in gone]
        for d in bom["dependencies"]:
            for k in ("dependsOn", "provides"):
                if d.get(k):
                    d[k] = keep(d[k])
    for comp in bom.get("compositions") or []:
        for k in ("assemblies", "dependencies", "vulnerabilities"):
            if comp.get(k):
                comp[k] = keep(comp[k])
    for a in bom.get("annotations") or []:
        if a.get("subjects"):
            a["subjects"] = keep(a["subjects"])
    if "vulnerabilities" in bom:
        left = []
        for v in bom["vulnerabilities"] or []:
            if v.get("affects"):
                v["affects"] = [x for x in v["affects"] if x.get("ref") not in gone]
                if not v["affects"]:
                    continue
            left.append(v)
        bom["vulnerabilities"] = left


def cmd_apply_bom(args):
    """A copy of a finished SBOM with the decisions applied to the components the match scan added.
    Prints the SBOM to stdout and one JSON summary line to stderr; 2 means no usable decision."""
    try:
        with open(args.bom, encoding="utf-8-sig") as fh:
            bom = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"[snippet-review] cannot read {args.bom}: {exc}", file=sys.stderr)
        return 1
    raw = read_raw(args.raw)
    if raw is None or not isinstance(bom, dict):
        return 1
    try:
        with open(args.decisions, encoding="utf-8-sig") as fh:
            listed = json.load(fh)
        if not isinstance(listed, list) or any(malformed(d) for d in listed):
            print(f"[snippet-review] {args.decisions} is not a decisions file of the review page. "
                  "Give the file downloaded from the review page's Decisions file menu.", file=sys.stderr)
            return 3
    except (OSError, ValueError, RecursionError) as exc:
        print(f"[snippet-review] cannot read {args.decisions}: {exc}. Save the decisions file downloaded from the "
              "review page under this name in this folder, then run the command again.", file=sys.stderr)
        return 3
    done = load_decisions(args.decisions)    # with the `later` marks: one that comes last undoes a decision
    reviewed, summary = apply_to_bom(bom, raw, done)
    if reviewed is None:
        if summary["later"]:
            print("[snippet-review] only 'later' marks apply to this scan: those items are still waiting for a decision, "
                  "so there is nothing to apply", file=sys.stderr)
        print(json.dumps(summary), file=sys.stderr)
        return 2
    if args.out:
        # Written whole or not at all: a failed run leaves an earlier file as it was, which a shell redirect would not.
        tmp = f"{args.out}.{os.getpid()}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(reviewed, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
            os.replace(tmp, args.out)
        except OSError as exc:
            print(f"[snippet-review] cannot write {args.out}: {exc}", file=sys.stderr)
            if os.path.exists(tmp):
                os.remove(tmp)
            return 1
    else:
        print(json.dumps(reviewed, ensure_ascii=False, indent=2))
    print(json.dumps(summary), file=sys.stderr)
    return 0


FILLED_PROP = "bomlens:filledFrom"
# Properties written after the fill from what the match gave (licence class, end-of-life and staleness
# checks, CPE source), and the ones of the match itself, which a restored entry does not keep.
AFTER_FILL_PREFIXES = ("bomlens:licenseClass", "bomlens:licenseSource", "bomlens:eol", "bomlens:currency",
                       "bomlens:cpeSource", "bomlens:staleness", "bomlens:cpeAlternates", "bomlens:cpeUnmapped", "bomlens:scanoss:")
FILLED_FIELDS = ("licenses", "externalReferences", "supplier", "hashes")


def filled_mark(c):
    """True when reconcile-vendored.sh filled this component from a match."""
    return any(isinstance(p, dict) and p.get("name") == FILLED_PROP for p in c.get("properties") or [])


def filled_record(c):
    """The record reconcile-vendored.sh wrote (name and purl before the fill, the fields and properties it
    added, percent-encoded, no URL or contact), or None when it cannot be read."""
    for p in c.get("properties") or []:
        if isinstance(p, dict) and p.get("name") == FILLED_PROP:
            try:
                rec = json.loads(p.get("value") or "")
            except ValueError:
                return None
            if not isinstance(rec, dict) or not all(isinstance(rec.get(k), list) for k in ("f", "a", "k")):
                return None
            if not all(isinstance(rec.get(k), str) for k in ("n", "p")):
                return None
            return rec
    return None


def restore_filled(c):
    """The component as it was before the match filled it, with what was derived from the fill removed."""
    rec = filled_record(c)
    out = dict(c)
    for k in ("version", "cpe") + (tuple(f for f in rec["f"] if f in FILLED_FIELDS) if rec is not None else ()):
        out.pop(k, None)
    if rec is not None:
        out["name"] = urllib.parse.unquote(rec["n"])
        earlier = urllib.parse.unquote(rec["p"])
        if earlier:
            out["purl"] = earlier
        else:
            out.pop("purl", None)
        added, kept = set(rec["a"]), set(rec["k"])
    else:
        out["purl"] = "pkg:generic/" + str(c.get("name", ""))
        added, kept = set(), set()
    props = []
    for p in c.get("properties") or []:
        if not isinstance(p, dict):
            props.append(p)
            continue
        n = p.get("name")
        if n == FILLED_PROP:
            continue
        if n == "bomlens:layer":
            if p.get("value") == "vendored" and ("bomlens:layer" in added or rec is None):
                continue
        elif n in added:
            continue
        elif isinstance(n, str) and n not in kept and n.startswith(AFTER_FILL_PREFIXES):
            continue
        elif rec is None and n in ("bomlens:identifiedBy", "bomlens:versionCandidates"):
            continue
        props.append(p)
    if props:
        out["properties"] = props
    else:
        out.pop("properties", None)
    return out


def drop_vulnerability_refs(bom, refs):
    """Take the component refs out of the vulnerabilities' affects, and drop one left affecting nothing."""
    if not refs or not isinstance(bom.get("vulnerabilities"), list):
        return
    left = []
    for v in bom["vulnerabilities"]:
        if isinstance(v, dict) and isinstance(v.get("affects"), list) and v["affects"]:
            v["affects"] = [x for x in v["affects"] if not (isinstance(x, dict) and x.get("ref") in refs)]
            if not v["affects"]:
                continue
        left.append(v)
    bom["vulnerabilities"] = left


def component_key(c):
    return c.get("bom-ref") if isinstance(c.get("bom-ref"), str) and c.get("bom-ref") else (str(c.get("name", "")).lower(), c.get("purl"))


def apply_to_bom(bom, raw, done):
    """(SBOM, summary) with the decisions applied to the components the match scan added; `bom` is
    changed in place. (None, {decisions, matched: 0, later}) when no decision holds for this scan."""
    settled = sum(1 for d in done if d["decision"] != "later")
    items = groups_of(raw)
    matched = sum(1 for i in items if verdict_of(i, done))
    if not matched:
        later = bool(done) and (not settled or any((last_entry(i, done) or {}).get("decision") == "later" for i in items))
        return None, {"decisions": settled, "matched": 0, "later": later}

    def from_match(c):
        return any(p.get("name") == "bomlens:identifiedBy" and p.get("value") == "scanoss" for p in c.get("properties") or [])

    comps = [c for c in bom.get("components") or [] if isinstance(c, dict)]
    others = [c for c in comps if not from_match(c)]
    declared = {str(c.get("name", "")).lower() for c in others}
    matched_in = [c for c in comps if from_match(c)]
    reviewed, dropped, pending = review_components(matched_in, items, done)
    added = []
    for c in reviewed:
        if str(c.get("name", "")).lower() in declared and not filled_mark(c):
            continue        # the package manager already lists it
        c.setdefault("bom-ref", c.get("purl") or f"vendored:{c.get('name')}")
        added.append(c)
    # A match that reconcile-vendored.sh filled into a component the scan listed by name only goes back to
    # that component when the review leaves it out, so the component is not lost with the match.
    kept_keys = {component_key(c) for c in added}
    restored = [restore_filled(c) for c in matched_in if filled_mark(c) and component_key(c) not in kept_keys]
    others = others + restored
    drop_vulnerability_refs(bom, {c.get("bom-ref") for c in restored if c.get("bom-ref")})
    gone = refs_of(comps) - refs_of(others + added)
    bom["components"] = others + added
    drop_refs(bom, gone)
    if isinstance(bom.get("version"), int):
        bom["version"] += 1
    return bom, {"decisions": settled, "matched": matched, "leftOut": dropped, "pending": pending,
                 "components": len(bom["components"])}


def set_version(comp, version):
    """Correct the version everywhere a vulnerability match reads it: the field, the CPE and the purl."""
    comp["version"] = version
    props = {p.get("name"): p.get("value") for p in comp.get("properties") or []}
    if "bomlens:versionCandidates" in props:      # several releases fitted, so identify-vendored.sh left these out
        if not comp.get("cpe") and props.get("bomlens:scanoss:cpe"):
            comp["cpe"] = props["bomlens:scanoss:cpe"]
        engine_purl = str(props.get("bomlens:scanoss:purl") or "")
        if re.sub(r"^([^?#]*)@[^@/?#]*", r"\1", engine_purl) == comp.get("purl"):
            comp["purl"] = engine_purl
    cpe = str(comp.get("cpe") or "")
    parts = re.split(r"(?<!\\):", cpe)
    if len(parts) > 5 and parts[:2] == ["cpe", "2.3"]:
        parts[5] = re.sub(r"([^A-Za-z0-9._-])", r"\\\1", version)
        comp["cpe"] = ":".join(parts)
    elif re.match(r"cpe:/[^:]*:[^:]*:[^:]*", cpe):
        old = cpe.split(":")
        comp["cpe"] = ":".join(old[:4] + [urllib.parse.quote(version, safe=".-_~")] + old[5:])
    purl = str(comp.get("purl") or "")
    m = re.match(r"^([^?#]*)@[^@/?#]*([?#].*)?$", purl)
    if m:
        comp["purl"] = f"{m[1]}@{urllib.parse.quote(version, safe='.-_+~')}{m[2] or ''}"
    comp["properties"] = [p for p in comp.get("properties") or [] if p.get("name") != "bomlens:versionCandidates"]


def cmd_apply(args):
    try:
        comps = json.load(open(args.components, encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        print(f"[snippet-review] cannot read {args.components}: {exc}", file=sys.stderr)
        return 1
    raw = read_raw(args.raw) or {}
    kept, dropped, pending = review_components(comps, groups_of(raw, args.root), load_decisions(args.decisions))
    print(json.dumps(kept, ensure_ascii=False))
    print(f"[snippet-review] {len(kept)} component(s) kept, {dropped} left out by review, {pending} waiting for a decision.", file=sys.stderr)
    return 0


def review_components(comps, items, done):
    """(components after the decisions, number left out, number still waiting)."""
    groups = {i["name_key"]: i for i in items if i["kind"] == "group"}
    chosen_names, rejected, support, also, pending_contest = set(), set(), collections.Counter(), collections.defaultdict(list), set()
    for c in (i for i in items if i["kind"] == "contest"):
        v = verdict_of(c, done)
        cands = {(f["purl"] or f["name_key"]): f for f in c["files"]}
        if v is None:
            for f in c["files"]:
                support[f["name_key"]] += 1; pending_contest.add(f["name_key"])
        elif v["decision"] == "origin":
            win = cands[v["choice"]]
            support[win["name_key"]] += 1; chosen_names.add(win["name_key"])
            for k, f in cands.items():
                if f is not win:
                    also[win["name_key"]].append(f"{f['purl'] or f['name_key']}@{f['version']} ({f['class']})")
                    if f["class"] != "unknown" and CLASS_RANK[win["class"]] < CLASS_RANK[f["class"]]:
                        print(f"[snippet-review] {c['name']}: origin {win['name_key']} ({win['class']}) is weaker than candidate {f['name_key']} ({f['class']}); sample it", file=sys.stderr)
        # ours / coincidence: no candidate is supported by this file
    contest_names = {f["name_key"] for c in items if c["kind"] == "contest" for f in c["files"]}
    kept, dropped, pending = [], 0, 0
    seen = set()
    for comp in comps if isinstance(comps, list) else []:
        props = {p.get("name"): p.get("value") for p in comp.get("properties") or []}
        nk = str(comp.get("name", "")).lower()
        g = groups.get(nk)
        seen.add(nk)
        d = verdict_of(g, done) if g else None
        if d and d["decision"] in ("ours", "coincidence", "declared"):
            dropped += 1
            said = "" if QUIET else f": {d.get('reason') or d.get('declared_as', '')}"
            print(f"[snippet-review] {comp.get('name')}: left out ({d['decision']}){said}", file=sys.stderr)
            continue
        if g:
            own = len(g["files"]) + support[nk]
        elif nk in contest_names:
            own = support[nk]            # every file of this source is in a contest, so only a win keeps it
        else:
            own = 1
        if own == 0:
            dropped += 1
            print(f"[snippet-review] {comp.get('name')}: left out (every file of it went to another source or was ruled out)", file=sys.stderr)
            continue
        comp = dict(comp)
        comp["properties"] = list(comp.get("properties") or [])
        if d:
            if d["decision"] == "version":
                set_version(comp, d["version"].strip())
                comp["properties"].append({"name": "bomlens:versionBasis", "value": "review"})
            comp["properties"].append({"name": "bomlens:review", "value": f"{d['decision']}: {d.get('reason', '')}".strip()})
        elif g and g["tier"] == "decide":
            pending += 1
            comp["properties"].append({"name": "bomlens:review", "value": "pending"})
        if nk in pending_contest:
            comp["properties"].append({"name": "bomlens:contested", "value": "pending"})
            if not any(p["name"] == "bomlens:review" for p in comp["properties"]):
                pending += 1
                comp["properties"].append({"name": "bomlens:review", "value": "pending"})
        for a in also.get(nk, []):
            comp["properties"].append({"name": "bomlens:alsoMatched", "value": a})
        kept.append(comp)
    # accepted sources the scan's own list did not carry: a partial copy, or the origin chosen in a contest
    for nk, g in groups.items():
        d = verdict_of(g, done)
        if nk not in seen and d and d["decision"] == "add":
            kept.append(component_of(g, f"add: {d.get('reason', '')}"))
    for nk in chosen_names - seen:
        f = next(f for c in items if c["kind"] == "contest" for f in c["files"] if f["name_key"] == nk)
        item = groups.get(nk) or {"key": f["purl"] or nk, "name": f["component"] or nk, "purl": f["purl"], "versions": fitting_versions([f]) or {},
                                  "licenses": f["licenses"], "files": [f], "best": f["matched"]}
        comp = component_of(item, "origin: chosen in review")
        comp["properties"].extend({"name": "bomlens:alsoMatched", "value": a} for a in also.get(nk, []))
        kept.append(comp)
    return kept, dropped, pending


def read_json_arg(path, what):
    """The JSON document in a file named on the command line; a short message and None when it cannot be read."""
    try:
        with open(path, encoding="utf-8-sig") as fh:
            return json.load(fh)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"[snippet-review] ERROR: cannot read {what} {path}: {exc.__class__.__name__ if isinstance(exc, RecursionError) else exc}", file=sys.stderr)
        return None


def item_problem(item):
    """What an item of a queue lacks that the decision functions read, or None. The web server trusts the
    queue it wrote itself; a file handed to a subcommand is checked."""
    if not isinstance(item.get("key"), str):
        return "key"
    if item.get("kind") not in ("group", "contest"):
        return "kind"
    if item.get("tier") not in ("decide", "auto", "reference"):
        return "tier"
    if item["tier"] == "decide" and not (isinstance(item.get("reasons"), list) and all(isinstance(r, str) for r in item["reasons"])):
        return "reasons"
    files = item.get("files")
    if not isinstance(files, list) or not all(isinstance(f, dict) for f in files):
        return "files"
    for f in files:
        if not all(isinstance(f.get(k), str) for k in ("rkey", "akey", "path")):
            return "files (rkey, akey, path)"
        if item["kind"] == "contest" and not (f.get("class") in CLASS_RANK and isinstance(f.get("purl"), str)
                                              and isinstance(f.get("name_key"), str) and "version" in f
                                              and isinstance(f.get("licenses"), list) and all(isinstance(n, str) for n in f["licenses"])):
            return "files (class, purl, name_key, version, licenses)"
    return None


def review_items(path):
    """The items of a review.json (the queue `index` writes), or None (and a message naming the first item
    that lacks a field the commands read) when it cannot be used."""
    doc = read_json_arg(path, "the queue")
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        if doc is not None:
            print(f"[snippet-review] ERROR: {path} is not a queue (an object with items)", file=sys.stderr)
        return None
    for n, item in enumerate(doc["items"]):
        missing = item_problem(item) if isinstance(item, dict) else "an object"
        if missing:
            print(f"[snippet-review] ERROR: item {n} of {path} lacks a usable {missing}", file=sys.stderr)
            return None
    return doc["items"]


def decisions_arg(path, what="decisions file"):
    """A decisions file as a list, entries unchecked; None (and a message) when it is not a list."""
    doc = read_json_arg(path, what)
    if doc is not None and not isinstance(doc, list):
        print(f"[snippet-review] ERROR: {path} is not a list of decisions", file=sys.stderr)
        return None
    return doc


def strict_decisions(path):
    """The decisions file named by --decisions as a list of the decisions that are complete (the others are
    skipped with a warning, as load_decisions does), or None and a message when there is no such path, it
    cannot be read or it is not a list. No path means no decisions."""
    if not path:
        return []
    doc = decisions_arg(path, "the decisions file")
    if doc is None:
        return None
    good = [c for c in map(clean_decision, doc) if c]    # as the web UI stores them
    for d in doc:
        if not clean_decision(d):
            print("[snippet-review] WARN: skipping a malformed or incomplete decision" + ("" if QUIET else f": {str(d)[:80]}"), file=sys.stderr)
    return good


def dump(doc):
    json.dump(doc, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


def cmd_state(args):
    items = review_items(args.review)
    if items is None:
        return 1
    done = strict_decisions(args.decisions)
    if done is None:
        return 1
    views = [item_view(i, done) for i in items]
    return dump({"schema": 1, "counts": tally(items, done), "tabs": state_tabs(items, done),
                 "items": [{k: v.get(k) for k in ("id", "key", "kind", "tier", "state", "decision", "previous")} for v in views]})


FILE_ERRORS = ("not_utf8", "not_json", "not_a_list")


def file_error(path):
    """Why a decisions file cannot be read as a list (one of FILE_ERRORS), or None. A file that cannot be
    opened raises OSError."""
    with open(path, "rb") as fh:
        data = fh.read()
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return "not_utf8"
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return "not_json"
    return None if isinstance(doc, list) else "not_a_list"


def cmd_validate(args):
    if args.file_errors:
        # The file itself is checked too: one that is not a list is reported in the document, not as an error.
        try:
            why = file_error(args.decisions)
        except OSError as exc:
            print(f"[snippet-review] ERROR: cannot read the decisions file {args.decisions}: {exc}", file=sys.stderr)
            return 1
        if why:
            return dump({"schema": 1, "ok": False, "file_error": why, "entries": [], "applies": None})
    listed = decisions_arg(args.decisions)
    if listed is None:
        return 1
    entries = []
    for n, d in enumerate(listed):
        reason = invalid_reason(d) if isinstance(d, dict) else "malformed"
        entries.append({"index": n, "ok": reason is None, "reason": reason})
    applies = None
    if args.review:
        items = review_items(args.review)
        if items is None:
            return 1
        applies = any(same_key(d, i) for d, e in zip(listed, entries) if e["ok"] for i in items)
    return dump({"schema": 1, "ok": all(e["ok"] for e in entries), "entries": entries, "applies": applies})


def cmd_resolve(args):
    items = review_items(args.review)
    entry = read_json_arg(args.entry, "the entry")
    if items is None or entry is None:
        return 1
    clean = clean_decision(entry)
    if not clean:
        reason = invalid_reason(entry) if isinstance(entry, dict) else "malformed"
        print(f"[snippet-review] ERROR: the entry is not a complete decision ({reason})", file=sys.stderr)
        return 1
    clean.pop("carried_from", None)   # only a carry says where a decision came from
    full, item = resolve_decision(clean, items)
    if item is None:
        print("[snippet-review] the decision does not match any item of this scan", file=sys.stderr)
        return 3
    if args.at:
        full["at"] = args.at
    return dump({"entry": full, "item": item})


def cmd_carry(args):
    items = review_items(args.review)
    previous = decisions_arg(args.source, "the earlier decisions")
    if items is None or previous is None:
        return 1
    current = strict_decisions(args.decisions)
    if current is None:
        return 1
    usable, recheck, decided, entries, missed = carry_detail(items, previous, current, args.source_id)
    return dump({"schema": 1, "usable": usable, "needsRecheck": recheck, "alreadyDecided": decided, "entries": entries,
                 "notCarried": missed})


def cmd_merge(args):
    entries, new = decisions_arg(args.decisions), decisions_arg(args.new, "the new decisions")
    if entries is None or new is None:
        return 1
    for n, d in enumerate(entries):
        if malformed(d):
            print(f"[snippet-review] ERROR: entry {n} of {args.decisions} is not a decision", file=sys.stderr)
            return 1
    kept, dropped = [], []   # the new entries are cleaned as the web server does before it merges them
    for n, d in enumerate(new):
        clean = clean_decision(d)
        if clean:
            kept.append(clean)
        else:
            dropped.append({"index": n, "reason": invalid_reason(d) if isinstance(d, dict) else "malformed"})
    added = merge_decisions(entries, kept)
    return dump({"entries": entries, "added": added, "dropped": dropped})


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):   # the page declares utf-8 whatever the console's code page is
        stream.reconfigure(encoding='utf-8', errors='replace')
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("page"); p.add_argument("raw"); p.add_argument("--lang", choices=sorted(TITLES), default="en")
    p.add_argument("--root"); p.add_argument("--origin"); p.add_argument("--decisions"); p.set_defaults(fn=cmd_page)
    q = sub.add_parser("queue"); q.add_argument("raw"); q.add_argument("--decisions"); q.set_defaults(fn=cmd_queue)
    n = sub.add_parser("counts"); n.add_argument("raw"); n.add_argument("--decisions"); n.set_defaults(fn=cmd_counts)
    a = sub.add_parser("apply"); a.add_argument("components"); a.add_argument("raw"); a.add_argument("decisions"); a.add_argument("--root"); a.set_defaults(fn=cmd_apply)
    s = sub.add_parser("stamp"); s.add_argument("raw"); s.add_argument("--root", required=True); s.set_defaults(fn=cmd_stamp)
    d = sub.add_parser("drop-build-files"); d.add_argument("raw"); d.set_defaults(fn=cmd_drop_build_files)
    b = sub.add_parser("apply-bom"); b.add_argument("bom"); b.add_argument("raw"); b.add_argument("decisions"); b.add_argument("--out"); b.set_defaults(fn=cmd_apply_bom)

    for name, fn in (("index", cmd_index), ("texts", cmd_texts)):
        r = sub.add_parser(name); r.add_argument("raw"); r.add_argument("--root"); r.add_argument("--origin"); r.set_defaults(fn=fn)
        if name == "index":
            r.add_argument("--texts-out")
    st = sub.add_parser("state"); st.add_argument("review"); st.add_argument("--decisions"); st.set_defaults(fn=cmd_state)
    va = sub.add_parser("validate"); va.add_argument("decisions"); va.add_argument("--review")
    va.add_argument("--file-errors", action="store_true"); va.set_defaults(fn=cmd_validate)
    rs = sub.add_parser("resolve"); rs.add_argument("review"); rs.add_argument("--entry", required=True); rs.add_argument("--at"); rs.set_defaults(fn=cmd_resolve)
    ca = sub.add_parser("carry"); ca.add_argument("review"); ca.add_argument("--from", dest="source", required=True)
    ca.add_argument("--decisions"); ca.add_argument("--source-id", required=True); ca.set_defaults(fn=cmd_carry)
    for parser in (a, b, st, ca):
        parser.add_argument("--quiet", action="store_true")
    mg = sub.add_parser("merge"); mg.add_argument("decisions"); mg.add_argument("new"); mg.set_defaults(fn=cmd_merge)
    args = ap.parse_args(argv)
    global QUIET
    QUIET = bool(getattr(args, "quiet", False))
    if args.cmd not in ("state", "validate", "resolve", "carry", "merge"):
        return args.fn(args)
    try:
        return args.fn(args)
    except Exception as exc:   # a file the commands cannot make sense of ends in a message, not a traceback
        print(f"[snippet-review] ERROR: {args.cmd}: {exc.__class__.__name__} (the input is not in the shape the command reads)", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
