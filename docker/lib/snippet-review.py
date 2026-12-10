#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Review what a source-code match scan found: a queue page, a pending list, and the decisions applied.

Usage:
  snippet-review.py page  <scan-raw.json> [--lang en|ko] [--root <source dir>] [--origin <release sources dir>] [--decisions file.json] > review.html
  snippet-review.py queue <scan-raw.json> [--decisions file.json]
  snippet-review.py counts <scan-raw.json> [--decisions file.json]
  snippet-review.py apply <components.json> <scan-raw.json> <decisions.json> [--root <source dir>] > components.json
  snippet-review.py stamp <scan-raw.json> --root <source dir>
  snippet-review.py apply-bom <bom.json> <scan-raw.json> <decisions.json> > reviewed-bom.json
  snippet-review.py index <scan-raw.json> --root <source dir> [--origin <release sources dir>] [--texts-out texts.json] > review.json
  snippet-review.py texts <scan-raw.json> --root <source dir> [--origin <release sources dir>] > texts.json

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
MAX_TEXT_CHARS = 400_000   # one file's text in the page
MAX_PAGE_TEXT = 8_000_000  # all file text in the page
MAX_TREE = 5000            # paths in one tree
MAX_REVIEW_FILE = 4 << 20  # one file's text kept for the web app's review screen
MAX_REVIEW_TEXTS = 64 << 20  # all file text kept for it, in source bytes
DECISIONS = ("add", "ours", "coincidence", "declared", "version", "origin", "later")
CLASS_RANK = {"unknown": 0, "permissive": 1, "weak": 2, "strong": 3}

STRINGS = {
    "en": {
        "title": "Source match review", "progress": "To decide: {todo} of {need} left", "empty": "The scan found no matches.",
        "tab_todo": "To decide", "tab_done": "Decided", "tab_auto": "Auto-confirmed", "tab_ref": "Reference", "tabs": "Item lists",
        "need": "Needs a decision", "search": "Search by name or file", "no_hit": "No item matches the search.", "tab_empty": "Nothing in this list.",
        "all_done": "Nothing left to decide.", "back": "Back to BomLens", "help": "Keyboard shortcuts", "close": "Close",
        "add": "Third-party code, add to the SBOM", "ours": "Our own code", "coincidence": "Coincidence", "later": "Later",
        "declared": "Already declared under another name", "version": "Correct the version", "undo": "Undo", "export": "Download decisions",
        "reason": "Reason", "reviewer": "Reviewer", "source_ref": "Where the original code is (repository address or commit)",
        "declared_as": "Name it is declared under", "newver": "Version in use", "save": "Save", "cancel": "Cancel",
        "why_partial": "Part of a file was copied from this source.",
        "why_license": "No license was found for this source.", "why_versions": "The files match different versions: {v}",
        "why_copyleft": "The license of this source carries a copyleft obligation. The scan names one best match per file and may point to a copy of the code in another project: confirm the source is the one the code was taken from.", "why_ok": "Whole files match one source with a known license.", "why_ref": "Small matches, listed for information only.",
        "source": "Source", "versions": "Versions", "licenses": "Licenses", "files": "Files", "best": "Best match", "unknown": "unknown",
        "excerpt": "Your file", "original": "Original file", "tree_ours": "Your source tree (matched files in bold)", "tree_origin": "Source tree of the original", "region": "Matched region", "prev_region": "Previous region", "next_region": "Next region", "prev_file": "Previous file", "next_file": "Next file", "no_ours": "Give --root to show your own file.", "no_original": "The original is not available offline; use the source address.", "original_lines": "Original lines:", "lines": "lines",
        "unread_ours": "This file could not be read from the source folder.",
        "omitted_ours": "The content of this file was left out to keep the page within its size limit.",
        "omitted_original": "The original file was left out to keep the page within its size limit.",
        "cut": "only the first part is shown, because of the page size limit",
        "left": "{n} still to decide. The download holds your decisions and the items marked later.",
        "need_reason": "A reason is required.", "need_name": "A name is required.", "need_version": "A version is required.",
        "need_reviewer": "Enter your name. It is saved with the decision.",
        "decision_add": "Added", "decision_ours": "Our own code", "decision_coincidence": "Coincidence", "decision_declared": "Declared elsewhere", "decision_version": "Version corrected", "decision_later": "Later",
        "add_reason": "Checked in the review page: the code is third-party",
        "why_contest": "Several sources match the same lines of this file. Pick the one the code was taken from.", "why_differs": "The candidates carry different license obligations: the choice changes what you must do, so give the reason.", "contest_tag": "same code", "candidates": "Candidates", "origin_is": "Taken from", "origin_reason": "Why this source (for example the header, the version, or where the supplier says it came from)", "decision_origin": "Origin chosen",
        "key_move": "Next or previous item", "key_region": "Next or previous matched region", "key_file": "Previous or next file or candidate",
        "key_pick": "Choose the source the code was taken from", "key_undo": "Undo", "key_save": "Save the open form", "key_cancel": "Close the open form",
        "key_help": "Show this list", "keys_group": "One source", "keys_contest": "Several sources for one file", "keys_all": "Everywhere",
    },
    "ko": {
        "title": "소스 일치 검토", "progress": "판정 필요 {need}건 중 {todo}건 남음", "empty": "스캔에서 일치한 항목이 없습니다.",
        "tab_todo": "판정 필요", "tab_done": "판정함", "tab_auto": "자동 확정", "tab_ref": "참고", "tabs": "항목 목록",
        "need": "판정 필요", "search": "이름이나 파일로 찾기", "no_hit": "찾는 항목이 없습니다.", "tab_empty": "이 목록에는 항목이 없습니다.",
        "all_done": "남은 판정이 없습니다.", "back": "BomLens로 돌아가기", "help": "단축키", "close": "닫기",
        "add": "외부 코드를 가져옴, SBOM에 추가", "ours": "원본은 우리 쪽", "coincidence": "우연한 일치", "later": "나중에",
        "declared": "이미 선언됨(이름이 다름)", "version": "버전 정정", "undo": "되돌리기", "export": "판정 파일 내려받기",
        "reason": "사유", "reviewer": "검토자", "source_ref": "원본이 있는 곳(저장소 주소나 커밋)",
        "declared_as": "선언된 이름", "newver": "사용 중인 버전", "save": "저장", "cancel": "취소",
        "why_partial": "이 출처의 파일 일부를 가져온 것으로 보입니다.",
        "why_license": "이 출처의 라이선스를 찾지 못했습니다.", "why_versions": "파일마다 맞는 버전이 다릅니다: {v}",
        "why_copyleft": "이 출처의 라이선스는 복제 의무(copyleft)를 담고 있습니다. 스캔은 파일마다 가장 가까운 일치 하나만 알려 주므로 같은 코드를 담은 다른 프로젝트를 가리킬 수 있습니다. 코드를 가져온 출처가 맞는지 확인하세요.", "why_ok": "파일 전체가 라이선스가 확인된 한 출처와 일치합니다.", "why_ref": "작은 일치이며 참고로만 보여 줍니다.",
        "source": "출처", "versions": "버전", "licenses": "라이선스", "files": "파일", "best": "가장 높은 일치", "unknown": "알 수 없음",
        "excerpt": "우리 파일", "original": "원본 파일", "tree_ours": "우리 소스 트리(일치한 파일은 굵게)", "tree_origin": "원본의 소스 트리", "region": "일치 구간", "prev_region": "이전 구간", "next_region": "다음 구간", "prev_file": "이전 파일", "next_file": "다음 파일", "no_ours": "우리 파일을 보려면 --root를 지정하세요.", "no_original": "원본은 오프라인으로 볼 수 없습니다. 출처 주소를 확인하세요.", "original_lines": "원본 줄:", "lines": "줄",
        "unread_ours": "소스 폴더에서 이 파일을 읽지 못했습니다.",
        "omitted_ours": "페이지 크기 한도 때문에 이 파일의 내용은 싣지 않았습니다.",
        "omitted_original": "페이지 크기 한도 때문에 원본 파일의 내용은 싣지 않았습니다.",
        "cut": "페이지 크기 한도 때문에 앞부분만 보여 줍니다",
        "left": "아직 {n}건을 판정하지 않았습니다. 내려받는 파일에는 판정한 것과 나중에로 표시한 것이 들어갑니다.",
        "need_reason": "사유가 필요합니다.", "need_name": "이름이 필요합니다.", "need_version": "버전이 필요합니다.",
        "need_reviewer": "검토자 이름을 입력하세요. 판정과 함께 저장합니다.",
        "decision_add": "추가", "decision_ours": "원본은 우리 쪽", "decision_coincidence": "우연한 일치", "decision_declared": "다른 이름으로 선언됨", "decision_version": "버전 정정", "decision_later": "나중에",
        "add_reason": "검토 화면에서 외부 코드임을 확인함",
        "why_contest": "같은 줄을 여러 출처가 가리킵니다. 이 코드를 가져온 출처를 고르세요.", "why_differs": "후보의 라이선스 의무가 서로 다릅니다. 무엇을 골랐는지에 따라 지켜야 할 의무가 달라지므로 사유를 적어야 합니다.", "contest_tag": "같은 코드", "candidates": "후보", "origin_is": "가져온 곳:", "origin_reason": "이 출처로 본 이유(예: 파일 머리말, 버전, 공급사가 밝힌 출처)", "decision_origin": "원본 출처 선택",
        "key_move": "다음 항목, 이전 항목", "key_region": "다음 일치 구간, 이전 일치 구간", "key_file": "이전, 다음 파일 또는 후보",
        "key_pick": "코드를 가져온 출처 선택", "key_undo": "되돌리기", "key_save": "열린 입력 칸 저장", "key_cancel": "열린 입력 칸 닫기",
        "key_help": "이 목록 보기", "keys_group": "출처가 하나인 항목", "keys_contest": "한 파일에 출처가 여럿인 항목", "keys_all": "공통",
    },
}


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


def groups_of(raw, root=None, origin=None, budget=None, views=True):
    """Group the matches of a raw scan by source component and judge each group.

    Returns groups and contests. A contest is one file whose matched lines overlap between two or more
    sources: the sources compete for the same code, so a person picks the origin instead of approving each.
    Sources that match different regions of one file are a combination, not a contest.
    """
    budget = budget or Budget(MAX_PAGE_TEXT)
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
            lic = [l.get("name") for l in m.get("licenses") or [] if isinstance(l, dict) and l.get("name")]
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
            if root and views:
                c["ours"] = ours_view(root, c["files"][:1], budget)
            if origin and views:
                c["origin"] = origin_view(origin, c["files"], budget)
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
        if root and views:
            item["ours"] = ours_view(root, files, budget)
        if origin and views:
            item["origin"] = origin_view(origin, files, budget)
        out.append(item)
    uses = collections.Counter(i["key"] for i in out)
    for item in out:
        if uses[item["key"]] > 1:    # two names, one purl: a decision's files tell them apart
            item["shared"] = True
    out.extend(contests)
    out.sort(key=lambda i: ({"decide": 0, "auto": 1, "reference": 2}[i["tier"]], i["kind"] != "contest", -len(i["files"]), i["name"].lower()))
    return out


class Budget:
    """Caps how much file text one page carries, so a large scan still yields a page that opens."""
    def __init__(self, total):
        self.left = total

    def take(self, text):
        if self.left <= 0:
            return None
        text = text[:MAX_TEXT_CHARS]
        self.left -= len(text)
        return text

    def put(self, texts, omitted, cut, key, text):
        """Carry one file in the page, and record when the size limit left it out or cut it short."""
        kept = self.take(text)
        if kept is None:
            omitted.append(key)
            return
        texts[key] = kept
        if len(kept) < len(text):
            cut.append(key)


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


def ours_view(root, files, budget):
    """The scanned source tree (paths) and the full text of each matched file, for the page's left side."""
    base = os.path.realpath(root)
    tree = source_tree(base, [f["path"] for f in files])
    texts, omitted, cut = {}, [], []
    for f in files:
        p = os.path.realpath(os.path.join(base, f["path"]))
        if not p.startswith(base + os.sep) or not os.path.isfile(p):   # a path outside the tree is never read
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                budget.put(texts, omitted, cut, f["path"], fh.read())
        except OSError:
            continue
    return {"tree": tree, "texts": texts, "omitted": omitted, "cut": cut}


def origin_view(folder, files, budget):
    """The release trees and the full text of each matched original file, read from the sources the base was built from."""
    base = os.path.realpath(folder)
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return {"trees": {}, "texts": {}, "omitted": [], "cut": []}
    trees, texts, omitted, cut = {}, {}, [], []
    wanted = release_tarballs(names, files)
    for name, need in wanted.items():
        key = release_name(name)
        try:
            with tarfile.open(os.path.join(base, name)) as tf:
                paths = []
                for m in tf:
                    parts = m.name.split("/", 1)
                    if not m.isfile() or len(parts) < 2:
                        continue
                    paths.append(parts[1])
                    if parts[1] not in need:
                        continue
                    if m.size > MAX_ORIGIN_FILE:
                        omitted.append(f"{key}:{parts[1]}")
                    else:
                        budget.put(texts, omitted, cut, f"{key}:{parts[1]}", tf.extractfile(m).read().decode("utf8", "replace"))
                trees[key] = sorted(paths)[:MAX_TREE]
        except (tarfile.TarError, OSError):
            pass
    return {"trees": trees, "texts": texts, "omitted": omitted, "cut": cut}


def text_key(side, ref):
    """The key a file's text is stored under. It names an entry of the texts file, never a path to open."""
    return hashlib.sha256(f"{side}:{ref}".encode("utf-8", "replace")).hexdigest()[:24]


def review_data(raw, root=None, origin=None, max_file=MAX_REVIEW_FILE, max_total=MAX_REVIEW_TEXTS):
    """(index, texts) for the web app's review screen. The index is the queue without any file text;
    every match in it carries textKey and originKey (None when no text was kept) with the reason in
    textOmitted and originOmitted: no_source, unreadable, file_too_large, total_limit or no_original.
    Both come from this one function, so they always agree."""
    items = groups_of(raw, root, views=False)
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


def malformed(d):
    """A field of the wrong type: the file was not written by the review page."""
    if not isinstance(d, dict):
        return True
    if any(k in d and not isinstance(d[k], str) for k in ("component", "contest", "choice", "decision", "reason", "reviewer", "version", "declared_as", "at")):
        return True
    for k in ("files", "others"):
        if k in d and not (isinstance(d[k], list) and all(isinstance(x, dict) and all(isinstance(v, str) for v in x.values()) for x in d[k])):
            return True
    return False


def valid(d):
    if malformed(d) or d.get("decision") not in DECISIONS:
        return False
    if d["decision"] == "later":
        return bool(d.get("contest") or d.get("component"))
    if d["decision"] == "origin":
        return bool(d.get("contest")) and bool(str(d.get("choice", "")).strip()) and bool(str(d.get("reason", "")).strip())
    if d.get("decision") in ("ours", "coincidence") and d.get("contest"):
        return d["decision"] != "ours" or bool(str(d.get("reason", "")).strip())
    if not d.get("component"):
        return False
    need = {"ours": "reason", "version": "version", "declared": "declared_as", "add": "reason"}.get(d["decision"])
    return not need or bool(str(d.get(need, "")).strip())


# What a stored decision may carry, and how long each text may be.
TEXT_LIMITS = {"component": 1000, "contest": 100, "choice": 1000, "decision": 20, "reason": 2000, "reviewer": 200,
               "version": 200, "declared_as": 500, "at": 40}
MAX_PINS = 20000


def clean_decision(d):
    """The known fields of a valid decision whose texts are within TEXT_LIMITS, else None."""
    if not isinstance(d, dict):
        return None
    out = {k: d[k] for k in (*TEXT_LIMITS, "files", "others") if k in d}
    if not valid(out) or any(len(out[k]) > n for k, n in TEXT_LIMITS.items() if k in out):
        return None
    for k, fields in (("files", ("key", "alt")), ("others", ("purl", "version", "license"))):
        if k in out:
            if len(out[k]) > MAX_PINS or any(len(v) > 1000 for x in out[k] for v in x.values()):
                return None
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


def load_decisions(path):
    if not path or not os.path.isfile(path):
        return []
    try:
        raw = json.load(open(path, encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        print(f"[snippet-review] WARN: cannot read {path} ({exc}); ignoring it", file=sys.stderr)
        return []
    good = []
    for d in raw if isinstance(raw, list) else []:
        if valid(d):
            good.append(d)
        else:
            print(f"[snippet-review] WARN: skipping a malformed or incomplete decision: {str(d)[:80]}", file=sys.stderr)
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


# Used only when the shared tokens file is not found: the values this page reads, as in that file.
FALLBACK_TOKENS = """:root {
  --background: 0 0% 100%; --foreground: 240 6% 10%; --muted: 210 29% 97%; --muted-foreground: 240 4% 44%;
  --border: 240 5% 91%; --brand: 224.3 76.3% 48%; --brand-foreground: 0 0% 100%; --brand-strong: 224.3 76.3% 48%;
  --brand-hover: 225.9 70.7% 40.2%; --ring: 224.3 76.3% 48%;
  --role-danger-fg: 185 28 28; --role-attention-fg: 133 77 14; --role-attention-muted: 247 240 225; --role-attention-border: 231 202 142;
  --role-success-fg: 6 95 70; --role-success-border: 147 224 198; --role-neutral-muted: 238 238 239; --role-neutral-border: 191 191 195;
}
.dark {
  --background: 216 28% 7%; --foreground: 0 0% 98%; --muted: 214 25% 11%; --muted-foreground: 240 5% 65%;
  --border: 240 4% 24%; --brand: 224.3 76.3% 48%; --brand-foreground: 0 0% 100%; --brand-strong: 213.1 93.9% 67.8%;
  --brand-hover: 225.9 70.7% 40.2%; --ring: 213.1 93.9% 67.8%;
  --role-danger-fg: 252 165 165; --role-attention-fg: 232 200 110; --role-attention-muted: 53 47 34; --role-attention-border: 105 90 46;
  --role-success-fg: 110 231 183; --role-success-border: 37 108 84; --role-neutral-muted: 46 46 50; --role-neutral-border: 86 86 91;
}
"""


def tokens_css():
    """The app's design tokens, inlined so the page stays one offline file. The `.dark` block of the
    shared file follows the reader's system setting here."""
    here = os.path.dirname(os.path.abspath(__file__))
    css = ""
    for path in (os.environ.get("BOMLENS_TOKENS_CSS"), os.path.join(here, "bomlens-tokens.css"),
                 os.path.join(here, "..", "shared", "bomlens-tokens.css")):
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            # The text goes into a style element as it is, so a file with '<' could end it early.
            if "<" not in text and "--brand:" in text and ".dark {" in text:
                css = text
                break
    if not css:
        print("[snippet-review] WARN: bomlens-tokens.css not found; the page uses its built-in colours.", file=sys.stderr)
        css = FALLBACK_TOKENS
    before, _, rest = re.sub(r"/\*.*?\*/", "", css, flags=re.S).partition(".dark {")
    dark, _, after = rest.partition("}")      # the block holds only variables, so its first '}' ends it
    light = f"{before.strip()}\n{after.strip()}".strip()
    return f'{light}\n@media (prefers-color-scheme: dark) {{ :root:not([data-theme="light"]) {{ {dark.strip()} }} }}'


PAGE = r"""<!DOCTYPE html>
<html lang="__LANG__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
__TOKENS__
:root { color-scheme: light dark; --bg:hsl(var(--background)); --panel:hsl(var(--muted)); --line:hsl(var(--border)); --text:hsl(var(--foreground)); --dim:hsl(var(--muted-foreground));
  --navy:hsl(var(--brand)); --navy-text:hsl(var(--brand-strong)); --navy-muted:hsl(var(--brand-strong) / .10); --navy-line:hsl(var(--brand-strong) / .45); --focus:hsl(var(--ring));
  --sans:"Inter","Pretendard Variable",-apple-system,BlinkMacSystemFont,"Segoe UI","Apple SD Gothic Neo","Noto Sans KR",sans-serif; --mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
* { box-sizing:border-box; }
[hidden] { display:none !important; }
body { margin:0; height:100vh; display:flex; flex-direction:column; background:var(--bg); color:var(--text); font:14px/1.5 var(--sans); }
button, input, textarea { font:inherit; color:inherit; }
:focus-visible { outline:2px solid var(--focus); outline-offset:1px; }
header { flex:none; display:flex; flex-wrap:wrap; gap:8px 16px; align-items:center; padding:12px 24px; border-bottom:1px solid var(--line); }
h1 { font-size:20px; line-height:1.3; margin:0; font-weight:600; }
#scan { color:var(--dim); overflow-wrap:anywhere; }
#back { color:var(--navy-text); text-decoration:none; font-size:12px; } #back:hover { text-decoration:underline; }
.grow { margin-left:auto; display:flex; flex-wrap:wrap; gap:8px 12px; align-items:center; }
#progress { font-size:12px; color:var(--dim); }
.meter { width:160px; height:8px; border-radius:999px; background:rgb(var(--role-neutral-muted)); overflow:hidden; } .meter span { display:block; height:100%; background:var(--navy); }
.btn { display:inline-flex; align-items:center; gap:6px; min-height:32px; padding:3px 12px; border-radius:6px; border:1px solid var(--line); background:var(--panel); font-weight:500; cursor:pointer; }
.btn:hover { border-color:rgb(var(--role-neutral-border)); }
.btn.primary { background:var(--navy); border-color:var(--navy); color:hsl(var(--brand-foreground)); } .btn.primary:hover { background:hsl(var(--brand-hover)); }
.btn.small { min-height:28px; padding:1px 10px; font-size:12px; }
main { flex:1; min-height:0; display:grid; grid-template-columns:372px minmax(0,1fr); grid-template-rows:minmax(0,1fr); }
.list { display:flex; flex-direction:column; min-height:0; border-right:1px solid var(--line); }
.search { padding:10px 12px 0; } .search input { width:100%; height:32px; padding:3px 10px; border:1px solid var(--line); border-radius:6px; background:var(--bg); }
.tabs { display:flex; flex-wrap:wrap; justify-content:space-between; gap:0 4px; padding:4px 8px 0; border-bottom:1px solid var(--line); }
.tabs button { all:unset; cursor:pointer; display:flex; align-items:center; gap:4px; padding:8px 0 7px; font-size:12px; border-bottom:2px solid transparent; margin-bottom:-1px; }
.tabs button:hover { border-bottom-color:var(--line); } .tabs button[aria-selected="true"] { border-bottom-color:var(--navy-text); font-weight:600; }
.tabs button:focus-visible { outline:2px solid var(--focus); outline-offset:-2px; }
.counter { min-width:18px; padding:0 5px; border-radius:999px; background:rgb(var(--role-neutral-muted)); font-size:12px; line-height:18px; text-align:center; font-weight:500; }
#queue { flex:1; min-height:0; overflow:auto; }
#queue button { all:unset; display:block; width:100%; box-sizing:border-box; padding:9px 12px; border-bottom:1px solid var(--line); cursor:pointer; overflow-wrap:anywhere; }
#queue button:hover { background:var(--panel); } #queue button[aria-current="true"] { background:var(--navy-muted); box-shadow:inset 0 0 0 1px var(--navy-line); }
#queue button:focus-visible { outline:2px solid var(--focus); outline-offset:-2px; }
#queue .n { font-weight:600; } #queue .s { display:block; font-size:12px; color:var(--dim); margin-top:2px; } #queue p { padding:12px; margin:0; color:var(--dim); }
#left { flex:none; padding:8px 12px; border-top:1px solid var(--line); color:var(--dim); font-size:12px; }
.tag { display:inline-block; font-size:12px; font-weight:500; line-height:18px; padding:0 7px; border-radius:999px; border:1px solid var(--line); margin-left:6px; color:var(--dim); white-space:nowrap; }
.tag.done { color:rgb(var(--role-success-fg)); border-color:rgb(var(--role-success-border)); }
.tag.pending, .tag.later { color:rgb(var(--role-attention-fg)); border-color:rgb(var(--role-attention-border)); } .tag.later { background:rgb(var(--role-attention-muted)); }
section#detail { min-width:0; min-height:0; overflow:auto; padding:0 24px 40px; } section#detail h2 { margin:16px 0 4px; font-size:20px; font-weight:600; overflow-wrap:anywhere; }
.meta { display:flex; flex-wrap:wrap; gap:2px 20px; margin:0 0 6px; font-size:12px; } .meta dt { display:inline; color:var(--dim); margin-right:6px; } .meta dd { display:inline; margin:0; overflow-wrap:anywhere; }
.why { margin:6px 0 8px; padding:8px 12px; border:1px solid var(--line); border-radius:6px; background:var(--panel); font-size:13px; }
.decide { position:sticky; top:0; z-index:5; background:var(--bg); border-bottom:1px solid var(--line); margin:0 -24px 12px; padding:10px 24px; max-height:70vh; overflow:auto; }
.actions { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
.who { margin-left:auto; font-size:12px; color:var(--dim); }
.status { margin:8px 0 0; font-size:12px; overflow-wrap:anywhere; } .status .tag { margin:0 8px 0 0; }
code, .mono { font-family:var(--mono); font-size:12px; overflow-wrap:anywhere; }
table { border-collapse:collapse; width:100%; } th, td { text-align:left; padding:5px 8px; border-bottom:1px solid var(--line); font-size:13px; } th { color:var(--dim); font-weight:600; font-size:12px; }
.scroll { max-height:260px; overflow:auto; border:1px solid var(--line); border-radius:6px; margin:0 0 14px; } .scroll th { position:sticky; top:0; background:var(--panel); }
div.pair { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1fr); gap:12px; } .pane { min-width:0; } .cap { color:var(--dim); font-size:12px; margin:4px 0; overflow-wrap:anywhere; } .pad { padding:10px; }
.cmp { margin:0 0 14px; } .trees { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1fr); gap:12px; margin-top:12px; } .trees > div { min-width:0; }
ul.tree, ul.tree ul { list-style:none; margin:0; padding-left:16px; } ul.tree { padding-left:0; max-height:200px; overflow:auto; border:1px solid var(--line); border-radius:6px; padding:6px 8px; }
ul.tree summary { cursor:pointer; color:var(--dim); } ul.tree button.leaf { all:unset; cursor:pointer; padding:1px 6px; border-radius:6px; font:12px var(--mono); color:var(--dim); } ul.tree button.leaf.hit { color:var(--text); font-weight:600; }
ul.tree button.leaf.sel { background:var(--navy-muted); box-shadow:inset 0 0 0 1px var(--navy-line); } ul.tree button.leaf:disabled { cursor:default; } ul.tree button.leaf:focus-visible { outline:2px solid var(--focus); }
.cands tr.sel td { background:var(--navy-muted); font-weight:600; } .cands tr { cursor:pointer; } .cands td { overflow-wrap:anywhere; }
.bar { display:flex; flex-wrap:wrap; gap:8px; align-items:center; justify-content:space-between; margin:6px 0; } .navs { display:flex; flex-wrap:wrap; gap:6px; align-items:center; font-size:12px; }
.code { height:max(300px, 52vh); overflow:auto; border:1px solid var(--line); border-radius:6px; font:12px/20px var(--mono); }
.ln { display:flex; min-height:20px; white-space:pre; } .ln .no { flex:0 0 52px; text-align:right; padding-right:10px; margin-right:8px; color:var(--dim); user-select:none; }
.ln.hit { background:var(--navy-muted); } .ln.hit .no { background:hsl(var(--brand-strong) / .18); color:var(--navy-text); font-weight:600; }
.form { margin:10px 0 0; padding:12px 14px; border:1px solid var(--line); border-radius:6px; } .form label { display:block; margin:6px 0 3px; color:var(--dim); font-size:12px; }
.form input, .form textarea { width:100%; padding:5px 10px; border-radius:6px; border:1px solid var(--line); background:var(--bg); }
.form .err { color:rgb(var(--role-danger-fg)); min-height:1.3em; font-size:12px; margin:4px 0; }
dialog { background:var(--bg); color:var(--text); border:1px solid var(--line); border-radius:12px; padding:16px 20px; width:min(480px, 92vw); max-height:86vh; overflow:auto; }
dialog::backdrop { background:rgba(0,0,0,.45); }
dialog h2 { font-size:16px; margin:0 0 8px; } dialog h3 { font-size:12px; color:var(--dim); margin:12px 0 4px; }
kbd { font:11px var(--mono); border:1px solid var(--line); border-radius:4px; padding:0 5px; background:var(--panel); white-space:nowrap; } dialog td:first-child { width:110px; }
@media (max-width:760px) { body { height:auto; } main { display:block; } .list { border-right:0; border-bottom:1px solid var(--line); max-height:60vh; } div.pair, .trees { grid-template-columns:1fr; } .decide { position:static; max-height:none; } }
</style>
</head>
<body>
<header><h1>__TITLE__</h1><span id="scan"></span><a id="back" hidden></a>
<div class="grow"><span id="progress" role="status" aria-live="polite"></span><span class="meter" aria-hidden="true"><span id="meter"></span></span><button id="export" type="button" class="btn"></button><button id="helpbtn" type="button" class="btn" aria-keyshortcuts="?"></button></div></header>
<main><aside class="list"><div class="search"><input id="search" type="search" autocomplete="off"></div><div class="tabs" id="tabs" role="tablist"></div><div id="queue" role="tabpanel"></div><div id="left"></div></aside><section id="detail" tabindex="-1"></section></main>
<dialog id="help" aria-labelledby="help-title"></dialog>
<script id="data" type="application/json">__DATA__</script>
<script>
(function () {
  var D = JSON.parse(document.getElementById('data').textContent), T = D.t, items = D.items, key = 'bomlens-snippet-review:' + D.id, rkey = 'bomlens-snippet-review:reviewer';
  var decisions = {}, history = [], cur = 0, form = null, tab = 'todo', query = '', me = '';
  try { decisions = JSON.parse(localStorage.getItem(key) || '{}'); } catch (e) { decisions = {}; }
  items.forEach(function (i, n) { if (!decisions[n] && D.preset && D.preset[n]) decisions[n] = D.preset[n]; });
  var kept = true, unsaved = false;   // a page opened without storage warns before it loses decisions
  function save() { unsaved = true; try { localStorage.setItem(key, JSON.stringify(decisions)); } catch (e) { kept = false; } }
  window.addEventListener('beforeunload', function (e) { if (!kept && unsaved) { e.preventDefault(); e.returnValue = ''; } });
  function el(tag, attrs, kids) { var n = document.createElement(tag); for (var k in (attrs || {})) { if (k === 'text') n.textContent = attrs[k]; else n.setAttribute(k, attrs[k]); } (kids || []).forEach(function (c) { n.appendChild(c); }); return n; }
  function fmt(s, o) { return s.replace(/\{(\w+)\}/g, function (_, k) { return o[k]; }); }
  function need(i) { return i.tier === 'decide'; }
  function decided(n) { return !!decisions[n] && decisions[n].decision !== 'later'; }
  function waiting(n) { return need(items[n]) && !decided(n); }
  var TABS = ['todo', 'done', 'auto', 'ref'];
  function tabOf(n) { return decided(n) ? 'done' : (need(items[n]) ? 'todo' : (items[n].tier === 'auto' ? 'auto' : 'ref')); }
  function matches(n) {
    if (!query) return true;
    var i = items[n];
    return [i.name, i.purl].concat(i.files.map(function (f) { return f.path + ' ' + f.component; })).join('\n').toLowerCase().indexOf(query) >= 0;
  }
  function visible() { return items.map(function (_, n) { return n; }).filter(function (n) { return tabOf(n) === tab && matches(n); }); }
  function verText(i) { var v = Object.keys(i.versions); return v.length ? (v.length > 1 ? v[0] + ' +' + (v.length - 1) : v[0]) : ''; }
  function why(i) {
    if (i.kind === 'contest') return T.why_contest + (i.differs ? ' ' + T.why_differs : '');
    if (i.tier === 'reference') return T.why_ref;
    var out = [];
    if (i.reasons.indexOf('partial') >= 0) out.push(T.why_partial);
    if (i.reasons.indexOf('license') >= 0) out.push(T.why_license);
    if (i.reasons.indexOf('versions') >= 0) out.push(fmt(T.why_versions, { v: Object.keys(i.versions).join(', ') }));
    if (i.reasons.indexOf('copyleft') >= 0) out.push(T.why_copyleft);
    return out.length ? out.join(' ') : T.why_ok;
  }
  function show(n) { cur = n; sel = 0; region = 0; form = null; render(); }
  function renderHeader() {
    var all = items.filter(need).length, left = items.filter(function (_, n) { return waiting(n); }).length;
    document.getElementById('progress').textContent = fmt(T.progress, { need: all, todo: left });
    document.getElementById('meter').style.width = (all ? Math.round(100 * (all - left) / all) : 100) + '%';
    var foot = document.getElementById('left'); foot.textContent = left ? fmt(T.left, { n: left }) : ''; foot.hidden = !left;
  }
  function renderList() {
    var bar = document.getElementById('tabs'), held = bar.contains(document.activeElement);
    bar.textContent = '';
    TABS.forEach(function (name) {
      var count = items.filter(function (_, n) { return tabOf(n) === name; }).length;
      var t = el('button', { type: 'button', role: 'tab', id: 'tab-' + name, 'aria-controls': 'queue', 'aria-selected': String(tab === name), tabindex: tab === name ? '0' : '-1' }, [el('span', { text: T['tab_' + name] }), el('span', { 'class': 'counter', text: String(count) })]);
      t.addEventListener('click', function () { pickTab(name); });
      bar.appendChild(t); if (held && tab === name) t.focus();
    });
    var q = document.getElementById('queue'), top = q.scrollTop, now = null, inList = q.contains(document.activeElement);
    q.textContent = ''; q.setAttribute('aria-labelledby', 'tab-' + tab);
    var shown = visible();
    shown.forEach(function (n) {
      var i = items[n], dec = decisions[n];
      var title = el('span', { 'class': 'n', text: i.name + ' ' + verText(i) });
      if (i.kind === 'contest') title.appendChild(el('span', { 'class': 'tag', text: T.contest_tag }));
      if (dec) title.appendChild(el('span', { 'class': 'tag ' + (dec.decision === 'later' ? 'later' : 'done'), text: T['decision_' + dec.decision] || dec.decision }));
      else if (need(i)) title.appendChild(el('span', { 'class': 'tag pending', text: T.need }));
      var b = el('button', { type: 'button', 'data-n': n }, [title, el('span', { 'class': 's', text: i.kind === 'contest' ? i.files.length + ' ' + T.candidates.toLowerCase() : i.files.length + ' ' + T.files.toLowerCase() + ', ' + Math.round(i.best) + '%' })]);
      if (n === cur) { b.setAttribute('aria-current', 'true'); now = b; }
      b.addEventListener('click', function () { show(n); });
      q.appendChild(b);
    });
    if (!shown.length && items.length) q.appendChild(el('p', { text: query ? T.no_hit : (tab === 'todo' ? T.all_done : T.tab_empty) }));
    q.scrollTop = top;
    if (now) {   // keep the current row in view without moving anything but the list
      var r = now.getBoundingClientRect(), box = q.getBoundingClientRect();
      if (r.top < box.top) q.scrollTop -= box.top - r.top; else if (r.bottom > box.bottom) q.scrollTop += r.bottom - box.bottom;
      if (inList) now.focus({ preventScroll: true });   // the rows are rebuilt: keep the keyboard on the chosen one
    }
  }
  function render() { renderHeader(); renderList(); renderDetail(); }
  function pickTab(name) { tab = name; var v = visible(); show(v.length ? v[0] : -1); }
  function meta(dl, k, v) { if (v === '' || v == null) return; dl.appendChild(el('div', {}, [el('dt', { text: k }), el('dd', { text: v })])); }
  var sel = 0, region = 0;
  function regions(spec, total) {
    if (!spec || spec === 'all') return [[1, total]];
    var out = [];
    String(spec).split(',').forEach(function (part) { var m = part.split('-'), a = parseInt(m[0], 10), b = parseInt(m[1] || m[0], 10); if (a > 0 && b >= a) out.push([a, b]); });
    return out.length ? out : [[1, total]];
  }
  function inRegions(n, rs) { for (var k = 0; k < rs.length; k++) if (n >= rs[k][0] && n <= rs[k][1]) return true; return false; }
  function buildTree(paths, mark, picked, onPick) {
    var root = {}; paths.forEach(function (p) { var node = root; p.split('/').forEach(function (seg, k, arr) { node = (node[seg] = node[seg] || (k === arr.length - 1 ? { __f: p } : {})); }); });
    function hasMark(node) { if (node.__f) return !!mark[node.__f]; return Object.keys(node).some(function (k) { return hasMark(node[k]); }); }
    function make(node, name) {
      if (node.__f) {
        var f = node.__f, b = el('button', { type: 'button', 'class': 'leaf' + (mark[f] ? ' hit' : '') + (f === picked ? ' sel' : ''), text: name + (mark[f] ? '  ' + mark[f] : '') });
        if (mark[f]) b.addEventListener('click', function () { onPick(f); }); else b.disabled = true; return el('li', {}, [b]);
      }
      var det = el('details'); if (hasMark(node)) det.setAttribute('open', '');
      det.appendChild(el('summary', { text: name + '/' })); var ul = el('ul');
      Object.keys(node).sort(function (x, y) { var dx = !node[x].__f, dy = !node[y].__f; return dx === dy ? (x < y ? -1 : 1) : (dx ? -1 : 1); }).forEach(function (k) { ul.appendChild(make(node[k], k)); });
      det.appendChild(ul); return el('li', {}, [det]);
    }
    var top = el('ul', { 'class': 'tree' });
    Object.keys(root).sort(function (x, y) { var dx = !root[x].__f, dy = !root[y].__f; return dx === dy ? (x < y ? -1 : 1) : (dx ? -1 : 1); }).forEach(function (k) { top.appendChild(make(root[k], k)); });
    return top;
  }
  function codePane(title, text, rs, id, missing, cut) {
    var wrap = el('div', { 'class': 'pane' }); wrap.appendChild(el('div', { 'class': 'cap', text: title + (cut ? ' (' + T.cut + ')' : '') }));
    var box = el('div', { 'class': 'code', id: id, tabindex: '0', role: 'region', 'aria-label': title });
    if (text == null) { box.appendChild(el('p', { 'class': 'cap pad', text: missing })); wrap.appendChild(box); return wrap; }
    var lines = text.split('\n'), frag = document.createDocumentFragment();
    lines.slice(0, 20000).forEach(function (t, k) {
      var hit = inRegions(k + 1, rs);
      frag.appendChild(el('div', { 'class': 'ln' + (hit ? ' hit' : ''), 'data-n': k + 1 }, [el('span', { 'class': 'no', text: String(k + 1) }), el('span', { 'class': 'tx', text: t === '' ? ' ' : t })]));
    });
    box.appendChild(frag); wrap.appendChild(box); return wrap;
  }
  function scrollTo(id, line) { var b = document.getElementById(id); if (b) b.scrollTop = Math.max(0, (line - 1) * 20 - 60); }
  function compare(i) {
    var box = el('div', { 'class': 'cmp' });
    if (sel >= i.files.length) sel = 0;
    var f = i.files[sel], ours = i.ours || {}, ot = ours.texts || {}, org = i.origin || {}, ottexts = org.texts || {};
    var mine = {}, theirs = {};
    i.files.forEach(function (x) { mine[x.path] = Math.max(parseInt(mine[x.path] || '0', 10), Math.round(x.matched)) + '%'; if (x.origin_file) theirs[x.origin_file] = Math.round(x.matched) + '%'; });
    var trees = el('div', { 'class': 'trees' });
    var left = el('div'), right = el('div');
    left.appendChild(el('div', { 'class': 'cap', text: T.tree_ours }));
    left.appendChild(buildTree(ours.tree || i.files.map(function (x) { return x.path; }), mine, f.path, function (p) { sel = i.files.findIndex(function (x) { return x.path === p; }); region = 0; renderDetail(); }));
    right.appendChild(el('div', { 'class': 'cap', text: T.tree_origin + (f.origin_tree ? ' (' + f.origin_tree + ')' : '') }));
    var otree = (org.trees || {})[f.origin_tree];
    if (otree) {
      var m2 = {}; i.files.forEach(function (x) { if (x.origin_tree === f.origin_tree && x.origin_file) m2[x.origin_file] = Math.round(x.matched) + '%'; });
      right.appendChild(buildTree(otree, m2, f.origin_file, function (p) { var k = i.files.findIndex(function (x) { return x.origin_tree === f.origin_tree && x.origin_file === p; }); if (k >= 0) { sel = k; region = 0; renderDetail(); } }));
    } else right.appendChild(el('p', { 'class': 'cap', text: T.no_original + (f.origin_file ? ' ' + f.origin_file : '') }));
    trees.appendChild(left); trees.appendChild(right);
    var myText = ot[f.path], theirText = ottexts[f.origin_tree + ':' + f.origin_file];
    var total = myText == null ? 1 : myText.split('\n').length, otot = theirText == null ? 1 : theirText.split('\n').length;
    var mr = regions(f.lines, total), orr = regions(f.oss_lines, otot);
    if (region >= mr.length) region = 0;
    var bar = el('div', { 'class': 'bar' });
    bar.appendChild(el('span', { 'class': 'mono', text: f.path + '  ' + Math.round(f.matched) + '%  ' + T.lines + ' ' + f.lines + (f.oss_lines ? ' → ' + f.oss_lines : '') }));
    function nav(label, key, delta) { var b = button(label, key, 'btn small'); b.addEventListener('click', function () { move(i, delta); }); return b; }
    var nb = el('span', { 'class': 'navs' }); nb.appendChild(el('span', { text: T.region + ' ' + (region + 1) + '/' + mr.length + '  ' }));
    nb.appendChild(nav(T.prev_region, 'p', -1)); nb.appendChild(nav(T.next_region, 'n', 1));
    var pf = button(T.prev_file, '[', 'btn small'); pf.addEventListener('click', function () { moveFile(i, -1); });
    var nf = button(T.next_file, ']', 'btn small'); nf.addEventListener('click', function () { moveFile(i, 1); });
    nb.appendChild(pf); nb.appendChild(nf); bar.appendChild(nb); box.appendChild(bar);
    var pair = el('div', { 'class': 'pair' });
    var okey = f.origin_tree + ':' + f.origin_file;
    function has(list, k) { return (list || []).indexOf(k) >= 0; }
    var noMine = has(ours.omitted, f.path) ? T.omitted_ours : (i.ours ? T.unread_ours : T.no_ours);
    var noTheirs = has(org.omitted, okey) ? T.omitted_original : T.no_original;
    pair.appendChild(codePane(T.excerpt + ': ' + f.path, myText == null ? null : myText, mr, 'code-mine', noMine, has(ours.cut, f.path)));
    pair.appendChild(codePane(T.original + (f.origin_file ? ': ' + f.origin_file : ''), theirText == null ? null : theirText, orr, 'code-orig', noTheirs, has(org.cut, okey)));
    box.appendChild(pair); box.appendChild(trees);
    setTimeout(function () { scrollTo('code-mine', mr[region][0]); scrollTo('code-orig', (orr[region] || orr[0])[0]); }, 0);
    box._rs = { mr: mr, orr: orr }; cmpState = box._rs;
    return box;
  }
  var cmpState = null;
  function move(i, delta) { if (!cmpState) return; var n = cmpState.mr.length; region = (region + delta + n) % n; scrollTo('code-mine', cmpState.mr[region][0]); scrollTo('code-orig', (cmpState.orr[region] || cmpState.orr[0])[0]); renderBar(i); }
  function renderBar(i) { renderDetail(); }
  function moveFile(i, delta) { sel = (sel + delta + i.files.length) % i.files.length; region = 0; renderDetail(); }
  function button(label, keys, cls) { var b = el('button', { type: 'button', 'class': cls || 'btn', text: label }); if (keys) { b.setAttribute('aria-keyshortcuts', keys); b.title = label + ' (' + keys + ')'; } return b; }
  function candidateTable(i) {
    var tb = el('table', { 'class': 'cands' }), hd = el('tr');
    ['#', T.source, T.versions, T.licenses, '%', T.lines].forEach(function (h) { hd.appendChild(el('th', { text: h })); }); tb.appendChild(hd);
    i.files.forEach(function (c, n) {
      var r = el('tr', n === sel ? { 'class': 'sel', 'aria-current': 'true' } : {});
      [String(n + 1), c.purl || c.component, (c.candidates || []).join(', ') || c.version, (c.licenses.join(', ') || T.unknown) + ' [' + c.class + ']', Math.round(c.matched) + '%', c.lines + (c.oss_lines ? ' → ' + c.oss_lines : '')].forEach(function (x) { r.appendChild(el('td', { text: x })); });
      r.addEventListener('click', function () { sel = n; region = 0; renderDetail(); }); tb.appendChild(r);
    });
    return el('div', { 'class': 'scroll' }, [tb]);
  }
  function fileTable(i) {
    var tb = el('table'), hd = el('tr'); [T.files + ' (' + i.files.length + ')', '%', T.lines].forEach(function (h) { hd.appendChild(el('th', { text: h })); }); tb.appendChild(hd);
    i.files.forEach(function (f) { var r = el('tr'); [f.path, Math.round(f.matched) + '%', f.lines].forEach(function (c, k) { r.appendChild(el('td', { 'class': k === 0 ? 'mono' : '', text: String(c) })); }); tb.appendChild(r); });
    return el('div', { 'class': 'scroll' }, [tb]);
  }
  function chooseOrigin(n) { if (n >= items[cur].files.length) return; sel = n; form = 'origin'; renderDetail(); }
  function decisionBar(i) {
    var bar = el('div', { 'class': 'decide' }), act = el('div', { 'class': 'actions' });
    function add(label, keys, cls, fn) { var b = button(label, keys, cls); b.addEventListener('click', fn); act.appendChild(b); }
    if (i.kind === 'contest') {
      i.files.slice(0, 9).forEach(function (c, n) { add(T.origin_is + ' ' + c.component + ' ' + c.version, String(n + 1), n === sel ? 'btn primary' : 'btn', function () { chooseOrigin(n); }); });
      [['ours', 'o'], ['coincidence', 'x'], ['later', 'l']].forEach(function (a) { add(T[a[0]], a[1], 'btn', function () { act_(a[0]); }); });
    } else {
      [['add', '1'], ['ours', '2'], ['coincidence', '3'], ['later', '4'], ['declared', '5'], ['version', '6']].forEach(function (a) { add(T[a[0]], a[1], a[0] === 'add' ? 'btn primary' : 'btn', function () { act_(a[0]); }); });
    }
    add(T.undo, 'u', 'btn', undo);
    if (me) act.appendChild(el('span', { 'class': 'who', text: T.reviewer + ': ' + me }));
    bar.appendChild(act);
    var dec = decisions[cur];
    if (dec) {
      var parts = [dec.reason, dec.choice, dec.version, dec.declared_as, dec.reviewer ? T.reviewer + ': ' + dec.reviewer : ''].filter(Boolean);
      bar.appendChild(el('p', { 'class': 'status' }, [el('span', { 'class': 'tag ' + (dec.decision === 'later' ? 'later' : 'done'), text: T['decision_' + dec.decision] || dec.decision }), document.createTextNode(parts.join(' · '))]));
    }
    if (form) bar.appendChild(renderForm());
    return bar;
  }
  var lastShown = null, fileTables = {};   // the file list never changes, and can run to thousands of rows
  function renderDetail() {
    var d = document.getElementById('detail'), table = fileTables[cur], scrolled = table && table.isConnected ? table.scrollTop : 0;
    d.textContent = ''; cmpState = null;
    if (!items.length) { d.appendChild(el('p', { text: T.empty })); return; }
    if (cur < 0) { d.appendChild(el('p', { 'class': 'cap', text: tab === 'todo' ? T.all_done : T.tab_empty })); return; }
    var i = items[cur];
    d.appendChild(el('h2', { text: i.name }));
    if (i.kind !== 'contest') {
      var dl = el('dl', { 'class': 'meta' });
      meta(dl, T.source, i.purl || i.name); meta(dl, T.versions, Object.keys(i.versions).map(function (v) { return v + ' (' + i.versions[v] + ')'; }).join(', '));
      meta(dl, T.licenses, i.licenses.length ? i.licenses.join(', ') : T.unknown); meta(dl, T.best, Math.round(i.best) + '%');
      if (i.urls.length) meta(dl, 'URL', i.urls.join('  '));
      d.appendChild(dl);
    }
    d.appendChild(el('div', { 'class': 'why', text: why(i) }));
    d.appendChild(decisionBar(i));
    if (i.kind === 'contest') d.appendChild(candidateTable(i));
    d.appendChild(compare(i));
    if (i.kind !== 'contest') { table = fileTables[cur] || (fileTables[cur] = fileTable(i)); d.appendChild(table); table.scrollTop = scrolled; }
    if (lastShown !== cur) { d.scrollTop = 0; lastShown = cur; }
  }
  function renderForm() {
    var f = el('div', { 'class': 'form', role: 'group', 'aria-label': T[form] });
    var brief = form === 'add' || form === 'later';   // these two only ask who is deciding
    if (form === 'declared') { f.appendChild(el('label', { 'for': 'f-name', text: T.declared_as })); f.appendChild(el('input', { id: 'f-name', type: 'text', autocomplete: 'off' })); }
    if (form === 'version') { f.appendChild(el('label', { 'for': 'f-ver', text: T.newver })); f.appendChild(el('input', { id: 'f-ver', type: 'text', autocomplete: 'off' })); }
    if (!brief) { f.appendChild(el('label', { 'for': 'f-reason', text: form === 'ours' ? T.source_ref : (form === 'origin' ? T.origin_reason : T.reason) })); f.appendChild(el('textarea', { id: 'f-reason', rows: '2' })); }
    f.appendChild(el('label', { 'for': 'f-who', text: brief ? T.need_reviewer : T.reviewer })); var who = el('input', { id: 'f-who', type: 'text', autocomplete: 'name' });
    who.value = me;
    if (brief) who.addEventListener('keydown', function (e) { if (e.key === 'Enter' && !e.ctrlKey && !e.metaKey && !e.isComposing) { e.preventDefault(); commit(); } });
    f.appendChild(who); f.appendChild(el('div', { 'class': 'err', id: 'f-err', 'aria-live': 'assertive' }));
    var ok = button(T.save, 'Control+Enter', 'btn'); ok.addEventListener('click', commit);
    var no = button(T.cancel, 'Escape', 'btn'); no.addEventListener('click', function () { form = null; renderDetail(); });
    f.appendChild(ok); f.appendChild(document.createTextNode(' ')); f.appendChild(no);
    setTimeout(function () { var x = document.getElementById(form === 'declared' ? 'f-name' : (form === 'version' ? 'f-ver' : (brief ? 'f-who' : 'f-reason'))); if (x) x.focus(); }, 0);
    return f;
  }
  function record(n, dec) { history.push({ n: n, prev: decisions[n] || null }); decisions[n] = dec; save(); }
  // The next item still waiting; one marked later comes round only when nothing else is left.
  function next() {
    var marked = -1;
    for (var k = 1; k <= items.length; k++) {
      var m = (cur + k) % items.length;
      if (!waiting(m) || !matches(m)) continue;
      if (!decisions[m]) { cur = m; tab = 'todo'; sel = 0; region = 0; return; }
      if (marked < 0 && m !== cur) marked = m;
    }
    if (marked >= 0) { cur = marked; tab = 'todo'; sel = 0; region = 0; }
  }
  function pinned(i) { return i.files.map(function (f) { return { key: f.rkey, alt: f.akey }; }); }
  function make(i, kind, reason, extra) {
    var d = { decision: kind, reason: reason, reviewer: me, files: pinned(i) };
    d[i.kind === 'contest' ? 'contest' : 'component'] = i.key;
    for (var k in (extra || {})) if (extra[k]) d[k] = extra[k];
    return d;
  }
  function finish(dec) { record(cur, dec); form = null; next(); render(); }
  function commit() {
    var i = items[cur], r = document.getElementById('f-reason'), reason = r ? r.value.trim() : '', w = document.getElementById('f-who').value.trim(), err = document.getElementById('f-err');
    var nm = form === 'declared' ? document.getElementById('f-name').value.trim() : '', ver = form === 'version' ? document.getElementById('f-ver').value.trim() : '';
    if ((form === 'ours' || form === 'origin' || (form === 'coincidence' && i.files.length >= 5 && i.kind !== 'contest')) && !reason) { err.textContent = T.need_reason; return; }
    if (form === 'declared' && !nm) { err.textContent = T.need_name; return; }
    if (form === 'version' && !ver) { err.textContent = T.need_version; return; }
    if (!w) { err.textContent = T.need_name; document.getElementById('f-who').focus(); return; }
    me = w; try { localStorage.setItem(rkey, w); } catch (e) {}
    if (form === 'origin') {
      var win = i.files[sel], classes = { unknown: 0, permissive: 1, weak: 2, strong: 3 };
      var d2 = make(i, form, reason);
      d2.choice = win.purl || win.name_key; d2.version = win.version; d2.component = d2.choice;
      d2.others = i.files.filter(function (c, n) { return n !== sel; }).map(function (c) { return { purl: c.purl || c.name_key, version: c.version, license: c.licenses.join(', ') }; });
      if (i.files.some(function (c) { return classes[c['class']] > classes[win['class']]; })) d2.needs_sample = true;
      finish(d2);
    } else finish(make(i, form, form === 'add' ? T.add_reason : reason, { declared_as: nm, version: ver }));
  }
  function act_(a) {
    if (!items.length || cur < 0) return;
    var i = items[cur], oneStep = a === 'add' || a === 'later' || (a === 'coincidence' && i.kind === 'contest');
    if (a === 'later' && decided(cur)) { form = null; next(); render(); return; }   // a decision is not replaced by a mark
    if (oneStep && me) finish(make(i, a, a === 'add' ? T.add_reason : ''));
    else { form = a; renderDetail(); }
  }
  function undo() {
    var h = history.pop(); if (!h) return;
    if (h.prev) decisions[h.n] = h.prev; else delete decisions[h.n];
    save(); cur = h.n; tab = tabOf(cur); form = null; sel = 0; region = 0;
    if (!matches(cur)) { query = ''; document.getElementById('search').value = ''; }
    render();
  }
  function exportFile() {
    var out = Object.keys(decisions).map(function (n) { return decisions[n]; });
    var blob = new Blob([JSON.stringify(out, null, 2) + '\n'], { type: 'application/json' });
    var a = el('a', { href: URL.createObjectURL(blob), download: 'snippet-decisions.json' }); document.body.appendChild(a); a.click(); a.remove(); unsaved = false;
  }
  var help = document.getElementById('help');
  function buildHelp() {
    help.textContent = '';
    help.appendChild(el('h2', { id: 'help-title', text: T.help }));
    [['keys_group', [['1', T.add], ['2', T.ours], ['3', T.coincidence], ['4', T.later], ['5', T.declared], ['6', T.version]]],
     ['keys_contest', [['1-9', T.key_pick], ['o', T.ours], ['x', T.coincidence], ['l', T.later]]],
     ['keys_all', [['j k ↓ ↑', T.key_move], ['n p', T.key_region], ['[ ]', T.key_file], ['u', T.key_undo], ['Ctrl+Enter', T.key_save], ['Esc', T.key_cancel], ['?', T.key_help]]]].forEach(function (group) {
      var tb = el('table');
      group[1].forEach(function (row) { tb.appendChild(el('tr', {}, [el('td', {}, [el('kbd', { text: row[0] })]), el('td', { text: row[1] })])); });
      help.appendChild(el('h3', { text: T[group[0]] })); help.appendChild(tb);
    });
    var shut = button(T.close, 'Escape', 'btn'); shut.addEventListener('click', function () { help.close(); });
    help.appendChild(el('p', {}, [shut]));
  }
  function openHelp() { if (!help.open) help.showModal(); }
  buildHelp();
  document.getElementById('export').textContent = T.export; document.getElementById('export').addEventListener('click', exportFile);
  document.getElementById('helpbtn').textContent = T.help; document.getElementById('helpbtn').addEventListener('click', openHelp);
  document.getElementById('tabs').setAttribute('aria-label', T.tabs);
  document.getElementById('tabs').addEventListener('keydown', function (e) {
    var step = e.key === 'ArrowRight' ? 1 : (e.key === 'ArrowLeft' ? -1 : 0);
    if (!step) return;
    e.preventDefault();
    var name = TABS[(TABS.indexOf(tab) + step + TABS.length) % TABS.length];
    pickTab(name); document.getElementById('tab-' + name).focus();
  });
  var search = document.getElementById('search'); search.placeholder = T.search; search.setAttribute('aria-label', T.search);
  search.addEventListener('input', function () { query = search.value.trim().toLowerCase(); renderList(); });
  document.getElementById('scan').textContent = D.name || ''; if (D.name) document.title = T.title + ' - ' + D.name;
  // The link back exists only when the web UI serves the page; a file opened from disk has nowhere to go.
  if (/^https?:$/.test(location.protocol) && location.pathname === '/file') {
    var back = document.getElementById('back'), scan = new URLSearchParams(location.search).get('id');
    back.href = scan ? '/#/scan/' + encodeURIComponent(scan) : '/'; back.textContent = T.back; back.hidden = false;
  }
  try { me = (localStorage.getItem(rkey) || '').trim(); } catch (e) {}
  document.addEventListener('keydown', function (e) {
    var tag = (e.target.tagName || '').toLowerCase();
    if (help.open) return;
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && form) { commit(); return; }
    if (e.key === 'Escape' && form) { form = null; renderDetail(); return; }
    if (tag === 'input' || tag === 'textarea' || e.ctrlKey || e.metaKey || e.altKey) return;
    var k = e.key;
    // Up and down scroll a code pane or a tree that has the focus; on a tab they do nothing to the list.
    if ((k === 'ArrowUp' || k === 'ArrowDown') && e.target.closest && e.target.closest('.code, #tabs, ul.tree')) return;
    if (k === '?') { openHelp(); e.preventDefault(); return; }
    if (!items.length) return;
    if (k === 'j' || k === 'ArrowDown' || k === 'k' || k === 'ArrowUp') {
      var v = visible(), step = k === 'j' || k === 'ArrowDown' ? 1 : -1, at = v.indexOf(cur);
      if (v.length) show(v[at < 0 ? (step > 0 ? 0 : v.length - 1) : (at + step + v.length) % v.length]);
      e.preventDefault(); return;
    }
    if (k === 'u') { undo(); return; }
    if (cur < 0) return;
    var contest = items[cur].kind === 'contest';
    if (k === 'n') { move(items[cur], 1); } else if (k === 'p') { move(items[cur], -1); } else if (k === ']') { moveFile(items[cur], 1); } else if (k === '[') { moveFile(items[cur], -1); }
    else if (contest && /^[1-9]$/.test(k)) { chooseOrigin(parseInt(k, 10) - 1); e.preventDefault(); }
    else if (contest && k === 'o') { act_('ours'); e.preventDefault(); } else if (contest && k === 'x') { act_('coincidence'); e.preventDefault(); } else if (contest && k === 'l') { act_('later'); e.preventDefault(); }
    else if (k === '1') { act_('add'); e.preventDefault(); } else if (k === '2') { act_('ours'); e.preventDefault(); } else if (k === '3') { act_('coincidence'); e.preventDefault(); }
    else if (k === '4') { act_('later'); e.preventDefault(); } else if (k === '5') { act_('declared'); e.preventDefault(); } else if (k === '6') { act_('version'); e.preventDefault(); }
  });
  var first = items.map(function (_, n) { return n; }).filter(function (n) { return waiting(n) && !decisions[n]; });
  if (items.length) { cur = first.length ? first[0] : 0; tab = tabOf(cur); }
  render();
})();
</script>
</body>
</html>
"""


def read_raw(path):
    try:
        raw = json.load(open(path, encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        print(f"[snippet-review] cannot read {path}: {exc}", file=sys.stderr)
        return None
    return raw if isinstance(raw, dict) else None


def cmd_page(args):
    raw = read_raw(args.raw)
    if raw is None:
        return 1
    items = groups_of(raw, args.root, args.origin, Budget(MAX_PAGE_TEXT))
    done = load_decisions(args.decisions)
    t = STRINGS[args.lang]
    # Every '<' is escaped: neither '</script' nor '<!--' in quoted source can change how the script element ends.
    ident = hashlib.sha256("|".join(sorted(i["key"] + ":" + ",".join(sorted(f["rkey"] for f in i["files"])) for i in items)).encode()).hexdigest()[:16]
    base = os.path.basename(args.raw)
    name = base[:-len("_vendored_raw.json")] if base.endswith("_vendored_raw.json") else ""
    data = json.dumps({"t": t, "id": ident, "name": name, "items": items, "preset": [last_entry(i, done) for i in items]}, ensure_ascii=False).replace("<", "\\u003c")
    page = PAGE.replace("__LANG__", args.lang).replace("__TITLE__", t["title"]).replace("__TOKENS__", tokens_css())
    sys.stdout.write(page.replace("__DATA__", data))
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
            return 3
    except (OSError, ValueError, RecursionError):
        return 3
    done = load_decisions(args.decisions)    # with the `later` marks: one that comes last undoes a decision
    reviewed, summary = apply_to_bom(bom, raw, done)
    if reviewed is None:
        if summary.pop("later"):
            print("[snippet-review] only 'later' marks apply to this scan: those items are still waiting for a decision, "
                  "so there is nothing to apply", file=sys.stderr)
        print(json.dumps(summary), file=sys.stderr)
        return 2
    print(json.dumps(reviewed, ensure_ascii=False, indent=2))
    print(json.dumps(summary), file=sys.stderr)
    return 0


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
    reviewed, dropped, pending = review_components([c for c in comps if from_match(c)], items, done)
    added = []
    for c in reviewed:
        if str(c.get("name", "")).lower() in declared:
            continue        # the package manager already lists it
        c.setdefault("bom-ref", c.get("purl") or f"vendored:{c.get('name')}")
        added.append(c)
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
    cpe = str(comp.get("cpe") or "")
    parts = re.split(r"(?<!\\):", cpe)
    if len(parts) > 5 and parts[:2] == ["cpe", "2.3"]:
        parts[5] = re.sub(r"([^A-Za-z0-9._-])", r"\\\1", version)
        comp["cpe"] = ":".join(parts)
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
            print(f"[snippet-review] {comp.get('name')}: left out ({d['decision']}): {d.get('reason') or d.get('declared_as', '')}", file=sys.stderr)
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


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):   # the page declares utf-8 whatever the console's code page is
        stream.reconfigure(encoding='utf-8', errors='replace')
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("page"); p.add_argument("raw"); p.add_argument("--lang", choices=sorted(STRINGS), default="en")
    p.add_argument("--root"); p.add_argument("--origin"); p.add_argument("--decisions"); p.set_defaults(fn=cmd_page)
    q = sub.add_parser("queue"); q.add_argument("raw"); q.add_argument("--decisions"); q.set_defaults(fn=cmd_queue)
    n = sub.add_parser("counts"); n.add_argument("raw"); n.add_argument("--decisions"); n.set_defaults(fn=cmd_counts)
    a = sub.add_parser("apply"); a.add_argument("components"); a.add_argument("raw"); a.add_argument("decisions"); a.add_argument("--root"); a.set_defaults(fn=cmd_apply)
    s = sub.add_parser("stamp"); s.add_argument("raw"); s.add_argument("--root", required=True); s.set_defaults(fn=cmd_stamp)
    b = sub.add_parser("apply-bom"); b.add_argument("bom"); b.add_argument("raw"); b.add_argument("decisions"); b.set_defaults(fn=cmd_apply_bom)
    for name, fn in (("index", cmd_index), ("texts", cmd_texts)):
        r = sub.add_parser(name); r.add_argument("raw"); r.add_argument("--root"); r.add_argument("--origin"); r.set_defaults(fn=fn)
        if name == "index":
            r.add_argument("--texts-out")
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
