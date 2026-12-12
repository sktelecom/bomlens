#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Writes the golden file that holds the offline review page (lib/matchLocal.ts) to snippet-review.py.

Usage: gen-match-golden.py [--out <file>]    (default docker/web/frontend/tests/fixtures/match-golden.json)

The page decides the state of each item, the counts, what a saved decision is completed with and what an
import adds in TypeScript, following docker/lib/snippet-review.py and docker/web/server.py. This script runs
the Python side on a fixed queue and a set of decision lists and records the answers; the vitest file
src/lib/matchLocal.golden.test.ts runs the TypeScript side on the same input and must give the same answers.
tests/test-snippet-review.sh fails when the committed file is not what this script writes, so a change on
either side has to be carried to the other. Regenerate with: python3 tests/gen-match-golden.py
"""
import argparse
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("sr", os.path.join(HERE, "..", "docker", "lib", "snippet-review.py"))
sr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sr)


def match(purl, name, ver, lic, lines, fid="snippet", fh="h", oss="1-30", pct="80%"):
    return {"id": fid, "matched": pct, "lines": lines, "oss_lines": oss, "purl": [purl], "component": name, "version": ver,
            "licenses": [{"name": lic}] if lic else [], "file_hash": fh}


RAW = {
    "src/a1.c": [match("pkg:x/alpha", "alpha", "1.0", "", "1-30", "file", "a1", "all", "100%")],
    "src/a2.c": [match("pkg:x/alpha", "alpha", "1.0", "", "1-30", "file", "a2", "all", "100%")],
    "src/b.c": [match("pkg:x/beta", "beta", "2.0", "MIT", "1-60", "snippet", "b1")],
    "src/c.c": [match("pkg:x/gamma", "gamma", "1", "MIT", "1-40", "file", "c1", "all", "100%")],
    "src/m.c": [match("pkg:x/weak", "weak", "1", "LGPL-2.1-only", "1-40", "snippet", "m1"),
                match("pkg:x/free", "free", "3", "MIT", "1-40", "snippet", "m1")],
    "src/n.c": [match("pkg:x/dup", "dup-one", "1", "MIT", "1-40", "snippet", "n1")],
    "src/o.c": [match("pkg:x/dup", "dup-two", "1", "MIT", "1-40", "snippet", "o1")],
}


def view_id(item):
    """The id the web server gives an item (match_item_view in docker/web/server.py)."""
    ident = item["key"]
    if item.get("shared"):
        own = item.get("name_key") or item.get("name") or next((f["rkey"] for f in item["files"] if f.get("rkey")), "")
        ident = "%s|%s" % (ident, own)
    return ident


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "..", "docker", "web", "frontend", "tests", "fixtures", "match-golden.json"))
    args = ap.parse_args()
    index, _ = sr.review_data(RAW)
    items = index["items"]
    by = {view_id(i): i for i in items}
    alpha, beta, gamma = by["pkg:x/alpha"], by["pkg:x/beta"], by["pkg:x/gamma"]
    contest = next(i for i in items if i["kind"] == "contest")
    dups = [i for i in items if i.get("shared")]
    full = sr.complete_decision

    def pins(item, n=None):
        return [{"key": f["rkey"], "alt": f["akey"]} for f in item["files"]][:n]

    stale = {"component": "pkg:x/alpha", "decision": "coincidence", "reviewer": "a", "files": [{"key": "gone", "alt": ""}]}
    choice = "pkg:x/free"
    scenarios = {
        "none": [],
        "add whole group": [full({"component": "pkg:x/alpha", "decision": "add", "reason": "r", "reviewer": "a"}, alpha)],
        "unpinned decision": [{"component": "pkg:x/beta", "decision": "coincidence"}],
        "pinned to fewer files": [dict(stale, files=pins(alpha, 1))],
        "pinned to files that are gone": [stale],
        "later after a decision": [full({"component": "pkg:x/alpha", "decision": "ours", "reason": "r"}, alpha),
                                   {"component": "pkg:x/alpha", "decision": "later"}],
        "later alone": [{"component": "pkg:x/beta", "decision": "later"}],
        "decision after a stale one": [stale, full({"component": "pkg:x/alpha", "decision": "version", "version": "9"}, alpha)],
        "contest origin": [full({"contest": contest["key"], "decision": "origin", "choice": choice, "reason": "header"}, contest)],
        "contest origin that forgot a candidate": [{"contest": contest["key"], "decision": "origin", "choice": choice, "reason": "x",
                                                    "component": choice, "others": []}],
        "contest origin of a source that is gone": [{"contest": contest["key"], "decision": "origin", "choice": "pkg:x/none", "reason": "x"}],
        "contest later": [{"contest": contest["key"], "decision": "later"}],
        "contest coincidence": [{"contest": contest["key"], "decision": "coincidence"}],
        "shared keys, one pinned": [full({"component": "pkg:x/dup", "decision": "coincidence"}, dups[0])] if dups else [],
        "several items": [full({"component": "pkg:x/alpha", "decision": "add", "reason": "r"}, alpha),
                          full({"component": "pkg:x/gamma", "decision": "coincidence"}, gamma),
                          {"component": "pkg:x/beta", "decision": "later"}],
    }
    out_scenarios = []
    for name, decisions in scenarios.items():
        views = {}
        for i in items:
            state, decision, previous = sr.item_state(i, decisions)
            views[view_id(i)] = {"state": state, "decision": decision, "previous": previous}
        tabs = {k: 0 for k in ("decide", "recheck", "decided", "auto", "reference")}
        for v in views.values():
            tabs[v["state"]] += 1
        out_scenarios.append({"name": name, "decisions": decisions, "views": views, "tabs": tabs, "counts": sr.tally(items, decisions)})

    d = lambda **k: k
    merges = [
        ([], [d(component="pkg:x/beta", decision="later")]),
        ([d(component="pkg:x/beta", decision="later", at="t1")], [d(component="pkg:x/beta", decision="later", at="t2")]),
        ([d(component="pkg:x/beta", decision="later")], [d(component="pkg:x/beta", decision="coincidence")]),
        ([d(component="pkg:x/alpha", decision="coincidence", files=pins(alpha))], [d(component="pkg:x/alpha", decision="coincidence")]),
        ([d(component="pkg:x/alpha", decision="coincidence", files=pins(alpha, 1))],
         [d(component="pkg:x/alpha", decision="coincidence", files=pins(alpha, 2)[1:])]),
        ([d(contest="contest:1", decision="later")], [d(contest="contest:1", decision="coincidence"), d(contest="contest:1", decision="coincidence")]),
    ]
    out_merges = []
    for entries, fresh in merges:
        merged = json.loads(json.dumps(entries))
        added = _merge(merged, fresh)
        out_merges.append({"entries": entries, "fresh": fresh, "merged": merged, "added": added})

    long_ok, long_bad = "\U0001d4b3" * 2000, "\U0001d4b3" * 2001   # 2 UTF-16 units each: counted as code points here
    cases = [
        d(decision="add", component="pkg:x/a", reason="r"), d(decision="add", component="pkg:x/a"),
        d(decision="coincidence", component="pkg:x/a", junk=1, needs_sample=True), d(decision="coincidence", component="pkg:x/a", needs_sample="yes"),
        d(decision="ours", component="pkg:x/a", reason=long_ok), d(decision="ours", component="pkg:x/a", reason=long_bad),
        d(decision="version", component="pkg:x/a", version=" "), d(decision="declared", component="pkg:x/a", declared_as="b"),
        d(decision="origin", contest="c", choice="p", reason="r"), d(decision="origin", contest="c", choice="p"),
        d(decision="origin", contest="c", choice=["p"], reason="r"), d(decision="ours", contest="c"), d(decision="ours", contest="c", reason="r"),
        d(decision="later", contest="c"), d(decision="later"), d(decision="nope", component="x"), d(decision="add", component=5, reason="r"),
        d(decision="coincidence", component="x", files=[{"key": "k", "alt": "", "x": "y"}], others=[{"purl": "p", "x": "y"}]),
        d(decision="coincidence", component="x", files=5), d(decision="coincidence", component="x", files=[{"key": 1}]),
        d(decision="coincidence", component="x", at="x" * 41), 5, None,
        d(decision="coincidence", component="x", carried_from="proj_1.0"), d(decision="coincidence", component="x", carried_from=5),
        d(decision="coincidence", component="x", carried_from="x" * 201),
    ]
    cleaned = [{"input": c, "clean": sr.clean_decision(c), "valid": sr.valid(c), "malformed": sr.malformed(c)} for c in cases]

    completes = [
        {"item": view_id(alpha), "input": d(component="pkg:x/alpha", decision="add", reason="r")},
        {"item": view_id(alpha), "input": d(component="pkg:x/alpha", decision="add", reason="r", files=[{"key": "k", "alt": "a"}])},
        {"item": view_id(contest), "input": d(contest=contest["key"], decision="origin", choice="pkg:x/free", reason="r")},
        {"item": view_id(contest), "input": d(contest=contest["key"], decision="origin", choice="pkg:x/weak", reason="r", needs_sample=True)},
        {"item": view_id(contest), "input": d(contest=contest["key"], decision="origin", choice="pkg:x/none", reason="r")},
    ]
    for c in completes:
        c["output"] = sr.complete_decision(c["input"], by[c["item"]])
    item_of = [{"decision": s["decisions"][-1], "item": (lambda i: view_id(i) if i else None)(sr.item_of(s["decisions"][-1], items))}
               for s in out_scenarios if s["decisions"]]

    golden = {"items": items, "ids": [view_id(i) for i in items], "scenarios": out_scenarios, "merges": out_merges, "clean": cleaned,
              "complete": completes, "itemOf": item_of}
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(golden, fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write("\n")
    return 0


def _merge(entries, fresh):
    """merge_match_decisions of docker/web/server.py (it cannot be imported without starting the server module)."""
    def body(x):
        return {k: v for k, v in x.items() if k != "at"}

    def target(a, b):
        if (a.get("contest") or a.get("component")) != (b.get("contest") or b.get("component")):
            return False
        pins = [sorted((p.get("key", ""), p.get("alt", "")) for p in x.get("files") or []) for x in (a, b)]
        return not all(pins) or pins[0] == pins[1]

    added = 0
    for x in fresh:
        last = next((e for e in reversed(entries) if target(e, x)), None)
        if last is None or body(last) != body(x):
            entries.append(x)
            added += 1
    return added


if __name__ == "__main__":
    sys.exit(main())
