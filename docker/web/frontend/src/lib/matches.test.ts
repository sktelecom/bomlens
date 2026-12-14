// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import type { MatchFile, MatchItem } from "./api";
import {
  asTab,
  BULK_MAX,
  bulkPlan,
  canSelectIn,
  carryNoteWorth,
  carryWorthOffering,
  endsWithEntries,
  isCopyleft,
  itemKey,
  rangeBetween,
  buildEntry,
  compareRows,
  regionSpans,
  decidedProgress,
  decisionKinds,
  defaultTab,
  entryName,
  isOneStep,
  LIST_PAGE,
  listLength,
  matchedAmount,
  missingFields,
  namesItem,
  nextKey,
  pathTree,
  regionsOf,
  repeatEntry,
  sameItem,
  requiredFields,
  safeUrl,
  saveReviewer,
  shortcutKey,
  specLines,
  textLines,
  versionSummary,
  visibleItems,
  weakerChoice,
} from "./matches";

const file = (over: Partial<MatchFile> = {}): MatchFile =>
  ({ path: "src/a.c", lines: "all", oss_lines: "all", purl: "pkg:github/o/a", name_key: "a", class: "permissive", ...over }) as MatchFile;

const item = (over: Partial<MatchItem> = {}): MatchItem =>
  ({
    kind: "group",
    key: "a",
    id: over.key ?? "a",
    name: "a",
    versions: { "1.0": 1 },
    reasons: [],
    files: [file()],
    state: "decide",
    decision: null,
    previous: null,
    ...over,
  }) as MatchItem;

const contest = item({
  kind: "contest",
  key: "h1",
  name: "src/net/sum.c",
  files: [
    file({ purl: "pkg:github/o/strong", class: "strong", lines: "1-10" }),
    file({ purl: "", name_key: "soft", class: "permissive", lines: "1-8" }),
  ],
  classes: ["strong", "permissive"],
  differs: true,
});

describe("tabs", () => {
  it("reads only a known tab", () => {
    expect(asTab("recheck")).toBe("recheck");
    expect(asTab("nope")).toBeNull();
    expect(asTab(undefined)).toBeNull();
  });

  it("opens on the work that is left", () => {
    expect(defaultTab([item({ state: "auto" }), item({ state: "recheck" })])).toBe("recheck");
    expect(defaultTab([item({ state: "recheck" }), item()])).toBe("decide");
    expect(defaultTab([item({ state: "auto" })])).toBe("decide");
  });
});

describe("list", () => {
  const items = [
    item({ key: "small", name: "small", files: [file({ lines: "1-12" })] }),
    item({ key: "big", name: "big", reasons: ["partial"], files: [file({ lines: "1-50,60-69", path: "lib/x.c" })] }),
    item({ key: "whole", name: "whole" }),
    item({ key: "done", name: "done", state: "decided" }),
    contest,
  ];
  const none = { query: "", reasons: new Set<string>() };
  const keys = (list: MatchItem[]) => list.map((i) => i.key);

  it("keeps one tab, contests first, then by matched lines", () => {
    expect(keys(visibleItems(items, "decide", none, "lines"))).toEqual(["h1", "whole", "big", "small"]);
    expect(keys(visibleItems(items, "decided", none, "lines"))).toEqual(["done"]);
  });

  it("sorts by name or files", () => {
    expect(keys(visibleItems(items, "decide", none, "name"))).toEqual(["big", "small", "h1", "whole"]);
    expect(keys(visibleItems(items, "decide", none, "files"))[0]).toBe("h1");
  });

  it("searches names and paths and filters by reason", () => {
    expect(keys(visibleItems(items, "decide", { ...none, query: "LIB/" }, "lines"))).toEqual(["big"]);
    expect(keys(visibleItems(items, "decide", { query: "", reasons: new Set(["partial"]) }, "lines"))).toEqual(["big"]);
    expect(visibleItems(items, "decide", { ...none, query: "zzz" }, "lines")).toEqual([]);
  });

  it("counts matched lines, the largest candidate for a contest", () => {
    expect(specLines("10-60,100-190")).toBe(142);
    expect(specLines("all")).toBeNull();
    expect(matchedAmount(contest)).toEqual({ whole: 0, lines: 10 });
    expect(matchedAmount(item({ files: [file(), file({ lines: "1-3" })] }))).toEqual({ whole: 1, lines: 3 });
  });

  it("summarises versions with the newest first", () => {
    expect(versionSummary({ "1.2.9": 1, "1.2.13": 2 })).toEqual({ first: "1.2.13", more: 1 });
  });

  it("moves on to the next item, those marked later last", () => {
    const later = item({ key: "b", decision: { decision: "later" } });
    const list = [item({ key: "a" }), later, item({ key: "c" })];
    expect(nextKey(list, list[0])).toBe("c");
    expect(nextKey(list, list[2])).toBe("a");
    expect(nextKey([list[0], later], list[0])).toBe("b");
    expect(nextKey([list[0]], list[0])).toBeUndefined();
  });
});

describe("shortcutKey", () => {
  const key = (k: string, code: string, shiftKey = false) => shortcutKey({ key: k, code, shiftKey });

  it("reads a letter from the physical key, so an input method does not matter", () => {
    expect(key("ㅁ", "KeyA")).toBe("a");
    expect(key("ㅓ", "KeyJ")).toBe("j");
    expect(key("A", "KeyA")).toBe("a");
  });

  it("keeps other keys, and a shifted letter, as typed", () => {
    expect(key("A", "KeyA", true)).toBe("A");
    expect(key("?", "Slash", true)).toBe("?");
    expect(key("1", "Digit1")).toBe("1");
    expect(key("Enter", "Enter")).toBe("Enter");
    expect(key("j", "")).toBe("j");
  });
});

describe("listLength", () => {
  it("draws what was asked for and never hides the chosen row", () => {
    expect(listLength(LIST_PAGE, -1)).toBe(LIST_PAGE);
    expect(listLength(LIST_PAGE, LIST_PAGE - 1)).toBe(LIST_PAGE);
    expect(listLength(LIST_PAGE, LIST_PAGE)).toBe(LIST_PAGE * 2);
    expect(listLength(LIST_PAGE * 3, 5)).toBe(LIST_PAGE * 3);
  });
});

describe("safeUrl", () => {
  it("links web addresses only", () => {
    expect(safeUrl("https://example.test/a")).toBe("https://example.test/a");
    expect(safeUrl("javascript:alert(1)")).toBeNull();
    expect(safeUrl("data:text/html,x")).toBeNull();
    expect(safeUrl("not a url")).toBeNull();
  });
});

describe("compareRows", () => {
  const ours = textLines("h1\nh2\na\nb\nc\nt\n");
  const orig = textLines("o1\no2\no3\no4\na\nB\nc\n");

  it("starts a region on the same row of both files and marks lines that differ", () => {
    const rows = compareRows(ours, orig, { oursSpec: "3-5", origSpec: "5-7" });
    const region = rows.findIndex((r) => r.kind === "region");
    expect(rows[region]).toMatchObject({ a: [3, 5], b: [5, 7], lines: 3, differing: 1 });
    expect(rows.slice(region + 1, region + 4)).toEqual([
      { kind: "line", a: 3, b: 5, state: "same" },
      { kind: "line", a: 4, b: 6, state: "diff" },
      { kind: "line", a: 5, b: 7, state: "same" },
    ]);
    // Two lines before ours, four before the original: the shorter side is padded.
    expect(rows.slice(0, region)).toHaveLength(4);
    expect(rows[3]).toEqual({ kind: "line", a: null, b: 4, state: "plain" });
    expect(rows[rows.length - 1]).toEqual({ kind: "line", a: 6, b: null, state: "plain" });
  });

  it("shows one file when the original is not there", () => {
    const rows = compareRows(ours, null, { oursSpec: "3-5", origSpec: "5-7" });
    expect(rows.filter((r) => r.kind === "line" && r.state === "hit")).toHaveLength(3);
    expect(rows.every((r) => r.kind !== "line" || r.b === null)).toBe(true);
  });

  it("folds long unmatched stretches until asked", () => {
    const long = Array.from({ length: 40 }, (_, i) => `x${i}`);
    const folded = compareRows(long, null, { oursSpec: "20-21", origSpec: "" });
    const gaps = folded.filter((r) => r.kind === "gap");
    expect(gaps).toEqual([
      { kind: "gap", key: "pre", hiddenA: 16, hiddenB: 0 },
      { kind: "gap", key: "post", hiddenA: 16, hiddenB: 0 },
    ]);
    const open = compareRows(long, null, { oursSpec: "20-21", origSpec: "", expanded: new Set(["pre"]) });
    expect(open.filter((r) => r.kind === "gap")).toHaveLength(1);
    expect(compareRows(long, null, { oursSpec: "20-21", origSpec: "", showAll: true }).filter((r) => r.kind === "line")).toHaveLength(40);
  });

  it("folds long runs of identical lines inside a region and keeps the lines beside a difference", () => {
    const text = Array.from({ length: 40 }, (_, i) => `l${i}`);
    const other = text.map((l, i) => (i === 20 ? "changed" : l));
    const rows = compareRows(text, other, { oursSpec: "all", origSpec: "all" });
    const gaps = rows.filter((r) => r.kind === "gap");
    expect(gaps).toEqual([
      { kind: "gap", key: "r0:0", hiddenA: 14, hiddenB: 14 },
      { kind: "gap", key: "r0:21", hiddenA: 13, hiddenB: 13 },
    ]);
    expect(rows.filter((r) => r.kind === "line" && r.state === "diff")).toHaveLength(1);
    // Three lines stay on each side of the difference, and 40 in all can be shown again.
    expect(rows.filter((r) => r.kind === "line")).toHaveLength(40 - 14 - 13);
    const open = compareRows(text, other, { oursSpec: "all", origSpec: "all", expanded: new Set(["r0:0", "r0:21"]) });
    expect(open.filter((r) => r.kind === "line")).toHaveLength(40);
    expect(compareRows(text, other, { oursSpec: "all", origSpec: "all", showAll: true }).filter((r) => r.kind === "gap")).toHaveLength(0);
  });

  it("locates each region in the rows for the section map", () => {
    const text = Array.from({ length: 40 }, (_, i) => `l${i}`);
    const other = text.map((l, i) => (i === 20 ? "changed" : l));
    const rows = compareRows(text, other, { oursSpec: "all", origSpec: "all" });
    expect(regionSpans(rows)).toEqual([{ index: 0, from: 0, to: rows.length }]);
    const two = compareRows(
      Array.from({ length: 60 }, (_, i) => `x${i}`),
      null,
      { oursSpec: "10-12,40-42", origSpec: "" },
    );
    const spans = regionSpans(two);
    expect(spans.map((s) => s.index)).toEqual([0, 1]);
    expect(spans[0].to - spans[0].from).toBe(4);
    expect(spans[0].to).toBeLessThan(spans[1].from);
  });

  it("clips regions to the file and covers it for all", () => {
    expect(regionsOf("all", 5)).toEqual([[1, 5]]);
    expect(regionsOf("2-99", 5)).toEqual([[2, 5]]);
    expect(regionsOf("junk", 5)).toEqual([[1, 5]]);
    expect(regionsOf("all", 0)).toEqual([]);
  });

  it("drops the final newline and carriage returns", () => {
    expect(textLines("a\r\nb\r\n")).toEqual(["a", "b"]);
    expect(textLines("")).toEqual([]);
  });
});

describe("decisions", () => {
  const five = item({ files: [file(), file(), file(), file(), file()] });

  it("asks only for what the server requires", () => {
    expect(requiredFields("ours", item())).toEqual(["reason"]);
    expect(requiredFields("coincidence", item())).toEqual([]);
    expect(requiredFields("coincidence", five)).toEqual(["reason"]);
    expect(requiredFields("declared", item())).toEqual(["declaredAs"]);
    expect(requiredFields("version", item())).toEqual(["version"]);
    expect(requiredFields("origin", contest)).toEqual(["reason"]);
    expect(missingFields("ours", item(), { reason: "  " })).toEqual(["reason"]);
    expect(missingFields("ours", item(), { reason: "our repo" })).toEqual([]);
  });

  it("saves add, later and a contest coincidence at once", () => {
    expect(isOneStep("add", item())).toBe(true);
    expect(isOneStep("later", contest)).toBe(true);
    expect(isOneStep("coincidence", contest)).toBe(true);
    expect(isOneStep("coincidence", item())).toBe(false);
    expect(decisionKinds(contest)).not.toContain("add");
  });

  it("names a group by component and a contest by contest and choice", () => {
    expect(buildEntry(item(), "version", " Kim ", { version: " 2.0 " })).toEqual({
      decision: "version",
      reviewer: "Kim",
      component: "a",
      version: "2.0",
      files: [{ key: undefined, alt: undefined }],
    });
    expect(buildEntry(contest, "origin", "Kim", { reason: "header" }, 1)).toEqual({
      decision: "origin",
      reviewer: "Kim",
      contest: "h1",
      reason: "header",
      choice: "soft",
      files: [
        { key: undefined, alt: undefined },
        { key: undefined, alt: undefined },
      ],
    });
  });

  it("tells two groups of one key apart by their files", () => {
    const one = item({ id: "one", shared: true, files: [file({ rkey: "r1", akey: "" })] });
    const two = item({ id: "two", shared: true, files: [file({ rkey: "r2", akey: "" })] });
    const entry = buildEntry(two, "coincidence", "Kim");
    expect([namesItem(entry, one), namesItem(entry, two)]).toEqual([false, true]);
    expect(namesItem({ decision: "coincidence", component: "a" }, one)).toBe(true);
    expect(sameItem(one, two)).toBe(false);
    expect(nextKey([one, two], one)).toBe("two");
  });

  it("knows a weaker choice", () => {
    expect(weakerChoice(contest, 1)).toBe(true);
    expect(weakerChoice(contest, 0)).toBe(false);
  });

  it("repeats an earlier decision unless its source is gone", () => {
    const previous = { decision: { decision: "ours" as const, reason: "r" }, newFiles: [], missingFiles: 0 };
    expect(repeatEntry(item({ previous }), "Lee")).toMatchObject({ decision: "ours", reason: "r", reviewer: "Lee" });
    const gone = { ...previous, decision: { decision: "origin" as const, reason: "r", choice: "pkg:x/y" } };
    expect(repeatEntry({ ...contest, previous: gone }, "Lee")).toBeNull();
    expect(repeatEntry(item(), "Lee")).toBeNull();
  });

  it("names the item of an entry", () => {
    expect(entryName({ decision: "ours", contest: "h1" }, [contest])).toBe("sum.c");
    expect(entryName({ decision: "add", component: "gone" }, [])).toBe("gone");
  });

  it("reports progress against what needed a decision", () => {
    expect(decidedProgress({ decide: 10, total: 38 })).toEqual({ done: 28, total: 38 });
    expect(decidedProgress({ decide: 0, total: 0 })).toBeNull();
  });
});

describe("reviewer", () => {
  it("never keeps an empty name", () => {
    expect(saveReviewer("   ")).toBe("");
    expect(saveReviewer(" Kim ")).toBe("Kim");
  });
});

describe("pathTree", () => {
  it("puts folders first and a file once", () => {
    const tree = pathTree(["z.c", "lib/b.c", "lib/a.c", "lib/a.c"]);
    expect(tree.map((n) => n.name)).toEqual(["lib", "z.c"]);
    expect(tree[0].children.map((n) => n.path)).toEqual(["lib/a.c", "lib/b.c"]);
  });
});

describe("deciding several at once", () => {
  const a = item({ key: "a" });
  const b = item({ key: "b" });
  const c = item({ key: "c" });
  const d = item({ key: "d" });

  it("lets only the tabs that wait for a decision be ticked", () => {
    expect(["decide", "recheck"].map((t) => canSelectIn(t as never))).toEqual([true, true]);
    expect(["decided", "auto", "reference"].some((t) => canSelectIn(t as never))).toBe(false);
  });

  it("takes the rows between two ticks, either way round", () => {
    const list = [a, b, c, d];
    expect(rangeBetween(list, itemKey(a), itemKey(c)).map((i) => i.key)).toEqual(["a", "b", "c"]);
    expect(rangeBetween(list, itemKey(d), itemKey(b)).map((i) => i.key)).toEqual(["b", "c", "d"]);
    // A row that is gone leaves the one clicked.
    expect(rangeBetween(list, "group:zzz", itemKey(c)).map((i) => i.key)).toEqual(["c"]);
    expect(rangeBetween(list, itemKey(a), "group:zzz")).toEqual([]);
  });

  it("leaves out a source whose candidates ask different things", () => {
    const differing = contest;
    const same = { ...contest, key: "h2", id: "h2", classes: ["permissive"], differs: false } as MatchItem;
    const plan = bulkPlan([a, differing, same], "coincidence");
    expect(plan.eligible.map((i) => i.key)).toEqual(["a", "h2"]);
    expect(plan.differs).toBe(1);
  });

  it("leaves out items in other states and items the decision does not exist for", () => {
    const done = item({ key: "e", state: "decided" });
    const same = { ...contest, classes: ["permissive"], differs: false } as MatchItem;
    const plan = bulkPlan([a, done, same], "add");
    expect(plan.eligible.map((i) => i.key)).toEqual(["a"]);
    expect(plan.unsupported).toBe(1);
  });

  it("counts copyleft items among those it will decide", () => {
    const strong = item({ key: "s", class: "strong" });
    const weak = item({ key: "w", class: "weak" });
    const flagged = item({ key: "f", reasons: ["copyleft"] });
    const mixed = { ...contest, classes: ["strong"], differs: false } as MatchItem;
    expect([strong, weak, flagged, mixed, a].map(isCopyleft)).toEqual([true, true, true, true, false]);
    expect(bulkPlan([strong, weak, a], "coincidence").copyleft).toBe(2);
  });

  it("asks for a reason where one decision needs it", () => {
    expect(bulkPlan([a], "ours").reason).toBe("required");
    expect(bulkPlan([a], "coincidence").reason).toBe("optional");
    expect(bulkPlan([item({ files: [file(), file(), file(), file(), file()] })], "coincidence").reason).toBe("required");
    expect(bulkPlan([a], "later").reason).toBe("none");
    expect(bulkPlan([a], "add").reason).toBe("none");
  });

  it("saves at most BULK_MAX items at a time", () => {
    const many = Array.from({ length: BULK_MAX + 5 }, (_, i) => item({ key: `k${i}` }));
    const plan = bulkPlan(many, "later");
    expect(plan.eligible).toHaveLength(BULK_MAX + 5);
    expect(plan.batch).toHaveLength(BULK_MAX);
  });

  it("lets Undo take back only entries that are still the last ones saved", () => {
    const e = (c: string) => ({ decision: "coincidence" as const, component: c, reviewer: "Kim", at: "t" });
    const mine = [e("a"), e("b")];
    expect(endsWithEntries([e("x"), ...mine], mine)).toBe(true);
    expect(endsWithEntries([...mine, e("x")], mine)).toBe(false);
    expect(endsWithEntries([e("b")], mine)).toBe(false);
    expect(endsWithEntries(mine, [])).toBe(false);
    // Key order does not matter.
    expect(endsWithEntries([{ at: "t", reviewer: "Kim", component: "a", decision: "coincidence" }], [e("a")])).toBe(true);
  });

  it("never takes back an entry that was carried over, even one with the same text", () => {
    const e = (c: string) => ({ decision: "coincidence" as const, component: c, reviewer: "Kim", at: "t" });
    const mine = [e("a"), e("b")];
    const carried = { ...e("b"), carried_from: "demo_0.9" };
    // carried over after the bulk: the bulk is no longer the end
    expect(endsWithEntries([...mine, carried], mine)).toBe(false);
    // carried over in place of the bulk's last entry: it is not the bulk's own
    expect(endsWithEntries([e("a"), carried], mine)).toBe(false);
  });

  it("offers a carry only when an earlier scan has something that still holds", () => {
    const from = { id: "demo_0.9", project: "demo", version: "0.9" };
    expect(carryWorthOffering({ from, usable: 2 })).toBe(true);
    expect(carryWorthOffering({ from, usable: 0 })).toBe(false);
    expect(carryWorthOffering({ from: null, usable: 2 })).toBe(false);
    expect(carryWorthOffering(null)).toBe(false);
    expect(carryNoteWorth({ from, usable: 0, needsRecheck: 2 })).toBe(true);
    expect(carryNoteWorth({ from, usable: 2, needsRecheck: 0 })).toBe(true);
    expect(carryNoteWorth({ from, usable: 0, needsRecheck: 0 })).toBe(false);
    expect(carryNoteWorth({ from: null, usable: 0, needsRecheck: 3 })).toBe(false);
    expect(carryNoteWorth(null)).toBe(false);
  });
});
