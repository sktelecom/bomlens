// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import type { MatchDecision, MatchFile } from "./api";
import {
  cleanDecision,
  covers,
  createLocalSource,
  itemState,
  itemView,
  mergeDecisions,
  type LocalStore,
  type RawItem,
  tally,
  valid,
  versionOf,
} from "./matchLocal";

const file = (path: string, over: Partial<MatchFile> = {}): MatchFile =>
  ({
    path,
    id: "snippet",
    matched: 80,
    lines: "1-20",
    oss_lines: "1-20",
    version: "1.0",
    candidates: ["1.0"],
    origin_file: path,
    origin_tree: "",
    component: "lib",
    name_key: "lib",
    purl: "pkg:github/x/lib",
    url: "",
    licenses: ["MIT"],
    class: "permissive",
    rkey: `r:${path}`,
    akey: `a:${path}`,
    textKey: `t:${path}`,
    textOmitted: null,
    originKey: null,
    originOmitted: "no_original",
    ...over,
  }) as MatchFile;

const group = (key: string, paths: string[], over: Partial<RawItem> = {}): RawItem =>
  ({
    kind: "group",
    key,
    name: key,
    purl: key,
    versions: { "1.0": paths.length },
    licenses: ["MIT"],
    urls: [],
    tier: "decide",
    reasons: ["partial"],
    best: 80,
    small: 0,
    files: paths.map((p) => file(p)),
    ...over,
  }) as RawItem;

const contest = (): RawItem =>
  ({
    kind: "contest",
    key: "contest:1",
    name: "src/a.c",
    purl: "",
    versions: {},
    licenses: [],
    urls: [],
    tier: "decide",
    reasons: ["contest"],
    best: 90,
    small: 0,
    files: [
      file("src/a.c", { purl: "pkg:github/x/weak", name_key: "weak", class: "weak", rkey: "r1", akey: "a1" }),
      file("src/a.c", { purl: "pkg:github/x/free", name_key: "free", class: "permissive", rkey: "r2", akey: "a2" }),
    ],
  }) as RawItem;

const memory = (start: unknown = null): LocalStore & { saved: MatchDecision[][] } => {
  let held = start;
  const saved: MatchDecision[][] = [];
  return {
    saved,
    read: () => held,
    write(list) {
      held = JSON.parse(JSON.stringify(list));
      saved.push(list);
      return true;
    },
  };
};

const A = group("pkg:a", ["a1.c", "a2.c"]);
const B = group("pkg:b", ["b1.c"], { tier: "auto", reasons: [] });
const index = { name: "demo", items: [A, B, contest()], tree: ["a1.c"], originTrees: {} };

describe("decisions", () => {
  it("needs the fields the kind needs", () => {
    expect(valid({ decision: "add", component: "pkg:a", reason: "x" })).toBe(true);
    expect(valid({ decision: "add", component: "pkg:a" })).toBe(false);
    expect(valid({ decision: "coincidence", component: "pkg:a" })).toBe(true);
    expect(valid({ decision: "version", component: "pkg:a", version: " " })).toBe(false);
    expect(valid({ decision: "origin", contest: "c", choice: "p", reason: "r" })).toBe(true);
    expect(valid({ decision: "origin", contest: "c", choice: "p" })).toBe(false);
    expect(valid({ decision: "later", contest: "c" })).toBe(true);
    expect(valid({ decision: "nope", component: "pkg:a" })).toBe(false);
    expect(valid({ decision: "add", component: 3, reason: "x" })).toBe(false);
  });

  it("keeps known fields only and refuses long texts", () => {
    const got = cleanDecision({ decision: "coincidence", component: "pkg:a", extra: 1, needs_sample: true });
    expect(got).toEqual({ decision: "coincidence", component: "pkg:a", needs_sample: true });
    expect(cleanDecision({ decision: "coincidence", component: "x".repeat(1001) })).toBeNull();
    expect(cleanDecision("text")).toBeNull();
  });

  it("keeps where a carried decision came from, as text within its limit", () => {
    const base = { decision: "coincidence", component: "pkg:a" };
    expect(cleanDecision({ ...base, carried_from: "demo_0.9" })).toEqual({ ...base, carried_from: "demo_0.9" });
    expect(cleanDecision({ ...base, carried_from: "x".repeat(201) })).toBeNull();
    expect(cleanDecision({ ...base, carried_from: 5 })).toBeNull();
  });

  it("holds for a group while its files are the pinned ones", () => {
    const pinned = { decision: "coincidence", component: "pkg:a", files: [{ key: "r:a1.c", alt: "a:a1.c" }, { key: "r:a2.c", alt: "a:a2.c" }] } as MatchDecision;
    expect(covers(pinned, A)).toBe(true);
    expect(covers({ ...pinned, files: [{ key: "r:a1.c", alt: "a:a1.c" }] }, A)).toBe(false);
    // The region key changed but the file content key did not.
    const moved = group("pkg:a", ["a1.c", "a2.c"]);
    moved.files = moved.files.map((f) => ({ ...f, rkey: `new:${f.path}` }));
    expect(covers(pinned, moved)).toBe(true);
  });

  it("holds for a contest unless a new candidate asks for another obligation", () => {
    const c = contest();
    const d = { decision: "origin", contest: "contest:1", choice: "pkg:github/x/free", reason: "r", others: [{ purl: "pkg:github/x/weak", version: "1.0", license: "MIT" }] } as MatchDecision;
    expect(covers(d, c)).toBe(true);
    expect(covers({ ...d, others: [] }, c)).toBe(false);
    expect(covers({ ...d, choice: "pkg:github/x/gone" }, c)).toBe(false);
  });
});

describe("state", () => {
  it("is decided once a decision holds, and recheck once the files changed", () => {
    const d = { decision: "coincidence", component: "pkg:a", files: [{ key: "r:a1.c", alt: "a:a1.c" }] } as MatchDecision;
    expect(itemState(A, []).state).toBe("decide");
    expect(itemState(A, [d]).state).toBe("recheck");
    const full = { ...d, files: A.files.map((f) => ({ key: f.rkey, alt: f.akey })) };
    expect(itemState(A, [full]).state).toBe("decided");
    // A later mark that comes last takes the decision back, as in snippet-review.py.
    expect(itemState(A, [full, { decision: "later", component: "pkg:a" }]).state).toBe("decide");
  });

  it("keeps a later mark in the tier", () => {
    const later = { decision: "later", component: "pkg:a" } as MatchDecision;
    const got = itemState(A, [later]);
    expect(got.state).toBe("decide");
    expect(got.decision).toEqual(later);
  });

  it("counts by tier and reason", () => {
    const done = [{ decision: "coincidence", component: "pkg:a" }] as MatchDecision[];
    expect(tally(index.items, [])).toMatchObject({ decide: 2, auto: 1, decided: 0, total: 2, recheck: 0, reasons: { partial: 1, contest: 1 } });
    expect(tally(index.items, done)).toMatchObject({ decide: 1, decided: 1, total: 2 });
  });

  it("gives items sharing a key their own ids", () => {
    const shared = { ...A, shared: true, name_key: "one" };
    expect(itemView(shared, []).id).toBe("pkg:a|one");
    expect(itemView(A, []).id).toBe("pkg:a");
  });
});

describe("merge", () => {
  it("leaves out an entry that repeats what already stands", () => {
    const one = { decision: "coincidence", component: "pkg:a", at: "x" } as MatchDecision;
    const list = [one];
    expect(mergeDecisions(list, [{ ...one, at: "y" }, { decision: "later", component: "pkg:a" }])).toBe(1);
    expect(list).toHaveLength(2);
  });

  it("versions the decisions by content", () => {
    expect(versionOf([])).toBe(0);
    const a = versionOf([{ decision: "later", component: "a" }]);
    expect(a).toBeGreaterThan(0);
    expect(versionOf([{ decision: "later", component: "b" }])).not.toBe(a);
  });
});

describe("the local source", () => {
  const make = (store = memory(), preset: unknown[] = []) => createLocalSource(index, { "t:a1.c": "int a;\n", "t:zz": "unlisted" }, store, preset);

  it("has no carry-over, which needs the server's other scans", () => {
    const source = make();
    expect(source.carryOffer).toBeUndefined();
    expect(source.carry).toBeUndefined();
  });

  it("loads the queue with states, counts and no reviewed SBOM", async () => {
    const got = await make().load();
    if (!got.ok) throw new Error("load");
    expect(got.items.map((i) => [i.id, i.state])).toEqual([["pkg:a", "decide"], ["pkg:b", "auto"], ["contest:1", "decide"]]);
    expect(got.tabs).toMatchObject({ decide: 2, auto: 1, decided: 0 });
    expect(got.reviewed).toBeNull();
    expect(got.version).toBe(0);
  });

  it("answers texts of the queue's keys only, and fetches no original", async () => {
    const s = make();
    expect(await s.text("t:a1.c")).toBe("int a;\n");
    expect(await s.text("t:zz")).toBeNull();
    expect(await s.origin("pkg:a", 0)).toMatchObject({ ok: false, code: "page" });
    expect(s.offline).toBe(true);
  });

  it("saves a decision, fills what the item decides, keeps it and undoes it", async () => {
    const store = memory();
    const s = make(store);
    const saved = await s.save(0, { decision: "coincidence", component: "pkg:a", reviewer: "Kim" });
    if (!saved.ok) throw new Error("save");
    expect(saved.entry.files).toHaveLength(2);
    expect(saved.entry.at).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
    expect(saved.item?.state).toBe("decided");
    expect(saved.counts.decided).toBe(1);
    expect(store.saved).toHaveLength(1);

    const stale = await s.save(0, { decision: "coincidence", component: "pkg:b" });
    expect(stale).toMatchObject({ ok: false, status: 409, version: saved.version });

    const undone = await s.undo(saved.version);
    if (!undone.ok) throw new Error("undo");
    expect(undone.item?.state).toBe("decide");
    expect(undone.version).toBe(0);
    expect(await s.undo(0)).toMatchObject({ ok: false, status: 400 });
  });

  it("completes the origin of a contest and marks a weaker obligation for a second look", async () => {
    const s = make();
    const got = await s.save(0, { decision: "origin", contest: "contest:1", choice: "pkg:github/x/free", reason: "header" });
    if (!got.ok) throw new Error("save");
    expect(got.entry).toMatchObject({ component: "pkg:github/x/free", needs_sample: true });
    expect(got.entry.others).toEqual([{ purl: "pkg:github/x/weak", version: "1.0", license: "MIT" }]);
  });

  it("refuses what names no item or lacks a reason", async () => {
    const s = make();
    expect(await s.save(0, { decision: "coincidence", component: "pkg:none" })).toMatchObject({ ok: false, status: 422 });
    expect(await s.save(0, { decision: "add", component: "pkg:a" })).toMatchObject({ ok: false, status: 400 });
  });

  it("continues from what the store holds, else from the decisions it was built with", async () => {
    const preset = [{ decision: "coincidence", component: "pkg:a", files: A.files.map((f) => ({ key: f.rkey, alt: f.akey })) }];
    const first = await make(memory(), preset).load();
    if (!first.ok) throw new Error("load");
    expect(first.tabs.decided).toBe(1);
    const second = await make(memory([]), preset).load();
    if (!second.ok) throw new Error("load");
    expect(second.tabs.decided).toBe(0);
  });

  it("keeps an entry it cannot judge, as the server does, and leaves it out of the items", async () => {
    const odd = { decision: "add", component: "pkg:b" }; // no reason: not valid
    const store = memory([odd]);
    const s = make(store);
    const first = await s.load();
    if (!first.ok) throw new Error("load");
    expect(first.decisions).toEqual([]);
    expect(first.tabs.decided).toBe(0);
    const saved = await s.save(first.version, { decision: "coincidence", component: "pkg:a" });
    if (!saved.ok) throw new Error("save");
    expect(store.saved[0]).toHaveLength(2);
    expect(store.saved[0][0]).toEqual(odd);
    const undone = await s.undo(saved.version);
    if (!undone.ok) throw new Error("undo");
    expect(store.saved[1]).toEqual([odd]);
  });

  it("imports a decisions file and says what it skipped", async () => {
    const s = make();
    const text = JSON.stringify([{ decision: "coincidence", component: "pkg:b" }, { decision: "add", component: "pkg:b" }]);
    const got = await s.importDecisions(text);
    expect(got).toMatchObject({ ok: true, added: 1, skipped: 1 });
    expect(await s.importDecisions("not json")).toMatchObject({ ok: false, status: 400 });
    expect(await s.importDecisions("{}")).toMatchObject({ ok: false, status: 400 });
    expect(await s.importDecisions(JSON.stringify([{ decision: "later", component: "pkg:other" }]))).toMatchObject({ ok: false, status: 422 });
  });

  it("cannot make a reviewed SBOM", async () => {
    expect(await make().apply(0)).toMatchObject({ ok: false });
  });
});
