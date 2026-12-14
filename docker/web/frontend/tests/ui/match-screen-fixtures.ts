// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

// A scan with review data, and a stand-in for the /match-review endpoints that
// keeps the saved decisions the way the server does.
import type { Page, Route } from "@playwright/test";

const OURS = `// Copyright (C) 2026 Example Co.
#include "widget.h"

static int widget_clamp(int v, int lo, int hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

int widget_sum(const int *p, int n)
{
    int total = 0;
    for (int i = 0; i < n; i++)
        total += p[i];
    return widget_clamp(total, 0, 1000);
}

/* <script>alert(1)</script> is only text here */
int widget_main(void)
{
    return 0;
}
`;

const ORIGINAL = `/* libwidget 2.4.1, widget.c */
#include "widget.h"
#include <stddef.h>

static int widget_clamp(int v, int lo, int hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

int widget_sum(const int *p, int n)
{
    long total = 0;
    for (int i = 0; i < n; i++)
        total += p[i];
    return widget_clamp(total, 0, 100);
}
`;

const file = (path: string, over: Record<string, unknown> = {}) => ({
  path,
  id: "snippet",
  matched: 82,
  lines: "4-17",
  oss_lines: "5-18",
  version: "2.4.1",
  candidates: ["2.4.1"],
  component: "libwidget",
  name_key: "libwidget",
  purl: "pkg:github/example/libwidget",
  url: "https://example.test/libwidget",
  licenses: ["MIT"],
  class: "permissive",
  origin_file: "src/widget.c",
  origin_tree: "libwidget",
  rkey: `r:${path}`,
  akey: `a:${path}`,
  textKey: "ours",
  textOmitted: null,
  originKey: "orig",
  originOmitted: null,
  ...over,
});

const group = (key: string, name: string, over: Record<string, unknown> = {}) => ({
  kind: "group",
  key,
  id: key,
  name,
  name_key: name,
  purl: `pkg:github/example/${name}`,
  versions: { "2.4.1": 1 },
  licenses: ["MIT"],
  urls: [`https://example.test/${name}`],
  tier: "decide",
  reasons: ["partial"],
  best: 82,
  small: 0,
  class: "permissive",
  files: [file(`src/${name}/main.c`, { component: name, name_key: name })],
  state: "decide",
  decision: null,
  previous: null,
  ...over,
});

const candidate = (purl: string, name: string, license: string, cls: string, lines: string) =>
  file("src/net/checksum.c", {
    component: name,
    name_key: name,
    purl,
    licenses: [license],
    class: cls,
    lines,
    originKey: null,
    originOmitted: "no_original",
    url: `https://example.test/${name}`,
    rkey: "r:sum",
    akey: "a:sum",
  });

export const ITEMS = [
  {
    ...group("contest:abc123", "x"),
    kind: "contest",
    key: "contest:abc123",
    id: "contest:abc123",
    name: "src/net/checksum.c",
    name_key: undefined,
    purl: "",
    versions: {},
    licenses: [],
    urls: [],
    reasons: ["contest"],
    differs: true,
    files: [
      candidate("pkg:github/example/netsum", "netsum", "GPL-2.0-only", "strong", "4-17"),
      candidate("pkg:github/example/tinysum", "tinysum", "BSD-3-Clause", "permissive", "4-12"),
    ],
  },
  group("pkg:github/example/libwidget", "libwidget", {
    versions: { "2.4.1": 2, "2.3.0": 1 },
    reasons: ["partial", "versions"],
    files: [
      file("src/widget/widget.c"),
      file("src/widget/list.c", { lines: "all", oss_lines: "all", id: "file", matched: 100 }),
      file("src/widget/map.c", { lines: "11-17", oss_lines: "12-18", version: "2.3.0" }),
    ],
  }),
  group("pkg:github/example/zcodec", "zcodec", {
    licenses: ["LGPL-2.1-or-later"],
    class: "weak",
    reasons: ["copyleft"],
    files: [file("third/zcodec/zcodec.c", { component: "zcodec", name_key: "zcodec", lines: "all", oss_lines: "all" })],
  }),
  group("pkg:github/example/strbuf", "strbuf", {
    state: "recheck",
    reasons: ["partial"],
    previous: {
      decision: { decision: "ours", component: "pkg:github/example/strbuf", reason: "written in house", reviewer: "Lee", at: "2026-11-02T09:00:00Z" },
      newFiles: ["src/strbuf/main.c"],
      missingFiles: 1,
    },
  }),
  group("pkg:github/example/jsonlite", "jsonlite", { tier: "auto", state: "auto", reasons: [], best: 100 }),
  group("pkg:github/example/tinyhash", "tinyhash", { tier: "reference", state: "reference", reasons: [], best: 21 }),
];

type Item = (typeof ITEMS)[number];
type Entry = Record<string, string | undefined> & { decision: string };

export interface FakeReview {
  /** Bodies of the requests that save, undo, import or apply. */
  sent: Array<Record<string, unknown>>;
  decisions: Entry[];
  /** A decision made by someone else, behind the screen's back. */
  external: (entry: Entry) => void;
  /** Bodies of the requests that carry decisions over from an earlier scan. */
  carried: Array<Record<string, unknown>>;
}

/** What GET /match-review/carry says; `from` null is no earlier scan. */
export interface CarryOffer {
  from: { id: string; project: string; version: string } | null;
  usable: number;
  needsRecheck: number;
  alreadyDecided: number;
}

export type OriginRequest = { item: string; file: number };
export type OriginReply = { status?: number; body: Record<string, unknown> };

/** The server's answer for a fetched original. */
export const fetchedOrigin = (req: OriginRequest): OriginReply => ({
  body: { ...req, text: ORIGINAL, source: "repository", cached: false },
});

/** The server's refusal to fetch one. */
export const originError = (code: string, status: number): OriginReply => ({
  status,
  body: { error: `refused: ${code}`, code },
});

const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });

export async function fakeReview(
  page: Page,
  {
    items = ITEMS,
    originTrees = {},
    origin = () => originError("not_found", 404),
    texts = { ours: OURS, original: ORIGINAL },
    components = 0,
    carry = null,
    tree = ["src/main.c", "src/net/checksum.c", "src/widget/widget.c", "src/widget/list.c", "src/widget/map.c"],
  }: {
    items?: Item[];
    originTrees?: Record<string, string[]>;
    origin?: (req: OriginRequest) => OriginReply | Promise<OriginReply>;
    /** The stored text of both sides; a long file shows folding and the map. */
    texts?: { ours: string; original: string };
    /** The paths of the scanned source tree. */
    tree?: string[];
    /** The component count the scan's header shows. */
    components?: number;
    /** What an earlier scan of the project offers; none by default. */
    carry?: CarryOffer | null;
  } = {},
): Promise<FakeReview> {
  const state: FakeReview = {
    sent: [],
    carried: [],
    decisions: [],
    external: (entry) => {
      state.decisions.push(entry);
      version++;
    },
  };
  let version = 0;
  let reviewed: null | { file: string; stale: boolean } = null;

  const named = (e: Entry, i: Item) => (i.kind === "contest" ? e.contest === i.key : e.component === i.key);
  const now = (i: Item): Item => {
    const mine = state.decisions.filter((e) => named(e, i));
    const last = mine[mine.length - 1];
    if (!last) return i;
    if (last.decision === "later") return { ...i, decision: last } as unknown as Item;
    return { ...i, state: "decided", decision: last, previous: null } as unknown as Item;
  };
  const summary = () => {
    const all = items.map(now);
    const tabs = { decide: 0, recheck: 0, decided: 0, auto: 0, reference: 0 };
    for (const i of all) tabs[i.state as keyof typeof tabs]++;
    const open = all.filter((i) => i.state !== "decided");
    const tier = (t: string) => open.filter((i) => i.tier === t).length;
    return {
      version,
      tabs,
      reviewed,
      counts: {
        decide: tier("decide"),
        auto: tier("auto"),
        reference: tier("reference"),
        decided: tabs.decided,
        total: all.filter((i) => i.tier === "decide").length,
        recheck: tabs.recheck,
        reasons: { partial: 3, contest: 1 },
      },
    };
  };
  const results = () => [
    { name: "demo_1.0_bom.json", size: 10 },
    ...(reviewed ? [{ name: reviewed.file, size: 10 }] : []),
  ];

  await page.route("**/capabilities", (r) => json(r, { firmware: false, scanoss: true, docker: true }));
  await page.route("**/scans", (r) => json(r, []));
  await page.route("**/scan?id=demo_1.0", (r) =>
    json(r, {
      ok: true,
      mode: "SOURCE",
      id: "demo_1.0",
      results: results(),
      security: null,
      conformance: null,
      sbom: { components, componentList: [] },
      scanoss: {
        status: "matched",
        count: 6,
        reviewData: true,
        review: { en: "demo_1.0_vendored_review.html", ko: "demo_1.0_vendored_review.ko.html" },
        counts: summary().counts,
      },
    }),
  );
  await page.route(/\/match-review\?id=/, (r) =>
    json(r, {
      ...summary(),
      id: "demo_1.0",
      name: "demo",
      items: items.map(now),
      tree,
      originTrees,
      decisions: state.decisions,
    }),
  );
  await page.route(/\/match-review\/text\?/, (r) => {
    const key = new URL(r.request().url()).searchParams.get("key")!;
    return json(r, { key, text: key === "orig" ? texts.original : texts.ours });
  });
  await page.route(/\/match-review\/origin\?/, async (r) => {
    const reply = await origin(r.request().postDataJSON());
    await json(r, reply.body, reply.status);
  });
  await page.route(/\/match-review\/decisions\?/, (r) => {
    const body = r.request().postDataJSON();
    state.sent.push(body);
    if (body.version !== version) return json(r, { error: "changed", version }, 409);
    const entry: Entry = body.undo ? state.decisions.pop()! : { ...body.entry, at: "2026-12-11T09:00:00Z" };
    if (!body.undo) state.decisions.push(entry);
    version++;
    if (reviewed) reviewed = { ...reviewed, stale: true };
    const item = items.find((i) => named(entry, i));
    return json(r, { ...summary(), entry, item: item ? now(item) : null });
  });
  let offer: CarryOffer | null = carry;
  await page.route(/\/match-review\/carry\?/, (r) => {
    if (r.request().method() === "GET") {
      return json(r, offer ?? { from: null, usable: 0, needsRecheck: 0, alreadyDecided: 0 });
    }
    const body = r.request().postDataJSON();
    state.carried.push(body);
    if (body.version !== version || !offer?.from) return json(r, { error: "changed", version }, 409);
    if (body.from !== offer.from.id) return json(r, { error: "source", code: "carry_source_changed" }, 409);
    const entries: Entry[] = [];
    for (let n = 0; n < offer.usable; n++) {
      entries.push({
        decision: "coincidence",
        component: `pkg:carried/${n}`,
        reviewer: "Lee",
        at: "2026-11-01T09:00:00Z",
        carried_from: offer.from.id,
      });
    }
    state.decisions.push(...entries);
    version++;
    const from = offer.from;
    const added = offer.usable;
    // The server still counts the items it could not carry; they have no decision here.
    offer = { ...offer, usable: 0 };
    return json(r, { ...summary(), added, entries, from });
  });
  await page.route(/\/match-review\/import\?/, (r) => {
    const list = r.request().postDataJSON() as Entry[];
    state.sent.push({ imported: list });
    state.decisions.push(...list);
    version++;
    return json(r, { ...summary(), added: list.length, skipped: 0 });
  });
  await page.route(/\/match-review\/apply\?/, (r) => {
    state.sent.push({ apply: r.request().postDataJSON() });
    reviewed = { file: "demo_1.0_bom.reviewed.json", stale: false };
    const s = summary();
    return json(r, {
      ...s,
      file: reviewed.file,
      decisions: s.tabs.decided,
      matched: s.tabs.decided,
      leftOut: 1,
      pending: s.tabs.decide + s.tabs.recheck,
      components: 12,
      results: results(),
    });
  });
  return state;
}
