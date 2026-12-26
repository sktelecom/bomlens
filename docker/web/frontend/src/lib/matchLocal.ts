// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * The offline review page's side of the review: what the web server does for
 * the app (state of each item, counts, completing and saving a decision, undo,
 * import), done in the page over the queue and file texts the page carries.
 * It follows docker/lib/snippet-review.py and docker/web/server.py rule for
 * rule, so a decisions file made here means the same to `apply-bom` and to the
 * app. Decisions live in a `LocalStore`; the page keeps them in localStorage.
 */
import type {
  MatchCounts,
  MatchDecision,
  MatchDecisionKind,
  MatchFile,
  MatchItem,
  MatchLicenseClass,
  MatchOrigin,
  MatchReviewData,
  MatchReviewOutcome,
  MatchReviewSummary,
  MatchState,
} from "./api";
import type { MatchApplied, MatchImported, MatchSource } from "./matchSource";

/** An item of the queue as `snippet-review.py index` writes it. */
export type RawItem = Omit<MatchItem, "id" | "state" | "decision" | "previous">;

export interface LocalIndex {
  name: string;
  /** The scanner image that wrote the page. */
  image?: string;
  items: RawItem[];
  tree: string[];
  originTrees: Record<string, string[]>;
}

export interface LocalStore {
  /** The saved decisions; null when none were ever saved. */
  read(): unknown;
  /** False when they could not be kept. */
  write(entries: MatchDecision[]): boolean;
}

const DECISIONS: readonly string[] = ["add", "ours", "coincidence", "declared", "version", "origin", "later"];
const CLASS_RANK: Record<MatchLicenseClass, number> = { unknown: 0, permissive: 1, weak: 2, strong: 3 };
const TEXT_LIMITS: Record<string, number> = {
  component: 1000,
  contest: 100,
  choice: 1000,
  decision: 20,
  reason: 2000,
  reviewer: 200,
  version: 200,
  declared_as: 500,
  at: 40,
  carried_from: 200,
};
const MAX_PINS = 20000;
const MAX_IMPORT_CHARS = 8_000_000;

type Rec = Record<string, unknown>;
const isRec = (v: unknown): v is Rec => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown) => (typeof v === "string" ? v : "");
/** Length in code points, as Python counts: a character outside the BMP is one, not two. */
const size = (v: unknown) => [...text(v)].length;
const sameList = (a: string[], b: string[]) => a.length === b.length && [...a].sort().every((x, i) => x === [...b].sort()[i]);

/** Whether a decision still holds for the group or contest as it is now. */
export function covers(d: MatchDecision, item: RawItem): boolean {
  if (item.kind === "contest") {
    if (d.contest !== item.key) return false;
    if (d.decision !== "origin") return true;
    const cands = new Map(item.files.map((c) => [c.purl || c.name_key, c]));
    const win = cands.get(d.choice ?? "");
    if (!d.choice || !win) return false;
    const known = new Set([d.choice, ...(d.others ?? []).map((o) => o.purl)]);
    for (const [k, c] of cands) if (!known.has(k) && c.class !== win.class) return false;
    return true;
  }
  if (d.component !== item.key) return false;
  const pinned = (d.files ?? []).filter(isRec);
  if (!pinned.length) return true;
  if (sameList(item.files.map((f) => f.rkey), pinned.map((p) => text(p.key)))) return true;
  const alts = item.files.map((f) => f.akey);
  return alts.every(Boolean) && sameList(alts, pinned.map((p) => text(p.alt)));
}

/** A field of the wrong type: the file was not written by the review page. */
// Blank is this set and no other, as in BLANK_CHARS of docker/lib/snippet-review.py and in
// schemas/match-decisions-1.json (String.prototype.trim also strips U+FEFF and leaves U+0085).
const NOT_BLANK = /[^ \t\n\r\u000b\u000c\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/;

export function malformed(d: unknown): boolean {
  if (!isRec(d)) return true;
  if (["component", "contest", "choice", "decision", "reason", "reviewer", "version", "declared_as", "at", "carried_from"].some((k) => k in d && typeof d[k] !== "string")) {
    return true;
  }
  if ("needs_sample" in d && typeof d.needs_sample !== "boolean") return true;
  return ["files", "others"].some(
    (k) => k in d && !(Array.isArray(d[k]) && (d[k] as unknown[]).every((x) => isRec(x) && Object.values(x).every((v) => typeof v === "string"))),
  );
}

export function valid(d: unknown): d is MatchDecision {
  if (malformed(d)) return false;
  const e = d as MatchDecision;
  if (!DECISIONS.includes(e.decision)) return false;
  const has = (v: unknown) => NOT_BLANK.test(text(v));
  if (e.decision === "later") return Boolean(e.contest || e.component);
  if (e.decision === "origin") return Boolean(e.contest) && has(e.choice) && has(e.reason);
  if ((e.decision === "ours" || e.decision === "coincidence") && e.contest) return e.decision !== "ours" || has(e.reason);
  if (!e.component) return false;
  const need = ({ ours: e.reason, version: e.version, declared: e.declared_as, add: e.reason } as Partial<Record<MatchDecisionKind, unknown>>)[e.decision];
  return !(e.decision in { ours: 1, version: 1, declared: 1, add: 1 }) || has(need);
}

/** The known fields of a valid decision whose texts are within their limits, else null. */
export function cleanDecision(d: unknown): MatchDecision | null {
  if (!isRec(d)) return null;
  const out: Rec = {};
  for (const k of [...Object.keys(TEXT_LIMITS), "files", "others"]) if (k in d) out[k] = d[k];
  if (!valid(out as unknown)) return null;
  for (const [k, n] of Object.entries(TEXT_LIMITS)) if (k in out && size(out[k]) > n) return null;
  for (const [k, fields] of [
    ["files", ["key", "alt"]],
    ["others", ["purl", "version", "license"]],
  ] as const) {
    if (!(k in out)) continue;
    const list = out[k] as Rec[];
    if (list.length > MAX_PINS || list.some((x) => Object.values(x).some((v) => size(v) > 1000))) return null;
    out[k] = list.map((x) => Object.fromEntries(fields.filter((f) => f in x).map((f) => [f, x[f]])));
  }
  if (d.needs_sample === true) out.needs_sample = true;
  return out as unknown as MatchDecision;
}

/** Whether a decision names this item, whether or not it still holds. */
export function sameKey(d: MatchDecision, item: RawItem): boolean {
  return item.kind === "contest" ? d.contest === item.key : !d.contest && d.component === item.key;
}

function pinnedIn(d: MatchDecision, item: RawItem): number {
  const keys = new Set(item.files.map((f) => f.rkey));
  const alts = new Set(item.files.map((f) => f.akey).filter(Boolean));
  return (d.files ?? []).filter((p) => keys.has(p.key) || alts.has(p.alt)).length;
}

/** The item a decision is about: one it holds for, else the one it shares the most files with. */
export function itemOf(d: MatchDecision, items: readonly RawItem[]): RawItem | null {
  const named = items.filter((i) => sameKey(d, i));
  const held = named.find((i) => covers(d, i));
  if (held) return held;
  return named.reduce<RawItem | null>((best, i) => (best === null || pinnedIn(d, i) > pinnedIn(d, best) ? i : best), null);
}

/** Fill what the item itself determines: the pinned files and, for an origin, the chosen candidate's version and the others. */
export function completeDecision(d: MatchDecision, item: RawItem): MatchDecision {
  const out: MatchDecision = { ...d };
  if (!out.files?.length) out.files = item.files.map((f) => ({ key: f.rkey, alt: f.akey }));
  if (out.decision === "origin" && item.kind === "contest") {
    const cands = new Map(item.files.map((f) => [f.purl || f.name_key, f]));
    const win = cands.get(out.choice ?? "");
    if (win && out.choice) {
      out.component = out.choice;
      out.version = win.version;
      out.others = [...cands].filter(([k]) => k !== out.choice).map(([k, f]) => ({ purl: k, version: f.version, license: f.licenses.join(", ") }));
      delete out.needs_sample;
      if ([...cands.values()].some((f) => CLASS_RANK[f.class] > CLASS_RANK[win.class])) out.needs_sample = true;
    }
  }
  return out;
}

function lastEntry(item: RawItem, decisions: readonly MatchDecision[]): MatchDecision | null {
  const hits = decisions.filter((d) => covers(d, item));
  return hits.length ? hits[hits.length - 1] : null;
}

function previousDecision(item: RawItem, decisions: readonly MatchDecision[]): MatchItem["previous"] {
  for (let i = decisions.length - 1; i >= 0; i--) {
    const d = decisions[i];
    if (d.decision === "later" || !sameKey(d, item)) continue;
    if (item.shared && d.files?.length && !pinnedIn(d, item)) continue;
    if (covers(d, item)) break;
    const pins = (d.files ?? []).filter(isRec);
    const keys = new Set(pins.map((p) => p.key));
    const alts = new Set(pins.map((p) => p.alt).filter(Boolean));
    const added = item.files.filter((f) => !keys.has(f.rkey) && !alts.has(f.akey));
    return {
      decision: d,
      newFiles: added.map((f) => f.path),
      missingFiles: Math.max(0, pins.length - (item.files.length - added.length)),
    };
  }
  return null;
}

/** Decided, recheck (decided before, but the files changed) or the item's tier; plus the entry that stands. */
export function itemState(item: RawItem, decisions: readonly MatchDecision[]) {
  const d = lastEntry(item, decisions);
  if (d && d.decision !== "later") return { state: "decided" as MatchState, decision: d, previous: null };
  const previous = previousDecision(item, decisions);
  return { state: (previous ? "recheck" : item.tier) as MatchState, decision: d, previous };
}

export function tally(items: readonly RawItem[], decisions: readonly MatchDecision[]): MatchCounts {
  const out: MatchCounts = { decide: 0, auto: 0, reference: 0, decided: 0, total: 0, recheck: 0, reasons: {} } as MatchCounts;
  const reasons: Record<string, number> = {};
  for (const i of items) {
    if (i.tier === "decide") out.total++;
    const { state } = itemState(i, decisions);
    if (state === "decided") {
      out.decided++;
      continue;
    }
    out[i.tier]++;
    if (state === "recheck") out.recheck = (out.recheck ?? 0) + 1;
    if (i.tier === "decide") for (const r of i.reasons) reasons[r] = (reasons[r] ?? 0) + 1;
  }
  out.reasons = reasons as MatchCounts["reasons"];
  return out;
}

/** The item as the screen gets it: its own id (the key, unless two groups share it), state and decisions. */
export function itemView(item: RawItem, decisions: readonly MatchDecision[]): MatchItem {
  const { state, decision, previous } = itemState(item, decisions);
  let id = item.key;
  if (item.shared) id = `${item.key}|${item.name_key || item.name || item.files.find((f) => f.rkey)?.rkey || ""}`;
  return { ...item, id, state, decision, previous };
}

const stable = (v: unknown): string => JSON.stringify(v, (_k, x) => (isRec(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x));
const body = (d: MatchDecision) => stable({ ...d, at: undefined });
const pinList = (d: MatchDecision) => (d.files ?? []).map((p) => `${p.key ?? ""}\u0000${p.alt ?? ""}`).sort();

function sameTarget(a: MatchDecision, b: MatchDecision): boolean {
  if ((a.contest || a.component) !== (b.contest || b.component)) return false;
  const [pa, pb] = [pinList(a), pinList(b)];
  return !(pa.length && pb.length) || stable(pa) === stable(pb);
}

/** `entries` with `fresh` appended in order, leaving out one that repeats what already stands last for its item. */
export function mergeDecisions(entries: MatchDecision[], fresh: readonly MatchDecision[]): number {
  let added = 0;
  for (const d of fresh) {
    const last = [...entries].reverse().find((e) => sameTarget(e, d));
    if (!last || body(last) !== body(d)) {
      entries.push(d);
      added++;
    }
  }
  return added;
}

/** A number that changes with the saved decisions; 0 when there are none. */
export function versionOf(entries: readonly MatchDecision[]): number {
  if (!entries.length) return 0;
  let h = 5381;
  for (const c of JSON.stringify(entries)) h = ((h << 5) + h + c.charCodeAt(0)) | 0;
  return (h >>> 0) + 1;
}

const failure = (status: number, error: string, extra: Rec = {}) => ({ ok: false as const, status, error, ...extra });

/** A review source that keeps everything in the page. */
export function createLocalSource(index: LocalIndex, texts: Record<string, string>, store: LocalStore, preset: unknown[] = []): MatchSource {
  const items = index.items;
  const named = new Set(items.flatMap((i) => i.files.flatMap((f) => [f.textKey, f.originKey]).filter((k): k is string => Boolean(k))));
  // What is kept is every entry, as the server keeps them; only judging an item leaves out the invalid ones.
  const current = (): MatchDecision[] => (Array.isArray(store.read()) ? (store.read() as unknown[]) : preset).filter(isRec) as unknown as MatchDecision[];
  const judged = (entries: MatchDecision[]) => entries.filter(valid);

  const summary = (entries: MatchDecision[]): MatchReviewSummary => {
    const done = judged(entries);
    const tabs: Record<MatchState, number> = { decide: 0, recheck: 0, decided: 0, auto: 0, reference: 0 };
    for (const i of items) tabs[itemState(i, done).state]++;
    return { version: versionOf(entries), counts: tally(items, done), tabs, reviewed: null };
  };
  const views = (done: MatchDecision[], of?: (i: RawItem) => boolean) => items.filter(of ?? (() => true)).map((i) => itemView(i, done));
  const refuse = <T>(r: ReturnType<typeof failure>): MatchReviewOutcome<T> => r;

  return {
    offline: true,
    async load() {
      const entries = current();
      const done = judged(entries);
      return { ok: true, id: "offline", name: index.name, image: index.image, items: views(done), tree: index.tree, originTrees: index.originTrees, decisions: done, ...summary(entries) };
    },
    async text(key) {
      return named.has(key) && typeof texts[key] === "string" ? texts[key] : null;
    },
    async origin(): Promise<MatchReviewOutcome<MatchOrigin>> {
      return failure(403, "this page does not download files", { code: "page" });
    },
    async save(version, entry) {
      const entries = current();
      if (version !== versionOf(entries)) return refuse(failure(409, "the decisions changed elsewhere", { version: versionOf(entries) }));
      const clean = cleanDecision(entry);
      if (!clean) return refuse(failure(400, "a complete decision is required"));
      let found: { item: RawItem; full: MatchDecision } | null = null;
      for (const item of items.filter((i) => sameKey(clean, i))) {
        const full = completeDecision(clean, item);
        if (covers(full, item)) {
          found = { item, full };
          break;
        }
      }
      if (!found) return refuse(failure(422, "the decision does not match any item of this scan"));
      const saved: MatchDecision = { ...found.full, at: new Date().toISOString().replace(/\.\d+Z$/, "Z") };
      entries.push(saved);
      store.write(entries);
      const done = judged(entries);
      return { ok: true, ...summary(entries), entry: saved, item: itemView(found.item, done), items: views(done, (i) => sameKey(saved, i)) };
    },
    async undo(version) {
      const entries = current();
      if (version !== versionOf(entries)) return refuse(failure(409, "the decisions changed elsewhere", { version: versionOf(entries) }));
      const entry = entries.pop();
      if (!entry) return refuse(failure(400, "there is no decision to undo"));
      store.write(entries);
      const done = judged(entries);
      const item = itemOf(entry, items);
      return { ok: true, ...summary(entries), entry, item: item ? itemView(item, done) : null, items: views(done, (i) => sameKey(entry, i)) };
    },
    async importDecisions(raw): Promise<MatchReviewOutcome<MatchImported>> {
      if (raw.length > MAX_IMPORT_CHARS) return failure(413, "request too large");
      let list: unknown;
      try {
        list = JSON.parse(raw);
      } catch {
        return failure(400, "invalid JSON");
      }
      if (!Array.isArray(list) || list.some(malformed)) return failure(400, "not a decisions file");
      const fresh = list.map(cleanDecision).filter((d): d is MatchDecision => d !== null);
      if (!items.some((i) => fresh.some((d) => sameKey(d, i)))) return failure(422, "no decision in this file applies to this scan");
      const entries = current();
      const added = mergeDecisions(entries, fresh);
      if (added) store.write(entries);
      return { ok: true, added, skipped: list.length - fresh.length, ...summary(entries) };
    },
    async apply(): Promise<MatchApplied> {
      return failure(400, "this page cannot write the reviewed SBOM");
    },
  };
}

export type { MatchFile };
