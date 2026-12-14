// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * The pure half of the in-app source match review: which items a tab lists, how
 * two files line up, and what a decision must carry before it is saved. No DOM,
 * so it is covered by matches.test.ts.
 */
import type {
  MatchDecision,
  MatchDecisionKind,
  MatchFile,
  MatchItem,
  MatchLicenseClass,
  MatchState,
} from "./api";

/** The tabs of the screen, in order. Each item is in exactly one. */
export const MATCH_TABS: readonly MatchState[] = ["decide", "recheck", "decided", "auto", "reference"];

export function asTab(value: string | undefined): MatchState | null {
  return MATCH_TABS.find((t) => t === value) ?? null;
}

/** The tab to open when the address names none: where the work is. */
export function defaultTab(items: readonly MatchItem[]): MatchState {
  return (
    (["decide", "recheck"] as const).find((tab) => items.some((i) => i.state === tab)) ?? "decide"
  );
}

export type MatchSort = "lines" | "files" | "name";

export interface MatchFilter {
  query: string;
  /** Reasons to keep; empty keeps all. An item matches when it has any of them. */
  reasons: ReadonlySet<string>;
}

/** The lines a spec names, or null for a whole-file match. */
export function specLines(spec: string): number | null {
  if (!spec || spec === "all") return null;
  return ranges(spec).reduce((n, [a, b]) => n + b - a + 1, 0);
}

function ranges(spec: string): Array<[number, number]> {
  const out: Array<[number, number]> = [];
  for (const part of spec.split(",")) {
    const [a, b] = part.split("-");
    const lo = Number.parseInt(a, 10);
    const hi = Number.parseInt(b ?? a, 10);
    if (lo > 0 && hi >= lo) out.push([lo, hi]);
  }
  return out;
}

/**
 * How much of an item matched: whole files, or the matched lines of the partial
 * ones. A contest's files are candidates for one path, so the largest counts.
 */
export function matchedAmount(item: MatchItem): { whole: number; lines: number } {
  // Sorting and every row ask again; an item is replaced, never changed.
  let amount = AMOUNTS.get(item);
  if (!amount) AMOUNTS.set(item, (amount = amountOf(item)));
  return amount;
}

const AMOUNTS = new WeakMap<MatchItem, { whole: number; lines: number }>();

function amountOf(item: MatchItem): { whole: number; lines: number } {
  const per = item.files.map((f) => specLines(f.lines));
  const lines = per.map((n) => n ?? 0);
  if (item.kind === "contest") {
    return { whole: per.some((n) => n === null) ? 1 : 0, lines: Math.max(0, ...lines) };
  }
  return { whole: per.filter((n) => n === null).length, lines: lines.reduce((a, b) => a + b, 0) };
}

export function visibleItems(
  items: readonly MatchItem[],
  tab: MatchState,
  filter: MatchFilter,
  sort: MatchSort,
): MatchItem[] {
  const q = filter.query.trim().toLowerCase();
  const out = items.filter(
    (i) =>
      i.state === tab &&
      (filter.reasons.size === 0 || i.reasons.some((r) => filter.reasons.has(r))) &&
      (!q ||
        i.name.toLowerCase().includes(q) ||
        i.files.some((f) => f.path.toLowerCase().includes(q))),
  );
  const byName = (a: MatchItem, b: MatchItem) => a.name.localeCompare(b.name);
  return out.sort((a, b) => {
    if (sort === "name") return byName(a, b);
    if (sort === "files") return b.files.length - a.files.length || byName(a, b);
    // One file that several sources claim comes first: nothing settles it but a person.
    if ((a.kind === "contest") !== (b.kind === "contest")) return a.kind === "contest" ? -1 : 1;
    const x = matchedAmount(a);
    const y = matchedAmount(b);
    return y.whole - x.whole || y.lines - x.lines || byName(a, b);
  });
}

/** The versions of a group as one short label: the newest, and how many more. */
export function versionSummary(versions: Record<string, number>): { first: string; more: number } {
  const names = Object.keys(versions)
    .filter(Boolean)
    .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
  return { first: names[0] ?? "", more: Math.max(0, names.length - 1) };
}

/**
 * The key a shortcut reads. A letter is taken from the physical key, so it
 * still works while a Korean (or other) input method is on.
 */
export function shortcutKey(e: { key: string; code: string; shiftKey: boolean }): string {
  const letter = /^Key([A-Z])$/.exec(e.code)?.[1];
  return letter && !e.shiftKey ? letter.toLowerCase() : e.key;
}

/** List rows drawn at a time. */
export const LIST_PAGE = 200;

/** How many rows to draw: what was asked for, and always the chosen one. */
export function listLength(asked: number, selected: number): number {
  return Math.max(asked, Math.ceil((selected + 1) / LIST_PAGE) * LIST_PAGE);
}

/** An address from the match service, only when it is a web address. */
export function safeUrl(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : null;
  } catch {
    return null;
  }
}

// ---- comparing two files ----

/** The text of a file as lines, without the final empty one. */
export function textLines(text: string): string[] {
  const body = text.endsWith("\n") ? text.slice(0, -1) : text;
  return body ? body.split("\n").map((l) => l.replace(/\r$/, "")) : [];
}

/** The matched regions of a file of `total` lines; `all` and "" cover it. */
export function regionsOf(spec: string, total: number): Array<[number, number]> {
  const whole: Array<[number, number]> = total ? [[1, total]] : [];
  if (!spec || spec === "all") return whole;
  const out = ranges(spec)
    .filter(([a]) => a <= total)
    .map(([a, b]): [number, number] => [a, Math.min(b, total)]);
  return out.length ? out : whole;
}

export type CompareRow =
  /** a and b are 1-based line numbers; null pads the shorter side. `plain` is
   *  outside every region, `hit` matched with nothing to compare against. */
  | { kind: "line"; a: number | null; b: number | null; state: "plain" | "hit" | "same" | "diff" }
  | { kind: "region"; index: number; a: [number, number] | null; b: [number, number] | null; lines: number; differing: number }
  | { kind: "gap"; key: string; hiddenA: number; hiddenB: number };

/** Unmatched lines kept on each side of a region when the rest is folded. */
export const CONTEXT_LINES = 3;

export interface CompareOptions {
  oursSpec: string;
  origSpec: string;
  /** Show every line of both files. */
  showAll?: boolean;
  /** Folded stretches the reader opened, by `gap.key`. */
  expanded?: ReadonlySet<string>;
}

/**
 * Folds the long runs of identical lines inside one region, keeping
 * CONTEXT_LINES at each end of a run (beside a differing line or a region
 * edge). `prefix` keeps the keys of the folds unique across regions.
 */
function foldSame(rows: CompareRow[], prefix: string, showAll: boolean, expanded?: ReadonlySet<string>): CompareRow[] {
  if (showAll) return rows;
  const out: CompareRow[] = [];
  let i = 0;
  while (i < rows.length) {
    const first = rows[i];
    if (first.kind !== "line" || first.state !== "same") {
      out.push(first);
      i++;
      continue;
    }
    let j = i;
    while (j < rows.length) {
      const r = rows[j];
      if (r.kind !== "line" || r.state !== "same") break;
      j++;
    }
    const key = `${prefix}:${i}`;
    const hidden = j - i - 2 * CONTEXT_LINES;
    if (hidden <= 2 || expanded?.has(key)) {
      out.push(...rows.slice(i, j));
    } else {
      out.push(...rows.slice(i, i + CONTEXT_LINES));
      out.push({ kind: "gap", key, hiddenA: hidden, hiddenB: hidden });
      out.push(...rows.slice(j - CONTEXT_LINES, j));
    }
    i = j;
  }
  return out;
}

/** Where each matched region lies in the row list, for the section map: the
 *  header row up to (not including) the row after its last line. */
export function regionSpans(rows: readonly CompareRow[]): Array<{ index: number; from: number; to: number }> {
  const out: Array<{ index: number; from: number; to: number }> = [];
  rows.forEach((row, i) => {
    if (row.kind === "region") {
      out.push({ index: row.index, from: i, to: i + 1 });
      return;
    }
    const last = out[out.length - 1];
    // Lines of a region, and the folds inside it, extend it; unmatched lines
    // and the folds between regions end it.
    const inside = row.kind === "line" ? row.state !== "plain" : /^r\d+:/.test(row.key);
    if (last && last.to === i && inside) last.to = i + 1;
  });
  return out;
}

/**
 * Two files as one list of rows, with each matched region starting on the same
 * row of both. `orig` is null when the original cannot be shown.
 */
export function compareRows(
  ours: readonly string[],
  orig: readonly string[] | null,
  { oursSpec, origSpec, showAll = false, expanded }: CompareOptions,
): CompareRow[] {
  const mine = regionsOf(oursSpec, ours.length);
  const theirs = orig ? regionsOf(origSpec, orig.length) : [];
  const count = Math.max(mine.length, theirs.length);
  const out: CompareRow[] = [];
  const size = (r: [number, number] | undefined) => (r ? r[1] - r[0] + 1 : 0);

  // Unmatched lines [fromA, toA] and [fromB, toB]; either may be empty.
  const gap = (key: string, fromA: number, toA: number, fromB: number, toB: number) => {
    const na = Math.max(0, toA - fromA + 1);
    const nb = orig ? Math.max(0, toB - fromB + 1) : 0;
    if (!na && !nb) return;
    const row = (i: number, j: number) =>
      out.push({ kind: "line", a: i >= 0 && i < na ? fromA + i : null, b: j >= 0 && j < nb ? fromB + j : null, state: "plain" });
    const all = Math.max(na, nb);
    const head = key === "pre" ? 0 : CONTEXT_LINES;
    const tail = key === "post" ? 0 : CONTEXT_LINES;
    if (showAll || expanded?.has(key) || all <= head + tail + 2) {
      for (let k = 0; k < all; k++) row(k, k);
      return;
    }
    for (let k = 0; k < head; k++) row(k, k);
    out.push({ kind: "gap", key, hiddenA: Math.max(0, na - head - tail), hiddenB: Math.max(0, nb - head - tail) });
    for (let k = tail; k > 0; k--) row(na - k, nb - k);
  };

  let endA = 0;
  let endB = 0;
  for (let k = 0; k < count; k++) {
    const a = mine[k];
    const b = theirs[k];
    gap(k === 0 ? "pre" : `g${k}`, endA + 1, a ? a[0] - 1 : endA, endB + 1, b ? b[0] - 1 : endB);
    const rows: CompareRow[] = [];
    let differing = 0;
    const length = Math.max(size(a), size(b));
    for (let i = 0; i < length; i++) {
      const na = i < size(a) ? a![0] + i : null;
      const nb = i < size(b) ? b![0] + i : null;
      let state: "hit" | "same" | "diff" = "hit";
      if (orig) {
        state = na !== null && nb !== null && ours[na - 1] === orig[nb - 1] ? "same" : "diff";
        if (state === "diff") differing++;
      }
      rows.push({ kind: "line", a: na, b: nb, state });
    }
    out.push({ kind: "region", index: k, a: a ?? null, b: b ?? null, lines: length, differing });
    for (const r of foldSame(rows, `r${k}`, showAll, expanded)) out.push(r);
    // A region that sits earlier in the original than the one before it leaves
    // no lines between them to show.
    if (a) endA = Math.max(endA, a[1]);
    if (b) endB = Math.max(endB, b[1]);
  }
  gap("post", endA + 1, ours.length, endB + 1, orig?.length ?? 0);
  return out;
}

// ---- decisions ----

/** How a contest's candidate is named in a decision. */
export function choiceOf(file: MatchFile): string {
  return file.purl || file.name_key;
}

const CLASS_RANK: Record<MatchLicenseClass, number> = { unknown: 0, permissive: 1, weak: 2, strong: 3 };

/** The chosen candidate asks less of the reader than another one does. */
export function weakerChoice(item: MatchItem, index: number): boolean {
  const chosen = item.files[index];
  return Boolean(chosen) && item.files.some((f) => CLASS_RANK[f.class] > CLASS_RANK[chosen.class]);
}

/** A coincidence over this many files needs its reason. */
export const REASON_FILES = 5;

export interface DecisionFields {
  reason?: string;
  declaredAs?: string;
  version?: string;
}

export type FieldName = keyof DecisionFields;

/** Decisions that are saved at once, without a form. */
export function isOneStep(kind: MatchDecisionKind, item: MatchItem): boolean {
  return kind === "add" || kind === "later" || (kind === "coincidence" && item.kind === "contest");
}

export function requiredFields(kind: MatchDecisionKind, item: MatchItem): FieldName[] {
  if (kind === "ours" || kind === "origin") return ["reason"];
  if (kind === "declared") return ["declaredAs"];
  if (kind === "version") return ["version"];
  if (kind === "coincidence" && item.kind === "group" && item.files.length >= REASON_FILES) return ["reason"];
  return [];
}

export function missingFields(kind: MatchDecisionKind, item: MatchItem, fields: DecisionFields): FieldName[] {
  return requiredFields(kind, item).filter((name) => !fields[name]?.trim());
}

/** Which decisions apply to an item; the first is the primary one. */
export function decisionKinds(item: MatchItem): MatchDecisionKind[] {
  return item.kind === "contest"
    ? ["origin", "ours", "coincidence", "later"]
    : ["add", "ours", "coincidence", "declared", "version", "later"];
}

/** The entry to send, pinned to the item's files. The server fills the rest of an origin. */
export function buildEntry(
  item: MatchItem,
  kind: MatchDecisionKind,
  reviewer: string,
  fields: DecisionFields = {},
  candidate = 0,
): MatchDecision {
  const entry: MatchDecision = {
    decision: kind,
    reviewer: reviewer.trim(),
    files: item.files.map((f) => ({ key: f.rkey, alt: f.akey })),
  };
  if (item.kind === "contest") entry.contest = item.key;
  else entry.component = item.key;
  const reason = fields.reason?.trim();
  if (reason) entry.reason = reason;
  if (kind === "declared") entry.declared_as = fields.declaredAs?.trim();
  if (kind === "version") entry.version = fields.version?.trim();
  if (kind === "origin" && item.files[candidate]) entry.choice = choiceOf(item.files[candidate]);
  return entry;
}

/** The earlier decision of a changed item, ready to be saved again; null when
 *  it can no longer be (the chosen source is gone). */
export function repeatEntry(item: MatchItem, reviewer: string): MatchDecision | null {
  const old = item.previous?.decision;
  if (!old) return null;
  const candidate = old.decision === "origin" ? item.files.findIndex((f) => choiceOf(f) === old.choice) : 0;
  if (candidate < 0) return null;
  const entry = buildEntry(
    item,
    old.decision,
    reviewer,
    { reason: old.reason, declaredAs: old.declared_as, version: old.version },
    candidate,
  );
  return missingFields(old.decision, item, { reason: old.reason, declaredAs: old.declared_as, version: old.version }).length
    ? null
    : entry;
}

// ---- deciding several items at once ----

/** The decisions the bulk bar offers. */
export const BULK_KINDS = ["coincidence", "ours", "later", "add"] as const;
export type BulkKind = (typeof BULK_KINDS)[number];

/** Tabs whose items can be ticked: only those that still wait for a decision. */
export function canSelectIn(tab: MatchState): boolean {
  return tab === "decide" || tab === "recheck";
}

/** The key a ticked item is kept under. */
export function itemKey(item: MatchItem): string {
  return `${item.kind}:${item.id}`;
}

/** The items between two rows of a list, both included, whichever comes first. */
export function rangeBetween(list: readonly MatchItem[], from: string, to: string): MatchItem[] {
  const a = list.findIndex((i) => itemKey(i) === from);
  const b = list.findIndex((i) => itemKey(i) === to);
  if (b < 0) return [];
  if (a < 0) return [list[b]];
  return list.slice(Math.min(a, b), Math.max(a, b) + 1);
}

/** An item whose license, or one of its candidates', carries a copyleft obligation. */
export function isCopyleft(item: MatchItem): boolean {
  const strict = (c: MatchLicenseClass | undefined) => c === "strong" || c === "weak";
  return item.reasons.includes("copyleft") || strict(item.class) || Boolean(item.classes?.some(strict));
}

/** Decisions saved by one bulk action at most; the rest stay ticked for the next. */
export const BULK_MAX = 200;

export interface BulkPlan {
  /** What the decision fits, in list order. */
  eligible: MatchItem[];
  /** The first BULK_MAX of them: what this save is taken on. */
  batch: MatchItem[];
  /** Files several sources claim, whose licenses ask different things. */
  differs: number;
  /** Items the decision does not exist for (a contest cannot be "added"). */
  unsupported: number;
  /** Of the batch, those under a copyleft license. */
  copyleft: number;
  /** Whether the reason is left out, may be given, or must be given. */
  reason: "none" | "optional" | "required";
}

/** Which of the ticked items a bulk decision is taken on, and which it leaves out. */
export function bulkPlan(items: readonly MatchItem[], kind: BulkKind): BulkPlan {
  const eligible: MatchItem[] = [];
  let differs = 0;
  let unsupported = 0;
  for (const item of items) {
    if (!canSelectIn(item.state)) continue;
    if (item.kind === "contest" && item.differs) differs++;
    else if (!decisionKinds(item).includes(kind)) unsupported++;
    else eligible.push(item);
  }
  const needs = eligible.some((i) => requiredFields(kind, i).includes("reason"));
  return {
    eligible,
    batch: eligible.slice(0, BULK_MAX),
    differs,
    unsupported,
    copyleft: eligible.slice(0, BULK_MAX).filter(isCopyleft).length,
    reason: needs ? "required" : kind === "ours" || kind === "coincidence" ? "optional" : "none",
  };
}

function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") {
    const o = value as Record<string, unknown>;
    return `{${Object.keys(o)
      .filter((k) => o[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${stable(o[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

/** Whether two saved entries are the same one: the same fields and values. */
export function sameEntry(a: MatchDecision, b: MatchDecision): boolean {
  return stable(a) === stable(b);
}

/** The saved decisions end with exactly these entries, in this order: what a bulk Undo may take back. */
export function endsWithEntries(decisions: readonly MatchDecision[], entries: readonly MatchDecision[]): boolean {
  if (!entries.length || entries.length > decisions.length) return false;
  const tail = decisions.slice(decisions.length - entries.length);
  return entries.every((e, i) => stable(e) === stable(tail[i]));
}

/** Whether the carry-over banner is worth showing: an earlier scan with at least one decision that still holds. */
export function carryWorthOffering(offer: { from: unknown; usable: number } | null | undefined): boolean {
  return Boolean(offer && offer.from && offer.usable > 0);
}

/** Whether the offer has anything to tell the reviewer: decisions to carry, or earlier
 *  decisions that cannot be carried and need another look here. */
export function carryNoteWorth(offer: { from: unknown; usable: number; needsRecheck: number } | null | undefined): boolean {
  return Boolean(offer && offer.from && (offer.usable > 0 || offer.needsRecheck > 0));
}

/** Whether a saved entry names the item. */
export function namesItem(entry: MatchDecision, item: MatchItem): boolean {
  if (item.kind === "contest") return entry.contest === item.key;
  if (entry.contest || entry.component !== item.key) return false;
  // Another group has this key: the pinned files say which of the two it was.
  if (!item.shared || !entry.files?.length) return true;
  return entry.files.some((p) => item.files.some((f) => f.rkey === p.key || (f.akey !== "" && f.akey === p.alt)));
}

export function sameItem(a: MatchItem, b: MatchItem): boolean {
  return a.kind === b.kind && a.id === b.id;
}

/** The name an entry is about, for the line that offers to undo it. */
export function entryName(entry: MatchDecision, items: readonly MatchItem[]): string {
  const item = items.find((i) => namesItem(entry, i));
  const name = item?.name ?? entry.component ?? entry.contest ?? "";
  return item?.kind === "contest" ? (name.split("/").pop() ?? name) : name;
}

/** Marked later, and so still waiting. */
export function isMarkedLater(item: MatchItem): boolean {
  return item.decision?.decision === "later";
}

/**
 * Where to go once the current item has been dealt with: the next one of the
 * list as it was shown, preferring those not marked later, else the one before.
 */
export function nextKey(list: readonly MatchItem[], current: MatchItem): string | undefined {
  const at = list.findIndex((i) => sameItem(i, current));
  const rest = at < 0 ? list : [...list.slice(at + 1), ...list.slice(0, at).reverse()];
  return (rest.find((i) => !isMarkedLater(i)) ?? rest[0])?.id;
}

/** How many of the items that needed a decision have one. */
export function decidedProgress(counts: { decide: number; total: number }): { done: number; total: number } | null {
  if (counts.total <= 0) return null;
  return { done: Math.min(counts.total, Math.max(0, counts.total - counts.decide)), total: counts.total };
}

/** The decisions file offered for download, in the format the CLI takes. */
export function decisionsFile(decisions: readonly MatchDecision[]): string {
  return `${JSON.stringify(decisions, null, 2)}\n`;
}

// ---- reviewer ----

export const REVIEWER_KEY = "bomlens.reviewer";

export function readReviewer(): string {
  try {
    return (window.localStorage.getItem(REVIEWER_KEY) ?? "").trim();
  } catch {
    return "";
  }
}

/** Keeps the name for next time; an empty one is never kept. */
export function saveReviewer(name: string): string {
  const clean = name.trim().slice(0, 200);
  if (clean) {
    try {
      window.localStorage.setItem(REVIEWER_KEY, clean);
    } catch {
      /* storage may be off; the name still holds for this visit */
    }
  }
  return clean;
}

// ---- source trees ----

export interface TreeNode {
  name: string;
  path: string;
  dir: boolean;
  children: TreeNode[];
}

/** Paths as folders and files, folders first. */
export function pathTree(paths: readonly string[]): TreeNode[] {
  const root: TreeNode = { name: "", path: "", dir: true, children: [] };
  const index = new Map<string, TreeNode>();
  for (const path of paths) {
    const parts = path.split("/").filter(Boolean);
    let parent = root;
    parts.forEach((name, i) => {
      const at = parts.slice(0, i + 1).join("/");
      const dir = i < parts.length - 1;
      const key = `${dir ? "d" : "f"}:${at}`;
      let node = index.get(key);
      if (!node) {
        node = { name, path: at, dir, children: [] };
        index.set(key, node);
        parent.children.push(node);
      }
      parent = node;
    });
  }
  const sort = (nodes: TreeNode[]) => {
    nodes.sort((a, b) => Number(b.dir) - Number(a.dir) || a.name.localeCompare(b.name));
    nodes.forEach((n) => sort(n.children));
  };
  sort(root.children);
  return root.children;
}
