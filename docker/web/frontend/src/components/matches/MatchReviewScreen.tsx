// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import {
  CheckCircleIcon,
  CodeSquareIcon,
  DownloadIcon,
  InfoIcon,
  PersonIcon,
  UploadIcon,
} from "@primer/octicons-react";
import { ActionList, ActionMenu, Button, LinkButton, ProgressBar, Spinner } from "@primer/react";
import { Blankslate } from "@primer/react/experimental";
import { type ReactNode, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useTranslation } from "react-i18next";

import {
  type DoneEvent,
  fileUrl,
  type MatchCarryOffer,
  type MatchDecision,
  type MatchDecisionKind,
  type MatchDecisionSaved,
  type MatchItem,
  type MatchReviewData,
  type MatchState,
} from "@/lib/api";
import { IS_STATIC_DEMO } from "@/lib/demo";
import { useFormatNumber } from "@/lib/format";
import { reviewedSbomName, reviewPage } from "@/lib/matchReview";
import {
  asTab,
  BULK_KINDS,
  type BulkKind,
  bulkPlan,
  buildEntry,
  canSelectIn,
  decidedProgress,
  type DecisionFields,
  decisionKinds,
  decisionsFile,
  defaultTab,
  carryNoteWorth,
  carryWorthOffering,
  endsWithEntries,
  entryName,
  isOneStep,
  itemKey,
  MATCH_TABS,
  type MatchSort,
  namesItem,
  nextKey,
  rangeBetween,
  readReviewer,
  repeatEntry,
  sameItem,
  saveReviewer,
  shortcutKey,
  visibleItems,
} from "@/lib/matches";
import { newHash, type RouteQuery, scanHash } from "@/lib/route";

import { useDecisionText } from "./labels";
import { type DetailView, FRESH_VIEW, MatchDetail } from "./MatchDetail";
import { BulkBar } from "./MatchBulk";
import { ApplyDialog, BulkDialog, DecisionDialog, HelpDialog, ReviewerDialog } from "./MatchDialogs";
import { MatchList } from "./MatchList";
import { MatchTabs } from "./MatchTabs";
import { useMatchSource } from "./useMatchSource";
import "./matches.css";

/** The result header puts the screen's actions into this element. */
export const MATCH_ACTIONS_SLOT = "bl-match-actions";

/** The banner is put away for the rest of the browser session, per scan. */
const carryKey = (scanId: string) => `bomlens.matchCarryDismissed.${scanId}`;
function carryDismissed(scanId: string): boolean {
  try {
    return window.sessionStorage.getItem(carryKey(scanId)) === "1";
  } catch {
    return false;
  }
}
function rememberCarryDismissed(scanId: string) {
  try {
    window.sessionStorage.setItem(carryKey(scanId), "1");
  } catch {
    /* the banner then comes back on the next visit */
  }
}

type Load = { status: "loading" } | { status: "none" } | { status: "error" } | { status: "ready"; data: MatchReviewData };

type OpenDialog =
  /** The item and, for a contest, the candidate as they were when it opened. */
  | { type: "decide"; kind: MatchDecisionKind; item: MatchItem; candidate: number }
  /** The reviewer's name, then what was asked for, of the item it was asked on. */
  | { type: "name"; then?: MatchDecisionKind | "repeat"; item?: MatchItem; candidate?: number; bulk?: BulkKind }
  /** One decision on every ticked item that it fits. */
  | { type: "bulk"; kind: BulkKind }
  | { type: "apply" }
  | { type: "help" };

interface Made {
  file: string;
  matched: number;
  leftOut: number;
  pending: number;
  components: number;
}

const EMPTY_KEYS: ReadonlySet<string> = new Set();

/** Keys the screen answers to that decide something. */
const DECIDE_KEYS: Record<string, MatchDecisionKind> = {
  a: "add",
  o: "ours",
  x: "coincidence",
  l: "later",
  d: "declared",
  v: "version",
};

/**
 * The review of a scan's source matches. The address names the tab and the item
 * (`#/scan/<id>/matches/<item>?tab=…`), so back, forward and a shared link work;
 * decisions are saved on the server as they are made.
 */
export function MatchReviewScreen({
  result,
  scanId,
  item: routeItem,
  query,
  onNavigate,
  onResultPatch,
  fallback,
}: {
  result: DoneEvent;
  scanId: string;
  item?: string;
  query?: RouteQuery;
  /** Put a tab and an item in the address; `replace` keeps them out of history. */
  onNavigate: (item: string | undefined, tab: MatchState, replace: boolean) => void;
  /** `scanId` names the scan the patch is for: an answer can arrive late. */
  onResultPatch?: (patch: Partial<DoneEvent>, scanId?: string) => void;
  /** Shown for a scan that kept no data for this screen. */
  fallback: ReactNode;
}) {
  const { t, i18n } = useTranslation();
  const fmt = useFormatNumber();
  const decisionText = useDecisionText();
  const source = useMatchSource(scanId);
  const [load, setLoad] = useState<Load>({ status: "loading" });
  const [reviewer, setReviewer] = useState(readReviewer);
  const [search, setSearch] = useState("");
  const [reasons, setReasons] = useState<ReadonlySet<string>>(new Set());
  const [sort, setSort] = useState<MatchSort>("lines");
  // Long code lines wrap unless the reader chose to scroll sideways, for the whole visit.
  const [wrapLines, setWrapLines] = useState(true);
  const [listHidden, setListHidden] = useState(() => window.matchMedia("(max-width: 1023px)").matches);
  const [viewState, setView] = useState<DetailView & { key: string }>({ ...FRESH_VIEW, key: "" });
  const [dialog, setDialog] = useState<OpenDialog | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [made, setMade] = useState<Made | null>(null);
  /** A decision was saved in this visit, so the list's foot names it. */
  const [justSaved, setJustSaved] = useState(false);
  const [announcement, setAnnouncement] = useState("");
  /** Decisions an earlier scan of the same project saved, when this source can carry them over. */
  const [carryOffer, setCarryOffer] = useState<MatchCarryOffer | null>(null);
  const [carryHidden, setCarryHidden] = useState(() => carryDismissed(scanId));
  /** A carry was made in this tab: the items left over are then the ones the banner already named. */
  const [carriedHere, setCarriedHere] = useState(false);
  /** Ticked rows of one tab; another tab starts with none. */
  const [ticked, setTicked] = useState<{ tab: MatchState; keys: ReadonlySet<string> }>({ tab: "decide", keys: new Set() });
  const [bulkProgress, setBulkProgress] = useState<{ done: number; total: number } | null>(null);
  /** The last bulk decision, for taking all of it back at once. */
  const [bulk, setBulk] = useState<{ entries: MatchDecision[]; what: string } | null>(null);
  const cancelBulk = useRef(false);
  /** Counts the changes made here, so a late answer of an earlier one is let go. */
  const changes = useRef(0);
  const [progressSaid, setProgressSaid] = useState("");
  const anchor = useRef<string | null>(null);
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const splitRef = useRef<HTMLDivElement>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  // An answer from the server can arrive after the reader has left.
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  /** Loads again; answers with the saved decisions, or null when they could not be read. */
  const reload = useCallback(async (stale?: () => boolean): Promise<MatchDecision[] | null> => {
    const got = await source.load();
    if (!alive.current || stale?.()) return null;
    if (got.ok) setLoad({ status: "ready", data: got });
    else setLoad({ status: got.code === "no_review_data" ? "none" : "error" });
    return got.ok ? got.decisions : null;
  }, [source]);
  useEffect(() => {
    void reload();
  }, [reload]);

  /** Asks again what could be carried over; nothing is shown when the source has no such feature or it fails. */
  const refreshCarry = useCallback(async () => {
    if (!source.carryOffer || IS_STATIC_DEMO) return;
    const got = await source.carryOffer();
    if (alive.current) setCarryOffer(got.ok ? got : null);
  }, [source]);
  // What an earlier scan can still give changes with every decision made here.
  const savedVersion = load.status === "ready" ? load.data.version : null;
  useEffect(() => {
    void refreshCarry();
  }, [refreshCarry, savedVersion]);

  const data = load.status === "ready" ? load.data : null;
  // Undo may take back only what the bulk saved: still the last entries, and nothing else.
  const bulkLive = bulk && data && endsWithEntries(data.decisions, bulk.entries) ? bulk : null;

  // The sidebar counter and the Overview follow the saved decisions.
  useEffect(() => {
    if (!data || !result.scanoss) return;
    if (JSON.stringify(result.scanoss.counts) === JSON.stringify(data.counts)) return;
    onResultPatch?.({ scanoss: { ...result.scanoss, counts: data.counts } }, scanId);
  }, [data, result.scanoss, onResultPatch, scanId]);

  useEffect(() => setSlot(document.getElementById(MATCH_ACTIONS_SLOT)), [load.status]);

  // The list and the detail fill what is left of the window, each scrolling.
  // Anything above them that grows or goes changes the page's size.
  const ready = Boolean(data?.items.length);
  useLayoutEffect(() => {
    if (!ready) return;
    const fit = () => {
      const el = splitRef.current;
      if (!el) return;
      const top = el.getBoundingClientRect().top + window.scrollY;
      const height = `${Math.max(480, window.innerHeight - top - 16)}px`;
      if (el.style.height !== height) el.style.height = height;
    };
    fit();
    const observer = new ResizeObserver(fit);
    observer.observe(document.body);
    if (rootRef.current) observer.observe(rootRef.current);
    window.addEventListener("resize", fit);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", fit);
    };
  }, [ready]);

  const items = useMemo(() => data?.items ?? [], [data]);
  const tab: MatchState =
    asTab(query?.tab) ?? items.find((i) => i.id === routeItem)?.state ?? defaultTab(items);
  const visible = useMemo(
    () => visibleItems(items, tab, { query: search, reasons }, sort),
    [items, tab, search, reasons, sort],
  );
  const fileCount = useMemo(() => new Set(items.flatMap((i) => i.files.map((f) => f.path))).size, [items]);
  const selected = visible.find((i) => i.id === routeItem) ?? visible[0] ?? null;
  const viewKey = selected ? `${selected.kind}:${selected.id}` : "";
  const view: DetailView = viewState.key === viewKey ? viewState : FRESH_VIEW;
  const patchView = (patch: Partial<DetailView>) =>
    setView({ ...view, ...patch, aim: "region" in patch || "file" in patch ? view.aim + 1 : view.aim, key: viewKey });

  const go = (item: string | undefined, to: MatchState = tab) => onNavigate(item, to, true);

  // Where the reader is, to tell whether they moved while a request was out.
  const place = useRef("");
  place.current = `${tab}:${viewKey}`;
  const patchCounts = (counts: MatchReviewData["counts"]) =>
    result.scanoss && onResultPatch?.({ scanoss: { ...result.scanoss, counts } }, scanId);

  const errorText = (res: { status: number }, fallbackKey: string) =>
    t(
      `matches.error.${
        res.status === 0 ? "network" : res.status === 413 ? "tooLarge" : res.status === 422 ? "noMatch" : fallbackKey
      }`,
    );

  const failed = (res: { status: number }, fallbackKey: string) => {
    if (res.status === 409) {
      setDialog(null);
      setNotice(t("matches.error.conflict"));
      void reload();
      return;
    }
    const text = errorText(res, fallbackKey);
    if (dialog) setError(text);
    else setNotice(text);
  };

  const merge = (res: MatchDecisionSaved, undone: boolean) =>
    setLoad((was) => {
      if (was.status !== "ready") return was;
      const d = was.data;
      return {
        status: "ready",
        data: {
          ...d,
          version: res.version,
          counts: res.counts,
          tabs: res.tabs,
          reviewed: res.reviewed,
          items: d.items.map((i) => (res.items ?? (res.item ? [res.item] : [])).find((n) => sameItem(i, n)) ?? i),
          decisions: undone ? d.decisions.slice(0, -1) : [...d.decisions, res.entry],
        },
      };
    });

  /** Several answers in a row, in the order they came, as one change of the data. */
  const mergeAll = (list: MatchDecisionSaved[], undone: boolean) => {
    if (!list.length) return;
    const last = list[list.length - 1];
    setLoad((was) => {
      if (was.status !== "ready") return was;
      const d = was.data;
      const changed = new Map<string, MatchItem>();
      for (const res of list) for (const n of res.items ?? (res.item ? [res.item] : [])) changed.set(itemKey(n), n);
      return {
        status: "ready",
        data: {
          ...d,
          version: last.version,
          counts: last.counts,
          tabs: last.tabs,
          reviewed: last.reviewed,
          items: d.items.map((i) => changed.get(itemKey(i)) ?? i),
          decisions: undone ? d.decisions.slice(0, d.decisions.length - list.length) : [...d.decisions, ...list.map((r) => r.entry)],
        },
      };
    });
  };

  const submit = async (entry: MatchDecision, item: MatchItem) => {
    if (!data || busy) return;
    changes.current++;
    setBulk(null);
    setBusy(true);
    setError(null);
    setNotice(null);
    const from = place.current;
    const res = await source.save(data.version, entry);
    if (res.ok) patchCounts(res.counts);
    if (!alive.current) return;
    setBusy(false);
    if (!res.ok) return failed(res, "save");
    const next = nextKey(visible, item);
    merge(res, false);
    setDialog(null);
    setJustSaved(true);
    setAnnouncement(t("matches.saved.one", { name: entryName(res.entry, items), what: decisionText(res.entry) }));
    if (place.current !== from) return;
    setView({ ...FRESH_VIEW, key: "" });
    go(next);
  };

  /** A decision taken on `item`, under `who`. */
  const run = (kind: MatchDecisionKind, who: string, item: MatchItem, candidate: number) => {
    // A decision is not replaced by a mark: just move on.
    if (kind === "later" && item.state === "decided") return go(nextKey(visible, item));
    if (isOneStep(kind, item)) {
      const fields = kind === "add" ? { reason: t("matches.addReason") } : {};
      void submit(buildEntry(item, kind, who, fields, candidate), item);
      return;
    }
    setError(null);
    setDialog({ type: "decide", kind, item, candidate });
  };
  const repeat = (who: string, item: MatchItem) => {
    const entry = repeatEntry(item, who);
    if (entry) void submit(entry, item);
  };
  const decide = (kind: MatchDecisionKind) => {
    if (busy || !selected) return;
    if (!reviewer) setDialog({ type: "name", then: kind, item: selected, candidate: view.file });
    else run(kind, reviewer, selected, view.file);
  };

  /** Takes back the last decision, or, after a bulk decision and unless `one`, all of it. */
  const undo = async (one = false) => {
    if (!data?.decisions.length || busy) return;
    changes.current++;
    if (bulkLive && !one) return void undoBulk(bulkLive);
    setBusy(true);
    setNotice(null);
    const from = place.current;
    const res = await source.undo(data.version);
    if (res.ok) patchCounts(res.counts);
    if (!alive.current) return;
    setBusy(false);
    if (!res.ok) return failed(res, "save");
    merge(res, true);
    if (bulkLive) setBulk(bulkLive.entries.length > 1 ? { ...bulkLive, entries: bulkLive.entries.slice(0, -1) } : null);
    setJustSaved(false);
    setAnnouncement(t("matches.saved.undone", { name: entryName(res.entry, items) }));
    if (place.current !== from) return;
    setView({ ...FRESH_VIEW, key: "" });
    if (res.item) {
      setSearch("");
      setReasons(new Set());
      go(res.item.id, res.item.state);
    }
  };

  /** Where the focus goes once a bulk save or undo is over: the chosen row of the list. */
  const focusRow = () =>
    window.setTimeout(
      () =>
        (splitRef.current?.querySelector<HTMLElement>('.bl-mr-item[aria-current="true"]') ?? searchRef.current)?.focus(),
      60,
    );

  /** Keeps a bulk for Undo only when the saved decisions, as the server now has them, still end with its entries. */
  const settleBulk = async (entries: MatchDecision[], what: string) => {
    const mine = ++changes.current;
    const decisions = await reload(() => changes.current !== mine);
    if (!alive.current || changes.current !== mine) return;
    setBulk(decisions && endsWithEntries(decisions, entries) ? { entries, what } : null);
  };

  /** Takes back exactly the bulk's own decisions, newest first, each on the version the last one made. */
  const undoBulk = async (b: { entries: MatchDecision[]; what: string }) => {
    if (!data || busy) return;
    if (!endsWithEntries(data.decisions, b.entries)) return setBulk(null);
    changes.current++;
    const n = b.entries.length;
    setBusy(true);
    setNotice(null);
    let version = data.version;
    const done: MatchDecisionSaved[] = [];
    let refused: { status: number } | null = null;
    for (let i = 0; i < n; i++) {
      const res = await source.undo(version);
      if (!alive.current) return;
      if (!res.ok) {
        refused = res;
        break;
      }
      version = res.version;
      done.push(res);
    }
    if (done.length) patchCounts(done[done.length - 1].counts);
    mergeAll(done, true);
    setBusy(false);
    setJustSaved(false);
    if (refused) {
      setNotice(
        refused.status === 409
          ? t("matches.bulk.undoConflict", { done: fmt(done.length), total: fmt(n) })
          : t("matches.bulk.undoFailed", { done: fmt(done.length), total: fmt(n), why: errorText(refused, "save") }),
      );
      const rest = b.entries.slice(0, n - done.length);
      setBulk(null);
      if (rest.length) void settleBulk(rest, b.what);
      else void reload();
      return;
    }
    setBulk(null);
    setAnnouncement(t("matches.bulk.undone", { count: n, n: fmt(n) }));
    focusRow();
  };

  // ---- ticked rows and deciding them together ----
  const canSelect = canSelectIn(tab) && !IS_STATIC_DEMO;
  // Another tab starts with nothing ticked, and coming back does not bring the choice back.
  if (ticked.tab !== tab) setTicked({ tab, keys: EMPTY_KEYS });
  const keys = ticked.tab === tab ? ticked.keys : EMPTY_KEYS;
  const tickedItems = useMemo(
    () => (keys.size ? items.filter((i) => i.state === tab && keys.has(itemKey(i))) : []),
    [items, tab, keys],
  );
  const hiddenTicked = useMemo(() => {
    const shown = new Set(visible.map(itemKey));
    return tickedItems.filter((i) => !shown.has(itemKey(i))).length;
  }, [tickedItems, visible]);
  const eligibleCounts = useMemo(
    () => Object.fromEntries(BULK_KINDS.map((k) => [k, bulkPlan(tickedItems, k).eligible.length])) as Record<BulkKind, number>,
    [tickedItems],
  );
  /** Changes the ticks of this tab from what they are when the change is made. */
  const changeKeys = (change: (was: Set<string>) => void) =>
    setTicked((was) => {
      const next = new Set(was.tab === tab ? was.keys : EMPTY_KEYS);
      change(next);
      return { tab, keys: next };
    });
  const toggle = (item: MatchItem, shift: boolean) => {
    if (busy) return;
    const key = itemKey(item);
    const from = anchor.current;
    anchor.current = key;
    changeKeys((next) => {
      const on = !next.has(key);
      const group = shift && from ? rangeBetween(visible, from, key) : [item];
      for (const i of group) {
        if (on) next.add(itemKey(i));
        else next.delete(itemKey(i));
      }
    });
  };
  const toggleAll = () => {
    if (busy) return;
    changeKeys((next) => {
      if (visible.every((i) => next.has(itemKey(i)))) visible.forEach((i) => next.delete(itemKey(i)));
      else visible.forEach((i) => next.add(itemKey(i)));
    });
  };
  const askBulk = (kind: BulkKind) => {
    if (busy) return;
    setError(null);
    setDialog(reviewer ? { type: "bulk", kind } : { type: "name", bulk: kind });
  };

  /** One save after another: each answer carries the version the next must name. */
  const applyBulk = async (kind: BulkKind, fields: DecisionFields) => {
    if (!data || busy || !reviewer) return;
    const plan = bulkPlan(tickedItems, kind);
    const total = plan.batch.length;
    if (!total) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    setBulk(null);
    changes.current++;
    cancelBulk.current = false;
    setDialog(null);
    setBulkProgress({ done: 0, total });
    setProgressSaid("");
    // The menu button is replaced by Cancel: the focus goes there.
    window.setTimeout(() => splitRef.current?.querySelector<HTMLElement>('[data-testid="match-bulk-cancel"]')?.focus(), 50);
    let version = data.version;
    const done: MatchDecisionSaved[] = [];
    const saved = new Set<string>();
    let refused: { status: number } | null = null;
    let stopped = false;
    for (const item of plan.batch) {
      if (cancelBulk.current) {
        stopped = true;
        break;
      }
      const extra = kind === "add" ? { reason: t("matches.addReason") } : kind === "later" ? {} : fields;
      const res = await source.save(version, buildEntry(item, kind, reviewer, extra));
      if (!alive.current) return;
      if (!res.ok) {
        refused = res;
        break;
      }
      version = res.version;
      done.push(res);
      saved.add(itemKey(item));
      setBulkProgress({ done: done.length, total });
      if (done.length % 25 === 0) {
        setProgressSaid(t("matches.bulk.progress", { done: fmt(done.length), total: fmt(total) }));
      }
    }
    if (done.length) patchCounts(done[done.length - 1].counts);
    mergeAll(done, false);
    setBusy(false);
    setBulkProgress(null);
    setProgressSaid("");
    setDialog(null);
    // What was saved leaves the choice. Whatever was not saved stays ticked: what a
    // stopped or refused save did not reach, what this size of save left over, and
    // what the decision does not apply to.
    setTicked((was) => ({ tab: was.tab, keys: new Set([...was.keys].filter((k) => !saved.has(k))) }));
    const entries = done.map((r) => r.entry);
    const what = t(`matches.done.${kind}`);
    setJustSaved(done.length > 0 && !refused);
    if (refused) {
      setNotice(
        refused.status === 409
          ? t("matches.bulk.partialConflict", { done: fmt(done.length), total: fmt(total) })
          : t("matches.bulk.partial", { done: fmt(done.length), total: fmt(total), why: errorText(refused, "save") }),
      );
      // The refused save may still have reached the server: Undo is offered only once the decisions are read again.
      setBulk(null);
      if (entries.length) void settleBulk(entries, what);
      else void reload();
      return;
    }
    if (entries.length) setBulk({ entries, what });
    if (stopped) setNotice(t("matches.bulk.cancelled", { done: fmt(done.length), total: fmt(total) }));
    else setAnnouncement(t("matches.bulk.decided", { count: done.length, n: fmt(done.length) }));
    focusRow();
  };

  const importFile = async (file: File) => {
    setNotice(null);
    setBulk(null);
    changes.current++;
    const res = await source.importDecisions(await file.text());
    if (!alive.current) return;
    if (!res.ok) {
      const key = res.status === 422 ? "noMatch" : res.status === 400 || res.status === 413 ? "invalid" : "import";
      setNotice(t(`matches.error.${key}`));
      return;
    }
    setNotice(t("matches.imported", { added: fmt(res.added), skipped: fmt(res.skipped) }));
    await reload();
  };

  const carryOver = async () => {
    if (!data || busy || !source.carry || !carryOffer?.from) return;
    setNotice(null);
    setBusy(true);
    changes.current++;
    const res = await source.carry(data.version, carryOffer.from.id);
    if (!alive.current) return;
    setBusy(false);
    setBulk(null);
    if (!res.ok) {
      if (res.code === "carry_source_changed") setNotice(t("matches.carry.sourceChanged"));
      else if (res.status === 409) setNotice(t("matches.error.conflict"));
      else setNotice(errorText(res, "carry"));
      void reload();
      void refreshCarry();
      return;
    }
    const n = res.entries.length;
    setAnnouncement(t("matches.carry.done", { count: n, n: fmt(n), version: res.from.id }));
    setCarryOffer(null);
    setCarriedHere(true);
    // Undo all takes back these entries, and only while they are still the last ones saved.
    if (n) await settleBulk(res.entries, t("matches.carry.what", { version: res.from.id }));
    else await reload();
  };

  const dismissCarry = () => {
    rememberCarryDismissed(scanId);
    setCarryHidden(true);
  };

  const exportFile = () => {
    if (!data) return;
    const url = URL.createObjectURL(new Blob([decisionsFile(data.decisions)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "snippet-decisions.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const make = async () => {
    if (!data || busy) return;
    setBusy(true);
    setError(null);
    const res = await source.apply(data.version);
    if (res.ok) {
      const scanoss = result.scanoss && { ...result.scanoss, counts: res.counts };
      onResultPatch?.({ results: res.results, scanoss }, scanId);
    }
    if (!alive.current) return;
    setBusy(false);
    if (!res.ok) return failed(res, res.code === "no_sbom" ? "noSbom" : "apply");
    setLoad({ status: "ready", data: { ...data, version: res.version, counts: res.counts, tabs: res.tabs, reviewed: res.reviewed } });
    setMade(res);
    setDialog(null);
    setNotice(null);
  };

  const onKey = (e: KeyboardEvent) => {
    if (!data || e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented || e.isComposing) return;
    const el = e.target instanceof Element ? e.target : null;
    // The keys belong to this screen. With the focus in the navigation or the
    // top bar they do nothing; on the screen's actions in the result header,
    // only those that decide nothing work.
    const root = rootRef.current;
    // The page title counts as the screen: the app puts the focus there on arrival.
    const inScreen =
      !el || !root || root.contains(el) || el.contains(root) || el.matches(".bl-result-title");
    if (!inScreen && !el.closest(`#${MATCH_ACTIONS_SLOT}`)) return;
    if (el?.closest("input:not([type=radio]):not([type=checkbox]), textarea, select, [contenteditable='true']")) return;
    // A dialog or a menu has the keyboard while it is open.
    if (document.querySelector('[role="dialog"], [role="alertdialog"], [role="menu"]')) return;
    const take = () => {
      e.preventDefault();
      e.stopPropagation();
    };
    const key = shortcutKey(e);
    if (key === "?") {
      take();
      setDialog({ type: "help" });
      return;
    }
    if (key === "/") {
      take();
      setListHidden(false);
      window.setTimeout(() => searchRef.current?.focus(), 0);
      return;
    }
    const inList = Boolean(el?.closest(".bl-mr-rows"));
    if (key === "j" || key === "k" || (inList && (key === "ArrowDown" || key === "ArrowUp"))) {
      take();
      if (!visible.length) return;
      const step = key === "j" || key === "ArrowDown" ? 1 : -1;
      const at = selected ? visible.findIndex((i) => sameItem(i, selected)) : -1;
      const to = visible[Math.max(0, Math.min(visible.length - 1, at + step))];
      go(to.id);
      // The keyboard stays on the row it moved to.
      if (inList) {
        window.setTimeout(() => splitRef.current?.querySelector<HTMLElement>('.bl-mr-item[aria-current="true"]')?.focus(), 0);
      }
      return;
    }
    if (key === "u") {
      if (!inScreen) return;
      take();
      void undo(true);
      return;
    }
    if (!selected) return;
    const contest = selected.kind === "contest";
    if (key === "n" || key === "p") {
      take();
      patchView({ tab: "compare", region: view.region + (key === "n" ? 1 : -1) });
      return;
    }
    if ((key === "[" || key === "]") && !contest) {
      take();
      const n = selected.files.length;
      patchView({ tab: "compare", region: 0, file: (view.file + (key === "]" ? 1 : -1) + n) % n });
      return;
    }
    const open = selected.state !== "decided" || view.changing;
    // On a tick box that is not the open item's own, the decision keys do nothing:
    // they would decide the open item while the reader is working on another row.
    const onTick = Boolean(el?.matches('input[type="checkbox"]'));
    const ownTick = Boolean(el?.closest("li")?.querySelector('.bl-mr-item[aria-current="true"]'));
    if (onTick && !ownTick && (DECIDE_KEYS[key] || key === "Enter")) return;
    if (contest && /^[1-9]$/.test(key)) {
      if (Number(key) <= selected.files.length) {
        take();
        patchView({ file: Number(key) - 1, region: 0 });
      }
      return;
    }
    // Enter belongs to the control it is on, except the row already chosen and
    // a candidate's radio button, where it would do nothing.
    const busyControl =
      !el?.closest('.bl-mr-item[aria-current="true"]') && el?.closest("button, a, summary, input:not([type=radio])");
    if (!inScreen) return;
    if (contest && key === "Enter" && open && !busyControl) {
      take();
      decide("origin");
      return;
    }
    const kind = DECIDE_KEYS[key];
    if (kind && open && decisionKinds(selected).includes(kind)) {
      take();
      decide(kind);
    }
  };
  const keyHandler = useRef(onKey);
  keyHandler.current = onKey;
  useEffect(() => {
    const listen = (e: KeyboardEvent) => keyHandler.current(e);
    // Before the shell's own "?" list, which sits further along the same event.
    window.addEventListener("keydown", listen, true);
    return () => window.removeEventListener("keydown", listen, true);
  }, []);

  if (load.status === "none") return <>{fallback}</>;
  if (load.status === "loading") {
    return (
      <p className="bl-muted bl-inline" role="status">
        <Spinner size="small" srText={null} /> {t("matches.loading")}
      </p>
    );
  }
  if (load.status === "error" || !data) {
    return (
      <div className="bl-mr-banner" role="alert">
        <span>{t("matches.error.load")}</span>
        <Button
          size="small"
          onClick={() => {
            setLoad({ status: "loading" });
            void reload();
          }}
        >
          {t("retry")}
        </Button>
      </div>
    );
  }

  // The offline page is that page: it has nothing to offer for download, and no reviewed SBOM beside it.
  const page = source.offline ? null : reviewPage(result, i18n.resolvedLanguage ?? i18n.language ?? "en");
  const sbom = result.results.find((f) => f.name.endsWith("_bom.json"))?.name;
  const reviewedFile = source.offline ? null : (data.reviewed?.file ?? reviewedSbomName(result));
  const reviewedOut = sbom ? sbom.replace(/\.json$/, ".reviewed.json") : `${scanId}_bom.reviewed.json`;
  const progress = decidedProgress(data.counts);
  const decidedCount = data.tabs.decided;
  const left = data.tabs.decide + data.tabs.recheck;
  const lastEntry = data.decisions[data.decisions.length - 1];

  const actions = (
    <>
      <Button variant="invisible" size="small" aria-keyshortcuts="?" onClick={() => setDialog({ type: "help" })}>
        {t("matches.actions.shortcuts")}
      </Button>
      <ActionMenu>
        <ActionMenu.Button size="small">{t("matches.actions.file")}</ActionMenu.Button>
        <ActionMenu.Overlay width="medium" align="end">
          <ActionList>
            <ActionList.Item disabled={!data.decisions.length} onSelect={exportFile}>
              <ActionList.LeadingVisual>
                <DownloadIcon />
              </ActionList.LeadingVisual>
              {t("matches.actions.export")}
              <ActionList.Description variant="block">{t("matches.actions.exportHint")}</ActionList.Description>
            </ActionList.Item>
            <ActionList.Item onSelect={() => fileRef.current?.click()}>
              <ActionList.LeadingVisual>
                <UploadIcon />
              </ActionList.LeadingVisual>
              {t("matches.actions.import")}
              <ActionList.Description variant="block">{t("matches.actions.importHint")}</ActionList.Description>
            </ActionList.Item>
            {page && (
              <>
                <ActionList.Divider />
                <ActionList.LinkItem href={fileUrl(scanId, page)} download={page}>
                  <ActionList.LeadingVisual>
                    <DownloadIcon />
                  </ActionList.LeadingVisual>
                  {t("matches.actions.offline")}
                  <ActionList.Description variant="block">{t("matches.actions.offlineHint")}</ActionList.Description>
                </ActionList.LinkItem>
              </>
            )}
          </ActionList>
        </ActionMenu.Overlay>
      </ActionMenu>
      <Button size="small" onClick={() => { setError(null); setDialog({ type: "apply" }); }}>
        {t("matches.actions.make")}
      </Button>
    </>
  );

  return (
    <div className="bl-mr" data-testid="match-screen" ref={rootRef}>
      {slot ? createPortal(actions, slot) : null}
      <input
        ref={fileRef}
        type="file"
        accept=".json,application/json"
        className="bl-visually-hidden"
        tabIndex={-1}
        aria-hidden="true"
        aria-label={t("matches.actions.import")}
        onChange={(e) => {
          const file = e.target.files?.[0];
          e.target.value = "";
          if (file) void importFile(file);
        }}
      />
      <div className="bl-mr-summary">
        <span className="bl-small bl-muted">
          {t("matches.header.items", { count: data.items.length, n: fmt(data.items.length) })},{" "}
          {t("matches.header.files", { count: fileCount, n: fmt(fileCount) })}
        </span>
        <span className="bl-mr-row bl-small">
          <PersonIcon size={12} />
          {reviewer ? t("matches.header.reviewer", { name: reviewer }) : t("matches.header.noReviewer")}
          <Button size="small" variant="invisible" onClick={() => setDialog({ type: "name" })}>
            {reviewer ? t("matches.header.change") : t("matches.header.set")}
          </Button>
        </span>
        {progress && (
          <span className="bl-mr-row bl-small" data-testid="match-screen-progress">
            <span className="bl-mr-meter">
              <ProgressBar progress={(progress.done / progress.total) * 100} aria-label={t("matchReview.progressLabel")} />
            </span>
            {t("matchReview.progress", { done: fmt(progress.done), total: fmt(progress.total) })}
          </span>
        )}
        <span className="bl-small bl-muted">{t(source.offline ? "matches.header.savedLocal" : "matches.header.saved")}</span>
        {reviewedFile && !made && (
          <span className="bl-small" data-testid="match-reviewed">
            {t("matchReview.reviewedLabel")}{" "}
            <a href={fileUrl(scanId, reviewedFile)} download={reviewedFile}>{reviewedFile}</a>
            {data.reviewed?.stale && ` (${t("matches.header.stale")})`}
          </span>
        )}
      </div>

      {carryNoteWorth(carryOffer) && carryOffer?.from && !carryHidden && (carryOffer.usable > 0 || !carriedHere) && (
        <div className="bl-mr-banner bl-mr-banner-info" data-testid="match-carry">
          <InfoIcon size={16} />
          <div className="bl-small">
            {t(
              carryOffer.usable === 0
                ? "matches.carry.bodyNone"
                : carryOffer.needsRecheck > 0
                  ? "matches.carry.bodyRecheck"
                  : "matches.carry.body",
              { name: carryOffer.from.id, usable: fmt(carryOffer.usable), recheck: fmt(carryOffer.needsRecheck), count: carryOffer.needsRecheck },
            )}
          </div>
          <span className="bl-mr-end bl-mr-row">
            {carryWorthOffering(carryOffer) && (
              <Button size="small" variant="primary" disabled={busy} onClick={() => void carryOver()} data-testid="match-carry-apply">
                {t("matches.carry.apply", { count: carryOffer.usable, n: fmt(carryOffer.usable) })}
              </Button>
            )}
            <Button size="small" variant="invisible" onClick={dismissCarry} data-testid="match-carry-dismiss">
              {t(carryWorthOffering(carryOffer) ? "matches.carry.dismiss" : "matches.carry.close")}
            </Button>
          </span>
        </div>
      )}

      <div role="status">
        {made && (
          <div className="bl-mr-banner bl-mr-banner-success" data-testid="match-made">
            <CheckCircleIcon size={16} />
            <div className="bl-small">
              <strong>{t("matches.made.title")}</strong>
              <div>
                {t("matches.made.body", {
                  matched: fmt(made.matched),
                  leftOut: fmt(made.leftOut),
                  components: fmt(made.components),
                  pending: fmt(made.pending),
                })}{" "}
                {data.reviewed?.stale && `(${t("matches.header.stale")})`}
              </div>
            </div>
            <LinkButton size="small" className="bl-mr-end" leadingVisual={DownloadIcon} href={fileUrl(scanId, made.file)} download={made.file}>
              {t("matches.made.download", { file: made.file })}
            </LinkButton>
          </div>
        )}
        {notice && <p className="bl-mr-banner bl-small" data-testid="match-notice">{notice}</p>}
      </div>
      <div className="bl-visually-hidden" aria-live="polite">{announcement}</div>

      {data.items.length === 0 ? (
        <Blankslate>
          <Blankslate.Visual>
            <CodeSquareIcon size={24} />
          </Blankslate.Visual>
          <Blankslate.Heading as="h2">{t("matches.empty.noneTitle")}</Blankslate.Heading>
          <Blankslate.Description>{t("matches.empty.noneBody")}</Blankslate.Description>
          <LinkButton href={newHash()}>{t("matches.empty.newScan")}</LinkButton>
        </Blankslate>
      ) : (
        <>
          <MatchTabs
            label={t("matches.tab.label")}
            tabs={MATCH_TABS.map((id) => ({
              id,
              name: t(`matches.tab.${id}`),
              count: fmt(data.tabs[id]),
              attention: (id === "decide" || id === "recheck") && data.tabs[id] > 0,
              current: tab === id,
              href: scanHash(scanId, "matches", { tab: id }),
            }))}
          />
          <div className={listHidden ? "bl-mr-split bl-mr-split-full" : "bl-mr-split"} ref={splitRef}>
            {!listHidden && (
              <MatchList
                scanId={scanId}
                tab={tab}
                items={visible}
                selected={selected}
                query={search}
                onQuery={setSearch}
                reasons={reasons}
                onToggleReason={(r) =>
                  setReasons((was) => {
                    const next = new Set(was);
                    if (!next.delete(r)) next.add(r);
                    return next;
                  })
                }
                sort={sort}
                onSort={setSort}
                searchRef={searchRef}
                onHide={() => setListHidden(true)}
                select={
                  canSelect
                    ? {
                        checked: keys,
                        onToggle: toggle,
                        onToggleAll: toggleAll,
                        busy,
                        bar: (
                          <>
                            <span className="bl-visually-hidden" role="status">
                              {progressSaid}
                            </span>
                            {bulkProgress && (
                              <p className="bl-mr-progress bl-small bl-flat" data-testid="match-bulk-progress">
                                {t("matches.bulk.progress", { done: fmt(bulkProgress.done), total: fmt(bulkProgress.total) })}
                              </p>
                            )}
                            <BulkBar
                              count={tickedItems.length}
                              hidden={hiddenTicked}
                              differs={tickedItems.filter((i) => i.kind === "contest" && i.differs).length}
                              eligible={eligibleCounts}
                              busy={busy}
                              saving={bulkProgress !== null}
                              onCancel={() => {
                                cancelBulk.current = true;
                              }}
                              onDecide={askBulk}
                              onClear={() => changeKeys((next) => next.clear())}
                            />
                          </>
                        ),
                      }
                    : undefined
                }
                footer={
                  bulkLive ? (
                    <>
                      <span data-testid="match-bulk-done">
                        {t("matches.bulk.done", { count: bulkLive.entries.length, n: fmt(bulkLive.entries.length), what: bulkLive.what })}
                      </span>
                      <Button size="small" variant="invisible" className="bl-mr-end" disabled={busy} onClick={() => void undo()}>
                        {t("matches.bulk.undoAll", { count: bulkLive.entries.length, n: fmt(bulkLive.entries.length) })}
                      </Button>
                    </>
                  ) : lastEntry ? (
                    <>
                      <span data-testid="match-last">
                        {t(justSaved ? "matches.saved.just" : "matches.saved.last", {
                          name: entryName(lastEntry, data.items),
                          what: decisionText(lastEntry),
                        })}
                      </span>
                      <Button size="small" variant="invisible" className="bl-mr-end" disabled={busy} aria-keyshortcuts="u" onClick={() => void undo(true)}>
                        {t("matches.decide.undo")}
                      </Button>
                    </>
                  ) : (
                    <span>
                      {t("matches.list.hint")} <kbd className="bl-kbd">j</kbd> <kbd className="bl-kbd">k</kbd>{" "}
                      <kbd className="bl-kbd">?</kbd>
                    </span>
                  )
                }
              />
            )}
            <div className="bl-mr-detail">
              {selected ? (
                <MatchDetail
                  key={viewKey}
                  scanId={scanId}
                  item={selected}
                  data={data}
                  view={view}
                  onView={patchView}
                  onDecide={decide}
                  onRepeat={() =>
                    reviewer ? repeat(reviewer, selected) : setDialog({ type: "name", then: "repeat", item: selected })
                  }
                  onUndo={() => void undo(true)}
                  canUndo={Boolean(lastEntry && namesItem(lastEntry, selected))}
                  busy={busy}
                  onShowList={listHidden ? () => setListHidden(false) : undefined}
                  wrap={wrapLines}
                  onWrap={setWrapLines}
                />
              ) : (tab === "decide" || tab === "recheck") && left === 0 ? (
                <Blankslate spacious>
                  <Blankslate.Visual>
                    <CheckCircleIcon size={24} />
                  </Blankslate.Visual>
                  <Blankslate.Heading as="h2">{t("matches.empty.doneTitle")}</Blankslate.Heading>
                  <Blankslate.Description>
                    {t("matches.empty.doneBody", { n: fmt(decidedCount) })}
                  </Blankslate.Description>
                  <Button variant="primary" onClick={() => { setError(null); setDialog({ type: "apply" }); }}>
                    {t("matches.actions.make")}
                  </Button>
                </Blankslate>
              ) : (
                <>
                  {listHidden && (
                    <Button size="small" variant="invisible" onClick={() => setListHidden(false)}>
                      {t("matches.list.show")}
                    </Button>
                  )}
                  <Blankslate>
                    <Blankslate.Heading as="h2">
                      {search.trim() || reasons.size ? t("matches.list.noHit") : t("matches.list.emptyTab")}
                    </Blankslate.Heading>
                  </Blankslate>
                </>
              )}
            </div>
          </div>
        </>
      )}

      {dialog?.type === "decide" && (
        <DecisionDialog
          kind={dialog.kind}
          item={dialog.item}
          candidate={dialog.candidate}
          reviewer={reviewer}
          error={error}
          busy={busy}
          onSave={(fields: DecisionFields) =>
            void submit(buildEntry(dialog.item, dialog.kind, reviewer, fields, dialog.candidate), dialog.item)
          }
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.type === "bulk" && (
        <BulkDialog
          kind={dialog.kind}
          plan={bulkPlan(tickedItems, dialog.kind)}
          reviewer={reviewer}
          error={error}
          busy={busy}
          onSave={(fields) => void applyBulk(dialog.kind, fields)}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.type === "name" && (
        <ReviewerDialog
          reviewer={reviewer}
          onSave={(name) => {
            const who = saveReviewer(name);
            if (!who) return;
            setReviewer(who);
            setDialog(null);
            if (dialog.bulk) return setDialog({ type: "bulk", kind: dialog.bulk });
            if (!dialog.then || !dialog.item) return;
            if (dialog.then === "repeat") repeat(who, dialog.item);
            else run(dialog.then, who, dialog.item, dialog.candidate ?? 0);
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.type === "apply" && (
        <ApplyDialog
          offline={source.offline}
          scanName={data.name}
          image={data.image}
          decided={decidedCount}
          waiting={left}
          file={reviewedOut}
          error={error}
          busy={busy}
          onMake={() => void make()}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.type === "help" && <HelpDialog onClose={() => setDialog(null)} />}
    </div>
  );
}
