// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import {
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  ChevronUpIcon,
  LinkExternalIcon,
  SyncIcon,
  UnfoldIcon,
} from "@primer/octicons-react";
import { Button, IconButton, LinkButton, SegmentedControl, Spinner } from "@primer/react";
import { type CSSProperties, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import type { MatchFile, MatchTextOmitted } from "@/lib/api";
import { useFormatNumber } from "@/lib/format";
import { languageForPath, splitHighlightedLines } from "@/lib/highlight";
import { highlightSource } from "@/lib/highlight-runtime";
import { compareRows, regionSpans, regionsOf, safeUrl, textLines } from "@/lib/matches";
import type { MatchSource } from "@/lib/matchSource";

import { useMatchSource } from "./useMatchSource";

/** Rows drawn before the reader asks for more: a long file must not stall. */
const ROWS = 3000;
/** The tab width of the code; the same as `tab-size` in matches.css. */
const TAB_SIZE = 4;

/** The width of the longest line in characters: a tab counts as TAB_SIZE, a wide
 *  character as two. */
function longestLine(...texts: Array<Loaded | null>): number {
  let longest = 0;
  for (const text of texts) {
    for (const line of text?.lines ?? []) {
      let w = 0;
      for (let i = 0; i < line.length && w < 4000; i++) {
        const c = line.charCodeAt(i);
        w += c === 9 ? TAB_SIZE : c > 0x2e7f ? 2 : 1;
      }
      if (w > longest) longest = w;
    }
  }
  return Math.min(longest, 4000);
}

/** Rows put on the page at once; the rest of a long list follows frame by frame,
 *  so opening a fold of thousands of lines answers at once. */
const FIRST_ROWS = 800;
/** Above this the text is shown without colours. */
const HIGHLIGHT_CHARS = 300_000;

type Loaded = { lines: string[]; html: string[] | null };
type TextState = Loaded | "loading" | { failed: string } | null;
type Source = (signal: AbortSignal) => Promise<string | { failed: string }>;

/** A fetch waits this long, so stepping through files does not request each one. */
const FETCH_DELAY_MS = 250;

async function storedText(source: MatchSource, key: string) {
  const text = await source.text(key);
  return text === null ? { failed: "unreadable" } : text;
}

/** Resolves after `ms`; never, when aborted first. */
function pause(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve) => {
    const timer = window.setTimeout(resolve, ms);
    signal.addEventListener("abort", () => window.clearTimeout(timer));
  });
}

async function fetchedOriginal(source: MatchSource, itemId: string, file: number, signal: AbortSignal) {
  // The offline page has nothing to wait for: it answers at once.
  if (!source.offline) await pause(FETCH_DELAY_MS, signal);
  const got = await source.origin(itemId, file, signal);
  return got.ok ? got.text : { failed: got.code ?? "other" };
}

/** Why a fetch can fail, as the server names it; anything else reads "other". */
const FETCH_ERRORS = ["page", "disabled", "offline", "upstream", "not_found", "too_large", "hash_mismatch", "blocked", "busy"];
/** Failures that asking again cannot change. */
const FINAL_ERRORS = ["page", "disabled", "too_large", "hash_mismatch", "blocked"];

/** One text, highlighted when it has a grammar. null: there is nothing to read.
 *  A new `attempt` reads it again. */
function useMatchText(source: Source | null, path: string, attempt = 0): TextState {
  const [state, setState] = useState<TextState>(source ? "loading" : null);
  useEffect(() => {
    if (!source) {
      setState(null);
      return;
    }
    let off = false;
    const request = new AbortController();
    setState("loading");
    void source(request.signal).then((text) => {
      if (off) return;
      if (typeof text !== "string") return setState(text);
      const lines = textLines(text);
      setState({ lines, html: null });
      const language = languageForPath(path);
      if (!language || text.length > HIGHLIGHT_CHARS) return;
      void highlightSource(lines.join("\n"), language).then((html) => {
        if (!off && html !== null) setState({ lines, html: splitHighlightedLines(html) });
      });
    });
    return () => {
      off = true;
      request.abort();
    };
  }, [source, path, attempt]);
  return state;
}

function Code({ text, no, state }: { text: Loaded; no: number; state: string }) {
  const html = text.html?.[no - 1];
  return html !== undefined ? (
    // The markup is the highlighter's, whose text it already escaped;
    // lib/highlight only rebalances the tags around it.
    <td className={`bl-mr-tx ${state}`} dangerouslySetInnerHTML={{ __html: html || " " }} />
  ) : (
    <td className={`bl-mr-tx ${state}`}>{text.lines[no - 1] || " "}</td>
  );
}

/** The least height of a marker on the map; the same as the CSS min-height. */
const MARKER_MIN_PX = 4;

/**
 * A thin map of the whole file beside the scrollbar: where the matched regions
 * lie and which one is chosen. A pointing aid only (the keys n and p and the
 * toolbar do the same for the keyboard), so it is hidden from assistive tech.
 */
function SectionMap({
  spans,
  total,
  current,
  onPick,
}: {
  spans: Array<{ index: number; from: number; to: number }>;
  total: number;
  current: number;
  /** The map was clicked: the region whose marker was hit, else the row at that height. */
  onPick: (target: { region: number } | { row: number }) => void;
}) {
  return (
    <div
      className="bl-mr-map"
      aria-hidden="true"
      data-testid="match-map"
      onClick={(e) => {
        const box = e.currentTarget.getBoundingClientRect();
        const y = Math.min(box.height, Math.max(0, e.clientY - box.top));
        // A marker is at least MARKER_MIN_PX tall; a click on any part of it counts.
        const hit = spans.find((s) => {
          const top = (s.from / total) * box.height;
          return y >= top && y <= top + Math.max(((s.to - s.from) / total) * box.height, MARKER_MIN_PX);
        });
        if (hit) onPick({ region: hit.index });
        else onPick({ row: Math.min(total - 1, Math.floor((y / box.height) * total)) });
      }}
    >
      {spans.map((s) => (
        <span
          key={s.index}
          className={s.index === current ? "bl-mr-map-region bl-mr-map-cur" : "bl-mr-map-region"}
          data-region-map={s.index}
          style={{ top: `${(s.from / total) * 100}%`, height: `${((s.to - s.from) / total) * 100}%` }}
        />
      ))}
    </div>
  );
}

export function MatchCompare({
  scanId,
  itemId,
  file,
  fileIndex,
  fileCount,
  onFile,
  preview,
  region,
  onRegion,
  wrap,
  onWrap,
  active = true,
  aim = 0,
}: {
  scanId: string;
  itemId: string;
  file: MatchFile;
  fileIndex: number;
  fileCount: number;
  /** Move between the files of a group; absent for a contest. */
  onFile?: (delta: number) => void;
  /** The candidate being compared, for a contest. */
  preview?: string;
  region: number;
  onRegion: (index: number) => void;
  /** Long lines wrap; kept by the screen, so it holds from file to file. */
  wrap: boolean;
  onWrap: (wrap: boolean) => void;
  /** False while another tab is shown; the comparison stays mounted so a round trip changes nothing. */
  active?: boolean;
  /** Counts the reader's requests to see a region or a file (keys, tree, files tab). */
  aim?: number;
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  const { textKey, originKey } = file;
  const source = useMatchSource(scanId);
  const readOurs = useMemo(() => (textKey ? () => storedText(source, textKey) : null), [source, textKey]);
  // Without a stored original the server is asked to fetch it.
  const readOrig = useMemo(
    () =>
      originKey
        ? () => storedText(source, originKey)
        : (signal: AbortSignal) => fetchedOriginal(source, itemId, fileIndex, signal),
    [source, originKey, itemId, fileIndex],
  );
  const [attempt, setAttempt] = useState(0);
  const ours = useMatchText(readOurs, file.path);
  const orig = useMatchText(readOrig, file.origin_file || file.path, attempt);
  const [showAll, setShowAll] = useState(false);
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set());
  // Rows [start, limit) may be drawn, `drawn` of them from `start`; a long file
  // away from its top is shown as a window around the row asked for.
  const [start, setStart] = useState(0);
  const [limit, setLimit] = useState(ROWS);
  const [drawn, setDrawn] = useState(FIRST_ROWS);
  const [placed, setPlaced] = useState("");
  // The first row on screen before rows are added above it.
  const keep = useRef<{ row: number; delta: number } | null>(null);
  // Where a click on the map asked to go, until that row is drawn.
  const [jump, setJump] = useState<number | null>(null);
  // The row to put the focus on after a fold opened.
  const focusRow = useRef<number | null>(null);
  // A hidden box forgets its scroll position; the last one seen is put back.
  const saved = useRef<number | null>(null);
  const last = useRef<{ at: number; aim: number; sig: string; again: number } | null>(null);
  // Counts the times the window was moved after the rows changed, so the region is shown again.
  const [again, setAgain] = useState(0);
  const batch = useRef({ first: 0, count: 0, max: 0 });
  const wasHidden = useRef(!active);
  const scroller = useRef<HTMLDivElement>(null);

  const mine = typeof ours === "object" && ours && "lines" in ours ? ours : null;
  const theirs = typeof orig === "object" && orig && "lines" in orig ? orig : null;
  const failure = typeof orig === "object" && orig && "failed" in orig ? orig.failed : null;
  const noOrigin = failure !== null;
  const columns = noOrigin ? 2 : 4;
  const paired = Boolean(theirs);
  const rows = useMemo(
    () =>
      mine
        ? compareRows(mine.lines, theirs?.lines ?? null, {
            oursSpec: file.lines,
            origSpec: file.oss_lines,
            showAll,
            expanded,
          })
        : [],
    [mine, theirs, file.lines, file.oss_lines, showAll, expanded],
  );
  const regions = rows.filter((r) => r.kind === "region").length || (mine ? regionsOf(file.lines, mine.lines.length).length : 0);
  // The keyboard counts past either end; the region wraps round.
  const at = regions ? ((region % regions) + regions) % regions : 0;
  const ready = Boolean(mine);
  const regionRow = rows.findIndex((r) => r.kind === "region" && r.index === at);
  const target = Math.min(rows.length, limit);
  const first = Math.min(start, target);
  // The rows come in steps, so a long list answers at once.
  const count = Math.max(0, Math.min(target - first, drawn));
  const shown = rows.slice(first, first + count);
  useEffect(() => {
    if (count >= target - first) return;
    const frame = window.requestAnimationFrame(() => setDrawn(count + FIRST_ROWS));
    return () => window.cancelAnimationFrame(frame);
  }, [count, target, first]);

  // Draws row `row` and some around it: from the top when it is near, else a window
  // of about FIRST_ROWS rows, so no request draws more than that at once.
  const place = (row: number) => {
    if (row >= first && row < first + count) return;
    if (row >= first && row < target) {
      setDrawn(row - first + FIRST_ROWS / 4);
    } else if (row < FIRST_ROWS - FIRST_ROWS / 4) {
      setStart(0);
      setLimit((n) => Math.max(n, ROWS));
      setDrawn((n) => Math.max(n, row + FIRST_ROWS / 4));
    } else {
      setStart(row - FIRST_ROWS / 2);
      setLimit(row + FIRST_ROWS / 2);
      setDrawn(FIRST_ROWS);
    }
  };
  // A region asked for is drawn in the render that shows it.
  const regionKey = regionRow >= 0 ? `${file.path}:${at}` : "";
  if (regionKey && placed !== regionKey) {
    setPlaced(regionKey);
    place(regionRow);
  }
  // The most rows put on the page by one commit, for the tests to read.
  useEffect(() => {
    const b = batch.current;
    const end = first + count;
    const added =
      first === b.first
        ? Math.max(0, count - b.count)
        : first < b.first && end >= b.first
          ? b.first - first + Math.max(0, end - (b.first + b.count))
          : count;
    b.max = Math.max(b.max, added);
    b.first = first;
    b.count = count;
    scroller.current?.setAttribute("data-max-batch", String(b.max));
  }, [count, first]);
  // Rows added above the window leave the reader's line where it was.
  useEffect(() => {
    const k = keep.current;
    keep.current = null;
    const box = scroller.current;
    const row = k && box?.querySelector<HTMLElement>(`tr[data-row="${k.row}"]`);
    if (k && box && row) box.scrollTop = row.offsetTop - k.delta;
  }, [start]);
  const earlier = () => {
    const box = scroller.current;
    const top = box?.querySelector<HTMLElement>("tbody tr[data-row]");
    if (box && top) keep.current = { row: Number(top.dataset.row), delta: top.offsetTop - box.scrollTop };
    const next = Math.max(0, first - ROWS / 4);
    focusRow.current = next;
    setDrawn((n) => n + (first - next));
    setStart(next);
  };

  const spans = useMemo(() => regionSpans(rows), [rows]);
  const longest = useMemo(() => longestLine(mine, theirs), [mine, theirs]);

  // The chosen region sits just under the column heads.
  const showRegion = () => {
    const box = scroller.current;
    const head = box?.querySelector<HTMLElement>("thead");
    const row = box?.querySelector<HTMLElement>(`[data-region="${at}"]`);
    if (box && row) box.scrollTop = row.offsetTop - (head?.offsetHeight ?? 0) - 4;
  };
  // The row layout changes when the original arrives or fails; a position kept
  // from before that points at other rows.
  const sig = `${ready}:${paired}:${noOrigin}`;
  // The chosen region sits under the column heads when the comparison is shown,
  // asked for or changed; coming back from another tab with nothing asked, the
  // reader's place is put back.
  useEffect(() => {
    if (!active) {
      wasHidden.current = true;
      return;
    }
    if (!ready) return;
    const before = last.current;
    const same =
      before && before.at === at && before.aim === aim && before.sig === sig && before.again === again;
    const box = scroller.current;
    if (wasHidden.current && same && saved.current !== null && box) box.scrollTop = saved.current;
    else showRegion();
    wasHidden.current = false;
    last.current = { at, aim, sig, again };
  }, [ready, active, at, aim, sig, again]);
  // Switching between the two ways of showing long lines leaves no sideways offset.
  useEffect(() => {
    if (scroller.current) scroller.current.scrollLeft = 0;
  }, [wrap]);
  // When the rows change under the window (the original arrives, the whole file
  // is shown or hidden) the window is set again around the chosen region.
  const rowsKey = `${sig}:${showAll}`;
  const rowsSeen = useRef(rowsKey);
  useEffect(() => {
    if (rowsSeen.current === rowsKey) return;
    rowsSeen.current = rowsKey;
    // Rows drawn for the old layout say nothing about the new one.
    setDrawn(FIRST_ROWS);
    if (regionRow >= 0) place(regionRow);
    setAgain((n) => n + 1);
  }, [rowsKey]);
  // A window that lies past the end of fewer rows is no window.
  useEffect(() => {
    if (rows.length > 0 && start >= rows.length) place(regionRow >= 0 ? regionRow : 0);
  }, [rows.length, start]);
  const onMap = (target: { region: number } | { row: number }) => {
    if ("region" in target) {
      if (target.region === at) showRegion();
      else onRegion(target.region);
      return;
    }
    // The row may lie beyond what is drawn: draw a window around it, then scroll to it.
    place(target.row);
    setJump(target.row);
  };
  useEffect(() => {
    if (jump === null) return;
    const box = scroller.current;
    const row = box?.querySelector<HTMLElement>(`tr[data-row="${jump}"]`);
    if (!box || !row) return;
    box.scrollTop = row.offsetTop - box.clientHeight / 2;
    setJump(null);
  }, [jump, shown.length]);
  // After a fold opened its button is gone; the focus goes to the first line it revealed.
  useEffect(() => {
    if (focusRow.current === null) return;
    const row = scroller.current?.querySelector<HTMLElement>(`tr[data-row="${focusRow.current}"]`);
    focusRow.current = null;
    if (!row) return;
    row.setAttribute("tabindex", "-1");
    row.focus({ preventScroll: true });
  }, [rows, start]);

  const omitted = (why: MatchTextOmitted | null) => t(`matches.compare.omitted.${why ?? "unreadable"}`);
  const reason = file.originKey
    ? t("matches.compare.fetch.stored")
    : t(`matches.compare.fetch.${FETCH_ERRORS.includes(failure ?? "") ? failure : "other"}`);
  const retry = () => {
    setAttempt((n) => n + 1);
    // The button goes away with the card; keep the focus on the comparison.
    scroller.current?.focus({ preventScroll: true });
  };
  const range = (r: [number, number] | null) => (r ? `${r[0]}-${r[1]}` : t("matches.compare.none"));

  const originCard = noOrigin && (
    <aside className="bl-box bl-mr-card" data-testid="origin-missing">
      <div className="bl-box-body bl-stack-8">
        <h3 className="bl-mr-h3">{t("matches.compare.noOriginTitle")}</h3>
        <p className="bl-muted bl-small bl-flat" role="status">
          {reason}
        </p>
        {!FINAL_ERRORS.includes(failure ?? "") && (
          <p className="bl-flat">
            <Button size="small" leadingVisual={SyncIcon} onClick={retry}>
              {t("matches.compare.retry")}
            </Button>
          </p>
        )}
        <dl className="bl-mr-dl">
          <dt>{t("matches.detail.source")}</dt>
          <dd className="bl-mono">{`${file.purl || file.component}${file.version ? `@${file.version}` : ""}`}</dd>
          <dt>{t("matches.compare.originFile")}</dt>
          <dd className="bl-mono">{file.origin_file || t("matches.unknown")}</dd>
          <dt>{t("matches.compare.originLines")}</dt>
          <dd className="bl-mono">{file.oss_lines || t("matches.unknown")}</dd>
        </dl>
        {safeUrl(file.url) && (
          <p className="bl-flat">
            <LinkButton
              size="small"
              href={safeUrl(file.url)!}
              target="_blank"
              rel="noopener noreferrer"
              trailingVisual={LinkExternalIcon}
            >
              {t("matches.compare.openSource")}
              <span className="bl-visually-hidden">, {t("nav.opensNewTab")}</span>
            </LinkButton>
          </p>
        )}
        <p className="bl-muted bl-small bl-flat">{t("matches.compare.originHint")}</p>
      </div>
    </aside>
  );

  return (
    <div className="bl-stack-8" data-testid="match-compare">
      <div className="bl-mr-cmpbar">
        {onFile ? (
          <span className="bl-mr-row">
            <IconButton
              icon={ChevronLeftIcon}
              size="small"
              variant="invisible"
              className="bl-mr-icon"
              aria-label={t("matches.compare.prevFile")}
              aria-keyshortcuts="["
              disabled={fileCount < 2}
              onClick={() => onFile(-1)}
            />
            <span className="bl-muted bl-small">
              {t("matches.compare.fileOf", { i: fmt(fileIndex + 1), n: fmt(fileCount) })}
            </span>
            <IconButton
              icon={ChevronRightIcon}
              size="small"
              variant="invisible"
              className="bl-mr-icon"
              aria-label={t("matches.compare.nextFile")}
              aria-keyshortcuts="]"
              disabled={fileCount < 2}
              onClick={() => onFile(1)}
            />
          </span>
        ) : (
          <span className="bl-muted bl-small">{t("matches.compare.preview", { name: preview })}</span>
        )}
        <span className="bl-mr-row bl-mr-end">
          {regions > 0 && (
            <>
              <span className="bl-muted bl-small">
                {t("matches.compare.regionOf", { i: fmt(at + 1), n: fmt(regions) })}
              </span>
              <IconButton
                icon={ChevronUpIcon}
                size="small"
                variant="invisible"
                className="bl-mr-icon"
                aria-label={t("matches.compare.prevRegion")}
                aria-keyshortcuts="p"
                onClick={() => onRegion(at - 1)}
              />
              <IconButton
                icon={ChevronDownIcon}
                size="small"
                variant="invisible"
                className="bl-mr-icon"
                aria-label={t("matches.compare.nextRegion")}
                aria-keyshortcuts="n"
                onClick={() => onRegion(at + 1)}
              />
            </>
          )}
          <SegmentedControl
            size="small"
            aria-label={t("matches.compare.wrapLabel")}
            onChange={(i) => onWrap(i === 0)}
          >
            <SegmentedControl.Button selected={wrap} data-testid="wrap-on">
              {t("matches.compare.wrapOn")}
            </SegmentedControl.Button>
            <SegmentedControl.Button selected={!wrap} data-testid="wrap-off">
              {t("matches.compare.wrapOff")}
            </SegmentedControl.Button>
          </SegmentedControl>
          <Button
            size="small"
            leadingVisual={UnfoldIcon}
            aria-pressed={showAll}
            onClick={() => setShowAll((v) => !v)}
          >
            {t("matches.compare.showAll")}
          </Button>
        </span>
      </div>

      <div className={noOrigin ? "bl-mr-with-card" : undefined}>
        <div className="bl-mr-codewrap">
        <div
          className={wrap ? "bl-mr-code bl-mr-wrapped" : "bl-mr-code"}
          ref={scroller}
          onScroll={(e) => {
            if (active) saved.current = e.currentTarget.scrollTop;
          }}
          tabIndex={0}
          role="region"
          aria-label={t("matches.compare.label", { path: file.path })}
        >
          <table style={{ "--bl-maxch": longest, "--bl-cols": noOrigin ? 1 : 2 } as CSSProperties}>
            <colgroup>
              <col className="bl-mr-col-no" />
              <col />
              {!noOrigin && (
                <>
                  <col className="bl-mr-col-no" />
                      <col />
                </>
              )}
            </colgroup>
            <thead>
              <tr>
                <th colSpan={2} scope="col">
                  {t("matches.compare.ours")}: <span className="bl-mono">{file.path}</span>
                </th>
                {!noOrigin && (
                  <th colSpan={2} scope="col">
                    {t("matches.compare.original")}:{" "}
                    <span className="bl-mono">
                      {file.origin_tree ? `${file.origin_tree}/` : ""}
                      {file.origin_file}
                    </span>
                    {orig === "loading" && (
                      <span className="bl-mr-row bl-muted" role="status" data-testid="origin-loading">
                        <Spinner size="small" srText={null} />
                        {t("matches.compare.fetching")}
                      </span>
                    )}
                  </th>
                )}
              </tr>
            </thead>
            <tbody>
              {first > 0 && (
                <tr className="bl-mr-gap">
                  <td colSpan={columns}>
                    <Button size="small" variant="invisible" leadingVisual={UnfoldIcon} onClick={earlier}>
                      {t("matches.compare.earlier", { n: fmt(first) })}
                    </Button>
                  </td>
                </tr>
              )}
              {!mine && (
                <tr>
                  <td colSpan={columns} className="bl-mr-note" data-testid="ours-missing">
                    {ours === "loading" ? (
                      <Spinner size="small" srText={t("matches.loading")} />
                    ) : (
                      omitted(ours ? "unreadable" : file.textOmitted)
                    )}
                  </td>
                </tr>
              )}
              {ready &&
                shown.map((row, k) => {
                  const i = first + k;
                  if (row.kind === "region") {
                    return (
                      <tr key={`r${row.index}`} data-row={i} data-region={row.index} className={row.index === at ? "bl-mr-region bl-mr-region-cur" : "bl-mr-region"}>
                        <td colSpan={columns}>
                          <strong>{t("matches.compare.region", { i: fmt(row.index + 1) })}</strong>{" "}
                          <span className="bl-muted">
                            {!paired
                              ? t("matches.compare.regionOurs", { a: range(row.a), n: fmt(row.lines) })
                              : row.differing
                                ? t("matches.compare.regionDiff", { a: range(row.a), b: range(row.b), n: fmt(row.lines), d: fmt(row.differing) })
                                : t("matches.compare.regionSame", { a: range(row.a), b: range(row.b), n: fmt(row.lines) })}
                          </span>
                        </td>
                      </tr>
                    );
                  }
                  if (row.kind === "gap") {
                    return (
                      <tr key={`g${row.key}`} data-row={i} className="bl-mr-gap">
                        <td colSpan={columns}>
                          <Button
                            size="small"
                            variant="invisible"
                            leadingVisual={UnfoldIcon}
                            onClick={() => {
                              focusRow.current = i;
                              setDrawn((n) => Math.max(n, i - first + FIRST_ROWS / 4));
                              setExpanded((s) => new Set([...s, row.key]));
                            }}
                          >
                            {/^r\d+:/.test(row.key)
                              ? t("matches.compare.gapSame", { count: row.hiddenA, n: fmt(row.hiddenA) })
                              : !paired
                                ? t("matches.compare.gapOurs", { a: fmt(row.hiddenA) })
                                : t("matches.compare.gap", { a: fmt(row.hiddenA), b: fmt(row.hiddenB) })}
                          </Button>
                        </td>
                      </tr>
                    );
                  }
                  const cls = (no: number | null) => (no === null ? "pad" : row.state);
                  const mark = row.state === "diff" ? (
                    <span className="bl-mr-mk">
                      <span aria-hidden="true">≠</span>
                      <span className="bl-visually-hidden">{t("matches.compare.differs")}</span>
                    </span>
                  ) : null;
                  return (
                    <tr key={`l${row.a}:${row.b}`} data-row={i}>
                      <td className={`bl-mr-no ${cls(row.a)}`}>
                        {row.a !== null && mark}
                        {row.a}
                      </td>
                      {row.a !== null ? <Code text={mine!} no={row.a} state={cls(row.a)} /> : <td className="pad" />}
                      {!noOrigin && (
                        <>
                          <td className={`bl-mr-no bl-mr-cut ${cls(row.b)}`}>
                            {row.b !== null && mark}
                            {row.b}
                          </td>
                          {row.b !== null ? <Code text={theirs!} no={row.b} state={cls(row.b)} /> : <td className="pad" />}
                        </>
                      )}
                    </tr>
                  );
                })}
            </tbody>
          </table>
          {ready && target < rows.length && (
            <p className="bl-mr-note">
              <Button size="small" onClick={() => setLimit(target + ROWS)}>
                {t("matches.compare.more", { n: fmt(rows.length - target) })}
              </Button>
            </p>
          )}
        </div>
        {ready && spans.length > 0 && <SectionMap spans={spans} total={rows.length} current={at} onPick={onMap} />}
        </div>
        {originCard}
      </div>
    </div>
  );
}
