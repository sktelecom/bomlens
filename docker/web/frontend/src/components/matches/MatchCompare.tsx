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
import { Button, IconButton, LinkButton, Spinner } from "@primer/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { loadMatchOrigin, loadMatchText, type MatchFile, type MatchTextOmitted } from "@/lib/api";
import { useFormatNumber } from "@/lib/format";
import { languageForPath, splitHighlightedLines } from "@/lib/highlight";
import { highlightSource } from "@/lib/highlight-runtime";
import { compareRows, regionsOf, safeUrl, textLines } from "@/lib/matches";

/** Rows drawn before the reader asks for more: a long file must not stall. */
const ROWS = 3000;
/** Above this the text is shown without colours. */
const HIGHLIGHT_CHARS = 300_000;

type Loaded = { lines: string[]; html: string[] | null };
type TextState = Loaded | "loading" | { failed: string } | null;
type Source = (signal: AbortSignal) => Promise<string | { failed: string }>;

/** A fetch waits this long, so stepping through files does not request each one. */
const FETCH_DELAY_MS = 250;

async function storedText(scanId: string, key: string) {
  const text = await loadMatchText(scanId, key);
  return text === null ? { failed: "unreadable" } : text;
}

/** Resolves after `ms`; never, when aborted first. */
function pause(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve) => {
    const timer = window.setTimeout(resolve, ms);
    signal.addEventListener("abort", () => window.clearTimeout(timer));
  });
}

async function fetchedOriginal(scanId: string, itemId: string, file: number, signal: AbortSignal) {
  await pause(FETCH_DELAY_MS, signal);
  const got = await loadMatchOrigin(scanId, itemId, file, signal);
  return got.ok ? got.text : { failed: got.code ?? "other" };
}

/** Why a fetch can fail, as the server names it; anything else reads "other". */
const FETCH_ERRORS = ["disabled", "offline", "upstream", "not_found", "too_large", "hash_mismatch", "blocked", "busy"];
/** Failures that asking again cannot change. */
const FINAL_ERRORS = ["disabled", "too_large", "hash_mismatch", "blocked"];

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
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  const { textKey, originKey } = file;
  const readOurs = useMemo(() => (textKey ? () => storedText(scanId, textKey) : null), [scanId, textKey]);
  // Without a stored original the server is asked to fetch it.
  const readOrig = useMemo(
    () =>
      originKey
        ? () => storedText(scanId, originKey)
        : (signal: AbortSignal) => fetchedOriginal(scanId, itemId, fileIndex, signal),
    [scanId, originKey, itemId, fileIndex],
  );
  const [attempt, setAttempt] = useState(0);
  const ours = useMatchText(readOurs, file.path);
  const orig = useMatchText(readOrig, file.origin_file || file.path, attempt);
  const [showAll, setShowAll] = useState(false);
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set());
  const [limit, setLimit] = useState(ROWS);
  const scroller = useRef<HTMLDivElement>(null);

  const mine = typeof ours === "object" && ours && "lines" in ours ? ours : null;
  const theirs = typeof orig === "object" && orig && "lines" in orig ? orig : null;
  const failure = typeof orig === "object" && orig && "failed" in orig ? orig.failed : null;
  const noOrigin = failure !== null;
  const columns = noOrigin ? 3 : 6;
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
  const shown = rows.slice(0, Math.max(limit, regionRow + ROWS / 10));

  // The chosen region sits just under the column heads.
  useEffect(() => {
    if (!ready) return;
    const box = scroller.current;
    const head = box?.querySelector<HTMLElement>("thead");
    const row = box?.querySelector<HTMLElement>(`[data-region="${at}"]`);
    if (box && row) box.scrollTop = row.offsetTop - (head?.offsetHeight ?? 0) - 4;
  }, [ready, paired, at, file.path]);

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
                aria-label={t("matches.compare.prevRegion")}
                aria-keyshortcuts="p"
                onClick={() => onRegion(at - 1)}
              />
              <IconButton
                icon={ChevronDownIcon}
                size="small"
                variant="invisible"
                aria-label={t("matches.compare.nextRegion")}
                aria-keyshortcuts="n"
                onClick={() => onRegion(at + 1)}
              />
            </>
          )}
          <Button size="small" leadingVisual={UnfoldIcon} aria-pressed={showAll} onClick={() => setShowAll((v) => !v)}>
            {t("matches.compare.showAll")}
          </Button>
        </span>
      </div>

      <div className={noOrigin ? "bl-mr-with-card" : undefined}>
        <div className="bl-mr-code" ref={scroller} tabIndex={0} role="region" aria-label={t("matches.compare.label", { path: file.path })}>
          <table>
            <colgroup>
              <col className="bl-mr-col-no" />
              <col className="bl-mr-col-mk" />
              <col />
              {!noOrigin && (
                <>
                  <col className="bl-mr-col-no" />
                  <col className="bl-mr-col-mk" />
                  <col />
                </>
              )}
            </colgroup>
            <thead>
              <tr>
                <th colSpan={3} scope="col">
                  {t("matches.compare.ours")}: <span className="bl-mono">{file.path}</span>
                </th>
                {!noOrigin && (
                  <th colSpan={3} scope="col">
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
                shown.map((row, i) => {
                  if (row.kind === "region") {
                    return (
                      <tr key={i} data-region={row.index} className={row.index === at ? "bl-mr-region bl-mr-region-cur" : "bl-mr-region"}>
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
                      <tr key={i} className="bl-mr-gap">
                        <td colSpan={columns}>
                          <Button
                            size="small"
                            variant="invisible"
                            leadingVisual={UnfoldIcon}
                            onClick={() => setExpanded((s) => new Set([...s, row.key]))}
                          >
                            {!paired
                              ? t("matches.compare.gapOurs", { a: fmt(row.hiddenA) })
                              : t("matches.compare.gap", { a: fmt(row.hiddenA), b: fmt(row.hiddenB) })}
                          </Button>
                        </td>
                      </tr>
                    );
                  }
                  const cls = (no: number | null) => (no === null ? "pad" : row.state);
                  const mark = row.state === "diff" ? (
                    <>
                      <span aria-hidden="true">≠</span>
                      <span className="bl-visually-hidden">{t("matches.compare.differs")}</span>
                    </>
                  ) : null;
                  return (
                    <tr key={i}>
                      <td className={`bl-mr-no ${cls(row.a)}`}>{row.a}</td>
                      <td className={`bl-mr-mk ${cls(row.a)}`}>{row.a !== null && mark}</td>
                      {row.a !== null ? <Code text={mine!} no={row.a} state={cls(row.a)} /> : <td className="pad" />}
                      {!noOrigin && (
                        <>
                          <td className={`bl-mr-no bl-mr-cut ${cls(row.b)}`}>{row.b}</td>
                          <td className={`bl-mr-mk ${cls(row.b)}`}>{row.b !== null && mark}</td>
                          {row.b !== null ? <Code text={theirs!} no={row.b} state={cls(row.b)} /> : <td className="pad" />}
                        </>
                      )}
                    </tr>
                  );
                })}
            </tbody>
          </table>
          {ready && shown.length < rows.length && (
            <p className="bl-mr-note">
              <Button size="small" onClick={() => setLimit(shown.length + ROWS)}>
                {t("matches.compare.more", { n: fmt(rows.length - shown.length) })}
              </Button>
            </p>
          )}
        </div>
        {originCard}
      </div>
    </div>
  );
}
