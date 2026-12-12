// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState } from "react";
import { CodeSquareIcon, LinkExternalIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";
import { Button, LinkButton, ProgressBar } from "@primer/react";

import {
  applyMatchDecisions,
  fileUrl,
  loadMatchSummary,
  type DoneEvent,
  type MatchDecisionsOutcome,
  type MatchReviewSummary,
} from "../../lib/api";
import { decidedProgress, MATCH_TABS } from "../../lib/matches";
import { scanHash } from "../../lib/route";
import "../matches/matches.css";
import { useFormatNumber } from "../../lib/format";
import { pendingReasons, progress, reviewedSbomName, reviewPage } from "../../lib/matchReview";

/** Whether the scan has sources waiting for a decision that can be opened. */
export function hasPendingMatches(result: DoneEvent): boolean {
  const s = result.scanoss;
  return Boolean(s?.review || s?.reviewData) && (s?.counts?.decide ?? 0) > 0;
}

/** The Overview's way into the review: how many sources wait, why, and the one
 *  primary button of the screen. Renders nothing when nothing waits. */
export function MatchReviewEntry({ result, scanId }: { result: DoneEvent; scanId: string | null }) {
  const { t, i18n } = useTranslation();
  const fmt = useFormatNumber();
  const counts = result.scanoss?.counts;
  const page = reviewPage(result, i18n.resolvedLanguage ?? i18n.language ?? "en");
  // In the app when the scan kept the data for it, else the page in a new tab.
  const inApp = Boolean(result.scanoss?.reviewData);
  if (!counts || !(inApp || page) || !scanId || !hasPendingMatches(result)) return null;
  return (
    <ul className="bl-ovlist bl-match-entry" aria-label={t("matchReview.title")}>
    <li className="bl-ovrow" data-testid="match-entry">
      <span className="bl-ovrow-icon" style={{ color: "var(--fgColor-attention)" }}>
        <CodeSquareIcon size={16} />
      </span>
      <span className="bl-ovrow-text">
        <span>{t("matchReview.waiting", { count: counts.decide, n: fmt(counts.decide) })}</span>
        <span className="bl-muted bl-small">
          {pendingReasons(counts)
            .map(([reason, n]) => `${t(`matchReview.reason.${reason}`)} ${fmt(n)}`)
            .join(", ")}
        </span>
      </span>
      {inApp ? (
        <LinkButton variant="primary" size="small" href={scanHash(scanId, "matches")}>
          {t(counts.decided > 0 ? "matchReview.resume" : "matchReview.start")}
        </LinkButton>
      ) : (
        <LinkButton variant="primary" size="small" href={fileUrl(scanId, page!)} target="_blank" rel="noopener noreferrer" trailingVisual={LinkExternalIcon}>
          {t("matchReview.start")}
          <span className="bl-visually-hidden">, {t("nav.opensNewTab")}</span>
        </LinkButton>
      )}
    </li>
    </ul>
  );
}

/** The Overview's box of a scan reviewed in the app: progress, the count of
 *  each tab as a way into it, and the reviewed SBOM. */
function MatchSummaryBox({ result, scanId }: { result: DoneEvent; scanId: string }) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  const [review, setReview] = useState<MatchReviewSummary | null>(null);
  useEffect(() => {
    let off = false;
    void loadMatchSummary(scanId).then((got) => {
      if (!off && got.ok) setReview(got);
    });
    return () => {
      off = true;
    };
  }, [scanId, result.scanoss?.counts]);

  const counts = review?.counts ?? result.scanoss?.counts;
  const done = counts ? decidedProgress(counts) : null;
  const reviewed = review?.reviewed?.file ?? reviewedSbomName(result);

  return (
    <section className="bl-box" data-testid="match-review" aria-labelledby="match-review-title">
      <div className="bl-box-head">
        <h2 id="match-review-title">{t("matchReview.title")}</h2>
        {!hasPendingMatches(result) && (
          <span className="bl-box-head-end">
            <LinkButton size="small" href={scanHash(scanId, "matches")}>{t("matchReview.openScreen")}</LinkButton>
          </span>
        )}
      </div>
      {/* The way in, while something waits: one place says it. */}
      <MatchReviewEntry result={result} scanId={scanId} />
      <div className="bl-box-body bl-stack-8">
        <p className="bl-muted bl-small bl-flat">{t("matchReview.bodyInApp")}</p>
        {done && (
          <div className="bl-stack-8" data-testid="match-progress">
            <ProgressBar progress={(done.done / done.total) * 100} aria-label={t("matchReview.progressLabel")} />
            <span className="bl-small">{t("matchReview.progress", { done: fmt(done.done), total: fmt(done.total) })}</span>
          </div>
        )}
        {review && (
          <ul className="bl-mr-stats" data-testid="match-tabs">
            {MATCH_TABS.map((tab) => (
              <li key={tab}>
                {review.tabs[tab] > 0 ? (
                  <a href={scanHash(scanId, "matches", { tab })}>
                    <strong>{fmt(review.tabs[tab])}</strong>
                    <span className="bl-small">{t(`matches.tab.${tab}`)}</span>
                  </a>
                ) : (
                  // Nothing there to open: plain text, not a link.
                  <span className="bl-mr-stats-zero">
                    <strong>{fmt(0)}</strong>
                    <span className="bl-small">{t(`matches.tab.${tab}`)}</span>
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
        <p className="bl-muted bl-small bl-flat" data-testid="match-reviewed">
          {t("matchReview.reviewedLabel")}{" "}
          {reviewed ? (
            <a href={fileUrl(scanId, reviewed)} download={reviewed}>{reviewed}</a>
          ) : (
            t("matchReview.reviewedNone")
          )}
          {review?.reviewed?.stale && ` (${t("matches.header.stale")})`}
        </p>
      </div>
    </section>
  );
}

/**
 * The source match review of a scan that kept its match result: the sources per
 * tier, the review page, and the way back for the decisions file it downloads.
 * A scan whose search found nothing says so in one line. On the Overview the
 * review page opens from the entry row while something waits; `screen` is the
 * section of its own, where the box carries that button.
 */
export function MatchReview({
  result,
  scanId,
  screen = false,
  onResultPatch,
}: {
  result: DoneEvent;
  scanId: string | null;
  screen?: boolean;
  /** A decisions file was applied: the artifact list and the counts changed. */
  onResultPatch?: (patch: Partial<DoneEvent>) => void;
}) {
  const { t, i18n } = useTranslation();
  const fmt = useFormatNumber();
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<MatchDecisionsOutcome | null>(null);
  const scanoss = result.scanoss;
  if (!scanoss) return null;
  // The Overview of a scan that can be reviewed in the app. Its own section is
  // the review screen; this box shows there only for older scans.
  if (!screen && scanoss.reviewData && scanId) return <MatchSummaryBox result={result} scanId={scanId} />;
  if (!scanoss.review) {
    return scanoss.status === "no-match" ? (
      <p className="bl-muted bl-small bl-flat" data-testid="scanoss-no-match">
        {t("matchReview.none")}
        {result.scanConfig?.matchPartial === false && ` ${t("matchReview.partialOff")}`}
      </p>
    ) : null;
  }
  const page = reviewPage(result, i18n.resolvedLanguage ?? i18n.language ?? "en");
  if (!page || !scanId) return null;
  const counts = scanoss.counts;
  const showOpen = screen || !hasPendingMatches(result);
  const reviewed = reviewedSbomName(result);
  const done = counts ? progress(counts) : null;

  const send = async (file: File) => {
    setBusy(true);
    setOutcome(null);
    const next = await applyMatchDecisions(scanId, await file.text());
    setOutcome(next);
    setBusy(false);
    if (next.ok) {
      // No counts in the answer means they could not be computed; the old ones
      // no longer hold.
      onResultPatch?.({
        ...(next.results && { results: next.results }),
        scanoss: { ...scanoss, counts: next.counts },
      });
    }
  };

  return (
    <section className="bl-box" data-testid="match-review" aria-labelledby="match-review-title">
      <div className="bl-box-head"><h2 id="match-review-title">{t(screen ? "matchReview.screenTitle" : "matchReview.title")}</h2></div>
      <div className="bl-box-body bl-stack-8">
        <p className="bl-muted bl-small bl-flat">{t("matchReview.body")}</p>
        {done && (
          <div className="bl-stack-8" data-testid="match-progress">
            <ProgressBar progress={(done.done / done.total) * 100} aria-label={t("matchReview.progressLabel")} />
            <span className="bl-small">{t("matchReview.progress", { done: fmt(done.done), total: fmt(done.total) })}</span>
          </div>
        )}
        {counts && (
          <dl className="bl-match-tiers" data-testid="match-counts">
            {(["decide", "auto", "reference"] as const).map((tier) => (
              <div key={tier}>
                <dt>{t(`matchReview.tier.${tier}`)}</dt>
                <dd data-testid={`match-count-${tier}`}>{fmt(counts[tier])}</dd>
              </div>
            ))}
          </dl>
        )}
        {/* The entry row of the Overview names the reasons; this screen has none. */}
        {screen && counts && counts.decide > 0 && (
          <p className="bl-muted bl-small bl-flat" data-testid="match-reasons">
            {pendingReasons(counts)
              .map(([reason, n]) => `${t(`matchReview.reason.${reason}`)} ${fmt(n)}`)
              .join(", ")}
          </p>
        )}
        <p className="bl-inline bl-wrap bl-flat">
          {showOpen && (
            <LinkButton
              variant={screen || !counts ? "primary" : "default"}
              size="small"
              href={fileUrl(scanId, page)}
              target="_blank"
              rel="noopener noreferrer"
              trailingVisual={LinkExternalIcon}
            >
              {t("matchReview.open")}
              <span className="bl-visually-hidden">, {t("nav.opensNewTab")}</span>
            </LinkButton>
          )}
          <Button size="small" disabled={busy} onClick={() => input.current?.click()}>{t("matchReview.upload")}</Button>
        </p>
        <p className="bl-muted bl-small bl-flat">{t("matchReview.replaces")}</p>
        <input
          ref={input}
          type="file"
          accept=".json,application/json"
          className="bl-visually-hidden"
          tabIndex={-1}
          aria-label={t("matchReview.upload")}
          onChange={(e) => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (file) void send(file);
          }}
        />
        <div role="status">
          {outcome?.ok === true && (
            <p className="bl-small">
              {t("matchReview.applied", { matched: outcome.matched, leftOut: outcome.leftOut })}{" "}
              {/* The same number as the entry row and the sidebar: sources, not components. */}
              {outcome.counts && `${t("matchReview.stillToDecide", { n: fmt(outcome.counts.decide) })} `}
              {t("matchReview.reviewedLabel")}{" "}
              <a href={fileUrl(scanId, outcome.file)} download={outcome.file}>{outcome.file}</a>
            </p>
          )}
          {outcome?.ok === false && (
            <p className="bl-small">
              {t(outcome.status === 422 ? "matchReview.noMatch" : outcome.status === 400 || outcome.status === 413 ? "matchReview.invalid" : "matchReview.failed")}
            </p>
          )}
        </div>
        {outcome?.ok !== true && (
          <p className="bl-muted bl-small bl-flat" data-testid="match-reviewed">
            {t("matchReview.reviewedLabel")}{" "}
            {reviewed ? (
              <a href={fileUrl(scanId, reviewed)} download={reviewed}>{reviewed}</a>
            ) : (
              t("matchReview.reviewedNone")
            )}
          </p>
        )}
      </div>
    </section>
  );
}
