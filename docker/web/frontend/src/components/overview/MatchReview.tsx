// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@primer/react";

import { applyMatchDecisions, fileUrl, type DoneEvent, type MatchDecisionsOutcome } from "../../lib/api";

/** The source match review of a scan that kept its match result: open the review
 *  page, then send back the decisions file it downloads. */
export function MatchReview({ result, scanId }: { result: DoneEvent; scanId: string | null }) {
  const { t, i18n } = useTranslation();
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<MatchDecisionsOutcome | null>(null);
  const pages = result.scanoss?.review;
  if (!pages || !scanId) return null;
  const page = (i18n.resolvedLanguage ?? i18n.language ?? "en").startsWith("ko")
    ? (pages.ko ?? pages.en)
    : (pages.en ?? pages.ko);
  if (!page) return null;

  const send = async (file: File) => {
    setBusy(true);
    setOutcome(null);
    setOutcome(await applyMatchDecisions(scanId, await file.text()));
    setBusy(false);
  };

  return (
    <section className="bl-box" data-testid="match-review" aria-labelledby="match-review-title">
      <div className="bl-box-head"><h2 id="match-review-title">{t("matchReview.title")}</h2></div>
      <div className="bl-box-body">
        <p className="bl-muted bl-small bl-flat">{t("matchReview.body")}</p>
        <p className="bl-inline bl-wrap">
          <a href={fileUrl(scanId, page)} target="_blank" rel="noopener noreferrer">{t("matchReview.open")}</a>
          <Button size="small" disabled={busy} onClick={() => input.current?.click()}>{t("matchReview.upload")}</Button>
        </p>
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
              {t("matchReview.applied", { matched: outcome.matched, leftOut: outcome.leftOut, pending: outcome.pending })}{" "}
              <a href={fileUrl(scanId, outcome.file)} download={outcome.file}>{outcome.file}</a>
            </p>
          )}
          {outcome?.ok === false && (
            <p className="bl-small">
              {t(outcome.status === 422 ? "matchReview.noMatch" : outcome.status === 400 || outcome.status === 413 ? "matchReview.invalid" : "matchReview.failed")}
            </p>
          )}
        </div>
      </div>
    </section>
  );
}
