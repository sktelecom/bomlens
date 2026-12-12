// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import type { DoneEvent, MatchState } from "@/lib/api";
import { createLocalSource, type LocalIndex } from "@/lib/matchLocal";
import { parseHash, scanHash } from "@/lib/route";
import { warnBeforeUnload } from "@/lib/unloadGuard";

import { MATCH_ACTIONS_SLOT, MatchReviewScreen } from "@/components/matches/MatchReviewScreen";
import { MatchSourceContext } from "@/components/matches/useMatchSource";

import { browserStore, pageStorage, type StorageProblem, storageProblem } from "./store";
import "./offline.css";

/** What `snippet-review.py page` writes into the page. */
export interface OfflineData {
  lang: string;
  /** The page's identity: its decisions are kept under it. */
  id: string;
  index: LocalIndex;
  texts: Record<string, string>;
  /** Decisions the page was built with; used until the browser holds its own. */
  decisions: unknown[];
}

// The screen reads a scan result for the app's links and counters; this page has neither.
const NO_RESULT = { results: [] } as unknown as DoneEvent;
// Addresses keep the app's form (#/scan/<id>/matches/<item>?tab=), so a link into the page works the same way.
const SCAN = "review";

export function OfflineApp({ data }: { data: OfflineData }) {
  const { t } = useTranslation();
  // A browser that keeps nothing is known at once, not when the first decision is lost.
  const [refused, setRefused] = useState<StorageProblem | null>(() => storageProblem(pageStorage()));
  const source = useMemo(
    () => createLocalSource(data.index, data.texts, browserStore(data.id, pageStorage(), (problem) => setRefused((was) => was ?? problem)), data.decisions),
    [data],
  );
  const [route, setRoute] = useState(() => parseHash(window.location.hash));
  useEffect(() => {
    const onHash = () => setRoute(parseHash(window.location.hash));
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  // A browser that cannot keep the decisions loses them with the page: warn before it closes.
  useEffect(() => {
    if (!refused) return;
    window.addEventListener("beforeunload", warnBeforeUnload);
    return () => window.removeEventListener("beforeunload", warnBeforeUnload);
  }, [refused]);

  const navigate = useCallback((item: string | undefined, tab: MatchState, replace: boolean) => {
    const next = scanHash(SCAN, "matches", { tab }, item);
    if (!replace) {
      window.location.hash = next;
      return;
    }
    window.history.replaceState(null, "", next);
    setRoute(parseHash(next));
  }, []);

  const here = route.kind === "scan" && route.section === "matches" ? route : null;
  return (
    <MatchSourceContext.Provider value={source}>
      <div className="bl-off">
        <header className="bl-off-head">
          <div>
            <h1 className="bl-off-title">{t("matchReview.title")}</h1>
            {data.index.name && <p className="bl-muted bl-small bl-flat">{t("matches.offline.scan", { name: data.index.name })}</p>}
          </div>
          <span id={MATCH_ACTIONS_SLOT} className="bl-inline bl-wrap" />
        </header>
        {refused && (
          <p className="bl-mr-banner bl-small" role="alert" data-testid="offline-no-storage">
            {t(refused === "full" ? "matches.offline.storageFull" : "matches.offline.noStorage")}
          </p>
        )}
        <main>
          <MatchReviewScreen
            result={NO_RESULT}
            scanId={SCAN}
            item={here?.item}
            query={here?.query}
            onNavigate={navigate}
            fallback={null}
          />
        </main>
      </div>
    </MatchSourceContext.Provider>
  );
}
