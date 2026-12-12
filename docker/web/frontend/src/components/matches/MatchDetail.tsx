// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import {
  AlertIcon,
  CheckCircleFillIcon,
  LinkExternalIcon,
  RepoForkedIcon,
  SidebarExpandIcon,
} from "@primer/octicons-react";
import { ActionList, ActionMenu, Button, Label, ProgressBar } from "@primer/react";
import { useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import type { MatchDecisionKind, MatchItem, MatchReviewData } from "@/lib/api";
import { formatDateTime, useFormatNumber } from "@/lib/format";
import { decisionKinds, repeatEntry, safeUrl, versionSummary } from "@/lib/matches";

import { ClassLabel, useDecisionText } from "./labels";
import { MatchCompare } from "./MatchCompare";
import { CandidateTable, FilesTab, HistoryTab } from "./MatchExtras";
import { MatchTabs } from "./MatchTabs";
import { TreePanel } from "./MatchTree";

export type DetailTab = "compare" | "files" | "tree" | "history";

/** What the reader is looking at inside one item; none of it is saved. */
export interface DetailView {
  tab: DetailTab;
  /** The file of a group, or the candidate of a contest. */
  file: number;
  region: number;
  /** A decided item shows the decision buttons again. */
  changing: boolean;
  /** Counts the requests to see a region or a file; the comparison goes there. */
  aim: number;
}

export const FRESH_VIEW: DetailView = { tab: "compare", file: 0, region: 0, changing: false, aim: 0 };

const SHORTCUT: Partial<Record<MatchDecisionKind, string>> = {
  add: "a",
  ours: "o",
  coincidence: "x",
  declared: "d",
  version: "v",
  later: "l",
  origin: "Enter",
};

export function MatchDetail({
  scanId,
  item,
  data,
  view,
  onView,
  onDecide,
  onRepeat,
  onUndo,
  canUndo,
  busy,
  onShowList,
  wrap,
  onWrap,
}: {
  scanId: string;
  item: MatchItem;
  data: MatchReviewData;
  view: DetailView;
  onView: (patch: Partial<DetailView>) => void;
  onDecide: (kind: MatchDecisionKind) => void;
  onRepeat: () => void;
  onUndo: () => void;
  /** This item's decision is the last one saved, so undo takes it back. */
  canUndo: boolean;
  busy: boolean;
  /** Set while the list is hidden. */
  onShowList?: () => void;
  /** Long lines of the comparison wrap; the screen keeps it from item to item. */
  wrap: boolean;
  onWrap: (wrap: boolean) => void;
}) {
  const { t, i18n } = useTranslation();
  const fmt = useFormatNumber();
  const decisionText = useDecisionText();
  const contest = item.kind === "contest";
  const index = view.file < item.files.length ? view.file : 0;
  const file = item.files[index];
  const versions = Object.entries(item.versions);
  const summary = versionSummary(item.versions);
  const decided = item.state === "decided" && item.decision;
  const when = (at?: string) => (at ? formatDateTime(Date.parse(at) / 1000, i18n.language) : "");
  const candidate = file ? `${file.component} ${file.version}` : "";

  const why = [
    ...(item.tier === "auto" ? [t("matches.why.auto")] : []),
    ...(item.tier === "reference" ? [t("matches.why.reference")] : []),
    ...item.reasons.map((r) => t(`matches.why.${r}`, { v: versions.map(([v]) => v).join(", ") })),
    ...(contest && item.differs ? [t("matches.why.differs")] : []),
  ];

  const label = (kind: MatchDecisionKind) =>
    kind === "origin" ? t("matches.decide.origin", { name: candidate }) : t(`matches.decide.${kind}`);
  const button = (kind: MatchDecisionKind, variant: "primary" | "default" | "invisible" = "default") => (
    <Button
      key={kind}
      variant={variant}
      size="small"
      disabled={busy}
      aria-keyshortcuts={SHORTCUT[kind]}
      onClick={() => onDecide(kind)}
    >
      {label(kind)}
    </Button>
  );
  const kinds = decisionKinds(item).filter((k) => !(decided && k === "later"));

  const tabs: DetailTab[] = contest ? ["compare", "tree", "history"] : ["compare", "files", "tree", "history"];
  const tabsId = useId();
  const tab = tabs.includes(view.tab) ? view.tab : "compare";
  // The comparison and the tree stay mounted once opened, hidden while another
  // tab shows, so going back finds the texts, folds and folders as they were.
  const [seen, setSeen] = useState<ReadonlySet<DetailTab>>(new Set([tab]));
  if (!seen.has(tab)) setSeen(new Set([...seen, tab]));

  // A request for a region or a file can come from the tree or the files tab, or
  // from a key, and switches to the comparison; the focus was on something that is
  // hidden now, so it goes to the code.
  const article = useRef<HTMLElement>(null);
  const aimed = useRef(view.aim);
  useEffect(() => {
    if (aimed.current === view.aim) return;
    aimed.current = view.aim;
    const active = document.activeElement;
    if (active && active !== document.body && active.isConnected && !active.closest("[hidden]")) return;
    article.current?.querySelector<HTMLElement>('[data-testid="match-compare"] [role="region"]')?.focus({ preventScroll: true });
  }, [view.aim]);

  return (
    <article className="bl-mr-article" data-testid="match-detail" ref={article}>
      <header className="bl-mr-pad">
        {onShowList && (
          <Button size="small" variant="invisible" leadingVisual={SidebarExpandIcon} onClick={onShowList}>
            {t("matches.list.show")}
          </Button>
        )}
        <div className="bl-mr-title">
          {contest && (
            <span style={{ color: "var(--fgColor-attention)" }}>
              <RepoForkedIcon size={16} />
            </span>
          )}
          <h2 className={contest ? "bl-mono" : undefined}>{item.name}</h2>
          {contest ? (
            <Label variant="attention">{t("matchReview.reason.contest")}</Label>
          ) : (
            <>
              {versions.length === 1 && summary.first && <Label variant="secondary">{summary.first}</Label>}
              {item.licenses.length ? (
                <Label variant="secondary">{item.licenses.join(", ")}</Label>
              ) : (
                <Label variant="attention">{t("matchReview.reason.license")}</Label>
              )}
              {item.class && item.class !== "unknown" && <ClassLabel value={item.class} />}
            </>
          )}
          {item.decision?.needs_sample && item.state === "decided" && (
            <Label variant="attention">{t("matches.checkAgainByOther")}</Label>
          )}
        </div>
        <p className="bl-mr-meta bl-muted bl-small">
          {!contest && (
            <span>
              {t("matches.detail.source")} <span className="bl-mono">{item.purl || item.name}</span>
            </span>
          )}
          {versions.length > 1 && (
            <span>
              {t("matches.detail.versions")} {versions.map(([v, n]) => `${v} (${fmt(n)})`).join(", ")}
            </span>
          )}
          <span>
            {contest
              ? t("matches.list.candidates", { count: item.files.length, n: fmt(item.files.length) })
              : t("matches.list.files", { count: item.files.length, n: fmt(item.files.length) })}
          </span>
          <span className="bl-mr-pctbar" data-testid="match-best">
            <span aria-hidden="true">
              <ProgressBar progress={Math.max(0, Math.min(100, item.best))} barSize="small" />
            </span>
            <span>{t("matches.detail.best", { n: fmt(Math.round(item.best)) })}</span>
          </span>
          {item.urls.slice(0, 3).map((url) =>
            safeUrl(url) ? (
              <a key={url} className="bl-mr-url" href={safeUrl(url)!} target="_blank" rel="noopener noreferrer">
                <LinkExternalIcon size={12} />
                {url}
                <span className="bl-visually-hidden">, {t("nav.opensNewTab")}</span>
              </a>
            ) : (
              <span key={url} className="bl-mono">
                {url}
              </span>
            ),
          )}
        </p>
        {why.length > 0 && (
          <div className="bl-small" data-testid="match-why">
            {item.tier === "decide" && <strong>{t("matches.why.title")}</strong>}
            <ul className="bl-mr-why">
              {why.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          </div>
        )}
        {item.state === "recheck" && item.previous && (
          <div className="bl-mr-banner" data-testid="match-previous">
            <AlertIcon size={16} />
            <div className="bl-small">
              <strong>{t("matches.previous.title")}</strong>
              <div>
                {t("matches.previous.body", {
                  what: decisionText(item.previous.decision),
                  who: item.previous.decision.reviewer || t("matches.unknown"),
                  date: when(item.previous.decision.at) || t("matches.unknown"),
                  added: fmt(item.previous.newFiles.length),
                  gone: fmt(item.previous.missingFiles),
                })}
              </div>
              {item.previous.decision.reason && <div>{item.previous.decision.reason}</div>}
              <div className="bl-mr-row bl-mr-wrap">
                {!contest && (
                  <Button size="small" onClick={() => onView({ tab: "files" })}>
                    {t("matches.previous.see")}
                  </Button>
                )}
                {repeatEntry(item, "-") && (
                  <Button size="small" disabled={busy} onClick={onRepeat}>
                    {t("matches.previous.repeat")}
                  </Button>
                )}
              </div>
            </div>
          </div>
        )}
      </header>

      <div className="bl-mr-decide" data-testid="match-decision-bar">
        {decided && !view.changing ? (
          <>
            <span style={{ color: "var(--fgColor-done)" }}>
              <CheckCircleFillIcon size={16} />
            </span>
            <div className="bl-mr-decided">
              <strong>{decisionText(decided)}</strong>
              <div className="bl-muted bl-small">
                {[decided.reviewer, when(decided.at), decided.reason].filter(Boolean).join(", ")}
              </div>
            </div>
            <span className="bl-mr-row bl-mr-end">
              <Button size="small" onClick={() => onView({ changing: true })}>
                {t("matches.decide.change")}
              </Button>
              {canUndo && (
                <Button size="small" disabled={busy} aria-keyshortcuts="u" onClick={onUndo}>
                  {t("matches.decide.undo")}
                </Button>
              )}
            </span>
          </>
        ) : (
          <>
            {contest ? (
              <>
                {button("origin", "primary")}
                {button("ours")}
                {button("coincidence")}
                {!decided && button("later", "invisible")}
              </>
            ) : (
              <>
                {button("add", "primary")}
                {button("ours")}
                {button("coincidence")}
                <ActionMenu>
                  <ActionMenu.Button size="small">{t("matches.decide.more")}</ActionMenu.Button>
                  <ActionMenu.Overlay width="medium">
                    <ActionList>
                      {kinds
                        .filter((k) => k === "declared" || k === "version" || k === "later")
                        .map((k) => (
                          <ActionList.Item key={k} aria-keyshortcuts={SHORTCUT[k]} onSelect={() => onDecide(k)}>
                            {label(k)}
                            <ActionList.Description variant="block">{t(`matches.decide.hint.${k}`)}</ActionList.Description>
                            <ActionList.TrailingVisual>
                              <kbd className="bl-kbd">{SHORTCUT[k]}</kbd>
                            </ActionList.TrailingVisual>
                          </ActionList.Item>
                        ))}
                    </ActionList>
                  </ActionMenu.Overlay>
                </ActionMenu>
              </>
            )}
            {view.changing && (
              <Button size="small" variant="invisible" onClick={() => onView({ changing: false })}>
                {t("matches.dialog.cancel")}
              </Button>
            )}
            {item.decision?.decision === "later" && <Label variant="secondary">{t("matches.done.later")}</Label>}
          </>
        )}
      </div>

      <div className="bl-mr-pad bl-stack-8">
        {contest && (
          <>
            {item.differs && (
              <div className="bl-mr-banner">
                <AlertIcon size={16} />
                <span className="bl-small">{t("matches.candidates.differ")}</span>
              </div>
            )}
            <CandidateTable item={item} selected={index} onSelect={(i) => onView({ file: i, region: 0 })} />
          </>
        )}
        <MatchTabs
          small
          label={t("matches.detail.views")}
          idBase={tabsId}
          tabs={tabs.map((id) => ({
            id,
            name: t(`matches.detail.${id}`),
            count: id === "files" ? fmt(item.files.length) : undefined,
            current: tab === id,
            onSelect: () => onView({ tab: id }),
          }))}
        />
        <div role="tabpanel" id={`${tabsId}-panel`} aria-labelledby={`${tabsId}-tab-${tab}`} className="bl-stack-8">
          {seen.has("compare") && file && (
            <div className="bl-mr-work-main" hidden={tab !== "compare"}>
              <MatchCompare
                key={`${item.kind}:${item.id}:${index}`}
                scanId={scanId}
                itemId={item.id}
                file={file}
                fileIndex={index}
                fileCount={item.files.length}
                onFile={
                  contest
                    ? undefined
                    : (delta) => onView({ file: (index + delta + item.files.length) % item.files.length, region: 0 })
                }
                preview={contest ? candidate : undefined}
                region={view.region}
                onRegion={(region) => onView({ region })}
                wrap={wrap}
                onWrap={onWrap}
                active={tab === "compare"}
                aim={view.aim}
              />
            </div>
          )}
          {tab === "files" && (
            <FilesTab item={item} selected={index} onOpen={(i) => onView({ file: i, region: 0, tab: "compare" })} />
          )}
          {seen.has("tree") && file && (
            <div hidden={tab !== "tree"}>
              <TreePanel
                // folders opened for one item are not left open for the next
                key={`${item.kind}:${item.id}`}
                item={item}
                tree={data.tree}
                originTrees={data.originTrees}
                selected={index}
                onOpen={(i) => onView({ file: i, region: 0, tab: "compare" })}
                active={tab === "tree"}
              />
            </div>
          )}
          {tab === "history" && <HistoryTab item={item} decisions={data.decisions} />}
        </div>
      </div>
    </article>
  );
}
