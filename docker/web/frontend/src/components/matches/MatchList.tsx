// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { CheckIcon, SearchIcon, SidebarCollapseIcon } from "@primer/octicons-react";
import { ActionList, ActionMenu, Button, Checkbox, IconButton, Label, TextInput } from "@primer/react";
import { type ReactNode, type RefObject, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import type { MatchItem, MatchState } from "@/lib/api";
import { useFormatNumber } from "@/lib/format";
import { itemKey, LIST_PAGE, listLength, matchedAmount, type MatchSort, sameItem, versionSummary } from "@/lib/matches";
import { scanHash } from "@/lib/route";

import { ClassLabel, ReasonLabels, StateIcon, useDecisionText } from "./labels";

const REASONS = ["contest", "partial", "versions", "license", "copyleft"] as const;
const SORTS: MatchSort[] = ["lines", "files", "name"];

export function MatchList({
  scanId,
  tab,
  items,
  selected,
  query,
  onQuery,
  reasons,
  onToggleReason,
  sort,
  onSort,
  searchRef,
  onHide,
  footer,
  select,
}: {
  scanId: string;
  tab: MatchState;
  items: MatchItem[];
  selected: MatchItem | null;
  query: string;
  onQuery: (q: string) => void;
  reasons: ReadonlySet<string>;
  onToggleReason: (r: string) => void;
  sort: MatchSort;
  onSort: (s: MatchSort) => void;
  searchRef: RefObject<HTMLInputElement>;
  onHide: () => void;
  footer: ReactNode;
  /** Ticking rows to decide several at once; absent where nothing can be decided. */
  select?: {
    checked: ReadonlySet<string>;
    /** `shift` extends the choice from the row ticked last. */
    onToggle: (item: MatchItem, shift: boolean) => void;
    onToggleAll: () => void;
    /** A save is running: the choice is not changed meanwhile. */
    busy: boolean;
    bar: ReactNode;
  };
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  const decisionText = useDecisionText();
  const rows = useRef<HTMLUListElement>(null);

  // A long list is drawn a page at a time; another list starts over.
  const listKey = `${tab}|${sort}|${query}|${[...reasons].join()}`;
  const [page, setPage] = useState({ key: listKey, asked: LIST_PAGE });
  const at = selected ? items.findIndex((i) => sameItem(i, selected)) : -1;
  const length = listLength(page.key === listKey ? page.asked : LIST_PAGE, at);
  const shown = items.slice(0, length);

  // Rows that share a name are told apart by where they come from.
  const sameName = useMemo(() => {
    const seen = new Set<string>();
    const twice = new Set<string>();
    for (const i of items) (seen.has(i.name) ? twice : seen).add(i.name);
    return twice;
  }, [items]);

  // The chosen row stays in view when the keyboard moves it.
  useEffect(() => {
    rows.current?.querySelector('[aria-current="true"]')?.scrollIntoView({ block: "nearest" });
  }, [selected?.id]);

  return (
    <section className="bl-mr-list" aria-label={t("matches.list.label")}>
      <div className="bl-mr-filters">
        <div className="bl-mr-row">
          <TextInput
            ref={searchRef}
            className="bl-mr-search"
            leadingVisual={SearchIcon}
            placeholder={t("matches.list.search")}
            aria-label={t("matches.list.search")}
            aria-keyshortcuts="/"
            value={query}
            onChange={(e) => onQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") e.currentTarget.blur();
            }}
          />
          <IconButton
            icon={SidebarCollapseIcon}
            variant="invisible"
            aria-label={t("matches.list.hide")}
            onClick={onHide}
          />
        </div>
        <div className="bl-mr-row">
          <ActionMenu>
            <ActionMenu.Button size="small" count={reasons.size || undefined}>
              {t("matches.list.reason")}
            </ActionMenu.Button>
            <ActionMenu.Overlay width="auto">
              <ActionList selectionVariant="multiple" aria-label={t("matches.list.reason")}>
                {REASONS.map((r) => (
                  <ActionList.Item
                    key={r}
                    selected={reasons.has(r)}
                    onSelect={(e) => {
                      e.preventDefault();
                      onToggleReason(r);
                    }}
                  >
                    {t(`matchReview.reason.${r}`)}
                  </ActionList.Item>
                ))}
              </ActionList>
            </ActionMenu.Overlay>
          </ActionMenu>
          <ActionMenu>
            <ActionMenu.Button size="small">
              {t("matches.list.sort", { by: t(`matches.list.sortBy.${sort}`) })}
            </ActionMenu.Button>
            <ActionMenu.Overlay width="auto">
              <ActionList selectionVariant="single" aria-label={t("matches.list.sortLabel")}>
                {SORTS.map((s) => (
                  <ActionList.Item key={s} selected={sort === s} onSelect={() => onSort(s)}>
                    {t(`matches.list.sortBy.${s}`)}
                  </ActionList.Item>
                ))}
              </ActionList>
            </ActionMenu.Overlay>
          </ActionMenu>
          <span className="bl-muted bl-small bl-mr-end" data-testid="match-list-count">
            {t("matches.list.count", { n: fmt(items.length) })}
          </span>
        </div>
      </div>
      {select && items.length > 0 && (
        <label className="bl-mr-all bl-small">
          <Checkbox
            checked={items.every((i) => select.checked.has(itemKey(i)))}
            indeterminate={
              !items.every((i) => select.checked.has(itemKey(i))) && items.some((i) => select.checked.has(itemKey(i)))
            }
            disabled={select.busy}
            onChange={select.onToggleAll}
            data-testid="match-select-all"
          />
          {t("matches.bulk.all", { n: fmt(items.length) })}
        </label>
      )}
      {select?.bar}
      {items.length === 0 ? (
        <p className="bl-muted bl-small bl-mr-none" data-testid="match-list-empty">
          {query.trim() || reasons.size ? t("matches.list.noHit") : t("matches.list.emptyTab")}
        </p>
      ) : null}
      <ul className="bl-mr-rows" ref={rows} data-testid="match-rows">
        {shown.map((item) => {
          const amount = matchedAmount(item);
          const versions = versionSummary(item.versions);
          const current = selected !== null && sameItem(item, selected);
          return (
            <li key={itemKey(item)} className={select ? "bl-mr-li" : undefined}>
              {select && (
                <span className="bl-mr-check">
                  <Checkbox
                    checked={select.checked.has(itemKey(item))}
                    disabled={select.busy}
                    aria-label={
                      sameName.has(item.name)
                        ? t("matches.bulk.pickOf", { name: item.name, of: item.purl || item.files[0]?.path || item.key })
                        : t("matches.bulk.pick", { name: item.name })
                    }
                    onChange={(e) => select.onToggle(item, Boolean((e.nativeEvent as MouseEvent).shiftKey))}
                  />
                </span>
              )}
              <a
                className="bl-mr-item"
                href={scanHash(scanId, "matches", { tab }, item.id)}
                aria-current={current ? "true" : undefined}
              >
                <StateIcon item={item} />
                <span className="bl-mr-item-main">
                  <span className="bl-mr-line">
                    <span className={item.kind === "contest" ? "bl-mr-name bl-mono" : "bl-mr-name"} title={item.name}>
                      {item.name}
                    </span>
                    {versions.first && (
                      <span className="bl-muted bl-small">
                        {versions.more
                          ? t("matches.list.versions", { v: versions.first, n: versions.more })
                          : versions.first}
                      </span>
                    )}
                    <span className="bl-muted bl-small bl-mr-end">
                      {amount.whole && !amount.lines
                        ? t("matches.list.whole")
                        : t("matches.list.lines", { count: amount.lines, n: fmt(amount.lines) })}
                    </span>
                  </span>
                  <span className="bl-mr-line bl-mr-wrap">
                    {item.state === "decided" && item.decision && (
                      <Label variant="done">{decisionText(item.decision)}</Label>
                    )}
                    {item.state === "decided" && item.decision?.needs_sample && (
                      <Label variant="attention">{t("matches.checkAgainByOther")}</Label>
                    )}
                    {item.state === "recheck" && <Label variant="attention">{t("matches.tab.recheck")}</Label>}
                    {item.decision?.decision === "later" && (
                      <Label variant="secondary">
                        <CheckIcon size={12} /> {t("matches.done.later")}
                      </Label>
                    )}
                    <ReasonLabels reasons={item.reasons} />
                    {item.kind === "group" && (item.class === "strong" || item.class === "weak") && (
                      <ClassLabel value={item.class} />
                    )}
                    <span className="bl-muted bl-small">
                      {item.kind === "contest"
                        ? t("matches.list.candidates", { count: item.files.length, n: fmt(item.files.length) })
                        : t("matches.list.files", { count: item.files.length, n: fmt(item.files.length) })}
                    </span>
                  </span>
                </span>
              </a>
            </li>
          );
        })}
        {items.length > shown.length && (
          <li className="bl-mr-more">
            <Button size="small" onClick={() => setPage({ key: listKey, asked: length + LIST_PAGE })}>
              {t("matches.list.more", { n: fmt(items.length - shown.length) })}
            </Button>
          </li>
        )}
      </ul>
      <div className="bl-mr-foot">{footer}</div>
    </section>
  );
}
