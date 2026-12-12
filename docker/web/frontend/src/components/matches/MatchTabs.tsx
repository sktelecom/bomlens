// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { CounterLabel } from "@primer/react";
import type { KeyboardEvent, ReactNode } from "react";

type Tab = {
  id: string;
  name: ReactNode;
  count?: string;
  attention?: boolean;
  current: boolean;
  href?: string;
  onSelect?: () => void;
};

/**
 * A tab strip in the look of Primer's UnderlineNav. Not that component: its
 * overflow menu is labelled in English only. Tabs with `href` are links (the
 * tab is part of the address, a navigation); without one they are the tabs of
 * a panel on the same screen: a tablist with arrow-key movement, whose panel
 * the caller marks with `${idBase}-panel`.
 */
export function MatchTabs({
  label,
  tabs,
  small = false,
  idBase,
}: {
  label: string;
  small?: boolean;
  tabs: Tab[];
  /** Prefix of the ids that tie each tab to its panel. */
  idBase?: string;
}) {
  const className = small ? "bl-mr-tabs bl-mr-tabs-small" : "bl-mr-tabs";
  const content = (tab: Tab) => (
    <>
      {tab.name}
      {tab.count !== undefined && (
        <>
          {" "}
          <CounterLabel className={tab.attention ? "bl-count-attention" : undefined}>{tab.count}</CounterLabel>
        </>
      )}
    </>
  );

  if (tabs.some((tab) => tab.href)) {
    return (
      <nav className={className} aria-label={label}>
        <ul>
          {tabs.map((tab) => (
            <li key={tab.id}>
              <a href={tab.href} aria-current={tab.current ? "page" : undefined} data-tab={tab.id}>
                {content(tab)}
              </a>
            </li>
          ))}
        </ul>
      </nav>
    );
  }

  // Arrow keys move between the tabs and select the one reached.
  const move = (e: KeyboardEvent<HTMLElement>, at: number) => {
    const to =
      e.key === "ArrowRight" ? (at + 1) % tabs.length : e.key === "ArrowLeft" ? (at + tabs.length - 1) % tabs.length : e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : -1;
    if (to < 0) return;
    e.preventDefault();
    tabs[to].onSelect?.();
    const list = e.currentTarget.parentElement;
    window.setTimeout(() => list?.querySelectorAll<HTMLElement>('[role="tab"]')[to]?.focus(), 0);
  };
  return (
    <div className={className} role="tablist" aria-label={label}>
      {tabs.map((tab, i) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          id={idBase ? `${idBase}-tab-${tab.id}` : undefined}
          aria-selected={tab.current}
          aria-controls={idBase && tab.current ? `${idBase}-panel` : undefined}
          tabIndex={tab.current ? 0 : -1}
          onClick={tab.onSelect}
          onKeyDown={(e) => move(e, i)}
          data-tab={tab.id}
        >
          {content(tab)}
        </button>
      ))}
    </div>
  );
}
