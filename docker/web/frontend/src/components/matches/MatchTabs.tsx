// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { CounterLabel } from "@primer/react";
import type { ReactNode } from "react";

/**
 * A tab strip in the look of Primer's UnderlineNav. Not that component: its
 * overflow menu is labelled in English only. A tab with `href` is a link (the
 * tab is part of the address), without one a button.
 */
export function MatchTabs({
  label,
  tabs,
  small = false,
}: {
  label: string;
  small?: boolean;
  tabs: Array<{
    id: string;
    name: ReactNode;
    count?: string;
    attention?: boolean;
    current: boolean;
    href?: string;
    onSelect?: () => void;
  }>;
}) {
  return (
    <nav className={small ? "bl-mr-tabs bl-mr-tabs-small" : "bl-mr-tabs"} aria-label={label}>
      <ul>
        {tabs.map((tab) => {
          const inner = (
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
          return (
            <li key={tab.id}>
              {tab.href ? (
                <a href={tab.href} aria-current={tab.current ? "page" : undefined} data-tab={tab.id}>
                  {inner}
                </a>
              ) : (
                <button type="button" aria-pressed={tab.current} onClick={tab.onSelect} data-tab={tab.id}>
                  {inner}
                </button>
              )}
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
