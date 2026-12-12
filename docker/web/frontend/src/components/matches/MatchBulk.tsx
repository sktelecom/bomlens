// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { ActionList, ActionMenu, Button } from "@primer/react";
import { useTranslation } from "react-i18next";

import { useFormatNumber } from "@/lib/format";
import { BULK_KINDS, type BulkKind } from "@/lib/matches";

/** The bar above the list while rows are ticked: how many, what to decide, and what is left out. */
export function BulkBar({
  count,
  hidden,
  differs,
  eligible,
  busy,
  saving,
  onCancel,
  onDecide,
  onClear,
}: {
  count: number;
  /** Ticked rows the search or filter hides. */
  hidden: number;
  /** Ticked sources that cannot be decided together. */
  differs: number;
  /** How many of the ticked a decision can be taken on. */
  eligible: Record<BulkKind, number>;
  busy: boolean;
  /** A save is running. */
  saving: boolean;
  onCancel: () => void;
  onDecide: (kind: BulkKind) => void;
  onClear: () => void;
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  if (count === 0) return null;
  return (
    <div className="bl-mr-bulk" data-testid="match-bulk-bar" role="group" aria-label={t("matches.bulk.label")}>
      <div className="bl-mr-row bl-small">
        <strong data-testid="match-bulk-count">{t("matches.bulk.selected", { n: fmt(count) })}</strong>
        {hidden > 0 && (
          <span data-testid="match-bulk-hidden">{t("matches.bulk.hidden", { n: fmt(hidden) })}</span>
        )}
        <Button size="small" variant="invisible" className="bl-mr-end" disabled={busy} onClick={onClear}>
          {t("matches.bulk.clear")}
        </Button>
      </div>
      {differs > 0 && (
        <p className="bl-small bl-flat" data-testid="match-bulk-left-out">
          {t("matches.bulk.leftOut", { n: fmt(differs) })}
        </p>
      )}
      {saving ? (
        <Button size="small" data-testid="match-bulk-cancel" onClick={onCancel}>
          {t("matches.bulk.cancel")}
        </Button>
      ) : (
        <ActionMenu>
          <ActionMenu.Button size="small" disabled={busy || BULK_KINDS.every((k) => eligible[k] === 0)}>
            {t("matches.bulk.decide")}
          </ActionMenu.Button>
          <ActionMenu.Overlay width="auto" align="start">
            <ActionList aria-label={t("matches.bulk.decide")}>
              {BULK_KINDS.map((kind) => (
                <ActionList.Item key={kind} disabled={eligible[kind] === 0} onSelect={() => onDecide(kind)}>
                  {t(`matches.decide.${kind}`)}
                </ActionList.Item>
              ))}
            </ActionList>
          </ActionMenu.Overlay>
        </ActionMenu>
      )}
    </div>
  );
}
