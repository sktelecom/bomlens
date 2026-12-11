// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import {
  AlertIcon,
  CheckCircleFillIcon,
  CircleIcon,
  ClockIcon,
  InfoIcon,
  RepoForkedIcon,
  ShieldCheckIcon,
} from "@primer/octicons-react";
import { Label } from "@primer/react";
import { useTranslation } from "react-i18next";

import type { MatchDecision, MatchItem, MatchLicenseClass } from "@/lib/api";
import { isMarkedLater } from "@/lib/matches";

/** The copyleft class of a license, in the colours the Licenses screen uses. */
export function ClassLabel({ value }: { value: MatchLicenseClass }) {
  const { t } = useTranslation();
  const cat = value === "strong" || value === "weak" ? value : null;
  return (
    <Label
      variant="secondary"
      style={cat ? { color: `rgb(var(--cat-${cat}-fg))`, borderColor: `rgb(var(--cat-${cat}-border))` } : undefined}
    >
      {t(`matches.class.${value}`)}
    </Label>
  );
}

export function ReasonLabels({ reasons }: { reasons: string[] }) {
  const { t } = useTranslation();
  return (
    <>
      {reasons.map((r) => (
        <Label key={r} variant={r === "copyleft" || r === "contest" ? "attention" : "secondary"}>
          {t(`matchReview.reason.${r}`)}
        </Label>
      ))}
    </>
  );
}

/** What stands for an item in the list: its state at a glance. */
export function StateIcon({ item }: { item: MatchItem }) {
  const { t } = useTranslation();
  const [Icon, color, key] =
    item.state === "decided"
      ? [CheckCircleFillIcon, "var(--fgColor-done)", "decided"]
      : item.state === "recheck"
        ? [AlertIcon, "var(--fgColor-attention)", "recheck"]
        : isMarkedLater(item)
          ? [ClockIcon, "var(--fgColor-muted)", "later"]
          : item.state === "auto"
            ? [ShieldCheckIcon, "var(--fgColor-success)", "auto"]
            : item.state === "reference"
              ? [InfoIcon, "var(--fgColor-muted)", "reference"]
              : [item.kind === "contest" ? RepoForkedIcon : CircleIcon, "var(--fgColor-attention)", "decide"];
  return (
    <span className="bl-mr-state" style={{ color }}>
      <Icon size={16} />
      <span className="bl-visually-hidden">{t(`matches.state.${key}`)}, </span>
    </span>
  );
}

/** "Added as third-party code", with what the decision names. */
export function useDecisionText() {
  const { t } = useTranslation();
  return (d: MatchDecision) => {
    const extra = d.decision === "origin" ? d.choice : d.decision === "version" ? d.version : d.declared_as;
    return extra ? `${t(`matches.done.${d.decision}`)} (${extra})` : t(`matches.done.${d.decision}`);
  };
}
