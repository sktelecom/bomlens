// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import {
  FileIcon,
  HistoryIcon,
} from "@primer/octicons-react";
import { Button, Label } from "@primer/react";
import { Blankslate } from "@primer/react/experimental";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import type { MatchDecision, MatchItem } from "@/lib/api";
import { formatDateTime, useFormatNumber } from "@/lib/format";
import { choiceOf, namesItem, sameEntry } from "@/lib/matches";

import { ClassLabel, useDecisionText } from "./labels";

/** The candidates of a file several sources claim. Choosing one only previews
 *  its original; it decides nothing. */
export function CandidateTable({
  item,
  selected,
  onSelect,
}: {
  item: MatchItem;
  selected: number;
  onSelect: (index: number) => void;
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  return (
    <div className="bl-mr-scroll">
      <table className="bl-mr-table" aria-label={t("matches.candidates.title")}>
        <thead>
          <tr>
            <th scope="col">
              <span className="bl-visually-hidden">{t("matches.candidates.pick")}</span>
            </th>
            <th scope="col">{t("matches.detail.source")}</th>
            <th scope="col">{t("matches.files.version")}</th>
            <th scope="col">{t("matches.candidates.license")}</th>
            <th scope="col">{t("matches.candidates.class")}</th>
            <th scope="col">{t("matches.files.match")}</th>
            <th scope="col">{t("matches.candidates.lines")}</th>
            <th scope="col">{t("matches.candidates.key")}</th>
          </tr>
        </thead>
        <tbody>
          {item.files.map((c, i) => (
            <tr key={choiceOf(c) || i} className={i === selected ? "bl-mr-sel" : undefined} onClick={() => onSelect(i)}>
              <td>
                <input
                  type="radio"
                  name="match-candidate"
                  checked={i === selected}
                  onChange={() => onSelect(i)}
                  aria-label={`${c.component} ${c.version}`}
                />
              </td>
              <td>
                <strong>{c.component}</strong>
                <div className="bl-muted bl-small bl-mono">{c.purl}</div>
                <div className="bl-muted bl-small bl-mono">{c.origin_file}</div>
              </td>
              <td>{c.candidates.join(", ") || c.version}</td>
              <td>{c.licenses.join(", ") || t("matches.unknown")}</td>
              <td>
                <ClassLabel value={c.class} />
              </td>
              <td>{fmt(Math.round(c.matched))}%</td>
              <td className="bl-mono bl-small">
                {c.lines}
                {c.oss_lines ? ` / ${c.oss_lines}` : ""}
              </td>
              <td>{i < 9 && <kbd className="bl-kbd">{i + 1}</kbd>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const STEP = 500;

export function FilesTab({
  item,
  selected,
  onOpen,
}: {
  item: MatchItem;
  selected: number;
  onOpen: (index: number) => void;
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  const [limit, setLimit] = useState(STEP);
  const added = new Set(item.previous?.newFiles ?? []);
  return (
    <div className="bl-stack-8">
      {item.previous && item.previous.missingFiles > 0 && (
        <p className="bl-muted bl-small bl-flat">
          {t("matches.previous.missing", { count: item.previous.missingFiles, n: fmt(item.previous.missingFiles) })}
        </p>
      )}
      <div className="bl-mr-scroll">
        <table className="bl-mr-table" aria-label={t("matches.detail.files")}>
          <thead>
            <tr>
              <th scope="col">{t("matches.files.path")}</th>
              <th scope="col">{t("matches.files.match")}</th>
              <th scope="col">{t("matches.files.ourLines")}</th>
              <th scope="col">{t("matches.files.originFile")}</th>
              <th scope="col">{t("matches.files.originLines")}</th>
              <th scope="col">{t("matches.files.version")}</th>
              {item.previous && <th scope="col">{t("matches.files.state")}</th>}
            </tr>
          </thead>
          <tbody>
            {item.files.slice(0, limit).map((f, i) => (
              <tr key={`${f.path}:${f.rkey}:${i}`} className={i === selected ? "bl-mr-sel" : undefined}>
                <td className="bl-mono bl-small">
                  <button type="button" className="bl-mr-link" onClick={() => onOpen(i)}>
                    {f.path}
                  </button>
                </td>
                <td>{fmt(Math.round(f.matched))}%</td>
                <td className="bl-mono bl-small">{f.lines}</td>
                <td className="bl-mono bl-small">{f.origin_file}</td>
                <td className="bl-mono bl-small">{f.oss_lines}</td>
                <td>{f.version}</td>
                {item.previous && (
                  <td>{added.has(f.path) && <Label variant="attention">{t("matches.files.newly")}</Label>}</td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {item.files.length > limit && (
        <p className="bl-flat">
          <Button size="small" onClick={() => setLimit((n) => n + STEP)}>
            {t("matches.files.more", { n: fmt(item.files.length - limit) })}
          </Button>
        </p>
      )}
    </div>
  );
}

export function HistoryTab({ item, decisions }: { item: MatchItem; decisions: MatchDecision[] }) {
  const { t, i18n } = useTranslation();
  const decisionText = useDecisionText();
  const entries = decisions.filter((d) => namesItem(d, item)).reverse();
  // Only a decision that stands is Current: an item that is back in Check again, or marked later, has none.
  const standing = item.state === "decided" && item.decision ? item.decision : null;
  const current = standing ? entries.findIndex((d) => sameEntry(d, standing)) : -1;
  if (!entries.length) {
    return (
      <Blankslate spacious={false} data-testid="match-history-empty">
        <Blankslate.Visual>
          <HistoryIcon size={24} />
        </Blankslate.Visual>
        <Blankslate.Heading as="h3">{t("matches.history.empty")}</Blankslate.Heading>
        <Blankslate.Description>{t("matches.history.emptyBody")}</Blankslate.Description>
      </Blankslate>
    );
  }
  return (
    <ol className="bl-mr-history">
      {entries.map((d, i) => (
        <li key={i} className={i === current ? undefined : "bl-mr-history-old"} data-testid={i === current ? "match-history-current" : "match-history-old"}>
          <HistoryIcon size={16} />
          <div>
            <strong>{decisionText(d)}</strong>{" "}
            {i === current && <Label variant="accent">{t("matches.history.current")}</Label>}
            {i !== current && standing && <Label variant="secondary">{t("matches.history.replaced")}</Label>}{" "}
            {d.needs_sample && <Label variant="attention">{t("matches.history.needsSecondLook")}</Label>}{" "}
            {d.carried_from && <Label variant="secondary">{t("matches.history.carriedFrom", { from: d.carried_from })}</Label>}{" "}
            <span className="bl-muted bl-small">
              {[d.reviewer, d.at ? formatDateTime(Date.parse(d.at) / 1000, i18n.language) : ""].filter(Boolean).join(", ")}
            </span>
            {d.reason && <div className="bl-small">{d.reason}</div>}
          </div>
        </li>
      ))}
    </ol>
  );
}
