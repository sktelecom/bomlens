// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { useMemo } from "react";
import { useTranslation } from "react-i18next";

import { componentRows, type DoneEvent } from "@/lib/api";
import { fieldCoverage } from "@/lib/fieldCoverage";
import { useFormatNumber } from "@/lib/format";
import { scanHash } from "@/lib/route";

import { OvBox, OvRow } from "./parts";

/**
 * How complete the component list is: the direct and transitive dependency
 * counts, and the share of components that carry each identifying field. A share
 * below 100% opens the Components list of the ones without it.
 */
export function FieldsPanel({ result, scanId }: { result: DoneEvent; scanId: string | null }) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  const sbom = result.sbom;
  const list = sbom?.componentList;
  const hasFields = Boolean(sbom?.componentFields);
  const rows = useMemo(() => fieldCoverage(list ?? [], hasFields), [list, hasFields]);
  if (rows.length === 0) return null;
  const hasFiles = (list ?? []).some((c) => c.type === "file");
  const direct = sbom?.directCount ?? 0;
  const transitive = sbom?.transitiveCount ?? 0;
  return (
    <OvBox testId="component-data" title={t("overview.fields.title")}>
      {sbom?.truncated && (
        <p className="bl-muted bl-small bl-flat bl-box-body" data-testid="fields-basis">
          {t("overview.fields.basis", { shown: fmt(list?.length ?? 0), total: fmt(componentRows(sbom)) })}
        </p>
      )}
      {hasFiles && (
        <p className="bl-muted bl-small bl-flat bl-box-body" data-testid="fields-files">
          {t("overview.fields.filesExcluded")}
        </p>
      )}
      <ul className="bl-ovlist">
        {direct + transitive > 0 && (
          <li>
            <OvRow
              href={scanId ? scanHash(scanId, "dependencies") : undefined}
              end={
                <span className="bl-muted bl-small bl-num">
                  {t("overview.fields.direct", { n: fmt(direct) })} · {t("overview.fields.transitive", { n: fmt(transitive) })}
                </span>
              }
            >
              {t("overview.fields.dependencies")}
            </OvRow>
          </li>
        )}
        {rows.map((r) => {
          const missing = r.total - r.have;
          const share = t("overview.fields.share", { percent: r.percent, have: fmt(r.have), total: fmt(r.total) });
          const name = t(`overview.fields.${r.field}`);
          return (
            <li key={r.field}>
              <OvRow
                href={scanId && missing > 0 ? scanHash(scanId, "components", r.query) : undefined}
                label={
                  scanId && missing > 0
                    ? `${t("overview.fields.showMissing", { field: name, missing: fmt(missing) })}. ${share}`
                    : undefined
                }
                end={<span className="bl-muted bl-small bl-num">{share}</span>}
              >
                {name}
              </OvRow>
            </li>
          );
        })}
      </ul>
    </OvBox>
  );
}
