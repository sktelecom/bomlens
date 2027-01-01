// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { Label } from "@primer/react";
import { useTranslation } from "react-i18next";

import type { LayerRootFinding } from "@/lib/api";
import { layerRootFindingEntries } from "@/lib/components";

/** The input SBOMs of a merge that carry a finding. A layer root is not a row of
 *  the component list, yet its malicious flag and license verdict are in the
 *  totals, so each one is named here, beside them. Nothing when there are none. */
export function LayerRootFindings({ findings }: { findings?: LayerRootFinding[] }) {
  const { t } = useTranslation();
  const entries = layerRootFindingEntries(findings, t);
  if (entries.length === 0) return null;
  return (
    <section className="bl-box" aria-labelledby="layer-root-findings" data-testid="layer-root-findings">
      <div className="bl-box-head">
        <h2 id="layer-root-findings">{t("result.layerRootTitle")}</h2>
      </div>
      <p className="bl-muted bl-lic-hint">{t("result.layerRootHint")}</p>
      <ul className="bl-rows bl-lic-layerroots">
        {entries.map((e) => (
          <li key={e.key} className="bl-lic-layerroot">
            <span className="bl-mono">{e.label}</span>
            {e.findings.map((f) => (
              <Label key={f.text} variant={f.tone} size="small">
                {f.text}
              </Label>
            ))}
          </li>
        ))}
      </ul>
    </section>
  );
}
