// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { CheckIcon, ChevronRightIcon, CopyIcon } from "@primer/octicons-react";
import { IconButton, Link } from "@primer/react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import type { ComponentItem } from "@/lib/api";
import type { SbomIndex } from "@/lib/componentDetail";
import type { GraphNode } from "@/lib/sbomGraph";

/** The raw SBOM behind an open row, while it loads and after. */
export type SbomLookup = { state: "loading" } | { state: "error" } | { state: "ready"; index: SbomIndex };

/** How many dependents are named before the rest fold into a count. */
const DEPENDENTS_SHOWN = 20;

/** A long identifier with a button that copies it. It wraps anywhere rather than
 *  widening the table. */
function Copyable({ value, label }: { value: string; label: string }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState<boolean | null>(null);
  const copy = () => {
    const done = (ok: boolean) => {
      setCopied(ok);
      window.setTimeout(() => setCopied(null), 2000);
    };
    void navigator.clipboard.writeText(value).then(
      () => done(true),
      () => done(false),
    );
  };
  return (
    <span className="bl-comp-copy">
      <code className="bl-mono">{value}</code>
      {/* No button without clipboard access (an http address other than
          localhost): the value stays selectable by hand. */}
      {typeof navigator !== "undefined" && navigator.clipboard && (
        <>
          <IconButton
            size="small"
            variant="invisible"
            icon={copied ? CheckIcon : CopyIcon}
            aria-label={t("result.copyValue", { name: label })}
            onClick={copy}
          />
          <span role="status" className={copied === false ? "bl-muted bl-small" : "bl-visually-hidden"}>
            {copied === null ? "" : t(copied ? "result.valueCopied" : "result.copyFailed")}
          </span>
        </>
      )}
    </span>
  );
}

const nodeLabel = (n: GraphNode) => (n.version ? `${n.name}@${n.version}` : n.name);

/** Supplier, hashes, CPE, and the place in the dependency graph, as rows of the
 *  detail list. A field the SBOM does not record has no row. */
export function ComponentFactRows({ item, lookup }: { item: ComponentItem; lookup?: SbomLookup }) {
  const { t } = useTranslation();
  if (!lookup || lookup.state !== "ready") {
    return lookup ? (
      <>
        <dt>{t("result.colSbomDetail")}</dt>
        <dd className="bl-muted">
          {t(lookup.state === "loading" ? "result.sbomDetailLoading" : "result.sbomDetailFailed")}
        </dd>
      </>
    ) : null;
  }
  const { index } = lookup;
  const facts = index.facts(item);
  const place = index.place(item);
  return (
    <>
      {facts?.supplier && (
        <>
          <dt>{t("result.colSupplier")}</dt>
          <dd>
            {facts.supplier.name}
            {/* The SBOM may be a third party's: only a web address becomes a link. */}
            {facts.supplier.url && /^https?:\/\//i.test(facts.supplier.url) && (
              <>
                {" "}
                <Link href={facts.supplier.url} target="_blank" rel="noreferrer">
                  {facts.supplier.url}
                </Link>
              </>
            )}
          </dd>
        </>
      )}
      {facts?.cpe && (
        <>
          <dt>CPE</dt>
          <dd>
            <Copyable value={facts.cpe} label="CPE" />
          </dd>
        </>
      )}
      {facts && facts.cpeAlternates.length > 0 && (
        <>
          <dt>{t("result.colCpeAlternates")}</dt>
          <dd>
            {facts.cpeAlternates.map((v) => (
              <Copyable key={v} value={v} label="CPE" />
            ))}
          </dd>
        </>
      )}
      {facts && facts.hashes.length > 0 && (
        <>
          <dt>{t("result.colHashes")}</dt>
          <dd data-testid="component-hashes">
            {facts.hashes.map((h, i) => (
              // The SBOM may repeat an entry, so the position is part of the key.
              <div key={`${i}-${h.alg}-${h.content}`} className="bl-comp-hash">
                <span className="bl-muted bl-small">{h.alg}</span>
                <Copyable value={h.content} label={h.alg} />
              </div>
            ))}
          </dd>
        </>
      )}
      {!index.hasDependencies ? (
        <>
          <dt>{t("result.colDependents")}</dt>
          <dd className="bl-muted">{t("result.noDependencyGraph")}</dd>
        </>
      ) : place?.root ? (
        <>
          <dt>{t("result.colDependents")}</dt>
          <dd className="bl-muted" data-testid="component-root">
            {t("result.dependentsRoot")}
          </dd>
        </>
      ) : place ? (
        <>
          <dt>{t("result.colDependents")}</dt>
          <dd data-testid="component-dependents">
            {place.dependents.length === 0 ? (
              <span className="bl-muted">{t(place.direct ? "result.dependentsProjectOnly" : "result.dependentsNone")}</span>
            ) : (
              <>
                <ul className="bl-comp-dependents">
                  {place.dependents.slice(0, DEPENDENTS_SHOWN).map((n) => (
                    <li key={n.id} className="bl-mono">
                      {nodeLabel(n)}
                    </li>
                  ))}
                </ul>
                {place.dependents.length > DEPENDENTS_SHOWN && (
                  <span className="bl-muted bl-small">
                    {t("result.dependentsMore", { count: place.dependents.length - DEPENDENTS_SHOWN })}
                  </span>
                )}
              </>
            )}
          </dd>
          <dt>{t("result.colDependencyPath")}</dt>
          <dd data-testid="component-path">
            {place.path ? (
              <ol className="bl-comp-path">
                <li>{index.rootLabel || t("result.dependencyPathRoot")}</li>
                {place.path.map((n, i) => {
                  const last = i === place.path!.length - 1;
                  return (
                    <li key={n.id} className="bl-mono" aria-current={last ? "location" : undefined}>
                      <ChevronRightIcon size={12} className="bl-muted" />
                      {last ? <b>{nodeLabel(n)}</b> : nodeLabel(n)}
                    </li>
                  );
                })}
              </ol>
            ) : (
              <span className="bl-muted">{t("result.dependencyPathNone")}</span>
            )}
          </dd>
        </>
      ) : null}
    </>
  );
}
