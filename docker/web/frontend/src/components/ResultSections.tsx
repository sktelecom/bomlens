// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { useTranslation } from "react-i18next";

import { ShieldIcon } from "@primer/octicons-react";
import { Blankslate } from "@primer/react/experimental";
import { componentRows, type DoneEvent, type MatchState, type RecentScan, type ResultFile, type Severity } from "@/lib/api";
import { hasOutboundLicenseField, type LicenseRiskTier } from "@/lib/licenses";
import type { SectionId } from "@/lib/nav";
import {
  inputSbomFileName,
  isAiScan,
  sbomFileName,
  scancodeFileName,
  sourceSnapshotFileName,
  sourceTreeFileName,
} from "@/lib/results";
import { scanHash, type RouteQuery } from "@/lib/route";

import { ArtifactsSection, Overview } from "./Overview";
import { ComponentsTable } from "./ComponentsTable";
import { ConformancePanel } from "./ConformancePanel";
import { DependenciesPanel } from "./DependenciesPanel";
import { InputSbomPanel } from "./InputSbomPanel";
import { Licenses } from "./Licenses";
import { MatchReview } from "./overview/MatchReview";
import { MatchReviewScreen } from "./matches/MatchReviewScreen";
import { ModelsDatasets } from "./ModelsDatasets";
import { SourceTreePanel } from "./SourceTreePanel";
import { VulnerabilitiesTable } from "./VulnerabilitiesTable";

/**
 * Renders one result section's content inside the shell canvas. The detail
 * components are the same ones the classic dashboard used; the Overview is the
 * decision-first landing (needs-attention + summaries + jump cards).
 */
export function ResultSection({
  section,
  result,
  scanId,
  recent,
  generatedAt,
  query,
  onQueryChange,
  onPick,
  onResultsChange,
  onResultPatch,
  onRescan,
  onRescanWithLicense,
  onReportProblem,
  item,
  onMatchNavigate,
}: {
  /** The item of a section that has them, from the address. */
  item?: string;
  /** The match review moved to another tab or item. */
  onMatchNavigate?: (item: string | undefined, tab: MatchState, replace: boolean) => void;
  section: SectionId;
  result: DoneEvent;
  /** The scan's id, so Overview can link into sections via `#/scan/<id>/…`. */
  scanId: string | null;
  /** Local Recent-scans list, for the Overview "vs previous scan" line. */
  recent?: RecentScan[];
  /** Unix seconds when the scan was made, for the Overview's source and time lines. */
  generatedAt?: number;
  /** This section's filter and sort state, as carried in the URL hash. Arrives
   *  from a shared link, a reload, or a pick routed in from another section. */
  query?: RouteQuery;
  /** The section changed its own filters; the shell puts them in the URL. */
  onQueryChange?: (query: RouteQuery) => void;
  /** Route into a section with a filter pre-applied (the Overview risk bars, a
   *  Licenses distribution row, a component or package name from the table the
   *  user is reading). */
  onPick?: (
    section: SectionId,
    seed: {
      severity?: Severity;
      tier?: LicenseRiskTier;
      license?: string;
      term?: string;
      /** Paired with `term` for a "View in Dependencies" jump, when the
       *  package name alone would be ambiguous (the same name resolved to two
       *  different versions in the tree). */
      version?: string;
    },
  ) => void;
  /** An artifact was produced after the scan (the on-demand SPDX export), so
   *  the owner can refresh the result it holds. */
  onResultsChange?: (files: ResultFile[]) => void;
  /** A later action changed more of the result than its listing (saving an AI
   *  declaration also refreshes the SPDX 3.0.1 summary). */
  onResultPatch?: (patch: Partial<DoneEvent>, scanId?: string) => void;
  /** Open the scan again with its settings (the top bar's re-scan). */
  onRescan?: () => void;
  /** Re-scan from the Licenses section with the outbound-license field in focus. */
  onRescanWithLicense?: () => void;
  /** Open the report-a-problem dialog (the Overview's failure banner). */
  onReportProblem?: (trigger: HTMLElement) => void;
}) {
  const { t } = useTranslation();

  switch (section) {
    case "overview":
      return (
        <Overview
          result={result}
          scanId={scanId}
          recent={recent}
          generatedAt={generatedAt}
          onReportProblem={onReportProblem}
          onResultPatch={onResultPatch}
        />
      );

    case "matches": {
      // Scans made before the review data was kept have the review page only.
      const page = <MatchReview key={scanId} result={result} scanId={scanId} screen onResultPatch={onResultPatch} />;
      return result.scanoss?.reviewData && scanId && onMatchNavigate ? (
        <MatchReviewScreen
          key={scanId}
          result={result}
          scanId={scanId}
          item={item}
          query={query}
          onNavigate={onMatchNavigate}
          onResultPatch={onResultPatch}
          fallback={page}
        />
      ) : (
        page
      );
    }

    case "components":
      return (
        <ComponentsTable
          items={result.sbom?.componentList ?? []}
          total={componentRows(result.sbom)}
          truncated={result.sbom?.truncated}
          componentFields={result.sbom?.componentFields}
          layerRootFindings={result.sbom?.layerRootFindings}
          sbomFile={sbomFileName(result)}
          scanId={scanId}
          query={query}
          onQueryChange={onQueryChange}
          onPickVulns={
            onPick && result.security
              ? (name) => onPick("vulnerabilities", { term: name })
              : undefined
          }
          onPickDependency={
            onPick
              ? (name, version) => onPick("dependencies", { term: name, version })
              : undefined
          }
        />
      );

    case "vulnerabilities":
      return result.security ? (
        <VulnerabilitiesTable
          security={result.security}
          completeness={result.completeness}
          scanId={scanId}
          query={query}
          onQueryChange={onQueryChange}
          onResultsChange={onResultsChange}
          onPickComponent={
            onPick ? (name) => onPick("components", { term: name }) : undefined
          }
          onPickDependency={
            onPick
              ? (name, version) => onPick("dependencies", { term: name, version })
              : undefined
          }
        />
      ) : (
        <div className="bl-box bl-v-state" data-testid="no-security-report">
          <Blankslate>
            <Blankslate.Visual>
              <ShieldIcon size={24} />
            </Blankslate.Visual>
            <Blankslate.Heading as="h2">{t("result.noSecurity")}</Blankslate.Heading>
            <Blankslate.Description>{t("result.noSecurityHint")}</Blankslate.Description>
          </Blankslate>
        </div>
      );

    case "licenses":
      return (
        <Licenses
          components={result.sbom?.componentList ?? []}
          total={result.sbom?.truncated ? componentRows(result.sbom) : undefined}
          query={query}
          onQueryChange={onQueryChange}
          outboundLicense={result.sbom?.outboundLicense}
          layerRootFindings={result.sbom?.layerRootFindings}
          licenseHref={
            scanId ? (license) => scanHash(scanId, "components", { license }) : undefined
          }
          onRescanWithLicense={onRescanWithLicense}
          rescanFieldAvailable={hasOutboundLicenseField(result.scanConfig?.source)}
        />
      );

    case "dependencies": {
      const sbomFile = sbomFileName(result);
      return sbomFile ? (
        <DependenciesPanel
          scanId={scanId}
          sbomFile={sbomFile}
          components={result.sbom?.componentList ?? []}
          query={query}
        />
      ) : null;
    }

    case "sourceTree": {
      const sourceFile = sourceTreeFileName(result);
      if (!sourceFile) return null;
      // ScanCode output carries per-file licenses; the structure-only
      // `_files.json` fallback does not, so hint that licenses need ScanCode.
      const hasLicenses = Boolean(scancodeFileName(result));
      return (
        <SourceTreePanel
          scanId={scanId}
          sourceFile={sourceFile}
          snapshotFile={sourceSnapshotFileName(result)}
          hasLicenses={hasLicenses}
        />
      );
    }

    case "inputSbom": {
      const inputFile = inputSbomFileName(result);
      if (!inputFile) return null;
      return (
        <InputSbomPanel
          scanId={scanId}
          inputFile={inputFile}
          componentsHref={scanId ? scanHash(scanId, "components") : undefined}
          componentsTotal={componentRows(result.sbom)}
        />
      );
    }

    case "artifacts":
      return (
        <ArtifactsSection
          result={result}
          scanId={scanId}
          onResultsChange={onResultsChange}
          onResultPatch={onResultPatch}
        />
      );

    case "models": {
      const sbomFile = sbomFileName(result);
      // A submitted AI SBOM shows its G7 checks on the Conformance screen
      // instead (that is a real review of someone else's document); only a
      // self-generated AI SBOM's disclosure gaps belong here.
      const supplied = Boolean(inputSbomFileName(result));
      return sbomFile ? (
        <ModelsDatasets
          scanId={scanId}
          sbomFile={sbomFile}
          conformance={supplied ? null : result.conformance}
          spdx3={result.spdx3}
          results={result.results}
          title={
            result.scanConfig
              ? `${result.scanConfig.project} ${result.scanConfig.version}`
              : (scanId ?? "")
          }
          onResultPatch={onResultPatch}
          onRescan={onRescan}
          declaredScan={result.scanConfig?.source === "ai-declare"}
          // The Overview's "fill" link carries ?fill=1; dropped once the
          // questions open, so a reload does not open them again.
          autoFill={query?.fill === "1"}
          onAutoFill={() => onQueryChange?.({})}
        />
      ) : null;
    }

    case "conformance":
      // nav.ts shows this section for every scan except a self-generated AI
      // SBOM, whose G7 rollup lives in Models & datasets above instead (to
      // avoid showing it twice) — see that file for the full gate.
      return result.conformance ? (
        <ConformancePanel
          conformance={result.conformance}
          scanId={scanId}
          results={result.results}
          isSuppliedDocument={Boolean(inputSbomFileName(result))}
          isAiDocument={isAiScan(result)}
          completeness={result.completeness}
          profile={result.scanConfig?.conformanceProfile}
          query={query}
          onQueryChange={onQueryChange}
        />
      ) : null;

    default:
      return null;
  }
}
