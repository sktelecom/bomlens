// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * Backend API contract (docker/web/server.py) — kept stable across the UI
 * rebuild. All network access for the app flows through this module so the
 * contract lives in one place.
 *
 *   GET /results?id=<run>      → ResultFile[] (scoped to one run folder)
 *   GET /file?id=<run>&name=<n> → raw file (download / inline view)
 *   GET /scan-stream?…         → SSE: `started` (ScanStarted), `log` (string line) + `done` (DoneEvent)
 *                                and `waiting` (ScanWaiting) while it waits for another scan of its folder
 *   GET /scan-attach?id=<run>  → SSE: the same events for a scan another request started
 *   POST /scan-cancel?id=<run> → {cancelling}: stop a running scan, from any tab
 *   GET /advisory?id=<id>              → AdvisoryResult (one CVE/GHSA/… lookup)
 *   GET /package-advisories?ecosystem=&name=&version= → PackageAdvisoriesResult
 *
 * Scans are isolated per run in OUTPUT_DIR/<run_id>/. The `id` carried by the
 * `done` event, each `/scans` entry and the `/scan` detail is the run_id (the
 * run-folder name) — every later /file, /download-all, /scan and /scan-delete
 * call must pass it. The run_id can differ from the artifact filename prefix
 * (timestamped runs are `{prefix}_{YYYYMMDD-HHMMSS}`), so address artifacts by
 * the names in `results[]` plus this `id`, never by reconstructing from
 * project/version. Omitting `id` falls back to the legacy flat layout.
 */

import spdx3Map from "@spdx3-map";

import { DEMO_DATA_BASE, IS_STATIC_DEMO } from "./demo";

/**
 * Map a server path to its captured file. A static host cannot answer query
 * strings, so `/scan?id=<run>` becomes `<base>/scan-<run>.json`; the capture
 * step writes the same names. Unmapped paths pass through unchanged — they
 * belong to write endpoints, which never run in demo mode.
 */
function apiUrl(path: string): string {
  if (!IS_STATIC_DEMO) return path;
  const [route, query] = path.split("?");
  const id = new URLSearchParams(query ?? "").get("id") ?? "";
  switch (route) {
    case "/capabilities":
      return `${DEMO_DATA_BASE}/capabilities.json`;
    case "/scans":
      return `${DEMO_DATA_BASE}/scans.json`;
    case "/scan":
      return `${DEMO_DATA_BASE}/scan-${encodeURIComponent(id)}.json`;
    case "/results":
      return `${DEMO_DATA_BASE}/results-${encodeURIComponent(id)}.json`;
    default:
      return path;
  }
}

/** Thrown by the write helpers when the read-only demo bundle calls them. The
 *  UI hides those entry points, so reaching this is a bug, not a user path. */
function demoWriteRefused(): never {
  throw new Error("This is a read-only demo — scanning is disabled.");
}

export interface ResultFile {
  name: string;
  size: number;
}

/** A license conflict on a component nested under a listed one. */
export interface NestedLicenseConflict {
  /** The nested component's name, version and group, "" for a missing one. */
  name: string;
  version: string;
  group: string;
  /** Its declared licenses, as ComponentItem.licenses. */
  licenses: string[];
  /** Its bomlens:licenseReview class, as ComponentItem.licenseReview. */
  licenseReview?: ComponentItem["licenseReview"];
  verdict: "incompatible" | "conditional";
  /** The recorded reason (bomlens:licenseConflict:why), "" when none. */
  why: string;
}

export interface ComponentItem {
  name: string;
  version: string;
  group: string;
  purl: string;
  type: string;
  licenses: string[];
  /** Identified by SCANOSS as open source copied (vendored) into the sources. */
  vendored?: boolean;
  /** Proved present by ELF structure with no version recovered. No version means no
   *  purl and no CPE, so no vulnerability database can be asked about it — a clean
   *  vulnerability result does not cover this row. */
  presenceOnly?: boolean;
  /** Version read only from the compiler mark ("GCC: (GNU) x.y") in the binaries. It says what built
   *  them, not that the compiler is installed. Its vulnerabilities are still matched. */
  compilerMarkOnly?: boolean;
  /** SCANOSS file-match confidence (e.g. "100%"), shown read-only on vendored rows. */
  matchConfidence?: string;
  /** Worst severity of the vulnerabilities affecting this component (Risk). */
  maxSeverity?: Severity;
  /** How many vulnerabilities affect this component. */
  vulnCount?: number;
  /** Direct dependency of the root, or transitive — from the dependency graph.
   *  Omitted when the SBOM carries no dependency graph (scope unknown). */
  scope?: "direct" | "transitive";
  /** AI-relevant restrictive license class needing human review, set by
   *  normalize-sbom.sh (shared license-flags.jq). Absent for ordinary licenses. */
  licenseReview?: "behavioral-use" | "non-commercial" | "no-derivatives" | "proprietary";
  /** A known-malicious package (bundled OSV snapshot). Not a severity: this one
   *  is removed rather than upgraded, so it is kept out of maxSeverity/vulnCount
   *  and shown as its own signal. */
  malicious?: boolean;
  /** The OSV advisory id (MAL-…) behind that flag. */
  maliciousId?: string;
  /** Flagged malicious packages nested under this component (its own
   *  `components`, any depth), as name@version in document order, at most 20.
   *  They have no row of their own but are in SbomSummary.maliciousCount.
   *  Absent when none. */
  nestedMalicious?: string[];
  /** How many more nested malicious packages there were beyond nestedMalicious. */
  nestedMaliciousMore?: number;
  /** Added from a declaration file (sbom-declared.cdx.json or --components)
   *  rather than found by the scan, with the origin the declaration gave
   *  (bomlens:origin). Absent on components the scan found. */
  declaredOrigin?: "first-party" | "third-party";
  /** Which snapshot said so, e.g. "osv.dev@2026-07-28" — a clean result means
   *  "not in this snapshot", so the date is part of the answer. */
  maliciousSource?: string;
  /** How this component's license sits against the project's declared outbound
   *  license (normalize-sbom.sh, rules in docker/lib/license-compat.json).
   *  Absent when no outbound license was declared — "not assessed", not clean. */
  licenseConflict?: "compatible" | "conditional" | "incompatible" | "unknown";
  /** Why that verdict — the rule's reasoning, shown beside the badge. */
  licenseConflictWhy?: string;
  /** License conflicts nested under this component (its own `components`, any
   *  depth), "incompatible" and "conditional" only, in document order, at most
   *  20. They have no row of their own but are in SbomSummary.conflictCounts.
   *  Absent when none. */
  nestedLicenseConflict?: NestedLicenseConflict[];
  /** How many more nested license conflicts there were beyond nestedLicenseConflict. */
  nestedLicenseConflictMore?: number;
  /** Source / download location (externalReferences vcs/distribution/website). */
  source?: string;
  /** Copyright holder line, when the SBOM captured one. */
  copyright?: string;
  /** The component's bom-ref, which the dependency graph addresses it by. */
  ref?: string;
  /** component.supplier.name, "" when the SBOM names none. Absent when the
   *  summary predates the field (see SbomSummary.componentFields). */
  supplier?: string;
  /** Whether the SBOM records at least one hash for it. Absent as above. */
  hasHash?: boolean;
  /** How many components depend on it. Absent without a dependency graph. */
  dependents?: number;
  /** End-of-life state from a bundled endoflife.date snapshot (enrich-eol.sh):
   *  "true" past upstream support, "false" still supported, "unknown" mapped but
   *  the cycle wasn't in the snapshot. Absent for unmapped components. */
  eol?: "true" | "false" | "unknown";
  /** The published end-of-life date (ISO), when known. */
  eolDate?: string;
  /** Behind the latest patch in its own release cycle ("true"/"false"), computed
   *  offline from the endoflife snapshot (enrich-eol.sh currency). */
  outdated?: "true" | "false";
  /** Newest known version — absolute latest from deps.dev (opt-in) if present,
   *  else the latest patch in-cycle from the offline snapshot. */
  latestVersion?: string;
  /** How many releases newer than the installed one — deps.dev opt-in only. */
  releasesBehind?: number;
  /** Publish date (ISO) of the newest version — deps.dev opt-in only. */
  lastReleased?: string;
}

export type AiUsageKind = "model" | "ai-service" | "mcp-server" | "mcp-config" | "instruction-file";
export type AiUsageReviewReason =
  | "broad-filesystem-access"
  | "unpinned-package"
  | "unencrypted-transport";

/** One AI item a source scan found in the code or its editor and agent setup
 *  (server.py's SBOM summary, `aiUsage[]`). */
export interface AiUsageItem {
  kind: AiUsageKind;
  name: string;
  purl?: string;
  /** Models and AI services. */
  provider?: string;
  /** runtime: the code calls it; development: editor and agent configuration. */
  scope: "runtime" | "development";
  /** Relative file path, may end in "#L<n>". */
  path?: string;
  /** Sorted; empty when nothing needs a look. */
  reviewReasons: AiUsageReviewReason[];
  /** AI service only: the model names it is called with. */
  models?: string[];
  detectedBy?: "bomlens";
  /** Model rows only: the Hugging Face hub lookup (--resolve-models). Absent
   *  when the lookup was not requested. */
  resolved?: "huggingface" | "unreadable" | "unreachable" | "not-attempted";
  /** HTTP status when `resolved` is "unreadable" (for example 404). */
  resolvedStatus?: number;
  license?: string;
  gated?: "auto" | "manual";
  weightFormats?: string[];
  /** Weight files in pickle formats, which can run code when loaded. */
  pickleFiles?: number;
  /** Base-model chain, for example "meta-llama/Llama-3.1-8B:llama3.1 > acme/x:apache-2.0". */
  lineage?: string;
  /** Model risk assessment of the hub's licence and its base models' licences. */
  verdict?: "ok" | "conditional" | "caution" | "review";
  /** File name of a linked model SBOM. */
  modelSbom?: string;
  hubUrl?: string;
  modelSbomLink?: string;
}

export interface SbomSummary {
  /** Software components: what the scan identified as software, the count the
   *  CLI's closing summary and the conformance report give. Files and
   *  operating-system entries are not in it (see `componentRows`). */
  components: number;
  /** Every row the list can show, files and operating-system entries included.
   *  Absent in an older result or a saved demo, where `components` was this. */
  componentRows?: number;
  /** The file entries among the rows: paths the scan catalogued, not components. */
  fileEntries?: number;
  /** Per-component detail rows. A long list comes cut (see `truncated`), file
   *  entries last, until `withAllComponents` has read the rest. */
  componentList?: ComponentItem[];
  /** True when the SBOM has more components than the server returned. */
  truncated?: boolean;
  /** The rows of componentList carry `supplier` and `hasHash`. */
  componentFields?: boolean;
  /** The AI the scanned source uses (a source scan's ai-usage step). Absent
   *  when none was found. Not part of componentList, so it does not count
   *  toward an AI scan or the Models & datasets section. */
  aiUsage?: AiUsageItem[];
  /** Set when the server capped aiUsage (500 items). */
  aiUsageTruncated?: true;
  /** Set when the scan looks like C/C++ embedded source with no package manager,
   *  hinting the user to re-run with --identify-vendored. Drives a result banner. */
  suggestIdentifyVendored?: boolean;
  /** Set when cdxgen couldn't run and the scan fell back to syft (direct deps
   *  only): "oom" | "disk-space" | "network" | "tls-trust" (a certificate the
   *  scan did not trust) | "registry-auth" (a registry refused the login) |
   *  "npmrc-refused" (the resolver refused to run the package install because
   *  of a setting in the project's .npmrc that cdxgen refuses, such as a proxy,
   *  CA, strict-ssl or prefix value) |
   *  "cdxgen-crash" (cdxgen ran and
   *  failed on its own) | "cdxgen-unavailable" (cdxgen never ran at all).
   *  Drives a result banner. */
  sbomToolDegraded?: string | null;
  /** "registry-auth" when cdxgen wrote this SBOM although the package registry
   *  refused some downloads (HTTP 401/403, bomlens:registry-refused), so some
   *  dependencies may be missing. Null or absent otherwise. Drives a notice
   *  whose advice depends on `scanConfig.source`. */
  registryRefused?: "registry-auth" | null;
  /** "static" when the scan read a lock file instead of building (the lock
   *  file's name in `detectionSource`); absent when it built. */
  detection?: string | null;
  detectionSource?: string | null;
  /** Which of Maven or Gradle built a folder that has both files
   *  (bomlens:build-tool-choice) and why (bomlens:build-tool-choice-why, in the
   *  CLI's English words); absent when the scan made no such choice. */
  buildToolChoice?: "maven" | "gradle" | null;
  buildToolChoiceWhy?: string | null;
  /** Best-effort post-process steps that failed during this scan (docker/lib/
   *  pipeline-step.sh's bomlens:pipeline-step-failed property), by step id: a
   *  valid SBOM was still produced, but that step's output may be missing or
   *  incomplete. Stamped on the document itself, so it survives a re-open, a
   *  re-`--analyze`, or the SBOM being shared without its scan log. Empty when
   *  nothing failed. This property comes from the SBOM itself, untrusted
   *  supplier input on an --analyze run, so server.py dedupes it, caps each
   *  id at 100 chars and the list at 20; the rest are counted below. */
  pipelineStepsFailed?: string[];
  /** How many more failed steps exist past the 20 in pipelineStepsFailed. */
  pipelineStepsFailedMore?: number;
  /** How much of a firmware image the unpacker could open (the
   *  bomlens:firmware:* properties scan-firmware.sh stamps). Null or absent when
   *  the image was opened in full or the document carries none. A statement of
   *  scope, not a failure: what sits in an unopened region is not in the SBOM. */
  firmwareScope?: {
    unknownPercent: number;
    unknownBytes: number;
    failedSteps: number;
    encryptedRegions: number;
    failedFormats: string[];
    missingExtractors: string[];
    /** Names past the cap in the two lists above. */
    namesMore: number;
  } | null;
  /** CycloneDX root component type (application/firmware/container/…) — drives
   *  the honest scan-kind subtitle, available on re-open (unlike the MODE). */
  componentType?: string | null;
  /** The scanned image, binary or firmware of an IMAGE, BINARY or FIRMWARE
   *  scan: the component marked bomlens:scan-target that sits under the
   *  product root. Not counted as a component. Null or absent otherwise. */
  scanTarget?: { name?: string; version?: string; type?: string; purl?: string } | null;
  /** Whether the scanned source pinned its versions ("pinned" | "unpinned").
   *  Absent for a tree that could not be judged, and for every non-source scan. */
  versionPinning?: string | null;
  /** Where the root project's versions came from when not from a fresh
   *  resolution: "installed" (an installed Python environment, or the lock file
   *  npm or pnpm wrote at install) or "npm-cache" (an offline npm install
   *  resolved from npm's cache). Absent otherwise. */
  versionSource?: "installed" | "npm-cache" | null;
  /** Direct/transitive dependency counts across the whole SBOM (0 when the SBOM
   *  has no dependency graph). Drives the Overview dependency tile. */
  directCount?: number;
  transitiveCount?: number;
  /** Components flagged past their upstream end-of-life (enrich-eol.sh). */
  eolCount?: number;
  /** EOL components that ALSO carry a vulnerability — the actionable set, since an
   *  end-of-life component has no upstream patch coming for its CVEs. */
  atRiskCount?: number;
  /** Components behind the latest patch in their own release cycle (offline
   *  currency from the endoflife snapshot). */
  outdatedCount?: number;
  /** Components that are known-malicious packages. Absent when none — the tile
   *  appears only when there is something to act on. */
  maliciousCount?: number;
  /** How many model/dataset components the pipeline stamped with each risk grade
   *  (assess-ai-risk.sh). Present on AI scans only. */
  assessCounts?: Partial<Record<"ok" | "conditional" | "caution" | "review", number>>;
  /** The outbound license the project declares on its root component. Absent
   *  when none was declared, which is what turns the conflict check off. */
  outboundLicense?: string;
  /** Conflict verdict tally across every component (not just the capped rows).
   *  Present only alongside outboundLicense. */
  conflictCounts?: {
    incompatible: number;
    conditional: number;
    unknown: number;
    compatible: number;
  };
  /** The layer roots of a merged SBOM that carry a finding (malicious, or a
   *  license conflict that is incompatible or conditional). A layer root has no
   *  row of its own, yet it is in maliciousCount and conflictCounts, so this
   *  names it. Absent when none. */
  layerRootFindings?: LayerRootFinding[];
}

/** One layer root of a merged SBOM with a finding (SbomSummary.layerRootFindings). */
export interface LayerRootFinding {
  name: string;
  version: string;
  purl: string;
  malicious?: boolean;
  licenseConflict?: "incompatible" | "conditional";
}

export const SEVERITY_ORDER = [
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
  "UNKNOWN",
] as const;
export type Severity = (typeof SEVERITY_ORDER)[number];

/** One direct dependency behind a finding. `direct` marks the component itself
 *  being a direct dependency (raise it). */
export interface IntroducedByItem {
  name: string;
  version?: string;
  direct?: boolean;
}

export interface VulnItem {
  id: string;
  /** Advisory numbers filed for this CVE (Trivy's VendorIDs: DLA-..., DSA-...,
   *  NSWG-ECO-...), other than `id`. Absent when there are none. */
  aliases?: string[];
  severity: Severity;
  pkg: string;
  installed: string;
  fixed: string;
  title: string;
  /** Highest CVSS score across Trivy's sources (null when none scored). */
  cvss?: number | null;
  /** CVSS vector for that score, when present. */
  cvssVector?: string;
  /** Full advisory description (capped server-side). */
  description?: string;
  /** Primary advisory URL. */
  url?: string;
  /** Reference links (capped server-side). */
  refs?: string[];
  /** EPSS exploit probability (0..1), when the report was enriched. */
  epss?: number;
  /** On CISA's Known Exploited Vulnerabilities list (actively exploited). */
  kev?: boolean;
  /** Vendor/advisory disposition for this CVE against the installed version
   *  (e.g. VEX-style triage), when the report carries one. */
  status?: string;
  /** NVD's own severity rating — a different axis from `severity` above
   *  (which is the scanner's adopted grade and can diverge from NVD's). */
  nvdSeverity?: Severity;
  /** When the advisory was first published (ISO 8601), when known. */
  publishedDate?: string;
  /** Normalized purl of the affected component, when Trivy resolved one.
   *  Disambiguates `pkg`+`installed` collisions across unrelated components
   *  that happen to share both. */
  purl?: string;
  /** The supplier's own triage of this CVE (POST /vex-verdict), separate from
   *  `status` above (the vendor/advisory's own disposition). Absent until one
   *  is saved for this component + CVE. */
  vexState?: VexState;
  /** What a supplier's VEX document said about this CVE and component
   *  (POST /vex-import). Its own field, never merged into `vexState`: the user's
   *  own judgement and a received statement are shown side by side. */
  vexReceived?: VexReceived;
  /** govulncheck's judgement of this finding (--reachability). Absent when the
   *  scan did not judge it. A `not_affected` finding is listed in the summary's
   *  `notReachable`, never among the counted `vulnerabilities`. */
  reachability?: Reachability;
  /** --deep-cve: an NVD CPE match whose affected version range was not
   *  verified against NVD (SECURITY_NVD_VERIFY off), so it may be a false
   *  positive from a loosely recorded range. Absent otherwise. */
  cpeVersionUnverified?: boolean;
  /** The GitHub advisory for this CVE names only another language's package of
   *  the same library (NVD files every implementation under one product). The
   *  finding is listed and counted as reported. Absent otherwise. */
  otherLanguage?: OtherLanguage;
  /** The direct dependencies that bring this component in (at most three,
   *  nearest first), from the SBOM's dependency graph. Absent when the walk
   *  could not connect the component; `SecuritySummary.introducedByState` says
   *  why none of the findings has one. */
  introducedBy?: IntroducedByItem[];
  /** The component is build tooling (bomlens:dependency-role=build-tool, e.g.
   *  the gems of an iOS project), not something the product ships. */
  buildTool?: boolean;
  /** Optional note recorded alongside vexState. */
  vexDetail?: string;
  /** ISO 8601 timestamp of when vexState was last saved. */
  vexUpdatedAt?: string;
}

/** govulncheck's judgement of one Go advisory (CycloneDX VEX analysis):
 *  `not_affected` with `code_not_present` (the affected package is not in the
 *  build) or `code_not_reachable` (it is, but no affected function is called or
 *  linked), or `exploitable` with the call path or symbol in `detail`. */
export interface Reachability {
  state: "exploitable" | "not_affected";
  justification?: string;
  detail?: string;
}

/** scan-security.sh's "bomlens:otherLanguage": the GitHub advisory, the
 *  ecosystems it names, where that came from and when it was checked. */
export interface OtherLanguage {
  advisory: string;
  ecosystems?: string[];
  source?: string;
  checked?: string;
}

/** A supplier's own judgement of one CVE against one component, in the same
 *  four terms CycloneDX VEX analysis.state uses (affected/not_affected/
 *  resolved/in_triage), spelled the way this UI already spells `fixed`
 *  elsewhere rather than introducing a second vocabulary for the same idea. */
export const VEX_STATES = ["affected", "not_affected", "fixed", "under_investigation"] as const;
export type VexState = (typeof VEX_STATES)[number];

/** The stored record POST /vex-verdict returns after a save. */
export interface VexVerdict {
  purl: string;
  pkg: string;
  installed: string;
  cve: string;
  state: VexState;
  detail: string;
  source: string;
  firstRecordedAt: string;
  updatedAt: string;
}

/** Severity counts (CRITICAL…UNKNOWN + TOTAL) plus the per-CVE detail rows. */
/** Build-time vulnerability judgements carried inside a Yocto SPDX SBOM.
 *
 *  Yocto runs its own CVE analysis during the build and records the verdict per
 *  CVE, so it knows whether the recipe applied the patch. `fixed` therefore means
 *  genuinely closed on this image — an outside scanner matching on version alone
 *  would report those same CVEs as open. Only `unresolved` reaches the security
 *  panel; the rest are shown as work the build already did. */
export interface YoctoVex {
  /** CVEs the build patched (SPDX `fixedIn`). */
  fixed: number;
  /** CVEs judged inapplicable to this image (SPDX `doesNotAffect`). */
  notAffected: number;
  /** CVEs with no verdict — these are the ones that still need attention. */
  affected: number;
  /** Rows handed to the security report; equals `affected` minus duplicates. */
  unresolved: number;
}

export type SecuritySummary = Record<Severity, number> & {
  TOTAL: number;
  vulnerabilities?: VulnItem[];
  /** Engine failure message when the scan did not complete (scan-security.sh
   *  ScanError). Present => the counts above understate the real exposure. */
  scanError?: string;
  /** "os-packages" when only the operating-system packages went unchecked
   *  (Trivy could not match them): the findings cover the other components. */
  scanErrorScope?: "os-packages";
  /** Why no finding names the direct dependency behind it: "no-graph" (the SBOM
   *  has no dependency edges) or "too-large" (the trace was skipped); "ok" and
   *  "error" are also possible. Absent when the report predates the trace. */
  introducedByState?: "ok" | "no-graph" | "too-large" | "error";
  /** How many CVE judgements are on file for this scan, present only when there
   *  are some. Counts the sidecar, not the rows in view: a judgement outlives a
   *  re-scan even when its CVE is no longer among the findings. */
  vexCount?: number;
  /** Advisories filed against the kernel, counted apart from the severity figures
   *  above and from TOTAL. An old kernel carries thousands of them, nearly all
   *  for subsystems the image never compiled in, so mixing them in would make a
   *  device with two real criticals read like one with two thousand. */
  kernelCount?: number;
  /** Components no vulnerability check could reach (no version, or no purl or
   *  CPE a check used). Present only when there are some; may exceed the rows
   *  in `uncheckedComponents`, which the server caps at 500. */
  uncheckedCount?: number;
  uncheckedComponents?: UncheckedComponent[];
  /** Findings govulncheck judged not reachable (--reachability), counted apart
   *  from the severity figures and TOTAL, as the security report does. Present
   *  only when there are some; may exceed the rows in `notReachable`. */
  notReachableCount?: number;
  notReachable?: VulnItem[];
  /** Which engine and mode judged reachability, present when the step ran. */
  reachability?: { engine?: string; mode?: string; document?: string };
  /** Distribution advisory numbers (DLA-..., SUSE-SU-...) for which the vulnerability
   *  database names no CVE (_security.json's top-level Advisories). Listed apart
   *  and not counted in the severity figures or TOTAL. Present only when there
   *  are some; may exceed the rows in `advisories`, which the server caps at 500. */
  advisoryCount?: number;
  advisories?: AdvisoryItem[];
};

/** One advisory with no CVE, as the security summary lists it. */
export interface AdvisoryItem {
  id: string;
  pkg: string;
  /** "" when the finding carries no installed version. */
  installed: string;
  severity: Severity;
  title: string;
  /** The Trivy result (OS packages, a language ecosystem) the advisory came from. */
  target: string;
  fixed?: string;
  purl?: string;
}

/** Why a component's vulnerabilities were not checked. */
export type UncheckedReason = "no-version" | "no-identifier" | "repository-purl" | "class-fingerprint" | "snap-distro" | "unknown";

export interface UncheckedComponent {
  name: string;
  /** "" when the component has no version. */
  version: string;
  reason: UncheckedReason;
  purl?: string;
}

/** One conformance check (base format requirement or a G7 AI minimum element). */
export interface ConformanceCheck {
  id: string;
  label: string;
  required: boolean;
  status: "pass" | "fail" | "warn";
  detail: string;
  missing?: string[];
  /** Actual SBOM values that satisfy this check (e.g. the PURL, license id,
   *  hash algorithm). Shown as the "met with" evidence on passing G7 checks. */
  evidence?: string[];
  /** G7 cluster this element belongs to (metadata | slp | models | dp |
   *  infrastructure | sp | kpi). Empty/absent for base format checks. Drives the
   *  per-cluster grouping in the conformance panel. */
  cluster?: string;
  /** Where a satisfied value comes from: "auto" (tool read it directly),
   *  "inferred" (derived from signals), "declared" (present only if a human /
   *  manifest supplied it), "na" (no automated source — human review needed).
   *  Empty/absent for base format checks. */
  source?: string;
  /** "not-applicable" when the document gives this check nothing to judge — what
   *  it measures is absent (no packages, no files, no parts to relate). Carries
   *  source "na" as well, since there is no automated verdict either way, but it
   *  is not a review item: a reviewer has nothing to look at. Such a check leaves
   *  the coverage denominator instead of counting as met or as a gap. */
  naKind?: string;
  /** Regulatory documentation obligations this G7 element maps to (validate-sbom.sh
   *  joins docker/lib/regulation-crosswalk.json, keyed by check id). Present only on
   *  the ~half of G7 checks with a defensible correspondence; absent otherwise.
   *  Informational — it never changes a check status or the overall result. */
  regulations?: RegulationRef[];
  /** How to satisfy this element: a CycloneDX fragment plus a reference link
   *  (validate-sbom.sh joins docker/lib/g7-guidance.json by check id, so the CLI
   *  reports show the same text). Present on the subset of G7 elements with a
   *  mapping; absent on base format checks and on runs generated before the
   *  guidance registry existed. Informational — never changes a status. */
  guidance?: G7GuidanceRef;
  /** What a person has to establish for this element, when no scan can settle it
   *  or when it is checkable in a form this report cannot see (a signature
   *  delivered beside the SBOM rather than inside it). The .md and .html reports
   *  have shown these all along. */
  reviewGuide?: ReviewGuideRef;
  /** The Korean label the registry declares for this element. The rest of this
   *  contract stays English by design, so the translation rides alongside `label`
   *  rather than replacing it. Empty for checks whose label carries a threshold
   *  or a spec version and so cannot be looked up whole. Every check now carries
   *  one: the pipeline matches a threshold-bearing label against the same
   *  catalog its reports use. */
  labelKo?: string;
  /** The Korean detail line ("측정할 패키지 없음"), from the same join. Empty when
   *  the detail is a bare value (a timestamp, a purl) that needs no translation. */
  detailKo?: string;
  /** Components the supplier gave a reason for instead of a version (the
   *  versions-needed row of the skt-submission profile). The row can pass while
   *  this list is non-empty, so it is shown either way. Absent when empty. */
  explained?: ExplainedComponent[];
}

/** Why the supplier left a component without a version. */
export type ExplainedReason = "own-code" | "not-open-source" | "version-unknown";

/** One component the supplier explained instead of versioning. */
export interface ExplainedComponent {
  name: string;
  reason: ExplainedReason;
}

/** What a person has to establish for one element. */
export interface ReviewGuideRef {
  how?: string;
  howKo?: string;
  /** Authoritative documentation (absolute https URL). */
  docUrl?: string;
}

/** Fill-in guidance for one G7 element. */
export interface G7GuidanceRef {
  /** A CycloneDX fragment showing the shape that would satisfy the element. */
  snippet?: string;
  /** Authoritative documentation for providing it (absolute https URL). */
  docUrl?: string;
}

/** One regulatory-framework reference mapped onto a conformance check. */
export interface RegulationRef {
  /** Framework id (e.g. "eu-ai-act", "bsi-tr-03183-2"). */
  framework: string;
  /** The specific article / annex / section reference (e.g. "Annex IV(1)", "Section 5.2.2"). */
  ref: string;
  /** The interpretive basis for treating this check as touching that reference. */
  basis: string;
  /** Short framework name for badging a check row (e.g. "BSI TR-03183-2", "NTIA"). */
  short?: string;
  /** Korean short framework name; falls back to `short` when absent. */
  short_ko?: string;
}

/** One crosswalk element: a G7 element with its status and regulation refs, in
 *  the detailed per-framework view under `conformance.regulatoryCrosswalk`. */
export interface CrosswalkElement {
  label: string;
  status: "pass" | "warn" | "fail";
  source: string;
  refs: string[];
}

/** One framework in the detailed crosswalk under `conformance.regulatoryCrosswalk`
 *  — carries `source` and the full `elements[]` (unlike the aiProfile card view). */
export interface CrosswalkFramework {
  id: string;
  title: string;
  source: string;
  total: number;
  present: number;
  gap: number;
  review: number;
  /** Requirements this SBOM fails outright. Stated by the report; a consumer
   *  deriving it as total - present - gap - review gets the number right and the
   *  name wrong, which is what the panel used to do under the heading "advisory". */
  failed: number;
  elements: CrosswalkElement[];
}

/** The detailed regulatory crosswalk under `conformance.regulatoryCrosswalk`.
 *  Present only for AI SBOMs (validate-sbom.sh omits the key otherwise). A
 *  documentation-preparation aid, never a certification/compliance verdict. */
export interface RegulatoryCrosswalk {
  /** The no-certification / visibility disclaimer shown above the sub-block. */
  disclaimer: string;
  frameworks: CrosswalkFramework[];
}

/** How complete the result is, as the engine wrote it (`_completeness.json`).
 *  The grade and the sentences are the engine's: the UI shows them and never
 *  judges again, so the screen reads the same as the reports. Absent (null) for
 *  a result produced before the file existed. */
export type CompletenessGrade = "complete" | "partial" | "unreliable";

export interface CompletenessReason {
  code: string;
  grade: CompletenessGrade;
  detail: string;
  /** What is wrong, in each language the engine writes. */
  message: { en: string; ko: string };
  /** How to fix it. */
  fix: { en: string; ko: string };
}

export interface Completeness {
  grade: CompletenessGrade;
  gradeLabel: { en: string; ko: string };
  componentCount: number;
  reasons: CompletenessReason[];
}

export interface ConformanceSummary {
  result: string; // "pass" | "fail" | "unknown"
  format?: string;
  /** Per-check results; G7 checks have ids prefixed "g7-". */
  checks?: ConformanceCheck[];
  /** Regulatory crosswalk rollup with the full per-framework element detail.
   *  Present only on AI SBOMs; the key is omitted for non-AI SBOMs. Drives the
   *  "Regulatory crosswalk" sub-block inside the conformance panel. */
  regulatoryCrosswalk?: RegulatoryCrosswalk;
  /** Best-effort post-process step ids validate-sbom.sh saw failed while this
   *  SBOM was generated (bomlens:pipeline-step-failed), same shape as the
   *  top-level SBOM summary's field of the same name. Empty/0 on a report
   *  from before this field existed. */
  pipelineStepsFailed?: string[];
  /** How many more failed steps exist past the cap in pipelineStepsFailed. */
  pipelineStepsFailedMore?: number;
  /** The scan mode the skt-submission profile judged this SBOM as when it
   *  turned some general rows into warnings (a firmware, root filesystem,
   *  binary or Yocto build scan, or an SBOM marked bomlens:scanMode under
   *  --analyze). Absent when nothing was relaxed. */
  submissionJudgedAs?: "FIRMWARE" | "ROOTFS" | "BINARY" | "YOCTO";
  /** Components other than operating-system and file entries: what the scan
   *  identified as software. Absent on a report from before this field existed. */
  softwareComponentCount?: number;
  /** True when softwareComponentCount is 0. Absent on an older report. */
  emptyResult?: boolean;
  /** Of the software components, how many declare a license. pct is rounded
   *  down and null when there are no components. Absent on an older report. */
  licenseCoverage?: { declared: number; total: number; pct: number | null };
}

/** One G7 cluster's coverage counts in the aiProfile card. */
export interface AiProfileCluster {
  cluster: string;
  total: number;
  present: number;
  gap: number;
  review: number;
}

/** One framework's coverage in the aiProfile card's crosswalk (card view: no
 *  `source`, no `elements[]` — the light rollup for the compliance card). */
export interface AiProfileCrosswalkFramework {
  id: string;
  title: string;
  total: number;
  present: number;
  gap: number;
  review: number;
}

/** One condition attached to a model's risk verdict (assess-ai-risk.sh). */
export interface AiRiskCondition {
  id: string;
  label: string;
  label_ko: string;
}

/** One model's risk verdict, re-aggregated by generate-ai-profile.sh from the
 *  registry's summaries/conditions (assess-ai-risk.sh is the source of truth
 *  for the grade itself; this is a read of what it stamped). */
export interface AiRiskModel {
  name: string;
  version: string;
  license: string;
  overall: "ok" | "conditional" | "caution" | "review";
  usageContext: string;
  /** Only the axes actually evaluated for this model. */
  axes: Partial<Record<"license" | "security" | "datasets", "ok" | "conditional" | "caution" | "review">>;
  reasons: string[];
  summary: string;
  summary_ko: string;
  conditions: AiRiskCondition[];
  sourceUrls: string[];
}

/**
 * Model risk assessment rollup (assess-ai-risk.sh verdicts re-aggregated by
 * generate-ai-profile.sh). Present only when the pipeline stamped an
 * assessment; absent on older runs and non-assessed scans, and the AI summary
 * card falls back to `SbomSummary.assessCounts` in that case. Guidance, not
 * legal advice — the disclaimer travels with the data.
 */
export interface AiRiskAssessment {
  usageContext: string;
  disclaimer: string;
  disclaimer_ko: string;
  counts: Record<"ok" | "conditional" | "caution" | "review", number>;
  models: AiRiskModel[];
}

/**
 * AI compliance profile — a card-sized rollup gathered from a run's
 * `_ai-profile.json` (generate-ai-profile.sh re-aggregates the conformance + SBOM
 * artifacts; no new scan). Present only on AI SBOMs; null otherwise. The big
 * arrays (per-element detail) are dropped server-side — this card consumes only
 * the summary counts. Documentation-preparation, not a compliance verdict.
 */
export interface AiProfile {
  /** Overall conformance verdict: "pass" | "warn" | "fail" | "unknown". */
  conformanceResult: string;
  g7: {
    total: number;
    /** G7 elements with an automated source (the coverage base). */
    auto: number;
    present: number;
    gap: number;
    review: number;
    clusters: AiProfileCluster[];
  };
  /** Components whose license is flagged for human review (from the SBOM). */
  licenseReview: {
    total: number;
    behavioral: number;
    nonCommercial: number;
    /** Absent in a profile written before the no-derivatives flag existed. */
    noDerivatives?: number;
    /** Commercial or proprietary terms. Absent in a profile written before the
     *  proprietary flag existed. */
    proprietary?: number;
  };
  /** Card-view crosswalk coverage (no per-element detail). */
  regulatoryCrosswalk: {
    disclaimer: string;
    frameworks: AiProfileCrosswalkFramework[];
  };
  /** Model risk assessment rollup, when the pipeline stamped one. */
  riskAssessment?: AiRiskAssessment;
}

/**
 * The settings a scan was run with, echoed back so a finished scan can be
 * re-run with the same target and toggles (the "Re-scan" action). Mirrors the
 * server's `scanConfig` keys exactly. Credentials/tokens are deliberately not
 * part of the contract — a re-scan re-prompts for them. Absent on older scans
 * (history predating this field) and on payloads that never carried a config.
 */
export interface ScanConfig {
  source: SourceType;
  /** git URL / docker image (empty for current-folder and upload sources). */
  target: string;
  /** Branch, tag or commit a git URL scan was told to use. Empty or absent means
   *  the default branch. */
  gitRef?: string;
  /** Paths the scan was told to leave out, relative to the scanned folder. */
  exclude?: string[];
  /** What the user actually picked, when `target` cannot say it: the uploaded
   *  file's name, or the folder a CLI scan ran against. Shown as the scan's
   *  provenance (see lib/provenance.ts); absent on scans that predate it.
   *  Kept separate from `target` because "re-scan" refills the form from
   *  `target`, and an upload has to be chosen again rather than retyped. */
  sourceLabel?: string;
  project: string;
  version: string;
  notice: boolean;
  security: boolean;
  /** Recorded by scans run before SPDX became an on-demand export. Kept so an
   *  older sidecar still parses; the form no longer reads it. */
  spdx?: boolean;
  deepLicense: boolean;
  identifyVendored: boolean;
  /** Also ask for partial matches (line fingerprints are sent). */
  matchPartial?: boolean;
  /** Look up the Hugging Face models the code references (--resolve-models).
   *  Absent on scans that did not record it. */
  resolveModels?: boolean;
  byteStable: boolean;
  /** Components of a submitted SBOM were also matched against the CPE index
   *  (--analyze-cpe-index). Absent on scans that did not record it. */
  analyzeCpeIndex?: boolean;
  /** "build" when the scan was told not to read a lock file statically; absent
   *  or "auto" otherwise. */
  detection?: string;
  /** "maven" or "gradle" when the scan was told which tool builds a folder with
   *  both files; absent or "auto" otherwise. */
  buildTool?: string;
  /** True when the scan was told not to read sbom-declared.cdx.json (the CLI's
   *  --no-components). Absent on scans that predate the option. */
  noComponents?: boolean;
  /** True when the scan kept a root-filesystem-shaped folder as a source scan
   *  (as_source). Absent on scans that predate the option. */
  asSource?: boolean;
  /** Conformance check strictness this scan actually ran with ("default" or
   *  "skt-submission"). Absent on scans that predate the profile. */
  conformanceProfile?: string;
  /** The outbound license declared for this scan (SPDX id), which switches the
   *  license-conflict check on. Empty or absent means it stayed off. */
  license?: string;
  /** The SBOM author declared for this scan (CycloneDX metadata.authors).
   *  Empty or absent means none was declared. */
  sbomAuthor?: string;
  /** The product supplier declared for this scan (CycloneDX
   *  metadata.component.supplier), as "Name <url-or-email>". Empty or absent
   *  means none was declared. */
  supplier?: string;
  /** The CycloneDX version this scan was asked to write ("1.6" or "1.7").
   *  Absent on scans that predate the option, which wrote 1.6. */
  specVersion?: string;
  /** Match components against NVD-only (CPE) advisories too, catching
   *  vulnerabilities other matching paths miss. Offered for any scan that
   *  produces or reads a package SBOM (not firmware or an AI model — see
   *  showDeepCve). Forces security on when set. */
  deepCve: boolean;
  /** Go reachability (govulncheck) was asked for. Absent on scans that
   *  predate the option. */
  reachability?: boolean;
}

export const ANDROID_SDK_IMAGE_MISSING = "ANDROID_SDK_IMAGE_MISSING";
/** The folder picked for a scan is empty inside the scanner container (the
 *  container engine does not share it). */
export const SCAN_TARGET_NOT_VISIBLE = "SCAN_TARGET_NOT_VISIBLE";

/** The machine-readable failure code of a scan event. The server names the field
 *  `code`; `errorCode` is the older spelling it can still send, so both are read
 *  and `code` wins. */
export function errorCodeOf(e: { code?: string | null; errorCode?: string | null } | null | undefined): string | undefined {
  return e?.code || e?.errorCode || undefined;
}

/** What a source match scan left to review, counted per source (a component, or
 *  one file that several sources claim). */
export interface MatchCounts {
  /** Waiting for a person's decision. */
  decide: number;
  /** Confirmed by evidence. */
  auto: number;
  /** Small matches, listed for information only. */
  reference: number;
  decided: number;
  /** How many needed a decision before any was made. */
  total: number;
  /** Of the waiting ones, how many were decided before the matched files
   *  changed. Absent on older servers. */
  recheck?: number;
  /** Why the waiting ones wait; one source can have several reasons. */
  reasons: Record<string, number>;
}

export interface DoneEvent {
  ok: boolean;
  /** Machine-readable failure code, when the server has one
   *  (`ANDROID_SDK_IMAGE_MISSING`: the scan was not started). */
  code?: string;
  /** Older spelling of `code`; read through `errorCodeOf`. */
  errorCode?: string | null;
  mode?: string;
  /** The run_id (run-folder name) for this scan — used for re-opening
   *  (`loadScan`), the `#/scan/<id>` hash route, and every later /file,
   *  /download-all and /scan-delete call. Defaults to the artifact prefix;
   *  timestamped runs are `{prefix}_{YYYYMMDD-HHMMSS}` and so differ from the
   *  filename prefix. Absent on older payloads. */
  id?: string;
  /** The scan was stopped before it finished: a tab cancelled it, or no tab
   *  followed it long enough. Absent on older payloads. */
  cancelled?: boolean;
  results: ResultFile[];
  sbom: SbomSummary | null;
  security: SecuritySummary | null;
  conformance?: ConformanceSummary | null;
  /** Result completeness from the engine's `_completeness.json`; null/absent for
   *  an older result, which then shows the notices it always showed. */
  completeness?: Completeness | null;
  /** Vulnerability judgements Yocto recorded while building the image (Yocto SPDX
   *  input only; null otherwise). The security panel lists only what is still
   *  unresolved, so these counts are what distinguishes "the build already patched
   *  these" from "nothing was found". */
  yoctoVex?: YoctoVex | null;
  /** AI compliance profile card rollup (AI SBOMs only; null otherwise). Present on
   *  both the SSE `done` event and the `/scan` detail (loadScan), kept in sync
   *  server-side. Drives the AI compliance summary card. */
  aiProfile?: AiProfile | null;
  /** The SPDX 3.0.1 AI document's check (AI scans only; null otherwise): draft
   *  or complete, and the counts by where values came from. Present on both the
   *  SSE `done` event and the `/scan` detail; a saved declaration refreshes it. */
  spdx3?: Spdx3Summary | null;
  /** SCANOSS vendored-ID outcome, present only when vendored ID ran.
   *  status: "unavailable" (search blocked) | "no-match" | "matched". */
  scanoss?: {
    status: string | null;
    count: number;
    /** Review page file names, when the scan kept its partial match result. */
    review?: { en?: string; ko?: string };
    /** The scan kept the data the in-app review reads (loadMatchReview). */
    reviewData?: boolean;
    /** Sources per review tier. Absent when the server could not count them. */
    counts?: MatchCounts;
    /** What the identification used, when it did not use an address or a key:
     *  the local match database (edition and version), or why it was not used. */
    source?: { source: string; edition?: string; version?: string; why?: string };
  } | null;
  /** The settings this scan ran with, for the "Re-scan" action. Absent on
   *  older payloads / history that predate the field. */
  scanConfig?: ScanConfig;
  /** Warning lines the scan emitted, deduplicated and capped. These decide how
   *  far a reader should trust the numbers, and used to vanish with the log. */
  scanWarnings?: string[];
  /** False when no scan on this computer recorded the mode of this result's
   *  SBOM (a result folder copied in): the server reads it as a received SBOM
   *  and honours none of its BomLens marks. Absent on older payloads. */
  modeRecorded?: boolean;
  /** Set only when `ok` is false and the server had not already sent a
   *  classified `error` event for this run: the scanner's own [ERROR] block(s)
   *  from the log, deduplicated, joined in order, capped at 500 chars (cut
   *  from the front, with a leading "..." when it is). Shown verbatim on the
   *  failed-scan card in place of the generic fallback body. */
  errorMessage?: string | null;
  /** Set when the scan failed because a declaration file was refused: the SBOM
   *  written so far, kept as `{Project}_{Version}_bom.refused.json` (`file`),
   *  and each reason the declaration step gave. Null or absent otherwise. */
  declarationRefused?: DeclarationRefused | null;
}

export interface DeclarationRefused {
  file: string;
  reasons: string[];
}

/** Input types the UI offers; each maps to a backend MODE in server.py. */
export type SourceType =
  | "current-dir"
  | "rootfs-dir"
  // Deep (build) source scan of a picked scan-target folder. Not a picker tile —
  // the form submits it in place of "rootfs-dir" when the transitive-resolution
  // toggle is on, so a desktop "Add folder…" scan resolves transitives like the
  // current folder does. Server clones the read-only mount into a writable tree.
  | "scan-target-src"
  // A Yocto build directory, recognized from a folder the user pointed at. Not a
  // picker tile: the CLI (and, later, the folder pickers) route to it on its own
  // when the folder turns out to be a build directory, and analyze the image
  // SBOM the build wrote. Appears in a finished scan's config, never in a
  // request.
  | "yocto-build-dir"
  | "git-url"
  | "zip-upload"
  | "package-upload"
  | "sbom-upload"
  | "firmware-upload"
  | "ai-model"
  // An AI model weight file, read from its own header. Distinct from "ai-model",
  // which names a model on HuggingFace and reads the card the Hub serves: this
  // one needs no account and no network, and works on a model that was never
  // published.
  | "model-upload"
  // A model described from its publisher's declaration alone (MODE AIDECLARE).
  // The form opens the questions; their answers are uploaded as the declaration.
  | "ai-declare"
  | "docker-image";

export const SOURCE_TYPES: SourceType[] = [
  "current-dir",
  "rootfs-dir",
  "git-url",
  "zip-upload",
  "package-upload",
  "sbom-upload",
  "firmware-upload",
  "ai-model",
  "model-upload",
  "ai-declare",
  "docker-image",
];

/**
 * The input a finished scan should be replayed from. "Re-scan" seeds the form
 * from a scan's config, and `yocto-build-dir` is not an input the form offers —
 * it is what a picked folder turned out to be. Replaying it means picking the
 * same folder again, so it maps back to the directory input; the scanner then
 * decides afresh whether that folder is still a Yocto build directory.
 */
export function formSourceOf(source: SourceType): SourceType {
  return source === "yocto-build-dir" ? "rootfs-dir" : source;
}

export type UploadKind = "zip" | "sbom" | "firmware" | "package" | "model" | "declaration";

/** How the user intends to use a scanned AI model. Sent with the scan start so
 *  the pipeline grades the license assessment against this use, and stamped
 *  back on the model as `bomlens:assessment:usageContext`. Absent = unspecified
 *  (the pipeline assesses without a usage-specific tightening). */
export type UsageContext = "internal" | "product" | "redistribute" | "outputs-only";

export const USAGE_CONTEXTS: UsageContext[] = [
  "internal",
  "product",
  "redistribute",
  "outputs-only",
];

/** Conformance check strictness. "default" is the ordinary 90%-PURL /
 *  advisory-pkg:generic thresholds; "skt-submission" is the SKT supplier
 *  submission review (100% PURL, no pkg:generic). Kept as a named
 *  profile rather than a boolean so a later addition (e.g. an EU CRA
 *  profile) is a third option here, not a rewrite of the contract. */
export type ConformanceProfile = "default" | "skt-submission" | "bsi-tr-03183-2";

export const CONFORMANCE_PROFILES: ConformanceProfile[] = [
  "default",
  "skt-submission",
  "bsi-tr-03183-2",
];

/** CycloneDX version the scan writes the SBOM as (the CLI's --spec-version).
 *  "1.6" is the default. AI model and dataset SBOMs are 1.7 whatever is
 *  chosen. server.py refuses any other value with a 400. */
export type CdxSpecVersion = "1.6" | "1.7";

export const CDX_SPEC_VERSIONS: CdxSpecVersion[] = ["1.6", "1.7"];

export interface ScanParams {
  project: string;
  version: string;
  source: SourceType;
  target?: string; // git URL OR docker image name
  token?: string; // server-side token from /upload
  cred?: string; // single-use credId from /git-cred (private git URL)
  /** Branch, tag or commit of a git URL scan; empty or omitted clones the default branch. */
  gitRef?: string;
  /** Paths to leave out of a source scan, relative to the scanned folder. */
  exclude?: string[];
  scanossCred?: string; // single-use credId for a SCANOSS/OSSKB token
  notice: boolean;
  security: boolean;
  deepLicense: boolean;
  identifyVendored: boolean;
  /** Also ask for partial matches (line fingerprints are sent). */
  matchPartial?: boolean;
  /** Look up the Hugging Face models the code references (--resolve-models).
   *  Absent on scans that did not record it. */
  resolveModels?: boolean;
  byteStable: boolean;
  /** Keep a picked folder that looks like a root filesystem as a source scan
   *  (server as_source, the --as-source of the command line). Omitted or false:
   *  such a folder is scanned as a root filesystem. */
  asSource?: boolean;
  /** Also match the components of a submitted SBOM against the CPE index
   *  (server ANALYZE_CPE_INDEX). Analyze scans only; omitted means off. */
  analyzeCpeIndex?: boolean;
  /** "build" turns off reading a covering lock file instead of building (server
   *  DETECTION); "auto" or omitted leaves it on. Source scans only. */
  detection?: "auto" | "build";
  /** Which tool builds a folder with both pom.xml and build.gradle (server
   *  BOMLENS_BUILD_TOOL); sent as `build_tool`, omitted means "auto". */
  buildTool?: "auto" | "maven" | "gradle";
  /** Leave sbom-declared.cdx.json unread: at the root of a source tree (the
   *  CLI's --no-components) and at the root of a Yocto build directory, which
   *  the web UI reads in place of --components. Sent as `no_components`. */
  noComponents?: boolean;
  /** Conformance check strictness. Read server-side as the exact
   *  `conformance_profile` parameter; omitted (sent empty) lets the server pick
   *  the per-mode default ("skt-submission" for ANALYZE, "default" otherwise). */
  conformanceProfile?: ConformanceProfile;
  /** Outbound license (SPDX id) the project ships under. Read server-side as the
   *  exact `license` parameter; empty leaves the license-conflict check off. */
  license?: string;
  /** The organisation or person running this scan (CycloneDX metadata.authors),
   *  not the tool and not whoever wrote the software. Read server-side as the
   *  exact `sbom_author` parameter; empty leaves the SBOM without one. Hidden
   *  for ANALYZE (see showSbomAuthor): that mode converts a document someone
   *  else authored. */
  sbomAuthor?: string;
  /** The organisation that supplies the product this SBOM describes
   *  (CycloneDX metadata.component.supplier), as "Name <https://url>" or
   *  "Name <email>". Read server-side as the exact `supplier` parameter; empty
   *  leaves the SBOM's own value. Hidden for ANALYZE, like sbomAuthor: that
   *  mode keeps the received SBOM's supplier. */
  supplier?: string;
  /** CycloneDX version of the SBOM. Read server-side as the exact
   *  `spec_version` parameter; empty means the default, 1.6, and any value
   *  other than "1.6"/"1.7" is refused with a 400. Hidden for ANALYZE (see
   *  showSpecVersion), like sbomAuthor. */
  specVersion?: CdxSpecVersion;
  /** Which language the pipeline's own generated prose (notice, conformance,
   *  security, AI-profile reports; the model/dataset risk assessment's reason
   *  sentences) renders in. Read server-side as the exact `lang` parameter;
   *  anything other than "en"/"ko", or omitted, falls back to "en". Not seeded
   *  from a re-scan's saved config on purpose: it should track whichever
   *  language the shell is showing right now, not a stale scan-time choice. */
  lang?: string;
  /** AI-model scans only: the intended usage the assessment should grade
   *  against. Read server-side as the exact `usage` query parameter; omitted
   *  (sent empty) when unspecified or for any other source. */
  usage?: UsageContext;
  /** Also match against NVD-only (CPE) advisories, catching vulnerabilities
   *  other matching paths miss. Offered for any scan with a package SBOM
   *  (not firmware or an AI model). Read server-side as the exact `deep_cve`
   *  flag; ignored (sent false) where the toggle is hidden. */
  deepCve: boolean;
  /** Judge with govulncheck whether each Go advisory's code is reached (a Go
   *  source tree or a Go executable). Read server-side as the exact
   *  `reachability` flag, which also turns the security report on; omitted
   *  (sent false) where the toggle is hidden. */
  reachability?: boolean;
  /** Keep a finished scan of the same name: the run folder gets a time suffix
   *  instead of replacing the earlier one. Read server-side as `timestamp`. */
  timestamp?: boolean;
  /** Optional upload of the generated SBOM. "" leaves the scan generate-only. */
  uploadTarget?: "" | "dependency-track" | "trusca";
  uploadUrl?: string; // upload server base URL (API_URL)
  uploadCred?: string; // single-use credId for the upload token (API_KEY)
  truscaProjectId?: string; // required when uploadTarget === "trusca"
}

/** A determinate progress update (e.g. the deep CVE NVD check). */
export interface ScanProgress {
  phase: string;
  /** Percent, for a phase that can report one (the deep CVE NVD check). */
  percent?: number;
  /** Layer counts, for an image pull. A non-TTY `docker pull` prints no byte
   *  totals and no percentage, so layers are the only honest unit and a percent
   *  here would be invented. */
  complete?: number;
  total?: number;
}

export interface ScanHandlers {
  onLog: (line: string) => void;
  onDone: (done: DoneEvent) => void;
  /** `key`, when present, names an i18n key for a friendlier headline than
   *  `message` (the server's raw detail, still shown as a collapsible
   *  "show detail"). Absent for the connection-dropped case (neither arg) and
   *  for any server failure the server could not classify. */
  onError: (message?: string, key?: string | null, extra?: ScanErrorExtra) => void;
  /** Optional determinate progress (e.g. the deep CVE NVD check). */
  onProgress?: (p: ScanProgress) => void;
  /** The scan's run id and name, first on the stream. */
  onStarted?: (info: ScanStarted) => void;
  /** The scan waits for another scan of the same folder (a wait under way),
   *  or that wait has ended (null). A joining tab is sent a wait still under
   *  way after the log so far. */
  onWaiting?: (w: ScanWaiting | null) => void;
}

/** A `waiting` event: this scan waits for another scan of the same source
 *  folder, from the web UI or the command line, to finish before it starts. */
export interface ScanWaiting {
  /** Why it waits, as a code the screen has wording for
   *  (`SAME_FOLDER_SCAN_RUNNING`). */
  code: string;
  /** The scanner's own line, masked by the server. */
  detail: string;
}

/** Read a `waiting` payload: the wait under way, or null when it has ended
 *  (or the payload is not one). */
export function parseScanWaiting(raw: unknown): ScanWaiting | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  if (r.waiting !== true || typeof r.code !== "string" || !r.code) return null;
  return { code: r.code, detail: typeof r.detail === "string" ? r.detail : "" };
}

/** The first event of a scan stream (`started`): which run it is. */
export interface ScanStarted {
  id: string;
  project: string;
  version: string;
  /** Epoch seconds. */
  startedAt: number;
  /** True on GET /scan-attach, false on the stream that started the scan. */
  attached: boolean;
  /** Early log lines the server no longer holds, so a joining tab cannot see
   *  them. 0 when the log is whole. */
  droppedLines: number;
  /** The scan asked for deep CVE matching (its step is shown only then). */
  deepCve: boolean;
}

/** Read a `started` payload; null when it does not name a run. */
export function parseScanStarted(raw: unknown): ScanStarted | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.id !== "string" || !r.id) return null;
  return {
    id: r.id,
    project: typeof r.project === "string" ? r.project : "",
    version: typeof r.version === "string" ? r.version : "",
    startedAt: typeof r.startedAt === "number" ? r.startedAt : 0,
    attached: r.attached === true,
    droppedLines:
      typeof r.droppedLines === "number" && r.droppedLines > 0 ? Math.floor(r.droppedLines) : 0,
    deepCve: r.deepCve === true,
  };
}

/** A per-feature image: whether it is already on this machine, and how many
 *  bytes the pull would download. Firmware/AI/deep-CVE each live in their own
 *  image; the download size is the compressed one the registry reports, which is
 *  not the installed size (the manifest carries no such number). */
export interface ImageStatus {
  image: string;
  present: boolean;
  downloadBytes?: number;
  /** BOMLENS_VERSION baked into the image actually present on this machine.
   *  Absent until a `docker pull` refreshes a stale cached layer, so this can
   *  read older than the app's own version. */
  version?: string;
}

export type PullImageKey = "firmware" | "aibom" | "deep-cve";

export async function fetchImageStatus(key: PullImageKey): Promise<ImageStatus | null> {
  try {
    const res = await fetch(`/image-status?image=${encodeURIComponent(key)}`);
    if (!res.ok) return null;
    return (await res.json()) as ImageStatus;
  } catch {
    return null;
  }
}

export interface PullHandlers {
  onLog?: (line: string) => void;
  onProgress?: (p: { complete: number; total: number }) => void;
  onDone: (d: { ok: boolean; reason?: string; alreadyPresent?: boolean }) => void;
}

/** Pull a per-feature image, reporting layer progress. Returns a stop function:
 *  closing the stream stops the download, and the layers already fetched stay in
 *  the daemon's cache, so starting again resumes rather than restarting. */
export function pullImage(key: PullImageKey, handlers: PullHandlers): () => void {
  const es = new EventSource(`/pull-stream?image=${encodeURIComponent(key)}`);
  es.addEventListener("log", (e) => {
    try {
      handlers.onLog?.(String(JSON.parse((e as MessageEvent).data)));
    } catch {
      /* ignore malformed log */
    }
  });
  es.addEventListener("progress", (e) => {
    try {
      const p = JSON.parse((e as MessageEvent).data) as ScanProgress;
      if (typeof p.total === "number" && typeof p.complete === "number") {
        handlers.onProgress?.({ complete: p.complete, total: p.total });
      }
    } catch {
      /* ignore malformed progress */
    }
  });
  const finish = (d: { ok: boolean; reason?: string; alreadyPresent?: boolean }) => {
    es.close();
    handlers.onDone(d);
  };
  es.addEventListener("busy", () => {
    /* the done event carries the reason; nothing extra to do here */
  });
  es.addEventListener("done", (e) => {
    try {
      finish(JSON.parse((e as MessageEvent).data));
    } catch {
      finish({ ok: false, reason: "unknown" });
    }
  });
  es.onerror = () => finish({ ok: false, reason: "unknown" });
  return () => {
    es.close();
  };
}

/** Extra fields a structured scan `error` event can carry. */
export interface ScanErrorExtra {
  code?: string;
  /** Older spelling of `code`; read through `errorCodeOf`. */
  errorCode?: string | null;
  /** The user has not accepted the Android SDK terms yet. */
  consentRequired?: boolean;
  api?: number;
  image?: string;
  termsUrl?: string;
  /** This server can build the image itself. */
  buildAvailable?: boolean;
  /** Host path of the launcher's own docker/android recipe; "" when unknown. */
  hostBuildDir?: string;
}

/** Whether the Android SDK image for an API level is on this machine, and what
 *  it takes to get it. */
export interface AndroidSdkStatus {
  api: number;
  image: string;
  present: boolean;
  termsAccepted: boolean;
  termsUrl: string;
  buildAvailable: boolean;
  building: boolean;
  /** Host path of the launcher's own docker/android recipe; "" when unknown. */
  hostBuildDir?: string;
}

export async function fetchAndroidSdkStatus(api: number): Promise<AndroidSdkStatus | null> {
  try {
    const res = await fetch(apiUrl(`/android-sdk-status?api=${encodeURIComponent(String(api))}`));
    if (!res.ok) return null;
    return (await res.json()) as AndroidSdkStatus;
  } catch {
    return null;
  }
}

/** Record that the user accepted the terms they were shown at `termsUrl`. */
export async function recordAndroidSdkConsent(termsUrl: string): Promise<boolean> {
  try {
    const res = await fetch(apiUrl("/android-sdk-consent"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ accept: true, termsUrl }),
    });
    if (!res.ok) return false;
    const body = (await res.json()) as { termsAccepted?: boolean };
    return body.termsAccepted === true;
  } catch {
    return false;
  }
}

export interface AndroidSdkBuildDone {
  ok: boolean;
  api?: number;
  image?: string;
  alreadyPresent?: boolean;
  /** no-consent, no-build-files, no-docker, busy, cancelled, disk, dns, proxy,
   *  auth, build-failed or sdk-install. */
  reason?: string;
  detail?: string;
}

export interface AndroidSdkBuildHandlers {
  onLog?: (line: string) => void;
  onProgress?: (p: { step: number; steps: number }) => void;
  onDone: (d: AndroidSdkBuildDone) => void;
}

/** Build the Android SDK image on this machine. Returns a stop function: closing
 *  the stream cancels the build on the server. The browser gives an EventSource
 *  no status or body, so a refused stream (403, terms not accepted) looks the
 *  same as a dropped connection. When the stream fails without a `done`, the
 *  status endpoint is asked: terms not on file means `no-consent`, anything else
 *  is a lost `connection`. */
export function buildAndroidSdkImage(api: number, handlers: AndroidSdkBuildHandlers): () => void {
  const es = new EventSource(apiUrl(`/android-sdk-build-stream?api=${encodeURIComponent(String(api))}`));
  let finished = false;
  let stopped = false;
  es.addEventListener("log", (e) => {
    try {
      handlers.onLog?.(String(JSON.parse((e as MessageEvent).data)));
    } catch {
      /* ignore malformed log */
    }
  });
  es.addEventListener("progress", (e) => {
    try {
      const p = JSON.parse((e as MessageEvent).data) as { step?: number; steps?: number };
      if (typeof p.step === "number" && typeof p.steps === "number") {
        handlers.onProgress?.({ step: p.step, steps: p.steps });
      }
    } catch {
      /* ignore malformed progress */
    }
  });
  const finish = (d: AndroidSdkBuildDone) => {
    if (finished) return;
    finished = true;
    es.close();
    handlers.onDone(d);
  };
  es.addEventListener("done", (e) => {
    try {
      finish(JSON.parse((e as MessageEvent).data));
    } catch {
      finish({ ok: false, reason: "unknown" });
    }
  });
  es.onerror = () => {
    // After a `done` (or a stop) the close is expected.
    if (finished) return;
    finished = true;
    es.close();
    void fetchAndroidSdkStatus(api).then((s) => {
      if (!stopped) handlers.onDone({ ok: false, reason: s && !s.termsAccepted ? "no-consent" : "connection" });
    });
  };
  return () => {
    finished = true;
    stopped = true;
    es.close();
  };
}

/** Ask the server to stop a running build for this API level. */
export async function cancelAndroidSdkBuild(api: number): Promise<boolean> {
  try {
    const res = await fetch(apiUrl(`/android-sdk-build-cancel?api=${encodeURIComponent(String(api))}`), {
      method: "POST",
    });
    return res.ok;
  } catch {
    return false;
  }
}

export interface Capabilities {
  /** The server can build the Android SDK image itself (the recipe is mounted). */
  androidSdkBuild?: boolean;
  /** Firmware input offerable here — tools built into this image OR reachable by
   *  running the firmware image as a sibling container (docker socket). */
  firmware: boolean;
  /** scanoss-py present (built with SBOM_SCANOSS) — enables --identify-vendored. */
  scanoss?: boolean;
  /** scancode present (built with SBOM_DEEP_LICENSE) — enables the deep-license
   *  toggle. No sibling fallback exists for it, so false hides the toggle
   *  outright rather than offering something that silently does nothing. */
  deepLicense?: boolean;
  docker: boolean;
  /** AI-model input offerable here — generator built in OR sibling-reachable. */
  aibom?: boolean;
  /** Firmware is satisfied by a sibling container (the desktop base UI image),
   *  so the first run pulls the (large) firmware image — show a one-time notice. */
  firmwareSibling?: boolean;
  /** AI-model is satisfied by a sibling container (first run pulls the aibom image). */
  aibomSibling?: boolean;
  /** Deep CVE matching (NVD-only advisories, on top of any package SBOM)
   *  offerable in this environment — grype built into this image OR reachable
   *  by running the deep-cve image as a sibling container. False hides the
   *  toggle for every source. */
  deepCve?: boolean;
  /** Deep CVE is satisfied by a sibling container, so the first run pulls the
   *  (large) deep-cve image — show the one-time notice. */
  deepCveSibling?: boolean;
  /** govulncheck is in this image, so a source or binary scan can judge Go
   *  reachability. False hides the toggle. */
  reachability?: boolean;
  /** The running image's version, as stamped at build time. Empty on a local
   *  build; the UI then omits the version rather than showing a blank or a
   *  guess. */
  version?: string;
  /** The results screen can convert a finished BOM to SPDX 2.3 (syft here, or a
   *  sibling scanner container). False hides the export action. */
  spdxExport?: boolean;
  /** The same conversion to SPDX 3.0.1. False or absent hides that choice. */
  spdx3Export?: boolean;
  /** The image carries the SPDX 3.0.1 AI converter, so the AI document, its
   *  check and the declaration screens are available. */
  spdx3?: boolean;
  /** A model can be described from its declaration alone (new-scan tile). */
  aiDeclare?: boolean;
  /** SPDX export goes through a sibling container, so the first export may pull
   *  the scanner image — worth saying before the wait. */
  spdxSibling?: boolean;
  /** A HuggingFace credential was present in the environment that launched the
   *  UI, so private and gated model repos resolve. Never the token itself — the
   *  UI has no token field, and the server keeps no credentials. */
  hfAuth?: boolean;
  firmwareImage?: string;
  aibomImage?: string;
  deepCveImage?: string;
  hostDir?: string; // the host folder the UI was launched from (mounted as /src)
  /** The host folder the results are kept in. */
  outputHostDir?: string;
  /** The launch folder is the results folder itself (the desktop app mounts one
   *  folder as both), so it is not a project to scan and is never the default. */
  launchIsOutput?: boolean;
  /** Extra read-only scan targets from `--ui --mount <dir>`: container path
   *  (sent as the rootfs-dir scan target) + host path (shown to the user). */
  scanRoots?: { path: string; hostPath: string }[];
  /** GET /advisory and GET /package-advisories are offerable, meaning the
   *  server will make outbound OSV.dev requests. False in a closed-network
   *  deployment (the whole point of the switch), so the UI hides the Lookup
   *  entry points and the `#/lookup` route entirely rather than offering a
   *  screen that always fails. */
  externalLookup?: boolean;
}

/** Where the fingerprints of a scan with vendored identification go (GET /match-engine). */
export interface MatchEngineStatus {
  /** SCANOSS_API_URL is set on the server. */
  address: boolean;
  /** SCANOSS_API_KEY is set on the server. */
  envKey: boolean;
  /** BOMLENS_MATCH_ENGINE: automatic, off, or a value that is not valid. */
  engine: "auto" | "off" | "invalid";
  /** The installed local match database, read from the volume labels; null when
   *  the server does not look (an address, a key, off, or no Docker socket). */
  local: { state: "local" | "none" | "unavailable"; edition?: string; version?: string; why?: string } | null;
}

/** The match source as the server sees it; null when it cannot be read. */
export async function getMatchEngine(): Promise<MatchEngineStatus | null> {
  try {
    const res = await fetch(apiUrl("/match-engine"));
    if (!res.ok) return null;
    return (await res.json()) as MatchEngineStatus;
  } catch {
    return null;
  }
}

/** Which input types this running image supports (firmware needs the fw image). */
export async function getCapabilities(): Promise<Capabilities> {
  try {
    const res = await fetch(apiUrl("/capabilities"));
    if (!res.ok) return { firmware: false, scanoss: false, docker: true };
    return (await res.json()) as Capabilities;
  } catch {
    return { firmware: false, scanoss: false, docker: true };
  }
}

/** Error from a pre-scan POST (/upload, /git-cred): carries the HTTP status so
 *  the form can pick a human message; `message` keeps the server's raw detail. */
export class ApiError extends Error {
  status: number;
  /** Machine-readable cause from the server (e.g. SBOM_FILE_EMPTY), when it sent one. */
  code?: string;
  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

/** What the scan form shows when a pre-scan POST fails: `key` is an i18n
 *  message key (the headline the user reads), `detail` the raw server/browser
 *  text kept as secondary fine print for bug reports. */
export interface UploadErrorInfo {
  key: string;
  detail?: string;
}

const UPLOAD_CODE_KEYS: Record<string, string> = {
  SBOM_FILE_EMPTY: "source.uploadErrorSbomEmpty",
  SBOM_JSON_TRUNCATED: "source.uploadErrorSbomTruncated",
  SBOM_NOT_RECOGNIZED: "source.uploadErrorSbomNotRecognized",
};

/** The i18n key for an upload refusal code, or undefined for any other code. */
export function uploadCodeKey(code: string | undefined): string | undefined {
  return code ? UPLOAD_CODE_KEYS[code] : undefined;
}

/** Map an upload/stash failure to a user-facing message key. Raw error text
 *  (HTTP statuses, "Failed to fetch") never becomes the headline. */
export function describeUploadError(e: unknown): UploadErrorInfo {
  if (e instanceof ApiError) {
    // A supplier SBOM that cannot be read: say which way, and that the file
    // is the thing to replace. The server's detail stays as fine print.
    const codeKey = uploadCodeKey(e.code);
    if (codeKey) return { key: codeKey, detail: e.message };
    if (e.status === 413) return { key: "source.uploadErrorTooLarge" };
    if (e.status >= 500)
      return { key: "source.uploadErrorServer", detail: e.message };
    return { key: "source.uploadErrorRejected", detail: e.message };
  }
  // fetch() rejects with a TypeError when the server is unreachable.
  if (e instanceof TypeError) return { key: "source.uploadErrorNetwork" };
  return {
    key: "source.uploadErrorServer",
    detail: e instanceof Error ? e.message : undefined,
  };
}

/**
 * Upload a file (zip/sbom/firmware) and get back a server-side token.
 *
 * XMLHttpRequest rather than fetch: only XHR reports how much of the request
 * body has gone out, and these uploads are firmware images and model weights
 * measured in gigabytes, where a spinner says nothing about whether anything
 * is happening. `onProgress` receives a 0-100 percentage, and is not called at
 * all when the browser cannot say how large the body is.
 *
 * The request contract is byte-for-byte what fetch sent: the same multipart
 * body with the same two fields, to the same URL. The server is untouched.
 */
export function uploadFile(
  file: File,
  kind: UploadKind,
  onProgress?: (percent: number) => void,
): Promise<{ token: string; filename: string }> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  const fd = new FormData();
  fd.append("kind", kind);
  fd.append("file", file);

  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `/upload?kind=${encodeURIComponent(kind)}`);
    xhr.responseType = "text";

    if (onProgress) {
      xhr.upload.addEventListener("progress", (e) => {
        if (!e.lengthComputable || !e.total) return;
        onProgress(Math.min(100, Math.round((e.loaded / e.total) * 100)));
      });
    }

    xhr.addEventListener("load", () => {
      const body = xhr.responseText;
      if (xhr.status < 200 || xhr.status >= 300) {
        let msg = `upload failed (${xhr.status})`;
        let code: string | undefined;
        try {
          const j = JSON.parse(body);
          if (j && j.error) msg = j.error;
          if (j && typeof j.code === "string") code = j.code;
        } catch {
          /* keep default */
        }
        reject(new ApiError(msg, xhr.status, code));
        return;
      }
      try {
        resolve(JSON.parse(body) as { token: string; filename: string });
      } catch {
        reject(new ApiError("upload failed (bad response)", xhr.status));
      }
    });
    // A dropped connection and an aborted request both land here; neither
    // carries a status, so they read as a network failure rather than a
    // server error.
    xhr.addEventListener("error", () => reject(new ApiError("upload failed", 0)));
    xhr.addEventListener("abort", () => reject(new ApiError("upload failed", 0)));

    xhr.send(fd);
  });
}

/** Stash a private-repo token; returns a single-use credId for the scan. */
export async function stashGitCred(token: string): Promise<{ credId: string }> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  const res = await fetch("/git-cred", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
  if (!res.ok) {
    let msg = `credential error (${res.status})`;
    try {
      const j = await res.json();
      if (j && j.error) msg = j.error;
    } catch {
      /* keep default */
    }
    throw new ApiError(msg, res.status);
  }
  return (await res.json()) as { credId: string };
}

/**
 * URL to download / view a generated artifact. `name` is the pure basename
 * inside the run folder; `id` is the run_id that scopes it. When `id` is absent
 * the server falls back to the legacy flat layout (back-compat).
 */
export function fileUrl(id: string | null | undefined, name: string): string {
  if (IS_STATIC_DEMO) {
    // The capture step copies each run folder verbatim, so the artifact keeps
    // its own name under a folder named for the run.
    return `${DEMO_DATA_BASE}/files/${encodeURIComponent(id ?? "")}/${encodeURIComponent(name)}`;
  }
  const idPart = id ? `id=${encodeURIComponent(id)}&` : "";
  return `/file?${idPart}name=${encodeURIComponent(name)}`;
}

export type SpdxVersion = "2.3" | "3.0.1";

/**
 * Export a finished scan's SBOM as SPDX 2.3 or 3.0.1 JSON (server-side
 * conversion of the CycloneDX BOM the scan already wrote). The scan form has no SPDX toggle — the
 * choice belongs here, after the results exist, so nobody has to re-scan for a
 * format. Idempotent: an already-converted scan returns its existing file.
 * Resolves to the new artifact's name plus the refreshed listing, or null on
 * failure (the caller surfaces a toast).
 */
export async function exportSpdx(
  id: string,
  version: SpdxVersion = "2.3",
): Promise<{ name: string; results: ResultFile[] } | null> {
  // The demo capture reports spdxExport: false, so the button never renders;
  // conversion needs the server. Null keeps the caller's failure path.
  if (IS_STATIC_DEMO) return null;
  try {
    const query = version === "2.3" ? "" : `&version=${version}`;
    const res = await fetch(`/spdx-export?id=${encodeURIComponent(id)}${query}`);
    if (!res.ok) return null;
    return (await res.json()) as { name: string; results: ResultFile[] };
  } catch {
    return null;
  }
}

/** Where the fields of a scan's SPDX 3.0.1 AI document came from, as counted
 *  by the converter's check (`_spdx3-check.json`). */
export interface Spdx3Counts {
  /** Filled from the scan (the CycloneDX SBOM or a fixed rule over it). */
  auto: number;
  /** Declared by the model's publisher. */
  declared: number;
  /** Optional fields nobody filled. */
  optional: number;
  /** Fields only the publisher can decide (personal data, safety risk, autonomy). */
  judgment: number;
  /** Required fields still empty: while any are, the document is a draft. */
  missingRequired: number;
  /** Set to the vocabulary's own "unknown" because no signal said otherwise. */
  noAssertion: number;
  omitted: number;
  /** Relationships and sources a person should check. */
  review: number;
}

export interface Spdx3Summary {
  draft: boolean;
  counts: Partial<Spdx3Counts>;
  /** The document's file name, null when only the check exists. */
  name: string | null;
  /** The check's file name, for reading the per-field detail via /file. */
  check: string;
  /** Whether the saved declaration went into the document. "refused" (with
   *  the reasons) means it no longer fits the scan and the document was
   *  written without it; this holds until the declaration is fixed. */
  declaration?: { state: "none" | "applied" | "refused"; reasons: string[] };
  /** Whether the CycloneDX SBOM carries the declared service (an app or API
   *  the model runs in). "pendingScan": the declaration saved after the scan
   *  names a service the SBOM and its G7 checks do not have yet, or the two
   *  differ; a new scan writes them. Absent from servers before v1.14. */
  service?: { state: "none" | "applied" | "pendingScan" };
  /** The document still matches the SBOM, the saved declaration and this
   *  converter. False when rebuilding it would change it (a declaration
   *  edited outside the screens, a newer BomLens). */
  upToDate?: boolean;
}

/** Outcome of writing the AI document or saving a declaration. */
export interface Spdx3Written {
  name: string;
  results: ResultFile[];
  spdx3: Spdx3Summary | null;
}

export type Spdx3Failure = {
  ok: false;
  /** 409: no model or dataset, or the scan is still running; 500: the
   *  converter failed; 503: this image has no converter; 0: network. */
  status: number;
  error: string;
  /** On a 422 from a save: each reason the declaration was refused. */
  reasons?: string[];
};

async function spdx3Failure(res: Response, fallback: string): Promise<Spdx3Failure> {
  const j = await res.json().catch(() => ({}));
  return {
    ok: false,
    status: res.status,
    error: typeof j.error === "string" ? j.error : `${fallback} (${res.status})`,
    reasons: Array.isArray(j.reasons) ? (j.reasons as unknown[]).map(String) : undefined,
  };
}

/**
 * Write (or refresh) a scan's SPDX 3.0.1 AI document. The server rebuilds it
 * only when it no longer matches the SBOM, the saved declaration or the
 * converter. Resolves to the outcome instead of throwing, so the caller can
 * say why it failed.
 */
export async function exportSpdx3(id: string): Promise<({ ok: true } & Spdx3Written) | Spdx3Failure> {
  if (IS_STATIC_DEMO) return { ok: false, status: 0, error: "demo" };
  try {
    const res = await fetch(`/spdx3-export?id=${encodeURIComponent(id)}`);
    if (!res.ok) return await spdx3Failure(res, "could not write the document");
    return { ok: true, ...((await res.json()) as Spdx3Written) };
  } catch {
    return { ok: false, status: 0, error: "network" };
  }
}

/** Write the empty declaration for a scan (rebuilt on each call). Null on failure. */
export async function makeDeclarationTemplate(
  id: string,
): Promise<{ name: string; results: ResultFile[] } | null> {
  if (IS_STATIC_DEMO) return null;
  try {
    const res = await fetch(`/ai-declaration-template?id=${encodeURIComponent(id)}`);
    if (!res.ok) return null;
    return (await res.json()) as { name: string; results: ResultFile[] };
  } catch {
    return null;
  }
}

export type AiDeclarationOutcome = ({ ok: true } & Spdx3Written) | Spdx3Failure;

/**
 * Save the publisher's declaration for a scan and rewrite its SPDX 3.0.1
 * document. A refusal (422 with reasons, 409 for a scan still running) and a
 * network failure resolve as an outcome for the caller to show. Like every
 * write, it throws in the static demo, which has no server to save to.
 */
export async function saveAiDeclaration(id: string, declaration: unknown): Promise<AiDeclarationOutcome> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  try {
    const res = await fetch(`/ai-declaration?id=${encodeURIComponent(id)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(declaration),
    });
    if (!res.ok) return await spdx3Failure(res, "could not save");
    return { ok: true, ...((await res.json()) as Spdx3Written) };
  } catch {
    return { ok: false, status: 0, error: "network" };
  }
}

/**
 * Check a declaration for a model described from it alone, before it is
 * uploaded and the scan started: the server's own scan-start check, answered
 * while the questions are still open. Resolves null when it is accepted.
 */
export async function checkAiDeclaration(
  project: string,
  version: string,
  declaration: unknown,
): Promise<Spdx3Failure | null> {
  try {
    const q = `project=${encodeURIComponent(project)}&version=${encodeURIComponent(version)}`;
    const res = await fetch(`/ai-declaration-check?${q}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(declaration),
    });
    return res.ok ? null : await spdx3Failure(res, "could not check");
  } catch {
    return { ok: false, status: 0, error: "network" };
  }
}

/** The field mapping the declaration screens draw their questions from
 *  (`docker/lib/spdx3-ai-map.json`). Null when the server has none. */
export async function fetchSpdx3Map(): Promise<unknown | null> {
  // The demo has no server, and its data folder is overwritten by each
  // capture, so the mapping ships inside the demo bundle (see the
  // `@spdx3-map` alias in vite.config.ts).
  if (IS_STATIC_DEMO) return spdx3Map;
  try {
    const res = await fetch("/spdx3-map");
    if (!res.ok) return null;
    return (await res.json()) as unknown;
  } catch {
    return null;
  }
}

/** A statement received in a supplier's VEX document, already mapped to the
 *  four states the screen uses. */
export interface VexReceived {
  state: VexState;
  detail?: string;
  /** The CycloneDX justification word the sender chose (e.g. "code_not_reachable"). */
  justification?: string;
  /** The product the document says it describes. */
  source?: string;
}

/** One received statement as the import endpoint returns it, with the identity
 *  it was matched to (purl, else pkg + installed). */
export interface VexReceivedStatement {
  cve: string;
  state: VexState;
  purl?: string;
  pkg?: string;
  installed?: string;
  /** "product": the sender's statement is about the product itself, so it
   *  covers every finding of this CVE that has no statement of its own. */
  scope?: "product";
  detail?: string;
  justification?: string;
}

export type VexImportOutcome =
  | {
      ok: true;
      imported: number;
      unmatched: number;
      ignored: number;
      source: string | null;
      statements: VexReceivedStatement[];
      results: ResultFile[];
    }
  | {
      ok: false;
      status: number;
      error: string;
      /** Set on a 409: the product the document describes and the one scanned. */
      vexProduct?: string;
      scanProduct?: string;
    };

/**
 * Send a CycloneDX VEX document (its text) to be read against a finished scan.
 * Resolves to the outcome instead of throwing: the caller words a refusal
 * (different product, no matching component, not a VEX) for the reader.
 */
export async function importVex(scanId: string, text: string): Promise<VexImportOutcome> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  try {
    const res = await fetch(`/vex-import?id=${encodeURIComponent(scanId)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: text,
    });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        error: typeof j.error === "string" ? j.error : `could not import (${res.status})`,
        vexProduct: j.vexProduct,
        scanProduct: j.scanProduct,
      };
    }
    return { ok: true, ...j } as VexImportOutcome;
  } catch {
    return { ok: false, status: 0, error: "network" };
  }
}

export type MatchDecisionsOutcome =
  | { ok: true; file: string; matched: number; leftOut: number; pending: number; results?: ResultFile[]; counts?: MatchCounts }
  | { ok: false; status: number };

/** Apply a source match decisions file (its text) to a finished scan: the server
 *  writes a reviewed copy of the SBOM. Resolves to the outcome, never throws. */
export async function applyMatchDecisions(scanId: string, text: string): Promise<MatchDecisionsOutcome> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  try {
    const res = await fetch(`/match-decisions?id=${encodeURIComponent(scanId)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: text,
    });
    if (!res.ok) return { ok: false, status: res.status };
    const j = await res.json();
    return {
      ok: true,
      file: String(j.file),
      matched: Number(j.matched),
      leftOut: Number(j.leftOut),
      pending: Number(j.pending),
      results: Array.isArray(j.results) ? j.results : undefined,
      counts: j.counts,
    };
  } catch {
    return { ok: false, status: 0 };
  }
}

// ---- in-app source match review (/match-review*) ----

export type MatchDecisionKind =
  | "add"
  | "ours"
  | "coincidence"
  | "declared"
  | "version"
  | "origin"
  | "later";

/** One saved decision, in the decisions file format. A group is named by
 *  `component`, a contest by `contest`; an origin choice carries both. */
export interface MatchDecision {
  decision: MatchDecisionKind;
  component?: string;
  contest?: string;
  /** The chosen candidate of a contest: its purl, or name_key without one. */
  choice?: string;
  /** Required for add, ours (group and contest) and origin. */
  reason?: string;
  reviewer?: string;
  /** Required for the `version` decision. */
  version?: string;
  /** Required for the `declared` decision. */
  declared_as?: string;
  /** The files the decision holds for. The server fills it when left out. */
  files?: { key: string; alt: string }[];
  others?: { purl: string; version: string; license: string }[];
  needs_sample?: boolean;
  /** Set by the server when the decision is saved (UTC). */
  at?: string;
  /** The scan whose saved decision this was carried over from. */
  carried_from?: string;
}

export type MatchTextOmitted =
  | "no_source"
  | "unreadable"
  | "file_too_large"
  | "total_limit"
  | "no_original";

export type MatchLicenseClass = "unknown" | "permissive" | "weak" | "strong";

/** One matched file of an item (for a contest, one candidate source). */
export interface MatchFile {
  path: string;
  id: "file" | "snippet";
  /** Percent of the file matched. */
  matched: number;
  /** Matched lines of the scanned file: "all" or "10-60,100-190". */
  lines: string;
  /** Matched lines of the original, as the match service gave them. */
  oss_lines: string;
  version: string;
  candidates: string[];
  origin_file: string;
  /** Key into originTrees; "" without release sources. */
  origin_tree: string;
  component: string;
  name_key: string;
  purl: string;
  /** From the match service: link it only when it is http or https. */
  url: string;
  licenses: string[];
  class: MatchLicenseClass;
  /** Content keys a decision pins (`files[].key` and `.alt`). */
  rkey: string;
  akey: string;
  /** Keys for loadMatchText; null with the reason beside it. */
  textKey: string | null;
  textOmitted: MatchTextOmitted | null;
  originKey: string | null;
  originOmitted: MatchTextOmitted | null;
}

export type MatchTier = "decide" | "auto" | "reference";
export type MatchState = MatchTier | "recheck" | "decided";

export interface MatchPreviousDecision {
  decision: MatchDecision;
  /** Paths matched now that the decision did not cover. */
  newFiles: string[];
  /** How many files it covered that are no longer matched. */
  missingFiles: number;
}

/** One source (`group`) or one file several sources claim (`contest`). */
export interface MatchItem {
  kind: "group" | "contest";
  /** The `component` (group) or `contest` (contest) of a decision. */
  key: string;
  /** This item's own identity, the `key` unless two groups share it. */
  id: string;
  /** Set when another group has the same `key`. */
  shared?: boolean;
  /** Component name; the file path for a contest. */
  name: string;
  name_key?: string;
  purl: string;
  /** {version: files}; {} for a contest. */
  versions: Record<string, number>;
  licenses: string[];
  urls: string[];
  tier: MatchTier;
  /** partial, license, versions, copyleft, contest. */
  reasons: string[];
  /** Highest percent matched. */
  best: number;
  /** Matches too short to count. */
  small: number;
  class?: MatchLicenseClass;
  /** Contest only: the license classes of the candidates, and whether they differ. */
  classes?: MatchLicenseClass[];
  differs?: boolean;
  files: MatchFile[];
  state: MatchState;
  /** The decision that stands, including a `later` mark (which leaves the item
   *  in its tier). */
  decision: MatchDecision | null;
  /** Set when state is "recheck". */
  previous: MatchPreviousDecision | null;
}

/** What every review response reports after reading or changing decisions. */
export interface MatchReviewSummary {
  /** Changes with every change of the saved decisions; 0 when there are none. */
  version: number;
  counts: MatchCounts;
  /** Every item once, by state. */
  tabs: Record<MatchState, number>;
  /** The reviewed SBOM, and whether decisions changed after it was written. */
  reviewed: { file: string; stale: boolean } | null;
}

export interface MatchReviewData extends MatchReviewSummary {
  id: string;
  name: string;
  items: MatchItem[];
  /** Paths of the scanned source tree (capped). */
  tree: string[];
  originTrees: Record<string, string[]>;
  /** The saved decisions in the order made. */
  decisions: MatchDecision[];
  /** Offline page only: the scanner image that wrote it, for the command it shows. */
  image?: string;
}

export type MatchReviewOutcome<T> =
  | ({ ok: true } & T)
  /** status 0 is a network failure; version is set on a 409. */
  | { ok: false; status: number; error: string; code?: string; version?: number };

async function matchReviewRequest<T>(
  url: string,
  body?: string,
  signal?: AbortSignal,
): Promise<MatchReviewOutcome<T>> {
  try {
    const res = await fetch(
      url,
      body === undefined
        ? undefined
        : { method: "POST", headers: { "Content-Type": "application/json" }, body, signal },
    );
    const j = await res.json().catch(() => ({}));
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        error: typeof j.error === "string" ? j.error : `failed (${res.status})`,
        code: j.code,
        version: j.version,
      };
    }
    return { ok: true, ...j } as MatchReviewOutcome<T>;
  } catch {
    return { ok: false, status: 0, error: "network" };
  }
}

function matchReviewUrl(path: string, scanId: string): string {
  return `${path}?id=${encodeURIComponent(scanId)}`;
}

/** The review queue of a scan with the saved decisions. 404 with code
 *  "no_review_data" for a scan that kept none (also every scan in the demo). */
export async function loadMatchReview(
  scanId: string,
): Promise<MatchReviewOutcome<MatchReviewData>> {
  if (IS_STATIC_DEMO) return { ok: false, status: 404, error: "demo", code: "no_review_data" };
  return matchReviewRequest(matchReviewUrl("/match-review", scanId));
}

/** The numbers of a review without its items, for the Overview. */
export async function loadMatchSummary(
  scanId: string,
): Promise<MatchReviewOutcome<MatchReviewSummary>> {
  if (IS_STATIC_DEMO) return { ok: false, status: 404, error: "demo", code: "no_review_data" };
  return matchReviewRequest(`${matchReviewUrl("/match-review", scanId)}&summary=1`);
}

/** The text of one file, by a textKey or originKey of the queue. Null when it
 *  cannot be read. */
export async function loadMatchText(scanId: string, key: string): Promise<string | null> {
  if (IS_STATIC_DEMO) return null;
  const got = await matchReviewRequest<{ text: string }>(
    `${matchReviewUrl("/match-review/text", scanId)}&key=${encodeURIComponent(key)}`,
  );
  return got.ok ? got.text : null;
}

/** Why the original of a match could not be fetched. */
export type MatchOriginError =
  | "disabled"
  | "offline"
  | "upstream"
  | "not_found"
  | "too_large"
  | "hash_mismatch"
  | "blocked"
  | "busy";

export interface MatchOrigin {
  item: string;
  file: number;
  /** The original file, its content checked against the match result. */
  text: string;
  source: "file_url" | "archive" | "repository";
  /** Read from the copy kept by an earlier request. */
  cached: boolean;
}

/** Have the server fetch the original of one match: the item's `id` and the
 *  file's position in `item.files`. On failure `code` is a MatchOriginError
 *  (or "no_review_data") and `error` an English sentence. */
export async function loadMatchOrigin(
  scanId: string,
  itemId: string,
  file: number,
  /** Abort when the original is no longer wanted: the server then gives up. */
  signal?: AbortSignal,
): Promise<MatchReviewOutcome<MatchOrigin>> {
  if (IS_STATIC_DEMO) return { ok: false, status: 403, error: "demo", code: "disabled" };
  return matchReviewRequest(
    matchReviewUrl("/match-review/origin", scanId),
    JSON.stringify({ item: itemId, file }),
    signal,
  );
}

export type MatchDecisionSaved = MatchReviewSummary & {
  /** The saved (or, on undo, removed) entry. */
  entry: MatchDecision;
  /** The item it belongs to, with its new state; null when an undone entry
   *  names no item of this scan. */
  item: MatchItem | null;
  /** Every item the entry names, with its new state. */
  items?: MatchItem[];
};

/** Append one decision. A 409 means the decisions changed elsewhere: reload. */
export async function saveMatchDecision(
  scanId: string,
  version: number,
  entry: MatchDecision,
): Promise<MatchReviewOutcome<MatchDecisionSaved>> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  return matchReviewRequest(
    matchReviewUrl("/match-review/decisions", scanId),
    JSON.stringify({ version, entry }),
  );
}

/** Take back the last saved decision. */
export async function undoMatchDecision(
  scanId: string,
  version: number,
): Promise<MatchReviewOutcome<MatchDecisionSaved>> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  return matchReviewRequest(
    matchReviewUrl("/match-review/decisions", scanId),
    JSON.stringify({ version, undo: true }),
  );
}

/** Add the decisions of a decisions file (its text) to the saved ones. Reload
 *  the review afterwards. */
export async function importMatchDecisions(
  scanId: string,
  text: string,
): Promise<MatchReviewOutcome<MatchReviewSummary & { added: number; skipped: number }>> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  return matchReviewRequest(matchReviewUrl("/match-review/import", scanId), text);
}

/** What the decisions of the most recent earlier scan of the same project
 *  would do for this scan. `from` is null when there is no such scan. */
export interface MatchCarryOffer {
  from: { id: string; project: string; version: string } | null;
  /** Items whose earlier decision still holds and that have none here. */
  usable: number;
  /** Items whose earlier decision no longer covers them (not carried). */
  needsRecheck: number;
  alreadyDecided: number;
}

/** The decisions that could be carried over; never offered in the static demo. */
export async function loadMatchCarry(scanId: string): Promise<MatchReviewOutcome<MatchCarryOffer>> {
  if (IS_STATIC_DEMO) {
    return { ok: true, from: null, usable: 0, needsRecheck: 0, alreadyDecided: 0 };
  }
  return matchReviewRequest(matchReviewUrl("/match-review/carry", scanId));
}

/** Add the earlier scan's decisions that still hold. A 409 means the decisions
 *  changed elsewhere: reload. */
export async function carryMatchDecisions(
  scanId: string,
  version: number,
  /** The id of the scan the offer named; the server refuses when it would now pick another. */
  from: string,
): Promise<
  MatchReviewOutcome<
    MatchReviewSummary & {
      version: number;
      added: number;
      /** The entries added, in order, as saved. */
      entries: MatchDecision[];
      from: { id: string; project: string; version: string };
    }
  >
> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  return matchReviewRequest(
    matchReviewUrl("/match-review/carry", scanId),
    JSON.stringify({ version, from }),
  );
}

/** Write the reviewed SBOM from the saved decisions. */
export async function applyMatchReview(
  scanId: string,
  version: number,
): Promise<
  MatchReviewOutcome<
    MatchReviewSummary & {
      file: string;
      decisions: number;
      matched: number;
      leftOut: number;
      pending: number;
      components: number;
      results: ResultFile[];
    }
  >
> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  return matchReviewRequest(
    matchReviewUrl("/match-review/apply", scanId),
    JSON.stringify({ version }),
  );
}

/**
 * Export the judgements recorded for a scan as a CycloneDX VEX document, built
 * on the server from the saved judgements and rebuilt on every call (they keep
 * changing after the scan). Resolves to the new artifact's name plus the
 * refreshed listing, or null on failure (no judgement yet, or the server could
 * not build it); the caller surfaces a toast.
 */
export async function exportVex(id: string): Promise<{
  name: string;
  /** Judgements written into the document, and those left out because their
   *  component is not in the SBOM. */
  exported: number;
  skipped: number;
  results: ResultFile[];
} | null> {
  // The static demo cannot record a judgement, so there is nothing to export.
  if (IS_STATIC_DEMO) return null;
  try {
    const res = await fetch(`/vex-export?id=${encodeURIComponent(id)}`);
    if (!res.ok) return null;
    return (await res.json()) as {
      name: string;
      exported: number;
      skipped: number;
      results: ResultFile[];
    };
  } catch {
    return null;
  }
}

/** A past scan in the local output dir (history; no account / DB). */
export interface RecentScan {
  /** The run_id (run-folder name); pass to loadScan/deleteScan/fileUrl. */
  id: string;
  project: string;
  version: string;
  components: number;
  maxSeverity: Severity | null;
  /** The completeness grade alone; null when the scan has no completeness file. */
  completeness?: CompletenessGrade | null;
  isAiScan: boolean;
  /**
   * CycloneDX root component type as declared by the SBOM
   * (application/firmware/container/operating-system/data/…) — drives the
   * honest Type label. `null` when the SBOM omits it.
   */
  componentType: string | null;
  /**
   * What the scan was pointed at, from the run's saved config. The root
   * component type cannot separate an analyzed supplier SBOM from a source
   * scan — both declare "application" — so the Type label reads this first.
   * `null` for a scan saved before the config sidecar existed.
   */
  inputSource: SourceType | null;
  /** Unix seconds of the SBOM file mtime. */
  generatedAt: number;
  /** The run stopped because its declaration file was refused: it has no
   *  SBOM (components is 0), and opening it shows the refusal. */
  refused?: boolean;
  /** The scan was cancelled (the tab was closed before it finished): nothing
   *  was kept but this record, so there is nothing to open. */
  cancelled?: boolean;
}

/** List past scans (newest first). Empty on any failure — history is optional. */
export async function listScans(): Promise<RecentScan[]> {
  try {
    const res = await fetch(apiUrl("/scans"));
    if (!res.ok) return [];
    return (await res.json()) as RecentScan[];
  } catch {
    return [];
  }
}

/** A scan running on the server now (GET /running-scans). Any tab can follow
 *  one with `attachScan`. */
export interface RunningScan {
  id: string;
  project: string;
  version: string;
  startedAt: number;
}

/** The scans running now; empty on any failure. */
export async function listRunningScans(): Promise<RunningScan[]> {
  if (IS_STATIC_DEMO) return [];
  try {
    const res = await fetch(apiUrl("/running-scans"));
    if (!res.ok) return [];
    const j = (await res.json()) as unknown;
    return Array.isArray(j)
      ? j.filter(
          (r): r is RunningScan =>
            Boolean(r) && typeof r.id === "string" && typeof r.project === "string",
        ).map((r) => ({ id: r.id, project: r.project, version: String(r.version ?? ""), startedAt: Number(r.startedAt) || 0 }))
      : [];
  } catch {
    return [];
  }
}

/** What a folder says about itself (GET /project-info). */
export interface ProjectInfo {
  /** The version the folder's manifest states, "" when it states none. */
  version: string;
  /** The manifest the version came from. */
  versionFrom: string;
  /** The folder has a manifest of its own. */
  hasManifest: boolean;
  /** Sub-folders that are projects of their own, listed only for a folder with
   *  no manifest: scanning it would merge them into one SBOM. */
  subProjects: string[];
  /** Which build files sit directly in the folder. Both true is when the form
   *  offers the Maven or Gradle choice. */
  buildTools: { maven: boolean; gradle: boolean };
  /** The container engine's memory in GB, only when it is below what a Maven
   *  or Gradle build needs (the CLI's 3.5 GiB line). Absent otherwise. */
  engineMemoryLowGb?: number;
  /** Another scan is running now. */
  otherScanRunning: boolean;
}

/** Ask the server what the folder to scan says about itself. The folder is
 *  resolved server-side; null when it cannot be read or the route is absent. */
export async function getProjectInfo(
  source: SourceType,
  target: string,
  signal?: AbortSignal,
): Promise<ProjectInfo | null> {
  if (IS_STATIC_DEMO) return null;
  try {
    const qs = new URLSearchParams({ source, target });
    const res = await fetch(`/project-info?${qs.toString()}`, { signal });
    if (!res.ok) return null;
    const j = (await res.json()) as Partial<ProjectInfo>;
    return {
      version: typeof j.version === "string" ? j.version : "",
      versionFrom: typeof j.versionFrom === "string" ? j.versionFrom : "",
      hasManifest: j.hasManifest === true,
      subProjects: Array.isArray(j.subProjects) ? j.subProjects.filter((x) => typeof x === "string") : [],
      buildTools: {
        maven: j.buildTools?.maven === true,
        gradle: j.buildTools?.gradle === true,
      },
      ...(typeof j.engineMemoryLowGb === "number" && j.engineMemoryLowGb > 0
        ? { engineMemoryLowGb: j.engineMemoryLowGb }
        : {}),
      otherScanRunning: j.otherScanRunning === true,
    };
  } catch {
    return null;
  }
}

/** Whether a finished scan of this project and version is already in the
 *  results, so the form can ask before one replaces it. False on any failure:
 *  not knowing must not stop a scan. */
export async function scanExists(project: string, version: string): Promise<boolean> {
  if (IS_STATIC_DEMO) return false;
  try {
    const qs = new URLSearchParams({ project, version });
    const res = await fetch(`/scan-exists?${qs.toString()}`);
    if (!res.ok) return false;
    const j = (await res.json()) as { exists?: boolean };
    return j.exists === true;
  } catch {
    return false;
  }
}

/** Delete one past scan by run_id (removes its run folder, or legacy {id}_*). */
export async function deleteScan(id: string): Promise<boolean> {
  if (IS_STATIC_DEMO) return false; // the demo dataset is fixed; the UI hides this
  try {
    const res = await fetch(`/scan-delete?id=${encodeURIComponent(id)}`, {
      method: "POST",
    });
    return res.ok;
  } catch {
    return false;
  }
}

/** Record a supplier's own judgement of one CVE against one component. Prefer
 *  the vuln's purl when it has one; pkg+installed is only a fallback for a
 *  finding Trivy resolved no purl for, and the server keys on purl whenever
 *  one is given, so send it alone rather than "just in case" alongside a
 *  pkg/installed that might not describe the same component. Throws
 *  ApiError with the server's message on a rejected or failed save. */
export async function saveVexVerdict(
  scanId: string,
  input: {
    cve: string;
    state: VexState;
    detail?: string;
    purl?: string;
    pkg?: string;
    installed?: string;
  },
): Promise<VexVerdict> {
  if (IS_STATIC_DEMO) demoWriteRefused();
  const body = input.purl
    ? { cve: input.cve, state: input.state, detail: input.detail, purl: input.purl }
    : {
        cve: input.cve,
        state: input.state,
        detail: input.detail,
        pkg: input.pkg,
        installed: input.installed,
      };
  const res = await fetch(`/vex-verdict?id=${encodeURIComponent(scanId)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    let msg = `could not save (${res.status})`;
    try {
      const j = await res.json();
      if (j && j.error) msg = j.error;
    } catch {
      /* keep default */
    }
    throw new ApiError(msg, res.status);
  }
  const j = (await res.json()) as { ok: boolean; verdict: VexVerdict };
  return j.verdict;
}

/** Re-open a past scan by run_id; null if it is gone or invalid, or `signal` stopped it. */
export async function loadScan(id: string, signal?: AbortSignal): Promise<DoneEvent | null> {
  try {
    const res = await fetch(apiUrl(`/scan?id=${encodeURIComponent(id)}`), { signal });
    if (!res.ok) return null;
    return (await res.json()) as DoneEvent;
  } catch {
    return null;
  }
}

/** The rows the component list can show (files included), which `truncated` and
 * "shown of total" are about; `components` is the software count. */
export function componentRows(sbom: Pick<SbomSummary, "components" | "componentRows"> | null | undefined): number {
  return sbom?.componentRows ?? sbom?.components ?? 0;
}

/**
 * The result with every component of its SBOM (GET /components), when the server
 * sent only the first ones (`sbom.truncated`). The result as it was on any
 * failure, and in the static demo, which has no server to ask: the screens then
 * say how many components they do not list.
 */
export async function withAllComponents(id: string, result: DoneEvent, signal?: AbortSignal): Promise<DoneEvent> {
  const sbom = result.sbom;
  if (!sbom?.truncated || IS_STATIC_DEMO) return result;
  try {
    const res = await fetch(`/components?id=${encodeURIComponent(id)}`, { signal });
    if (!res.ok) return result;
    const all = (await res.json()) as Pick<SbomSummary, "components" | "componentRows" | "componentList" | "truncated">;
    // The SBOM was rewritten in between: the rest of the summary is another one's.
    if (!Array.isArray(all.componentList) || all.components !== sbom.components) return result;
    return { ...result, sbom: { ...sbom, componentList: all.componentList, truncated: all.truncated } };
  } catch {
    return result;
  }
}

/**
 * The plain-text diagnostics summary for the "Report a problem" panel (GET
 * /diagnostics). `id` is the finished scan's run id; without it the server
 * returns the environment section only (a scan that failed before it had a run
 * folder). `error` is the failure text already on screen for such a scan: it is
 * sent so the server can mask it like every other line of the summary and add it.
 * Null on any failure. The text is only ever shown to the user, who decides
 * whether to copy it: nothing here is sent anywhere.
 */
export async function getDiagnostics(
  id?: string | null,
  error?: string | null,
): Promise<string | null> {
  if (IS_STATIC_DEMO) return null; // no server behind the demo
  const qs = new URLSearchParams();
  if (id) qs.set("id", id);
  else if (error) qs.set("error", error.slice(0, 500));
  const query = qs.toString();
  try {
    const res = await fetch(apiUrl(query ? `/diagnostics?${query}` : "/diagnostics"));
    if (!res.ok) return null;
    const j = (await res.json()) as { text?: unknown };
    return typeof j.text === "string" ? j.text : null;
  } catch {
    return null;
  }
}

/** Absolute artifact URL (origin + path) — for the "copy link" action. */
export function absoluteFileUrl(id: string | null | undefined, name: string): string {
  return new URL(fileUrl(id, name), window.location.origin).toString();
}

/** URL that streams a run's generated artifacts as a single zip (scoped by id). */
export function downloadAllUrl(id?: string | null): string {
  // The capture step zips each run folder ahead of time, so "download all"
  // stays a real download rather than a disabled button.
  if (IS_STATIC_DEMO) {
    return `${DEMO_DATA_BASE}/files/${encodeURIComponent(id ?? "")}.zip`;
  }
  return id ? `/download-all?id=${encodeURIComponent(id)}` : "/download-all";
}

/** List a run's result files (scoped by run_id; all runs when omitted). */
export async function listResults(id?: string | null): Promise<ResultFile[]> {
  try {
    const res = await fetch(
      apiUrl(id ? `/results?id=${encodeURIComponent(id)}` : "/results"),
    );
    if (!res.ok) return [];
    return (await res.json()) as ResultFile[];
  } catch {
    return [];
  }
}

/**
 * Open the scan SSE stream. Returns the EventSource so the caller can close it
 * (e.g. on unmount). The stream self-closes on `done` and on error.
 */
export function startScan(params: ScanParams, handlers: ScanHandlers): EventSource {
  const qs = new URLSearchParams({
    project: params.project,
    version: params.version,
    source: params.source,
    target: params.target ?? "",
    token: params.token ?? "",
    cred: params.cred ?? "",
    git_ref: params.gitRef ?? "",
    exclude: (params.exclude ?? []).join("\n"),
    scanoss_cred: params.scanossCred ?? "",
    notice: String(params.notice),
    security: String(params.security),
    deep_license: String(params.deepLicense),
    identify_vendored: String(params.identifyVendored),
    match_partial: String(params.matchPartial ?? false),
    resolve_models: String(params.resolveModels ?? false),
    byte_stable: String(params.byteStable),
    as_source: params.asSource ? "true" : "",
    analyze_cpe_index: String(params.analyzeCpeIndex ?? false),
    detection: params.detection ?? "auto",
    build_tool: params.buildTool ?? "auto",
    no_components: params.noComponents ? "true" : "",
    conformance_profile: params.conformanceProfile ?? "",
    license: params.license ?? "",
    sbom_author: params.sbomAuthor ?? "",
    supplier: params.supplier ?? "",
    spec_version: params.specVersion ?? "",
    lang: params.lang ?? "",
    usage: params.usage ?? "",
    deep_cve: String(params.deepCve),
    reachability: String(params.reachability ?? false),
    timestamp: params.timestamp ? "true" : "",
    // The server runs in UTC; the browser's offset lets it name a kept folder
    // by the clock the user sees. Read server-side as `tz_offset`.
    tz_offset: String(new Date().getTimezoneOffset()),
    upload_target: params.uploadTarget ?? "",
    upload_url: params.uploadUrl ?? "",
    upload_cred: params.uploadCred ?? "",
    trusca_project_id: params.truscaProjectId ?? "",
  });

  const es = new EventSource(`/scan-stream?${qs.toString()}`);
  wireScanStream(es, handlers);
  return es;
}

/**
 * Follow a scan that another tab (or this one, before a reload) started: the
 * log so far, then the live events, to the same handlers `startScan` takes.
 * Closing the returned stream leaves the scan running. `onMissing` is called
 * instead of `onError` when the stream ends before it named the scan, which
 * is what the server's 404 for a scan no longer running looks like here.
 */
export function attachScan(
  id: string,
  handlers: ScanHandlers & { onMissing?: () => void },
): EventSource {
  const es = new EventSource(`/scan-attach?id=${encodeURIComponent(id)}`);
  let named = false;
  wireScanStream(es, {
    ...handlers,
    onStarted: (info) => {
      named = true;
      handlers.onStarted?.(info);
    },
    onError: (message, key, extra) => {
      if (!named && !message && handlers.onMissing) {
        handlers.onMissing();
        return;
      }
      handlers.onError(message, key, extra);
    },
  });
  return es;
}

/** Stop a running scan, from any tab. True when this request is the one that
 *  stopped it; false when it was already stopping, has ended, or the request
 *  failed. */
export async function cancelScan(id: string): Promise<boolean> {
  if (IS_STATIC_DEMO) return false;
  try {
    const res = await fetch(`/scan-cancel?id=${encodeURIComponent(id)}`, { method: "POST" });
    if (!res.ok) return false;
    const j = (await res.json()) as { cancelling?: unknown };
    return j.cancelling === true;
  } catch {
    return false;
  }
}

/** The event handling `startScan` and `attachScan` share. */
function wireScanStream(es: EventSource, handlers: ScanHandlers): void {
  let finished = false;

  es.addEventListener("started", (e) => {
    try {
      const info = parseScanStarted(JSON.parse((e as MessageEvent).data));
      if (info) handlers.onStarted?.(info);
    } catch {
      /* ignore a malformed started event */
    }
  });

  es.addEventListener("log", (e) => {
    const data = (e as MessageEvent).data;
    try {
      handlers.onLog(JSON.parse(data));
    } catch {
      handlers.onLog(String(data));
    }
  });

  es.addEventListener("progress", (e) => {
    // Determinate progress (e.g. the deep CVE NVD check). Best-effort: ignore
    // anything we can't parse into a numeric percent.
    const data = (e as MessageEvent).data;
    try {
      const p = JSON.parse(data) as ScanProgress;
      // Two shapes reach this channel: a percent (deep CVE NVD check) and layer
      // counts (an image pull). Accept either, and still drop anything with
      // neither so a malformed event cannot render as 0%.
      if (typeof p.percent === "number" || typeof p.total === "number") {
        handlers.onProgress?.(p);
      }
    } catch {
      /* ignore malformed progress */
    }
  });

  es.addEventListener("waiting", (e) => {
    try {
      handlers.onWaiting?.(parseScanWaiting(JSON.parse((e as MessageEvent).data)));
    } catch {
      /* ignore a malformed waiting event */
    }
  });

  es.addEventListener("error", (e) => {
    // Backend-emitted structured error (clone failed, bad upload, no socket…):
    // always `{detail, key}` now, since every server-side sender was moved
    // onto that shape together with this handler, so there is no bare-string
    // case left to fall back to.
    const data = (e as MessageEvent).data;
    if (!data) return; // native EventSource error has no data; handled by onerror
    try {
      const parsed = JSON.parse(data) as { detail?: string; key?: string | null } & ScanErrorExtra;
      const { detail: _detail, key: _key, ...extra } = parsed;
      const code = errorCodeOf(extra);
      if (code) extra.code = code;
      handlers.onError(parsed.detail, parsed.key ?? null, Object.keys(extra).length ? extra : undefined);
    } catch {
      handlers.onError(String(data));
    }
  });

  es.addEventListener("done", (e) => {
    finished = true;
    try {
      handlers.onDone(JSON.parse((e as MessageEvent).data) as DoneEvent);
    } catch {
      handlers.onError();
    }
    es.close();
  });

  es.onerror = () => {
    // The server uses HTTP/1.0 (connection closes after the stream). A close
    // after `done` is expected; only surface an error if we never finished.
    if (!finished) {
      handlers.onError();
    }
    es.close();
  };
}

// ---------------------------------------------------------------------------
// External vulnerability lookup (GET /advisory, GET /package-advisories)
//
// Both talk to OSV.dev on the server's behalf. BomLens keeps no account and
// no database, so a lookup is a live request, not a query against bundled
// data. `externalLookup` in Capabilities gates whether the UI offers this at
// all; these two calls assume the caller already checked it.
// ---------------------------------------------------------------------------

/** Ecosystem slugs `GET /package-advisories?ecosystem=` accepts: the exact
 *  keys of server.py's `_OSV_ECOSYSTEMS` map (the web-form spelling, not
 *  OSV's own ecosystem names). */
export type EcosystemSlug =
  | "npm"
  | "pypi"
  | "maven"
  | "go"
  | "cargo"
  | "rubygems"
  | "packagist"
  | "nuget";

export const ECOSYSTEM_SLUGS: EcosystemSlug[] = [
  "npm",
  "pypi",
  "maven",
  "go",
  "cargo",
  "rubygems",
  "packagist",
  "nuget",
];

/** One package + version-range (or explicit version list) an advisory
 *  affects. `ranges` is OSV's own range objects, passed through unshaped. */
export interface AdvisoryAffected {
  ecosystem: string;
  name: string;
  ranges?: unknown[];
  versions?: string[];
}

/** A found advisory record: the shape of `GET /advisory` when `found` is
 *  true, and of each entry in `GET /package-advisories`' `items`. */
export interface AdvisoryRecord {
  id: string;
  found: true;
  severity: Severity | "NONE";
  /** CVSS 3.1 Base Score the server derived from OSV's vector, or a
   *  vendor-stated qualitative severity with no computed score. Null when
   *  neither is available. */
  cvss: number | null;
  cvssVector: string;
  title: string;
  description: string;
  aliases: string[];
  withdrawn: boolean;
  modified: string;
  published: string;
  refs: string[];
  affected: AdvisoryAffected[];
  source: "osv";
}

/** `GET /advisory?id=…` when OSV has nothing filed under that id: a real
 *  "no such advisory", not a failure. */
export interface AdvisoryNotFound {
  id: string;
  found: false;
  source: "osv";
}

export type AdvisoryResult = AdvisoryRecord | AdvisoryNotFound;

/** `GET /package-advisories` response. `truncated` means OSV had more than
 *  the server's capped row count, so the list shown is a prefix, not the
 *  whole answer. */
export interface PackageAdvisoriesResult {
  found: boolean;
  items: AdvisoryRecord[];
  truncated: boolean;
}

/**
 * Why a lookup call did not return a result, surfaced by the Lookup screen
 * instead of a raw HTTP status. Mirrors server.py's `{error: "…"}` bodies for
 * both endpoints, plus one client-side case:
 *   "invalid"     : 400 (malformed id / request)
 *   "disabled"    : 403 (externalLookup is off; the UI should never reach
 *                   this, since it hides the entry points first)
 *   "busy"        : 503 with a reason other than "offline" (lookup gate full)
 *   "offline"     : 503 {error:"offline"} (the server's own network is down,
 *                   which is expected in a closed deployment, not a failure)
 *   "upstream"    : 502 (OSV answered, but not usably)
 *   "unreachable" : fetch() itself threw (no server to ask at all)
 */
export type LookupErrorKind =
  | "invalid"
  | "disabled"
  | "busy"
  | "offline"
  | "upstream"
  | "unreachable";

export class LookupError extends Error {
  kind: LookupErrorKind;
  constructor(kind: LookupErrorKind, message?: string) {
    super(message ?? kind);
    this.name = "LookupError";
    this.kind = kind;
  }
}

function lookupErrorKind(status: number, body: unknown): LookupErrorKind {
  const error =
    body && typeof body === "object" && "error" in (body as Record<string, unknown>)
      ? String((body as Record<string, unknown>).error)
      : "";
  if (status === 403) return "disabled";
  if (status === 503) return error === "offline" ? "offline" : "busy";
  if (status === 502) return "upstream";
  return "invalid"; // 400, and anything else unexpected
}

async function lookupFetch(path: string): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(path);
  } catch {
    throw new LookupError("unreachable");
  }
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    body = undefined;
  }
  if (!res.ok) {
    const message =
      body && typeof body === "object" && "error" in (body as Record<string, unknown>)
        ? String((body as Record<string, unknown>).error)
        : undefined;
    throw new LookupError(lookupErrorKind(res.status, body), message);
  }
  return body;
}

/**
 * Look up one advisory by id (CVE-…/GHSA-…/GO-…/PYSEC-…/RUSTSEC-…/OSV-…/GSD-…/
 * MAL-…). Throws `LookupError` on anything but a 200, including the static
 * demo, which has no server to ask.
 */
export async function getAdvisory(id: string): Promise<AdvisoryResult> {
  if (IS_STATIC_DEMO) throw new LookupError("disabled");
  return (await lookupFetch(`/advisory?id=${encodeURIComponent(id)}`)) as AdvisoryResult;
}

/**
 * Look up known advisories against one package + version. Throws
 * `LookupError` on anything but a 200, including the static demo.
 */
export async function getPackageAdvisories(
  ecosystem: EcosystemSlug,
  name: string,
  version: string,
): Promise<PackageAdvisoriesResult> {
  if (IS_STATIC_DEMO) throw new LookupError("disabled");
  const qs = new URLSearchParams({ ecosystem, name, version });
  return (await lookupFetch(`/package-advisories?${qs.toString()}`)) as PackageAdvisoriesResult;
}
