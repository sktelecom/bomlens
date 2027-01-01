// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * Pure filter/sort logic for the Components table. Kept out of the component so
 * the decision-first behaviour (risk ordering, "has vulns"/"direct only"/"needs
 * review" filters) is unit tested independently of rendering.
 */
import type { ComponentItem, LayerRootFinding, Severity } from "./api";
import { componentLabel, licenseNeedsDecision, nestedConflicts } from "./licenses";

export interface ComponentFilters {
  query: string;
  type: string;
  license: string;
  /** Only components with at least one vulnerability. */
  hasVulns: boolean;
  /** Only direct dependencies of the root. */
  directOnly: boolean;
  /** Only components flagged for review (vendored / copied-in open source). */
  needsReview: boolean;
  /** Only components past their upstream end-of-life (eol === "true"). */
  eolOnly: boolean;
  /** Only components behind the latest patch in their cycle (outdated === "true").
   *  Distinct from eolOnly: an outdated component is still supported. */
  outdatedOnly: boolean;
  /** Only components whose licence a person still has to decide: none declared,
   *  or a name that is not an identifier we can place. */
  licenseUnclear: boolean;
  /** Only components the SBOM gives no value for: license, version, purl,
   *  supplier or hash. File entries are never listed by these. */
  noLicense: boolean;
  noVersion: boolean;
  noPurl: boolean;
  noSupplier: boolean;
  noHash: boolean;
}

export const EMPTY_FILTERS: ComponentFilters = {
  query: "",
  type: "",
  license: "",
  hasVulns: false,
  directOnly: false,
  needsReview: false,
  eolOnly: false,
  outdatedOnly: false,
  licenseUnclear: false,
  noLicense: false,
  noVersion: false,
  noPurl: false,
  noSupplier: false,
  noHash: false,
};

export type ComponentSortKey = "name" | "version" | "type" | "scope" | "risk" | "dependents";
export type SortDir = "asc" | "desc";

const SEV_RANK: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  UNKNOWN: 1,
};

/** Sortable risk weight: worst severity, 0 when the component has no vulns. */
export function riskRank(c: ComponentItem): number {
  return c.maxSeverity ? SEV_RANK[c.maxSeverity] : 0;
}

/** The malicious packages nested in a component, for the hint on its row:
 *  the names listed and how many more were left out. Null when there are none.
 *  Non-string entries from an older or hand-edited summary are skipped. */
export function nestedMaliciousHint(c: ComponentItem): { names: string[]; more: number } | null {
  const names = Array.isArray(c.nestedMalicious)
    ? c.nestedMalicious.filter((n): n is string => typeof n === "string" && n !== "")
    : [];
  const more = typeof c.nestedMaliciousMore === "number" && c.nestedMaliciousMore > 0 ? c.nestedMaliciousMore : 0;
  if (!names.length && !more) return null;
  return { names, more };
}

/** The hint text for those nested packages ("Contains malicious package: a@1, b@2 (+3 more)"),
 *  or null when there are none. `t` is the i18next translate function. */
export function nestedMaliciousText(
  c: ComponentItem,
  t: (key: string, opts?: Record<string, unknown>) => string,
): string | null {
  const hint = nestedMaliciousHint(c);
  if (!hint) return null;
  const head = t("result.nestedMalicious", { names: hint.names.join(", ") });
  return hint.more ? `${head} ${t("result.nestedMaliciousMore", { count: hint.more })}` : head;
}

/** The license conflicts nested in a component, for the hint on its row: the
 *  components of each verdict (worst first, each as group/name@version) and how
 *  many more were left out. Null when there are none. */
export function nestedLicenseConflictHint(c: ComponentItem): {
  groups: { verdict: "incompatible" | "conditional"; names: string[] }[];
  more: number;
} | null {
  const entries = nestedConflicts(c);
  const more =
    typeof c.nestedLicenseConflictMore === "number" && c.nestedLicenseConflictMore > 0
      ? c.nestedLicenseConflictMore
      : 0;
  if (!entries.length && !more) return null;
  const groups = (["incompatible", "conditional"] as const)
    .map((verdict) => ({
      verdict,
      names: entries.filter((n) => n.verdict === verdict).map((n) => componentLabel(n)),
    }))
    .filter((g) => g.names.length > 0);
  return { groups, more };
}

/** The translation key of each verdict word, the one the conflict list uses. */
export const NESTED_VERDICT_KEY = {
  incompatible: "licenses.conflictIncompatible",
  conditional: "licenses.conflictConditional",
} as const;

/** The hint texts for those nested conflicts, one per verdict so the verdict is
 *  said in words and not by colour alone ("Contains license conflict (Cannot be
 *  met): a@1, b@2"). How many more were left out goes on the last one. Null
 *  when there are none. `t` is the i18next translate function. */
export function nestedLicenseConflictText(
  c: ComponentItem,
  t: (key: string, opts?: Record<string, unknown>) => string,
): { verdict: "incompatible" | "conditional"; text: string }[] | null {
  const hint = nestedLicenseConflictHint(c);
  if (!hint || !hint.groups.length) return null;
  const more = hint.more ? t("result.nestedLicenseConflictMore", { count: hint.more }) : "";
  return hint.groups.map((g, i) => {
    const head = t("result.nestedLicenseConflict", {
      verdict: t(NESTED_VERDICT_KEY[g.verdict]),
      names: g.names.join(", "),
    });
    return { verdict: g.verdict, text: more && i === hint.groups.length - 1 ? `${head} ${more}` : head };
  });
}

/** Direct (2) ranks above transitive (1) above unknown/absent (0). */
function scopeRank(c: ComponentItem): number {
  if (c.scope === "direct") return 2;
  if (c.scope === "transitive") return 1;
  return 0;
}

function nameOf(c: ComponentItem): string {
  return `${c.group} ${c.name}`.trim();
}

/** The filters that can be applied to these rows. A summary without
 *  SbomSummary.componentFields says nothing about suppliers or hashes, so a link
 *  carrying those filters must not empty the list with nothing to clear. */
export function applicableFilters(f: ComponentFilters, componentFields: boolean | undefined): ComponentFilters {
  return componentFields ? f : { ...f, noSupplier: false, noHash: false };
}

/** Whether a component passes every active filter. */
export function matchesFilters(c: ComponentItem, f: ComponentFilters): boolean {
  const needle = f.query.trim().toLowerCase();
  if (
    needle &&
    !`${c.name} ${c.group} ${c.version} ${c.type} ${c.licenses.join(" ")} ${(c.nestedMalicious ?? []).join(" ")}`
      .toLowerCase()
      .includes(needle)
  ) {
    return false;
  }
  if (f.type && c.type !== f.type) return false;
  if (f.license && !c.licenses.includes(f.license)) return false;
  if (f.hasVulns && !(c.vulnCount && c.vulnCount > 0)) return false;
  if (f.directOnly && c.scope !== "direct") return false;
  if (f.needsReview && !c.vendored) return false;
  if (f.eolOnly && c.eol !== "true") return false;
  if (f.outdatedOnly && c.outdated !== "true") return false;
  if (f.licenseUnclear && !licenseNeedsDecision(c.licenses)) return false;
  // A file entry is not a package: it is not missing a license, version, purl or
  // supplier, so these filters and the Overview shares leave it out.
  if (c.type === "file" && (f.noLicense || f.noVersion || f.noPurl || f.noSupplier || f.noHash)) return false;
  if (f.noLicense && c.licenses.length > 0) return false;
  if (f.noVersion && c.version) return false;
  if (f.noPurl && c.purl) return false;
  // Compared with the exact value: a row without the field (an older summary) is
  // not known to be missing it.
  if (f.noSupplier && c.supplier !== "") return false;
  if (f.noHash && c.hasHash !== false) return false;
  return true;
}

/** True when any filter would actually narrow the set (drives reset affordances). */
export function hasActiveFilters(f: ComponentFilters): boolean {
  return Boolean(
    f.query ||
      f.type ||
      f.license ||
      f.hasVulns ||
      f.directOnly ||
      f.needsReview ||
      f.eolOnly ||
      f.outdatedOnly ||
      f.licenseUnclear ||
      f.noLicense ||
      f.noVersion ||
      f.noPurl ||
      f.noSupplier ||
      f.noHash,
  );
}

// One collator for every comparison: building one per call makes sorting tens of
// thousands of rows take seconds.
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

function localeCompare(a: string, b: string): number {
  return collator.compare(a, b);
}

/** Compare two components by the active sort key/direction (stable tiebreaks). */
export function compareComponents(
  a: ComponentItem,
  b: ComponentItem,
  key: ComponentSortKey,
  dir: SortDir,
): number {
  const factor = dir === "asc" ? 1 : -1;

  // Tiebreaks always sort by name ascending (stable, direction-independent).
  if (key === "risk") {
    const d = riskRank(a) - riskRank(b);
    if (d !== 0) return factor * d;
    const c = (a.vulnCount ?? 0) - (b.vulnCount ?? 0);
    if (c !== 0) return factor * c;
    return localeCompare(nameOf(a), nameOf(b));
  }

  if (key === "dependents") {
    const d = (a.dependents ?? 0) - (b.dependents ?? 0);
    if (d !== 0) return factor * d;
    return localeCompare(nameOf(a), nameOf(b));
  }

  if (key === "scope") {
    const d = scopeRank(a) - scopeRank(b);
    if (d !== 0) return factor * d;
    return localeCompare(nameOf(a), nameOf(b));
  }

  const av = key === "name" ? nameOf(a) : a[key] || "";
  const bv = key === "name" ? nameOf(b) : b[key] || "";
  return factor * localeCompare(av, bv);
}

/** Apply filters then sort. Operates on the full set (rendering caps separately). */
export function selectComponents(
  items: ComponentItem[],
  filters: ComponentFilters,
  sort: { key: ComponentSortKey; dir: SortDir } | null,
): ComponentItem[] {
  const rows = items.filter((c) => matchesFilters(c, filters));
  if (!sort) return rows;
  return [...rows].sort((a, b) => compareComponents(a, b, sort.key, sort.dir));
}

/**
 * How many license badges a row shows before the rest collapse into a "+n".
 * A row with a dozen licenses used to wrap its badges over three lines, which
 * made the row taller than its neighbours and cost the table its rhythm. The
 * expanded row still lists every license, so nothing is hidden from the reader.
 */
export const LICENSE_BADGE_LIMIT = 2;

export interface LicenseBadges {
  /** The licenses to render as badges, in the order given. */
  shown: string[];
  /** How many were left out; 0 when they all fit. */
  hidden: number;
}

/** Split a row's licenses into the badges it shows and the count it folds away. */
export function licenseBadges(
  licenses: string[],
  limit: number = LICENSE_BADGE_LIMIT,
): LicenseBadges {
  // A limit below 1 would fold everything away and leave the cell reading "+n"
  // with nothing to anchor it, so keep at least one badge visible.
  const cap = Math.max(1, limit);
  if (licenses.length <= cap) return { shown: licenses, hidden: 0 };
  return { shown: licenses.slice(0, cap), hidden: licenses.length - cap };
}

/** The layer roots of a merged SBOM that carry a finding, one entry each for the
 *  list beside the malicious and license-conflict totals: the component as
 *  name@version and its findings in words, worst first (malicious, then the
 *  license verdict). Entries that are not well-formed, or carry no finding, are
 *  skipped. `t` is the i18next translate function. */
export function layerRootFindingEntries(
  findings: unknown,
  t: (key: string, opts?: Record<string, unknown>) => string,
): { key: string; label: string; findings: { tone: "danger" | "attention"; text: string }[] }[] {
  if (!Array.isArray(findings)) return [];
  const out: { key: string; label: string; findings: { tone: "danger" | "attention"; text: string }[] }[] = [];
  findings.forEach((raw, i) => {
    if (!raw || typeof raw !== "object") return;
    const f = raw as Partial<LayerRootFinding>;
    const name = typeof f.name === "string" && f.name ? f.name : "?";
    const version = typeof f.version === "string" && f.version ? f.version : "";
    const list: { tone: "danger" | "attention"; text: string }[] = [];
    if (f.malicious === true) list.push({ tone: "danger", text: t("result.layerRootMalicious") });
    if (f.licenseConflict === "incompatible") {
      list.push({ tone: "danger", text: t("licenses.conflictIncompatible") });
    } else if (f.licenseConflict === "conditional") {
      list.push({ tone: "attention", text: t("licenses.conflictConditional") });
    }
    if (!list.length) return;
    out.push({ key: `${name}@${version}#${i}`, label: version ? `${name}@${version}` : name, findings: list });
  });
  return out;
}
