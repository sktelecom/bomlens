// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/** How many of the listed components carry each identifying field. File entries are not counted. */
import type { ComponentItem } from "./api";
import { type ComponentFilters, EMPTY_FILTERS, matchesFilters } from "./components";

export type CoverageField = "license" | "version" | "purl" | "supplier" | "hash";

export interface FieldCoverage {
  field: CoverageField;
  have: number;
  total: number;
  /** Rounded down, so 100 means every one. */
  percent: number;
  /** The Components query that lists the ones without it. */
  query: Record<string, string>;
}

const FIELDS: { field: CoverageField; flag: keyof ComponentFilters; param: string; needsFields?: boolean }[] = [
  { field: "license", flag: "noLicense", param: "nolicense" },
  { field: "version", flag: "noVersion", param: "noversion" },
  { field: "purl", flag: "noPurl", param: "nopurl" },
  { field: "supplier", flag: "noSupplier", param: "nosupplier", needsFields: true },
  { field: "hash", flag: "noHash", param: "nohash", needsFields: true },
];

/** `hasFields` is SbomSummary.componentFields: without it supplier and hash are
 *  unknown, not missing, and are left out. */
export function fieldCoverage(items: ComponentItem[], hasFields: boolean): FieldCoverage[] {
  const packages = items.filter((c) => c.type !== "file");
  const total = packages.length;
  if (total === 0) return [];
  return FIELDS.filter((f) => hasFields || !f.needsFields).map(({ field, flag, param }) => {
    // Counted with the table's own filter, so the list a row opens has that many.
    const filters = { ...EMPTY_FILTERS, [flag]: true };
    const have = total - packages.filter((c) => matchesFilters(c, filters)).length;
    return { field, have, total, percent: Math.floor((have / total) * 100), query: { [param]: "1" } };
  });
}
