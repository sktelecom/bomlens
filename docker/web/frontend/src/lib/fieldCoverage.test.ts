// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import type { ComponentItem } from "./api";
import { applicableFilters, EMPTY_FILTERS, selectComponents } from "./components";
import { fieldCoverage } from "./fieldCoverage";

const item = (extra: Partial<ComponentItem> = {}): ComponentItem => ({
  name: "a",
  version: "1",
  group: "",
  purl: "pkg:npm/a@1",
  type: "library",
  licenses: ["MIT"],
  supplier: "Acme",
  hasHash: true,
  ...extra,
});

describe("fieldCoverage", () => {
  const items = [item(), item({ licenses: [], version: "", purl: "", supplier: "", hasHash: false }), item()];

  it("counts what each component carries and rounds down", () => {
    expect(fieldCoverage(items, true).map((r) => [r.field, r.have, r.percent])).toEqual([
      ["license", 2, 66],
      ["version", 2, 66],
      ["purl", 2, 66],
      ["supplier", 2, 66],
      ["hash", 2, 66],
    ]);
  });

  it("leaves file entries out of the shares and of the lists they open", () => {
    const mixed = [...items, item({ type: "file", licenses: [], version: "", purl: "", supplier: "", hasHash: false })];
    expect(fieldCoverage(mixed, true)).toEqual(fieldCoverage(items, true));
    for (const flag of ["noLicense", "noVersion", "noPurl", "noSupplier", "noHash"] as const) {
      expect(selectComponents(mixed, { ...EMPTY_FILTERS, [flag]: true }, null)).toEqual([items[1]]);
    }
    // The list itself still holds them.
    expect(selectComponents(mixed, EMPTY_FILTERS, null)).toHaveLength(4);
  });

  it("leaves supplier and hash out when the rows do not say", () => {
    expect(fieldCoverage(items, false).map((r) => r.field)).toEqual(["license", "version", "purl"]);
    expect(fieldCoverage([], true)).toEqual([]);
  });

  it("links to a filter that lists exactly the ones without the field", () => {
    for (const flag of ["noLicense", "noVersion", "noPurl", "noSupplier", "noHash"] as const) {
      expect(selectComponents(items, { ...EMPTY_FILTERS, [flag]: true }, null)).toEqual([items[1]]);
    }
    // A row without the field is not known to lack it.
    const old = [item({ supplier: undefined, hasHash: undefined })];
    expect(selectComponents(old, { ...EMPTY_FILTERS, noSupplier: true }, null)).toEqual([]);
    expect(selectComponents(old, { ...EMPTY_FILTERS, noHash: true }, null)).toEqual([]);
  });

  it("drops the supplier and hash filters on rows that cannot answer them", () => {
    const f = { ...EMPTY_FILTERS, noSupplier: true, noHash: true, noVersion: true };
    expect(applicableFilters(f, undefined)).toEqual({ ...EMPTY_FILTERS, noVersion: true });
    expect(applicableFilters(f, true)).toBe(f);
  });

  it("sorts by the number of dependents", () => {
    const rows = [item({ name: "a", dependents: 1 }), item({ name: "b", dependents: 3 }), item({ name: "c", dependents: 0 })];
    expect(selectComponents(rows, EMPTY_FILTERS, { key: "dependents", dir: "desc" }).map((r) => r.name)).toEqual(["b", "a", "c"]);
  });
});
