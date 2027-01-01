// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import type { ComponentItem } from "./api";
import {
  EMPTY_FILTERS,
  LICENSE_BADGE_LIMIT,
  compareComponents,
  hasActiveFilters,
  layerRootFindingEntries,
  licenseBadges,
  matchesFilters,
  nestedLicenseConflictHint,
  nestedLicenseConflictText,
  nestedMaliciousHint,
  nestedMaliciousText,
  riskRank,
  selectComponents,
} from "./components";

function c(over: Partial<ComponentItem>): ComponentItem {
  return {
    name: "x",
    version: "1.0",
    group: "",
    purl: "",
    type: "library",
    licenses: [],
    ...over,
  };
}

const FLASK = c({ name: "flask", scope: "direct" });
const WERKZEUG = c({ name: "werkzeug", scope: "transitive", maxSeverity: "CRITICAL", vulnCount: 2 });
const ZLIB = c({ name: "zlib", scope: "transitive", maxSeverity: "LOW", vulnCount: 1 });
const VENDORED = c({ name: "blob", vendored: true });
const EOL_PKG = c({ name: "openssl", eol: "true", eolDate: "2023-09-11" });
const SUPPORTED = c({ name: "curl", eol: "false" });
const OUTDATED_PKG = c({ name: "lodash", outdated: "true", latestVersion: "4.17.21" });
const CURRENT_PKG = c({ name: "axios", outdated: "false" });
const ALL = [FLASK, WERKZEUG, ZLIB, VENDORED];

describe("matchesFilters", () => {
  it("hasVulns keeps only components with vulnerabilities", () => {
    const kept = ALL.filter((x) => matchesFilters(x, { ...EMPTY_FILTERS, hasVulns: true }));
    expect(kept.map((x) => x.name)).toEqual(["werkzeug", "zlib"]);
  });

  it("directOnly keeps only direct dependencies", () => {
    const kept = ALL.filter((x) => matchesFilters(x, { ...EMPTY_FILTERS, directOnly: true }));
    expect(kept.map((x) => x.name)).toEqual(["flask"]);
  });

  it("needsReview keeps only vendored components", () => {
    const kept = ALL.filter((x) => matchesFilters(x, { ...EMPTY_FILTERS, needsReview: true }));
    expect(kept.map((x) => x.name)).toEqual(["blob"]);
  });

  it("eolOnly keeps only components past upstream end-of-life", () => {
    const set = [FLASK, EOL_PKG, SUPPORTED];
    const kept = set.filter((x) => matchesFilters(x, { ...EMPTY_FILTERS, eolOnly: true }));
    expect(kept.map((x) => x.name)).toEqual(["openssl"]);
  });

  it("eolOnly excludes false/unknown/unmapped components", () => {
    expect(matchesFilters(SUPPORTED, { ...EMPTY_FILTERS, eolOnly: true })).toBe(false);
    expect(matchesFilters(c({ eol: "unknown" }), { ...EMPTY_FILTERS, eolOnly: true })).toBe(false);
    expect(matchesFilters(FLASK, { ...EMPTY_FILTERS, eolOnly: true })).toBe(false);
  });

  it("outdatedOnly keeps only components behind the latest patch", () => {
    const set = [FLASK, OUTDATED_PKG, CURRENT_PKG];
    const kept = set.filter((x) => matchesFilters(x, { ...EMPTY_FILTERS, outdatedOnly: true }));
    expect(kept.map((x) => x.name)).toEqual(["lodash"]);
  });

  it("outdatedOnly excludes false/unmapped components and is distinct from eol", () => {
    expect(matchesFilters(CURRENT_PKG, { ...EMPTY_FILTERS, outdatedOnly: true })).toBe(false);
    expect(matchesFilters(FLASK, { ...EMPTY_FILTERS, outdatedOnly: true })).toBe(false);
    // An EOL component is not automatically outdated (separate signal).
    expect(matchesFilters(EOL_PKG, { ...EMPTY_FILTERS, outdatedOnly: true })).toBe(false);
  });

  it("query matches name/version/type/license, combinable with toggles", () => {
    expect(matchesFilters(WERKZEUG, { ...EMPTY_FILTERS, query: "werk", hasVulns: true })).toBe(true);
    expect(matchesFilters(FLASK, { ...EMPTY_FILTERS, query: "werk" })).toBe(false);
  });
});

describe("riskRank + risk sort", () => {
  it("ranks worse severity higher; no-vuln components rank 0", () => {
    expect(riskRank(WERKZEUG)).toBeGreaterThan(riskRank(ZLIB));
    expect(riskRank(FLASK)).toBe(0);
  });

  it("sorts by risk descending with components-without-vulns last", () => {
    const sorted = selectComponents(ALL, EMPTY_FILTERS, { key: "risk", dir: "desc" });
    expect(sorted.map((x) => x.name)).toEqual(["werkzeug", "zlib", "blob", "flask"]);
  });
});

describe("scope sort", () => {
  it("orders direct above transitive above unknown", () => {
    const sorted = [...ALL].sort((a, b) => compareComponents(a, b, "scope", "desc"));
    expect(sorted[0].name).toBe("flask"); // the only direct one
    expect(sorted[sorted.length - 1].name).toBe("blob"); // no scope
  });
});

describe("selectComponents", () => {
  it("filters then sorts on the full set", () => {
    const out = selectComponents(ALL, { ...EMPTY_FILTERS, hasVulns: true }, { key: "risk", dir: "asc" });
    expect(out.map((x) => x.name)).toEqual(["zlib", "werkzeug"]);
  });
});

describe("licenseBadges", () => {
  it("shows every license when they fit", () => {
    expect(licenseBadges(["MIT"])).toEqual({ shown: ["MIT"], hidden: 0 });
    expect(licenseBadges([])).toEqual({ shown: [], hidden: 0 });
  });

  it("folds the rest into a count once past the limit", () => {
    const many = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"];
    const { shown, hidden } = licenseBadges(many, 2);
    expect(shown).toEqual(["MIT", "Apache-2.0"]);
    expect(hidden).toBe(2);
    // Nothing is lost: shown + hidden always accounts for the whole list.
    expect(shown.length + hidden).toBe(many.length);
  });

  it("keeps one badge visible even when asked for none", () => {
    expect(licenseBadges(["MIT", "ISC"], 0)).toEqual({ shown: ["MIT"], hidden: 1 });
  });

  it("defaults to the shared limit", () => {
    const many = ["MIT", "Apache-2.0", "BSD-3-Clause"];
    expect(licenseBadges(many).shown).toHaveLength(LICENSE_BADGE_LIMIT);
  });
});

describe("licence-decision filter", () => {
  const item = (name: string, licenses: string[]) =>
    ({ name, group: "", version: "1", type: "library", purl: "", licenses }) as ComponentItem;

  it("narrows to the components whose licence is still open", () => {
    const rows = [
      item("flask", ["BSD-3-Clause"]),
      item("python-dateutil", ["Apache-2.0", "BSD License"]),
      item("mystery", []),
    ];
    const kept = rows.filter((c) =>
      matchesFilters(c, { ...EMPTY_FILTERS, licenseUnclear: true }),
    );
    expect(kept.map((c) => c.name)).toEqual(["python-dateutil", "mystery"]);
  });

  it("counts as an active filter so the reset affordance appears", () => {
    expect(hasActiveFilters({ ...EMPTY_FILTERS, licenseUnclear: true })).toBe(true);
  });
});

describe("nested malicious packages", () => {
  // Stand-in for i18next: the key followed by its options, so the test pins
  // which key is used with which values.
  const t = (key: string, opts?: Record<string, unknown>) =>
    key === "result.nestedMalicious"
      ? `Contains malicious package: ${String(opts?.names)}`
      : key === "result.nestedMaliciousMore"
        ? `(+${String(opts?.count)} more)`
        : key;

  it("is absent on a row without nested packages", () => {
    expect(nestedMaliciousHint(FLASK)).toBeNull();
    expect(nestedMaliciousText(FLASK, t)).toBeNull();
    expect(nestedMaliciousHint(c({ nestedMalicious: [] }))).toBeNull();
  });

  it("names the packages in document order", () => {
    const row = c({ name: "bundle", nestedMalicious: ["deep@3.0", "evil@1.0"] });
    expect(nestedMaliciousHint(row)).toEqual({ names: ["deep@3.0", "evil@1.0"], more: 0 });
    expect(nestedMaliciousText(row, t)).toBe("Contains malicious package: deep@3.0, evil@1.0");
  });

  it("adds how many more were left out", () => {
    const row = c({ nestedMalicious: ["deep@3.0"], nestedMaliciousMore: 4 });
    expect(nestedMaliciousText(row, t)).toBe("Contains malicious package: deep@3.0 (+4 more)");
  });

  it("skips entries that are not names", () => {
    const row = c({ nestedMalicious: ["evil@1.0", "", 7 as unknown as string] });
    expect(nestedMaliciousHint(row)).toEqual({ names: ["evil@1.0"], more: 0 });
  });

  it("lets a search for a nested package find the row holding it", () => {
    const row = c({ name: "bundle", nestedMalicious: ["evil@1.0"] });
    expect(matchesFilters(row, { ...EMPTY_FILTERS, query: "evil" })).toBe(true);
    expect(matchesFilters(FLASK, { ...EMPTY_FILTERS, query: "evil" })).toBe(false);
  });
});

describe("nested license conflicts", () => {
  const t = (key: string, opts?: Record<string, unknown>) =>
    key === "result.nestedLicenseConflict"
      ? `Contains license conflict (${String(opts?.verdict)}): ${String(opts?.names)}`
      : key === "result.nestedLicenseConflictMore"
        ? `(+${String(opts?.count)} more)`
        : key === "licenses.conflictIncompatible"
          ? "Cannot be met"
          : key === "licenses.conflictConditional"
            ? "Depends on how you ship"
            : key;
  const nc = (name: string, verdict: "incompatible" | "conditional", version = "1.0", group = "") => ({
    name,
    version,
    group,
    licenses: [],
    verdict,
    why: "",
  });

  it("is absent on a row without nested conflicts", () => {
    expect(nestedLicenseConflictHint(FLASK)).toBeNull();
    expect(nestedLicenseConflictText(FLASK, t)).toBeNull();
    expect(nestedLicenseConflictHint(c({ nestedLicenseConflict: [] }))).toBeNull();
  });

  it("names the components per verdict, worst first, in document order", () => {
    const row = c({
      name: "bundle",
      nestedLicenseConflict: [
        nc("cond", "conditional", "2.0", "org.example"),
        nc("deep", "incompatible", "3.0"),
        nc("nover", "conditional", ""),
      ],
    });
    expect(nestedLicenseConflictHint(row)).toEqual({
      groups: [
        { verdict: "incompatible", names: ["deep@3.0"] },
        { verdict: "conditional", names: ["org.example/cond@2.0", "nover"] },
      ],
      more: 0,
    });
    // The verdict is in the words of each label, not only in its colour.
    expect(nestedLicenseConflictText(row, t)).toEqual([
      { verdict: "incompatible", text: "Contains license conflict (Cannot be met): deep@3.0" },
      {
        verdict: "conditional",
        text: "Contains license conflict (Depends on how you ship): org.example/cond@2.0, nover",
      },
    ]);
  });

  it("adds how many more were left out to the last label", () => {
    const row = c({
      nestedLicenseConflict: [nc("deep", "incompatible", "3.0")],
      nestedLicenseConflictMore: 4,
    });
    expect(nestedLicenseConflictText(row, t)).toEqual([
      { verdict: "incompatible", text: "Contains license conflict (Cannot be met): deep@3.0 (+4 more)" },
    ]);
  });
});

describe("layerRootFindingEntries", () => {
  const t = (k: string) => k;
  it("names each layer root with its findings, worst first, skipping the rest", () => {
    const out = layerRootFindingEntries(
      [
        { name: "vendor-fw", version: "2", purl: "", malicious: true, licenseConflict: "incompatible" },
        { name: "b", version: "", purl: "", licenseConflict: "conditional" },
        { name: "none", version: "1", purl: "" },
        "junk",
        null,
      ],
      t,
    );
    expect(out.map((e) => e.label)).toEqual(["vendor-fw@2", "b"]);
    expect(out[0].findings.map((f) => f.text)).toEqual(["result.layerRootMalicious", "licenses.conflictIncompatible"]);
    expect(out[1].findings).toEqual([{ tone: "attention", text: "licenses.conflictConditional" }]);
  });
  it("reads a missing or malformed list as none", () => {
    expect(layerRootFindingEntries(undefined, t)).toEqual([]);
    expect(layerRootFindingEntries({}, t)).toEqual([]);
  });
});
