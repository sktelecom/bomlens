// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { buildHash, homeHash, lookupHash, newHash, parseHash, parseQuery, runningHash, scanHash } from "./route";

describe("the running-scan route", () => {
  it("round-trips a run id, encoded", () => {
    expect(runningHash("my app_1.0")).toBe("#/running/my%20app_1.0");
    expect(parseHash(runningHash("my app_1.0"))).toEqual({ kind: "running", id: "my app_1.0" });
    expect(parseHash("#running/demo_1.0")).toEqual({ kind: "running", id: "demo_1.0" });
  });

  it("falls back to Recent without an id", () => {
    expect(parseHash("#/running")).toEqual({ kind: "recent" });
    expect(parseHash("#/running/")).toEqual({ kind: "recent" });
  });
});

describe("parseHash", () => {
  it("treats empty / bare slash as Recent (home)", () => {
    expect(parseHash("")).toEqual({ kind: "recent" });
    expect(parseHash("#")).toEqual({ kind: "recent" });
    expect(parseHash("#/")).toEqual({ kind: "recent" });
  });

  it("parses the New scan screen", () => {
    expect(parseHash("#/new")).toEqual({ kind: "new" });
    expect(parseHash("#new")).toEqual({ kind: "new" });
  });

  it("parses a scan without a section as Overview", () => {
    expect(parseHash("#/scan/demo_1.0")).toEqual({
      kind: "scan",
      id: "demo_1.0",
      section: "overview",
    });
  });

  it("parses a scan with a section", () => {
    expect(parseHash("#/scan/demo_1.0/components")).toEqual({
      kind: "scan",
      id: "demo_1.0",
      section: "components",
    });
  });

  it("parses the External lookup screen, with or without a term", () => {
    expect(parseHash("#/lookup")).toEqual({ kind: "lookup" });
    expect(parseHash("#lookup")).toEqual({ kind: "lookup" });
    expect(parseHash("#/lookup?q=CVE-2021-44228")).toEqual({
      kind: "lookup",
      query: { q: "CVE-2021-44228" },
    });
  });

  it("tolerates a missing leading slash", () => {
    expect(parseHash("#scan/demo_1.0/vulnerabilities")).toEqual({
      kind: "scan",
      id: "demo_1.0",
      section: "vulnerabilities",
    });
  });

  it("decodes an encoded id", () => {
    expect(parseHash("#/scan/my%20app_1.0/licenses")).toEqual({
      kind: "scan",
      id: "my app_1.0",
      section: "licenses",
    });
  });

  it("falls back to Recent on a malformed hash", () => {
    expect(parseHash("#/scan")).toEqual({ kind: "recent" });
    expect(parseHash("#/scan/")).toEqual({ kind: "recent" });
    expect(parseHash("#/other/thing")).toEqual({ kind: "recent" });
  });
});

describe("buildHash / scanHash / homeHash / newHash", () => {
  it("builds Recent (home) as a bare slash", () => {
    expect(homeHash()).toBe("#/");
    expect(buildHash({ kind: "recent" })).toBe("#/");
  });

  it("builds the New scan hash", () => {
    expect(newHash()).toBe("#/new");
    expect(buildHash({ kind: "new" })).toBe("#/new");
  });

  it("builds the External lookup hash, bare or with a term", () => {
    expect(lookupHash()).toBe("#/lookup");
    expect(buildHash({ kind: "lookup" })).toBe("#/lookup");
    expect(lookupHash("CVE-2021-44228")).toBe("#/lookup?q=CVE-2021-44228");
    expect(parseHash(lookupHash("pkg:npm/lodash@4.17.21"))).toEqual({
      kind: "lookup",
      query: { q: "pkg:npm/lodash@4.17.21" },
    });
  });

  it("omits the section for Overview", () => {
    expect(scanHash("demo_1.0")).toBe("#/scan/demo_1.0");
    expect(scanHash("demo_1.0", "overview")).toBe("#/scan/demo_1.0");
  });

  it("includes a non-overview section", () => {
    expect(scanHash("demo_1.0", "components")).toBe(
      "#/scan/demo_1.0/components",
    );
  });

  it("round-trips an id needing encoding", () => {
    const h = scanHash("my app_1.0", "vulnerabilities");
    expect(parseHash(h)).toEqual({
      kind: "scan",
      id: "my app_1.0",
      section: "vulnerabilities",
    });
  });
});

describe("parseQuery with a key that names the prototype", () => {
  it("keeps __proto__ as data and leaves Object.prototype alone", () => {
    const q = parseQuery("__proto__=polluted&constructor=x&a=1");
    expect(Object.getPrototypeOf(q)).toBe(Object.prototype);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.keys(q).sort()).toEqual(["__proto__", "a", "constructor"]);
    expect(q.a).toBe("1");
  });

  it("still drops empty keys and values", () => {
    expect(parseQuery("a=1&b=&=c")).toEqual({ a: "1" });
  });
});

describe("an item of a section", () => {
  it("round-trips a key with slashes through the address", () => {
    const hash = scanHash("a_1", "matches", { tab: "decide" }, "pkg:github/o/a");
    expect(hash).toBe("#/scan/a_1/matches/pkg%3Agithub%2Fo%2Fa?tab=decide");
    expect(parseHash(hash)).toEqual({ kind: "scan", id: "a_1", section: "matches", item: "pkg:github/o/a", query: { tab: "decide" } });
  });

  it("is left out when there is none", () => {
    expect(parseHash("#/scan/a_1/matches")).toEqual({ kind: "scan", id: "a_1", section: "matches" });
  });
});
