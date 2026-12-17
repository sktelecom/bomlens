// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import type { ComponentItem } from "./api";
import { indexSbom } from "./componentDetail";
import type { RawSbom } from "./sbomGraph";

const comp = (name: string, extra: object = {}) => ({ "bom-ref": `r:${name}`, name, version: "1", ...extra });
const item = (name: string, extra: Partial<ComponentItem> = {}): ComponentItem => ({
  name,
  version: "1",
  group: "",
  purl: "",
  type: "library",
  licenses: [],
  ref: `r:${name}`,
  ...extra,
});
const sbom = (dependencies: RawSbom["dependencies"], components = [comp("a"), comp("b"), comp("c"), comp("lone")]): RawSbom => ({
  metadata: { component: { "bom-ref": "root", name: "app", version: "2.0" } },
  components,
  dependencies,
});
const names = (nodes: { name: string }[] | null | undefined) => nodes?.map((n) => n.name);

describe("indexSbom facts", () => {
  it("reads supplier, hashes, CPE and alternates, and nothing the SBOM lacks", () => {
    const index = indexSbom(
      sbom([], [
        comp("a", {
          supplier: { name: "Acme", url: ["https://acme.example"] },
          hashes: [{ alg: "SHA-256", content: "ab" }, { alg: "MD5" }],
          cpe: "cpe:2.3:a:x",
          properties: [{ name: "bomlens:cpeAlternates", value: '["cpe:2.3:a:x","cpe:2.3:a:y"]' }],
        }),
        comp("b", { properties: [{ name: "bomlens:cpeAlternates", value: "not json" }] }),
      ]),
    );
    expect(index.facts(item("a"))).toEqual({
      supplier: { name: "Acme", url: "https://acme.example" },
      hashes: [{ alg: "SHA-256", content: "ab" }],
      cpe: "cpe:2.3:a:x",
      cpeAlternates: ["cpe:2.3:a:y"],
    });
    expect(index.facts(item("b"))).toEqual({ hashes: [], cpeAlternates: [] });
    expect(index.facts(item("missing"))).toBeNull();
  });

  it("finds a row that carries no ref by purl or name", () => {
    const index = indexSbom(sbom([], [comp("a", { purl: "pkg:npm/a@1", cpe: "c" })]));
    expect(index.facts(item("a", { ref: undefined, purl: "pkg:npm/a@1" }))?.cpe).toBe("c");
    expect(index.facts(item("a", { ref: undefined }))?.cpe).toBe("c");
  });
});

describe("indexSbom place", () => {
  it("names the dependents and a shortest path from the project", () => {
    const index = indexSbom(
      sbom([
        { ref: "root", dependsOn: ["r:a", "r:b"] },
        { ref: "r:a", dependsOn: ["r:b"] },
        { ref: "r:b", dependsOn: ["r:c"] },
      ]),
    );
    expect(index.rootLabel).toBe("app 2.0");
    const c = index.place(item("c"));
    expect(names(c?.dependents)).toEqual(["b"]);
    expect(c?.direct).toBe(false);
    expect(names(c?.path)).toEqual(["b", "c"]);
    const b = index.place(item("b"));
    expect(names(b?.dependents)).toEqual(["a"]);
    expect(b?.direct).toBe(true);
    expect(index.place(item("lone"))).toEqual({ dependents: [], direct: false, path: null });
  });

  it("ends on a cycle, including one no direct dependency reaches", () => {
    const index = indexSbom(
      sbom([
        { ref: "root", dependsOn: ["r:a"] },
        { ref: "r:a", dependsOn: ["r:b", "r:a"] },
        { ref: "r:b", dependsOn: ["r:a"] },
        { ref: "r:c", dependsOn: ["r:lone"] },
        { ref: "r:lone", dependsOn: ["r:c"] },
      ]),
    );
    expect(names(index.place(item("b"))?.path)).toEqual(["a", "b"]);
    expect(names(index.place(item("a"))?.dependents)).toEqual(["b"]);
    expect(index.place(item("c"))?.path).toBeNull();
  });

  it("says nothing about position without a dependency graph", () => {
    const index = indexSbom(sbom(undefined));
    expect(index.hasDependencies).toBe(false);
    expect(index.place(item("a"))).toBeNull();
  });
});
