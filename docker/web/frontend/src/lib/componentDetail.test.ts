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

  it("reads a model root's own facts, not a top-level copy's under its bom-ref", () => {
    const index = indexSbom({
      metadata: { component: { "bom-ref": "r:m", name: "m", version: "1", type: "machine-learning-model", cpe: "root" } },
      components: [comp("m", { type: "machine-learning-model", cpe: "copy" })],
    });
    expect(index.facts(item("m"))?.cpe).toBe("root");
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
    expect(index.place(item("lone"))).toEqual({ root: false, dependents: [], direct: false, path: null });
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

  it("marks the SBOM's own component as the root", () => {
    const model = { "bom-ref": "root", name: "model", version: "1", type: "machine-learning-model" };
    const index = indexSbom({
      metadata: { component: model },
      components: [comp("a")],
      dependencies: [{ ref: "root", dependsOn: ["r:a"] }],
    });
    const row = item("model", { ref: "root" });
    expect(index.place(row)).toEqual({ root: true, dependents: [], direct: false, path: null });
    expect(index.place(item("a"))?.root).toBe(false);
  });

  it("leaves every scanned artifact out of the dependents, as the server does", () => {
    const target = (name: string) =>
      comp(name, { type: "container", properties: [{ name: "bomlens:scan-target", value: "true" }] });
    const index = indexSbom(
      sbom(
        [
          { ref: "root", dependsOn: ["r:img1", "r:img2"] },
          { ref: "r:img1", dependsOn: ["r:a"] },
          { ref: "r:img2", dependsOn: ["r:a"] },
          { ref: "r:b", dependsOn: ["r:a"] },
        ],
        [target("img1"), target("img2"), comp("a"), comp("b")],
      ),
    );
    expect(names(index.place(item("a"))?.dependents)).toEqual(["b"]);
    expect(names(index.place(item("a"))?.path)).toEqual(["img1", "a"]);
  });

  it("says nothing about position without a dependency graph", () => {
    const index = indexSbom(sbom(undefined));
    expect(index.hasDependencies).toBe(false);
    expect(index.place(item("a"))).toBeNull();
  });
});
