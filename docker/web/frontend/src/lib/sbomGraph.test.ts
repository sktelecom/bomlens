// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it, vi } from "vitest";

import type { Severity } from "./api";
import {
  findFirstMatch,
  findPathToRef,
  isSourceProject,
  parseSbomGraph,
  scanTargetOf,
  scanTargetsOf,
  structureTargetRef,
  type RawComponent,
  type RawSbom,
  type TreeNode, loadSbom, loadSbomCached, setAsideUntrustedMarks
} from "./sbomGraph";

// A small CycloneDX SBOM with a metadata root, a dependency graph and licenses.
// app → libA → libB; app → libC. cdxgen sets bom-ref = purl, so each component
// is addressable by either.
const BOM: RawSbom = {
  bomFormat: "CycloneDX",
  metadata: { component: { "bom-ref": "app@1.0", name: "app", version: "1.0", type: "application" } },
  components: [
    {
      "bom-ref": "pkg:npm/libA@1.0",
      name: "libA",
      version: "1.0",
      type: "library",
      purl: "pkg:npm/libA@1.0",
      licenses: [{ license: { id: "MIT" } }],
    },
    {
      "bom-ref": "pkg:npm/libB@2.0",
      name: "libB",
      version: "2.0",
      type: "library",
      purl: "pkg:npm/libB@2.0",
      licenses: [{ license: { name: "Apache-2.0" } }],
    },
    {
      "bom-ref": "pkg:npm/libC@3.0",
      name: "libC",
      version: "3.0",
      type: "library",
      purl: "pkg:npm/libC@3.0",
      licenses: [{ expression: "BSD-3-Clause OR MIT" }],
    },
  ],
  dependencies: [
    { ref: "app@1.0", dependsOn: ["pkg:npm/libA@1.0", "pkg:npm/libC@3.0"] },
    { ref: "pkg:npm/libA@1.0", dependsOn: ["pkg:npm/libB@2.0"] },
    { ref: "pkg:npm/libB@2.0", dependsOn: [] },
    { ref: "pkg:npm/libC@3.0", dependsOn: [] },
  ],
};

/** Find a tree node by name across the whole forest. */
function findNode(nodes: TreeNode[], name: string): TreeNode | undefined {
  for (const n of nodes) {
    if (n.name === name) return n;
    const hit = findNode(n.children, name);
    if (hit) return hit;
  }
  return undefined;
}

describe("parseSbomGraph", () => {
  it("builds one node per component and resolves names/versions/types", () => {
    const g = parseSbomGraph(BOM);
    expect(g.componentCount).toBe(3);
    expect(g.hasDependencies).toBe(true);
    // app appears via the dependency graph even though it's only in metadata.
    expect(g.nodes.map((n) => n.id).sort()).toEqual(
      ["app@1.0", "pkg:npm/libA@1.0", "pkg:npm/libB@2.0", "pkg:npm/libC@3.0"].sort(),
    );
    const a = g.nodes.find((n) => n.id === "pkg:npm/libA@1.0")!;
    expect(a).toMatchObject({ name: "libA", version: "1.0", type: "library", label: "libA@1.0" });
  });

  it("normalizes id / name / expression licenses", () => {
    const g = parseSbomGraph(BOM);
    const lics = (id: string) => g.nodes.find((n) => n.id === id)!.licenses;
    expect(lics("pkg:npm/libA@1.0")).toEqual(["MIT"]);
    expect(lics("pkg:npm/libB@2.0")).toEqual(["Apache-2.0"]);
    expect(lics("pkg:npm/libC@3.0")).toEqual(["BSD-3-Clause OR MIT"]);
  });

  it("emits an edge per dependsOn pair", () => {
    const g = parseSbomGraph(BOM);
    expect(g.edges).toContainEqual({ source: "app@1.0", target: "pkg:npm/libA@1.0" });
    expect(g.edges).toContainEqual({ source: "app@1.0", target: "pkg:npm/libC@3.0" });
    expect(g.edges).toContainEqual({ source: "pkg:npm/libA@1.0", target: "pkg:npm/libB@2.0" });
    // Empty dependsOn entries contribute no edges.
    expect(g.edges).toHaveLength(3);
  });

  it("marks the metadata root's direct dependencies as direct", () => {
    const g = parseSbomGraph(BOM);
    const direct = (id: string) => g.nodes.find((n) => n.id === id)!.direct;
    expect(direct("pkg:npm/libA@1.0")).toBe(true);
    expect(direct("pkg:npm/libC@3.0")).toBe(true);
    expect(direct("pkg:npm/libB@2.0")).toBe(false); // transitive
    expect(direct("app@1.0")).toBe(false); // the root itself
  });

  it("roots the tree at the metadata component's direct deps and nests transitives", () => {
    const g = parseSbomGraph(BOM);
    expect(g.tree.map((n) => n.name).sort()).toEqual(["libA", "libC"]);
    const libA = g.tree.find((n) => n.name === "libA")!;
    expect(libA.depth).toBe(0);
    expect(libA.children.map((c) => c.name)).toEqual(["libB"]);
    expect(libA.children[0].depth).toBe(1);
  });

  it("attaches severity from the vulnOf callback to nodes and tree", () => {
    const vulnOf = (name: string): Severity | undefined =>
      name === "libB" ? "HIGH" : undefined;
    const g = parseSbomGraph(BOM, vulnOf);
    expect(g.nodes.find((n) => n.id === "pkg:npm/libB@2.0")!.vuln).toBe("HIGH");
    expect(g.nodes.find((n) => n.id === "pkg:npm/libA@1.0")!.vuln).toBeUndefined();
    expect(findNode(g.tree, "libB")!.vuln).toBe("HIGH");
  });

  it("falls back to refs nothing depends on when the root is not in the graph", () => {
    // The metadata root has no dependency entry at all, while edges still
    // exist between components, so roots = refs nothing depends on.
    const bom: RawSbom = {
      metadata: { component: { "bom-ref": "root" } },
      components: [
        { "bom-ref": "x", name: "x", version: "1" },
        { "bom-ref": "y", name: "y", version: "2" },
      ],
      dependencies: [
        { ref: "x", dependsOn: ["y"] },
        { ref: "y", dependsOn: [] },
      ],
    };
    const g = parseSbomGraph(bom);
    // x is depended on by nothing → it becomes the tree root.
    expect(g.tree.map((n) => n.name)).toEqual(["x"]);
    expect(g.tree[0].children.map((c) => c.name)).toEqual(["y"]);
    expect(g.nodes.find((n) => n.id === "x")!.direct).toBe(true);
    expect(g.nodes.find((n) => n.id === "y")!.direct).toBe(false);
  });

  it("guards against cycles without infinite recursion", () => {
    const bom: RawSbom = {
      metadata: { component: { "bom-ref": "root" } },
      components: [
        { "bom-ref": "a", name: "a", version: "1" },
        { "bom-ref": "b", name: "b", version: "1" },
      ],
      dependencies: [
        { ref: "root", dependsOn: ["a"] },
        { ref: "a", dependsOn: ["b"] },
        { ref: "b", dependsOn: ["a"] }, // cycle back to a
      ],
    };
    const g = parseSbomGraph(bom);
    const a = g.tree.find((n) => n.name === "a")!;
    const b = a.children[0];
    expect(b.name).toBe("b");
    const aAgain = b.children[0];
    // The revisited ancestor is flagged and not expanded further.
    expect(aAgain.name).toBe("a");
    expect(aAgain.cycle).toBe(true);
    expect(aAgain.children).toEqual([]);
  });

  it("falls back to a flat tree when the SBOM has no dependency graph", () => {
    const bom: RawSbom = {
      components: [
        { "bom-ref": "p", name: "p", version: "1", type: "library" },
        { "bom-ref": "q", name: "q", version: "2", type: "library" },
      ],
    };
    const g = parseSbomGraph(bom);
    expect(g.hasDependencies).toBe(false);
    expect(g.edges).toEqual([]);
    expect(g.tree.map((n) => n.name).sort()).toEqual(["p", "q"]);
    expect(g.tree.every((n) => n.depth === 0 && n.children.length === 0)).toBe(true);
  });

  it("treats a dependencies array of only empty dependsOn as no graph", () => {
    const bom: RawSbom = {
      components: [{ "bom-ref": "p", name: "p", version: "1" }],
      dependencies: [{ ref: "p", dependsOn: [] }],
    };
    expect(parseSbomGraph(bom).hasDependencies).toBe(false);
  });

  it("is defensive about empty / missing input", () => {
    const empty = parseSbomGraph({});
    expect(empty).toMatchObject({
      nodes: [],
      edges: [],
      tree: [],
      hasDependencies: false,
      componentCount: 0,
    });
    // Non-array components/dependencies are ignored rather than throwing.
    const junk = parseSbomGraph({
      components: undefined,
      dependencies: undefined,
    } as RawSbom);
    expect(junk.componentCount).toBe(0);
  });

  it("synthesizes a label/ref for components missing bom-ref and purl", () => {
    const bom: RawSbom = {
      components: [{ name: "loose", version: "0.1", group: "acme" }],
    };
    const g = parseSbomGraph(bom);
    // refOf falls back to group/name@version for the node id.
    expect(g.nodes[0].id).toBe("acme/loose@0.1");
    // meta() can't re-resolve that synthesized ref (the component is indexed
    // only by bom-ref/purl, both absent), so name and label echo the ref.
    expect(g.nodes[0].name).toBe("acme/loose@0.1");
    expect(g.nodes[0].label).toBe("acme/loose@0.1");
  });
});

describe("the document's own component", () => {
  // It keys the dependency graph but is not listed in components[], so it
  // resolved to nothing and its node fell back to the raw ref: an AI SBOM drew
  // its root as "pkg:huggingface/skt/A.X-K2@9af2e3d0", long enough to run under
  // the node beside it. It is also neither direct nor transitive, and the
  // legend has no colour that means "a dependency of itself".
  const sbom = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    metadata: {
      component: { "bom-ref": "pkg:huggingface/skt/model@abc", type: "machine-learning-model", name: "model", version: "abc" },
    },
    components: [
      { "bom-ref": "dataset:one", type: "data", name: "org/one", version: "1" },
    ],
    dependencies: [
      { ref: "pkg:huggingface/skt/model@abc", dependsOn: ["dataset:one"] },
      { ref: "dataset:one", dependsOn: [] },
    ],
  };

  it("is labelled by its name, not by its raw ref", () => {
    const g = parseSbomGraph(sbom);
    const root = g.nodes.find((n) => n.id === "pkg:huggingface/skt/model@abc")!;
    expect(root.label).toBe("model@abc");
  });

  it("is marked as the root and counted as neither direct nor transitive", () => {
    const g = parseSbomGraph(sbom);
    const root = g.nodes.find((n) => n.id === "pkg:huggingface/skt/model@abc")!;
    expect(root.root).toBe(true);
    expect(root.direct).toBe(false);
    const dataset = g.nodes.find((n) => n.id === "dataset:one")!;
    expect(dataset.root).toBe(false);
    expect(dataset.direct).toBe(true);
  });
});

// An IMAGE, BINARY or FIRMWARE scan after stamp-metadata.sh --keep-target:
// the product root depends on the scanned artifact, which depends on what the
// artifact holds.
const TARGET_PROPS = [{ name: "bomlens:scan-target", value: "true" }];
const MARKED: RawSbom = {
  metadata: { component: { "bom-ref": "bomlens-root:shop@2.0", name: "shop", version: "2.0", type: "container" } },
  components: [
    { "bom-ref": "img", name: "alpine", version: "3.18", type: "container", properties: TARGET_PROPS },
    { "bom-ref": "pkg:apk/musl@1.2", name: "musl", version: "1.2", type: "library" },
    { "bom-ref": "pkg:apk/busybox@1.36", name: "busybox", version: "1.36", type: "library" },
    { "bom-ref": "pkg:apk/zlib@1.3", name: "zlib", version: "1.3", type: "library" },
  ],
  dependencies: [
    { ref: "bomlens-root:shop@2.0", dependsOn: ["img"] },
    { ref: "img", dependsOn: ["pkg:apk/busybox@1.36", "pkg:apk/zlib@1.3"] },
    { ref: "pkg:apk/busybox@1.36", dependsOn: ["pkg:apk/musl@1.2"] },
    { ref: "pkg:apk/zlib@1.3", dependsOn: ["pkg:apk/musl@1.2"] },
  ],
};

/** The panel's counts, as DependenciesPanel derives them. */
function counts(g: ReturnType<typeof parseSbomGraph>) {
  return {
    direct: g.nodes.filter((n) => n.direct && !n.root).length,
    transitive: g.nodes.filter((n) => !n.direct && !n.root).length,
  };
}

describe("the scan target under a product root", () => {
  it("finds the marked component", () => {
    expect(scanTargetOf(MARKED.components!)?.name).toBe("alpine");
    expect(scanTargetOf(BOM.components!)).toBeUndefined();
  });

  it("reads the target's children as the direct dependencies", () => {
    const g = parseSbomGraph(MARKED);
    expect(g.hasDependencies).toBe(true);
    expect(g.tree.map((n) => n.name)).toEqual(["busybox", "zlib"]);
    expect(g.tree[0].depth).toBe(0);
    expect(g.tree[0].children.map((c) => c.name)).toEqual(["musl"]);
    // Two direct (busybox, zlib), one transitive (musl); neither the root nor
    // the target counts, as the server's directCount/transitiveCount.
    expect(counts(g)).toEqual({ direct: 2, transitive: 1 });
    expect(g.nodes.find((n) => n.id === "img")).toMatchObject({ root: true, direct: false });
  });

  it("leaves the target out of the component count", () => {
    expect(parseSbomGraph(MARKED).componentCount).toBe(3);
  });

  it("honours the marker on artifact types only", () => {
    // A library cannot be taken out of the count by marking it.
    const lib: RawSbom = {
      ...MARKED,
      components: MARKED.components!.map((c) =>
        c["bom-ref"] === "pkg:apk/zlib@1.3" ? { ...c, properties: TARGET_PROPS } : c,
      ),
    };
    expect(scanTargetsOf(lib.components!).map((c) => c.name)).toEqual(["alpine"]);
    expect(parseSbomGraph(lib).componentCount).toBe(3);
  });

  it("leaves every target of a merge out, with no single target to read through", () => {
    const merged: RawSbom = {
      metadata: { component: { "bom-ref": "srv", name: "srv", version: "1", type: "application" } },
      components: [
        ...MARKED.components!,
        { "bom-ref": "bin", name: "app", version: "1", type: "file", properties: TARGET_PROPS },
      ],
      dependencies: MARKED.dependencies,
    };
    expect(scanTargetsOf(merged.components!)).toHaveLength(2);
    expect(scanTargetOf(merged.components!)).toBeUndefined();
    expect(parseSbomGraph(merged).componentCount).toBe(3);
  });

  it("treats root -> target -> every component as no graph", () => {
    // The stamp's stand-in when the scanner wrote no graph: the target depends
    // on every component nothing depends on, and no other edge exists.
    const flat: RawSbom = {
      ...MARKED,
      dependencies: [
        { ref: "bomlens-root:shop@2.0", dependsOn: ["img"] },
        { ref: "img", dependsOn: ["pkg:apk/musl@1.2", "pkg:apk/busybox@1.36", "pkg:apk/zlib@1.3"] },
      ],
    };
    const g = parseSbomGraph(flat);
    expect(g.hasDependencies).toBe(false);
    expect(g.componentCount).toBe(3);
    // The flat list holds the packages, not the scanned image.
    expect(g.tree.map((n) => n.name)).toEqual(["musl", "busybox", "zlib"]);
    expect(g.tree.every((n) => n.depth === 0 && n.children.length === 0)).toBe(true);
    expect(g.nodes.some((n) => n.direct)).toBe(false);
  });

  it("keeps a graph when the target lists only some components", () => {
    const partial: RawSbom = {
      ...MARKED,
      dependencies: [
        { ref: "bomlens-root:shop@2.0", dependsOn: ["img"] },
        { ref: "img", dependsOn: ["pkg:apk/busybox@1.36"] },
      ],
    };
    const g = parseSbomGraph(partial);
    expect(g.hasDependencies).toBe(true);
    expect(g.tree.map((n) => n.name)).toEqual(["busybox"]);
  });

  it("leaves an unmarked SBOM as before", () => {
    // Same shape, no marker: the image is an ordinary component under the root.
    const unmarked: RawSbom = {
      ...MARKED,
      components: MARKED.components!.map((c) => (c["bom-ref"] === "img" ? { ...c, properties: [] } : c)),
    };
    const g = parseSbomGraph(unmarked);
    expect(g.hasDependencies).toBe(true);
    expect(g.componentCount).toBe(4);
    expect(g.tree.map((n) => n.name)).toEqual(["alpine"]);
    expect(counts(g)).toEqual({ direct: 1, transitive: 3 });
  });
});

// A source scan of a folder holding an npm project and a requirements.txt
// project (stamp-metadata.sh): root -> each project -> its packages, each
// project a top-level component marked bomlens:source-project=true. 10 npm
// direct dependencies with 12 transitive each, plus flask and requests.
function projectTree(): RawSbom {
  const marker = [{ name: "bomlens:source-project", value: "true" }];
  const node = "pkg:npm/sbom-example-nodejs@1.0.0";
  const py = "pkg:pypi/app@latest";
  const lib = (name: string, version: string, purl: string) => ({ "bom-ref": purl, purl, name, version, type: "library" });
  const components: RawComponent[] = [];
  const dependencies: { ref: string; dependsOn: string[] }[] = [
    { ref: "bomlens-root:mx@1.0", dependsOn: [node, py] },
    { ref: py, dependsOn: ["pkg:pypi/flask@3.0.3", "pkg:pypi/requests@2.32.3"] },
  ];
  const direct: string[] = [];
  for (let i = 0; i < 10; i += 1) {
    const d = `pkg:npm/dep${i}@1.0.0`;
    components.push(lib(`dep${i}`, "1.0.0", d));
    direct.push(d);
    const kids: string[] = [];
    for (let j = 0; j < 12; j += 1) {
      const k = `pkg:npm/dep${i}-sub${j}@1.0.0`;
      components.push(lib(`dep${i}-sub${j}`, "1.0.0", k));
      kids.push(k);
    }
    dependencies.push({ ref: d, dependsOn: kids });
  }
  dependencies.push({ ref: node, dependsOn: direct });
  components.push(lib("Flask", "3.0.3", "pkg:pypi/flask@3.0.3"), lib("requests", "2.32.3", "pkg:pypi/requests@2.32.3"));
  components.push(
    { ...lib("sbom-example-nodejs", "1.0.0", node), type: "application", properties: marker },
    { ...lib("app", "latest", py), type: "application", properties: marker },
  );
  return {
    metadata: { component: { "bom-ref": "bomlens-root:mx@1.0", name: "mx", version: "1.0", type: "application" } },
    components,
    dependencies,
  };
}

describe("the projects of a source tree", () => {
  it("reads what each project depends on as direct", () => {
    const sbom = projectTree();
    const g = parseSbomGraph(sbom);
    expect(g.hasDependencies).toBe(true);
    expect(g.componentCount).toBe(132);
    expect(counts(g)).toEqual({ direct: 12, transitive: 120 });
    expect(g.tree).toHaveLength(12);
    expect(g.tree.map((n) => n.name)).toEqual([...Array.from({ length: 10 }, (_, i) => `dep${i}`), "Flask", "requests"]);
    expect(g.tree[0].children).toHaveLength(12);
    for (const id of ["pkg:npm/sbom-example-nodejs@1.0.0", "pkg:pypi/app@latest"]) {
      expect(g.nodes.find((n) => n.id === id)).toMatchObject({ root: true, direct: false });
    }
    expect(scanTargetsOf(sbom.components!).map((c) => c.name)).toEqual(["sbom-example-nodejs", "app"]);
    // A project is no scan target: there is no single artifact to show.
    expect(scanTargetOf(sbom.components!)).toBeUndefined();
  });

  it("honours the marker only when it is true", () => {
    const app = { name: "a", type: "application" };
    expect(isSourceProject({ ...app, properties: [{ name: "bomlens:source-project", value: "false" }] })).toBe(false);
    expect(isSourceProject({ ...app, properties: [{ name: "bomlens:source-project", value: "true" }] })).toBe(true);
    // A .NET class library root is written as a library: still a project.
    expect(isSourceProject({ name: "a", type: "library", properties: [{ name: "bomlens:source-project", value: "true" }] })).toBe(true);
    // The input root of a merge is a part, but not a source project.
    expect(isSourceProject({ ...app, properties: [{ name: "bomlens:layerRoot", value: "true" }] })).toBe(false);
  });

  it("sets a project's modules aside with it and counts what they hold", () => {
    // A Maven parent with modules core and web (a library nested in core) next
    // to a Python project, as stamp-metadata.sh writes such a tree.
    const marker = [{ name: "bomlens:source-project", value: "true" }];
    const sbom: RawSbom = {
      metadata: { component: { "bom-ref": "bomlens-root:X@1.0.0", name: "X", version: "1.0.0" } },
      components: [
        { "bom-ref": "guava", name: "guava", version: "33", type: "library" },
        { "bom-ref": "flask", name: "Flask", version: "3", type: "library" },
        { "bom-ref": "idna", name: "idna", version: "3", type: "library" },
        { "bom-ref": "parent", name: "parent", version: "2", type: "application", properties: marker,
          components: [
            { "bom-ref": "core", name: "core", version: "2", type: "application",
              components: [{ "bom-ref": "shaded", name: "shaded", version: "1", type: "library" }] },
            { "bom-ref": "web", name: "web", version: "2", type: "application" },
          ] },
        { "bom-ref": "app", name: "app", version: "latest", type: "application", properties: marker },
      ],
      dependencies: [
        { ref: "bomlens-root:X@1.0.0", dependsOn: ["parent", "app"] },
        { ref: "parent", dependsOn: ["core", "web"] },
        { ref: "web", dependsOn: ["core"] },
        { ref: "core", dependsOn: ["guava", "shaded"] },
        { ref: "app", dependsOn: ["flask"] },
        { ref: "flask", dependsOn: ["idna"] },
      ],
    };
    const g = parseSbomGraph(sbom);
    expect(g.componentCount).toBe(4);
    expect(counts(g)).toEqual({ direct: 3, transitive: 1 });
    expect(g.tree.map((n) => n.name)).toEqual(["guava", "shaded", "Flask"]);
    for (const id of ["parent", "core", "web", "app"]) expect(g.nodes.find((n) => n.id === id)).toMatchObject({ root: true });
    expect(scanTargetsOf(sbom.components!).map((c) => c.name)).toEqual(["parent", "core", "web", "app"]);
  });

  it("follows a project nested in another and stops at a cycle", () => {
    const marker = [{ name: "bomlens:source-project", value: "true" }];
    const sbom: RawSbom = {
      metadata: { component: { "bom-ref": "root", name: "p", version: "1" } },
      components: [
        { "bom-ref": "outer", name: "outer", version: "1", type: "application", properties: marker,
          components: [{ "bom-ref": "inner", name: "inner", version: "1", type: "application", properties: marker }] },
        { "bom-ref": "a", name: "a", version: "1", type: "library" },
        { "bom-ref": "b", name: "b", version: "1", type: "library" },
      ],
      dependencies: [
        { ref: "root", dependsOn: ["outer"] },
        { ref: "outer", dependsOn: ["inner", "a"] },
        { ref: "inner", dependsOn: ["outer", "b"] },
        { ref: "a", dependsOn: ["b"] },
      ],
    };
    const g = parseSbomGraph(sbom);
    expect(g.tree.map((n) => n.name)).toEqual(["b", "a"]);
    expect(g.nodes.find((n) => n.id === "inner")).toMatchObject({ root: true });
    expect(g.componentCount).toBe(2);
  });

  it("expands each module once, however many routes lead to it", () => {
    // 25 diamonds of modules under one project: m0 -> a0, b0 -> m1 -> ... -> leaf.
    const marker = [{ name: "bomlens:source-project", value: "true" }];
    const mod = (n: string): RawComponent => ({ "bom-ref": n, name: n, version: "1", type: "application" });
    const modules: RawComponent[] = [];
    const dependencies: { ref: string; dependsOn: string[] }[] = [
      { ref: "root", dependsOn: ["p"] },
      { ref: "p", dependsOn: ["m0"] },
      { ref: "m25", dependsOn: ["leaf"] },
    ];
    for (let i = 0; i <= 25; i += 1) modules.push(mod(`m${i}`));
    for (let i = 0; i < 25; i += 1) {
      modules.push(mod(`a${i}`), mod(`b${i}`));
      dependencies.push(
        { ref: `m${i}`, dependsOn: [`a${i}`, `b${i}`] },
        { ref: `a${i}`, dependsOn: [`m${i + 1}`] },
        { ref: `b${i}`, dependsOn: [`m${i + 1}`] },
      );
    }
    const g = parseSbomGraph({
      metadata: { component: { "bom-ref": "root", name: "D", version: "1" } },
      components: [
        { "bom-ref": "p", name: "p", version: "1", type: "application", properties: marker, components: modules },
        { "bom-ref": "leaf", name: "leaf", version: "1", type: "library" },
      ],
      dependencies,
    });
    expect(g.componentCount).toBe(1);
    expect(g.tree.map((n) => n.name)).toEqual(["leaf"]);
    expect(counts(g)).toEqual({ direct: 1, transitive: 0 });
  });

  it("keeps a library that holds a project in its place, the project read away, and lists what it holds", () => {
    const sbom: RawSbom = {
      metadata: { component: { "bom-ref": "root", name: "N", version: "1" } },
      components: [
        { "bom-ref": "express", name: "express", version: "4", type: "library" },
        { "bom-ref": "bundle", name: "bundle", version: "1", type: "library",
          components: [{ "bom-ref": "inner", name: "inner", version: "1", type: "application",
                         properties: [{ name: "bomlens:source-project", value: "true" }],
                         components: [{ "bom-ref": "inlib", name: "inlib", version: "1", type: "library" }] }] },
      ],
      dependencies: [{ ref: "root", dependsOn: ["express", "bundle"] }],
    };
    const g = parseSbomGraph(sbom);
    // The server's sbom_summary and the closing summary count the same three:
    // the library nested in the bundle (through the project) is listed after it.
    expect(g.componentCount).toBe(3);
    expect(g.tree.map((n) => n.name)).toEqual(["express", "bundle"]);
  });

  it("lists a component nested in another one after it, once by bom-ref, its files kept under it", () => {
    const sbom: RawSbom = {
      metadata: { component: { "bom-ref": "root", name: "N", version: "1" } },
      components: [
        { "bom-ref": "fw", name: "fw", version: "1", type: "firmware",
          components: [
            { "bom-ref": "busybox", name: "busybox", version: "1.36", type: "library",
              components: [{ "bom-ref": "zlib", name: "zlib", version: "1.3", type: "library" }] },
            { "bom-ref": "fw#bin", name: "bin/fw", type: "file" },
            { "bom-ref": "openssl", name: "openssl", version: "3", type: "library" },
          ] },
        { "bom-ref": "openssl", name: "openssl", version: "3", type: "library" },
      ],
      dependencies: [{ ref: "root", dependsOn: ["fw", "openssl"] }],
    };
    const g = parseSbomGraph(sbom);
    // fw, busybox, zlib and openssl (written twice under one bom-ref).
    expect(g.componentCount).toBe(4);
    expect(sbom.components![0].components).toHaveLength(3);
  });

  it("reads an unhonoured mark nested in a component as any holder, its file staying under it", () => {
    const sbom: RawSbom = {
      components: [
        { "bom-ref": "h", name: "h", type: "application",
          components: [
            { "bom-ref": "T", name: "T", type: "firmware", properties: TARGET_PROPS.slice(),
              components: [
                { "bom-ref": "tf", name: "tf", type: "file" },
                { "bom-ref": "p", name: "p", version: "1", type: "library" },
              ] },
          ] },
      ],
    };
    setAsideUntrustedMarks(sbom, ["bomlens:scan-target"]);
    // The mark is dropped and T stays where it is, holding what it held.
    const held = sbom.components![0].components!;
    expect(held.map((c) => c.name)).toEqual(["T"]);
    expect(held[0].properties).toEqual([]);
    expect(held[0].components!.map((c) => c.name)).toEqual(["tf", "p"]);
    // h, T and p, as validate-sbom.sh and the server list them.
    expect(parseSbomGraph(sbom).componentCount).toBe(3);
  });

  it("lists what an unhonoured layer root holds once by bom-ref", () => {
    const mal = [{ name: "bomlens:malicious", value: "true" }];
    const sbom: RawSbom = {
      components: [
        { "bom-ref": "L", name: "L", version: "1", type: "library",
          properties: [{ name: "bomlens:layerRoot", value: "true" }],
          components: [{ "bom-ref": "p", name: "p", version: "1", type: "library", properties: mal.slice() }] },
        { "bom-ref": "p", name: "p", version: "1", type: "library", properties: mal.slice() },
      ],
    };
    setAsideUntrustedMarks(sbom, ["bomlens:layerRoot"]);
    // L and p, as validate-sbom.sh and the server list them.
    expect(sbom.components!.map((c) => c.name)).toEqual(["L", "p"]);
    expect(parseSbomGraph(sbom).componentCount).toBe(2);
  });

  it("lists a scan target's files after it and what it holds once by bom-ref", () => {
    const lib = (ref: string, version: string, components?: RawComponent[]): RawComponent =>
      ({ "bom-ref": ref, name: ref, version, type: "library", ...(components ? { components } : {}) });
    const components: RawComponent[] = [
      { "bom-ref": "T", name: "T", type: "firmware", properties: TARGET_PROPS.slice(),
        components: [{ "bom-ref": "tf", name: "tf", type: "file" }, lib("x", "T", [lib("y", "1")])] },
      lib("x", "top"),
    ];
    // tf, y and x: the target is not a row, its file follows it, the top-level
    // copy of x is listed and y inside the dropped copy too.
    expect(parseSbomGraph({ components }).componentCount).toBe(3);
    expect(scanTargetsOf(components).map((t) => t.name)).toEqual(["T"]);
    // In a merge the input roots and the targets have no row: their files take
    // their place and the first copy of p wins, r inside the second one listed.
    const layer = [{ name: "bomlens:layerRoot", value: "true" }];
    const merge: RawComponent[] = [
      { "bom-ref": "L1", name: "L1", type: "application", properties: layer,
        components: [lib("p", "L1", [lib("q", "1")]), { "bom-ref": "L1f", name: "L1f", type: "file" }] },
      { "bom-ref": "L2", name: "L2", type: "application", properties: layer,
        components: [{ "bom-ref": "T2", name: "T2", type: "firmware", properties: TARGET_PROPS.slice(),
                       components: [{ "bom-ref": "T2f", name: "T2f", type: "file" }, lib("p", "T2", [lib("r", "1")])] }] },
    ];
    // L1f, p, q, T2f and r.
    expect(parseSbomGraph({ components: merge }).componentCount).toBe(5);
  });

  it("lists what two projects hold once by bom-ref, a top-level copy first", () => {
    const sp = [{ name: "bomlens:source-project", value: "true" }];
    const lib = (ref: string, version: string, components?: RawComponent[]): RawComponent =>
      ({ "bom-ref": ref, name: ref, version, type: "library", ...(components ? { components } : {}) });
    const components: RawComponent[] = [
      { "bom-ref": "P1", name: "P1", type: "application", properties: sp,
        components: [lib("k", "P1", [lib("a", "1")]), { "bom-ref": "m1", name: "m1", type: "application", components: [lib("z", "m1")] }] },
      { "bom-ref": "P2", name: "P2", type: "application", properties: sp,
        components: [lib("k", "P2", [lib("b", "1")]), lib("z", "P2")] },
      lib("z", "top"),
    ];
    // k, a, b and z, as the server and validate-sbom.sh list them.
    expect(parseSbomGraph({ components }).componentCount).toBe(4);
  });

  it("lists a package inside a nested file, and keeps uncollected nested data under its holder", () => {
    const sbom: RawSbom = {
      metadata: { component: { "bom-ref": "root", name: "N", version: "1" } },
      components: [
        { "bom-ref": "h", name: "h", version: "1", type: "application",
          components: [
            { "bom-ref": "h#f", name: "f", type: "file",
              components: [{ "bom-ref": "lib", name: "lib", version: "1", type: "library" }] },
            { "bom-ref": "cfg", name: "cfg", type: "data" },
            { "bom-ref": "ds", name: "ds", type: "data",
              properties: [{ name: "bomlens:dataset:collectedBy", value: "hf" }] },
          ] },
      ],
      dependencies: [{ ref: "root", dependsOn: ["h"] }],
    };
    // h, lib and the collected dataset ds.
    expect(parseSbomGraph(sbom).componentCount).toBe(3);
  });

  it("finds a scanned artifact nested in a source project, as the server does", () => {
    const marker = [{ name: "bomlens:source-project", value: "true" }];
    const sbom: RawSbom = {
      metadata: { component: { "bom-ref": "root", name: "N", version: "1" } },
      components: [
        { "bom-ref": "express", name: "express", version: "4", type: "library" },
        { "bom-ref": "web", name: "web", version: "1", type: "application", properties: marker,
          components: [{ "bom-ref": "img", name: "img", version: "1", type: "container", properties: TARGET_PROPS }] },
        { "bom-ref": "app", name: "app", version: "latest", type: "application", properties: marker },
      ],
      dependencies: [
        { ref: "root", dependsOn: ["web", "app"] },
        { ref: "web", dependsOn: ["express", "img"] },
      ],
    };
    expect(scanTargetOf(sbom.components!)?.name).toBe("img");
    expect(scanTargetsOf(sbom.components!).map((c) => c.name)).toEqual(["img", "web", "app"]);
    const g = parseSbomGraph(sbom);
    expect(g.componentCount).toBe(1);
    expect(g.nodes.find((n) => n.id === "img")).toMatchObject({ root: true });
  });

  it("reads a merge of a multi-ecosystem source scan: its projects and its input root are parts", () => {
    // merge-sbom.sh keeps bomlens:source-project on the merged projects.
    const marker = [{ name: "bomlens:source-project", value: "true" }];
    const layer = [{ name: "bomlens:layerRoot", value: "true" }];
    const sbom: RawSbom = {
      metadata: { component: { "bom-ref": "bomlens-root:M@1", name: "M", version: "1" } },
      components: [
        { "bom-ref": "X", name: "X", version: "1", type: "application", properties: layer },
        { "bom-ref": "parent", name: "parent", version: "2", type: "application", properties: marker,
          components: [{ "bom-ref": "core", name: "core", version: "2", type: "application" }] },
        { "bom-ref": "app", name: "app", version: "latest", type: "application", properties: marker },
        { "bom-ref": "guava", name: "guava", version: "33", type: "library" },
        { "bom-ref": "flask", name: "Flask", version: "3", type: "library" },
      ],
      dependencies: [
        { ref: "bomlens-root:M@1", dependsOn: ["X"] },
        { ref: "X", dependsOn: ["parent", "app"] },
        { ref: "parent", dependsOn: ["core"] },
        { ref: "core", dependsOn: ["guava"] },
        { ref: "app", dependsOn: ["flask"] },
      ],
    };
    const g = parseSbomGraph(sbom);
    expect(g.componentCount).toBe(2);
    expect(counts(g)).toEqual({ direct: 2, transitive: 0 });
    expect(g.tree.map((n) => n.name)).toEqual(["guava", "Flask"]);
    expect(g.nodes.find((n) => n.id === "X")).toMatchObject({ root: true });
  });

  it("reads a merge of two source scans: each input root is a part, its direct dependencies are the product's", () => {
    const layer = [{ name: "bomlens:layerRoot", value: "true" }];
    const sbom: RawSbom = {
      metadata: { component: { "bom-ref": "bomlens-root:P@1.0", name: "P", version: "1.0", type: "application" } },
      components: [
        { "bom-ref": "root-web", name: "web", version: "1.0", type: "application", properties: layer },
        { "bom-ref": "py", name: "py", version: "2.0", type: "application", properties: layer },
        { "bom-ref": "express", name: "express", version: "4", type: "library" },
        { "bom-ref": "debug", name: "debug", version: "2", type: "library" },
        { "bom-ref": "flask", name: "flask", version: "3", type: "library" },
        { "bom-ref": "jinja2", name: "jinja2", version: "3", type: "library" },
      ],
      dependencies: [
        { ref: "bomlens-root:P@1.0", dependsOn: ["root-web", "py"] },
        { ref: "root-web", dependsOn: ["express"] },
        { ref: "express", dependsOn: ["debug"] },
        { ref: "py", dependsOn: ["flask"] },
        { ref: "flask", dependsOn: ["jinja2"] },
      ],
    };
    const g = parseSbomGraph(sbom);
    expect(g.componentCount).toBe(4);
    expect(counts(g)).toEqual({ direct: 2, transitive: 2 });
    expect(g.tree.map((n) => n.name)).toEqual(["express", "flask"]);
    // A library marked as a layer root is still a package.
    const marked = { ...sbom, components: sbom.components!.map((c) => (c.name === "debug" ? { ...c, properties: layer } : c)) };
    expect(parseSbomGraph(marked).componentCount).toBe(4);
  });

  it("reads a merge of two image scans: the input roots and the images are parts", () => {
    // merge-sbom.sh with MERGE_LAYER_ROOTS=true: product -> input root -> image -> packages.
    const layer = [{ name: "bomlens:layerRoot", value: "true" }];
    const sbom: RawSbom = {
      metadata: { component: { "bom-ref": "bomlens-root:M@1.0.0", name: "M", version: "1.0.0", type: "application" } },
      components: [
        { "bom-ref": "bomlens-root:db@2.0", name: "db", version: "2.0", type: "container", properties: layer },
        { "bom-ref": "musl", name: "musl", version: "1.2", type: "library" },
        { "bom-ref": "zlib", name: "zlib", version: "1.3", type: "library" },
        { "bom-ref": "libc6", name: "libc6", version: "2.36", type: "library" },
        { "bom-ref": "openssl", name: "openssl", version: "3.0", type: "library" },
        { "bom-ref": "alpine", name: "alpine", version: "3.20", type: "container", properties: TARGET_PROPS },
        { "bom-ref": "nginx", name: "nginx", version: "1.27", type: "container", properties: TARGET_PROPS },
        { "bom-ref": "bomlens-root:web@1.0", name: "web", version: "1.0", type: "container", properties: layer },
      ],
      dependencies: [
        { ref: "bomlens-root:M@1.0.0", dependsOn: ["bomlens-root:db@2.0", "bomlens-root:web@1.0"] },
        { ref: "bomlens-root:db@2.0", dependsOn: ["alpine"] },
        { ref: "bomlens-root:web@1.0", dependsOn: ["nginx"] },
        { ref: "zlib", dependsOn: ["musl"] },
        { ref: "openssl", dependsOn: ["libc6"] },
        { ref: "alpine", dependsOn: ["zlib"] },
        { ref: "nginx", dependsOn: ["openssl"] },
      ],
    };
    // The server's sbom_summary gives the same numbers for this document.
    const g = parseSbomGraph(sbom);
    expect(g.componentCount).toBe(4);
    expect(counts(g)).toEqual({ direct: 2, transitive: 2 });
    expect(g.tree.map((n) => n.name)).toEqual(["zlib", "openssl"]);
    expect(scanTargetsOf(sbom.components!).map((c) => c.name)).toEqual(["db", "alpine", "nginx", "web"]);
    expect(scanTargetOf(sbom.components!)).toBeUndefined();
  });

  it("sets a marked class library root aside in the engine's own source scan", () => {
    const sbom: RawSbom = {
      metadata: { component: { "bom-ref": "root", name: "prod", version: "1.0", type: "application" } },
      components: [
        { "bom-ref": "hal", name: "hal", version: "1", type: "library",
          properties: [{ name: "bomlens:source-project", value: "true" }],
          components: [{ "bom-ref": "hidden", name: "hidden", version: "1.0", type: "library" }] },
        { "bom-ref": "lodash", name: "lodash", version: "4.17.21", type: "library" },
      ],
      dependencies: [
        { ref: "root", dependsOn: ["hal", "lodash"] },
        { ref: "hal", dependsOn: ["hidden"] },
      ],
    };
    const g = parseSbomGraph(sbom);
    expect(g.componentCount).toBe(2);
    expect(g.tree.map((n) => n.name).sort()).toEqual(["hidden", "lodash"]);
  });

  it("reads the project marks of a received SBOM as components, and lists what they hold", () => {
    const mark = [{ name: "bomlens:source-project", value: "true" }];
    const received = (): RawSbom => ({
      metadata: { component: { "bom-ref": "root", name: "prod", version: "1.0", type: "application" } },
      components: [
        { "bom-ref": "hal", name: "hal", version: "1", type: "application", properties: mark.slice(),
          components: [{ "bom-ref": "hidden", name: "hidden", version: "1.0", type: "library" }] },
        { "bom-ref": "proj", name: "proj", version: "1", type: "application", properties: mark.slice(),
          components: [{ "bom-ref": "evil", name: "evil", type: "application" }] },
        { "bom-ref": "lodash", name: "lodash", version: "4.17.21", type: "library" },
      ],
      dependencies: [
        { ref: "root", dependsOn: ["hal", "proj", "lodash"] },
        { ref: "hal", dependsOn: ["hidden"] },
        { ref: "proj", dependsOn: ["evil"] },
      ],
    });
    // As the engine's own source scan: the projects are parts.
    expect(parseSbomGraph(received()).componentCount).toBe(2);
    const g = parseSbomGraph(setAsideUntrustedMarks(received()));
    expect(g.componentCount).toBe(5);
    expect(g.tree.map((n) => n.name).sort()).toEqual(["hal", "lodash", "proj"]);
    expect(counts(g)).toEqual({ direct: 3, transitive: 2 });
  });

  it("lists what a scan target holds beside it outside a merge, and counts it in a merge", () => {
    const target = (ref: string, inner: string): RawComponent => ({
      "bom-ref": ref, name: ref, type: "firmware", properties: TARGET_PROPS,
      components: [{ "bom-ref": inner, name: inner, version: "1", type: "library" }],
    });
    const lodash = { "bom-ref": "lodash", name: "lodash", version: "4.17.21", type: "library" };
    const scan: RawSbom = {
      metadata: { component: { "bom-ref": "root", name: "prod", version: "1.0", type: "application" } },
      components: [target("hal", "hidden"), lodash],
      dependencies: [
        { ref: "root", dependsOn: ["hal", "lodash"] },
        { ref: "hal", dependsOn: ["hidden"] },
      ],
    };
    expect(parseSbomGraph(scan).componentCount).toBe(2);
    expect(scanTargetOf(scan.components!)?.name).toBe("hal");
    const merge: RawSbom = {
      metadata: scan.metadata,
      components: [
        { "bom-ref": "hal", name: "hal", type: "application", properties: [{ name: "bomlens:layerRoot", value: "true" }],
          components: [{ "bom-ref": "hidden", name: "hidden", version: "1", type: "library" }] },
        lodash,
        target("tg", "inner"),
      ],
      dependencies: [
        { ref: "root", dependsOn: ["hal", "lodash"] },
        { ref: "hal", dependsOn: ["hidden", "tg"] },
        { ref: "tg", dependsOn: ["inner"] },
      ],
    };
    const g = parseSbomGraph(merge);
    expect(g.componentCount).toBe(3);
    expect(counts(g)).toEqual({ direct: 3, transitive: 0 });
  });
});

describe("findPathToRef", () => {
  it("finds a direct dependency", () => {
    const g = parseSbomGraph(BOM);
    // app -> libA, libC: libA is tree[0], libC is tree[1].
    const found = findPathToRef(g.tree, { name: "libC", version: "3.0" });
    expect(found).toEqual({ target: "1", ancestors: [] });
  });

  it("finds a nested transitive dependency and lists every ancestor's path", () => {
    const g = parseSbomGraph(BOM);
    // app -> libA -> libB: libB sits under tree[0].children[0].
    const found = findPathToRef(g.tree, { name: "libB", version: "2.0" });
    expect(found).toEqual({ target: "0.0", ancestors: ["0"] });
  });

  it("returns null when nothing matches", () => {
    const g = parseSbomGraph(BOM);
    expect(findPathToRef(g.tree, { name: "does-not-exist" })).toBeNull();
  });

  it("prefers the exact version over a same-named sibling elsewhere in the tree", () => {
    // A dependency-conflict shape: two branches pull different versions of the
    // same package (measured for real on a qs@6.15.3 / qs@6.16.0 pair). Search
    // must land on the one that was actually asked for, not just the first
    // name match a naive walk would hit.
    const bom: RawSbom = {
      metadata: { component: { "bom-ref": "app" } },
      components: [
        { "bom-ref": "a", name: "a", version: "1" },
        { "bom-ref": "b", name: "b", version: "1" },
        { "bom-ref": "qs-old", name: "qs", version: "6.15.3" },
        { "bom-ref": "qs-new", name: "qs", version: "6.16.0" },
      ],
      dependencies: [
        { ref: "app", dependsOn: ["a", "b"] },
        { ref: "a", dependsOn: ["qs-old"] }, // a pulls the vulnerable version
        { ref: "b", dependsOn: ["qs-new"] }, // b already resolved to the fix
        { ref: "qs-old", dependsOn: [] },
        { ref: "qs-new", dependsOn: [] },
      ],
    };
    const g = parseSbomGraph(bom);
    const vulnerable = findPathToRef(g.tree, { name: "qs", version: "6.15.3" });
    expect(vulnerable).toEqual({ target: "0.0", ancestors: ["0"] }); // under a
    const fixed = findPathToRef(g.tree, { name: "qs", version: "6.16.0" });
    expect(fixed).toEqual({ target: "1.0", ancestors: ["1"] }); // under b
  });

  it("falls back to a name-only match when no version is given", () => {
    const g = parseSbomGraph(BOM);
    const found = findPathToRef(g.tree, { name: "libB" });
    expect(found).toEqual({ target: "0.0", ancestors: ["0"] });
  });

  it("falls back to a name-only match when the given version matches nothing", () => {
    const g = parseSbomGraph(BOM);
    const found = findPathToRef(g.tree, { name: "libB", version: "9.9.9-nope" });
    expect(found).toEqual({ target: "0.0", ancestors: ["0"] });
  });

  it("does not recurse into a cycle placeholder (stays terminating)", () => {
    const bom: RawSbom = {
      metadata: { component: { "bom-ref": "root" } },
      components: [
        { "bom-ref": "a", name: "a", version: "1" },
        { "bom-ref": "b", name: "b", version: "1" },
      ],
      dependencies: [
        { ref: "root", dependsOn: ["a"] },
        { ref: "a", dependsOn: ["b"] },
        { ref: "b", dependsOn: ["a"] }, // cycle back to a
      ],
    };
    const g = parseSbomGraph(bom);
    // "a" is findable at its real position (tree[0]), not just the cycle echo.
    expect(findPathToRef(g.tree, { name: "a", version: "1" })).toEqual({
      target: "0",
      ancestors: [],
    });
  });
});

describe("findFirstMatch", () => {
  it("drives a substring search (the Dependencies tree's own search box)", () => {
    const g = parseSbomGraph(BOM);
    const found = findFirstMatch(g.tree, (n) => n.name.toLowerCase().includes("lib"));
    // Depth-first, so the first match is libA (tree[0]), not the deeper libB.
    expect(found).toEqual({ target: "0", ancestors: [] });
  });

  it("returns null when the predicate matches nothing", () => {
    const g = parseSbomGraph(BOM);
    expect(findFirstMatch(g.tree, (n) => n.name === "nope")).toBeNull();
  });
});

describe("loadSbomCached", () => {
  it("fetches once per result, again for a new one and after a failure", async () => {
    const fetchMock = vi.fn(async () => ({ ok: true, json: async () => ({ components: [] }) }));
    vi.stubGlobal("fetch", fetchMock);
    const owner: object[] = [];
    await Promise.all([loadSbomCached("s", "a_bom.json", owner), loadSbomCached("s", "a_bom.json", owner)]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await loadSbomCached("s", "a_bom.json", []);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    fetchMock.mockResolvedValueOnce({ ok: false, status: 500 } as never);
    const other: object[] = [];
    await expect(loadSbomCached("s", "a_bom.json", other)).rejects.toThrow("500");
    await loadSbomCached("s", "a_bom.json", other);
    expect(fetchMock).toHaveBeenCalledTimes(4);
    vi.unstubAllGlobals();
  });
});

describe("loadSbom", () => {
  const doc = () => ({
    components: [
      { "bom-ref": "hal", name: "hal", type: "application",
        properties: [{ name: "bomlens:source-project", value: "true" }],
        components: [{ "bom-ref": "hidden", name: "hidden", type: "library" }] },
    ],
  });
  const served = (marks: string | null) =>
    vi.fn(async () => ({
      ok: true,
      headers: { get: (h: string) => (h === "X-BomLens-Source-Marks" ? marks : null) },
      json: async () => doc(),
    }));

  it("keeps the project marks only when the server says the run was its own source scan", async () => {
    vi.stubGlobal("fetch", served("trusted"));
    const kept = await loadSbom("s", "a_bom.json");
    expect(kept.components?.map((c) => c.name)).toEqual(["hal"]);
    expect(kept.components?.[0].properties).toHaveLength(1);
    for (const marks of ["untrusted", null]) {
      vi.stubGlobal("fetch", served(marks));
      const read = await loadSbom("s", "a_bom.json");
      // The mark is dropped; hal holds hidden as any component holds others.
      expect(read.components?.map((c) => c.name)).toEqual(["hal"]);
      expect(read.components?.[0].components?.map((c) => c.name)).toEqual(["hidden"]);
      expect(read.components?.[0].properties).toEqual([]);
      expect(parseSbomGraph(read).componentCount).toBe(2);
    }
    vi.unstubAllGlobals();
  });

  it("keeps the input-root marks only when the server says the run was a merge", async () => {
    const lr = () => ({
      components: [
        { "bom-ref": "evilapp", name: "evilapp", type: "application",
          properties: [{ name: "bomlens:layerRoot", value: "true" }],
          components: [{ "bom-ref": "hidden3", name: "hidden3", type: "library" }] },
        { "bom-ref": "lodash", name: "lodash", type: "library" },
      ],
    });
    const serve = (layer: string | null) =>
      vi.fn(async () => ({
        ok: true,
        headers: { get: (h: string) => (h === "X-BomLens-Layer-Marks" ? layer : "trusted") },
        json: async () => lr(),
      }));
    vi.stubGlobal("fetch", serve("trusted"));
    const merged = await loadSbom("s", "a_bom.json");
    expect(merged.components?.map((c) => c.name)).toEqual(["evilapp", "lodash"]);
    for (const layer of ["untrusted", null]) {
      vi.stubGlobal("fetch", serve(layer));
      const read = await loadSbom("s", "a_bom.json");
      expect(read.components?.map((c) => c.name)).toEqual(["evilapp", "lodash"]);
      expect(read.components?.[0].properties).toEqual([]);
      expect(parseSbomGraph(read).componentCount).toBe(3);
    }
    vi.unstubAllGlobals();
  });

  it("keeps the scan-target marks only when the server says the run wrote them", async () => {
    const st = () => ({
      metadata: { component: { "bom-ref": "root", name: "prod", type: "application" } },
      components: [
        { "bom-ref": "evilapp", name: "evilapp", type: "firmware",
          properties: [{ name: "bomlens:scan-target", value: "true" }],
          components: [{ "bom-ref": "hidden3", name: "hidden3", type: "library" }] },
        { "bom-ref": "lodash", name: "lodash", type: "library" },
      ],
    });
    const serve = (target: string | null) =>
      vi.fn(async () => ({
        ok: true,
        headers: { get: (h: string) => (h === "X-BomLens-Target-Marks" ? target : "trusted") },
        json: async () => st(),
      }));
    vi.stubGlobal("fetch", serve("trusted"));
    const scanned = await loadSbom("s", "a_bom.json");
    expect(scanned.components?.[0].properties).toHaveLength(1);
    for (const target of ["untrusted", null]) {
      vi.stubGlobal("fetch", serve(target));
      const read = await loadSbom("s", "a_bom.json");
      expect(read.components?.map((c) => c.name)).toEqual(["evilapp", "lodash"]);
      expect(read.components?.[0].properties).toEqual([]);
      expect(parseSbomGraph(read).componentCount).toBe(3);
    }
    vi.unstubAllGlobals();
  });

  it("reads the one artifact of a received image SBOM for structure only when the server says structure", async () => {
    const img = () => ({
      metadata: { component: { "bom-ref": "root", name: "shop", type: "container" } },
      components: [
        { "bom-ref": "img", name: "alpine", type: "container",
          properties: [{ name: "bomlens:scan-target", value: "true" }] },
        { "bom-ref": "a", name: "a", type: "library" },
        { "bom-ref": "b", name: "b", type: "library" },
        { "bom-ref": "c", name: "c", type: "library" },
      ],
      dependencies: [
        { ref: "root", dependsOn: ["img"] },
        { ref: "img", dependsOn: ["a", "c"] },
        { ref: "a", dependsOn: ["b"] },
      ],
    });
    const serve = (target: string | null, doc: () => RawSbom) =>
      vi.fn(async () => ({
        ok: true,
        headers: { get: (h: string) => (h === "X-BomLens-Target-Marks" ? target : "trusted") },
        json: async () => doc(),
      }));
    vi.stubGlobal("fetch", serve("structure", img));
    const read = await loadSbom("s", "a_bom.json");
    const g = parseSbomGraph(read);
    expect(read.components?.map((c) => c.name)).toEqual(["alpine", "a", "b", "c"]);
    expect(g.componentCount).toBe(3);
    expect(g.tree.map((n) => n.name)).toEqual(["a", "c"]);
    expect(counts(g)).toEqual({ direct: 2, transitive: 1 });
    // Not read so without the server saying so, nor with two artifacts.
    vi.stubGlobal("fetch", serve("untrusted", img));
    expect(parseSbomGraph(await loadSbom("s", "a_bom.json")).componentCount).toBe(4);
    const two = () => {
      const d = img();
      d.components.push({ "bom-ref": "img2", name: "debian", type: "container",
                          properties: [{ name: "bomlens:scan-target", value: "true" }] });
      d.dependencies[0].dependsOn.push("img2");
      return d;
    };
    vi.stubGlobal("fetch", serve("structure", two));
    expect(parseSbomGraph(await loadSbom("s", "a_bom.json")).componentCount).toBe(5);
    // Nor when another component carries the same bom-ref.
    const dup = () => {
      const d = img();
      for (const n of ["d1", "d2"]) d.components.push({ "bom-ref": "img", name: n, type: "library" });
      return d;
    };
    vi.stubGlobal("fetch", serve("structure", dup));
    expect(parseSbomGraph(await loadSbom("s", "a_bom.json")).componentCount).toBe(6);
    // An entry that is not an object is skipped; an empty root bom-ref names no root.
    const scalar = img() as unknown as { components: unknown[] };
    scalar.components.unshift("x");
    expect(structureTargetRef(scalar as unknown as RawSbom)).toBe("img");
    const empty = img();
    empty.metadata.component["bom-ref"] = "";
    empty.dependencies[0].ref = "";
    expect(structureTargetRef(empty)).toBeUndefined();
    vi.unstubAllGlobals();
  });
});
