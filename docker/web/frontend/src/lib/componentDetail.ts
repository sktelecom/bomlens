// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * What the raw CycloneDX SBOM says about one component that the table rows do
 * not carry: supplier, hashes, CPE, and where it sits in the dependency graph.
 * Read from `_bom.json` when a row is first opened. Everything here is the
 * SBOM's own data; what it does not record stays empty.
 */
import type { ComponentItem } from "./api";
import { parseSbomGraph, refOf, scanTargetsOf, type GraphNode, type RawComponent, type RawSbom } from "./sbomGraph";

export interface ComponentFacts {
  supplier?: { name: string; url?: string };
  hashes: { alg: string; content: string }[];
  cpe?: string;
  /** Further CPE names the scan recorded (bomlens:cpeAlternates). */
  cpeAlternates: string[];
}

export interface DependencyPlace {
  /** True when this is the SBOM's own component (metadata.component), which an
   *  AI or dataset SBOM lists as a row: it has no dependents and no path. */
  root: boolean;
  /** The components that depend on this one (the project and the scanned
   *  artifacts left out, as in the server's dependents count). */
  dependents: GraphNode[];
  /** True when the project depends on it directly. */
  direct: boolean;
  /** One shortest chain from a direct dependency down to this component, both
   *  ends included; null when the graph does not connect it to the project. */
  path: GraphNode[] | null;
}

export interface SbomIndex {
  /** null when the SBOM records no component with that identity. */
  facts: (item: ComponentItem) => ComponentFacts | null;
  /** null when the SBOM has no dependency graph. */
  place: (item: ComponentItem) => DependencyPlace | null;
  hasDependencies: boolean;
  /** The scanned project's name and version, "" when the SBOM names none. */
  rootLabel: string;
}

const text = (v: unknown): string => (typeof v === "string" ? v.trim() : "");

function factsOf(c: RawComponent): ComponentFacts {
  const supplier = (c.supplier && typeof c.supplier === "object" ? c.supplier : {}) as {
    name?: unknown;
    url?: unknown;
  };
  const name = text(supplier.name);
  const url = Array.isArray(supplier.url) ? text(supplier.url[0]) : text(supplier.url);
  const hashes = (Array.isArray(c.hashes) ? c.hashes : []).flatMap((h) => {
    const content = text((h as { content?: unknown } | null)?.content);
    return content ? [{ alg: text((h as { alg?: unknown }).alg), content }] : [];
  });
  const cpe = text(c.cpe);
  const alternates = new Set<string>();
  for (const p of Array.isArray(c.properties) ? c.properties : []) {
    if (p?.name !== "bomlens:cpeAlternates" || typeof p.value !== "string") continue;
    try {
      const list: unknown = JSON.parse(p.value);
      if (Array.isArray(list)) for (const v of list) if (text(v) && text(v) !== cpe) alternates.add(text(v));
    } catch {
      // Not the JSON list the scanner writes: leave it out.
    }
  }
  return {
    ...(name ? { supplier: { name, ...(url ? { url } : {}) } } : {}),
    hashes,
    ...(cpe ? { cpe } : {}),
    cpeAlternates: [...alternates],
  };
}

const nameKey = (group: string, name: string, version: string) => `${group}\u0000${name}\u0000${version}`;

export function indexSbom(sbom: RawSbom): SbomIndex {
  const byRef = new Map<string, RawComponent>();
  const byPurl = new Map<string, RawComponent>();
  const byName = new Map<string, RawComponent>();
  const root = sbom.metadata?.component;
  // An AI SBOM's root model is listed as a row too, and so is a component
  // nested in another one (the server lists it after the one it is nested in,
  // unless its bom-ref is listed already): the top level is indexed first, then
  // every nested depth, the first one written under a key winning.
  const top: RawComponent[] = Array.isArray(sbom.components) ? sbom.components : [];
  const all: RawComponent[] = [...top];
  const stack: unknown[] = [];
  for (let i = top.length - 1; i >= 0; i--) stack.push(top[i]);
  while (stack.length) {
    const c = stack.pop() as RawComponent;
    if (!c || typeof c !== "object" || !Array.isArray(c.components)) continue;
    for (const k of c.components) if (k && typeof k === "object") all.push(k);
    for (let k = c.components.length - 1; k >= 0; k--) stack.push(c.components[k]);
  }
  // A root the server lists as a row (a model, or a dataset a collector
  // marked) comes first, as the server lists it: its row is its own, not a
  // top-level copy's under the same bom-ref.
  const rootRow =
    !!root && typeof root === "object" &&
    (root.type === "machine-learning-model" ||
      (root.type === "data" &&
        Array.isArray(root.properties) &&
        root.properties.some((p) => p && p.name === "bomlens:dataset:collectedBy")));
  const order = root ? (rootRow ? [root, ...all] : [...all, root]) : all;
  for (const c of order) {
    if (!c || typeof c !== "object") continue;
    if (c["bom-ref"] && !byRef.has(c["bom-ref"])) byRef.set(c["bom-ref"], c);
    if (c.purl && !byPurl.has(c.purl)) byPurl.set(c.purl, c);
    const key = nameKey(c.group || "", c.name || "", c.version || "");
    if (!byName.has(key)) byName.set(key, c);
  }
  const find = (item: ComponentItem): RawComponent | undefined =>
    (item.ref ? byRef.get(item.ref) : undefined) ??
    (item.purl ? byPurl.get(item.purl) : undefined) ??
    byName.get(nameKey(item.group, item.name, item.version));

  const graph = parseSbomGraph(sbom, undefined, false);
  const nodes = new Map(graph.nodes.map((n) => [n.id, n]));
  const parents = new Map<string, string[]>();
  const children = new Map<string, string[]>();
  for (const { source, target } of graph.edges) {
    if (source === target) continue;
    (parents.get(target) ?? parents.set(target, []).get(target)!).push(source);
    (children.get(source) ?? children.set(source, []).get(source)!).push(target);
  }

  // The project and every scanned artifact are what was scanned, not components
  // that depend on something (server.py's _dependent_counts applies the same
  // rule; a merge of scans carries one artifact per input).
  const scanned = new Set<string>();
  const rootRefs = [root?.["bom-ref"], root?.purl];
  for (const c of [root, ...scanTargetsOf(Array.isArray(sbom.components) ? sbom.components : [])]) {
    for (const ref of [c?.["bom-ref"], c?.purl]) if (ref) scanned.add(ref);
  }

  // Breadth first from the direct dependencies: each node is visited once, so a
  // cycle ends, and the chain it was first reached by is a shortest one.
  const cameFrom = new Map<string, string | null>();
  const queue = graph.nodes.filter((n) => n.direct && !n.root).map((n) => n.id);
  for (const id of queue) cameFrom.set(id, null);
  for (let i = 0; i < queue.length; i += 1) {
    for (const next of children.get(queue[i]) ?? []) {
      if (cameFrom.has(next) || nodes.get(next)?.root) continue;
      cameFrom.set(next, queue[i]);
      queue.push(next);
    }
  }

  return {
    hasDependencies: graph.hasDependencies,
    rootLabel: [root?.name, root?.version].filter(Boolean).join(" "),
    facts: (item) => {
      const c = find(item);
      return c ? factsOf(c) : null;
    },
    place: (item) => {
      const c = find(item);
      if (!graph.hasDependencies || !c) return null;
      if (c === root || rootRefs.some((r) => r && (r === c["bom-ref"] || r === c.purl))) {
        return { root: true, dependents: [], direct: false, path: null };
      }
      // The graph may address it by bom-ref or by purl.
      const ids = [...new Set([refOf(c), c.purl].filter((v): v is string => Boolean(v)))];
      const dependents = [...new Set(ids.flatMap((id) => parents.get(id) ?? []))]
        .map((id) => nodes.get(id))
        .filter((n): n is GraphNode => Boolean(n) && !n!.root && !scanned.has(n!.id));
      const reached = ids.find((id) => cameFrom.has(id));
      let path: GraphNode[] | null = null;
      if (reached !== undefined) {
        path = [];
        for (let at: string | null = reached; at !== null; at = cameFrom.get(at) ?? null) {
          const node = nodes.get(at);
          if (node) path.unshift(node);
        }
      }
      return { root: false, dependents, direct: ids.some((id) => nodes.get(id)?.direct), path };
    },
  };
}
