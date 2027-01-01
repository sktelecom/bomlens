// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * Parse a raw CycloneDX SBOM into the shapes the dependency views need:
 * a flat node/edge graph (for the Cytoscape canvas) and a collapsible
 * hierarchy tree (direct → transitive). Everything runs client-side on the
 * raw `_bom.json` fetched through `fileUrl()`; the backend is untouched.
 *
 * CycloneDX `dependencies[]` uses `ref` / `dependsOn` strings that match each
 * component's `bom-ref` (cdxgen sets `bom-ref` = purl, so we index by both).
 * When the SBOM carries no dependency graph (syft output, or a language whose
 * cdxgen image doesn't emit one) we fall back to a flat component list.
 */
import { fileUrl, type Severity } from "./api";
import { IS_STATIC_DEMO } from "./demo";

/** Resolve a node's worst vulnerability severity by name/version, if any. */
export type VulnLookup = (name: string, version: string) => Severity | undefined;

export interface RawComponent {
  "bom-ref"?: string;
  name?: string;
  version?: string;
  group?: string;
  purl?: string;
  type?: string;
  licenses?: unknown;
  cpe?: unknown;
  hashes?: unknown;
  supplier?: unknown;
  properties?: { name?: string; value?: string }[];
  components?: RawComponent[];
}

export interface RawSbom {
  bomFormat?: string;
  metadata?: { component?: RawComponent & { "bom-ref"?: string } };
  components?: RawComponent[];
  dependencies?: { ref?: string; dependsOn?: string[] }[];
}

export interface GraphNode {
  id: string;
  label: string;
  name: string;
  version: string;
  type: string;
  licenses: string[];
  /** true when this node is a direct dependency of the root component. */
  direct: boolean;
  /** The document's own component: neither direct nor transitive, it is the
   *  thing that was scanned. Drawn as neither would say it is a dependency of
   *  itself, and the legend has no colour that means that. The scanned image,
   *  binary or firmware under a product root (bomlens:scan-target) is one too,
   *  and so are the projects of a source tree and their modules
   *  (`isSourceProject`). */
  root?: boolean;
  /** worst severity of this package's known vulnerabilities, if any. */
  vuln?: Severity;
}

export interface GraphEdge {
  source: string;
  target: string;
}

export interface TreeNode {
  id: string;
  name: string;
  version: string;
  type: string;
  licenses: string[];
  depth: number;
  children: TreeNode[];
  /** worst severity of this package's known vulnerabilities, if any. */
  vuln?: Severity;
  /** set when expanding this node would revisit an ancestor (cycle guard). */
  cycle?: boolean;
}

export interface SbomGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  tree: TreeNode[];
  /** false when the SBOM had no usable `dependencies[]` (flat fallback). */
  hasDependencies: boolean;
  componentCount: number;
}

/** Normalize CycloneDX `licenses[]` (id | name | expression) to SPDX-ish strings. */
function readLicenses(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== "object") continue;
    const e = entry as Record<string, unknown>;
    if (typeof e.expression === "string") {
      out.push(e.expression);
      continue;
    }
    const lic = e.license as Record<string, unknown> | undefined;
    if (lic) {
      const id = (lic.id ?? lic.name) as string | undefined;
      if (typeof id === "string" && id) out.push(id);
    }
  }
  return out;
}

const SCAN_TARGET_TYPES = new Set(["container", "firmware", "file", "device", "platform"]);

function isScanTarget(c: RawComponent): boolean {
  return (
    !!c &&
    typeof c.type === "string" &&
    SCAN_TARGET_TYPES.has(c.type) &&
    Array.isArray(c.properties) &&
    c.properties.some((p) => p && p.name === "bomlens:scan-target" && p.value === "true")
  );
}

/** Whether a component is a project of a multi-ecosystem source tree
 *  (bomlens:source-project, stamp-metadata.sh): a part of the product that sits
 *  between the product root and the packages, not a package. Same rule as the
 *  server's `_is_source_project`. Read only in a document the engine's own
 *  source scan wrote: `loadSbom` drops the marks of any other first. */
export function isSourceProject(c: RawComponent): boolean {
  return (
    !!c &&
    Array.isArray(c.properties) &&
    c.properties.some((p) => !!p && p.name === "bomlens:source-project" && p.value === "true")
  );
}

const LAYER_ROOT_TYPES = new Set(["application", "container", "firmware", "device", "platform"]);

/** The root a merge kept for one of its inputs (bomlens:layerRoot,
 *  merge-layers.py): the scanned application, image, firmware or device. Only
 *  those types, so a library or a model cannot be taken out of the counts by
 *  marking it. Same rule as the server's `_is_layer_root`. */
function isLayerRoot(c: RawComponent): boolean {
  return (
    !!c &&
    typeof c.type === "string" &&
    LAYER_ROOT_TYPES.has(c.type) &&
    Array.isArray(c.properties) &&
    c.properties.some((p) => !!p && p.name === "bomlens:layerRoot" && p.value === "true")
  );
}

/** Whether a component list holds a layer root at any depth: the document is
 *  a merge into a product (the server's `_has_layers`). */
function hasLayers(components: unknown): boolean {
  const stack: unknown[] = Array.isArray(components) ? components.slice() : [];
  while (stack.length) {
    const c = stack.pop() as RawComponent;
    if (!c || typeof c !== "object") continue;
    if (isLayerRoot(c)) return true;
    if (Array.isArray(c.components)) for (const n of c.components) stack.push(n);
  }
  return false;
}

/** A source project, or inside one an application nested in it: what holds
 *  modules. */
function isModuleParent(c: RawComponent, inPart: boolean): boolean {
  return isSourceProject(c) || (inPart && !!c && typeof c === "object" && c.type === "application");
}

/** A source project, or inside one a module of it (an application nested in
 *  it, as a Maven or Gradle build writes them); in a merge (`layers`), a layer
 *  root or a scan target too. Same rule as the server's `_is_part` and
 *  docker/lib/validate-sbom.sh. */
function isPart(c: RawComponent, inPart: boolean, layers: boolean): boolean {
  return isModuleParent(c, inPart) || (layers && (isLayerRoot(c) || isScanTarget(c)));
}

/** Every part of the product, at any depth (the server's `_parts`). Whether
 *  the merge parts count is read from the list when not given. */
function partsOf(
  components: unknown,
  inPart = false,
  out: RawComponent[] = [],
  layers: boolean = hasLayers(components),
): RawComponent[] {
  if (!Array.isArray(components)) return out;
  for (const c of components as RawComponent[]) {
    if (!c || typeof c !== "object") continue;
    if (isPart(c, inPart, layers)) {
      out.push(c);
      partsOf(c.components, isModuleParent(c, inPart), out, layers);
    } else {
      partsOf(c.components, false, out, layers);
    }
  }
  return out;
}

/** A component nested in another one that is listed on its own (the server's
 *  `_is_nested_listed`, sp_is_nested_listed in docker/lib/source-project.jq):
 *  an object that is not of type "file", nor of type "data" without a dataset
 *  collector's mark. Those are the files a component is delivered as and data
 *  of the component, read as part of it. */
function isNestedListed(c: unknown): boolean {
  if (!c || typeof c !== "object") return false;
  const k = c as RawComponent;
  if (k.type === "file") return false;
  if (k.type !== "data") return true;
  return (
    Array.isArray(k.properties) &&
    k.properties.some((p) => !!p && typeof p === "object" && p.name === "bomlens:dataset:collectedBy")
  );
}

/** The components nested in c that are listed on their own, in document
 *  order: its direct ones, and the ones nested in its files at any depth (the
 *  server's `_listed_below`). */
function listedBelow(c: RawComponent): RawComponent[] {
  const out: RawComponent[] = [];
  const stack: unknown[] = Array.isArray(c.components) ? c.components.slice().reverse() : [];
  while (stack.length) {
    const k = stack.pop() as RawComponent;
    if (isNestedListed(k)) out.push(k);
    else if (k && typeof k === "object" && Array.isArray(k.components))
      for (let i = k.components.length - 1; i >= 0; i--) stack.push(k.components[i]);
  }
  return out;
}

/** A file without the components listed on their own below it, at any depth
 *  (the server's `_file_keep`): a copy when it holds one, else the file. */
function fileKeep(f: RawComponent): RawComponent {
  if (!f || typeof f !== "object" || !listedBelow(f).length) return f;
  const { components: kids, ...rest } = f;
  const kept = (kids as RawComponent[]).filter((k) => !isNestedListed(k)).map(fileKeep);
  return kept.length ? { ...rest, components: kept } : rest;
}

/** The component list as the package counts read it: a part of the product is
 *  replaced by what is nested in it, at any depth (the server's
 *  `_source_packages`, `sp_product_flat` in docker/lib/source-project.jq).
 *  Outside a merge, a scan target keeps its place and what is nested in it
 *  follows it. A component nested in any other component follows it too, at
 *  any depth, and is left out when its bom-ref is already listed; the
 *  component keeps its place, as a copy that holds only its nested files, and
 *  a component nested in one of those files is listed too. A list without any
 *  of these keeps its components. */
function sourcePackagesOf(components: unknown, layers: boolean = hasLayers(components)): RawComponent[] {
  const out: RawComponent[] = [];
  const nested: boolean[] = [];
  collectPackages(components, false, out, nested, false, layers);
  if (!nested.some(Boolean)) return out;
  const seen = new Set<string>();
  out.forEach((c, i) => {
    if (!nested[i] && c && typeof c["bom-ref"] === "string") seen.add(c["bom-ref"]);
  });
  return out.filter((c, i) => {
    const ref = nested[i] && c ? c["bom-ref"] : undefined;
    if (typeof ref !== "string") return true;
    if (seen.has(ref)) return false;
    seen.add(ref);
    return true;
  });
}

function collectPackages(
  components: unknown,
  inPart: boolean,
  out: RawComponent[],
  nested: boolean[],
  under: boolean,
  layers: boolean,
): void {
  if (!Array.isArray(components)) return;
  for (const c of components as RawComponent[]) {
    // An entry that is not an object is not a component (the server's _dicts).
    if (!c || typeof c !== "object") continue;
    if (isPart(c, inPart, layers)) {
      collectPackages(c.components, isModuleParent(c, inPart), out, nested, under, layers);
    } else if (c && typeof c === "object" && isScanTarget(c) && Array.isArray(c.components)) {
      // Outside a merge the scanned artifact keeps its place, and what is nested
      // in it is listed after it (sp_hoist).
      const { components: kids, ...own } = c;
      out.push(own as RawComponent);
      nested.push(under);
      collectPackages(kids, false, out, nested, under, layers);
    } else if (c && typeof c === "object" && Array.isArray(c.components) && listedBelow(c).length) {
      const { components: kids, ...rest } = c;
      const files = (kids as RawComponent[]).filter((k) => !isNestedListed(k)).map(fileKeep);
      out.push(files.length ? { ...rest, components: files } : rest);
      nested.push(under);
      collectPackages(listedBelow(c), false, out, nested, true, layers);
    } else if (c && typeof c === "object" && needsRewrite(c.components, layers)) {
      out.push({ ...c, components: sourcePackagesOf(c.components, layers) });
      nested.push(under);
    } else {
      out.push(c);
      nested.push(under);
    }
  }
}

/** Whether `sourcePackagesOf` changes a component list: it holds a part, or a
 *  scan target with components nested in it, at any depth (the server's
 *  `_needs_rewrite`). */
function needsRewrite(components: unknown, layers: boolean): boolean {
  const stack: unknown[] = Array.isArray(components) ? components.slice() : [];
  while (stack.length) {
    const c = stack.pop() as RawComponent;
    if (!c || typeof c !== "object") continue;
    if (isPart(c, false, layers) || (isScanTarget(c) && Array.isArray(c.components))) return true;
    if (Array.isArray(c.components)) for (const n of c.components) stack.push(n);
  }
  return false;
}

/** The components that are what was scanned rather than packages: the scanned
 *  images, binaries or firmware of an IMAGE, BINARY or FIRMWARE scan (an
 *  artifact type marked bomlens:scan-target=true, which stamp-metadata.sh
 *  --keep-target moves under the product root; a merge of several scans carries
 *  one per input), and the projects of a source tree with their modules, at any
 *  depth. The server's `_dependent_counts` skips the same ones. */
export function scanTargetsOf(components: RawComponent[]): RawComponent[] {
  return sourcePackagesOf(components).filter(isScanTarget).concat(partsOf(components));
}

/** The scan target when there is exactly one (a scan), else undefined (none, or
 *  a merge with several). Only scanned artifacts count, not projects. Same rule
 *  as the server's `_scan_target`. */
export function scanTargetOf(components: RawComponent[]): RawComponent | undefined {
  // Read after the projects of a source tree are set aside, as the server and
  // validate-sbom.sh read it: an artifact nested in one is found too.
  // In a merge the targets are parts themselves, found at any depth.
  const targets = hasLayers(components)
    ? partsOf(components, false, [], true).filter(isScanTarget)
    : sourcePackagesOf(components).filter(isScanTarget);
  return targets.length === 1 ? targets[0] : undefined;
}

/** A component's stable key, matching how `dependencies[].ref` addresses it. */
export function refOf(c: RawComponent): string {
  return c["bom-ref"] || c.purl || `${c.group ? c.group + "/" : ""}${c.name}@${c.version}`;
}

function labelOf(name: string, version: string): string {
  return version ? `${name}@${version}` : name || "(unknown)";
}

/** The response header the server sets on an SBOM it serves: "trusted" when the
 *  run's recorded mode is a source scan, so the bomlens:source-project marks in
 *  it are the engine's own (the server's `_source_marks_trusted`). */
export const SOURCE_MARKS_HEADER = "X-BomLens-Source-Marks";
/** The same for the input roots of a merge (bomlens:layerRoot): "trusted" only
 *  when the run is recorded as a merge. */
export const LAYER_MARKS_HEADER = "X-BomLens-Layer-Marks";
/** The same for the scanned artifact under the product root
 *  (bomlens:scan-target): "trusted" only when the run is recorded as an image,
 *  binary or firmware scan, or a merge. */
export const TARGET_MARKS_HEADER = "X-BomLens-Target-Marks";
/** Put in memory only on the one scanned artifact of a received SBOM in an
 *  image or firmware scan's shape, when the server says "structure": read by
 *  the component count and the dependency scope, never by the lists (the
 *  server's STRUCTURE_TARGET_PROP). A document's own one is always dropped. */
export const STRUCTURE_TARGET_PROP = "bomlens:scan-target-structure";

/** The bom-ref of the one component a document shows in the shape an image,
 *  binary or firmware scan writes: of an artifact type, at the top of
 *  components[], marked bomlens:scan-target and named in the root's own
 *  dependsOn, with a bom-ref no other component carries; undefined when none or
 *  several qualify (the server's `_structure_target_ref`). */
export function structureTargetRef(sbom: RawSbom): string | undefined {
  const meta = sbom.metadata && typeof sbom.metadata === "object" ? sbom.metadata.component : undefined;
  const root = meta && typeof meta === "object" ? meta["bom-ref"] : undefined;
  if (typeof root !== "string" || !root) return undefined;
  const down = new Set<string>();
  for (const d of Array.isArray(sbom.dependencies) ? sbom.dependencies : []) {
    if (d && d.ref === root && Array.isArray(d.dependsOn)) for (const r of d.dependsOn) if (typeof r === "string") down.add(r);
  }
  const refs = new Set<string>();
  for (const c of Array.isArray(sbom.components) ? sbom.components : []) {
    const ref = c && c["bom-ref"];
    if (typeof ref === "string" && down.has(ref) && isScanTarget(c)) refs.add(ref);
  }
  if (refs.size !== 1) return undefined;
  const ref = Array.from(refs)[0];
  // The bom-ref names one component only, at any depth.
  let seen = 0;
  const stack: unknown[] = Array.isArray(sbom.components) ? sbom.components.slice() : [];
  while (stack.length) {
    const c = stack.pop() as RawComponent;
    if (!c || typeof c !== "object") continue;
    if (c["bom-ref"] === ref && ++seen > 1) return undefined;
    if (Array.isArray(c.components)) for (const k of c.components) stack.push(k);
  }
  return ref;
}

function isStructureTarget(c: RawComponent): boolean {
  return (
    !!c &&
    Array.isArray(c.properties) &&
    c.properties.some((p) => p && p.name === STRUCTURE_TARGET_PROP && p.value === "true")
  );
}

/** In a parsed SBOM, a component carrying a mark the run did not write
 *  (`names`: bomlens:source-project outside a source scan, bomlens:layerRoot
 *  outside a merge, bomlens:scan-target outside an image, binary or firmware
 *  scan or a merge) is not a part: the mark is dropped and what is nested in it
 *  is listed after it (the server's `_set_aside_untrusted_marks`, sp_hoist in
 *  docker/lib/source-project.jq), so it is counted and listed as any component
 *  and hides nothing. Changes the parsed copy only. */
export function setAsideUntrustedMarks(
  sbom: RawSbom,
  names: readonly string[] = ["bomlens:source-project"],
): RawSbom {
  if (!names.length) return sbom;
  const isMark = (p: unknown) =>
    !!p && typeof p === "object" && names.includes((p as { name?: unknown }).name as string);
  const marked = (c: RawComponent) =>
    Array.isArray(c.properties) &&
    c.properties.some((p) => isMark(p) && (p as { value?: unknown }).value === "true");
  const unmark = (c: RawComponent) => {
    if (Array.isArray(c.properties)) c.properties = c.properties.filter((p) => !isMark(p));
  };
  if (!Array.isArray(sbom.components)) return sbom;
  // Each list is rebuilt once, without recursion, so a deep document is safe.
  const stack: { items: unknown[]; owner: { components?: RawComponent[] } }[] = [
    { items: sbom.components, owner: sbom },
  ];
  // What is lifted to the top of components[] is listed once by bom-ref, as
  // what `sourcePackagesOf` lifts from any other holder (the server's
  // `_set_aside_untrusted_marks`): a lifted component whose bom-ref the top
  // level or an earlier lifted one carries is left out, and what it holds is
  // still read.
  const topSeen = new Set<string>();
  for (const c of sbom.components)
    if (c && typeof c === "object" && typeof c["bom-ref"] === "string") topSeen.add(c["bom-ref"]);
  const liftedSet = new Set<unknown>();
  while (stack.length) {
    const { items, owner } = stack.pop()!;
    const out: RawComponent[] = [];
    // A reversed array popped from its end reads the list in order.
    const pending: unknown[] = items.slice().reverse();
    while (pending.length) {
      const c = pending.pop() as RawComponent;
      if (!c || typeof c !== "object") {
        out.push(c);
        continue;
      }
      if (owner === sbom && liftedSet.has(c) && typeof c["bom-ref"] === "string") {
        if (topSeen.has(c["bom-ref"])) {
          const below = listedBelow(c);
          for (let k = below.length - 1; k >= 0; k--) {
            liftedSet.add(below[k]);
            pending.push(below[k]);
          }
          continue;
        }
        topSeen.add(c["bom-ref"]);
      }
      const nested = c.components;
      if (marked(c) && Array.isArray(nested)) {
        // Read as any component holding others: its files and uncollected
        // data stay under it, the rest is listed after it (sp_hoist).
        unmark(c);
        const lifted = listedBelow(c);
        const own = nested.filter((k) => !isNestedListed(k)).map(fileKeep);
        if (own.length) c.components = own;
        else delete c.components;
        out.push(c);
        for (let k = lifted.length - 1; k >= 0; k--) {
          liftedSet.add(lifted[k]);
          pending.push(lifted[k]);
        }
        continue;
      }
      unmark(c);
      out.push(c);
      if (Array.isArray(nested)) stack.push({ items: nested, owner: c });
    }
    owner.components = out;
  }
  return sbom;
}

/** Fetch and parse the raw SBOM artifact (scoped to the scan's run folder).
 *  Throws on network/JSON failure. Its source-project marks are kept only when
 *  the server says the run was the engine's own source scan, its input-root
 *  marks only when it says the run was a merge, and its scan-target marks only
 *  when it says the run wrote them; the static demo serves the scans
 *  it captured as they are. */
export async function loadSbom(
  id: string | null | undefined,
  name: string,
): Promise<RawSbom> {
  const res = await fetch(fileUrl(id, name));
  if (!res.ok) throw new Error(`SBOM fetch failed (${res.status})`);
  const sbom = (await res.json()) as RawSbom;
  if (IS_STATIC_DEMO || !sbom || typeof sbom !== "object") return sbom;
  const said = (h: string) => res.headers?.get?.(h) === "trusted";
  const names: string[] = [STRUCTURE_TARGET_PROP];
  if (!said(SOURCE_MARKS_HEADER)) names.push("bomlens:source-project");
  if (!said(LAYER_MARKS_HEADER)) names.push("bomlens:layerRoot");
  if (!said(TARGET_MARKS_HEADER)) names.push("bomlens:scan-target");
  // "structure": the one artifact in an image or firmware scan's shape is read
  // for the count and the dependency scope, and listed as any component.
  const structureRef =
    res.headers?.get?.(TARGET_MARKS_HEADER) === "structure" ? structureTargetRef(sbom) : undefined;
  setAsideUntrustedMarks(sbom, names);
  if (structureRef && Array.isArray(sbom.components)) {
    const c = sbom.components.find((x) => x && x["bom-ref"] === structureRef);
    if (c) c.properties = [...(Array.isArray(c.properties) ? c.properties : []), { name: STRUCTURE_TARGET_PROP, value: "true" }];
  }
  return sbom;
}

const sbomCache = new WeakMap<object, Map<string, Promise<RawSbom>>>();

/** `loadSbom`, fetched and parsed once for all the screens showing one result.
 *  `owner` is that result's component list: a reloaded or patched result brings a
 *  new one, so a rewritten SBOM is read again, and the old copy is collected. */
export function loadSbomCached(id: string | null | undefined, name: string, owner: object): Promise<RawSbom> {
  let files = sbomCache.get(owner);
  if (!files) sbomCache.set(owner, (files = new Map()));
  const key = fileUrl(id, name);
  let pending = files.get(key);
  if (!pending) {
    pending = loadSbom(id, name);
    files.set(key, pending);
    // A failure is not kept: the next request tries again.
    pending.catch(() => files.delete(key));
  }
  return pending;
}

export function parseSbomGraph(
  sbom: RawSbom,
  vulnOf?: VulnLookup,
  /** false leaves `tree` empty, for a caller that needs only nodes and edges. */
  withTree = true,
): SbomGraph {
  const allComponents = Array.isArray(sbom.components) ? sbom.components : [];
  // The scanned artifact is the thing scanned, not one of its own packages: it
  // stays out of the component count and the flat list, as on the server.
  // Nor is a project of a source tree or a module of one: what it holds is.
  // A received image or firmware SBOM's artifact (STRUCTURE_TARGET_PROP) is
  // read the same way for the count and the scope, and stays in the list.
  const structure = allComponents.filter((c) => isStructureTarget(c));
  const target = scanTargetOf(allComponents) ?? (structure.length === 1 ? structure[0] : undefined);
  const parts = partsOf(allComponents);
  const projectRefs = new Set<string>();
  for (const c of parts) if (typeof c["bom-ref"] === "string" && c["bom-ref"]) projectRefs.add(c["bom-ref"]);
  const targetRef = target && typeof target["bom-ref"] === "string" ? target["bom-ref"] : undefined;
  // A list with no part and no scan target holding components comes back as it is.
  const packages = sourcePackagesOf(allComponents);
  const components = packages.filter((c) => !isScanTarget(c));

  // Index every component by both bom-ref and purl so dependency refs resolve.
  const byRef = new Map<string, RawComponent>();
  for (const c of allComponents) {
    if (c["bom-ref"]) byRef.set(c["bom-ref"], c);
    if (c.purl) byRef.set(c.purl, c);
  }
  // What sits inside a source project, the modules included, is named too; a
  // top-level entry keeps its place.
  for (const c of [...packages, ...parts]) {
    if (!c || typeof c !== "object") continue;
    for (const key of [c["bom-ref"], c.purl]) if (key && !byRef.has(key)) byRef.set(key, c);
  }
  // The document's own component keys the dependency graph but does not appear
  // in components[]. Unresolved, its node fell back to the raw ref: an AI SBOM
  // drew its root as "pkg:huggingface/skt/A.X-K2@9af2e3d0", a label long enough
  // to run under the node beside it.
  const rootComp = sbom.metadata?.component;
  if (rootComp && typeof rootComp === "object") {
    const rootRef = rootComp["bom-ref"] || rootComp.purl;
    if (rootRef && !byRef.has(rootRef)) byRef.set(rootRef, rootComp);
  }

  const meta = (ref: string) => {
    const c = byRef.get(ref);
    const name = c?.name || ref;
    const version = c?.version || "";
    return {
      name,
      version,
      type: c?.type || "",
      licenses: readLicenses(c?.licenses),
      label: labelOf(name, version),
      vuln: vulnOf?.(name, version),
    };
  };

  const deps = Array.isArray(sbom.dependencies) ? sbom.dependencies : [];
  const adjacency = new Map<string, string[]>();
  const dependedOn = new Set<string>();
  for (const d of deps) {
    if (!d || typeof d.ref !== "string") continue;
    const targets = Array.isArray(d.dependsOn) ? d.dependsOn.filter((t) => typeof t === "string") : [];
    adjacency.set(d.ref, targets);
    for (const t of targets) dependedOn.add(t);
  }

  let hasDependencies = adjacency.size > 0 && Array.from(adjacency.values()).some((t) => t.length > 0);

  // Roots = the metadata component's direct dependencies, or (when the root has
  // no dependency entry) every ref that nothing else depends on. The same set
  // drives the tree's top level and the graph's "direct" highlight.
  const metaRef = sbom.metadata?.component
    ? sbom.metadata.component["bom-ref"] || sbom.metadata.component.purl
    : undefined;
  // Prefer the metadata component's direct dependencies. But some tools emit a
  // root entry with an EMPTY dependsOn while still recording component-to-
  // component edges (the graph renders, yet the tree would be empty), so fall
  // back to "refs nothing depends on" whenever the root yields no children.
  const rootChildren =
    metaRef && adjacency.has(metaRef) ? adjacency.get(metaRef)! : [];
  let rootRefs =
    rootChildren.length > 0
      ? rootChildren
      : Array.from(adjacency.keys()).filter((ref) => !dependedOn.has(ref));
  // An IMAGE, BINARY or FIRMWARE scan reads root -> scan target -> what the
  // artifact holds. The target's children are the direct dependencies, one
  // level below the root (the server's `_scope_index` applies the same rule).
  if (hasDependencies && targetRef && rootRefs.length === 1 && rootRefs[0] === targetRef) {
    rootRefs = adjacency.get(targetRef) ?? [];
    // With no other edge, the target's list is the stamp's stand-in for a graph
    // the scanner never wrote (every component nothing depends on): the SBOM is
    // flat and has no scope to show.
    const others = Array.from(adjacency.entries()).some(
      ([ref, targets]) => targets.length > 0 && ref !== metaRef && ref !== targetRef,
    );
    if (!others) {
      const compRefs = new Set<string>();
      for (const c of components)
        if (typeof c["bom-ref"] === "string" && c["bom-ref"] && c["bom-ref"] !== targetRef) compRefs.add(c["bom-ref"]);
      const rootSet = new Set(rootRefs);
      if (rootSet.size === compRefs.size && Array.from(rootSet).every((r) => compRefs.has(r))) {
        hasDependencies = false;
        rootRefs = [];
      }
    }
  }
  // The projects of a source tree and their modules stand between the product
  // root and the packages, as the scan target does, and so do the input roots
  // and scan targets of a merge: what each of them depends on is a direct
  // dependency (the server's `_scope_index` applies the same rule). One seen
  // set, so each part is expanded once however many routes lead to it.
  if (projectRefs.size) {
    const expanded = new Set<string>();
    const seen = new Set<string>();
    // A list, not spread arguments: a merge input can list tens of thousands.
    const stack = rootRefs.slice().reverse();
    while (stack.length) {
      const r = stack.pop()!;
      if (projectRefs.has(r)) {
        if (!seen.has(r)) {
          seen.add(r);
          const children = adjacency.get(r) ?? [];
          for (let i = children.length - 1; i >= 0; i -= 1) stack.push(children[i]);
        }
      } else {
        expanded.add(r);
      }
    }
    rootRefs = Array.from(expanded);
  }
  const directRefs = new Set<string>(rootRefs);

  // ---- flat graph (nodes = all components, edges = dependsOn) ----
  const nodeIds = new Set<string>();
  for (const c of components) nodeIds.add(refOf(c));
  for (const [ref, targets] of adjacency) {
    nodeIds.add(ref);
    for (const t of targets) nodeIds.add(t);
  }
  const nodes: GraphNode[] = Array.from(nodeIds).map((id) => {
    const m = meta(id);
    return {
      id,
      label: m.label,
      name: m.name,
      version: m.version,
      type: m.type,
      licenses: m.licenses,
      direct: directRefs.has(id),
      root: (metaRef ? id === metaRef : false) || (targetRef ? id === targetRef : false) || projectRefs.has(id),
      vuln: m.vuln,
    };
  });
  const edges: GraphEdge[] = [];
  for (const [ref, targets] of adjacency) {
    for (const t of targets) edges.push({ source: ref, target: t });
  }

  // ---- hierarchy tree ----
  let tree: TreeNode[];
  if (!withTree) {
    tree = [];
  } else if (!hasDependencies) {
    // No dependency graph: flat list of components at depth 0.
    tree = components.map((c) => {
      const ref = refOf(c);
      const m = meta(ref);
      return {
        id: ref,
        name: m.name,
        version: m.version,
        type: m.type,
        licenses: m.licenses,
        depth: 0,
        children: [],
        vuln: m.vuln,
      };
    });
  } else {
    const build = (ref: string, depth: number, ancestors: Set<string>): TreeNode => {
      const m = meta(ref);
      const node: TreeNode = {
        id: ref,
        name: m.name,
        version: m.version,
        type: m.type,
        licenses: m.licenses,
        depth,
        children: [],
        vuln: m.vuln,
      };
      if (ancestors.has(ref)) {
        node.cycle = true;
        return node;
      }
      const next = new Set(ancestors);
      next.add(ref);
      for (const child of adjacency.get(ref) ?? []) {
        node.children.push(build(child, depth + 1, next));
      }
      return node;
    };

    const seenRoots = new Set<string>();
    tree = rootRefs
      .filter((r) => (seenRoots.has(r) ? false : (seenRoots.add(r), true)))
      .map((r) => build(r, 0, new Set()));
  }

  return {
    nodes,
    edges,
    tree,
    hasDependencies,
    componentCount: components.filter((c) => !isStructureTarget(c)).length,
  };
}

/** Where one tree node sits: the dot-joined child-index path `DependencyTree`
 *  uses as its row key (e.g. "0.2.1" = tree[0].children[2].children[1]), and
 *  every ancestor's own path, so a caller can expand exactly the branches that
 *  lead to it without expanding anything else. */
export interface TreePathResult {
  /** The matched node's own path (for scrolling/focusing its row). */
  target: string;
  /** Every ancestor's path, root-to-parent order (to add to the tree's open
   *  set). Does not include `target` itself. */
  ancestors: string[];
}

/**
 * Find one path from a root to the first node matching `name` (and `version`,
 * when given). Cost is proportional to the number of dependency edges, not the
 * component count: most of a large SBOM's components carry no edges at all
 * (measured on a 60,126-component firmware scan, only 772 were wired into
 * `dependencies[]`), so this stays cheap even at that scale, and does not need
 * pre-computation or a cache: a fresh search per click is fine.
 *
 * A package can sit under more than one parent (two direct dependencies both
 * pulling in the same transitive one). This returns the first path a
 * depth-first walk finds, not every path, a known, documented limitation
 * (the same one `DependencyTree`'s own doc comment already notes: "the same
 * package can sit under two parents").
 *
 * Two passes: first requires an exact version match (when `version` is
 * given), then falls back to a name-only match. This matters when the same
 * name resolves to two different versions in the tree (e.g. a dependency
 * conflict where one branch still pulls a vulnerable version while another
 * already resolved to the fix), so searching for the vulnerable one by name
 * alone could land on the already-fixed sibling instead.
 */
export function findPathToRef(
  tree: TreeNode[],
  target: { name: string; version?: string },
): TreePathResult | null {
  const exact = findFirstMatch(
    tree,
    (node) => node.name === target.name && !!target.version && node.version === target.version,
  );
  if (exact) return exact;
  return findFirstMatch(tree, (node) => node.name === target.name);
}

/**
 * Find the first node (depth-first, same order the tree renders) satisfying
 * `predicate`. The general form `findPathToRef` is built on; also used
 * directly for the Dependencies tree's own search box, where the match is a
 * substring on the name rather than an exact name+version pair.
 */
export function findFirstMatch(
  tree: TreeNode[],
  predicate: (node: TreeNode) => boolean,
): TreePathResult | null {
  const walk = (nodes: TreeNode[], prefix: string, ancestors: string[]): TreePathResult | null => {
    for (let i = 0; i < nodes.length; i += 1) {
      const node = nodes[i];
      const path = prefix ? `${prefix}.${i}` : String(i);
      if (predicate(node)) return { target: path, ancestors };
      if (!node.cycle) {
        const found = walk(node.children, path, [...ancestors, path]);
        if (found) return found;
      }
    }
    return null;
  };
  return walk(tree, "", []);
}
