// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * Joining a supplier's received VEX statements onto vulnerability rows in the
 * browser, right after an import, before the scan is fetched again. The rule is
 * the server's (`_received_for_row` in docker/web/server.py) and the two have
 * to stay the same.
 */
import type { VexReceived, VexReceivedStatement, VulnItem } from "./api";

/** Types whose namespace and name are case-insensitive: the same list as
 *  docker/lib/purl_match.py, which the server and the VEX scripts use. */
const LOWER_NAME_NAMESPACE = new Set([
  "alpm", "apk", "bitbucket", "bitnami", "composer", "deb", "github", "gitlab",
  "golang", "hex", "luarocks", "npm", "nuget", "oci", "pub", "pypi",
]);

const lowerEscapes = (s: string): string => s.replace(/%[0-9A-Fa-f]{2}/g, (m) => m.toLowerCase());

/** purl without qualifiers or subpath, cased by the rules of its type: the
 *  server's own join key (purl_key in docker/lib/purl_match.py). */
export function normPurl(purl: string): string {
  const text = purl.split("#")[0].split("?")[0].trim();
  if (text.slice(0, 4).toLowerCase() !== "pkg:") return text;
  const rest = text.slice(4).replace(/^\/+/, "");
  const slash = rest.indexOf("/");
  if (slash < 0) return "pkg:" + rest.toLowerCase();
  const type = rest.slice(0, slash).toLowerCase();
  const tail = rest.slice(slash + 1);
  const at = tail.lastIndexOf("@");
  const path = at >= 0 ? tail.slice(0, at) : tail;
  let segments = path.split("/").filter((p) => p !== "").map(lowerEscapes);
  if (segments.length > 0) {
    if (LOWER_NAME_NAMESPACE.has(type)) segments = segments.map((p) => p.toLowerCase());
    else if (type === "rpm") segments = [...segments.slice(0, -1).map((p) => p.toLowerCase()), segments[segments.length - 1]];
    if (type === "pypi") segments[segments.length - 1] = segments[segments.length - 1].replace(/[-_.]+/g, "-");
  }
  const key = "pkg:" + type + "/" + segments.join("/");
  return at >= 0 ? key + "@" + tail.slice(at + 1).toLowerCase() : key;
}

/** Received statements, indexed the way the server joins them to a row. */
export interface ReceivedIndex {
  byPurl: Map<string, VexReceived>;
  /** By name and installed version; `hasPurl` marks a statement recorded with a
   *  purl, which a row that has its own purl must not pick up by name alone. */
  byNv: Map<string, { received: VexReceived; hasPurl: boolean }>;
  /** Product-level statements, by CVE. */
  byCve: Map<string, VexReceived>;
}

export function receivedIndex(statements: VexReceivedStatement[], source: string | null): ReceivedIndex {
  const idx: ReceivedIndex = { byPurl: new Map(), byNv: new Map(), byCve: new Map() };
  for (const s of statements) {
    const received: VexReceived = {
      state: s.state,
      detail: s.detail,
      justification: s.justification,
      source: source ?? undefined,
    };
    if (s.scope === "product") {
      idx.byCve.set(s.cve, received);
      continue;
    }
    if (s.purl) idx.byPurl.set(`${normPurl(s.purl)}::${s.cve}`, received);
    if (s.pkg) {
      idx.byNv.set(`${s.pkg.toLowerCase()}@${s.installed ?? ""}::${s.cve}`, {
        received,
        hasPurl: Boolean(s.purl),
      });
    }
  }
  return idx;
}

/** Same rule as the server's _received_for_row: a row with a purl matches on the
 *  purl (or a purl-less statement by name), a row without one matches by name and
 *  version, and a product-level statement covers what neither did. */
export function receivedFor(idx: ReceivedIndex, v: VulnItem): VexReceived | undefined {
  const nv = idx.byNv.get(`${v.pkg.toLowerCase()}@${v.installed}::${v.id}`);
  let hit: VexReceived | undefined;
  if (v.purl) {
    hit = idx.byPurl.get(`${normPurl(v.purl)}::${v.id}`) ?? (nv && !nv.hasPurl ? nv.received : undefined);
  } else {
    hit = nv?.received;
  }
  return hit ?? idx.byCve.get(v.id);
}

