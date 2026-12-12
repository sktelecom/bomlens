// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { OFFLINE_NAMESPACES } from "./namespaces";

const SRC = join(__dirname, "..");

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? sources(join(dir, e.name)) : /\.(ts|tsx)$/.test(e.name) && !e.name.endsWith(".test.ts") ? [join(dir, e.name)] : [],
  );
}

describe("the locale groups of the offline page", () => {
  it("cover every key the review screen and the offline page ask for", () => {
    const asked = new Set<string>();
    for (const file of [...sources(join(SRC, "components", "matches")), ...sources(join(SRC, "offline"))]) {
      for (const m of readFileSync(file, "utf8").matchAll(/\bt\(\s*[`"']([A-Za-z]+)[.`"']/g)) asked.add(m[1]);
    }
    expect(asked.size).toBeGreaterThan(0);
    expect([...asked].filter((g) => !(OFFLINE_NAMESPACES as readonly string[]).includes(g))).toEqual([]);
  });

  it("are all in the locale files", () => {
    for (const lang of ["en", "ko"]) {
      const file = JSON.parse(readFileSync(join(SRC, "locales", lang, "common.json"), "utf8"));
      expect(OFFLINE_NAMESPACES.filter((g) => !(g in file))).toEqual([]);
    }
  });
});
