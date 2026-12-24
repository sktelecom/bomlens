// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import { appMatchSource, originFailureKey } from "./matchSource";

afterEach(() => vi.unstubAllGlobals());

describe("appMatchSource", () => {
  it("asks the server the same questions the screen asked before", async () => {
    const calls: Array<[string, RequestInit | undefined]> = [];
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
      calls.push([url, init]);
      return { ok: true, status: 200, json: async () => ({ text: "int x;" }) };
    });
    const source = appMatchSource("scan 1");
    expect(source.offline).toBe(false);
    await source.load();
    expect(await source.text("k/1")).toBe("int x;");
    await source.undo(3);
    await source.save(4, { decision: "later", component: "pkg:a" });
    await source.origin("item", 2);
    await source.importDecisions("[]");
    await source.apply(5);
    await source.carryOffer?.();
    await source.carry?.(6, "scan 0");
    expect(calls.map(([url]) => url)).toEqual([
      "/match-review?id=scan%201",
      "/match-review/text?id=scan%201&key=k%2F1",
      "/match-review/decisions?id=scan%201",
      "/match-review/decisions?id=scan%201",
      "/match-review/origin?id=scan%201",
      "/match-review/import?id=scan%201",
      "/match-review/apply?id=scan%201",
      "/match-review/carry?id=scan%201",
      "/match-review/carry?id=scan%201",
    ]);
    expect(calls[7][1]).toBeUndefined();
    expect(JSON.parse(calls[8][1]!.body as string)).toEqual({ version: 6, from: "scan 0" });
    expect(JSON.parse(calls[2][1]!.body as string)).toEqual({ version: 3, undo: true });
    expect(JSON.parse(calls[3][1]!.body as string)).toEqual({ version: 4, entry: { decision: "later", component: "pkg:a" } });
    expect(JSON.parse(calls[4][1]!.body as string)).toEqual({ item: "item", file: 2 });
    expect(calls[5][1]!.body).toBe("[]");
    expect(JSON.parse(calls[6][1]!.body as string)).toEqual({ version: 5 });
  });
});

describe("originFailureKey", () => {
  const load = (lng: string) =>
    JSON.parse(readFileSync(join(process.cwd(), "src", "locales", lng, "common.json"), "utf8"));
  const text = (lng: string, key: string) =>
    key.split(".").reduce<unknown>((o, k) => (o as Record<string, unknown> | undefined)?.[k], load(lng));

  it("names the suspended public service with its own text in both languages", () => {
    const key = originFailureKey("suspended");
    expect(key).toBe("matches.compare.fetch.suspended");
    expect(text("en", key)).toContain("OSSKB service is suspended");
    expect(text("ko", key)).toContain("OSSKB 서비스가 중단");
    for (const lng of ["en", "ko"]) {
      expect(text(lng, key)).toContain("SCANOSS_API_URL");
      expect(text(lng, key)).not.toBe(text(lng, originFailureKey("upstream")));
    }
  });

  it("reads an unknown failure as other", () => {
    expect(originFailureKey("surprise")).toBe("matches.compare.fetch.other");
    expect(originFailureKey(null)).toBe("matches.compare.fetch.other");
  });
});
