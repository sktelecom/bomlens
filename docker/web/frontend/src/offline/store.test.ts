// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it, vi } from "vitest";

import type { MatchDecision } from "@/lib/api";

import { browserStore, reviewStoreKey } from "./store";

const entry = { decision: "later", component: "pkg:a" } as MatchDecision;

function fake() {
  const data = new Map<string, string>();
  return { data, getItem: (k: string) => data.get(k) ?? null, setItem: (k: string, v: string) => void data.set(k, v) };
}

describe("browserStore", () => {
  it("keeps the decisions under the page's identity", () => {
    const storage = fake();
    const store = browserStore("abc", storage);
    expect(store.read()).toBeNull();
    expect(store.write([entry])).toBe(true);
    expect(JSON.parse(storage.data.get(reviewStoreKey("abc"))!)).toEqual([entry]);
    expect(browserStore("abc", storage).read()).toEqual([entry]);
    expect(browserStore("other", storage).read()).toBeNull();
  });

  it("falls back to memory and says so when the browser refuses", () => {
    const refused = vi.fn();
    const storage = { getItem: () => null, setItem: () => { throw new Error("denied"); } };
    const store = browserStore("abc", storage, refused);
    expect(store.write([entry])).toBe(false);
    expect(refused).toHaveBeenCalledTimes(1);
    expect(store.read()).toEqual([entry]);
  });

  it("works without storage at all, and ignores a damaged entry", () => {
    const store = browserStore("abc", null);
    expect(store.write([entry])).toBe(false);
    expect(store.read()).toEqual([entry]);
    const storage = fake();
    storage.setItem(reviewStoreKey("abc"), "{not json");
    expect(browserStore("abc", storage).read()).toBeNull();
  });
});
