// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it, vi } from "vitest";

import type { MatchDecision } from "@/lib/api";

import { browserStore, reviewStoreKey, storageProblem } from "./store";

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

  it("keeps every decision in memory once a write fails, and reads from memory from then on", () => {
    const data = new Map<string, string>();
    let writes = 0;
    const storage = {
      getItem: (k: string) => data.get(k) ?? null,
      setItem: (k: string, v: string) => {
        if (++writes > 2) throw new DOMException("full", "QuotaExceededError");
        data.set(k, v);
      },
    };
    const refused = vi.fn();
    const store = browserStore("abc", storage, refused);
    const list: MatchDecision[] = [];
    const results = [1, 2, 3, 4].map((n) => {
      list.push({ decision: "later", component: `pkg:${n}` } as MatchDecision);
      const ok = store.write([...list]);
      return [ok, (store.read() as MatchDecision[]).length];
    });
    expect(results).toEqual([[true, 1], [true, 2], [false, 3], [false, 4]]);
    expect(refused).toHaveBeenCalledTimes(2);
    // The stored copy is stale (two entries); the page must not go back to it.
    expect(JSON.parse(data.get(reviewStoreKey("abc"))!)).toHaveLength(2);
  });
});

describe("storageProblem", () => {
  it("is null when an entry can be written and removed, else says full or unavailable", () => {
    expect(storageProblem({ setItem: () => {}, removeItem: () => {} })).toBeNull();
    expect(storageProblem(null)).toBe("unavailable");
    expect(storageProblem({ setItem: () => { throw new Error("denied"); }, removeItem: () => {} })).toBe("unavailable");
    expect(storageProblem({ setItem: () => { throw new DOMException("full", "QuotaExceededError"); }, removeItem: () => {} })).toBe("full");
  });

  it("tells a full store from one that is not usable when a write fails", () => {
    const seen: string[] = [];
    browserStore("a", { getItem: () => null, setItem: () => { throw new DOMException("full", "QuotaExceededError"); } }, (p) => seen.push(p)).write([]);
    browserStore("a", { getItem: () => null, setItem: () => { throw new DOMException("no", "SecurityError"); } }, (p) => seen.push(p)).write([]);
    browserStore("a", null, (p) => seen.push(p)).write([]);
    expect(seen).toEqual(["full", "unavailable", "unavailable"]);
  });
});
