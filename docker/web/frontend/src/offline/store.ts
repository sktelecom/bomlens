// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import type { LocalStore } from "@/lib/matchLocal";

/** Where the offline page keeps its decisions: one entry per page, named by the page's identity. */
export const reviewStoreKey = (ident: string) => `bomlens.matchReview.${ident}`;

/**
 * The decisions of one page in the browser's storage. A browser that refuses
 * storage (or a page opened where it is switched off) keeps them for the visit
 * in memory instead and tells `onRefused`, so the page can warn before it is closed.
 */
export function browserStore(
  ident: string,
  storage: Pick<Storage, "getItem" | "setItem"> | null,
  onRefused: () => void = () => {},
): LocalStore {
  const key = reviewStoreKey(ident);
  let memory: unknown = null;
  // Once the browser has refused a write, what it holds is out of date: the copy in memory is the truth.
  let refused = false;
  return {
    read() {
      if (refused) return memory;
      try {
        const raw = storage?.getItem(key);
        if (raw) return JSON.parse(raw);
      } catch {
        /* unreadable or damaged: what was kept in memory stands */
      }
      return memory;
    },
    write(entries) {
      memory = entries;
      try {
        if (!storage) throw new Error("no storage");
        storage.setItem(key, JSON.stringify(entries));
        return true;
      } catch {
        refused = true;
        onRefused();
        return false;
      }
    },
  };
}

/** The browser's localStorage, or null when even asking for it throws. */
export function pageStorage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

/** Whether the browser lets the page keep anything: a probe that writes and removes one entry. */
export function storageWorks(storage: Pick<Storage, "setItem" | "removeItem"> | null): boolean {
  try {
    if (!storage) return false;
    storage.setItem("bomlens.probe", "1");
    storage.removeItem("bomlens.probe");
    return true;
  } catch {
    return false;
  }
}
