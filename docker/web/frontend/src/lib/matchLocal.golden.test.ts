// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

// The offline page decides in TypeScript what the web server decides in Python. This test holds the
// two together: tests/fixtures/match-golden.json is written by tests/gen-match-golden.py from
// docker/lib/snippet-review.py (and the merge of docker/web/server.py), and lib/matchLocal.ts must give
// the same answers on the same input. tests/test-snippet-review.sh fails when the file is out of date,
// so a rule changed on one side has to be carried to the other. Regenerate: python3 tests/gen-match-golden.py

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import type { MatchDecision } from "./api";
import { cleanDecision, completeDecision, itemOf, itemState, itemView, malformed, mergeDecisions, type RawItem, tally, valid } from "./matchLocal";

interface Golden {
  items: RawItem[];
  ids: string[];
  scenarios: Array<{
    name: string;
    decisions: MatchDecision[];
    views: Record<string, { state: string; decision: MatchDecision | null; previous: unknown }>;
    tabs: Record<string, number>;
    counts: unknown;
  }>;
  merges: Array<{ entries: MatchDecision[]; fresh: MatchDecision[]; merged: MatchDecision[]; added: number }>;
  clean: Array<{ input: unknown; clean: MatchDecision | null; valid: boolean; malformed: boolean }>;
  complete: Array<{ item: string; input: MatchDecision; output: MatchDecision }>;
  itemOf: Array<{ decision: MatchDecision; item: string | null }>;
}

const golden: Golden = JSON.parse(readFileSync(join(__dirname, "..", "..", "tests", "fixtures", "match-golden.json"), "utf8"));
const byId = (id: string) => golden.items.find((i) => itemView(i, []).id === id)!;
const plain = (v: unknown) => JSON.parse(JSON.stringify(v ?? null));

describe("matchLocal against snippet-review.py", () => {
  it("names the items the same way", () => {
    expect(golden.items.map((i) => itemView(i, []).id)).toEqual(golden.ids);
  });

  for (const sc of golden.scenarios) {
    it(`gives each item its state, decision and previous decision: ${sc.name}`, () => {
      const tabs: Record<string, number> = { decide: 0, recheck: 0, decided: 0, auto: 0, reference: 0 };
      for (const item of golden.items) {
        const view = itemView(item, sc.decisions);
        const want = sc.views[view.id];
        expect({ state: view.state, decision: plain(view.decision), previous: plain(view.previous) }, view.id).toEqual(
          { state: want.state, decision: plain(want.decision), previous: plain(want.previous) },
        );
        expect(itemState(item, sc.decisions).state).toBe(want.state);
        tabs[want.state]++;
      }
      expect(tabs).toEqual(sc.tabs);
      expect(plain(tally(golden.items, sc.decisions))).toEqual(sc.counts);
    });
  }

  it("merges imported decisions the way the server does", () => {
    for (const m of golden.merges) {
      const entries = plain(m.entries);
      expect(mergeDecisions(entries, m.fresh)).toBe(m.added);
      expect(entries).toEqual(m.merged);
    }
  });

  it("cleans, validates and refuses decisions the same way", () => {
    for (const c of golden.clean) {
      expect(plain(cleanDecision(c.input)), JSON.stringify(c.input).slice(0, 80)).toEqual(plain(c.clean));
      expect(valid(c.input)).toBe(c.valid);
      expect(malformed(c.input)).toBe(c.malformed);
    }
  });

  it("completes a decision with what its item decides", () => {
    for (const c of golden.complete) expect(plain(completeDecision(c.input, byId(c.item)))).toEqual(c.output);
  });

  it("finds the item a decision is about", () => {
    for (const c of golden.itemOf) {
      const found = itemOf(c.decision, golden.items);
      expect(found ? itemView(found, []).id : null).toBe(c.item);
    }
  });
});
