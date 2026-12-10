// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import type { DoneEvent } from "./api";
import { pendingReasons, progress, reviewedSbomName, reviewPage } from "./matchReview";

const result = (over: Partial<DoneEvent>): DoneEvent =>
  ({ ok: true, mode: "SOURCE", id: "a_1", results: [], sbom: null, security: null, conformance: null, ...over }) as DoneEvent;

describe("reviewPage", () => {
  const both = result({ scanoss: { status: "matched", count: 1, review: { en: "e.html", ko: "k.html" } } });

  it("picks the page of the UI language", () => {
    expect(reviewPage(both, "ko-KR")).toBe("k.html");
    expect(reviewPage(both, "en")).toBe("e.html");
  });

  it("falls back to the other language", () => {
    expect(reviewPage(result({ scanoss: { status: "matched", count: 1, review: { en: "e.html" } } }), "ko")).toBe("e.html");
    expect(reviewPage(result({ scanoss: { status: "matched", count: 1, review: { ko: "k.html" } } }), "en")).toBe("k.html");
  });

  it("is null without a page", () => {
    expect(reviewPage(result({}), "en")).toBeNull();
    expect(reviewPage(result({ scanoss: { status: "no-match", count: 0, review: {} } }), "en")).toBeNull();
  });
});

describe("pendingReasons", () => {
  it("lists the reasons present, in a fixed order", () => {
    expect(
      pendingReasons({ decide: 3, auto: 0, reference: 0, decided: 0, total: 3, reasons: { copyleft: 1, contest: 2, partial: 0 } }),
    ).toEqual([["contest", 2], ["copyleft", 1]]);
  });
});

describe("progress", () => {
  const counts = { decide: 26, auto: 4, reference: 7, decided: 0, total: 38, reasons: {} };

  it("says nothing before a decisions file is applied", () => {
    expect(progress(counts)).toBeNull();
  });

  it("counts what was decided of what needed a decision", () => {
    expect(progress({ ...counts, decided: 13 })).toEqual({ done: 12, total: 38 });
  });
});

describe("reviewedSbomName", () => {
  it("finds the reviewed copy in the results", () => {
    expect(reviewedSbomName(result({ results: [{ name: "a_1_bom.json", size: 1 }] }))).toBeNull();
    expect(reviewedSbomName(result({ results: [{ name: "a_1_bom.reviewed.json", size: 1 }] }))).toBe("a_1_bom.reviewed.json");
  });
});
