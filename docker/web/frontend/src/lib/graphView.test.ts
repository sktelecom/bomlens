// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { channelsToRgb, cssLengthToPx, defaultDependencyView, GRAPH_TREE_THRESHOLD } from "./graphView";

describe("defaultDependencyView", () => {
  it("opens the graph up to the threshold and the tree above it", () => {
    expect(GRAPH_TREE_THRESHOLD).toBe(60);
    expect(defaultDependencyView(3, false)).toBe("graph");
    expect(defaultDependencyView(60, false)).toBe("graph");
    expect(defaultDependencyView(61, false)).toBe("tree");
    expect(defaultDependencyView(1200, false)).toBe("tree");
  });

  it("always opens the tree for a jump from another section", () => {
    expect(defaultDependencyView(3, true)).toBe("tree");
  });
});

describe("cssLengthToPx", () => {
  it("converts rem against the root font size", () => {
    expect(cssLengthToPx("0.75rem")).toBe(12);
    expect(cssLengthToPx(" 1rem ")).toBe(16);
    expect(cssLengthToPx("0.75rem", 20)).toBe(15);
  });

  it("passes px through", () => {
    expect(cssLengthToPx("12px")).toBe(12);
  });

  it("returns null for anything it does not understand", () => {
    expect(cssLengthToPx("")).toBeNull();
    expect(cssLengthToPx("calc(1rem + 2px)")).toBeNull();
    expect(cssLengthToPx("1em")).toBeNull();
  });
});

describe("channelsToRgb", () => {
  it("turns a channel token into a canvas colour", () => {
    expect(channelsToRgb("8 145 178")).toBe("rgb(8, 145, 178)"); // token-lint-ignore
    expect(channelsToRgb(" 34 211 238 ")).toBe("rgb(34, 211, 238)"); // token-lint-ignore
  });

  it("returns an empty string for anything else, so the caller falls back", () => {
    expect(channelsToRgb("")).toBe("");
    expect(channelsToRgb("#0891b2")).toBe(""); // token-lint-ignore
    expect(channelsToRgb("rgb(8 145 178)")).toBe(""); // token-lint-ignore
    expect(channelsToRgb("8 145")).toBe("");
  });
});
