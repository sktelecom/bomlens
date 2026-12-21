// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import type { ComponentItem, DoneEvent, VulnItem } from "./api";
import { compareScans, diffComponents, diffVulnerabilities } from "./scanDiff";

function comp(over: Partial<ComponentItem> = {}): ComponentItem {
  return {
    name: "openssl",
    version: "3.0.0",
    group: "",
    purl: "pkg:generic/openssl@3.0.0",
    type: "library",
    licenses: ["Apache-2.0"],
    ...over,
  };
}

function vuln(over: Partial<VulnItem> = {}): VulnItem {
  return {
    id: "CVE-2024-0001",
    severity: "CRITICAL",
    pkg: "openssl",
    installed: "3.0.0",
    fixed: "3.0.1",
    title: "buffer overflow",
    ...over,
  };
}

describe("diffComponents", () => {
  it("reports a component present only in the current scan as added", () => {
    const d = diffComponents([], [comp({ name: "zlib" })]);
    expect(d.added.map((c) => c.name)).toEqual(["zlib"]);
    expect(d.removed).toEqual([]);
    expect(d.changed).toEqual([]);
  });

  it("reports a component present only in the previous scan as removed", () => {
    const d = diffComponents([comp({ name: "zlib" })], []);
    expect(d.removed.map((c) => c.name)).toEqual(["zlib"]);
    expect(d.added).toEqual([]);
    expect(d.changed).toEqual([]);
  });

  it("reports a version move as changed, not added+removed", () => {
    const d = diffComponents(
      [comp({ version: "3.0.0" })],
      [comp({ version: "3.0.1" })],
    );
    expect(d.added).toEqual([]);
    expect(d.removed).toEqual([]);
    expect(d.changed).toEqual([
      { name: "openssl", group: "", from: "3.0.0", to: "3.0.1" },
    ]);
  });

  it("says nothing changed when both lists are identical", () => {
    const list = [comp()];
    const d = diffComponents(list, list);
    expect(d).toEqual({ added: [], removed: [], changed: [] });
  });

  it("keys on group + name, so same-name components in different groups never merge", () => {
    const d = diffComponents(
      [comp({ name: "core", group: "@angular", version: "1.0" })],
      [comp({ name: "core", group: "@babel", version: "1.0" })],
    );
    // Different groups: one removed, one added, not a version change.
    expect(d.added.map((c) => c.group)).toEqual(["@babel"]);
    expect(d.removed.map((c) => c.group)).toEqual(["@angular"]);
    expect(d.changed).toEqual([]);
  });
});

describe("diffVulnerabilities", () => {
  it("reports a CVE present only in the current scan as new", () => {
    const d = diffVulnerabilities([], [vuln({ id: "CVE-2024-0002" })]);
    expect(d.new.map((v) => v.id)).toEqual(["CVE-2024-0002"]);
    expect(d.resolved).toEqual([]);
  });

  it("reports a CVE present only in the previous scan as resolved", () => {
    const d = diffVulnerabilities([vuln({ id: "CVE-2024-0002" })], []);
    expect(d.resolved.map((v) => v.id)).toEqual(["CVE-2024-0002"]);
    expect(d.new).toEqual([]);
  });

  it("says nothing changed when the same CVE id appears in both", () => {
    const d = diffVulnerabilities([vuln()], [vuln()]);
    expect(d.new).toEqual([]);
    expect(d.resolved).toEqual([]);
  });
});

describe("compareScans", () => {
  const scan = (components: ComponentItem[], truncated = false, vulns: VulnItem[] = [], total = vulns.length) =>
    ({
      sbom: { components: components.length, componentList: components, truncated },
      security: { CRITICAL: total, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0, TOTAL: total, vulnerabilities: vulns },
    }) as unknown as DoneEvent;
  const items = Array.from({ length: 5 }, (_, i) => comp({ name: `lib${i}` }));

  it("compares two whole lists", () => {
    const d = compareScans(scan(items.slice(1)), scan(items, false, [vuln()]));
    expect(d.components).toEqual({ cut: null, diff: { added: [items[0]], removed: [], changed: [] } });
    expect(d.vulns).toEqual({ cut: null, diff: { new: [vuln()], resolved: [] } });
  });

  // What a cut list holds depends on more than the scan: a component past its
  // end of life moves to the front. So an item missing from it says nothing.
  it("reports only what left a cut previous list", () => {
    const d = compareScans(scan(items.slice(0, 4), true), scan([comp({ name: "lib0", version: "9" }), items[4]]));
    expect(d.components.cut).toBe("prev");
    expect(d.components.diff.removed?.map((c) => c.name)).toEqual(["lib1", "lib2", "lib3"]);
    expect(d.components.diff.added).toBeNull();
    expect(d.components.diff.changed).toBeNull();
  });

  it("reports only what is new in a cut current list", () => {
    const d = compareScans(scan(items.slice(0, 3)), scan([comp({ name: "lib0", version: "9" }), items[4]], true));
    expect(d.components.cut).toBe("curr");
    expect(d.components.diff.added?.map((c) => c.name)).toEqual(["lib4"]);
    expect(d.components.diff.removed).toBeNull();
    expect(d.components.diff.changed).toBeNull();
  });

  it("reports nothing when both lists are cut", () => {
    const one = [vuln()];
    const d = compareScans(scan(items.slice(0, 2), true, one, 2), scan(items.slice(3), true, [], 2));
    expect(d.components).toEqual({ cut: "both", diff: { added: null, removed: null, changed: null } });
    expect(d.vulns).toEqual({ cut: "both", diff: { new: null, resolved: null } });
  });

  it("reports the known vulnerability change when one list is shorter than its total", () => {
    const a = [vuln()];
    const b = [vuln({ id: "CVE-2024-0002" })];
    expect(compareScans(scan(items, false, a, 2), scan(items, false, b)).vulns).toEqual({
      cut: "prev",
      diff: { new: null, resolved: a },
    });
    expect(compareScans(scan(items, false, a), scan(items, false, b, 2)).vulns).toEqual({
      cut: "curr",
      diff: { new: b, resolved: null },
    });
  });
});
