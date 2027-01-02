// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import type { MatchEngineStatus } from "./api";
import { matchSourceKind, usedLocalEngine } from "./matchEngine";

const base: MatchEngineStatus = { address: false, envKey: false, engine: "auto", local: null };

describe("matchSourceKind", () => {
  it("lets an address from the environment win over a key and the local database", () => {
    const s = { ...base, address: true, envKey: true, local: { state: "local" as const } };
    expect(matchSourceKind(s, true)).toBe("address");
  });

  it("uses a key entered in the form before a key from the environment", () => {
    expect(matchSourceKind({ ...base, envKey: true }, true)).toBe("enteredKey");
    expect(matchSourceKind({ ...base, envKey: true }, false)).toBe("envKey");
  });

  it("does not use the local database when a key is given", () => {
    const s = { ...base, local: { state: "local" as const, edition: "file", version: "2027.01" } };
    expect(matchSourceKind(s, true)).toBe("enteredKey");
    expect(matchSourceKind(s, false)).toBe("local");
  });

  it("reports off and an invalid setting before the installed database", () => {
    const local = { state: "local" as const };
    expect(matchSourceKind({ ...base, engine: "off", local }, false)).toBe("off");
    expect(matchSourceKind({ ...base, engine: "invalid", local }, false)).toBe("invalid");
  });

  it("tells an absent database from an unreadable one, and falls back to the default without a lookup", () => {
    expect(matchSourceKind({ ...base, local: { state: "none" } }, false)).toBe("none");
    expect(matchSourceKind({ ...base, local: { state: "unavailable" } }, false)).toBe("unavailable");
    expect(matchSourceKind(base, false)).toBe("default");
  });
});

describe("usedLocalEngine", () => {
  it("shows the local text for a run that used the engine and for one whose engine did not start", () => {
    expect(usedLocalEngine("local")).toBe(true);
    expect(usedLocalEngine("unavailable")).toBe(true);
  });

  it("keeps the general text for anything else", () => {
    expect(usedLocalEngine(undefined)).toBe(false);
    expect(usedLocalEngine("none")).toBe(false);
    expect(usedLocalEngine("off")).toBe(false);
  });
});
