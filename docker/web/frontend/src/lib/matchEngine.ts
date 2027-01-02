// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * Where the fingerprints of a scan with "Detect copied-in open source" go. The
 * server reports its own settings and the installed database (GET /match-engine);
 * this picks which one applies, in the order the scan itself uses: an address
 * wins, then a key, then the local match database.
 */
import type { MatchEngineStatus } from "./api";

export type MatchSourceKind =
  | "address"
  | "enteredKey"
  | "envKey"
  | "off"
  | "invalid"
  | "local"
  | "none"
  | "unavailable"
  | "default";

export function matchSourceKind(status: MatchEngineStatus, keyEntered: boolean): MatchSourceKind {
  if (status.address) return "address";
  if (keyEntered) return "enteredKey";
  if (status.envKey) return "envKey";
  if (status.engine === "off") return "off";
  if (status.engine === "invalid") return "invalid";
  switch (status.local?.state) {
    case "local":
      return "local";
    case "none":
      return "none";
    case "unavailable":
      return "unavailable";
    default:
      return "default";
  }
}

/**
 * True when an identification that found the service unavailable ran against the
 * local engine: the run record says "local", or "unavailable" when the engine did
 * not start. Either way nothing was sent to a service, and the text says so.
 */
export function usedLocalEngine(source: string | undefined): boolean {
  return source === "local" || source === "unavailable";
}
