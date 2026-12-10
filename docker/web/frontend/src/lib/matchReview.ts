// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/** What the source match review screens read from a scan result. */
import type { DoneEvent, MatchCounts } from "./api";

/** The order reasons are listed in: the ones that need the most work first. */
const REASONS = ["contest", "partial", "versions", "license", "copyleft"] as const;
export type MatchReason = (typeof REASONS)[number];

/** The review page in the UI language, falling back to the other one; null when
 *  the scan kept no page. */
export function reviewPage(result: DoneEvent, language: string): string | null {
  const pages = result.scanoss?.review;
  if (!pages) return null;
  const page = language.startsWith("ko") ? (pages.ko ?? pages.en) : (pages.en ?? pages.ko);
  return page ?? null;
}

/** Why the waiting matches wait, as `[reason, count]` for the reasons present. */
export function pendingReasons(counts: MatchCounts): Array<[MatchReason, number]> {
  return REASONS.filter((r) => counts.reasons[r] > 0).map((r) => [r, counts.reasons[r]]);
}

/** "x of y decided", once a decisions file has been applied; null before. */
export function progress(counts: MatchCounts): { done: number; total: number } | null {
  if (counts.decided === 0 || counts.total === 0) return null;
  return { done: Math.max(counts.total - counts.decide, 0), total: counts.total };
}

/** The reviewed SBOM the scan folder already holds, if one was made. */
export function reviewedSbomName(result: DoneEvent): string | null {
  return result.results.find((f) => f.name.endsWith("_bom.reviewed.json"))?.name ?? null;
}
