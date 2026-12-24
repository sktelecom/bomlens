// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * Where the review screen reads and writes. The app talks to the web server
 * (`appMatchSource`); the offline review page keeps everything in the page and
 * the browser's storage (`lib/matchLocal.ts`). The screen holds one of these
 * instead of calling the server itself, so both run the same screen.
 */
import {
  applyMatchReview,
  carryMatchDecisions,
  importMatchDecisions,
  loadMatchCarry,
  loadMatchOrigin,
  loadMatchReview,
  loadMatchText,
  type MatchDecision,
  type MatchCarryOffer,
  type MatchDecisionSaved,
  type MatchOrigin,
  type MatchReviewData,
  type MatchReviewOutcome,
  type MatchReviewSummary,
  saveMatchDecision,
  undoMatchDecision,
} from "./api";

export type MatchImported = MatchReviewSummary & { added: number; skipped: number };
export type MatchCarried = Awaited<ReturnType<typeof carryMatchDecisions>>;
export type MatchApplied = Awaited<ReturnType<typeof applyMatchReview>>;

export interface MatchSource {
  /** The offline page: nothing is fetched, and no reviewed SBOM can be made here. */
  readonly offline: boolean;
  load(): Promise<MatchReviewOutcome<MatchReviewData>>;
  /** The text under a textKey or originKey; null when it cannot be read. */
  text(key: string): Promise<string | null>;
  origin(itemId: string, file: number, signal?: AbortSignal): Promise<MatchReviewOutcome<MatchOrigin>>;
  save(version: number, entry: MatchDecision): Promise<MatchReviewOutcome<MatchDecisionSaved>>;
  undo(version: number): Promise<MatchReviewOutcome<MatchDecisionSaved>>;
  importDecisions(text: string): Promise<MatchReviewOutcome<MatchImported>>;
  apply(version: number): Promise<MatchApplied>;
  /** The web app only: decisions of an earlier scan of the same project. The offline page has none. */
  carryOffer?(): Promise<MatchReviewOutcome<MatchCarryOffer>>;
  carry?(version: number, from: string): Promise<MatchCarried>;
}

/** The web server's review of one scan: each call is the request the screen made before. */
export function appMatchSource(scanId: string): MatchSource {
  return {
    offline: false,
    load: () => loadMatchReview(scanId),
    text: (key) => loadMatchText(scanId, key),
    origin: (itemId, file, signal) => loadMatchOrigin(scanId, itemId, file, signal),
    save: (version, entry) => saveMatchDecision(scanId, version, entry),
    undo: (version) => undoMatchDecision(scanId, version),
    importDecisions: (text) => importMatchDecisions(scanId, text),
    apply: (version) => applyMatchReview(scanId, version),
    carryOffer: () => loadMatchCarry(scanId),
    carry: (version, from) => carryMatchDecisions(scanId, version, from),
  };
}

/** Why an original file could not be fetched, as the server names it; anything else reads "other". */
export const ORIGIN_FAILURES = [
  "page", "disabled", "offline", "suspended", "upstream", "not_found", "too_large", "hash_mismatch", "blocked", "busy",
];

/** The text key that tells the reader why the original could not be fetched. */
export function originFailureKey(failure: string | null | undefined): string {
  return `matches.compare.fetch.${ORIGIN_FAILURES.includes(failure ?? "") ? failure : "other"}`;
}
