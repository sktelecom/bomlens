// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

/**
 * The top-level groups of the locale files the offline review page carries. The
 * page holds both languages, so it keeps only what the review screen reads:
 * the rest of the app's strings would add about 220 KB to every page.
 * namespaces.test.ts keeps this list in step with the keys the screen asks for.
 */
export const OFFLINE_NAMESPACES = ["matches", "matchReview", "nav", "retry"] as const;
