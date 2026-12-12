// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { createContext, useContext, useMemo } from "react";

import { appMatchSource, type MatchSource } from "@/lib/matchSource";

/** Set by the offline review page; the app leaves it empty and talks to its server. */
export const MatchSourceContext = createContext<MatchSource | null>(null);

export function useMatchSource(scanId: string): MatchSource {
  const given = useContext(MatchSourceContext);
  return useMemo(() => given ?? appMatchSource(scanId), [given, scanId]);
}
