// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import i18next from "i18next";
import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { I18nextProvider, initReactI18next } from "react-i18next";
import { describe, expect, it } from "vitest";

import type { DoneEvent } from "@/lib/api";
import en from "@/locales/en/common.json";
import ko from "@/locales/ko/common.json";

import { OverviewHeaderLines } from "./Overview";

// Server-side render, as the other component tests here do: the markup only.
async function render(el: ReactElement, lng: "en" | "ko" = "en"): Promise<string> {
  const i18n = i18next.createInstance();
  await i18n.use(initReactI18next).init({
    resources: { en: { common: en }, ko: { common: ko } },
    lng,
    defaultNS: "common",
    interpolation: { escapeValue: false },
  });
  return renderToStaticMarkup(createElement(I18nextProvider, { i18n }, el));
}

function result(extra: Record<string, unknown>): DoneEvent {
  return {
    ok: true,
    id: "app_1.0",
    results: [],
    sbom: { components: 3 },
    scanConfig: { source: "git-url", target: "https://example.com/acme/app.git" },
    ...extra,
  } as unknown as DoneEvent;
}

describe("OverviewHeaderLines", () => {
  it("says a result with no recorded mode is read as received, and drops its provenance", async () => {
    const html = await render(createElement(OverviewHeaderLines, { result: result({ modeRecorded: false }) }));
    expect(html).toContain('data-testid="mode-not-recorded"');
    expect(html).toContain(en.overview.modeNotRecorded);
    expect(html).not.toContain('data-testid="provenance"');
    const koHtml = await render(createElement(OverviewHeaderLines, { result: result({ modeRecorded: false }) }), "ko");
    expect(koHtml).toContain(ko.overview.modeNotRecorded);
  });

  it("shows the provenance and no received line for a recorded result or an older payload", async () => {
    for (const extra of [{ modeRecorded: true }, {}]) {
      const html = await render(createElement(OverviewHeaderLines, { result: result(extra) }));
      expect(html).not.toContain('data-testid="mode-not-recorded"');
      expect(html).toContain('data-testid="provenance"');
    }
  });

  it("shows no received line for a failed scan without an SBOM", async () => {
    const html = await render(createElement(OverviewHeaderLines, { result: result({ modeRecorded: false, sbom: null }) }));
    expect(html).not.toContain('data-testid="mode-not-recorded"');
  });
});
