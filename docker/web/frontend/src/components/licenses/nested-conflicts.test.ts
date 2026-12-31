// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import i18next from "i18next";
import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { I18nextProvider, initReactI18next } from "react-i18next";
import { describe, expect, it } from "vitest";

import { ComponentRow } from "@/components/components-table/ComponentRow";
import type { ComponentItem } from "@/lib/api";
import en from "@/locales/en/common.json";
import ko from "@/locales/ko/common.json";

import { Conflicts } from "./Conflicts";

// The same server-side render the src/components/primer tests use: no DOM, the
// markup only, which is enough to pin what a nested license conflict shows.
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

const HOLDER: ComponentItem = {
  name: "bundle",
  version: "1.0",
  group: "",
  purl: "pkg:npm/bundle@1.0",
  type: "library",
  licenses: ["MIT"],
  nestedLicenseConflict: [
    { name: "deep", version: "3.0", group: "", licenses: ["GPL-3.0-only"], verdict: "incompatible", why: "" },
    { name: "cond", version: "", group: "org.example", licenses: ["LGPL-2.1-only"], verdict: "conditional", why: "" },
  ],
};

const SHOWN = { version: true, type: false, scope: false, dependents: false, risk: false, license: true };

function row(isOpen: boolean): ReactElement {
  return createElement(ComponentRow, {
    item: HOLDER,
    rowKey: HOLDER.purl,
    index: 0,
    isOpen,
    onToggle: () => {},
    shown: SHOWN,
    eolFilter: false,
    outdatedFilter: false,
  });
}

describe("nested license conflicts in the conflict list", () => {
  it("lists each one under its verdict with the row that holds it", async () => {
    const html = await render(createElement(Conflicts, { components: [HOLDER], outbound: "Apache-2.0" }));
    expect(html).toContain('data-testid="license-conflicts"');
    expect(html).toContain("deep");
    expect(html).toContain("GPL-3.0-only");
    expect(html).toContain("Cannot be met");
    expect(html).toContain("Depends on how you ship");
    expect(html.match(/data-testid="license-conflict-nested-in"/g)).toHaveLength(2);
    expect(html).toContain("Inside bundle@1.0");
  });

  it("follows the picked tier by the nested component's own licenses", async () => {
    const strong = await render(
      createElement(Conflicts, { components: [HOLDER], outbound: "Apache-2.0", tier: "strong-copyleft" }),
    );
    expect(strong).toContain("GPL-3.0-only");
    expect(strong).not.toContain("LGPL-2.1-only");
    const permissive = await render(
      createElement(Conflicts, { components: [HOLDER], outbound: "Apache-2.0", tier: "permissive" }),
    );
    // The holder itself carries no conflict, so nothing is left to list.
    expect(permissive).toBe("");
  });

  it("says where it is in Korean too", async () => {
    const html = await render(createElement(Conflicts, { components: [HOLDER], outbound: "Apache-2.0" }), "ko");
    expect(html).toContain("bundle@1.0 안에 포함");
  });
});

describe("nested license conflicts on the component row", () => {
  it("names them in a label per verdict, the verdict in words", async () => {
    const html = await render(row(false));
    expect(html).toContain('data-testid="nested-license-conflict-incompatible"');
    expect(html).toContain('data-testid="nested-license-conflict-conditional"');
    expect(html).toContain("Contains license conflict (Cannot be met): deep@3.0");
    expect(html).toContain("Contains license conflict (Depends on how you ship): org.example/cond");
  });

  it("lists them with their verdicts in the open detail", async () => {
    const html = await render(row(true));
    expect(html).toContain("deep@3.0 (Cannot be met), org.example/cond (Depends on how you ship)");
  });
});
