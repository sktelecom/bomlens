// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { AI_DONE, AI_SBOM, DONE, SBOM } from "./fixtures";
import { waitForSettled } from "./settle";
import {
  captureMain,
  COMBOS,
  seedThemeLang,
  waitForMainSettled,
  type Lang,
  type Theme,
} from "./visual";

/**
 * Shell gates for the new UI behind `?ui=next`:
 *  - accessibility (axe) + visual regression for the idle home screen — now
 *    "Recent scans" (`#/`), with the "New scan" screen (`#/new`) covered
 *    separately — across light/dark × en/ko;
 *  - a stubbed end-to-end scan that proves the result content moved from tabs
 *    into the left-rail sections (Phase 1), with scan-type/data adaptation.
 *
 * Theme and language are seeded into localStorage before the app boots so each
 * combination is deterministic. Visual snapshots are tagged @visual and run in
 * the pinned Playwright container so pixels are stable.
 */

/** Open the idle home screen (Recent scans, `#/`). */
async function openShell(page: Page, theme: Theme, lang: Lang) {
  await seedThemeLang(page, theme, lang);
  await page.goto("/?ui=next");
  // The idle screens carry no section rail (it's per-scan now); the top bar is
  // the stable anchor that mounts with the shell.
  await page.getByRole("banner").waitFor();
}

/** Open the New scan screen (`#/new`) — the source tiles + settings pane. */
async function openNewScan(page: Page, theme: Theme, lang: Lang) {
  await seedThemeLang(page, theme, lang);
  await page.goto("/?ui=next#/new");
  // The settings pane mounts the project field on the New scan screen only.
  await page.locator("#project").waitFor();
}

for (const { theme, lang } of COMBOS) {
  test(`idle shell has no axe violations — ${theme}/${lang}`, async ({ page }) => {
    // The idle home is now Recent scans (`#/`). With no backend the list is
    // empty, so this also covers the Recent empty state + New scan CTA.
    await openShell(page, theme, lang);
    // Wait out the main fade-in: axe weighs opacity into contrast, so analysing
    // mid-fade (text at opacity < 1) reports false color-contrast violations.
    await waitForMainSettled(page);
    const results = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
      .analyze();
    expect(results.violations).toEqual([]);
  });

  test(`idle shell matches baseline — ${theme}/${lang} @visual`, async ({ page }) => {
    await openShell(page, theme, lang);
    await expect(page).toHaveScreenshot(`shell-idle-${theme}-${lang}.png`, {
      fullPage: true,
      animations: "disabled",
    });
  });
}

test("New scan screen has no axe violations", async ({ page }) => {
  await openNewScan(page, "light", "en");
  await waitForMainSettled(page); // see note above: avoid mid-fade contrast flake
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});

// The upload field only exists once an upload source is picked, so the New scan
// baseline above — which captures the screen in its default current-folder
// state — never sees it. Without this the dropzone had no pixel guard at all:
// its first baseline would be whatever it was told to be, and nothing would
// notice it drifting afterwards.
for (const { theme, lang } of COMBOS) {
  test(`upload dropzone matches baseline — ${theme}/${lang} @visual`, async ({ page }) => {
    await openNewScan(page, theme, lang);
    await page.getByTestId("source-zip-upload").click();
    await expect(page.getByTestId("dropzone")).toBeVisible();
    await captureMain(page, "upload-dropzone", theme, lang);
  });
}

test("New scan screen matches baseline — light/en @visual", async ({ page }) => {
  await openNewScan(page, "light", "en");
  await page.mouse.move(0, 0); // neutral pointer — avoid hover-state flake
  await expect(page).toHaveScreenshot("shell-new-light-en.png", {
    fullPage: true,
    animations: "disabled",
  });
});

test("AI model source is gated on the AIBOM image", async ({ page }) => {
  // Without the AIBOM image, the tile is locked (aria-disabled, with a visible
  // reason) rather than plain-disabled, so its reason is still announced.
  await openNewScan(page, "light", "en");
  await expect(page.getByRole("radio", { name: "AI model" })).toHaveAttribute(
    "aria-disabled",
    "true",
  );
  await expect(page.getByText("AI-model SBOMs need Docker", { exact: false })).toBeVisible();

  // With the AIBOM image, selecting it reveals the HuggingFace model id input.
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true, aibom: true }) }),
  );
  await page.reload();
  await page.locator("#project").waitFor();
  const tile = page.getByRole("radio", { name: "AI model" });
  await expect(tile).toBeEnabled();
  await tile.click();
  await expect(page.locator("#target")).toBeVisible();
  await expect(page.locator("#target")).toHaveAttribute("placeholder", /bert-base-uncased/);
});

test("New scan groups sources and switches the source-specific input", async ({ page }) => {
  await openNewScan(page, "light", "en");

  // The source picker offers the grouped tiles in one labelled radio group.
  const sources = page.getByRole("radiogroup", { name: "Source" });
  await expect(sources).toBeVisible();
  await expect(sources.getByRole("radio", { name: "Current folder" })).toBeVisible();
  await expect(sources.getByRole("radio", { name: "Docker image" })).toBeVisible();

  // Selecting the GitHub tile reveals the URL target input; Docker keeps it.
  await page.getByRole("radio", { name: "GitHub URL" }).click();
  await expect(page.locator("#target")).toBeVisible();
  await page.getByRole("radio", { name: "Docker image" }).click();
  await expect(page.locator("#target")).toBeVisible();

  // The action bar keeps the project field and the generate button.
  await expect(page.locator("#project")).toBeVisible();
  await expect(page.getByRole("button", { name: /Run scan/i })).toBeVisible();
});

test("Recent menu re-opens a past scan from the top bar", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scans", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify([
      { id: "demo_1.0", project: "demo", version: "1.0", components: 3, maxSeverity: "CRITICAL", isAiScan: false, generatedAt: 1700000000 },
    ]) }),
  );
  await page.route("**/scan?id=demo_1.0", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(DONE) }),
  );
  await page.goto("/?ui=next");

  // The top bar's Recent menu lists the past scan by project and version;
  // opening it and clicking the entry loads the result.
  await page.getByRole("banner").getByRole("button", { name: "Recent scans" }).click();
  const recent = page.getByRole("link", { name: /demo 1\.0/ });
  await expect(recent).toBeVisible();
  await recent.click();

  await expect(page.getByRole("link", { name: /^Overview/ })).toHaveAttribute("aria-current", "page");
  // The scan's two Critical/High findings, both fixable, counted on the row.
  const fixable = page
    .getByTestId("first-checks")
    .getByRole("listitem")
    .filter({ hasText: "Critical or High with a fixed version" });
  await expect(fixable).toBeVisible();
  await expect(fixable.getByText("2", { exact: true })).toBeVisible();
});
test("a project scanned twice shows how it moved", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  // Same project, two runs: 10 -> 13 components, HIGH -> CRITICAL. And a
  // project scanned once, which has nothing to compare against.
  await page.route("**/scans", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify([
      { id: "api_2.0", project: "api", version: "2.0", components: 13, maxSeverity: "CRITICAL", isAiScan: false, componentType: "application", generatedAt: 1700000200 },
      { id: "api_1.0", project: "api", version: "1.0", components: 10, maxSeverity: "HIGH", isAiScan: false, componentType: "application", generatedAt: 1700000100 },
      { id: "once_1.0", project: "once", version: "1.0", components: 5, maxSeverity: "LOW", isAiScan: false, componentType: "application", generatedAt: 1700000000 },
    ]) }),
  );
  await page.goto("/?ui=next");

  const newer = page.getByRole("row").filter({ hasText: "api @2.0" });
  await expect(newer).toContainText("+3");
  await expect(newer.getByText("Worse than the previous scan")).toBeAttached();

  // The first run of a project compares against nothing and says nothing —
  // a "0" there would read as "unchanged" rather than "not known".
  const first = page.getByRole("row").filter({ hasText: "api @1.0" });
  await expect(first).not.toContainText("+");
  const alone = page.getByRole("row").filter({ hasText: "once @1.0" });
  await expect(alone).not.toContainText("+");
});

test("Recent home renders the summary strip and the scan table", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/scans", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify([
      { id: "demo_1.0", project: "demo", version: "1.0", components: 3, maxSeverity: "CRITICAL", isAiScan: false, componentType: "application", generatedAt: 1700000000 },
      { id: "model_1.0", project: "model", version: "1.0", components: 1, maxSeverity: null, isAiScan: true, componentType: "machine-learning-model", generatedAt: 1700000100 },
    ]) }),
  );
  await page.goto("/?ui=next");

  // The home screen leads with the Recent heading and the three summary cards.
  await expect(page.getByRole("heading", { name: "Scan management" })).toBeVisible();
  await expect(page.getByText("Total scans")).toBeVisible();
  await expect(page.getByText("At risk")).toBeVisible();
  await expect(page.getByText("Projects")).toBeVisible();

  // Both stored scans appear as table rows (scoped to the `@version` table link,
  // distinct from the sidebar rail's `· version` link).
  await expect(page.getByRole("link", { name: /demo @1.0/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /model @1.0/ })).toBeVisible();
  // The AI row carries the AI-model type badge.
  await expect(page.getByText("AI model").first()).toBeVisible();
});

test("a submitted SBOM is typed as an SBOM, not as source", async ({ page }) => {
  // Both rows declare "application" as their root component type — the only
  // thing separating them is what the scan was pointed at. Reading the type
  // alone labelled the analyzed supplier document a Source scan, and the
  // result screen agreed with it.
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/scans", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify([
      { id: "vendor_2.0", project: "vendor", version: "2.0", components: 3, maxSeverity: "HIGH", isAiScan: false, componentType: "application", inputSource: "sbom-upload", generatedAt: 1700000200 },
      { id: "demo_1.0", project: "demo", version: "1.0", components: 3, maxSeverity: "CRITICAL", isAiScan: false, componentType: "application", inputSource: "current-dir", generatedAt: 1700000000 },
    ]) }),
  );
  await page.route("**/scan?id=vendor_2.0", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({
      ...DONE,
      id: "vendor_2.0",
      scanConfig: { source: "sbom-upload", target: "", sourceLabel: "vendor.cdx.json", project: "vendor", version: "2.0" },
    }) }),
  );
  await page.route("**/file**", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(SBOM) }),
  );
  await page.goto("/?ui=next");

  const table = page.getByRole("table");
  await expect(table.getByRole("row", { name: /vendor/ })).toContainText("SBOM");
  await expect(table.getByRole("row", { name: /demo/ })).toContainText("Source");

  // The result screen's subtitle reads from the same signal.
  await page.getByRole("link", { name: /vendor @2.0/ }).click();
  await expect(page.locator("main h1")).toBeVisible();
  await expect(page.getByText("SBOM analysis")).toBeVisible();
});

test("Recent home opens a past scan from the table row", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/scans", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify([
      { id: "demo_1.0", project: "demo", version: "1.0", components: 3, maxSeverity: "CRITICAL", isAiScan: false, componentType: "application", generatedAt: 1700000000 },
    ]) }),
  );
  await page.route("**/scan?id=demo_1.0", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(DONE) }),
  );
  await page.goto("/?ui=next");

  await page.getByRole("link", { name: /demo @1.0/ }).click();
  await expect(page.getByRole("link", { name: /^Overview/ })).toHaveAttribute("aria-current", "page");
  await expect.poll(() => page.evaluate(() => window.location.hash)).toBe("#/scan/demo_1.0");
});

test("Recent home deletes a scan from its row", async ({ page }) => {
  let deleted = false;
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/scans", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(deleted ? [] : [
      { id: "demo_1.0", project: "demo", version: "1.0", components: 3, maxSeverity: "CRITICAL", isAiScan: false, componentType: "application", generatedAt: 1700000000 },
    ]) }),
  );
  await page.route("**/scan-delete**", (r) => {
    deleted = true;
    return r.fulfill({ status: 200, body: "" });
  });
  await page.goto("/?ui=next");

  const row = page.getByRole("link", { name: /demo @1.0/ });
  await expect(row).toBeVisible();
  // The row menu's Delete asks first (dialog.spec covers the prompt itself);
  // confirming deletes the scan and the list refreshes to empty.
  await page.getByRole("button", { name: "More actions for demo 1.0" }).click();
  await page.getByRole("menuitem", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(row).toHaveCount(0);
  await expect(page.getByText("Generate your first SBOM")).toBeVisible();
});

test("Recent home empty state offers a New scan CTA", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/scans", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.goto("/?ui=next");

  await expect(page.getByText("Generate your first SBOM")).toBeVisible();
  // The CTA links to the New scan screen; following it lands there.
  const cta = page.getByRole("main").getByRole("link", { name: "New scan" });
  await expect(cta).toHaveAttribute("href", "#/new");
  await cta.click();
  await expect(page.locator("#project")).toBeVisible();
  await expect.poll(() => page.evaluate(() => window.location.hash)).toBe("#/new");
});

test("a deep link to a scan section restores that scan and section (open-in-new-tab)", async ({ page }) => {
  // Stub the past-scan endpoints, then open the section URL directly — as a new
  // tab would. The hash router must load the scan and select Components.
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scans", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify([
      { id: "demo_1.0", project: "demo", version: "1.0", components: 3, maxSeverity: "CRITICAL", isAiScan: false, generatedAt: 1700000000 },
    ]) }),
  );
  await page.route("**/scan?id=demo_1.0", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(DONE) }),
  );
  await page.route("**/file**", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(SBOM) }),
  );

  await page.goto("/?ui=next#/scan/demo_1.0/components");

  // Components is the active section, restored straight from the URL.
  await expect(page.getByRole("link", { name: /^Components/ })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("openssl", { exact: true }).first()).toBeVisible();

  // Section nav links carry hash hrefs so they open in a new tab.
  await expect(page.getByRole("link", { name: /^Vulnerabilities/ })).toHaveAttribute("href", "#/scan/demo_1.0/vulnerabilities");
  await expect(page.getByRole("link", { name: /^Overview/ })).toHaveAttribute("href", "#/scan/demo_1.0");
});

test("the rail spells out the way back to the scan list", async ({ page }) => {
  // The logo and the top bar's clock icon are unlabelled, so a result screen
  // needs a named exit. The rail carries both global links above its sections.
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scans", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify([
      { id: "demo_1.0", project: "demo", version: "1.0", components: 3, maxSeverity: "CRITICAL", isAiScan: false, generatedAt: 1700000000 },
    ]) }),
  );
  await page.route("**/scan?id=demo_1.0", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(DONE) }),
  );
  await page.route("**/file**", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(SBOM) }),
  );

  await page.goto("/?ui=next#/scan/demo_1.0");

  const rail = page.getByRole("navigation", { name: "Main" });
  // Real hash links, so both open in a new tab like every other rail row.
  await expect(rail.getByRole("link", { name: "New scan" })).toHaveAttribute("href", "#/new");
  const home = rail.getByRole("link", { name: "Scan management" });
  await expect(home).toHaveAttribute("href", "#/");

  await home.click();
  await expect(page.getByRole("heading", { name: "Scan management" })).toBeVisible();
});

test("an unknown scan id falls back to the Recent scans home screen", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scans", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  // A gone scan: /scan?id returns 404.
  await page.route("**/scan?id=**", (r) => r.fulfill({ status: 404, body: "" }));

  await page.goto("/?ui=next#/scan/missing_1.0/components");

  // Falls back to the idle Recent scans home screen and the hash resets to home.
  // The list is empty here, but the heading is shown either way.
  await expect(page.getByRole("heading", { name: "Scan management" })).toBeVisible();
  await expect.poll(() => page.evaluate(() => window.location.hash)).toBe("#/");
});

test("Scan running shows the pipeline stages while scanning", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  // Delay the stream so the running view is observable before the done event.
  await page.route("**/scan-stream**", async (r) => {
    await new Promise((res) => setTimeout(res, 2500));
    await r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(DONE)}\n\n` });
  });
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  // Running view: the headline and the pipeline stage stepper.
  await expect(page.getByText("Scanning…")).toBeVisible();
  await expect(page.getByText("Generate SBOM")).toBeVisible();
  await expect(page.getByText("Security", { exact: true })).toBeVisible();

  const axe = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(axe.violations).toEqual([]);

  // The scan then completes into the result sections.
  await expect(page.getByRole("link", { name: /^Overview/ })).toBeVisible();
});

test("a failed scan surfaces the error with recovery actions", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  // Connection drops with no `done` — the stranded "Scan failed" case (a launch
  // failure or dropped stream), which lands on the Scan-running error view.
  await page.route("**/scan-stream**", (r) => r.abort());
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  // The failure is surfaced in an alert with a way out, not a bare log.
  const alert = page.getByRole("alert");
  await expect(alert).toBeVisible();
  // The current-folder source carries no upload token, so retry is offered…
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
  // …alongside an always-available New scan escape hatch.
  await expect(
    page.getByRole("main").getByRole("link", { name: "New scan" }),
  ).toHaveAttribute("href", "#/new");
});

// Regression: a scan started from `#/new` that fails leaves the hash at
// `#/new` (the router deliberately does not clear the failure just because the
// hash didn't move — see NextApp's routeRef comment). Clicking a "New scan"
// control in that state is then a same-hash `<a href="#/new">` click, which
// fires no `hashchange`, so the reset has to happen on click, not on
// navigation. Covers the error card and the always-visible TopBar button; both
// wire the same reset callback as the Sidebar link below.
test("New scan recovers a stranded failure even though the hash never left #/new", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scan-stream**", (r) => r.abort());
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
  await expect(page.getByRole("alert")).toBeVisible();
  expect(await page.evaluate(() => window.location.hash)).toBe("#/new");

  // The error card's own CTA resets the form despite the unchanged hash.
  await page.getByRole("main").getByRole("link", { name: "New scan" }).click();
  await expect(page.locator("#project")).toHaveValue("");
  await expect(page.getByRole("alert")).toHaveCount(0);

  // Fail the same way again, then recover via the TopBar's button instead —
  // it is rendered outside <main> and stays visible through the failure view.
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
  await expect(page.getByRole("alert")).toBeVisible();
  await page.getByRole("banner").getByRole("link", { name: "New scan" }).click();
  await expect(page.locator("#project")).toHaveValue("");
  await expect(page.getByRole("alert")).toHaveCount(0);
});

// Same stranded-hash bug, but for a scan that completes with a failure result
// (rather than a dropped stream) and no `id` — so the section screen (with the
// Sidebar) is what's showing when the hash is still stuck at `#/new`.
test("Sidebar's New scan recovers a stranded failure result", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({
      contentType: "text/event-stream",
      body: `event: done\ndata: ${JSON.stringify({ ...DONE, ok: false, id: undefined })}\n\n`,
    }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  // No id on the done event → the hash is never moved off #/new, but the
  // failed result still renders the section screen (with the rail).
  await expect(page.getByRole("status")).toHaveText("Scan failed");
  expect(await page.evaluate(() => window.location.hash)).toBe("#/new");

  await page
    .getByRole("navigation")
    .getByRole("link", { name: "New scan" })
    .click();
  await page.locator("#project").waitFor();
  await expect(page.locator("#project")).toHaveValue("");
});

// server.py sets errorMessage on the done event (not a separate error event)
// when a scan fails with no other classification: its own [ERROR] block from
// the log. A `done` event -- ok or not -- always moves the app off ScanRunning
// and onto the section screen (the small badge next to the heading is the
// only other place a failure shows there), so this is Overview's own banner,
// not ScanRunning's.
test("a scan that fails with the scanner's own [ERROR] text shows it on the Overview failure banner", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  const errorMessage =
    "[ERROR] The dependency resolver failed and the fallback scan found none of the project's declared dependencies.";
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({
      contentType: "text/event-stream",
      body: `event: done\ndata: ${JSON.stringify({ ...DONE, ok: false, id: undefined, errorMessage })}\n\n`,
    }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  await expect(page.getByRole("status")).toHaveText("Scan failed");
  await expect(page.getByRole("alert").getByText(errorMessage, { exact: false })).toBeVisible();
  // The generic fallback body must not show alongside the specific text.
  await expect(page.getByText("Something went wrong before the scan could complete")).toHaveCount(0);

  const axe = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(axe.violations).toEqual([]);
});

// Same as above, in dark mode: the "Scan failed" badge's text-risk-critical-fg
// is a different (lighter) value there (see index.css's .dark block), so this
// checks it is not only the light-mode value that clears AA.
test("the Overview failure banner and Scan failed badge pass contrast in dark mode too", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("sbom.theme", "dark"));
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  const errorMessage = "[ERROR] The dependency resolver failed.";
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({
      contentType: "text/event-stream",
      body: `event: done\ndata: ${JSON.stringify({ ...DONE, ok: false, id: undefined, errorMessage })}\n\n`,
    }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  await expect(page.getByRole("status")).toHaveText("Scan failed");
  await expect(page.getByRole("alert").getByText(errorMessage, { exact: false })).toBeVisible();

  const axe = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(axe.violations).toEqual([]);
});

// The same failure, but with no errorMessage at all (the server had nothing
// [ERROR]-shaped to show, e.g. the scanner just exited 1 with no such line):
// the generic fallback body shows instead, same copy as ScanRunning's own.
test("a scan that fails with no [ERROR] text falls back to the generic banner body", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({
      contentType: "text/event-stream",
      body: `event: done\ndata: ${JSON.stringify({ ...DONE, ok: false, id: undefined, errorMessage: null })}\n\n`,
    }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  await expect(
    page.getByRole("alert").getByText("Something went wrong before the scan could complete"),
  ).toBeVisible();
});

// The subtitle under the result heading names what was scanned. It lives inside
// the screenshot baselines, but pixels are the wrong guard for wording: a short
// phrase edit stays under the diff tolerance, so the baselines kept an outdated
// subtitle for three merges without a single check failing. Assert the text.
const SUBTITLES: Array<[string, Record<string, unknown>, string]> = [
  ["a container image", { componentType: "container" }, "Container image"],
  ["a firmware image", { componentType: "firmware" }, "Firmware"],
  ["a root filesystem", { componentType: "operating-system" }, "Root filesystem"],
  ["a source tree", { componentType: "application" }, "Source"],
  // No root type to read: say SBOM rather than guess at something finer.
  ["an SBOM with no root type", { componentType: null }, "SBOM"],
];

for (const [label, sbomOver, expected] of SUBTITLES) {
  test(`the result subtitle names ${label}`, async ({ page }) => {
    await page.route("**/capabilities", (r) =>
      r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
    );
    await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
    await page.route("**/file**", (r) =>
      r.fulfill({ contentType: "application/json", body: JSON.stringify(SBOM) }),
    );
    await page.route("**/scan-stream**", (r) =>
      r.fulfill({
        contentType: "text/event-stream",
        body: `event: done\ndata: ${JSON.stringify({ ...DONE, sbom: { ...DONE.sbom, ...sbomOver } })}\n\n`,
      }),
    );
    await page.goto("/?ui=next#/new");
    await page.fill("#project", "demo");
    await page.fill("#version", "1.0");
    await page.getByTestId("run-scan").click();
    await page.locator("main h1").waitFor();

    // The scan type sits on the one-line meta row above the section title.
    await expect(page.getByTestId("result-kind")).toHaveText(expected);
  });
}

test("global search routes to a component with the term applied", async ({ page }) => {
  await stubAndRun(page);
  await expect(page.getByRole("link", { name: /^Overview/ })).toBeVisible();

  const box = page.getByTestId("global-search");
  await box.click();
  await box.fill("openssl");
  // The popover lists the matching component; pick it (the CVE row starts "CVE-").
  await page.getByRole("listbox").getByRole("option", { name: /^openssl/ }).click();

  // Lands on Components, filtered to openssl (the transitive zlib is gone).
  await expect(page.getByRole("link", { name: /^Components/ })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();
  await expect(page.getByText("zlib", { exact: true })).toHaveCount(0);
});

test("global search is reachable and usable by keyboard alone", async ({ page }) => {
  await stubAndRun(page);
  await expect(page.getByRole("link", { name: /^Overview/ })).toBeVisible();

  const box = page.getByTestId("global-search");
  // Landing on a section moves focus to its heading (NextApp's section-change
  // effect); let that settle before testing where focus goes next.
  await waitForMainSettled(page);
  await page.keyboard.press("ControlOrMeta+k");
  await expect(box).toBeFocused();

  // The query goes in with fill rather than keystrokes: the heading-focus
  // effect can land between two keypresses and take the rest of the word with
  // it. What this test is about — reaching the box, walking the list, choosing
  // without a mouse — is unaffected.
  await box.fill("openssl");
  await expect(box).toBeFocused();
  const listbox = page.getByRole("listbox");
  await expect(listbox).toBeVisible();
  // Closed combobox has no active option until the user arrows into the list.
  await expect(box).not.toHaveAttribute("aria-activedescendant", /./);

  await page.keyboard.press("ArrowDown");
  const first = listbox.getByRole("option").first();
  await expect(first).toHaveAttribute("aria-selected", "true");
  const activeId = await box.getAttribute("aria-activedescendant");
  expect(activeId).toBe(await first.getAttribute("id"));

  await page.keyboard.press("Enter");
  await expect(page.getByRole("link", { name: /^Components/ })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();
});

test("arrow keys cross the component/CVE boundary and wrap", async ({ page }) => {
  await stubAndRun(page);
  const box = page.getByTestId("global-search");
  await box.click();
  // "ssl" matches the openssl component and the CVE row that names it, so the
  // list spans both groups.
  await box.fill("ssl");
  const options = page.getByRole("listbox").getByRole("option");
  const count = await options.count();
  expect(count).toBeGreaterThan(1);

  await page.keyboard.press("ArrowDown");
  await expect(options.first()).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("ArrowUp");
  // Up from the first wraps to the last, which lives in the other group.
  await expect(options.nth(count - 1)).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("End");
  await expect(options.nth(count - 1)).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("Home");
  await expect(options.first()).toHaveAttribute("aria-selected", "true");

  // Escape closes without navigating.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("listbox")).toHaveCount(0);
  await expect(page.getByRole("link", { name: /^Overview/ })).toHaveAttribute(
    "aria-current",
    "page",
  );
});

test("open search popover has no axe violations", async ({ page }) => {
  await stubAndRun(page);
  const box = page.getByTestId("global-search");
  await box.click();
  await box.fill("ssl");
  await expect(page.getByRole("listbox")).toBeVisible();
  await page.keyboard.press("ArrowDown");
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});

test("cancelling a running scan returns to New scan", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  // Hold the stream open so the running view (and its Cancel button) is present.
  await page.route("**/scan-stream**", async (r) => {
    await new Promise((res) => setTimeout(res, 5000));
    await r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(DONE)}\n\n` });
  });
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  await expect(page.getByText("Scanning…")).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();
  // Cancelling drops what the scan found, so it asks first.
  await page.getByRole("alertdialog").getByRole("button", { name: "Cancel scan" }).click();
  // Cancel drops back to the New scan screen.
  await expect(
    page.getByRole("heading", { name: "What do you want to scan?" }),
  ).toBeVisible();
});

async function stubAndRun(page: Page, theme: Theme = "light", lang: Lang = "en") {
  await seedThemeLang(page, theme, lang);
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/file**", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(SBOM) }),
  );
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(DONE)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
}

test("scan results render in the rail sections, adapted to scan type", async ({ page }) => {
  await stubAndRun(page);

  // Result sections appear in the rail; AI-only ones stay hidden for a SOURCE scan.
  await expect(page.getByRole("link", { name: /^Overview/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /^Components/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /^Vulnerabilities/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /^Dependencies/ }).first()).toBeVisible();
  await expect(page.getByRole("link", { name: /^Source tree/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /^Artifacts/ })).toBeVisible();
  await expect(page.getByRole("navigation").getByRole("link", { name: /Models & datasets/ })).toHaveCount(0);
  await expect(page.getByRole("navigation").getByRole("link", { name: /Conformance check/ })).toHaveCount(0);

  // Overview leads; switching to Components shows the table content.
  await page.getByRole("link", { name: /^Components/ }).first().click();
  await expect(page.getByRole("link", { name: /^Components/ })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("openssl", { exact: true }).first()).toBeVisible();

  // Vulnerabilities section shows the CVE rows.
  await page.getByRole("link", { name: /^Vulnerabilities/ }).first().click();
  await expect(page.getByText("CVE-2024-0001").first()).toBeVisible();
});

test("end-of-life surfaces as a KPI tile, a badge and a filter chip", async ({ page }) => {
  // A scan whose SBOM flagged an end-of-life component (openssl, also
  // vulnerable → at-risk) alongside a still-supported one (zlib).
  const EOL_DONE = {
    ...DONE,
    sbom: {
      components: 2,
      eolCount: 1,
      atRiskCount: 1,
      componentList: [
        { name: "openssl", version: "3.0.0", group: "", purl: "pkg:github/openssl/openssl", type: "library", licenses: ["Apache-2.0"], scope: "direct", maxSeverity: "CRITICAL", vulnCount: 1, eol: "true", eolDate: "2023-09-11" },
        { name: "zlib", version: "1.2.0", group: "", purl: "pkg:github/madler/zlib", type: "library", licenses: ["Zlib"], scope: "transitive", eol: "false" },
      ],
    },
  };
  await seedThemeLang(page, "light", "en");
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/file**", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify(SBOM) }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(EOL_DONE)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  // The Overview lists it under "Needs attention", with the at-risk hint, and
  // the row opens Components already filtered to the end-of-life components.
  const tile = page.getByTestId("needs-attention").getByRole("link", { name: /1 component past end of life/ });
  await expect(tile).toBeVisible();
  await expect(tile).toContainText("1 also vulnerable");
  await expect(tile).toHaveAttribute("href", /#\/scan\/[^/]+\/components\?eol=1$/);
  await tile.click();
  await expect(page.getByRole("link", { name: /^Components/ })).toHaveAttribute("aria-current", "page");

  // The EOL component says since when; the filter is already on, so the line leaves out the words it repeats.
  await expect(page.getByText("since 2023-09-11", { exact: true })).toBeVisible();

  // The link already applied the filter: only end-of-life rows are listed.
  await page.getByRole("button", { name: /^Filters/ }).click();
  await expect(page.getByRole("menuitemcheckbox", { name: "End of life" })).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press("Escape");
  await expect(page.getByText("openssl", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("zlib", { exact: true })).toHaveCount(0);
});

test("the overview names the components carrying the most risk", async ({ page }) => {
  await stubAndRun(page);

  // The counts alone never named a component. The overview has no components
  // table, so a component name appearing here is this block naming it.
  await expect(page.getByText("Highest risk components")).toBeVisible();
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();

  // A row opens the vulnerabilities that made it the worst one.
  await page.getByText("openssl", { exact: true }).click();
  await expect(page.getByRole("link", { name: /^Vulnerabilities/ })).toHaveAttribute(
    "aria-current",
    "page",
  );
});

test("a scan with nothing against any component shows no risk block", async ({ page }) => {
  // Padding the block with clean components would imply a ranking the data
  // does not support, so it is absent rather than empty.
  const CLEAN = {
    ...DONE,
    security: null,
    sbom: {
      components: 1,
      componentList: [
        { name: "flask", version: "2.0", group: "", purl: "pkg:pypi/flask@2.0", type: "library", licenses: ["BSD-3-Clause"] },
      ],
    },
  };
  await seedThemeLang(page, "light", "en");
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(CLEAN)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  // The scan landed on the overview (its license axis is there) and the block is not.
  await expect(page.getByTestId("license-panel")).toBeVisible();
  await expect(page.getByText("Highest risk components")).toHaveCount(0);
});

test("Overview leads with needs-attention and jumps into sections", async ({ page }) => {
  await stubAndRun(page);

  // Both critical/high findings (1+1) have a fixed version, so the first-checks
  // row already counts them and needs-attention does not repeat the figure.
  await expect(page.getByRole("link", { name: /critical or high vulnerabilities/ })).toHaveCount(0);
  const attention = page.getByTestId("first-checks").getByRole("link", { name: /Critical or High with a fixed version/ });
  await expect(attention).toBeVisible();
  await attention.click();
  await expect(page.getByRole("link", { name: /^Vulnerabilities/ })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("CVE-2024-0001").first()).toBeVisible();

  // Back to Overview; a jump card navigates into Components.
  await page.getByRole("link", { name: /^Overview/ }).first().click();
  await page.getByRole("link", { name: /^Components/ }).first().click();
  await expect(page.getByRole("link", { name: /^Components/ })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();
});

test("Overview severity bar routes into filtered Vulnerabilities", async ({ page }) => {
  await stubAndRun(page);
  await expect(page.getByRole("link", { name: /^Overview/ })).toBeVisible();

  // Click the High band in the Overview severity axis.
  await page.getByRole("link", { name: "1 High" }).first().click();

  // Lands on Vulnerabilities filtered to HIGH — the HIGH CVE stays, the CRITICAL one is gone.
  await expect(page.getByRole("link", { name: /^Vulnerabilities/ })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("CVE-2024-0002")).toBeVisible();
  await expect(page.getByText("CVE-2024-0001")).toHaveCount(0);
});

test("Overview license bar routes into filtered Licenses", async ({ page }) => {
  await stubLicensesAndRun(page);
  await expect(page.getByRole("link", { name: /^Overview/ })).toBeVisible();

  // LIC_DONE is 2 review-needed + 1 permissive (MIT); click the Permissive band.
  await page.getByRole("link", { name: "Permissive 1" }).first().click();

  // Lands on Licenses filtered to permissive — the AI-restrictive review card is
  // gone, and the classification band stays selected so the filter is visible.
  await expect(page.getByRole("link", { name: /^Licenses/ })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("License review needed")).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Permissive 1" }).first(),
  ).toHaveAttribute("aria-pressed", "true");
});

test("dependency graph is labelled and the tree view is keyboard-reachable", async ({ page }) => {
  await stubAndRun(page);
  await page.getByRole("navigation").locator('a[href$="/dependencies"]').first().click();

  // The canvas region carries an accessible label (it's a visual; the tree is
  // the keyboard path).
  await expect(page.getByRole("img", { name: /Dependency graph/ })).toBeVisible();

  // The Tree toggle is a real button: focus it and activate with the keyboard.
  const tree = page.getByTestId("deps-view-tree");
  await tree.focus();
  await expect(tree).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("treeitem", { name: /^openssl/ })).toBeVisible();
});

test("section navigation moves focus to the section heading", async ({ page }) => {
  await stubAndRun(page);
  // Switching sections from the rail should move focus onto the new section's
  // heading, so keyboard/screen-reader users follow the content.
  await page.getByRole("navigation").locator('a[href$="/components"]').first().click();
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();
  await expect(page.locator("main h1")).toBeFocused();
});

test("overview has no axe violations", async ({ page }) => {
  await stubAndRun(page);
  await expect(page.getByTestId("first-checks")).toBeVisible();
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});

// A second scan of the same project ("demo"), earlier than DONE, with a
// smaller and different component/vulnerability set: curl is gone in DONE
// (removed), openssl and readline are new to DONE (added), zlib moved from
// 1.1.0 to DONE's 1.2.0 (version-changed), and the one CVE here (curl) isn't
// in DONE's list (resolved) while DONE's two CVEs aren't in this one (new).
const PREV_DONE = {
  ok: true,
  mode: "SOURCE",
  id: "demo_0.9",
  results: [{ name: "demo_0.9_bom.json", size: 80 }],
  security: {
    CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 1, UNKNOWN: 0, TOTAL: 1,
    vulnerabilities: [
      { id: "CVE-2024-0003", severity: "LOW", pkg: "curl", installed: "7.80.0", fixed: "7.81.0", title: "minor issue" },
    ],
  },
  conformance: null,
  sbom: {
    components: 2,
    componentList: [
      { name: "zlib", version: "1.1.0", group: "", purl: "pkg:github/madler/zlib", type: "library", licenses: ["Zlib"] },
      { name: "curl", version: "7.80.0", group: "", purl: "pkg:generic/curl@7.80.0", type: "library", licenses: ["MIT"] },
    ],
  },
};

const RECENT_WITH_PREVIOUS = [
  { id: "demo_1.0", project: "demo", version: "1.0", components: 3, maxSeverity: "CRITICAL", isAiScan: false, componentType: null, inputSource: null, generatedAt: 2000 },
  { id: "demo_0.9", project: "demo", version: "0.9", components: 2, maxSeverity: "LOW", isAiScan: false, componentType: null, inputSource: null, generatedAt: 1000 },
];

async function stubAndRunWithPreviousScan(page: Page, theme: Theme = "light", lang: Lang = "en") {
  await seedThemeLang(page, theme, lang);
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scans", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(RECENT_WITH_PREVIOUS) }),
  );
  await page.route("**/scan?id=demo_0.9", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(PREV_DONE) }),
  );
  await page.route("**/file**", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(SBOM) }),
  );
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(DONE)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
}

test("Overview shows what changed since the previous scan of the same project", async ({ page }) => {
  await stubAndRunWithPreviousScan(page);
  await expect(page.locator("main h1")).toBeVisible();

  // The component/vulnerability breakdown loads in a second pass (it needs
  // the previous scan's full lists); wait past the "computing" placeholder,
  // which never contains the "·" separator the ready summary always does.
  const compSummary = page.getByTestId("comp-change-summary");
  const vulnSummary = page.getByTestId("vuln-change-summary");
  await expect(compSummary).toContainText("·");
  await expect(vulnSummary).toContainText("·");

  await expect(compSummary).toHaveText("2 new · 1 removed · 1 updated");
  await expect(vulnSummary).toHaveText("2 new · 1 resolved");

  // The counts alone don't say which components or CVEs moved; opening each
  // disclosure names them.
  await compSummary.click();
  const details = page.getByTestId("comp-change-details");
  await expect(details.getByRole("link", { name: /^openssl\s+3\.0\.0$/ })).toBeVisible();
  await expect(details.getByRole("link", { name: /^readline\s+8\.2$/ })).toBeVisible();
  await expect(details.getByRole("link", { name: /^curl\s+7\.80\.0$/ })).toBeVisible();
  await expect(details.getByRole("link", { name: /^zlib\s+moved from 1\.1\.0 to 1\.2\.0$/ })).toBeVisible();
  await expect(page.getByTestId("comp-diff-all-link")).toBeVisible();

  await vulnSummary.click();
  const vdetails = page.getByTestId("vuln-change-details");
  await expect(vdetails.getByRole("link", { name: /^CVE-2024-0001\s+openssl$/ })).toBeVisible();
  await expect(vdetails.getByRole("link", { name: /^CVE-2024-0002\s+zlib/ })).toBeVisible();
  await expect(vdetails.getByRole("link", { name: /^CVE-2024-0003\s+curl/ })).toBeVisible();
  await expect(page.getByTestId("vuln-diff-all-link")).toBeVisible();
});

test("Overview comparison card's names jump into the filtered section", async ({ page }) => {
  await stubAndRunWithPreviousScan(page);
  await expect(page.locator("main h1")).toBeVisible();
  await page.getByTestId("comp-change-summary").click();

  const openssl = page.getByTestId("comp-change-details").getByRole("link", { name: /^openssl\s+3\.0\.0$/ });
  await expect(openssl).toHaveAttribute("href", /#\/scan\/.*\/components\?q=openssl$/);

  // Keyboard focus lands on the link and stays visible (focus-visible ring,
  // not outline: none with nothing to replace it): a reader tabbing through
  // this list needs to see where they are.
  await openssl.focus();
  await expect(openssl).toBeFocused();
  // Scoped to the new list, not the whole page: this fixture's severity-trend
  // text has its own axe coverage below.
  const axe = await new AxeBuilder({ page })
    .include('[data-testid="comp-change-details"]')
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(axe.violations).toEqual([]);

  await openssl.click();
  await expect(page.getByRole("link", { name: /^Components/ })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();
  await expect(page.getByText("readline", { exact: true })).toHaveCount(0);

  await page.goto("/?ui=next#/new");
  await stubAndRunWithPreviousScan(page);
  await page.getByTestId("vuln-change-summary").click();
  const cve = page.getByTestId("vuln-change-details").getByRole("link", { name: /^CVE-2024-0001\s+openssl$/ });
  await expect(cve).toHaveAttribute("href", /#\/scan\/.*\/vulnerabilities\?q=CVE-2024-0001$/);
  await cve.click();
  await expect(page.getByRole("link", { name: /^Vulnerabilities/ })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("CVE-2024-0001").first()).toBeVisible();
  await expect(page.getByText("CVE-2024-0002")).toHaveCount(0);
});

test("Overview comparison card's severity trend text has no axe violations", async ({ page }) => {
  // Regression guard: this card's "Higher" severity text used the
  // graphical text-risk-high token instead of text-risk-high-fg and failed
  // WCAG AA contrast in light mode (3.56:1, needs 4.5:1); severityDir "up" on
  // this fixture is what put that text on the page at all. Full-page, not
  // scoped: this also covers the comparison card's diff-name links (their own
  // contrast/underline fix is tested separately, above).
  await stubAndRunWithPreviousScan(page);
  await expect(page.locator("main h1")).toBeVisible();
  await expect(page.getByTestId("comparison").getByText("Higher", { exact: true })).toBeVisible();
  const axe = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(axe.violations).toEqual([]);
});

test("Overview warns when the SBOM degraded to syft (disk space)", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  const degraded = { ...DONE, sbom: { ...DONE.sbom, sbomToolDegraded: "disk-space" } };
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(degraded)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  // The degraded banner explains the thin graph and how to fix it.
  await expect(page.getByText("Direct dependencies only", { exact: false })).toBeVisible();
  await expect(page.getByText(/docker system prune/)).toBeVisible();

  const axe = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(axe.violations).toEqual([]);
});

test("Overview warns when the SBOM degraded to syft (scan tool crash)", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  const degraded = { ...DONE, sbom: { ...DONE.sbom, sbomToolDegraded: "cdxgen-crash" } };
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(degraded)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  // The crash-specific banner, not the generic fallback body, and no tool
  // name or raw error text in it.
  await expect(page.getByText(/crashed while resolving/)).toBeVisible();
  await expect(page.getByText("cdxgen", { exact: false })).toHaveCount(0);

  const axe = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(axe.violations).toEqual([]);
});

test("Overview says the dependency analysis gave no result (cdxgen-unavailable)", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  const degraded = { ...DONE, sbom: { ...DONE.sbom, sbomToolDegraded: "cdxgen-unavailable" } };
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(degraded)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  // cdxgen-unavailable covers a scan with no Docker access and a cdxgen run
  // that left no SBOM, so Docker is named only as a condition, and the tool
  // not at all.
  await expect(page.getByText(/gave no result, so this SBOM was built from its manifests only/)).toBeVisible();
  await expect(page.getByText(/If the scan could not reach Docker/)).toBeVisible();
  await expect(page.getByText("cdxgen", { exact: false })).toHaveCount(0);

  const axe = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(axe.violations).toEqual([]);
});

test("Overview explains an .npmrc setting refused the install (npmrc-refused)", async ({ page }) => {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  const degraded = { ...DONE, sbom: { ...DONE.sbom, sbomToolDegraded: "npmrc-refused" } };
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(degraded)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  // The .npmrc-specific advice, not the generic fallback body.
  await expect(page.getByText(/setting in the project's \.npmrc/)).toBeVisible();
  await expect(page.getByText(/HTTPS_PROXY and SBOM_EXTRA_CA_CERTS/)).toBeVisible();

  const axe = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(axe.violations).toEqual([]);
});

// Result-section visuals run across light/dark × en/ko. The setup navigates and
// waits on language-agnostic anchors — section links by href, the Tree toggle by
// test id, and data values (package names, scores, licence ids) that don't
// translate — so the same flow drives every locale.
// The comparison card is conditional on a previous scan of the same project,
// which the plain overview baseline below never has, so it never appears
// there. A dedicated fixture covers the card on its own.
for (const { theme, lang } of COMBOS) {
  test(`overview comparison card matches baseline: ${theme}/${lang} @visual`, async ({ page }) => {
    await stubAndRunWithPreviousScan(page, theme, lang);
    await expect(page.locator("main h1")).toBeVisible();
    const compSummary = page.getByTestId("comp-change-summary");
    const vulnSummary = page.getByTestId("vuln-change-summary");
    await expect(compSummary).toContainText("·");
    // Captured open: the names are the point of this card, not just the counts.
    await compSummary.click();
    await vulnSummary.click();
    await expect(page.getByTestId("comp-diff-all-link")).toBeVisible();
    await captureMain(page, "overview-comparison", theme, lang);
  });
}

// One mapped step id (renders translated) and one not yet in pipelineSteps.ts
// (renders as-is): the fallback is the point, a step id shipped before its
// label lands here must still show something instead of nothing or breaking.
const PIPELINE_FAILED_DONE = {
  ...DONE,
  sbom: { ...DONE.sbom, pipelineStepsFailed: ["enrich-cpe", "some-future-step"] },
};

async function stubAndRunPipelineFailed(page: Page, theme: Theme = "light", lang: Lang = "en") {
  await seedThemeLang(page, theme, lang);
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/file**", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(SBOM) }),
  );
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({
      contentType: "text/event-stream",
      body: `event: done\ndata: ${JSON.stringify(PIPELINE_FAILED_DONE)}\n\n`,
    }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
}

test("Overview shows which post-process steps failed, unmapped ids included", async ({ page }) => {
  await stubAndRunPipelineFailed(page);
  await expect(page.locator("main h1")).toBeVisible();
  const banner = page.getByTestId("pipeline-steps-failed");
  await expect(banner).toBeVisible();
  await expect(banner).toContainText("CPE identifier enrichment");
  await expect(banner).toContainText("some-future-step");
});

// pipelineStepsFailed comes straight from the SBOM's own metadata, which on
// an --analyze run is a document a supplier submitted, untrusted input. The
// banner must render it as text, not markup: a step id built to look like a
// tag must show up as the literal string, not run or get parsed as HTML.
test("Overview renders an SBOM-supplied step id as literal text, not markup", async ({ page }) => {
  const XSS_DONE = {
    ...DONE,
    sbom: { ...DONE.sbom, pipelineStepsFailed: ["<script>window.__xss = true</script>"] },
  };
  await seedThemeLang(page, "light", "en");
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/file**", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(SBOM) }),
  );
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(XSS_DONE)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  const banner = page.getByTestId("pipeline-steps-failed");
  await expect(banner).toContainText("<script>window.__xss = true</script>");
  expect(await page.evaluate(() => (window as unknown as { __xss?: boolean }).__xss)).toBeUndefined();
});

// Same failed-pipeline-step fact, shown in two places (Overview and the
// conformance panel) and two document origins (a scan the reader ran, an
// ANALYZE run against a document someone else supplied, the `_input.json`
// result entry is what a real ANALYZE run always writes, see inputSbomFileName).
// A supplied document can't be re-scanned, so its hint must not say so.
const SELF_SCAN_PIPELINE_DONE = {
  ...DONE,
  sbom: { ...DONE.sbom, pipelineStepsFailed: ["enrich-cpe"], pipelineStepsFailedMore: 2 },
  conformance: {
    result: "pass",
    format: "CycloneDX",
    checks: [{ id: "timestamp", label: "Timestamp present", required: true, status: "pass", detail: "1 found" }],
    pipelineStepsFailed: ["enrich-cpe"],
    pipelineStepsFailedMore: 2,
  },
};
const SUPPLIED_PIPELINE_DONE = {
  ...SELF_SCAN_PIPELINE_DONE,
  mode: "ANALYZE",
  results: [...DONE.results, { name: "demo_1.0_input.json", size: 100 }],
};

async function stubAndRunWithDone(page: Page, done: unknown, lang: "en" | "ko" = "en") {
  await seedThemeLang(page, "light", lang);
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/file**", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify(SBOM) }),
  );
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(done)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "demo");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
}

test("pipeline-steps-failed note suggests re-scanning for a scan the reader ran, in Overview and Conformance", async ({ page }) => {
  await stubAndRunWithDone(page, SELF_SCAN_PIPELINE_DONE);
  await expect(page.locator("main h1")).toBeVisible();
  const overviewBanner = page.getByTestId("pipeline-steps-failed");
  await expect(overviewBanner).toContainText("Re-scan to retry");
  await expect(overviewBanner).not.toContainText("Ask the supplier");

  await page.getByRole("navigation").locator('a[href$="/conformance"]').first().click();
  const confBanner = page.getByTestId("conformance-pipeline-steps-failed");
  await expect(confBanner).toBeVisible();
  await expect(confBanner).toContainText("analysis step(s) failed while this SBOM was generated");
  await expect(confBanner).not.toContainText("Ask the supplier");
});

test("pipeline-steps-failed note suggests asking the supplier for a supplied SBOM, in Overview and Conformance", async ({ page }) => {
  await stubAndRunWithDone(page, SUPPLIED_PIPELINE_DONE);
  await expect(page.locator("main h1")).toBeVisible();
  const overviewBanner = page.getByTestId("pipeline-steps-failed");
  await expect(overviewBanner).toContainText("Ask the supplier to regenerate");
  await expect(overviewBanner).not.toContainText("Re-scan to retry");

  await page.getByRole("navigation").locator('a[href$="/conformance"]').first().click();
  const confBanner = page.getByTestId("conformance-pipeline-steps-failed");
  await expect(confBanner).toBeVisible();
  await expect(confBanner).toContainText("analysis step(s) failed while this SBOM was generated");
  await expect(confBanner).toContainText("Ask the supplier to regenerate");
});

// A report from before pipelineStepsFailed existed on the conformance JSON
// reads as an absent key (server.py defaults it to [] / 0), so the note must
// not render at all, not render empty.
test("the conformance panel shows no pipeline-steps-failed note when the report predates the field", async ({ page }) => {
  await stubAiAndRun(page);
  await page.getByRole("navigation").locator('a[href$="/conformance"]').first().click();
  await expect(page.getByText("CycloneDX", { exact: true })).toBeVisible();
  await expect(page.getByTestId("conformance-pipeline-steps-failed")).toHaveCount(0);
  for (const id of ["conformance-empty-result", "conformance-no-licenses", "conformance-license-coverage"]) {
    await expect(page.getByTestId(id)).toHaveCount(0);
  }
});

// Result-quality signals: a "pass" verdict cannot say the scan found nothing or
// that no component declares a license, so the panel warns and downgrades the
// verdict badge. Reports without the fields (above) show neither.
const QUALITY_CONFORMANCE = {
  result: "pass",
  format: "CycloneDX",
  checks: [{ id: "timestamp", label: "Timestamp present", required: true, status: "pass", detail: "1 found" }],
};

test("the conformance panel warns on an empty result and does not show a plain pass", async ({ page }) => {
  await stubAndRunWithDone(page, {
    ...DONE,
    conformance: {
      ...QUALITY_CONFORMANCE,
      softwareComponentCount: 0,
      emptyResult: true,
      licenseCoverage: { declared: 0, total: 0, pct: null },
    },
  });
  await expect(page.locator("main h1")).toBeVisible();
  await page.getByRole("navigation").locator('a[href$="/conformance"]').first().click();
  await expect(page.getByTestId("conformance-empty-result")).toContainText("No software components were found");
  await expect(page.getByText("Pass, see the note below")).toBeVisible();
  await expect(page.getByTestId("conformance-license-coverage")).toHaveCount(0);
});

test("the conformance panel warns when no component declares a license and shows the figure", async ({ page }) => {
  await stubAndRunWithDone(page, {
    ...DONE,
    conformance: {
      ...QUALITY_CONFORMANCE,
      softwareComponentCount: 157,
      emptyResult: false,
      licenseCoverage: { declared: 0, total: 157, pct: 0 },
    },
  });
  await expect(page.locator("main h1")).toBeVisible();
  await page.getByRole("navigation").locator('a[href$="/conformance"]').first().click();
  const note = page.getByTestId("conformance-no-licenses");
  await expect(note).toContainText("No component declares a license");
  await expect(note).toContainText("0/157 (0%)");
  await expect(page.getByText("Pass, see the note below")).toBeVisible();
});

test("the conformance panel does not say 'no license' when one component declares one", async ({ page }) => {
  await stubAndRunWithDone(page, {
    ...DONE,
    conformance: {
      ...QUALITY_CONFORMANCE,
      softwareComponentCount: 157,
      emptyResult: false,
      licenseCoverage: { declared: 1, total: 157, pct: 0 },
    },
  });
  await expect(page.locator("main h1")).toBeVisible();
  await page.getByRole("navigation").locator('a[href$="/conformance"]').first().click();
  await expect(page.getByTestId("conformance-license-coverage")).toHaveCount(0); // a healthy figure is not repeated in the summary
  await expect(page.getByTestId("conformance-no-licenses")).toHaveCount(0);
});

test("the conformance panel points a supplied document's empty result at the supplier", async ({ page }) => {
  await stubAndRunWithDone(page, {
    ...DONE,
    mode: "ANALYZE",
    results: [...DONE.results, { name: "demo_1.0_input.json", size: 100 }],
    conformance: { ...QUALITY_CONFORMANCE, softwareComponentCount: 0, emptyResult: true },
  });
  await expect(page.locator("main h1")).toBeVisible();
  await page.getByRole("navigation").locator('a[href$="/conformance"]').first().click();
  await expect(page.getByTestId("conformance-empty-result")).toContainText("Ask the supplier");
});

test("the conformance panel shows its warning in Korean", async ({ page }) => {
  await stubAndRunWithDone(
    page,
    {
      ...DONE,
      conformance: { ...QUALITY_CONFORMANCE, softwareComponentCount: 0, emptyResult: true },
    },
    "ko",
  );
  await expect(page.locator("main h1")).toBeVisible();
  await page.getByRole("navigation").locator('a[href$="/conformance"]').first().click();
  await expect(page.getByTestId("conformance-empty-result")).toContainText("소프트웨어 컴포넌트를 찾지 못했습니다");
  await expect(page.getByText("통과, 아래 안내 확인 필요")).toBeVisible();
});

test("the conformance panel keeps a plain pass and shows only the figure for healthy license coverage", async ({ page }) => {
  await stubAndRunWithDone(page, {
    ...DONE,
    conformance: {
      ...QUALITY_CONFORMANCE,
      softwareComponentCount: 39,
      emptyResult: false,
      licenseCoverage: { declared: 39, total: 39, pct: 100 },
    },
  });
  await expect(page.locator("main h1")).toBeVisible();
  await page.getByRole("navigation").locator('a[href$="/conformance"]').first().click();
  await expect(page.getByTestId("conformance-license-coverage")).toHaveCount(0);
  await expect(page.getByTestId("conformance-no-licenses")).toHaveCount(0);
  await expect(page.getByTestId("conformance-empty-result")).toHaveCount(0);
  await expect(page.getByText("Pass", { exact: true })).toBeVisible();
});

for (const { theme, lang } of COMBOS) {
  test(`overview pipeline-failed banner matches baseline: ${theme}/${lang} @visual`, async ({ page }) => {
    await stubAndRunPipelineFailed(page, theme, lang);
    await expect(page.locator("main h1")).toBeVisible();
    await expect(page.getByTestId("pipeline-steps-failed")).toBeVisible();
    await captureMain(page, "overview-pipeline-failed", theme, lang);
  });
}

for (const { theme, lang } of COMBOS) {
  test(`overview section matches baseline — ${theme}/${lang} @visual`, async ({ page }) => {
    await stubAndRun(page, theme, lang);
    // The result Overview renders its h1 only once loaded (locale-agnostic anchor).
    await expect(page.locator("main h1")).toBeVisible();
    await captureMain(page, "overview", theme, lang);
  });
}

// The same model in the shape the scanner writes for a model scan: the model is
// the document's own component and components[] holds only the datasets it
// references. Kept beside the components[] shape rather than replacing it — the
// visual baselines run on the original, and both shapes must render the card.
const AI_SBOM_ROOT_MODEL = {
  bomFormat: "CycloneDX",
  specVersion: "1.7",
  metadata: { component: AI_SBOM.components[0] },
  components: [
    { type: "data", "bom-ref": "d1", name: "bookcorpus", version: "d917559b" },
    { type: "data", "bom-ref": "d2", name: "wikipedia", version: "97a0b052" },
  ],
};

async function stubAiAndRun(
  page: Page,
  theme: Theme = "light",
  lang: Lang = "en",
  sbom: unknown = AI_SBOM,
) {
  await seedThemeLang(page, theme, lang);
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/file**", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify(sbom) }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(AI_DONE)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "model");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
}

test("AI scan exposes Models & Datasets with the model card", async ({ page }) => {
  await stubAiAndRun(page);
  await expect(page.getByRole("navigation").getByRole("link", { name: /Models & datasets/ })).toBeVisible();
  await page.getByRole("navigation").getByRole("link", { name: /Models & datasets/ }).click();

  await expect(page.getByText("bert-base-uncased").first()).toBeVisible();
  await expect(page.getByText("bert", { exact: true })).toBeVisible(); // architecture
  await expect(page.getByText("fill-mask")).toBeVisible(); // task
  await expect(page.getByText("bookcorpus").first()).toBeVisible();
  await expect(page.getByText("wikipedia").first()).toBeVisible();

  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});

test("the model card renders when the model is the document's own component", async ({ page }) => {
  await stubAiAndRun(page, "light", "en", AI_SBOM_ROOT_MODEL);
  await page.getByRole("navigation").getByRole("link", { name: /Models & datasets/ }).click();

  await expect(page.getByText("bert-base-uncased").first()).toBeVisible();
  await expect(page.getByText("fill-mask")).toBeVisible();
  await expect(page.getByText("bookcorpus").first()).toBeVisible();
  await expect(page.getByText("wikipedia").first()).toBeVisible();
});

for (const { theme, lang } of COMBOS) {
  test(`models section matches baseline — ${theme}/${lang} @visual`, async ({ page }) => {
    await stubAiAndRun(page, theme, lang);
    await page.getByRole("navigation").locator('a[href$="/models"]').first().click();
    await expect(page.getByText("bert-base-uncased").first()).toBeVisible();
    await captureMain(page, "models", theme, lang);
  });
}

test("AI scan exposes G7 conformance with present/advisory split", async ({ page }) => {
  await stubAiAndRun(page);
  // The coverage figure surfaces before entering the section: as the rail badge
  // and as the overview jump-card value (both from conformanceCount).
  // The badge counts the mandatory checks — the ones that decide the verdict —
  // so it means the same thing on every scan. It used to show G7 coverage here
  // and all-check passes elsewhere, two answers to two different questions.
  await expect(page.getByRole("navigation").getByRole("link", { name: /Conformance check/ })).toContainText("1/1");
  // A pair is not a plain count: the navigation says which kind of number it is.
  await expect(page.getByTestId("nav-count-conformance")).toHaveAttribute(
    "title",
    "Mandatory checks passed, out of the mandatory checks measured",
  );
  // A screen reader hears the pair spelled out.
  await expect(page.getByRole("link", { name: /1 of 1 mandatory checks passed/ })).toBeVisible();
  await expect(page.getByTestId("nav-count-conformance")).toContainText("1/1");
  await page.getByRole("navigation").getByRole("link", { name: /Conformance check/ }).click();

  // Coverage of the baseline itself: 6 of the 8 auto-covered elements are
  // present. It counts every G7 check, so a filter must not change it.
  await expect(page.getByText("6/8 present")).toBeVisible();
  // How the rest split by what a reader can do about them: two the scan could
  // fill, one only a person can settle. These are the filter chips, over the
  // whole document rather than one baseline, and they replace the per-card
  // "advisory / need review" counts that said the same thing three times.
  await expect(page.getByRole("button", { name: /^Can be fixed \(\d+\)$/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Needs a person \(\d+\)$/ })).toBeVisible();
  // The element no scan can settle carries a provenance badge with the chip's
  // own word, and lives under the chip that says so.
  await page.getByRole("button", { name: /^Needs a person \(\d+\)$/ }).click();
  await expect(page.locator("main li").getByText("Needs a person", { exact: true }).first()).toBeVisible();
  // The All tab shows every check again, grouped into its clusters. The
  // groups fold, and an unfiltered panel opens only the ones holding something
  // to act on, so open them all for the assertions below.
  await page.getByRole("button", { name: /^All \(\d+\)$/ }).click();
  await page
    .locator("main details")
    .evaluateAll((els) => els.forEach((e) => ((e as HTMLDetailsElement).open = true)));
  await expect(page.getByText("Models", { exact: true }).first()).toBeVisible();
  // Base checks are split out under their own heading.
  await expect(page.getByText("Format conformance")).toBeVisible();
  // The 2026 minimum elements are their own block, grouped by cluster, and their
  // rows carry what every other registry row carries: a provenance badge, the
  // fill-in fragment, the note for what a person has to establish. They used to
  // render as three bare lines inside the format list, because the row only did
  // any of that for ids beginning "g7-".
  await expect(page.getByText("2026 SBOM minimum elements")).toBeVisible();
  await expect(page.getByText("Practices and processes")).toBeVisible();
  await expect(page.getByText("What to establish:")).toBeVisible();
  await expect(page.getByText("Establish that the SBOM lists every component.")).toBeVisible();
  // The verdict line leads the panel, so what blocks the SBOM is not at the end
  // of a page that runs to twelve thousand pixels on an AI scan.
  await expect(page.getByRole("main").getByText(/mandatory check/)).toBeVisible();
  // A met element is one line: title, badge, figure. Its description and the
  // values that satisfied it are still there, folded, because a reader who has
  // already been told the element is met is not reading either again. Forty of
  // them open by default is what made the page long enough to be a problem.
  const met = page.getByRole("listitem").filter({ hasText: "SBOM timestamp" }).first();
  await expect(met.getByText("SBOM timestamp is the date")).toHaveCount(0);
  const unmet = page.getByRole("listitem").filter({ hasText: "SBOM generation context" }).first();
  await expect(unmet.getByText(/lifecycle phase|생성/)).toBeVisible();
  await expect(page.getByText("Model license — openness (weight/architecture/data/training)")).toBeVisible();

  // Regulatory crosswalk sub-block (from conformance.regulatoryCrosswalk). Exact,
  // The framework row opens to the requirements it counted. The elements were
  // already in the payload and nothing read them, so the table stated four
  // numbers and left the reader to work out which requirement each one was.
  const fwRow = page.locator("details", { has: page.getByText("EU AI Act: Annex IV technical documentation") }).first();
  await fwRow.getByRole("group").or(fwRow).first().click();
  await expect(fwRow.getByRole("listitem").first()).toBeVisible();
  // so it matches the block heading and not the panel intro, which also mentions
  // the regulatory crosswalk.
  await expect(page.getByText("Regulatory crosswalk", { exact: true })).toBeVisible();
  await expect(page.getByText("EU AI Act: Annex IV technical documentation").first()).toBeVisible();
  await expect(page.getByText("AI Framework Act (Korea)").first()).toBeVisible();
  await expect(page.getByText("Annex IV(1)").first()).toBeVisible(); // a mapped regulation ref

  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});

// The AI summary card leads the Overview for an AI scan — the entry point into
// Models & datasets and Conformance, not a replacement for either. It rolls up
// the model risk verdict (from aiProfile.riskAssessment), the G7 headline and
// the regulatory crosswalk (both via lib/conformance's profileCard), so a
// reader sees "this model needs review" before opening either section.
test("the AI summary card leads the Overview with the risk verdict, G7 and crosswalk tiles", async ({ page }) => {
  await stubAiAndRun(page);

  const card = page.getByTestId("ai-summary");
  await expect(card).toBeVisible();
  await expect(card.getByText("bert-base-uncased")).toBeVisible();
  await expect(card.getByText("Conditional use").first()).toBeVisible(); // header badge + tile value both say it
  await expect(card.getByText("Model risk verdict")).toBeVisible();
  await expect(card.getByText(/1 condition/)).toBeVisible();
  await expect(card.getByText(/2 license/)).toBeVisible(); // licenseReview.total folded into the tile
  await expect(card.getByText("A non-commercial clause allows internal testing only.")).toBeVisible();
  await expect(card.getByText("G7 minimum elements", { exact: true })).toBeVisible();
  await expect(card.getByText("6 of 8 present")).toBeVisible();
  await expect(card.getByText("Regulatory coverage")).toBeVisible();
  await expect(card.getByText("Guidance, not legal advice.")).toBeVisible();

  // The card itself is axe-clean on the Overview it leads. (The Conformance
  // panel it links into has its own axe coverage above, exercised through its
  // own filter states — this test's job is the card, not that panel.)
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);

  // The two links jump straight into the sections this card summarizes — a
  // section switch (hash change), not a page scroll.
  const modelsLink = card.getByRole("link", { name: "View model details" });
  const conformanceLink = card.getByRole("link", { name: "View conformance checks" });
  await expect(modelsLink).toHaveAttribute("href", /\/models$/);
  await expect(conformanceLink).toHaveAttribute("href", /\/conformance$/);

  // The section it leads into is unaffected — Models & datasets and the
  // Conformance panel still render their own full detail.
  await conformanceLink.click();
  await expect(page.getByText("6/8 present")).toBeVisible();
});

test("the AI summary card omits the G7 and crosswalk tiles without an AI profile", async ({ page }) => {
  const bare = { ...AI_DONE, aiProfile: null };
  await seedThemeLang(page, "light", "en");
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/file**", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify(AI_SBOM) }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(bare)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "model");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();

  // The card itself never disappears for an AI scan — it falls back to the
  // model/dataset count line instead of the G7 and crosswalk tiles.
  const card = page.getByTestId("ai-summary");
  await expect(card).toBeVisible();
  await expect(card.getByText("G7 minimum elements", { exact: true })).toHaveCount(0);
  await expect(card.getByText("Regulatory coverage")).toHaveCount(0);
  await expect(card.getByRole("link", { name: "View model details" })).toBeVisible();
});

// The navigation is a fixed width, so a label plus its count has a hard budget.
// "SBOM conformance" overran it once and rendered as "SBOM conforma…". Nothing
// else would catch that: it clips (or wraps) silently, and the section
// screenshots crop to <main>.
//
// This fixture's badges are narrow (6/8), so every badge is first widened to the
// widest shape a real scan produces — a two-digit pair like 13/16, seen on the
// demo's own conformance count. Testing the labels against the badges that
// happen to be in the fixture would pass while the app clips.
const WIDEST_BADGE = "13/16";

for (const lang of ["en", "ko"] as const) {
  test(`rail labels survive the widest count badge — ${lang}`, async ({ page }) => {
    await stubAiAndRun(page, "light", lang);
    await page.getByRole("navigation").locator('a[href$="/conformance"]').first().waitFor();

    // A label that does not fit either clips or wraps onto a second line, or
    // runs into its count; all three overrun the budget.
    const { checked, overrun } = await page.evaluate((badge) => {
      for (const b of document.querySelectorAll('[data-testid^="nav-count-"]')) {
        b.textContent = badge;
      }
      // Read a layout property to flush the mutations before measuring.
      void document.body.offsetHeight;
      const labels = [...document.querySelectorAll<HTMLElement>("nav [data-nav-label]")];
      const bad = labels
        .filter((s) => {
          const range = document.createRange();
          range.selectNodeContents(s);
          const rects = [...range.getClientRects()];
          const lines = new Set(rects.map((r) => Math.round(r.top))).size;
          const right = Math.max(...rects.map((r) => r.right));
          const link = s.closest("a")!;
          const count = link.querySelector<HTMLElement>('[data-testid^="nav-count-"]');
          const limit = count ? count.getBoundingClientRect().left : link.getBoundingClientRect().right;
          return lines > 1 || right > limit;
        })
        .map((s) => s.textContent ?? "");
      return { checked: labels.length, overrun: bad };
    }, WIDEST_BADGE);
    // The selector found the labels at all: an empty match would pass vacuously.
    expect(checked).toBeGreaterThanOrEqual(5);
    expect(overrun).toEqual([]);
  });
}

// A conformance report that has G7 checks but no crosswalk (a plain re-open of
// an older AI scan, or a non-AI SBOM path): the crosswalk sub-block does not
// render — only the G7 and format checks do. (The AI summary card lives on the
// Overview now, not this panel; see the summary-card tests above.)
test("conformance without a crosswalk omits the crosswalk sub-block", async ({ page }) => {
  await seedThemeLang(page, "light", "en");
  const bare = {
    ...AI_DONE,
    aiProfile: null,
    conformance: { result: AI_DONE.conformance.result, format: AI_DONE.conformance.format, checks: AI_DONE.conformance.checks },
  };
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/file**", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify(AI_SBOM) }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(bare)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "model");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
  await page.getByRole("navigation").getByRole("link", { name: /Conformance check/ }).click();

  // The G7 section still renders (proves we reached the conformance panel)…
  await expect(page.getByText("6/8 present")).toBeVisible();
  // …but the crosswalk sub-block is not present.
  // Exact — the panel intro mentions the regulatory crosswalk, so a substring
  // match would find it even when the crosswalk block itself is absent.
  await expect(page.getByText("Regulatory crosswalk", { exact: true })).toHaveCount(0);
});

for (const { theme, lang } of COMBOS) {
  test(`conformance section matches baseline — ${theme}/${lang} @visual`, async ({ page }) => {
    await stubAiAndRun(page, theme, lang);
    await page.getByRole("navigation").locator('a[href$="/conformance"]').first().click();
    // "6/8" and the CycloneDX label are the same in every locale. Scoped to
    // <main> — the rail's conformance badge carries the same 6/8 figure.
    // The summary box is named for the format; wait on that heading by role, as
    // a text match can also find a tooltip or the intro line.
    await expect(page.getByRole("heading", { level: 2, name: "CycloneDX" })).toBeVisible();
    await expect(page.locator("main").getByText(/6\s*\/\s*8/)).toBeVisible();
    // <main> mounts with `animate-fade-in` (translateY(4px) -> 0) on every section
    // switch. With `animations: "disabled"`, Playwright freezes the transform to a
    // non-deterministic frame, so the whole tall section is sometimes captured 4px
    // low — a constant ~3% diff. Wait for main's own animations to finish so the
    // transform has settled to translateY(0) before the screenshot.
    await captureMain(page, "conformance", theme, lang);
  });
}

// A scan with AI-restrictive licenses, for the Licenses review section.
const LIC_DONE = {
  ok: true,
  mode: "ANALYZE",
  id: "lic_1.0",
  results: [{ name: "lic_1.0_bom.json", size: 100 }],
  security: null,
  conformance: null,
  sbom: {
    components: 4,
    componentList: [
      { name: "some-llama-model", version: "1", group: "", purl: "", type: "machine-learning-model", licenses: ["LLaMA-3.1"], licenseReview: "behavioral-use" },
      { name: "some-nc-dataset", version: "1", group: "", purl: "", type: "data", licenses: ["CC-BY-NC-4.0"], licenseReview: "non-commercial" },
      { name: "ordinary-lib", version: "1", group: "", purl: "", type: "library", licenses: ["MIT"] },
      // A copyleft row, so the distribution's tier colouring and its badge are
      // in this section's baseline. The others are AI-restrictive or permissive
      // and all render neutral, which left the flagged styling uncovered.
      { name: "copyleft-lib", version: "1", group: "", purl: "", type: "library", licenses: ["GPL-3.0-only"] },
    ],
  },
};

async function stubLicensesAndRun(page: Page, theme: Theme = "light", lang: Lang = "en") {
  await seedThemeLang(page, theme, lang);
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(LIC_DONE)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "lic");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
}

test("Licenses section flags AI-restrictive licenses for review", async ({ page }) => {
  await stubLicensesAndRun(page);
  await page.getByRole("link", { name: /^Licenses/ }).first().click();

  await expect(page.getByText("License review needed")).toBeVisible();
  await expect(page.getByText("Behavioral-use")).toBeVisible();
  await expect(page.getByText("Non-commercial")).toBeVisible();
  await expect(page.getByText("some-llama-model")).toBeVisible();
  await expect(page.getByText("some-nc-dataset")).toBeVisible();
  // The section names the licenses it counted — the rail badge promises that
  // number, so the list has to be here and not one section away.
  const distribution = page.getByRole("list", { name: "Licenses" });
  for (const id of ["LLaMA-3.1", "CC-BY-NC-4.0", "MIT", "GPL-3.0-only"]) {
    await expect(distribution.getByText(id, { exact: true })).toBeVisible();
  }

  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});

test("Licenses section lists what each license asks of you and never guesses", async ({ page }) => {
  await stubLicensesAndRun(page);
  await page.getByRole("link", { name: /^Licenses/ }).first().click();

  const card = page.getByTestId("license-obligations");
  await expect(card.getByText("What each license asks of you")).toBeVisible();
  const row = (id: string) => card.locator("li", { has: page.getByText(id, { exact: true }) }).first();
  // GPL-3.0-only resolves through the -only form to the GPL-3.0 conditions.
  await expect(row("GPL-3.0-only").getByText("Disclose source")).toBeVisible();
  await expect(row("MIT").getByText("Keep copyright and license notice")).toBeVisible();
  // Licenses outside the data set are marked, not filled in.
  await expect(row("LLaMA-3.1").getByText("Needs checking")).toBeVisible();
  await expect(row("CC-BY-NC-4.0").getByText("Needs checking")).toBeVisible();
  await expect(card.getByText(/not a legal determination/)).toBeVisible();

  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});

test("a classification narrows the license distribution, and a license opens its components", async ({ page }) => {
  await stubLicensesAndRun(page);
  await page.getByRole("link", { name: /^Licenses/ }).first().click();

  const distribution = page.getByRole("list", { name: "Licenses" });
  await expect(distribution.getByRole("listitem")).toHaveCount(4);

  // Picking a classification has to change what is listed — LIC_DONE has one
  // strong-copyleft component, so only GPL-3.0-only survives.
  await page.getByRole("button", { name: "Strong copyleft 1" }).first().click();
  await expect(distribution.getByRole("listitem")).toHaveCount(1);
  await expect(distribution.getByText("GPL-3.0-only", { exact: true })).toBeVisible();

  // The row leads to that license's components, with the filter applied.
  await distribution.getByRole("link").first().click();
  await expect(page.getByRole("link", { name: /^Components/ })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(page.getByText("copyleft-lib", { exact: true })).toBeVisible();
  await expect(page.getByText("ordinary-lib", { exact: true })).toHaveCount(0);
});

// A scan whose SBOM carries a known-malicious package. The Overview must lead
// with it and the component row must carry the badge — neither is covered by a
// screenshot, since the attention list and the table sit at different scroll
// positions.
const MALICIOUS_DONE = {
  ok: true,
  mode: "SOURCE",
  id: "mal_1.0",
  results: [{ name: "mal_1.0_bom.json", size: 100 }],
  security: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0, TOTAL: 1, vulnerabilities: [
    { id: "CVE-2024-9999", severity: "CRITICAL", pkg: "honest", installed: "2.0", fixed: "2.1", title: "flaw" },
  ] },
  conformance: null,
  sbom: {
    components: 2,
    maliciousCount: 1,
    componentList: [
      { name: "evil", version: "1.0", group: "", purl: "pkg:npm/evil@1.0", type: "library", licenses: ["MIT"], malicious: true, maliciousId: "MAL-2024-1", maliciousSource: "osv.dev@2026-01-02" },
      { name: "honest", version: "2.0", group: "", purl: "pkg:npm/honest@2.0", type: "library", licenses: ["MIT"], maxSeverity: "CRITICAL", vulnCount: 1 },
    ],
  },
};

async function stubMaliciousAndRun(page: Page) {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(MALICIOUS_DONE)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "mal");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
}

test("Overview leads with malicious packages, above critical vulnerabilities", async ({ page }) => {
  await stubMaliciousAndRun(page);

  const attention = page.getByTestId("needs-attention").locator("li a");
  // Ordering is the assertion: a package already running in the build outranks
  // a vulnerability waiting to be patched.
  await expect(attention.first()).toContainText(/known-malicious/i);
  await expect(attention.first()).toContainText(/remove and rotate/i);

  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});

test("Components table badges the malicious package", async ({ page }) => {
  await stubMaliciousAndRun(page);
  await page.getByRole("link", { name: /^Components/ }).first().click();

  const row = page.locator("main li, main tr").filter({ hasText: "evil" }).first();
  // Spelled out in words, so the badge does not rely on colour alone.
  await expect(row.getByText("Malicious package")).toBeVisible();
  // The honest component keeps its severity and gains no malicious badge.
  await expect(page.locator("main").getByText("Malicious package")).toHaveCount(1);
});

// A scan that declared an outbound license, so the conflict check ran. The
// verdicts here are the ones the scanner produces (see license-flags.jq); this
// fixture pins how the section presents them.
const CONFLICT_DONE = {
  ok: true,
  mode: "SOURCE",
  id: "conf_1.0",
  results: [{ name: "conf_1.0_bom.json", size: 100 }],
  security: null,
  conformance: null,
  sbom: {
    components: 3,
    outboundLicense: "Apache-2.0",
    conflictCounts: { incompatible: 1, conditional: 1, unknown: 0, compatible: 1 },
    componentList: [
      { name: "gpl-dep", version: "1", group: "", purl: "", type: "library", licenses: ["GPL-3.0-only"], licenseConflict: "incompatible", licenseConflictWhy: "Distributing a combined work requires the whole work to be offered under the copyleft license." },
      { name: "epl-dep", version: "1", group: "", purl: "", type: "library", licenses: ["EPL-2.0"], licenseConflict: "conditional", licenseConflictWhy: "File-level reciprocity: check how you link and distribute." },
      { name: "mit-dep", version: "1", group: "", purl: "", type: "library", licenses: ["MIT"], licenseConflict: "compatible", licenseConflictWhy: "Both are permissive." },
    ],
  },
};

async function stubConflictAndRun(page: Page) {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(CONFLICT_DONE)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "conf");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
}

// The conflict block sits below the fold of the licenses screenshot, so the
// visual baseline cannot police it — these assertions are what guard it.
test("Licenses section lists outbound-license conflicts worst first", async ({ page }) => {
  await stubConflictAndRun(page);
  await page.getByRole("link", { name: /^Licenses/ }).first().click();

  // The heading names the license the dependencies were judged against, so the
  // reader knows what "conflict" is relative to.
  await expect(page.getByText("Conflicts with your outbound license (Apache-2.0)")).toBeVisible();

  // Worst first, and the verdict is spelled out in words — the badge colour is
  // never the only carrier of meaning.
  const badges = page.locator("main").getByText(/Cannot be met|Depends on how you ship/);
  await expect(badges.first()).toHaveText("Cannot be met");
  await expect(page.getByText("gpl-dep")).toBeVisible();
  await expect(
    page.getByText("Distributing a combined work requires the whole work"),
  ).toBeVisible();

  // A compatible dependency is not listed: the block is what needs a look.
  await expect(page.locator("main").getByText("mit-dep")).toHaveCount(0);

  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});

// Real sentences from docker/lib/license-compat.json, as the scanner records
// them: the UI recognises these and shows them in the UI language.
const WHY_WEAK =
  "File- or library-level reciprocity: changes to the dependency stay under its license, and static linking adds obligations. Distributing your own code under the permissive license is still fine.";
const WHY_UNKNOWN = "The dependency's license was not recognised.";

/** 25 licenses, one component each, plus three that conflict with Apache-2.0. */
const MANY_LICENSES_DONE = {
  ok: true,
  mode: "SOURCE",
  id: "many_1.0",
  results: [{ name: "many_1.0_bom.json", size: 100 }],
  security: null,
  conformance: null,
  sbom: {
    components: 28,
    outboundLicense: "Apache-2.0",
    conflictCounts: { incompatible: 0, conditional: 2, unknown: 1, compatible: 25 },
    componentList: [
      ...Array.from({ length: 25 }, (_, i) => ({
        name: `lib-${i}`, version: "1", group: "", purl: "", type: "library",
        licenses: [`LicenseRef-L${String(i).padStart(2, "0")}`], licenseConflict: "compatible",
      })),
      { name: "lgpl-a", version: "1", group: "", purl: "", type: "library", licenses: ["LGPL-2.1-only"], licenseConflict: "conditional", licenseConflictWhy: WHY_WEAK },
      { name: "lgpl-b", version: "1", group: "", purl: "", type: "library", licenses: ["LGPL-2.1-only"], licenseConflict: "conditional", licenseConflictWhy: WHY_WEAK },
      { name: "odd-c", version: "1", group: "", purl: "", type: "library", licenses: ["Some Odd License"], licenseConflict: "unknown", licenseConflictWhy: WHY_UNKNOWN },
    ],
  },
};

test("a long license list opens on the busiest twenty with a button for the rest", async ({ page }) => {
  await stubAndRunWithDone(page, MANY_LICENSES_DONE);
  await page.getByRole("link", { name: /^Licenses/ }).first().click();

  const toggle = page.getByTestId("license-summary-toggle");
  // 27 distinct licenses: the 25 refs, LGPL-2.1-only and the odd one.
  await expect(toggle).toHaveText("Show all 27 licenses");
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  const controls = await toggle.getAttribute("aria-controls");
  expect(controls).toBeTruthy();
  const list = page.locator(`[id="${controls}"]`).getByRole("listitem");
  await expect(list).toHaveCount(20);

  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await expect(toggle).toHaveText("Show fewer");
  await expect(list).toHaveCount(27);
});

test("a conflict reason is shown once per group, in the UI language", async ({ page }) => {
  await stubAndRunWithDone(page, MANY_LICENSES_DONE, "ko");
  await page.getByRole("navigation").locator('a[href$="/licenses"]').first().click();

  // The Korean sentence for the weak-copyleft rule, once for its two rows.
  await expect(page.getByText(/^파일이나 라이브러리 단위의 상호주의 조건입니다\./)).toHaveCount(1);
  await expect(page.getByText("의존성의 라이선스를 식별하지 못했습니다.")).toHaveCount(1);
  await expect(page.getByText("lgpl-a")).toBeVisible();
  await expect(page.getByText("lgpl-b")).toBeVisible();
  // The recorded English sentence is kept only as the tooltip.
  await expect(page.getByText(WHY_WEAK)).toHaveCount(0);
  await expect(page.locator(`[title="${WHY_WEAK}"]`)).toHaveCount(1);
});

test("Models & datasets folds the met G7 checks of an open group", async ({ page }) => {
  // A self-generated AI SBOM (no submitted input): its G7 checks show here.
  const selfAi = { ...AI_DONE, mode: "AI", results: [{ name: "model_1.0_bom.json", size: 200 }] };
  await seedThemeLang(page, "light", "en");
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/file**", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify(AI_SBOM) }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(selfAi)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "model");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
  await page.getByRole("navigation").getByRole("link", { name: /Models & datasets/ }).click();

  // Groups start folded. The models cluster has gaps; once opened, its three
  // met checks sit in a closed fold below them.
  const models = page.locator("main details").filter({ has: page.locator("> summary", { hasText: /^Models/ }) }).first();
  await expect(models).not.toHaveAttribute("open", /.*/);
  await models.locator("> summary").click();
  const metFold = page.locator("main details").filter({ has: page.locator("> summary", { hasText: /^Met 3$/ }) });
  await expect(metFold).toHaveCount(1);
  await expect(metFold).not.toHaveAttribute("open", /.*/);
  await expect(models.getByText("Model hash value")).toBeVisible();
  await expect(models.getByText("Model identifier")).toBeHidden();
  await metFold.locator("> summary").click();
  await expect(models.getByText("Model identifier")).toBeVisible();

  // A group of met checks only is closed already, and opening it shows the
  // checks straight away rather than a second fold.
  const metadata = page.locator("main details").filter({ has: page.locator("> summary", { hasText: /^Metadata/ }) });
  await expect(metadata).not.toHaveAttribute("open", /.*/);
  await metadata.locator("> summary").click();
  await expect(metadata.getByText("SBOM author")).toBeVisible();
  await expect(metadata.locator("details")).toHaveCount(0);
});

test("Licenses section says so when no outbound license was declared", async ({ page }) => {
  // LIC_DONE carries no outboundLicense — an empty conflict table would read as
  // an all-clear, so the section states the check never ran and how to turn it on.
  await stubLicensesAndRun(page);
  await page.getByRole("link", { name: /^Licenses/ }).first().click();

  await expect(page.getByText("Outbound-license conflicts were not checked")).toBeVisible();
  // The command-line form is folded away; the form route is the visible one.
  await expect(page.getByText(/Set the license in the New scan form/)).toBeVisible();
  await expect(page.getByText(/--license/)).toBeHidden();
  await expect(page.getByText(/Conflicts with your outbound license/)).toHaveCount(0);
});

for (const { theme, lang } of COMBOS) {
  test(`licenses section matches baseline — ${theme}/${lang} @visual`, async ({ page }) => {
    await stubLicensesAndRun(page, theme, lang);
    await page.getByRole("navigation").locator('a[href$="/licenses"]').first().click();
    await expect(page.getByText("some-llama-model")).toBeVisible();
    await captureMain(page, "licenses", theme, lang);
  });
}

test("Dependencies tree marks vulnerable packages and direct deps", async ({ page }) => {
  await stubAndRun(page);
  await page.getByRole("link", { name: /^Dependencies/ }).first().click();
  await page.getByRole("button", { name: "Tree", exact: true }).click();

  // openssl is a direct dependency and vulnerable → Critical + Direct badges.
  const opensslRow = page.getByRole("treeitem", { name: /^openssl/ });
  await expect(opensslRow.getByText("Critical", { exact: true })).toBeVisible();
  await expect(opensslRow).toHaveAccessibleDescription(/Direct/);

  // The tree view has no axe violations. The view switch recolours both of its
  // buttons through a transition; measure them once it has finished, not midway.
  await waitForSettled(page.getByTestId("deps-view-graph"));
  await waitForSettled(page.getByTestId("deps-view-tree"));
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});

// finding-1: a vulnerable transitive package's row in Vulnerabilities/
// Components had no way to reach its position in the dependency tree. The
// reader had to hand-expand branches hunting for it. "View in Dependencies"
// closes that loop: it should land on the exact row, its ancestors already
// open, not just "somewhere in the Dependencies section".
test("View zlib in Dependencies jumps to its row, openssl already expanded", async ({ page }) => {
  await stubAndRun(page);
  await page.getByRole("link", { name: /^Vulnerabilities/ }).first().click();
  // zlib (root -> openssl -> zlib in SBOM above) is the transitive case; the
  // link lives in the expanded row detail, same as View in Components.
  await page.getByText("CVE-2024-0002").click();
  await page.getByRole("button", { name: "View zlib in Dependencies" }).click();

  await expect(page).toHaveURL(/#\/scan\/.*\/dependencies\?q=zlib&version=1\.2\.0/);
  const zlibRow = page.getByRole("treeitem", { name: /^zlib 1\.2\.0(?: |$)/ });
  await expect(zlibRow).toBeVisible();
  await expect(zlibRow).toBeFocused();
});

test("Dependencies tree search box jumps to a match and reports a miss", async ({ page }) => {
  await stubAndRun(page);
  await page.getByRole("link", { name: /^Dependencies/ }).first().click();
  await page.getByRole("button", { name: "Tree", exact: true }).click();

  const search = page.getByRole("textbox", { name: /Search packages/i });
  await search.fill("zlib");
  const zlibRow = page.getByRole("treeitem", { name: /^zlib 1\.2\.0(?: |$)/ });
  // Typing keeps the cursor in the box; the match is marked and Enter moves there.
  await expect(zlibRow).toHaveAttribute("aria-current", "true");
  await expect(search).toBeFocused();
  await search.press("Enter");
  await expect(zlibRow).toBeFocused();

  await search.fill("no-such-package");
  await expect(page.getByText(/No package matches/i)).toBeVisible();
});

for (const { theme, lang } of COMBOS) {
  test(`dependencies tree matches baseline — ${theme}/${lang} @visual`, async ({ page }) => {
    await stubAndRun(page, theme, lang);
    await page.getByRole("navigation").locator('a[href$="/dependencies"]').first().click();
    await page.getByTestId("deps-view-tree").click();
    await expect(page.getByRole("tree")).toBeVisible();
    await page.mouse.move(0, 0);
    await captureMain(page, "dependencies-tree", theme, lang);
  });
}

test("Vulnerabilities table shows CVSS, sorts, and expands a row", async ({ page }) => {
  await stubAndRun(page);
  await page.getByRole("link", { name: /^Vulnerabilities/ }).first().click();

  // CVSS is a column now, with the scores visible (default: most severe first).
  await expect(page.getByRole("button", { name: "CVSS", exact: true })).toBeVisible();
  await expect(page.getByText("9.8", { exact: true })).toBeVisible();
  await expect(page.getByText("7.5", { exact: true })).toBeVisible();

  // EPSS column (enriched run) and the KEV badge on the actively-exploited CVE.
  await expect(page.getByRole("button", { name: "EPSS", exact: true })).toBeVisible();
  await expect(page.getByText("97.2%")).toBeVisible();
  await expect(page.getByText("KEV", { exact: true })).toBeVisible();

  // Sorting by CVSS toggles the column's aria-sort.
  const cvssTh = page.locator("th", {
    has: page.getByRole("button", { name: "CVSS", exact: true }),
  });
  await expect(cvssTh).toHaveAttribute("aria-sort", "none");
  await page.getByRole("button", { name: "CVSS", exact: true }).click();
  await expect(cvssTh).toHaveAttribute("aria-sort", /ascending|descending/);

  // A row expands in place to show the vector, description and references.
  await page.getByText("CVE-2024-0001").click();
  await expect(page.getByText(/heap buffer overflow/)).toBeVisible();
  await expect(page.getByText("CVSS:3.1/AV:N/AC:L")).toBeVisible();
});

// Status, NVD severity and publish date are all optional per-CVE fields the
// security report may or may not carry. Kept in its own fixture (not the
// shared DONE above) so the visual baseline stays unaffected by this data.
const VEX_DONE = {
  ok: true,
  mode: "SOURCE",
  id: "vex_1.0",
  results: [{ name: "vex_1.0_bom.json", size: 100 }],
  security: {
    CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0, UNKNOWN: 0, TOTAL: 2,
    vulnerabilities: [
      { id: "CVE-2024-1111", severity: "CRITICAL", pkg: "openssl", installed: "3.0.0", fixed: "3.0.1", title: "buffer overflow", status: "fixed", nvdSeverity: "HIGH", publishedDate: "2024-01-15T00:00:00Z" },
      { id: "CVE-2024-2222", severity: "HIGH", pkg: "zlib", installed: "1.2.0", fixed: "", title: "oob read", status: "will_not_fix", nvdSeverity: "MEDIUM" },
    ],
  },
  conformance: null,
  sbom: { components: 2, componentList: [] },
};

async function stubVexAndRun(page: Page) {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(VEX_DONE)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "vex");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
}

// The row of a CVE in the Vulnerabilities table: the row that holds its title button.
const vulnRow = (page: Page, id: string) =>
  page.getByRole("row").filter({ has: page.locator(`[data-open-id="${id}"]`) });

test("Vulnerabilities table shows the disposition status and NVD severity, when the report carries them", async ({ page }) => {
  await stubVexAndRun(page);
  await page.getByRole("link", { name: /^Vulnerabilities/ }).first().click();

  // Status labels, scoped to their own row, so a label that repeats elsewhere
  // on the page cannot make the lookup ambiguous.
  const row1 = vulnRow(page, "CVE-2024-1111");
  const row2 = vulnRow(page, "CVE-2024-2222");
  // "Fix available" is what the Fixed column already says, so the row leaves it
  // out; the detail panel lists every status.
  await expect(row1.getByText("Fix available", { exact: true })).toHaveCount(0);
  await expect(row2.getByText("Will not fix", { exact: true })).toBeVisible();

  // NVD severity is its own sortable column, separate from the adopted severity.
  await expect(page.getByRole("button", { name: "NVD severity", exact: true })).toBeVisible();
  await expect(row1.getByText("High", { exact: true })).toBeVisible();

  // Opening the row with a publish date shows it, and the status, in the panel.
  await page.locator('[data-open-id="CVE-2024-1111"]').click();
  const panel = page.getByRole("dialog");
  await expect(panel.getByText("Published", { exact: true })).toBeVisible();
  await expect(panel.getByText("Jan 15, 2024")).toBeVisible();
  await expect(panel.getByText("Fix available", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  const results = await new AxeBuilder({ page }).include("main").analyze();
  expect(results.violations).toEqual([]);
});

test("a supplier can record their own judgement, separate from the vendor status", async ({ page }) => {
  await stubVexAndRun(page);
  let savedBody: Record<string, unknown> | null = null;
  await page.route("**/vex-verdict**", (r) => {
    savedBody = r.request().postDataJSON();
    r.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        ok: true,
        verdict: {
          ...savedBody,
          source: "user",
          firstRecordedAt: "2026-09-15T00:00:00Z",
          updatedAt: "2026-09-15T00:00:00Z",
        },
      }),
    });
  });
  let exportRequested = false;
  await page.route("**/vex-export**", (r) => {
    exportRequested = true;
    r.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        name: "vex_1.0_vex.cdx.json",
        results: [{ name: "vex_1.0_vex.cdx.json", size: 100 }],
      }),
    });
  });
  await page.route("**/file*", (r) => r.fulfill({ contentType: "application/json", body: "{}" }));
  await page.getByRole("link", { name: /^Vulnerabilities/ }).first().click();

  // No judgement recorded yet, so there is nothing to export.
  await expect(page.getByRole("button", { name: "Export VEX" })).toHaveCount(0);

  const row1 = vulnRow(page, "CVE-2024-1111");
  await page.locator('[data-open-id="CVE-2024-1111"]').click();
  await page.getByLabel("Judgement", { exact: true }).selectOption("affected");
  await page.getByLabel("Notes (optional)").fill("used behind an internal-only endpoint");
  await page.getByRole("button", { name: "Save" }).click();

  await expect(page.getByText("Judgement saved")).toBeVisible();
  // The request carried pkg+installed (this fixture's finding has no purl),
  // not a purl the client never had.
  expect(savedBody).toMatchObject({
    cve: "CVE-2024-1111",
    state: "affected",
    detail: "used behind an internal-only endpoint",
    pkg: "openssl",
    installed: "3.0.0",
  });
  expect(savedBody).not.toHaveProperty("purl");

  // The new label sits beside the pre-existing vendor status ("Fix available",
  // shown in the panel) rather than replacing it: the two are different axes.
  await expect(page.getByRole("dialog").getByText("Fix available", { exact: true })).toBeVisible();
  await expect(row1.getByText("Judgement: Affected")).toBeVisible();
  await page.keyboard.press("Escape");

  // Once a judgement exists the page offers to export it as a VEX document.
  await page.getByRole("button", { name: "Export VEX" }).click();
  await expect(page.getByText("Download started")).toBeVisible();
  expect(exportRequested).toBe(true);

  const results = await new AxeBuilder({ page }).include("main").analyze();
  expect(results.violations).toEqual([]);
});

test("a supplier's VEX can be imported and shows apart from the user's own judgement", async ({ page }) => {
  await stubVexAndRun(page);
  let calls = 0;
  await page.route("**/vex-import**", (r) => {
    calls += 1;
    if (calls === 1) {
      r.fulfill({
        status: 409,
        contentType: "application/json",
        body: JSON.stringify({
          error: "this VEX describes a different product",
          vexProduct: "other 1.0",
          scanProduct: "vex 1.0",
        }),
      });
      return;
    }
    r.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        imported: 1,
        unmatched: 2,
        ignored: 0,
        source: "vex 1.0",
        statements: [
          {
            cve: "CVE-2024-1111",
            state: "not_affected",
            pkg: "openssl",
            installed: "3.0.0",
            detail: "the vulnerable code path is not built",
            justification: "code_not_present",
          },
        ],
        results: [],
      }),
    });
  });
  await page.getByRole("link", { name: /^Vulnerabilities/ }).first().click();
  const row1 = vulnRow(page, "CVE-2024-1111");
  await expect(row1.getByText("Supplier VEX: Not affected")).toHaveCount(0);

  const file = { name: "vex.json", mimeType: "application/json", buffer: Buffer.from("{}") };
  // A document for another product is refused, and nothing appears on the rows.
  await page.locator('input[type="file"]').setInputFiles(file);
  await expect(page.getByText("this VEX describes other 1.0, but the scan is vex 1.0")).toBeVisible();
  await expect(row1.getByText("Supplier VEX: Not affected")).toHaveCount(0);

  await page.locator('input[type="file"]').setInputFiles(file);
  await expect(page.getByText("Imported 1 statement(s); 2 did not match")).toBeVisible();
  await expect(row1.getByText("Supplier VEX: Not affected")).toBeVisible();

  await page.locator('[data-open-id="CVE-2024-1111"]').click();
  await expect(page.getByText("Justification: code_not_present")).toBeVisible();
  await expect(page.getByText("the vulnerable code path is not built")).toBeVisible();
  // The user's own judgement input is still there, empty: the statement was not copied into it.
  await expect(page.getByLabel("Judgement", { exact: true })).toHaveValue("");
  await page.keyboard.press("Escape");

  const results = await new AxeBuilder({ page }).include("main").analyze();
  expect(results.violations).toEqual([]);
});

// Two CVEs on the same installed package that share the same fixed version
// look, in the table alone, like two unrelated rows: the reader has to notice
// the coincidence by comparing the Fixed column by hand. The bundle summary
// should say so up front and let a click filter straight to them.
const UPGRADE_DONE = {
  ok: true,
  mode: "SOURCE",
  id: "upgrade_1.0",
  results: [{ name: "upgrade_1.0_bom.json", size: 100 }],
  security: {
    CRITICAL: 1, HIGH: 2, MEDIUM: 0, LOW: 0, UNKNOWN: 0, TOTAL: 3,
    vulnerabilities: [
      { id: "CVE-2024-3001", severity: "CRITICAL", pkg: "qs", installed: "6.15.3", fixed: "6.16.0", title: "prototype pollution" },
      { id: "CVE-2024-3002", severity: "HIGH", pkg: "qs", installed: "6.15.3", fixed: "6.16.0", title: "array limit bypass" },
      // Different package, own single CVE: not part of any bundle (a group of
      // one is not a "bundle") and must not appear in the summary.
      { id: "CVE-2024-3003", severity: "HIGH", pkg: "lodash", installed: "4.17.20", fixed: "4.17.21", title: "prototype pollution" },
    ],
  },
  conformance: null,
  sbom: { components: 2, componentList: [] },
};

async function stubUpgradeAndRun(page: Page) {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: false, docker: true }) }),
  );
  await page.route("**/results", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scan-stream**", (r) =>
    r.fulfill({ contentType: "text/event-stream", body: `event: done\ndata: ${JSON.stringify(UPGRADE_DONE)}\n\n` }),
  );
  await page.goto("/?ui=next#/new");
  await page.fill("#project", "upgrade");
  await page.fill("#version", "1.0");
  await page.getByTestId("run-scan").click();
}

test("Vulnerabilities table bundles CVEs one upgrade resolves together", async ({ page }) => {
  await stubUpgradeAndRun(page);
  await page.getByRole("link", { name: /^Vulnerabilities/ }).first().click();

  // The box is folded; opened, it has one line for qs.
  const box = page.getByTestId("upgrade-bundles");
  await expect(box.getByRole("heading", { level: 2 })).toHaveText("Upgrading 1 package resolves 2 CVEs");
  await box.getByRole("heading", { level: 2 }).click();
  const line = box.getByRole("listitem").filter({ hasText: "qs" });
  await expect(line).toContainText("Upgrade to 6.16.0 to resolve 2");
  // lodash's single CVE is not a bundle and must not appear in the box.
  await expect(box.getByText("lodash")).toHaveCount(0);

  // Choosing the package filters the table down to just its two rows.
  await line.getByRole("button", { name: "qs" }).click();
  await expect(page.locator('[data-open-id="CVE-2024-3001"]')).toBeVisible();
  await expect(page.locator('[data-open-id="CVE-2024-3002"]')).toBeVisible();
  await expect(page.locator('[data-open-id="CVE-2024-3003"]')).toHaveCount(0);
});

for (const { theme, lang } of COMBOS) {
  test(`vulnerabilities section matches baseline — ${theme}/${lang} @visual`, async ({ page }) => {
    await stubAndRun(page, theme, lang);
    await page.getByRole("navigation").locator('a[href$="/vulnerabilities"]').first().click();
    await expect(page.getByText("9.8", { exact: true })).toBeVisible();
    await captureMain(page, "vulnerabilities", theme, lang);
  });
}

test("Components table shows Scope/Risk and filters on the full set", async ({ page }) => {
  await stubAndRun(page);
  await page.getByRole("link", { name: /^Components/ }).first().click();
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();

  // Scope + Risk columns render from the joined data.
  await expect(page.getByRole("button", { name: "Scope", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Risk", exact: true })).toBeVisible();
  await expect(page.getByText("zlib", { exact: true })).toBeVisible();

  // "Has vulnerabilities" narrows to the component with a CVE (openssl only).
  // The toggles live in the Filters menu; the active ones also appear as
  // removable chips under the toolbar.
  await page.getByRole("button", { name: /^Filters/ }).click();
  await page.getByRole("menuitemcheckbox", { name: "Has vulnerabilities" }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();
  await expect(page.getByText("zlib", { exact: true })).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: /Has vulnerabilities/ }).last(),
  ).toBeVisible();

  // Clearing it brings zlib back; "Direct only" then also excludes the transitive zlib.
  await page.getByRole("button", { name: /^Filters/ }).click();
  await page.getByRole("menuitemcheckbox", { name: "Has vulnerabilities" }).click();
  await page.getByRole("menuitemcheckbox", { name: "Direct only" }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByText("zlib", { exact: true })).toHaveCount(0);
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();

  // "Clear filters" drops every active toggle at once.
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByText("zlib", { exact: true })).toBeVisible();
});

test("columns can be hidden, and the choice is kept for next time", async ({ page }) => {
  await stubAndRun(page);
  await page.getByRole("link", { name: /^Components/ }).first().click();
  await expect(page.getByRole("button", { name: "Version", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "View", exact: true }).click();
  await page.getByRole("menuitemcheckbox", { name: "Version" }).click();
  await page.keyboard.press("Escape");

  // The column is gone from the header and the rows keep their shape.
  await expect(page.getByRole("button", { name: "Version", exact: true })).toHaveCount(0);
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();

  // Kept browser-local, like the theme and the language — nothing is sent.
  expect(
    await page.evaluate(() => localStorage.getItem("sbom.components.hiddenColumns")),
  ).toContain("version");

  // And it comes back.
  await page.getByRole("button", { name: "View", exact: true }).click();
  await page.getByRole("menuitemcheckbox", { name: "Version" }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "Version", exact: true })).toBeVisible();
});

test("the toolbar menus have no axe violations, open or closed", async ({ page }) => {
  await stubAndRun(page);
  await page.getByRole("link", { name: /^Components/ }).first().click();
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();

  const closed = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(closed.violations).toEqual([]);

  await page.getByRole("button", { name: "View", exact: true }).click();
  await expect(page.getByRole("menuitemcheckbox", { name: "Version" })).toBeVisible();
  await page.locator('[data-component="ActionMenu.Overlay"]').evaluate(async (el) => {
    await Promise.all(el.getAnimations({ subtree: true }).map((a) => a.finished.catch(() => undefined)));
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  });
  const open = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(open.violations).toEqual([]);
});

for (const { theme, lang } of COMBOS) {
  test(`components section matches baseline — ${theme}/${lang} @visual`, async ({ page }) => {
    await stubAndRun(page, theme, lang);
    await page.getByRole("navigation").locator('a[href$="/components"]').first().click();
    await expect(page.getByText("openssl", { exact: true })).toBeVisible();
    await captureMain(page, "components", theme, lang);
  });
}

for (const { theme, lang } of COMBOS) {
  test(`artifacts section matches baseline — ${theme}/${lang} @visual`, async ({ page }) => {
    await stubAndRun(page, theme, lang);
    await page.getByRole("navigation").locator('a[href$="/artifacts"]').first().click();
    await expect(page.getByRole("heading", { name: "SBOM (CycloneDX)" })).toBeVisible();
    await captureMain(page, "artifacts", theme, lang);
  });
}

test("results view has no axe violations", async ({ page }) => {
  await stubAndRun(page);
  await page.getByRole("link", { name: /^Components/ }).first().click();
  await expect(page.getByText("openssl", { exact: true }).first()).toBeVisible();
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations).toEqual([]);
});
