// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import AxeBuilder from "@axe-core/playwright";
import { test, expect, type Page } from "@playwright/test";

// The ways into the source match review: the Overview's entry row and box, the
// sidebar item with its counter, and the section of its own.
const DONE = {
  ok: true,
  mode: "SOURCE",
  id: "demo_1.0",
  results: [{ name: "demo_1.0_bom.json", size: 10 }],
  security: null,
  conformance: null,
  sbom: { components: 0, componentList: [] },
  scanoss: {
    status: "matched",
    count: 3,
    review: { en: "demo_1.0_vendored_review.html", ko: "demo_1.0_vendored_review.ko.html" },
    counts: { decide: 26, auto: 4, reference: 7, decided: 0, total: 26, reasons: { partial: 20, contest: 6 } },
  },
};

async function open(page: Page, done: unknown) {
  await page.route("**/capabilities", (r) =>
    r.fulfill({ contentType: "application/json", body: JSON.stringify({ firmware: false, scanoss: true, docker: true }) }),
  );
  await page.route("**/scans", (r) => r.fulfill({ contentType: "application/json", body: "[]" }));
  await page.route("**/scan?id=demo_1.0", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify(done) }));
  await page.goto("/#/scan/demo_1.0");
}

test("the Overview leads into the review with one primary button", async ({ page }) => {
  await open(page, DONE);
  const entry = page.getByTestId("match-entry");
  await expect(entry).toContainText("26 source matches are waiting for a decision");
  await expect(entry).toContainText("Several sources 6, Partial copy 20");
  await expect(entry.getByRole("link", { name: "Start review" })).toHaveAttribute(
    "href",
    /demo_1\.0_vendored_review\.html/,
  );
  const box = page.getByTestId("match-review");
  await expect(box.getByTestId("match-count-decide")).toHaveText("26");
  await expect(box.getByTestId("match-count-auto")).toHaveText("4");
  await expect(box.getByTestId("match-count-reference")).toHaveText("7");
  // The entry row opens the page, so the box does not offer it a second time.
  await expect(box.getByRole("link", { name: "Open the review page" })).toHaveCount(0);
  await expect(box.locator("button", { hasText: "Apply a decisions file" })).toBeVisible();
  await expect(box.getByTestId("match-reviewed")).toContainText("not made yet");
  await expect(box).toContainText("A file you apply replaces the one applied before.");
  await expect(page.getByRole("list", { name: "Source match review" }).getByRole("listitem")).toHaveCount(1);
  await expect(entry.getByRole("link")).toHaveAccessibleName(/Start review ?, opens in a new tab/);
});

test("the sidebar item carries the pending count and opens its own section", async ({ page }) => {
  await open(page, DONE);
  const item = page.getByRole("link", { name: /Source match review/ });
  await expect(page.getByTestId("nav-count-matches")).toHaveText("26");
  await item.click();
  await expect(page).toHaveURL(/#\/scan\/demo_1\.0\/matches$/);
  await expect(page.getByRole("heading", { level: 1, name: "Source match review" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Open the review page" })).toBeVisible();
  await expect(page.getByTestId("match-reasons")).toContainText("Several sources 6");
});

test("applying a decisions file reports the result and keeps the reviewed SBOM linked", async ({ page }) => {
  await page.route("**/match-decisions?**", (r) =>
    r.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        file: "demo_1.0_bom.reviewed.json",
        matched: 2,
        leftOut: 1,
        pending: 31,
        counts: { decide: 24, auto: 4, reference: 7, decided: 2, total: 26, reasons: { partial: 18, contest: 6 } },
        results: [...DONE.results, { name: "demo_1.0_bom.reviewed.json", size: 10 }],
      }),
    }),
  );
  await open(page, DONE);
  await page
    .getByTestId("match-review")
    .locator('input[type="file"]')
    .setInputFiles({ name: "d.json", mimeType: "application/json", buffer: Buffer.from("[]") });
  const status = page.getByTestId("match-review").getByRole("status");
  await expect(status).toContainText("Applied 2 decision(s)");
  // One number for what is left: the sources, not the components.
  await expect(status).toContainText("Source matches still to decide: 24.");
  // The counts follow the applied file: the entry row, the box and the sidebar.
  await expect(page.getByTestId("match-entry")).toContainText("24 source matches are waiting for a decision");
  await expect(page.getByTestId("match-progress")).toContainText("2 of 26 that needed a decision are decided");
  await expect(page.getByTestId("nav-count-matches")).toHaveText("24");
  // The section of its own reads the refreshed result.
  await page.getByRole("link", { name: /Source match review/ }).click();
  await expect(page.getByTestId("match-reviewed").getByRole("link")).toHaveText("demo_1.0_bom.reviewed.json");
});

test("without counts the page can still be opened", async ({ page }) => {
  await open(page, { ...DONE, scanoss: { ...DONE.scanoss, counts: undefined } });
  const box = page.getByTestId("match-review");
  await expect(box.getByRole("link", { name: "Open the review page" })).toBeVisible();
  await expect(page.getByTestId("match-entry")).toHaveCount(0);
  await expect(page.getByTestId("match-counts")).toHaveCount(0);
});

test("a search that found nothing is one line and no sidebar item", async ({ page }) => {
  await open(page, { ...DONE, scanoss: { status: "no-match", count: 0 }, scanConfig: { matchPartial: false } });
  await expect(page.getByTestId("scanoss-no-match")).toContainText("The search for partial matches was off.");
  await expect(page.getByTestId("match-review")).toHaveCount(0);
  await expect(page.getByRole("link", { name: /Source match review/ })).toHaveCount(0);
});

for (const theme of ["light", "dark"]) {
  test(`the review entry and section have no axe violations (${theme})`, async ({ page }) => {
    await page.addInitScript((t) => localStorage.setItem("sbom.theme", t), theme);
    await open(page, DONE);
    await page.getByTestId("match-entry").waitFor();
    await expect(page.getByTestId("match-progress")).toHaveCount(0);
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    await page.goto("/#/scan/demo_1.0/matches");
    await page.getByTestId("match-reasons").waitFor();
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  });
}

test("a finished review shows its progress and nothing waiting", async ({ page }) => {
  const counts = { decide: 0, auto: 4, reference: 7, decided: 26, total: 26, reasons: {} };
  await open(page, { ...DONE, scanoss: { ...DONE.scanoss, counts } });
  await expect(page.getByTestId("match-progress")).toContainText("26 of 26 that needed a decision are decided");
  await expect(page.getByTestId("match-entry")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open the review page" })).toBeVisible();
  await expect(page.getByTestId("nav-count-matches")).toHaveText("0");
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
});

test("an apply the server could not count drops the numbers from before it", async ({ page }) => {
  await page.route("**/match-decisions?**", (r) =>
    r.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ file: "demo_1.0_bom.reviewed.json", matched: 2, leftOut: 1, pending: 24 }),
    }),
  );
  await open(page, DONE);
  await page
    .getByTestId("match-review")
    .locator('input[type="file"]')
    .setInputFiles({ name: "d.json", mimeType: "application/json", buffer: Buffer.from("[]") });
  await expect(page.getByTestId("match-review").getByRole("status")).toContainText("Applied 2 decision(s)");
  await expect(page.getByTestId("match-entry")).toHaveCount(0);
  await expect(page.getByTestId("match-counts")).toHaveCount(0);
});
