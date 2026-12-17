// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { expect, test, type Page } from "@playwright/test";

/**
 * What the Components screen and the Overview say from the SBOM's own fields:
 * supplier, hashes and CPE in a row's detail, dependents and the path from the
 * project, the "no value" filters and the field shares.
 */

const LONG_HASH = "8d368d3a1472075aa99e14b3505f5c66035fdc54c2801846ee168fe035e0e4cfad32283ccbcce8a3b1ad8aeb84f8698d2a012733f81565c4c903c1d79b202a72";

const row = (name: string, extra: Record<string, unknown> = {}) => ({
  name,
  version: "1.0",
  group: "",
  purl: `pkg:npm/${name}@1.0`,
  ref: name,
  type: "library",
  licenses: ["MIT"],
  supplier: "Acme",
  hasHash: true,
  ...extra,
});

const ITEMS = [
  row("web", { scope: "direct", dependents: 0 }),
  row("core", { scope: "transitive", dependents: 1 }),
  row("util", { scope: "transitive", dependents: 2, licenses: [], supplier: "", hasHash: false }),
];

const SBOM = {
  bomFormat: "CycloneDX",
  metadata: { component: { "bom-ref": "root", name: "app", version: "2.0" } },
  components: [
    { "bom-ref": "web", name: "web", version: "1.0" },
    {
      "bom-ref": "core",
      name: "core",
      version: "1.0",
      supplier: { name: "Acme Corp", url: ["https://acme.example"] },
      cpe: "cpe:2.3:a:acme:core:1.0:*:*:*:*:*:*:*",
      hashes: [{ alg: "SHA-512", content: LONG_HASH }],
    },
    { "bom-ref": "util", name: "util", version: "1.0" },
  ],
  dependencies: [
    { ref: "root", dependsOn: ["web"] },
    { ref: "web", dependsOn: ["core", "util"] },
    // A cycle back to web.
    { ref: "core", dependsOn: ["util", "web"] },
  ],
};

async function open(page: Page, path = "components", sbom: object = SBOM, items: object[] = ITEMS, componentFields = true) {
  const done = {
    ok: true,
    mode: "SOURCE",
    id: "ins_1.0",
    results: [{ name: "ins_1.0_bom.json", size: 100 }],
    security: null,
    conformance: null,
    sbom: { components: items.length, componentList: items, componentFields: componentFields || undefined, directCount: 1, transitiveCount: 2 },
  };
  const json = (body: unknown) => ({ contentType: "application/json", body: JSON.stringify(body) });
  await page.route("**/capabilities", (r) => r.fulfill(json({ firmware: false, scanoss: false, docker: true })));
  await page.route("**/results", (r) => r.fulfill(json([])));
  await page.route("**/scans", (r) => r.fulfill(json([])));
  await page.route("**/scan?id=ins_1.0", (r) => r.fulfill(json(done)));
  await page.route("**/file**", (r) => r.fulfill(json(sbom)));
  await page.goto(`/#/scan/ins_1.0/${path}`);
  await page.locator("main h1").first().waitFor();
}

const openRow = (page: Page, name: string) => page.getByRole("button", { name: `Show the details: ${name}` }).or(page.locator(`tbody button[aria-label$=": ${name}"]`)).first().click();
const names = (page: Page) =>
  page.locator("main tbody button[aria-expanded]").evaluateAll((els) => els.map((e) => (e.getAttribute("aria-label") ?? "").split(": ").pop()));

test("a row's detail shows supplier, CPE, a wrapped hash with a copy button, dependents and the path", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.setViewportSize({ width: 1024, height: 900 });
  await open(page);
  await openRow(page, "core");
  await expect(page.getByText("Acme Corp")).toBeVisible();
  await expect(page.getByText("cpe:2.3:a:acme:core:1.0", { exact: false })).toBeVisible();
  await expect(page.getByTestId("component-dependents")).toHaveText("web@1.0");
  await expect(page.getByTestId("component-path").locator("li")).toHaveText(["app 2.0", "web@1.0", "core@1.0"]);
  await expect(page.getByTestId("component-path").locator('li[aria-current="location"]')).toHaveText("core@1.0");
  const hashes = page.getByTestId("component-hashes");
  await expect(hashes).toContainText(LONG_HASH);
  const [sw, cw] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
  expect(sw).toBeLessThanOrEqual(cw);
  const box = await hashes.locator("code").boundingBox();
  expect(box!.x + box!.width).toBeLessThanOrEqual(1024);
  await hashes.getByRole("button", { name: "Copy SHA-512" }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(LONG_HASH);
  await expect(hashes.getByRole("status").filter({ hasText: "Copied" })).toHaveCount(1);
});

test("an SBOM without a dependency graph says so, and shows no field it lacks", async ({ page }) => {
  await open(page, "components", { ...SBOM, dependencies: [] }, ITEMS.map(({ dependents: _, ...r }) => r));
  await expect(page.getByRole("columnheader", { name: "Used by" })).toHaveCount(0);
  await openRow(page, "web");
  await expect(page.getByText("This SBOM has no dependency graph")).toBeVisible();
  await expect(page.getByTestId("component-hashes")).toHaveCount(0);
  await expect(page.getByTestId("component-path")).toHaveCount(0);
});

test("the list sorts by dependents, largest first", async ({ page }) => {
  await open(page);
  await page.getByRole("columnheader", { name: "Used by" }).getByRole("button").click();
  expect(await names(page)).toEqual(["util", "core", "web"]);
  await expect.poll(() => page.evaluate(() => location.hash)).toContain("sort=dependents");
  await expect.poll(() => page.evaluate(() => location.hash)).toContain("dir=desc");
});

test("a missing-value filter narrows the list and rides in the URL", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: /^Filters/ }).click();
  await expect(page.getByRole("menuitemcheckbox", { name: "No version" })).toHaveCount(0);
  await page.getByRole("menuitemcheckbox", { name: "No hash" }).click();
  await page.keyboard.press("Escape");
  expect(await names(page)).toEqual(["util"]);
  await expect.poll(() => page.evaluate(() => location.hash)).toContain("nohash=1");
  await page.getByRole("button", { name: "Remove filter: No hash" }).click();
  expect(await names(page)).toHaveLength(3);
});

test("a supplier or hash filter in the URL is not applied to a summary without those fields", async ({ page }) => {
  const old = ITEMS.map(({ supplier: _s, hasHash: _h, ...r }) => r);
  await open(page, "components?nosupplier=1&nohash=1", SBOM, old, false);
  await expect(page.locator("main tbody button[aria-expanded]")).toHaveCount(3);
  await expect(page.getByRole("button", { name: /^Remove filter/ })).toHaveCount(0);
});

test("the root component's detail says so instead of reporting no users", async ({ page }) => {
  const sbom = { ...SBOM, metadata: { component: { "bom-ref": "web", name: "web", version: "1.0" } }, components: SBOM.components.slice(1) };
  await open(page, "components", sbom);
  await openRow(page, "web");
  await expect(page.getByTestId("component-root")).toHaveText("This is the root component of this SBOM");
  await expect(page.getByTestId("component-path")).toHaveCount(0);
});

test("without clipboard access there is no copy button", async ({ page }) => {
  await page.addInitScript(() => Object.defineProperty(navigator, "clipboard", { value: undefined }));
  await open(page);
  await openRow(page, "core");
  await expect(page.getByTestId("component-hashes")).toContainText(LONG_HASH);
  await expect(page.getByRole("button", { name: /^Copy / })).toHaveCount(0);
});

for (const lang of ["en", "ko"] as const) {
  test(`the Overview shows the shares and opens the list of the ones without a value (${lang})`, async ({ page }) => {
    await page.addInitScript((l) => localStorage.setItem("sbom.lang", l), lang);
    await open(page, "overview");
    const panel = page.getByTestId("component-data");
    await expect(panel).toContainText(lang === "en" ? "1 direct · 2 transitive" : "직접 1 · 전이 2");
    await expect(panel).toContainText(lang === "en" ? "66% (2 of 3)" : "66% (3개 중 2개)");
    await panel.locator('a[href*="nosupplier=1"]').click();
    await expect.poll(() => names(page)).toEqual(["util"]);
  });
}
