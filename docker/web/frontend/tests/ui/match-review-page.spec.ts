// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, expect, type Page } from "@playwright/test";

// The offline review page that docker/lib/snippet-review.py writes. It is not
// part of the SPA, so the page is generated here and served by a stubbed route.

const TOOL = new URL("../../../../lib/snippet-review.py", import.meta.url).pathname;
let html = "";

test.beforeAll(() => {
  const dir = mkdtempSync(join(tmpdir(), "bomlens-match-"));
  // Three sources with no license (to decide) and one confirmed by evidence.
  const raw: Record<string, unknown[]> = {};
  for (const [name, license] of [["alpha", ""], ["beta", ""], ["gamma", ""], ["delta", "MIT"]]) {
    raw[`src/${name}.c`] = [{
      id: "file", matched: "100%", lines: "all", component: name, version: "1.0",
      purl: [`pkg:github/acme/${name}`], licenses: license ? [{ name: license }] : [], file_hash: name,
    }];
  }
  writeFileSync(join(dir, "Demo_1.0_vendored_raw.json"), JSON.stringify(raw));
  html = execFileSync("python3", [TOOL, "page", join(dir, "Demo_1.0_vendored_raw.json")], { encoding: "utf-8" });
  rmSync(dir, { recursive: true, force: true });
});

async function open(page: Page) {
  await page.route("**/file?*", (route) => route.fulfill({ contentType: "text/html; charset=utf-8", body: html }));
  await page.goto("/file?id=Demo_1.0&name=Demo_1.0_vendored_review.html");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText("alpha");
}

const heading = (page: Page) => page.locator("#detail h2");
const rows = (page: Page) => page.locator("#queue button");
const tab = (page: Page, name: string) => page.getByRole("tab", { name: new RegExp(`^${name}`) });

async function signAndAdd(page: Page) {
  await page.keyboard.press("1");
  await expect(page.locator("#f-who")).toBeFocused();
  await page.keyboard.type("Kim");
  await page.keyboard.press("Enter");
}

async function download(page: Page): Promise<{ component: string; decision: string; reviewer: string }[]> {
  const [file] = await Promise.all([page.waitForEvent("download"), page.click("#export")]);
  return JSON.parse(readFileSync(await file.path(), "utf-8"));
}

test("a decision is not saved without the reviewer's name", async ({ page }) => {
  await open(page);
  await page.keyboard.press("1");
  await expect(page.locator("#f-who")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#f-err")).toHaveText("A name is required.");
  await expect(tab(page, "Decided")).toContainText("0");
  await page.keyboard.type("Kim");
  await page.keyboard.press("Enter");
  await expect(tab(page, "Decided")).toContainText("1");
  expect(await download(page)).toEqual([
    expect.objectContaining({ component: "pkg:github/acme/alpha", decision: "add", reviewer: "Kim" }),
  ]);
});

test("later does not replace a decision that was already made", async ({ page }) => {
  await open(page);
  await signAndAdd(page);
  await tab(page, "Decided").click();
  await page.keyboard.press("4");
  await expect(heading(page)).toHaveText("beta");
  expect((await download(page)).map((d) => d.decision)).toEqual(["add"]);
});

test("an item marked later comes round only after the others", async ({ page }) => {
  await open(page);
  await page.keyboard.press("4");
  await expect(page.locator("#f-who")).toBeFocused();
  await page.keyboard.type("Kim");
  await page.keyboard.press("Enter");
  await expect(heading(page)).toHaveText("beta");
  await expect(rows(page).first()).toContainText("Later");
  await page.keyboard.press("1");
  await expect(heading(page)).toHaveText("gamma");
  await page.keyboard.press("1");
  await expect(heading(page)).toHaveText("alpha");
  await expect(tab(page, "To decide")).toContainText("1");
});

test("tabs and search filter the list", async ({ page }) => {
  await open(page);
  await expect(rows(page)).toHaveCount(3);
  await tab(page, "To decide").focus();
  await page.keyboard.press("ArrowRight");
  await expect(tab(page, "Decided")).toBeFocused();
  await expect(tab(page, "Decided")).toHaveAttribute("aria-selected", "true");
  await expect(tab(page, "To decide")).toHaveAttribute("tabindex", "-1");
  await page.keyboard.press("ArrowRight");
  await expect(rows(page)).toHaveText([/^delta/]);
  await expect(page.getByRole("tabpanel")).toHaveAttribute("aria-labelledby", "tab-auto");
  await page.keyboard.press("ArrowLeft");
  await page.keyboard.press("ArrowLeft");
  await page.getByRole("searchbox").fill("src/beta");
  await expect(rows(page)).toHaveText([/^beta/]);
  await page.getByRole("searchbox").fill("nothing like this");
  await expect(page.locator("#queue")).toContainText("No item matches the search.");
});

test("the keyboard stays where it was put", async ({ page }) => {
  await open(page);
  await rows(page).nth(1).focus();
  await page.keyboard.press("Enter");
  await expect(heading(page)).toHaveText("beta");
  await expect(rows(page).nth(1)).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(rows(page).nth(2)).toBeFocused();
  await page.locator("#code-mine").focus();
  await page.keyboard.press("ArrowDown");
  await expect(heading(page)).toHaveText("gamma");
});
