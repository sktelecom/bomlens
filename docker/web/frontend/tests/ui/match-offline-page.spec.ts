// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import AxeBuilder from "@axe-core/playwright";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, expect, type Page } from "@playwright/test";

// The offline review page that docker/lib/snippet-review.py writes: the app's own
// review screen in one HTML file, opened here from disk (file://) the way a user
// opens it. It needs the bundle `npm run build` makes (dist-offline/).

const TOOL = new URL("../../../../lib/snippet-review.py", import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), "bomlens-offline-"));
const pages: Record<"en" | "ko", string> = { en: join(dir, "review.html"), ko: join(dir, "review.ko.html") };

test.beforeAll(() => {
  // Three sources with no license (to decide) and one confirmed by evidence.
  const raw: Record<string, unknown[]> = {};
  mkdirSync(join(dir, "src"), { recursive: true });
  for (const [name, license] of [["alpha", ""], ["beta", ""], ["gamma", ""], ["delta", "MIT"]]) {
    raw[`src/${name}.c`] = [{
      id: "file", matched: "100%", lines: "all", component: name, version: "1.0",
      purl: [`pkg:github/acme/${name}`], licenses: license ? [{ name: license }] : [], file_hash: name,
    }];
    writeFileSync(join(dir, "src", `${name}.c`), `/* ${name} */\nint ${name}_main(void) { return 0; }\n// <script>alert(1)</script> is only text\n`);
  }
  writeFileSync(join(dir, "Demo_1.0_vendored_raw.json"), JSON.stringify(raw));
  for (const lang of ["en", "ko"] as const) {
    const html = execFileSync(
      "python3",
      [TOOL, "page", join(dir, "Demo_1.0_vendored_raw.json"), "--root", dir, "--lang", lang],
      { encoding: "utf-8", maxBuffer: 1 << 28 },
    );
    writeFileSync(pages[lang], html);
  }
});
test.afterAll(() => rmSync(dir, { recursive: true, force: true }));

const heading = (page: Page) => page.getByTestId("match-detail").getByRole("heading", { level: 2 });
const rows = (page: Page) => page.getByTestId("match-rows").getByRole("link");

async function open(page: Page, lang: "en" | "ko" = "en", { reviewer = "Kim" } = {}) {
  if (reviewer) await page.addInitScript((n) => localStorage.setItem("bomlens.reviewer", n), reviewer);
  await page.goto(`file://${pages[lang]}`);
  await page.getByTestId("match-detail").waitFor();
}

/** The decisions the page keeps in the browser, whatever its identity. */
const kept = (page: Page) =>
  page.evaluate(() => {
    const key = Object.keys(localStorage).find((k) => k.startsWith("bomlens.matchReview."));
    return key ? (JSON.parse(localStorage.getItem(key)!) as Array<Record<string, unknown>>) : [];
  });

test("the page shows the queue of the scan with the matched file beside its tab counts", async ({ page }) => {
  await open(page);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Source match review");
  await expect(page.getByText("Scan: Demo_1.0")).toBeVisible();
  await expect(rows(page)).toHaveCount(3);
  await expect(heading(page)).toHaveText("alpha");
  await expect(page.getByTestId("match-compare")).toContainText("alpha_main");
  // Source text is shown as text.
  await expect(page.getByTestId("match-compare")).toContainText("<script>alert(1)</script>", { useInnerText: true });
  await expect(page.getByRole("link", { name: /^Check again/ })).toBeVisible();
  await expect(page.getByTestId("match-screen")).toContainText("Decisions are saved in this browser");
});

test("the offline page has no carry-over banner", async ({ page }) => {
  await open(page);
  await expect(page.getByTestId("match-carry")).toHaveCount(0);
});

test("a decision is kept in the browser and is still there after a reload", async ({ page }) => {
  await open(page);
  await page.getByTestId("match-decision-bar").getByRole("button", { name: "Add as third-party code" }).click();
  await expect(heading(page)).toHaveText("beta");
  await expect(page.getByTestId("match-last")).toContainText("Just decided: alpha");
  expect(await kept(page)).toEqual([
    expect.objectContaining({ decision: "add", component: "pkg:github/acme/alpha", reviewer: "Kim", at: expect.any(String) }),
  ]);
  await page.reload();
  await page.getByTestId("match-detail").waitFor();
  await expect(heading(page)).toHaveText("beta");
  await expect(page.getByTestId("match-last")).toContainText("Last decision: alpha");
  await page.getByRole("link", { name: /^Decided/ }).click();
  await expect(rows(page)).toHaveCount(1);
  await expect(heading(page)).toHaveText("alpha");
  // The history of the item.
  await page.getByRole("tab", { name: "History" }).click();
  await expect(page.getByTestId("match-history-current")).toContainText("Added as third-party code");
});

test("u takes the last decision back and the browser forgets it", async ({ page }) => {
  await open(page);
  await page.keyboard.press("a");
  await expect(heading(page)).toHaveText("beta");
  expect(await kept(page)).toHaveLength(1);
  await page.keyboard.press("u");
  await expect(heading(page)).toHaveText("alpha");
  expect(await kept(page)).toHaveLength(0);
  await expect(page.getByRole("link", { name: /^Decided/ })).toContainText("0");
});

test("several items are decided at once and taken back at once", async ({ page }) => {
  await open(page);
  await page.getByRole("checkbox", { name: "Select alpha", exact: true }).click();
  await page.getByRole("checkbox", { name: "Select beta", exact: true }).click();
  await page.getByTestId("match-bulk-bar").getByRole("button", { name: "Decide selected" }).click();
  await page.getByRole("menuitem", { name: "Coincidence", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-done")).toContainText("Decided 2 items: Coincidence");
  expect((await kept(page)).map((d) => [d.decision, d.component])).toEqual([
    ["coincidence", "pkg:github/acme/alpha"],
    ["coincidence", "pkg:github/acme/beta"],
  ]);
  await page.getByRole("button", { name: /^Undo all 2/ }).click();
  await expect(page.getByTestId("match-bulk-done")).toHaveCount(0);
  expect(await kept(page)).toHaveLength(0);
});

test("the decisions file is downloaded and loaded again", async ({ page }) => {
  await open(page);
  await page.keyboard.press("a");
  await expect(heading(page)).toHaveText("beta");
  await page.getByRole("button", { name: "Decisions file", exact: true }).click();
  // This page is the offline page: it does not offer itself for download.
  await expect(page.getByRole("menuitem", { name: /offline review page/ })).toHaveCount(0);
  const download = page.waitForEvent("download");
  await page.getByRole("menuitem", { name: /Download the decisions file/ }).click();
  const file = await download;
  expect(file.suggestedFilename()).toBe("snippet-decisions.json");
  const saved = JSON.parse(readFileSync((await file.path())!, "utf-8"));
  expect(saved).toEqual([expect.objectContaining({ decision: "add", component: "pkg:github/acme/alpha", reviewer: "Kim" })]);
  await page.getByRole("button", { name: "Undo" }).click();
  await expect.poll(() => kept(page).then((d) => d.length)).toBe(0);
  await page.locator('[data-testid="match-screen"] input[type="file"]').setInputFiles({
    name: "snippet-decisions.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(saved)),
  });
  await expect(page.getByTestId("match-notice")).toContainText("Decisions loaded: 1.");
  expect(await kept(page)).toHaveLength(1);
});

test("the page cannot make the reviewed SBOM and says how to do it on the command line", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: "Make reviewed SBOM" }).click();
  const dialog = page.getByRole("dialog");
  const instruction = dialog.getByTestId("match-apply-offline");
  await expect(instruction).toContainText("results folder");
  await expect(instruction).toContainText("apply-bom 'Demo_1.0_bom.json' 'Demo_1.0_vendored_raw.json' snippet-decisions.json --out 'Demo_1.0_bom.reviewed.json'");
  await expect(instruction).toContainText("docker run");
  await expect(instruction).toContainText("MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' docker run");
  await expect(instruction).toContainText('-v "$(cygpath -m "$PWD")":/work');
  await expect(instruction).toContainText('-v "${PWD}:/work"');
  await expect(instruction).toContainText('-v "%cd%:/work"');
  expect(await instruction.innerText()).not.toContain(">");
  await expect(dialog.getByRole("button", { name: "Make", exact: true })).toHaveCount(0);
  await dialog.getByRole("button", { name: "Close" }).last().click();
  await expect(dialog).toHaveCount(0);
});

test("an original file is not downloaded, and the card says so", async ({ page }) => {
  await open(page);
  const card = page.getByTestId("origin-missing");
  await expect(card).toContainText("does not download files");
  await expect(card.getByRole("button", { name: "Try again" })).toHaveCount(0);
});

test("the Korean page speaks Korean", async ({ page }) => {
  await open(page, "ko");
  await expect(page.locator("html")).toHaveAttribute("lang", "ko");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("소스 일치 검토");
  await expect(page.getByTestId("match-screen")).toContainText("판정은 이 브라우저에 저장됩니다");
  await expect(page.getByTestId("match-decision-bar")).toContainText("외부 코드로 추가");
});

test("the page makes no request beyond its own file", async ({ page }) => {
  const seen: string[] = [];
  page.on("request", (r) => seen.push(r.url()));
  await open(page);
  await page.keyboard.press("j");
  await page.keyboard.press("a");
  await page.getByRole("tab", { name: "Files" }).click();
  await page.getByRole("tab", { name: "Source tree" }).click();
  await page.keyboard.press("?");
  await page.waitForLoadState("networkidle");
  expect(seen.filter((u) => !u.startsWith(`file://${pages.en}`))).toEqual([]);
  // The page's own policy refuses anything else.
  const policy = await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute("content");
  expect(policy).toContain("default-src 'none'");
  expect(policy).toContain("base-uri 'none'");
  expect(policy).toContain("form-action 'none'");
});

test("a browser that refuses storage keeps the decisions for the visit and warns", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, "localStorage", { get() { throw new Error("denied"); } });
  });
  await open(page, "en", { reviewer: "" });
  await page.keyboard.press("a");
  await page.getByRole("dialog").getByRole("textbox").fill("Kim");
  await page.getByRole("dialog").getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("offline-no-storage")).toContainText("Download the decisions file before you close it.");
  await expect(page.getByTestId("offline-no-storage")).toContainText("does not let the page keep");
  await expect(page.getByTestId("match-last")).toContainText("alpha");
  await page.getByRole("link", { name: /^Decided/ }).click();
  await expect(rows(page)).toHaveCount(1);
});

test("a full browser store keeps every decision for the visit and the downloaded file has them all", async ({ page }) => {
  await page.addInitScript(() => {
    let writes = 0;
    const set = Storage.prototype.setItem;
    Storage.prototype.setItem = function (key: string, value: string) {
      if (key.startsWith("bomlens.matchReview.") && ++writes > 2) throw new DOMException("full", "QuotaExceededError");
      return set.call(this, key, value);
    };
  });
  await open(page);
  await expect(page.getByTestId("offline-no-storage")).toHaveCount(0);
  for (const name of ["alpha", "beta", "gamma"]) {
    await expect(heading(page)).toHaveText(name);
    await page.keyboard.press("a");
  }
  // The third write was refused: the banner says so, and nothing was dropped.
  await expect(page.getByTestId("offline-no-storage")).toContainText("is full");
  await page.getByRole("link", { name: /^Decided/ }).click();
  await expect(rows(page)).toHaveCount(3);
  await page.getByRole("button", { name: "Decisions file", exact: true }).click();
  const download = page.waitForEvent("download");
  await page.getByRole("menuitem", { name: /Download the decisions file/ }).click();
  const saved = JSON.parse(readFileSync((await (await download).path())!, "utf-8"));
  expect(saved.map((d: { component: string }) => d.component)).toEqual([
    "pkg:github/acme/alpha", "pkg:github/acme/beta", "pkg:github/acme/gamma",
  ]);
  // Undo reads the same memory, not the two entries the browser kept.
  await page.getByRole("button", { name: "Undo" }).click();
  await expect(page.getByRole("link", { name: /^Decided/ })).toContainText("2");
});

test("a browser that keeps nothing is told when the page opens", async ({ page }) => {
  await page.addInitScript(() => {
    Storage.prototype.setItem = () => { throw new DOMException("denied", "SecurityError"); };
  });
  await open(page, "en", { reviewer: "" });
  await expect(page.getByTestId("offline-no-storage")).toBeVisible();
});

test("served by the web server's policy, the page still draws its checkboxes", async ({ page }) => {
  // The header the server sends with a review page: read from the server's source so the two cannot drift.
  const source = readFileSync(new URL("../../../server.py", import.meta.url).pathname, "utf-8");
  const literal = source.match(/REVIEW_PAGE_CSP = \(([\s\S]*?)\)\n/)![1];
  const csp = [...literal.matchAll(/"([^"]*)"/g)].map((m) => m[1]).join("");
  expect(csp).toContain("sandbox");
  await page.route("**/served-review", (r) =>
    r.fulfill({ contentType: "text/html; charset=utf-8", headers: { "Content-Security-Policy": csp }, body: readFileSync(pages.en, "utf-8") }),
  );
  await page.addInitScript(() => {
    (window as unknown as { blocked: string[] }).blocked = [];
    document.addEventListener("securitypolicyviolation", (e) => (window as unknown as { blocked: string[] }).blocked.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  await page.goto("/served-review");
  await page.getByTestId("match-detail").waitFor();
  const box = page.getByRole("checkbox", { name: "Select alpha", exact: true });
  await box.check();
  await expect(box).toBeChecked();
  // The tick of a checked box is an image; a policy without img-src data: would refuse it.
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => (window as unknown as { blocked: string[] }).blocked)).toEqual([]);
  await page.screenshot({ path: process.env.SERVED_SHOT || undefined, clip: { x: 0, y: 150, width: 400, height: 250 } });
});

for (const scheme of ["light", "dark"] as const) {
  test(`the page has no axe violations (${scheme})`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
    await open(page);
    const check = async () => {
      const found = (await new AxeBuilder({ page }).analyze()).violations;
      expect(found.flatMap((v) => v.nodes.map((n) => `${v.id} ${n.target} ${n.any[0]?.message}`))).toEqual([]);
    };
    await check();
    for (const tab of ["Files", "Source tree", "History", "Compare"]) {
      await page.getByRole("tab", { name: new RegExp(`^${tab}`) }).click();
      await check();
    }
    await page.getByRole("button", { name: "Make reviewed SBOM" }).click();
    await page.getByRole("dialog").waitFor();
    await check();
  });
}
