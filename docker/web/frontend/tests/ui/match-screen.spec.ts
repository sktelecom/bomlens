// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import AxeBuilder from "@axe-core/playwright";
import { test, expect, type Page } from "@playwright/test";

import { type CarryOffer, fakeReview, ITEMS, fetchedOrigin, originError, type OriginRequest } from "./match-screen-fixtures";

// The source match review in the app: the lists, the comparison, decisions and
// the reviewed SBOM.
const REVIEW = "/#/scan/demo_1.0/matches";

async function open(page: Page, { reviewer = "Kim", hash = REVIEW } = {}) {
  const server = await fakeReview(page);
  if (reviewer) await page.addInitScript((n) => localStorage.setItem("bomlens.reviewer", n), reviewer);
  await page.goto(hash);
  await page.getByTestId("match-detail").waitFor();
  return server;
}

const heading = (page: Page) => page.getByTestId("match-detail").getByRole("heading", { level: 2 });
const rows = (page: Page) => page.getByTestId("match-rows").getByRole("link");

test("the Overview leads to the screen, and the address names tab and item", async ({ page }) => {
  await fakeReview(page);
  await page.goto("/#/scan/demo_1.0");
  await expect(page.getByTestId("match-tabs")).toContainText("To decide");
  await page.getByTestId("match-entry").getByRole("link", { name: "Start review" }).click();
  await expect(page).toHaveURL(/#\/scan\/demo_1\.0\/matches$/);
  await expect(heading(page)).toHaveText("src/net/checksum.c");
  await expect(rows(page)).toHaveCount(3);
  await rows(page).filter({ hasText: "zcodec" }).click();
  await expect(page).toHaveURL(/matches\/pkg%3Agithub%2Fexample%2Fzcodec\?tab=decide$/);
  await expect(heading(page)).toHaveText("zcodec");
  await page.goBack();
  await expect(heading(page)).toHaveText("src/net/checksum.c");
  await page.goForward();
  await expect(heading(page)).toHaveText("zcodec");
  // A tab of its own.
  await page.getByRole("link", { name: /^Check again/ }).click();
  await expect(heading(page)).toHaveText("strbuf");
  await expect(page.getByTestId("match-previous")).toContainText("written in house");
});

test("search and reason narrow the list", async ({ page }) => {
  await open(page);
  await page.getByRole("textbox", { name: "Search by name or file" }).fill("zcod");
  await expect(rows(page)).toHaveCount(1);
  await page.getByRole("textbox", { name: "Search by name or file" }).fill("nothing-like-it");
  await expect(page.getByTestId("match-list-empty")).toContainText("Nothing matches");
});

test("the comparison marks differing lines and keeps source text as text", async ({ page }) => {
  await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget` });
  const compare = page.getByTestId("match-compare");
  await expect(compare).toContainText("long total = 0;");
  await expect(compare).toContainText("<script>alert(1)</script>", { useInnerText: true });
  await expect(compare).toContainText("Region 1");
  await expect(compare).toContainText("2 of 14 lines differ");
  await page.keyboard.press("]");
  await expect(compare).toContainText("File 2 of 3");
  await page.keyboard.press("[");
  await expect(compare).toContainText("File 1 of 3");
});

test("adding is saved at once, moves on, and can be undone", async ({ page }) => {
  const server = await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget` });
  await page.getByTestId("match-decision-bar").getByRole("button", { name: "Add as third-party code" }).click();
  await expect(heading(page)).toHaveText("zcodec");
  await expect(page.getByTestId("match-last")).toContainText("Just decided: libwidget");
  await expect(page.getByTestId("match-screen-progress")).toContainText("1 of 4");
  expect(server.sent[0]).toMatchObject({
    version: 0,
    entry: { decision: "add", component: "pkg:github/example/libwidget", reviewer: "Kim" },
  });
  expect((server.sent[0].entry as { reason: string }).reason).not.toBe("");

  await page.keyboard.press("u");
  await expect(heading(page)).toHaveText("libwidget");
  expect(server.sent[1]).toEqual({ version: 1, undo: true });
  expect(server.decisions).toHaveLength(0);
});

test("the reviewer is asked once and never saved empty", async ({ page }) => {
  const server = await open(page, { reviewer: "" });
  await rows(page).filter({ hasText: "zcodec" }).click();
  await expect(heading(page)).toHaveText("zcodec");
  await page.keyboard.press("a");
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toContainText("Enter your name.");
  expect(server.sent).toHaveLength(0);
  await dialog.getByRole("textbox").fill("Park");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-last")).toContainText("zcodec");
  expect(server.sent[0]).toMatchObject({ entry: { reviewer: "Park" } });
  await page.keyboard.press("a");
  await expect.poll(() => server.sent.length).toBe(2);
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("a decision that needs a reason asks for it", async ({ page }) => {
  const server = await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Fzcodec` });
  await page.getByTestId("match-decision-bar").getByRole("button", { name: "Our own code" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toContainText("Give a reason.");
  expect(server.sent).toHaveLength(0);
  const reason = dialog.getByRole("textbox");
  await reason.fill("internal repository");
  // Letters typed here are text, not shortcuts.
  await reason.press("a");
  await reason.press("Control+Enter");
  await expect(dialog).toHaveCount(0);
  expect(server.sent[0]).toMatchObject({ entry: { decision: "ours", reason: "internal repositorya" } });
});

test("a source with several candidates is chosen from a table with a reason", async ({ page }) => {
  const server = await open(page);
  const table = page.getByTestId("match-detail").getByRole("table").first();
  await expect(table).toContainText("netsum");
  await expect(table).toContainText("tinysum");
  await expect(page.getByTestId("match-detail")).toContainText("different license obligations");
  // The original could not be fetched: say why and where to look.
  await expect(page.getByTestId("origin-missing")).toContainText("No known address holds this file.");
  await expect(page.getByTestId("origin-missing").getByRole("link")).toHaveAttribute("href", "https://example.test/netsum");
  await page.keyboard.press("2");
  await expect(page.getByTestId("match-decision-bar")).toContainText("tinysum");
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("asks less of you");
  await dialog.getByRole("textbox").fill("the file header names it");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toHaveCount(0);
  expect(server.sent[0]).toMatchObject({
    entry: { decision: "origin", contest: "contest:abc123", choice: "pkg:github/example/tinysum" },
  });
});

test("Enter on the chosen row or a candidate opens the origin dialog", async ({ page }) => {
  await open(page);
  await rows(page).filter({ hasText: "checksum.c" }).click();
  await page.keyboard.press("2");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByTestId("match-detail").getByRole("radio").first().check();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
});

test("the reviewed SBOM is made from the saved decisions", async ({ page }) => {
  const server = await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Fzcodec` });
  await page.getByRole("button", { name: "Make reviewed SBOM" }).click();
  await expect(page.getByRole("dialog")).toContainText("Make at least one decision first.");
  await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();
  // The focus went back to the action in the header, where no key decides.
  await heading(page).click();
  await page.keyboard.press("a");
  await expect(page.getByTestId("match-last")).toContainText("zcodec");
  await page.getByRole("button", { name: "Make reviewed SBOM" }).click();
  await expect(page.getByRole("dialog")).toContainText("demo_1.0_bom.reviewed.json");
  await page.getByRole("dialog").getByRole("button", { name: "Make", exact: true }).click();
  const made = page.getByTestId("match-made");
  await expect(made).toContainText("Decisions applied: 1.");
  await expect(made.getByRole("link")).toHaveAttribute("href", /demo_1\.0_bom\.reviewed\.json/);
  expect(server.sent[1]).toEqual({ apply: { version: 1 } });
});

test("decisions can be taken out and loaded again, and the offline page is offered", async ({ page }) => {
  const server = await open(page);
  await page.getByRole("button", { name: "Decisions file", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: /offline review page/ })).toHaveAttribute(
    "href",
    /demo_1\.0_vendored_review\.html/,
  );
  await page.keyboard.press("Escape");
  await page.locator('[data-testid="match-screen"] input[type="file"]').setInputFiles({
    name: "d.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify([{ decision: "add", component: ITEMS[2].key, reason: "r", reviewer: "Lee" }])),
  });
  await expect(page.getByTestId("match-notice")).toContainText("Decisions loaded: 1.");
  await page.getByRole("button", { name: "Decisions file", exact: true }).click();
  const download = page.waitForEvent("download");
  await page.getByRole("menuitem", { name: /Download the decisions file/ }).click();
  expect((await download).suggestedFilename()).toBe("snippet-decisions.json");
  expect(server.sent).toHaveLength(1);
});

test("a decision made elsewhere reloads the list", async ({ page }) => {
  await open(page);
  await page.route(/\/match-review\/decisions\?/, (r) =>
    r.fulfill({ status: 409, contentType: "application/json", body: JSON.stringify({ error: "changed", version: 5 }) }),
  );
  await page.keyboard.press("x");
  await expect(page.getByTestId("match-notice")).toContainText("changed elsewhere");
});

test("the ? key lists the shortcuts of this screen", async ({ page }) => {
  await open(page);
  await page.keyboard.press("?");
  await expect(page.getByTestId("match-shortcuts")).toContainText("Next or previous matched region");
  await expect(page.getByRole("dialog")).toHaveCount(1);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("a scan that kept no review data shows the earlier screen", async ({ page }) => {
  await fakeReview(page);
  await page.route(/\/match-review\?id=/, (r) =>
    r.fulfill({ status: 404, contentType: "application/json", body: JSON.stringify({ error: "no", code: "no_review_data" }) }),
  );
  await page.goto(REVIEW);
  await expect(page.getByRole("link", { name: "Open the review page" })).toBeVisible();
});

for (const theme of ["light", "dark"]) {
  test(`the review screen and its dialogs have no axe violations (${theme})`, async ({ page }) => {
    // A dialog is measured once it is there, not while it fades in.
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.addInitScript((t) => localStorage.setItem("sbom.theme", t), theme);
    await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget` });
    const check = async () => {
      const found = (await new AxeBuilder({ page }).analyze()).violations;
      expect(found.flatMap((v) => v.nodes.map((n) => `${v.id} ${n.target} ${n.any[0]?.message}`))).toEqual([]);
    };
    await page.getByTestId("match-compare").getByText("long total = 0;").waitFor();
    await check();
    for (const tab of ["Files", "Source tree", "History", "Compare"]) {
      await page.getByRole("tab", { name: new RegExp(`^${tab}`) }).click();
      await check();
    }
    await rows(page).filter({ hasText: "checksum.c" }).click();
    await page.getByTestId("origin-missing").waitFor();
    await check();
    // The next candidate's original arrives, so the fetched side is measured too.
    await page.route(/\/match-review\/origin\?/, (r) =>
      r.fulfill({ contentType: "application/json", body: JSON.stringify(fetchedOrigin(r.request().postDataJSON()).body) }),
    );
    await page.keyboard.press("2");
    await expect(page.getByTestId("match-compare")).toContainText("lines differ");
    await check();
    await page.keyboard.press("o");
    await page.getByRole("dialog").waitFor();
    await check();
    await page.keyboard.press("Escape");
    // The bulk bar and its question.
    await page.getByRole("checkbox", { name: /^Select / }).first().check();
    await page.getByTestId("match-bulk-bar").waitFor();
    await check();
    await page.getByRole("button", { name: "Decide selected" }).click();
    await page.getByRole("menuitem", { name: "Our own code" }).click();
    await page.getByRole("dialog").waitFor();
    await check();
    await page.keyboard.press("Escape");
    await page.goto("/#/scan/demo_1.0");
    await page.getByTestId("match-tabs").waitFor();
    await check();
  });
}

/** A key as a browser reports it with a Korean input method on. */
const hangul = (page: Page, key: string, code: string, isComposing = false) =>
  page.evaluate(
    (init) => (document.activeElement ?? document.body).dispatchEvent(new KeyboardEvent("keydown", { ...init, bubbles: true })),
    { key, code, isComposing },
  );

test("letter shortcuts work with a Korean input method on", async ({ page }) => {
  const server = await open(page);
  await hangul(page, "ㅓ", "KeyJ");
  await expect(heading(page)).toHaveText("libwidget");
  await hangul(page, "ㅁ", "KeyA", true);
  await hangul(page, "ㅁ", "KeyA");
  await expect(heading(page)).toHaveText("zcodec");
  expect(server.sent).toHaveLength(1);
  expect(server.sent[0]).toMatchObject({ entry: { decision: "add", component: "pkg:github/example/libwidget" } });
});

test("keys pressed in the navigation or the top bar decide nothing", async ({ page }) => {
  const server = await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Fzcodec` });
  for (const place of [page.getByRole("link", { name: /Source match review/ }), page.getByRole("button", { name: "EN, English" })]) {
    await place.focus();
    for (const key of ["a", "l", "x", "u", "j"]) await page.keyboard.press(key);
  }
  await expect(heading(page)).toHaveText("zcodec");
  // On the screen's own actions in the result header: moving, not deciding.
  await page.getByRole("button", { name: "Decisions file", exact: true }).focus();
  await page.keyboard.press("a");
  await page.keyboard.press("k");
  await expect(heading(page)).toHaveText("libwidget");
  expect(server.sent).toHaveLength(0);
});

/** Hold the next saves until `release` is called. */
async function holdSaves(page: Page) {
  let release = () => {};
  const gate = new Promise<void>((done) => (release = done));
  await page.route(/\/match-review\/decisions\?/, async (route) => {
    await gate;
    await route.fallback();
  });
  return release;
}

test("a save that ends after the reader moved on leaves them where they are", async ({ page }) => {
  const server = await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget` });
  const release = await holdSaves(page);
  await page.keyboard.press("a");
  await page.keyboard.press("k");
  await expect(heading(page)).toHaveText("src/net/checksum.c");
  release();
  await expect(page.getByTestId("match-last")).toContainText("libwidget");
  await expect(heading(page)).toHaveText("src/net/checksum.c");
  expect(server.sent).toHaveLength(1);
});

test("a save that ends after the reader left the screen does not bring them back", async ({ page }) => {
  const server = await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget` });
  const release = await holdSaves(page);
  await page.keyboard.press("a");
  await page.getByRole("link", { name: "Overview" }).click();
  await expect(page.getByTestId("match-review")).toBeVisible();
  release();
  await expect.poll(() => server.sent.length).toBe(1);
  // The counts still follow the saved decision.
  await expect(page.getByTestId("match-progress")).toContainText("1 of 4");
  await expect(page).toHaveURL(/#\/scan\/demo_1\.0$/);
});

test("a long list is drawn a page at a time", async ({ page }) => {
  const many = Array.from({ length: 450 }, (_, i) => {
    const name = `lib${String(i).padStart(3, "0")}`;
    return { ...ITEMS[1], id: name, key: name, name };
  });
  await fakeReview(page, { items: many });
  await page.goto(REVIEW);
  await expect(page.getByTestId("match-detail")).toBeVisible();
  await expect(rows(page)).toHaveCount(200);
  await page.getByRole("button", { name: "Show more (250 left)" }).click();
  await expect(rows(page)).toHaveCount(400);
  // An address deeper in the list draws as far as its row.
  await page.goto(`${REVIEW}/lib449`);
  await expect(heading(page)).toHaveText("lib449");
  await expect(rows(page)).toHaveCount(450);
});

test("the Overview asks for the numbers of the review only", async ({ page }) => {
  await fakeReview(page);
  const asked: string[] = [];
  page.on("request", (r) => r.url().includes("/match-review") && asked.push(new URL(r.url()).search));
  await page.goto("/#/scan/demo_1.0");
  await expect(page.getByTestId("match-tabs")).toContainText("To decide");
  expect(asked.length).toBeGreaterThan(0);
  expect(asked.every((q) => q.includes("summary=1"))).toBe(true);
});

const treeTab = (page: Page) => page.getByRole("tab", { name: "Source tree" });

test("the source tree has a tab of its own and opens a matched file", async ({ page }) => {
  await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget` });
  // Not beside the code any more.
  await expect(page.getByTestId("match-compare")).toBeVisible();
  await expect(page.getByTestId("match-tree")).toHaveCount(0);
  await treeTab(page).click();
  await expect(treeTab(page)).toHaveAttribute("aria-selected", "true");
  await expect(page.getByTestId("match-compare")).toBeHidden();
  const tree = page.getByTestId("match-tree");
  const leaf = (name: string) => tree.getByRole("button", { name: new RegExp(`^${name.replace(".", "\\.")}`) });
  await expect(leaf("widget.c")).toContainText("82%");
  await expect(leaf("widget.c")).toHaveAttribute("aria-current", "true");
  // Unmatched files are listed, with nothing to open.
  await expect(tree.getByText("main.c")).toBeVisible();
  await expect(leaf("main.c")).toHaveCount(0);
  // Choosing a matched file opens its comparison.
  await leaf("list.c").click();
  await expect(page.getByRole("tab", { name: "Compare" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByTestId("match-compare")).toContainText("File 2 of 3");
  await treeTab(page).click();
  await expect(leaf("list.c")).toHaveAttribute("aria-current", "true");
  await expect(tree).toContainText("The source tree of the original release was not downloaded.");
  // A closed folder opens again when the compared file moves into it.
  await tree.getByRole("button", { name: "widget/" }).click();
  await expect(leaf("list.c")).toHaveCount(0);
  // The tree stays mounted: a round trip through the comparison leaves the folder closed.
  await page.getByRole("tab", { name: "Compare" }).click();
  await expect(tree).toBeHidden();
  await treeTab(page).click();
  await expect(tree.getByRole("button", { name: "widget/" })).toHaveAttribute("aria-expanded", "false");
  await expect(leaf("list.c")).toHaveCount(0);
  // Only moving the compared file into it opens it again.
  await page.getByRole("heading", { level: 2 }).click();
  await page.keyboard.press("]");
  await expect(page.getByTestId("match-compare")).toContainText("File 3 of 3");
  await treeTab(page).click();
  await expect(tree.getByRole("button", { name: "widget/" })).toHaveAttribute("aria-expanded", "true");
  await expect(leaf("map.c")).toHaveAttribute("aria-current", "true");
});

test("choosing a file of the tree keeps the compared candidate", async ({ page }) => {
  await open(page);
  await page.keyboard.press("2");
  await expect(page.getByTestId("match-compare")).toContainText("tinysum");
  await treeTab(page).click();
  await page.getByTestId("match-tree").getByRole("button", { name: /^checksum\.c/ }).click();
  await expect(page.getByRole("tab", { name: "Compare" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByTestId("match-decision-bar")).toContainText("tinysum");
  await expect(page.getByTestId("match-compare")).toContainText("tinysum");
});

test("the inner tabs are tabs: selected state, arrow keys and a panel", async ({ page }) => {
  await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget` });
  const tabs = page.getByRole("tablist", { name: "Views of this item" });
  await expect(tabs.getByRole("tab")).toHaveText([/^Compare/, /^Files/, /^Source tree/, /^History/]);
  await expect(tabs.locator("[aria-pressed]")).toHaveCount(0);
  const compare = tabs.getByRole("tab", { name: "Compare" });
  await expect(compare).toHaveAttribute("aria-selected", "true");
  await compare.focus();
  await page.keyboard.press("ArrowRight");
  await expect(tabs.getByRole("tab", { name: /^Files/ })).toHaveAttribute("aria-selected", "true");
  await expect(tabs.getByRole("tab", { name: /^Files/ })).toBeFocused();
  await expect(page.getByRole("tabpanel")).toContainText("src/widget/list.c");
  await page.keyboard.press("End");
  await expect(tabs.getByRole("tab", { name: "History" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByTestId("match-history-empty")).toContainText("No decision yet.");
});

test("the compare tab keeps its room now the tree is gone", async ({ page }) => {
  for (const [width, height] of [[1440, 900], [1280, 800]]) {
    await page.setViewportSize({ width, height });
    await open(page, { hash: `${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget` });
    const code = page.getByTestId("match-compare").getByRole("region");
    const box = (await code.boundingBox())!;
    expect(box.width).toBeGreaterThan(560);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  }
});

test("an original release tree is shown under ours when the scan has one", async ({ page }) => {
  await fakeReview(page, { originTrees: { libwidget: ["src/widget.c", "src/other.c"] } });
  await page.goto(`${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget`);
  await treeTab(page).click();
  const tree = page.getByTestId("match-tree");
  await expect(tree).toContainText("Original: libwidget");
  await expect(tree).toContainText("other.c");
});

test("an item without a stored original has it fetched and compared", async ({ page }) => {
  const asked: OriginRequest[] = [];
  let release = () => {};
  const held = new Promise<void>((resolve) => (release = resolve));
  await fakeReview(page, {
    origin: async (req) => {
      asked.push(req);
      if (req.file === 0) await held;
      return fetchedOrigin(req);
    },
  });
  await page.goto(REVIEW);
  const compare = page.getByTestId("match-compare");
  // Our file is readable while the original is on its way.
  await expect(page.getByTestId("origin-loading")).toContainText("Downloading the original file");
  await expect(compare).toContainText("int total = 0;");
  await expect(page.getByTestId("origin-missing")).toHaveCount(0);
  release();
  await expect(page.getByTestId("origin-loading")).toHaveCount(0);
  await expect(compare).toContainText("2 of 14 lines differ");
  await expect(compare.locator("td.diff").first()).toBeVisible();
  await expect(page.getByTestId("origin-missing")).toHaveCount(0);
  // Another candidate is another file.
  await page.keyboard.press("2");
  await expect.poll(() => asked.map((a) => a.file)).toEqual([0, 1]);
  expect(asked[1]).toEqual({ item: "contest:abc123", file: 1 });
});

test("a stored original is not fetched again", async ({ page }) => {
  let asked = 0;
  await fakeReview(page, {
    origin: (req) => {
      asked++;
      return fetchedOrigin(req);
    },
  });
  await page.goto(`${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget`);
  await expect(page.getByTestId("match-compare")).toContainText("2 of 14 lines differ");
  expect(asked).toBe(0);
});

for (const [code, status, reason] of [
  ["offline", 502, "could not be reached"],
  ["busy", 503, "still being downloaded"],
  ["upstream", 502, "refused the request or failed"],
  ["not_found", 404, "No known address holds this file."],
  ["too_large", 422, "over the size limit"],
  ["hash_mismatch", 422, "not the matched file"],
  ["blocked", 422, "not a public https address"],
] as const) {
  const final = ["too_large", "hash_mismatch", "blocked"].includes(code);
  test(`a fetch that fails with ${code} says why${final ? "" : " and can be tried again"}`, async ({ page }) => {
    let fail = true;
    await fakeReview(page, { origin: (req) => (fail ? originError(code, status) : fetchedOrigin(req)) });
    await page.goto(REVIEW);
    const card = page.getByTestId("origin-missing");
    await expect(card).toContainText(reason);
    await expect(card).toContainText("src/widget.c");
    // Asking again cannot change some answers.
    if (final) return expect(card.getByRole("button", { name: "Try again" })).toHaveCount(0);
    fail = false;
    await card.getByRole("button", { name: "Try again" }).click();
    await expect(card).toHaveCount(0);
    await expect(page.getByTestId("match-compare")).toContainText("2 of 14 lines differ");
    await expect(page.getByRole("region", { name: /^Comparison of/ })).toBeFocused();
  });
}

test("an original no longer wanted is not waited for, and passing files are not requested", async ({ page }) => {
  const asked: number[] = [];
  const aborted: number[] = [];
  await fakeReview(page, {
    origin: async (req) => {
      asked.push(req.file);
      if (req.file === 0) await new Promise(() => {});
      return fetchedOrigin(req);
    },
  });
  page.on("requestfailed", (r) => {
    if (r.url().includes("/match-review/origin")) aborted.push(r.postDataJSON().file);
  });
  await page.goto(REVIEW);
  await expect.poll(() => asked).toEqual([0]);
  await page.keyboard.press("2");
  await expect.poll(() => aborted).toEqual([0]);
  await expect.poll(() => asked).toEqual([0, 1]);
  // Back and forth faster than the debounce: only where the reader stops is asked.
  await page.keyboard.press("1");
  await page.keyboard.press("2");
  await expect(page.getByTestId("origin-loading")).toHaveCount(0);
  expect(asked).toEqual([0, 1, 1]);
});

test("folders opened for one item are closed again on the next", async ({ page }) => {
  await fakeReview(page, { originTrees: { libwidget: ["src/widget.c", "docs/readme.md"] } });
  await page.goto(`${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget`);
  await treeTab(page).click();
  const folder = page.getByTestId("match-tree").getByRole("button", { name: "docs/" }).first();
  await folder.click();
  await expect(folder).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("j");
  await page.keyboard.press("k");
  await expect(folder).toHaveAttribute("aria-expanded", "false");
});

test("with fetching switched off there is nothing to try again", async ({ page }) => {
  await fakeReview(page, { origin: () => originError("disabled", 403) });
  await page.goto(REVIEW);
  const card = page.getByTestId("origin-missing");
  await expect(card).toContainText("switched off");
  await expect(card.getByRole("button", { name: "Try again" })).toHaveCount(0);
});

// ---- deciding several at once ----

const gen = (n: number) => ({
  ...ITEMS[1],
  key: `pkg:github/example/gen${n}`,
  id: `pkg:github/example/gen${n}`,
  name: `gen${n}`,
  files: [{ ...ITEMS[1].files[0], path: `src/gen${n}/a.c`, rkey: `r:gen${n}`, akey: `a:gen${n}` }],
});
// A contest the bulk bar must leave out, a copyleft source, five plain ones and one to check again.
const MANY = [ITEMS[0], ITEMS[2], gen(1), gen(2), gen(3), gen(4), gen(5), ITEMS[3]];

async function openMany(page: Page) {
  const server = await fakeReview(page, { items: MANY });
  await page.addInitScript(() => localStorage.setItem("bomlens.reviewer", "Kim"));
  await page.goto(REVIEW);
  await page.getByTestId("match-detail").waitFor();
  return server;
}
const pick = (page: Page, name: string) => page.getByRole("checkbox", { name: `Select ${name}`, exact: true });
const bar = (page: Page) => page.getByTestId("match-bulk-bar");
async function decideSelected(page: Page, what: string) {
  await bar(page).getByRole("button", { name: "Decide selected" }).click();
  await page.getByRole("menuitem", { name: what, exact: true }).click();
}
const confirm = (page: Page) => page.getByRole("dialog");

test("a row can be ticked without moving the chosen row, and Shift extends the range", async ({ page }) => {
  await openMany(page);
  await expect(bar(page)).toHaveCount(0);
  const before = await heading(page).textContent();
  await pick(page, "gen1").click();
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("1 selected");
  await expect(heading(page)).toHaveText(before!);
  await pick(page, "gen4").click({ modifiers: ["Shift"] });
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("4 selected");
  for (const n of [1, 2, 3, 4]) await expect(pick(page, `gen${n}`)).toBeChecked();
  await expect(pick(page, "gen5")).not.toBeChecked();
  // Shift on a ticked row unticks the range.
  await pick(page, "gen2").click({ modifiers: ["Shift"] });
  for (const n of [2, 3, 4]) await expect(pick(page, `gen${n}`)).not.toBeChecked();
  await expect(pick(page, "gen1")).toBeChecked();
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("1 selected");
  await page.getByRole("button", { name: "Clear" }).click();
  await expect(bar(page)).toHaveCount(0);
});

test("the checkbox works from the keyboard and leaves j and k to move the rows", async ({ page }) => {
  await openMany(page);
  const box = pick(page, "gen2");
  await box.focus();
  await page.keyboard.press("Space");
  await expect(box).toBeChecked();
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("1 selected");
  const before = await heading(page).textContent();
  await page.keyboard.press("j");
  await expect(heading(page)).not.toHaveText(before!);
  await page.keyboard.press("k");
  await expect(heading(page)).toHaveText(before!);
  await box.focus();
  await page.keyboard.press("Space");
  await expect(bar(page)).toHaveCount(0);
});

test("select all shown ticks the filtered rows, and a coincidence is saved once for each", async ({ page }) => {
  const server = await openMany(page);
  await page.getByRole("textbox", { name: "Search by name or file" }).fill("gen");
  await page.getByTestId("match-select-all").check();
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("5 selected");
  await decideSelected(page, "Coincidence");
  const dialog = confirm(page);
  await expect(dialog).toContainText("5 items");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-done")).toContainText("Decided 5 items: Coincidence");
  // Every row of the search was decided, so the focus goes to the search box.
  await expect(page.getByRole("textbox", { name: "Search by name or file" })).toBeFocused();
  await expect(bar(page)).toHaveCount(0);
  expect(server.sent.map((b) => b.version)).toEqual([0, 1, 2, 3, 4]);
  expect(server.decisions.map((d) => d.component)).toEqual([1, 2, 3, 4, 5].map((n) => `pkg:github/example/gen${n}`));
  expect(server.decisions.every((d) => d.decision === "coincidence" && d.reviewer === "Kim")).toBe(true);
  await expect(page.getByTestId("match-screen-progress")).toContainText("of");
});

test("a source with candidates that differ is left out and the bar says how many", async ({ page }) => {
  const server = await openMany(page);
  await page.getByTestId("match-select-all").check();
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("7 selected");
  await expect(bar(page).getByTestId("match-bulk-left-out")).toHaveText(
    "1 left out: multiple sources with different obligations.",
  );
  await decideSelected(page, "Later");
  const dialog = confirm(page);
  await expect(dialog.getByTestId("match-bulk-dialog-left-out")).toContainText("1 left out");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-done")).toContainText("Decided 6 items");
  await expect(page.locator('.bl-mr-item[aria-current="true"]')).toBeFocused();
  expect(server.sent).toHaveLength(6);
  // The contest the decision left out stays ticked.
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("1 selected");
  expect(server.decisions.some((d) => d.contest)).toBe(false);
});

test("a copyleft item is counted in the question, and our code needs one reason for all", async ({ page }) => {
  const server = await openMany(page);
  await pick(page, "zcodec").click();
  await pick(page, "gen1").click();
  await decideSelected(page, "Our own code");
  const dialog = confirm(page);
  await expect(dialog.getByTestId("match-bulk-copyleft")).toContainText("1 of these items is under a copyleft license");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toContainText("Give a reason.");
  expect(server.sent).toHaveLength(0);
  await dialog.getByRole("textbox").fill("internal repo");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-done")).toContainText("Decided 2 items");
  expect(server.decisions.map((d) => [d.decision, d.reason])).toEqual([
    ["ours", "internal repo"],
    ["ours", "internal repo"],
  ]);
});

test("adding as third-party code takes the same reason as the single decision", async ({ page }) => {
  const server = await openMany(page);
  await pick(page, "gen1").click();
  await decideSelected(page, "Add as third-party code");
  await confirm(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-done")).toBeVisible();
  expect(server.decisions[0]).toMatchObject({ decision: "add", component: "pkg:github/example/gen1" });
  expect(server.decisions[0].reason).toBeTruthy();
});

test("Undo takes back exactly the decisions of the bulk, newest first", async ({ page }) => {
  const server = await openMany(page);
  await pick(page, "gen1").click();
  await pick(page, "gen3").click({ modifiers: ["Shift"] });
  await decideSelected(page, "Coincidence");
  await confirm(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-done")).toContainText("Decided 3 items");
  await page.getByTestId("match-bulk-done").locator("xpath=..").getByRole("button", { name: "Undo" }).click();
  await expect(page.getByTestId("match-bulk-done")).toHaveCount(0);
  expect(server.sent.slice(3)).toEqual([
    { version: 3, undo: true },
    { version: 4, undo: true },
    { version: 5, undo: true },
  ]);
  expect(server.decisions).toHaveLength(0);
  await expect(rows(page).filter({ hasText: "gen1" })).toHaveCount(1);
});

test("a save that fails stops, says how many were saved and keeps the rest selected", async ({ page }) => {
  const server = await openMany(page);
  let calls = 0;
  await page.route(/\/match-review\/decisions\?/, (route) => {
    if (++calls === 3) return route.fulfill({ status: 500, contentType: "application/json", body: '{"error":"boom"}' });
    return route.fallback();
  });
  for (const n of [1, 2, 3, 4]) await pick(page, `gen${n}`).click();
  await decideSelected(page, "Coincidence");
  await confirm(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-notice")).toContainText("Saved 2 of 4");
  expect(server.decisions).toHaveLength(2);
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("2 selected");
  await expect(pick(page, "gen3")).toBeChecked();
  await expect(pick(page, "gen1")).toHaveCount(0);
});

test("a bulk undo that meets a change made elsewhere says how far it got", async ({ page }) => {
  const server = await openMany(page);
  await pick(page, "gen1").click();
  await pick(page, "gen2").click();
  await decideSelected(page, "Coincidence");
  await confirm(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-done")).toBeVisible();
  let undos = 0;
  await page.route(/\/match-review\/decisions\?/, (route) => {
    if (route.request().postDataJSON().undo && ++undos === 2) {
      return route.fulfill({ status: 409, contentType: "application/json", body: '{"error":"changed","version":9}' });
    }
    return route.fallback();
  });
  await page.getByTestId("match-bulk-done").locator("xpath=..").getByRole("button", { name: "Undo all 2" }).click();
  await expect(page.getByTestId("match-notice")).toContainText("Undid 1 of 2");
  expect(server.decisions).toHaveLength(1);
});

test("the choice is kept when a search hides rows, with their count, and ends with the tab", async ({ page }) => {
  await openMany(page);
  await pick(page, "gen1").click();
  await pick(page, "gen2").click();
  await page.getByRole("textbox", { name: "Search by name or file" }).fill("gen2");
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("2 selected");
  await expect(bar(page).getByTestId("match-bulk-hidden")).toHaveText("(1 not shown)");
  await page.getByRole("textbox", { name: "Search by name or file" }).fill("");
  await expect(bar(page).getByTestId("match-bulk-hidden")).toHaveCount(0);
  await page.getByRole("link", { name: /^Check again/ }).click();
  await expect(bar(page)).toHaveCount(0);
  await expect(page.getByRole("checkbox", { name: /^Select / }).first()).not.toBeChecked();
  await page.getByRole("link", { name: /^To decide/ }).click();
  await expect(bar(page)).toHaveCount(0);
  await expect(pick(page, "gen1")).not.toBeChecked();
});

test("only lists that wait for a decision have checkboxes", async ({ page }) => {
  await openMany(page);
  await page.getByRole("link", { name: /^Confirmed by evidence/ }).click();
  await expect(page.getByRole("checkbox")).toHaveCount(0);
});

test("a save refused after someone else decided leaves Undo with nothing of theirs to take back", async ({ page }) => {
  const server = await openMany(page);
  let calls = 0;
  await page.route(/\/match-review\/decisions\?/, (route) => {
    if (++calls === 2) server.external({ decision: "coincidence", component: "pkg:github/example/zcodec", reviewer: "Lee" });
    return route.fallback();
  });
  for (const n of [1, 2, 3]) await pick(page, `gen${n}`).click();
  await decideSelected(page, "Coincidence");
  await confirm(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-notice")).toContainText("Saved 1 of 3");
  await expect(page.getByTestId("match-last")).toContainText("Last decision");
  await expect(page.getByTestId("match-bulk-done")).toHaveCount(0);
  expect(server.decisions.map((d) => d.reviewer)).toEqual(["Kim", "Lee"]);
  expect(server.sent.some((b) => b.undo)).toBe(false);
});

test("decisions loaded from a file end the bulk Undo", async ({ page }) => {
  const server = await openMany(page);
  await pick(page, "gen1").click();
  await decideSelected(page, "Coincidence");
  await confirm(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-done")).toBeVisible();
  const list = [{ decision: "later", component: "pkg:github/example/gen2", reviewer: "Lee" }];
  await page.locator('[data-testid="match-screen"] input[type="file"]').setInputFiles({
    name: "d.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(list)),
  });
  await expect(page.getByTestId("match-notice")).toContainText("Decisions loaded");
  await expect(page.getByTestId("match-bulk-done")).toHaveCount(0);
  expect(server.sent.some((b) => b.undo)).toBe(false);
});

test("a save is limited to 200 items and says what is left", async ({ page }) => {
  test.setTimeout(60000);
  const many = Array.from({ length: 205 }, (_, i) => gen(1000 + i));
  const server = await fakeReview(page, { items: many });
  await page.addInitScript(() => localStorage.setItem("bomlens.reviewer", "Kim"));
  await page.goto(REVIEW);
  await page.getByTestId("match-select-all").check();
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("205 selected");
  await decideSelected(page, "Later");
  await expect(confirm(page).getByTestId("match-bulk-capped")).toContainText("200 are saved now. 5 more");
  await confirm(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-done")).toContainText("Decided 200 items", { timeout: 45000 });
  expect(server.sent).toHaveLength(200);
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("5 selected");
});

test("Cancel stops the save between items and keeps the rest ticked", async ({ page }) => {
  const server = await openMany(page);
  let open!: () => void;
  const gate = new Promise<void>((r) => (open = r));
  let calls = 0;
  await page.route(/\/match-review\/decisions\?/, async (route) => {
    if (++calls === 2) await gate;
    return route.fallback();
  });
  for (const n of [1, 2, 3, 4]) await pick(page, `gen${n}`).click();
  await decideSelected(page, "Coincidence");
  await confirm(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-progress")).toContainText("Saving 1 of 4");
  await expect(pick(page, "gen3")).toBeDisabled();
  await expect(bar(page).getByRole("button", { name: "Cancel" })).toBeFocused();
  await bar(page).getByRole("button", { name: "Cancel" }).click();
  open();
  await expect(page.getByTestId("match-notice")).toContainText("Stopped after 2 of 4");
  expect(server.decisions).toHaveLength(2);
  await expect(bar(page).getByTestId("match-bulk-count")).toHaveText("2 selected");
  await expect(page.getByTestId("match-bulk-progress")).toHaveCount(0);
});

test("rows with the same name get different checkbox names", async ({ page }) => {
  const twin = { ...gen(1), key: "pkg:github/example/other", id: "pkg:github/example/other", purl: "pkg:github/other/gen1" };
  const server = await fakeReview(page, { items: [gen(1), twin] });
  await page.addInitScript(() => localStorage.setItem("bomlens.reviewer", "Kim"));
  await page.goto(REVIEW);
  await expect(page.getByRole("checkbox", { name: /^Select gen1 \(/ })).toHaveCount(2);
  expect(server.sent).toHaveLength(0);
});

test("a decision key on another row's tick box does nothing, and on the open row's decides it", async ({ page }) => {
  const server = await openMany(page);
  await pick(page, "gen3").focus();
  await page.keyboard.press("a");
  expect(server.sent).toHaveLength(0);
  const current = await heading(page).textContent();
  await page.getByTestId("match-rows").getByRole("link", { name: /gen2/ }).click();
  await expect(heading(page)).toHaveText("gen2");
  await pick(page, "gen2").focus();
  await page.keyboard.press("a");
  await expect.poll(() => server.sent.length).toBe(1);
  expect(current).not.toBeNull();
});

test("the bulk menu is off when nothing ticked fits any decision", async ({ page }) => {
  await openMany(page);
  await pick(page, "src/net/checksum.c").click();
  await expect(bar(page).getByRole("button", { name: "Decide selected" })).toBeDisabled();
  await pick(page, "gen1").click();
  await expect(bar(page).getByRole("button", { name: "Decide selected" })).toBeEnabled();
});

test("the u key undoes one decision even after a bulk, and the bulk keeps the rest", async ({ page }) => {
  const server = await openMany(page);
  await pick(page, "gen1").click();
  await pick(page, "gen2").click();
  await decideSelected(page, "Coincidence");
  await confirm(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("match-bulk-done")).toContainText("Decided 2 items");
  await page.keyboard.press("u");
  await expect(page.getByTestId("match-bulk-done")).toContainText("Decided 1 item");
  expect(server.sent.filter((b) => b.undo)).toHaveLength(1);
  expect(server.decisions).toHaveLength(1);
});

test("the history marks the newest entry Current and reads the older ones as replaced", async ({ page }) => {
  const server = await fakeReview(page);
  const component = "pkg:github/example/libwidget";
  server.external({ decision: "add", component, reviewer: "Kim", reason: "first look", at: "2026-12-10T09:00:00Z", needs_sample: "true" as never });
  server.external({ decision: "ours", component, reviewer: "Park", reason: "written in house", at: "2026-12-11T09:00:00Z" });
  await page.addInitScript((n) => localStorage.setItem("bomlens.reviewer", n), "Kim");
  await page.goto(`${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget?tab=decided`);
  await page.getByRole("tab", { name: "History" }).click();
  const current = page.getByTestId("match-history-current");
  await expect(current).toHaveCount(1);
  await expect(current).toContainText("Our own code");
  await expect(current).toContainText("Current");
  await expect(current).not.toContainText("Needs a second look");
  const old = page.getByTestId("match-history-old");
  await expect(old).toHaveCount(1);
  await expect(old).toContainText("Added as third-party code");
  await expect(old).toContainText("Replaced");
  await expect(old).toContainText("Needs a second look");
});

test("an item that is back in Check again has no Current entry in its history", async ({ page }) => {
  await fakeReview(page);
  const strbuf = ITEMS.find((i) => i.key === "pkg:github/example/strbuf")!;
  const old = strbuf.previous!.decision;
  const tabs = { decide: 2, recheck: 1, decided: 0, auto: 1, reference: 1 };
  await page.route(/\/match-review\?id=/, (r) =>
    r.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        id: "demo_1.0", name: "demo", version: 1, items: ITEMS, tree: [], originTrees: {}, decisions: [old], tabs, reviewed: null,
        counts: { decide: 2, auto: 1, reference: 1, decided: 0, total: 3, recheck: 1, reasons: {} },
      }),
    }),
  );
  await page.goto(`${REVIEW}/pkg%3Agithub%2Fexample%2Fstrbuf?tab=recheck`);
  await page.getByRole("tab", { name: "History" }).click();
  await expect(page.getByTestId("match-history-current")).toHaveCount(0);
  await expect(page.getByTestId("match-history-old")).toContainText("written in house");
  await expect(page.getByTestId("match-history-old")).not.toContainText("Replaced");
});

const CARRY: CarryOffer = {
  from: { id: "demo_0.9", project: "demo", version: "0.9" },
  usable: 3,
  needsRecheck: 2,
  alreadyDecided: 0,
};

test("decisions of an earlier scan are offered, carried over on a click and announced", async ({ page }) => {
  const server = await fakeReview(page, { carry: CARRY });
  await page.addInitScript((n) => localStorage.setItem("bomlens.reviewer", n), "Kim");
  await page.goto(REVIEW);
  const banner = page.getByTestId("match-carry");
  await expect(banner).toContainText("Decisions from demo_0.9 can be carried over: 3 still hold. 2 need another look and stay where they are.");
  await banner.getByRole("button", { name: "Carry over 3 decisions" }).click();
  await expect(banner).toHaveCount(0);
  await page.getByTestId("match-detail").waitFor();
  await page.waitForTimeout(300);
  await expect(banner).toHaveCount(0);
  expect(server.carried).toEqual([{ version: 0, from: "demo_0.9" }]);
  expect(server.decisions).toHaveLength(3);
  await expect(page.getByTestId("match-bulk-done")).toContainText("Decided 3 items: carried over from demo_0.9");
  await expect(page.locator("[aria-live=polite]").filter({ hasText: "Carried over 3 decisions from demo_0.9" })).toHaveCount(1);
});

test("Undo all takes back exactly the carried decisions", async ({ page }) => {
  const server = await fakeReview(page, { carry: CARRY });
  await page.addInitScript((n) => localStorage.setItem("bomlens.reviewer", n), "Kim");
  await page.goto(REVIEW);
  await page.getByTestId("match-carry-apply").click();
  await expect(page.getByTestId("match-bulk-done")).toBeVisible();
  await page.getByRole("button", { name: "Undo all 3" }).click();
  await expect(page.getByTestId("match-bulk-done")).toHaveCount(0);
  expect(server.decisions).toHaveLength(0);
});

test("a decision made after the carry ends Undo all", async ({ page }) => {
  const server = await fakeReview(page, { carry: CARRY });
  await page.addInitScript((n) => localStorage.setItem("bomlens.reviewer", n), "Kim");
  await page.goto(REVIEW);
  await page.getByTestId("match-carry-apply").click();
  await expect(page.getByTestId("match-bulk-done")).toBeVisible();
  server.external({ decision: "coincidence", component: "pkg:someone/else", reviewer: "Park", at: "2026-12-12T09:00:00Z" });
  await page.keyboard.press("x");
  await expect(page.getByTestId("match-bulk-done")).toHaveCount(0);
  expect(server.decisions.filter((d) => (d as { carried_from?: string }).carried_from)).toHaveLength(3);
});

test("a carry whose source changed says so and offers the new one", async ({ page }) => {
  await fakeReview(page, { carry: CARRY });
  await page.goto(REVIEW);
  await page.route(/\/match-review\/carry\?/, (r) =>
    r.request().method() === "GET"
      ? r.fulfill({ contentType: "application/json", body: JSON.stringify({ ...CARRY, from: { id: "demo_0.95", project: "demo", version: "0.95" } }) })
      : r.fulfill({ status: 409, contentType: "application/json", body: JSON.stringify({ error: "x", code: "carry_source_changed" }) }),
  );
  await page.getByTestId("match-carry-apply").click();
  await expect(page.getByTestId("match-notice")).toContainText("earlier scan to carry from has changed");
  await expect(page.getByTestId("match-carry")).toContainText("demo_0.95");
});

test("a carried decision says where it came from in the history", async ({ page }) => {
  const server = await fakeReview(page);
  server.external({
    decision: "ours", component: "pkg:github/example/libwidget", reviewer: "Park", reason: "written in house",
    at: "2026-11-01T09:00:00Z", carried_from: "demo_0.9",
  });
  await page.goto(`${REVIEW}/pkg%3Agithub%2Fexample%2Flibwidget?tab=decided`);
  await page.getByRole("tab", { name: "History" }).click();
  await expect(page.getByTestId("match-history-current")).toContainText("Carried over from demo_0.9");
  await expect(page.getByTestId("match-history-current")).toContainText("Park");
});

test("earlier decisions that cannot be carried are explained, with nothing to apply", async ({ page }) => {
  await fakeReview(page, { carry: { ...CARRY, usable: 0, needsRecheck: 1 } });
  await page.goto(REVIEW);
  const banner = page.getByTestId("match-carry");
  await expect(banner).toContainText("Decisions from demo_0.9 cannot be carried over: the matched files of 1 item changed since");
  await expect(page.getByTestId("match-carry-apply")).toHaveCount(0);
  await banner.getByRole("button", { name: "Close note" }).click();
  await expect(banner).toHaveCount(0);
});

test("the carry banner can be put away and stays away for the session", async ({ page }) => {
  await fakeReview(page, { carry: CARRY });
  await page.goto(REVIEW);
  await page.getByTestId("match-carry").getByRole("button", { name: "Not now" }).click();
  await expect(page.getByTestId("match-carry")).toHaveCount(0);
  await page.reload();
  await page.getByTestId("match-detail").waitFor();
  await expect(page.getByTestId("match-carry")).toHaveCount(0);
});

for (const [name, offer] of [
  ["there is no earlier scan", null],
  ["nothing of the earlier scan still holds or needs a look", { ...CARRY, usable: 0, needsRecheck: 0 }],
] as const) {
  test(`no carry banner when ${name}`, async ({ page }) => {
    await fakeReview(page, { carry: offer });
    await page.goto(REVIEW);
    await page.getByTestId("match-detail").waitFor();
    await expect(page.getByTestId("match-carry")).toHaveCount(0);
  });
}

test("a carry that meets a change made elsewhere says so and reloads", async ({ page }) => {
  await fakeReview(page, { carry: CARRY });
  await page.goto(REVIEW);
  await page.route(/\/match-review\/carry\?/, (r) =>
    r.request().method() === "GET"
      ? r.fulfill({ contentType: "application/json", body: JSON.stringify(CARRY) })
      : r.fulfill({ status: 409, contentType: "application/json", body: JSON.stringify({ error: "changed", version: 5 }) }),
  );
  await page.getByTestId("match-carry-apply").click();
  await expect(page.getByTestId("match-notice")).toContainText("changed elsewhere");
});

for (const theme of ["light", "dark"]) {
  test(`the carry banner has no axe violations (${theme})`, async ({ page }) => {
    await page.addInitScript((t) => localStorage.setItem("sbom.theme", t), theme);
    await fakeReview(page, { carry: CARRY });
    await page.goto(REVIEW);
    await page.getByTestId("match-carry").waitFor();
    const found = (await new AxeBuilder({ page }).analyze()).violations;
    expect(found.flatMap((v) => v.nodes.map((n) => `${v.id} ${n.target} ${n.any[0]?.message}`))).toEqual([]);
  });
}
