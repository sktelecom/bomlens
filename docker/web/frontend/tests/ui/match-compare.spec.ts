// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import AxeBuilder from "@axe-core/playwright";
import { test, expect, type Page } from "@playwright/test";

import { fakeReview, ITEMS } from "./match-screen-fixtures";

// The comparison of the source match review: where the colour is, one source
// line per row, folding, the section map and the overview's single entry.
const LIBWIDGET = "/#/scan/demo_1.0/matches/pkg%3Agithub%2Fexample%2Flibwidget";

/** 60 lines, the third and the last being 40 characters longer; line 30 differs. */
const long = (changed: boolean) =>
  Array.from({ length: 60 }, (_, i) => {
    const line = i === 29 && changed ? "int changed_line = 1;" : `int line_${i + 1} = ${i + 1};`;
    return i === 2 ? `${line} /* ${"a long comment ".repeat(20)} */` : line;
  }).join("\n") + "\n";

const WIDGETS = ITEMS.map((i) =>
  i.key === "pkg:github/example/libwidget"
    ? { ...i, files: i.files.map((f) => ({ ...f, lines: "all", oss_lines: "all" })) }
    : i,
);

async function open(page: Page, theme = "light") {
  await page.addInitScript((t) => localStorage.setItem("sbom.theme", t), theme);
  await fakeReview(page, { items: WIDGETS, texts: { ours: long(true), original: long(false) } });
  await page.goto(LIBWIDGET);
  await page.getByTestId("match-compare").getByText("int line_1 = 1;").first().waitFor();
  await page.mouse.move(0, 0);
}

const compare = (page: Page) => page.getByTestId("match-compare");

test("matched lines keep the page background; the number cell and differing lines are tinted", async ({ page }) => {
  await open(page);
  const bg = (sel: string) => compare(page).locator(sel).first().evaluate((el) => getComputedStyle(el).backgroundColor);
  const transparent = "rgba(0, 0, 0, 0)";
  expect(await bg("td.bl-mr-tx.same")).toBe(transparent);
  expect(await bg("td.bl-mr-no.same")).not.toBe(transparent);
  expect(await bg("td.bl-mr-tx.diff")).not.toBe(transparent);
  expect(await bg("td.bl-mr-tx.diff")).not.toBe(await bg("td.bl-mr-no.same"));
  // The differing line keeps its marker and a word for it.
  await expect(compare(page).locator("td.bl-mr-no.diff").first()).toContainText("differs");
  await expect(compare(page).locator("td.bl-mr-no.same").first()).toHaveCSS("font-variant-numeric", "tabular-nums");
});

test("long lines wrap by default; scrolling sideways keeps one line a row and the arrow keys work", async ({ page }) => {
  await open(page);
  const box = compare(page).getByRole("region");
  await expect(compare(page).locator("td.bl-mr-tx").first()).toHaveCSS("white-space", "pre-wrap");
  await expect(compare(page).getByRole("button", { name: "Wrap lines" })).toHaveAttribute("aria-pressed", "true");
  // Nothing is clipped or scrolled sideways: the long comment breaks inside the box.
  const wrapped = await box.evaluate((el) => ({ scroll: el.scrollWidth, client: el.clientWidth }));
  expect(wrapped.scroll).toBeLessThanOrEqual(wrapped.client + 1);
  const heights = await compare(page).locator("tbody tr[data-row]").evaluateAll((rows) => rows.map((r) => Math.round(r.getBoundingClientRect().height)));
  expect(Math.max(...heights)).toBeGreaterThan(20);

  await compare(page).getByRole("button", { name: "Scroll sideways" }).click();
  await expect(compare(page).locator("td.bl-mr-tx").first()).toHaveCSS("white-space", "pre");
  const lineHeights = await compare(page)
    .locator("tbody tr:not(.bl-mr-region):not(.bl-mr-gap)")
    .evaluateAll((rows) => rows.map((r) => Math.round(r.getBoundingClientRect().height)));
  expect(lineHeights.length).toBeGreaterThan(10);
  expect([...new Set(lineHeights)], lineHeights.join()).toEqual([20]);
  const wide = await box.evaluate((el) => ({ scroll: el.scrollWidth, client: el.clientWidth }));
  expect(wide.scroll).toBeGreaterThan(wide.client + 100);
  // The box is the one thing that scrolls, and the arrow keys move it.
  await box.focus();
  // Keyboard scrolling is animated, so each step is read only once the offset has stopped moving.
  const settled = async () => {
    let last = -1;
    await expect
      .poll(async () => {
        const now = await box.evaluate((el) => el.scrollLeft);
        const still = now === last;
        last = now;
        return still;
      }, { message: "the sideways scroll offset settles" })
      .toBe(true);
    return box.evaluate((el) => el.scrollLeft);
  };
  const start = await settled();
  await page.keyboard.press("ArrowRight");
  await expect.poll(() => box.evaluate((el) => el.scrollLeft)).toBeGreaterThan(start);
  const one = await settled();
  await page.keyboard.press("ArrowRight");
  await expect.poll(() => box.evaluate((el) => el.scrollLeft)).toBeGreaterThan(one);
  const two = await settled();
  await page.keyboard.press("ArrowLeft");
  await expect.poll(() => box.evaluate((el) => el.scrollLeft)).toBeLessThan(two);
  // Back to wrapping leaves no offset behind.
  await box.evaluate((el) => (el.scrollLeft = 500));
  await compare(page).getByRole("button", { name: "Wrap lines" }).click();
  await expect(compare(page).locator("td.bl-mr-tx").first()).toHaveCSS("white-space", "pre-wrap");
  await expect.poll(() => box.evaluate((el) => el.scrollLeft)).toBe(0);
  const cells = await compare(page).locator("td.bl-mr-no").first().evaluate((el) => el.getBoundingClientRect().x - el.closest("[role=region]")!.getBoundingClientRect().x);
  expect(cells).toBeLessThan(5);
});

test("identical runs are folded around the differing line and open again", async ({ page }) => {
  await open(page);
  const gaps = compare(page).locator("tr.bl-mr-gap");
  await expect(gaps).toHaveCount(2);
  await expect(gaps.first()).toContainText("Show 23 identical lines");
  await expect(gaps.last()).toContainText("Show 24 identical lines");
  // Three lines beside the difference stay.
  await expect(compare(page)).toContainText("int line_27 = 27;");
  await expect(compare(page)).not.toContainText("int line_26 = 26;");
  await expect(compare(page)).toContainText("int changed_line = 1;");
  await gaps.first().getByRole("button").click();
  await expect(gaps).toHaveCount(1);
  await expect(compare(page)).toContainText("int line_26 = 26;");
  // The whole file is still one click away.
  await compare(page).getByRole("button", { name: "Show whole file" }).click();
  await expect(gaps).toHaveCount(0);
  await expect(compare(page)).toContainText("int line_60 = 60;");
});

/** A long file with three matched regions; the original differs on one line of each. */
const manyLines = (n: number, changed: number[] = []) =>
  Array.from({ length: n }, (_, i) => (changed.includes(i + 1) ? `int changed_${i + 1};` : `int line_${i + 1} = ${i + 1};`)).join("\n") + "\n";

async function openRegions(page: Page) {
  const items = ITEMS.map((i) =>
    i.key === "pkg:github/example/libwidget"
      ? { ...i, files: i.files.map((f) => ({ ...f, lines: "20-120,300-400,800-900", oss_lines: "20-120,300-400,800-900" })) }
      : i,
  );
  await fakeReview(page, {
    items,
    texts: { ours: manyLines(1000, [60, 350, 850]), original: manyLines(1000) },
  });
  await page.goto(LIBWIDGET);
  await page.getByTestId("match-compare").getByText("Region 1").first().waitFor();
  await page.mouse.move(0, 0);
}

const current = (page: Page) => page.getByTestId("match-map").locator(".bl-mr-map-cur");
const scrollTop = (page: Page) => compare(page).getByRole("region").evaluate((el) => el.scrollTop);

test("the map marks every region; a click on a marker or on a gap moves the comparison there", async ({ page }) => {
  await openRegions(page);
  const map = page.getByTestId("match-map");
  await expect(map.locator("[data-region-map]")).toHaveCount(3);
  await expect(current(page)).toHaveAttribute("data-region-map", "0");
  // A marker of the last region.
  // Positions are taken inside the map, so the click scrolls the page to it first.
  const inMap = async (region: number, at: number) => {
    const marker = (await map.locator(`[data-region-map="${region}"]`).boundingBox())!;
    const track = (await map.boundingBox())!;
    return { x: 4, y: marker.y - track.y + marker.height * at };
  };
  await map.click({ position: await inMap(2, 0.5) });
  await expect(current(page)).toHaveAttribute("data-region-map", "2");
  await expect(compare(page)).toContainText("Region 3 of 3");
  await expect.poll(() => scrollTop(page)).toBeGreaterThan(0);
  // The edge of the marker, inside its minimum height, counts as well.
  await map.click({ position: await inMap(0, 0.95) });
  await expect(current(page)).toHaveAttribute("data-region-map", "0");
  // An empty part, in the middle of the stretch between two markers, scrolls to the
  // row at that height and changes no region.
  const first = (await map.locator('[data-region-map="0"]').boundingBox())!;
  const second = (await map.locator('[data-region-map="1"]').boundingBox())!;
  const track = (await map.boundingBox())!;
  const gap = second.y - (first.y + first.height);
  expect(gap).toBeGreaterThan(12);
  const y = first.y + first.height + gap / 2 - track.y;
  const total = await compare(page).locator("tbody tr[data-row]").count();
  await map.click({ position: { x: 4, y } });
  await expect(current(page)).toHaveAttribute("data-region-map", "0");
  const want = Math.floor((y / track.height) * total);
  const row = compare(page).locator(`tr[data-row="${want}"]`);
  await expect(row).toBeVisible();
  const box = (await compare(page).getByRole("region").boundingBox())!;
  await expect
    .poll(async () => {
      const at = await row.boundingBox();
      return at !== null && at.y >= box.y && at.y + at.height <= box.y + box.height;
    })
    .toBe(true);
});

test("n and p move between regions and wrap", async ({ page }) => {
  await openRegions(page);
  await page.getByRole("heading", { level: 2 }).click();
  await page.keyboard.press("n");
  await expect(compare(page)).toContainText("Region 2 of 3");
  await expect(current(page)).toHaveAttribute("data-region-map", "1");
  await expect.poll(() => scrollTop(page)).toBeGreaterThan(0);
  await page.keyboard.press("p");
  await page.keyboard.press("p");
  await expect(compare(page)).toContainText("Region 3 of 3");
  await expect(current(page)).toHaveAttribute("data-region-map", "2");
});

for (const lines of [7000, 40000]) {
  test(`the map reaches rows past the drawn ones in a file of ${lines} lines, drawing a bounded window`, async ({ page }) => {
    const items = ITEMS.map((i) =>
      i.key === "pkg:github/example/libwidget" ? { ...i, files: i.files.map((f) => ({ ...f, lines: "10-20", oss_lines: "10-20" })) } : i,
    );
    await fakeReview(page, { items, texts: { ours: manyLines(lines), original: manyLines(lines) } });
    await page.goto(LIBWIDGET);
    await compare(page).getByRole("button", { name: "Show whole file" }).click();
    const rows = compare(page).locator("tbody tr[data-row]");
    // The first rows have come in steps; wait for them all.
    await expect.poll(() => rows.count()).toBe(3000);
    const map = page.getByTestId("match-map");
    const track = (await map.boundingBox())!;
    // The most rows ever mounted at once, sampled on every frame after the click.
    await page.evaluate(() => {
      const w = window as unknown as { peak: number };
      w.peak = 0;
      // Counting starts at the click, before the screen's own handler runs.
      document.querySelector('[data-testid="match-map"]')!.addEventListener("click", () => (w.peak = 0), true);
      const tick = () => {
        w.peak = Math.max(w.peak, document.querySelectorAll("tr[data-row]").length);
        requestAnimationFrame(tick);
      };
      tick();
    });
    await map.click({ position: { x: 4, y: track.height * 0.9 } });
    const want = Math.floor(0.9 * (lines + 1));
    const middle = () =>
      compare(page)
        .getByRole("region")
        .evaluate((el) => {
          const r = el.getBoundingClientRect();
          const tr = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)?.closest("tr");
          return Number(tr?.getAttribute("data-row") ?? -1);
        });
    // A pixel of the map is a few rows, so the landing row is within a pixel or two of it.
    const slack = Math.ceil((lines + 1) / track.height) * 2 + 15;
    await expect.poll(async () => Math.abs((await middle()) - want)).toBeLessThanOrEqual(slack);
    // A window of a few hundred rows around it, never the thousands before it.
    await expect.poll(() => rows.count()).toBeLessThanOrEqual(1000);
    expect(await page.evaluate(() => (window as unknown as { peak: number }).peak)).toBeLessThanOrEqual(1100);
    // The rows above are one button away, and bring the reader's line with them.
    await compare(page).getByRole("region").evaluate((el) => (el.scrollTop = 0));
    const line = await middle();
    await compare(page).getByRole("button", { name: /Show earlier rows/ }).click();
    const kept = compare(page).locator(`tr[data-row="${line}"]`);
    await expect
      .poll(async () => {
        const r = await kept.boundingBox();
        const b = (await compare(page).getByRole("region").boundingBox())!;
        return r !== null && r.y >= b.y && r.y + r.height <= b.y + b.height;
      })
      .toBe(true);
  });
}

test("a round trip through the source tree changes nothing in the comparison", async ({ page }) => {
  const asked: string[] = [];
  page.on("request", (r) => r.url().includes("/match-review/text") && asked.push(r.url()));
  await openRegions(page);
  await compare(page).getByRole("button", { name: "Scroll sideways" }).click();
  const gaps = compare(page).locator("tr.bl-mr-gap");
  const before = await gaps.count();
  await gaps.first().getByRole("button").click();
  const after = await gaps.count();
  expect(after).toBeLessThan(before);
  await compare(page).getByRole("region").evaluate((el) => (el.scrollTop = 300));
  const requests = asked.length;
  const top = await scrollTop(page);
  await page.getByRole("tab", { name: "Source tree" }).click();
  await expect(compare(page)).toBeHidden();
  await page.getByRole("tab", { name: "Compare" }).click();
  await expect(compare(page)).toBeVisible();
  expect(await gaps.count()).toBe(after);
  await expect(compare(page).locator("td.bl-mr-tx").first()).toHaveCSS("white-space", "pre");
  await expect.poll(() => scrollTop(page)).toBe(top);
  expect(asked.length).toBe(requests);
});

test("the choice of long lines holds from file to file and from item to item", async ({ page }) => {
  await openRegions(page);
  await compare(page).getByRole("button", { name: "Scroll sideways" }).click();
  await page.getByRole("heading", { level: 2 }).click();
  await page.keyboard.press("]");
  await expect(compare(page)).toContainText("File 2 of 3");
  await expect(compare(page).locator("td.bl-mr-tx").first()).toHaveCSS("white-space", "pre");
  const list = page.getByTestId("match-rows").getByRole("link");
  const title = page.getByTestId("match-detail").getByRole("heading", { level: 2 });
  await list.filter({ hasText: "zcodec" }).click();
  await expect(title).toHaveText("zcodec");
  await list.filter({ hasText: "libwidget" }).click();
  await expect(title).toHaveText("libwidget");
  await expect(compare(page)).toContainText("File 2 of 3");
  await expect(compare(page).locator("td.bl-mr-tx").first()).toHaveCSS("white-space", "pre");
  await expect(compare(page).getByRole("button", { name: "Scroll sideways" })).toHaveAttribute("aria-pressed", "true");
});

test("opening a fold puts the focus on the first line it revealed", async ({ page }) => {
  await openRegions(page);
  const fold = compare(page).locator("tr.bl-mr-gap").first();
  const index = await fold.getAttribute("data-row");
  await fold.getByRole("button").click();
  const first = compare(page).locator(`tr[data-row="${index}"]`);
  await expect(first).toBeFocused();
  await expect(first).not.toHaveClass(/bl-mr-gap/);
  // Keys of the screen still work from there.
  await page.keyboard.press("]");
  await expect(compare(page)).toContainText("File 2 of 3");
});

test("opening a fold of thousands of lines draws its rows in bounded steps", async ({ page }) => {
  const items = ITEMS.map((i) =>
    i.key === "pkg:github/example/libwidget" ? { ...i, files: i.files.map((f) => ({ ...f, lines: "all", oss_lines: "all" })) } : i,
  );
  await fakeReview(page, { items, texts: { ours: manyLines(3400, [1]), original: manyLines(3400) } });
  await page.goto(LIBWIDGET);
  await page.getByTestId("match-compare").getByText("int changed_1;").first().waitFor();
  await compare(page).locator("tr.bl-mr-gap").first().getByRole("button").click();
  // The rows all arrive...
  await expect.poll(() => compare(page).locator("tbody tr[data-row]").count()).toBeGreaterThanOrEqual(3000);
  // ...and no commit put more than a window of them on the page.
  const batch = Number(await sources(page).getAttribute("data-max-batch"));
  expect(batch).toBeGreaterThan(0);
  expect(batch).toBeLessThanOrEqual(1000);
});

test("opening a second fold never takes rows off the page", async ({ page }) => {
  const items = ITEMS.map((i) =>
    i.key === "pkg:github/example/libwidget" ? { ...i, files: i.files.map((f) => ({ ...f, lines: "all", oss_lines: "all" })) } : i,
  );
  await fakeReview(page, { items, texts: { ours: manyLines(4000, [1, 1700, 4000]), original: manyLines(4000) } });
  await page.goto(LIBWIDGET);
  const rows = compare(page).locator("tbody tr[data-row]");
  await page.getByTestId("match-compare").getByText("int changed_1;").first().waitFor();
  await compare(page).locator("tr.bl-mr-gap").first().getByRole("button").click();
  await expect.poll(() => rows.count()).toBeGreaterThan(1700);
  // Wait for the steps to end, then open the next fold.
  let was = 0;
  await expect
    .poll(async () => {
      const n = await rows.count();
      const done = n === was;
      was = n;
      return done;
    })
    .toBe(true);
  const kept = await page.evaluate(async () => {
    const before = document.querySelectorAll("tr[data-row]").length;
    document.querySelector<HTMLElement>("tr.bl-mr-gap button")!.click();
    await new Promise((r) => requestAnimationFrame(() => r(0)));
    return { before, after: document.querySelectorAll("tr[data-row]").length };
  });
  expect(kept.after).toBeGreaterThanOrEqual(kept.before - 1);
});

test("the match percentage has a bar in the detail header", async ({ page }) => {
  await open(page);
  const best = page.getByTestId("match-best");
  await expect(best).toContainText("Best match 82%");
  await expect(best.getByRole("progressbar")).toHaveCount(0);
  await expect(best.locator('[role="progressbar"], progress, [class*="ProgressBar"]').first()).toBeVisible();
});

test("the controls of the toolbar and the tabs are at least 24px in both directions", async ({ page }) => {
  await open(page);
  const sizes = await page.evaluate(() => {
    const buttons = [
      ...document.querySelectorAll<HTMLElement>('[data-testid="match-compare"] button'),
      ...document.querySelectorAll<HTMLElement>('[role="tablist"] [role="tab"]'),
    ];
    return buttons.map((b) => {
      const r = b.getBoundingClientRect();
      return { name: b.getAttribute("aria-label") ?? b.textContent?.trim() ?? "", w: r.width, h: r.height };
    });
  });
  // Four icon-only arrows, the wrap switch, the whole-file button and four tabs, at least.
  expect(sizes.length).toBeGreaterThanOrEqual(10);
  for (const b of sizes) {
    expect(b.w, b.name).toBeGreaterThanOrEqual(24);
    expect(b.h, b.name).toBeGreaterThanOrEqual(24);
  }
});

for (const theme of ["light", "dark"]) {
  test(`the folded comparison has no axe violations (${theme})`, async ({ page }) => {
    await open(page, theme);
    const found = (await new AxeBuilder({ page }).analyze()).violations;
    expect(found.flatMap((v) => v.nodes.map((n) => `${v.id} ${n.target}`))).toEqual([]);
  });
}

test("the Overview says it once: one entry in the review's box, zero counts are plain text", async ({ page }) => {
  await fakeReview(page);
  await page.goto("/#/scan/demo_1.0");
  const box = page.getByTestId("match-review");
  await expect(box.getByTestId("match-entry")).toContainText("source matches are waiting");
  await expect(page.getByTestId("match-entry")).toHaveCount(1);
  await expect(page.getByTestId("first-checks")).toHaveCount(0);
  // A tab with something to open is a link; one without is text.
  const tabs = page.getByTestId("match-tabs");
  await expect(tabs.getByRole("link", { name: /To decide/ })).toBeVisible();
  const recheck = tabs.getByRole("listitem").filter({ hasText: "Check again" });
  await expect(recheck.getByRole("link")).toHaveCount(1);
  const none = tabs.getByRole("listitem").filter({ hasText: /^0/ });
  await expect(none.first().getByRole("link")).toHaveCount(0);
  await expect(none.first().locator(".bl-mr-stats-zero")).toHaveCSS("text-decoration-line", "none");
  // The sidebar counter reads like the others.
  const counter = page.getByTestId("nav-count-matches");
  await expect(counter).toHaveClass(/bl-count/);
  await expect(counter).not.toHaveClass(/attention/);
});

test("without an original tree the tree tab says so once and names the path only when there is one", async ({ page }) => {
  const named = (path: string) =>
    ITEMS.map((i) =>
      i.key === "pkg:github/example/libwidget" ? { ...i, files: i.files.map((f) => ({ ...f, origin_file: path })) } : i,
    );
  await fakeReview(page, { items: named("src/widget.c") });
  await page.goto(LIBWIDGET);
  await page.getByRole("tab", { name: "Source tree" }).click();
  const tree = page.getByTestId("match-tree");
  await expect(tree.getByText("The source tree of the original release was not downloaded.")).toBeVisible();
  await expect(tree.locator("p.bl-mono")).toHaveText("src/widget.c");
  await page.unrouteAll();
  await fakeReview(page, { items: named("") });
  await page.goto("/#/scan/demo_1.0");
  await page.goto(LIBWIDGET);
  await page.reload();
  await page.getByRole("tab", { name: "Source tree" }).click();
  await expect(tree.getByText("The source tree of the original release was not downloaded.")).toBeVisible();
  await expect(tree.locator("p.bl-mono")).toHaveCount(0);
});

const regionNearTop = async (page: Page, index: number) => {
  const box = (await compare(page).getByRole("region").boundingBox())!;
  const row = (await compare(page).locator(`tr[data-region="${index}"]`).boundingBox())!;
  return row.y - box.y;
};
const sources = (page: Page) => compare(page).getByRole("region");

test("n and p pressed in the tree tab show the region, not the place the comparison was left", async ({ page }) => {
  await openRegions(page);
  await sources(page).evaluate((el) => (el.scrollTop = 0));
  await page.getByRole("tab", { name: "Source tree" }).click();
  const leaf = page.getByTestId("match-tree").getByRole("button", { name: /^widget\.c/ });
  await leaf.focus();
  await page.keyboard.press("n");
  await expect(compare(page)).toContainText("Region 2 of 3");
  await expect.poll(() => regionNearTop(page, 1)).toBeLessThan(80);
  expect(await regionNearTop(page, 1)).toBeGreaterThan(-5);
  // The focus was in the tree, which is hidden now: it is on the code.
  await expect(sources(page)).toBeFocused();
  await page.getByRole("tab", { name: "Source tree" }).click();
  await leaf.focus();
  await page.keyboard.press("p");
  await expect(compare(page)).toContainText("Region 1 of 3");
  await expect.poll(() => regionNearTop(page, 0)).toBeLessThan(80);
  await expect(sources(page)).toBeFocused();
});

test("opening the compared file from the tree shows its first region again", async ({ page }) => {
  await openRegions(page);
  await sources(page).evaluate((el) => (el.scrollTop = 900));
  await page.getByRole("tab", { name: "Source tree" }).click();
  await page.getByTestId("match-tree").getByRole("button", { name: /^widget\.c/ }).click();
  await expect(page.getByRole("tab", { name: "Compare" })).toHaveAttribute("aria-selected", "true");
  await expect.poll(() => regionNearTop(page, 0)).toBeLessThan(80);
  await expect(sources(page)).toBeFocused();
  // The same from the files tab.
  await sources(page).evaluate((el) => (el.scrollTop = 900));
  await page.getByRole("tab", { name: /^Files/ }).click();
  await page.getByRole("button", { name: "src/widget/widget.c" }).click();
  await expect.poll(() => regionNearTop(page, 0)).toBeLessThan(80);
  // Coming back by the tab alone puts the reader's place back.
  await sources(page).evaluate((el) => (el.scrollTop = 900));
  await expect.poll(() => scrollTop(page)).toBe(900);
  await page.getByRole("tab", { name: "Source tree" }).click();
  await page.getByRole("tab", { name: "Compare" }).click();
  await expect.poll(() => scrollTop(page)).toBe(900);
});

test("an original that arrives while another tab is shown does not leave the comparison at unrelated rows", async ({ page }) => {
  let release = () => {};
  const held = new Promise<void>((resolve) => (release = resolve));
  const items = ITEMS.map((i) =>
    i.key === "pkg:github/example/libwidget"
      ? { ...i, files: i.files.map((f) => ({ ...f, lines: "20-120,300-400,800-900", oss_lines: "20-120,300-400,800-900", originKey: null })) }
      : i,
  );
  await fakeReview(page, {
    items,
    texts: { ours: manyLines(1000, [60, 350, 850]), original: manyLines(1000) },
    origin: async (req) => {
      await held;
      return { body: { ...req, text: manyLines(1000), source: "repository", cached: false } };
    },
  });
  await page.goto(LIBWIDGET);
  await compare(page).getByText("Region 1").first().waitFor();
  await sources(page).evaluate((el) => (el.scrollTop = 120));
  await page.getByRole("tab", { name: "Source tree" }).click();
  release();
  await page.waitForTimeout(800);
  await page.getByRole("tab", { name: "Compare" }).click();
  await expect(compare(page).getByTestId("origin-loading")).toHaveCount(0);
  await expect(compare(page)).toContainText("lines differ");
  await expect.poll(() => regionNearTop(page, 0)).toBeLessThan(80);
});

test("the tree keeps its scroll while the comparison is shown", async ({ page }) => {
  const many = Array.from({ length: 90 }, (_, i) => `src/widget/extra_${String(i).padStart(2, "0")}.c`);
  await fakeReview(page, { tree: ["src/widget/widget.c", "src/widget/list.c", "src/widget/map.c", ...many] });
  await page.goto(LIBWIDGET);
  await page.getByRole("tab", { name: "Source tree" }).click();
  const box = page.getByTestId("match-tree").getByRole("group", { name: "Your source" });
  await expect.poll(() => box.evaluate((el) => el.scrollHeight - el.clientHeight)).toBeGreaterThan(300);
  await box.evaluate((el) => (el.scrollTop = 400));
  await expect.poll(() => box.evaluate((el) => el.scrollTop)).toBe(400);
  await page.getByRole("tab", { name: "Compare" }).click();
  await page.getByRole("tab", { name: "Source tree" }).click();
  await expect.poll(() => box.evaluate((el) => el.scrollTop)).toBe(400);
});

test("a long line on our side only: wrapping keeps the original at the middle, scrolling reaches the end by keyboard", async ({ page }) => {
  const long = `int long_line = ${"0123456789".repeat(40)};`;
  const ours = manyLines(100).split("\n");
  ours[49] = long;
  const items = ITEMS.map((i) =>
    i.key === "pkg:github/example/libwidget" ? { ...i, files: i.files.map((f) => ({ ...f, lines: "all", oss_lines: "all" })) } : i,
  );
  await fakeReview(page, { items, texts: { ours: ours.join("\n"), original: manyLines(100) } });
  await page.goto(LIBWIDGET);
  await compare(page).getByText("int long_line").first().waitFor();
  const box = (await sources(page).boundingBox())!;
  const cut = (await compare(page).locator("td.bl-mr-cut").first().boundingBox())!;
  // Wrapping: the original column starts in the middle of the box, and the whole line is in view.
  expect(cut.x).toBeGreaterThan(box.x + box.width * 0.3);
  expect(cut.x).toBeLessThan(box.x + box.width * 0.7);
  const cell = compare(page).locator("td.bl-mr-tx", { hasText: "int long_line" });
  const fits = await cell.evaluate((el) => el.scrollWidth <= el.clientWidth + 1);
  expect(fits).toBe(true);
  expect((await cell.boundingBox())!.height).toBeGreaterThan(60);
  // Rows stay level: every cell of a row starts at the same height.
  const rows = await compare(page).locator("tbody tr[data-row]").evaluateAll((trs) =>
    trs.slice(0, 20).map((tr) => [...tr.querySelectorAll("td")].map((td) => Math.round(td.getBoundingClientRect().y)).join()),
  );
  for (const r of rows) expect(new Set(r.split(",")).size).toBeLessThanOrEqual(1);

  // Scrolling: one row for the line, the original lies to the right, and the keys reach the end.
  await compare(page).getByRole("button", { name: "Scroll sideways" }).click();
  const far = (await compare(page).locator("td.bl-mr-cut").first().boundingBox())!;
  expect(far.x).toBeGreaterThan(box.x + box.width);
  await sources(page).focus();
  for (let i = 0; i < 12; i++) await page.keyboard.press("ArrowRight");
  await expect.poll(() => sources(page).evaluate((el) => el.scrollLeft)).toBeGreaterThan(300);
  // The columns of both sides are the same width.
  const widths = await compare(page).locator("tbody tr:not(.bl-mr-region):not(.bl-mr-gap)").first().evaluate((tr) => [...tr.querySelectorAll("td.bl-mr-tx")].map((td) => Math.round(td.getBoundingClientRect().width)));
  expect(Math.abs(widths[0] - widths[1])).toBeLessThanOrEqual(1);
  // Keys alone take the end of the line into view.
  const endInView = async () => {
    const c = (await cell.boundingBox())!;
    return c.x + c.width <= box.x + box.width + 2 && c.x + c.width > box.x + 40;
  };
  let presses = 0;
  while (!(await endInView()) && presses < 120) {
    await page.keyboard.press("ArrowRight");
    presses++;
  }
  expect(await endInView()).toBe(true);
});

const bigFile = (spec: string, over: Record<string, unknown> = {}) =>
  ITEMS.map((i) =>
    i.key === "pkg:github/example/libwidget"
      ? { ...i, files: i.files.map((f) => ({ ...f, lines: spec, oss_lines: spec, ...over })) }
      : i,
  );

test("the last 'Show earlier rows' puts the focus on the first row it revealed", async ({ page }) => {
  await fakeReview(page, { items: bigFile("10-20"), texts: { ours: manyLines(7000), original: manyLines(7000) } });
  await page.goto(LIBWIDGET);
  await compare(page).getByRole("button", { name: "Show whole file" }).click();
  await expect.poll(() => compare(page).locator("tbody tr[data-row]").count()).toBe(3000);
  const map = page.getByTestId("match-map");
  const track = (await map.boundingBox())!;
  await map.click({ position: { x: 4, y: track.height * 0.9 } });
  const earlier = compare(page).getByRole("button", { name: /Show earlier rows/ });
  await expect(earlier).toBeVisible();
  for (let i = 0; i < 12 && (await earlier.count()) > 0; i++) {
    await earlier.click();
    await expect
      .poll(() => page.evaluate(() => (document.activeElement as HTMLElement | null)?.tagName))
      .toBe("TR");
  }
  await expect(earlier).toHaveCount(0);
  // The button that was clicked is gone; the focus is on a row, not on the page.
  const active = await page.evaluate(() => {
    const el = document.activeElement as HTMLElement;
    return { tag: el.tagName, row: el.getAttribute("data-row") };
  });
  expect(active.tag).toBe("TR");
  expect(Number(active.row)).toBeGreaterThanOrEqual(0);
});

test("an original that arrives late while the window is far down shows the region, not an empty table", async ({ page }) => {
  let release = () => {};
  const held = new Promise<void>((resolve) => (release = resolve));
  await fakeReview(page, {
    items: bigFile("1-3000,3500-3600", { originKey: null }),
    texts: { ours: manyLines(7000), original: manyLines(7000) },
    origin: async (req) => {
      await held;
      return { body: { ...req, text: manyLines(7000, [3550]), source: "repository", cached: false } };
    },
  });
  await page.goto(LIBWIDGET);
  await compare(page).getByText("Region 1").first().waitFor();
  await page.getByRole("heading", { level: 2 }).click();
  await page.keyboard.press("n");
  await expect(compare(page)).toContainText("Region 2 of 2");
  await expect(compare(page).locator('tr[data-region="1"]')).toBeVisible();
  // The original arrives: the long identical run folds and the rows are far fewer.
  release();
  await expect(compare(page).getByTestId("origin-loading")).toHaveCount(0);
  await expect(compare(page)).toContainText("lines differ");
  await expect(compare(page).locator('tr[data-region="1"]')).toBeVisible();
  await expect.poll(() => compare(page).locator("tbody tr[data-row]").count()).toBeGreaterThan(5);
  await expect.poll(() => regionNearTop(page, 1)).toBeLessThan(80);
});

test("showing the whole file or hiding it again, with a window moved, keeps the region on the page", async ({ page }) => {
  await fakeReview(page, { items: bigFile("10-20"), texts: { ours: manyLines(7000), original: manyLines(7000) } });
  await page.goto(LIBWIDGET);
  const whole = compare(page).getByRole("button", { name: "Show whole file" });
  await whole.click();
  await expect.poll(() => compare(page).locator("tbody tr[data-row]").count()).toBe(3000);
  const map = page.getByTestId("match-map");
  const track = (await map.boundingBox())!;
  await map.click({ position: { x: 4, y: track.height * 0.9 } });
  await expect(compare(page).locator('tr[data-region="0"]')).toHaveCount(0);
  // Hiding the whole file folds the rows: the window no longer fits them.
  await whole.click();
  await expect(compare(page).locator('tr[data-region="0"]')).toBeVisible();
  await expect.poll(() => compare(page).locator("tbody tr[data-row]").count()).toBeGreaterThan(10);
  // (The short list barely scrolls, so the heading may stay a little below the top.)
  await expect.poll(() => regionNearTop(page, 0)).toBeLessThan(200);
  // Showing it again draws the region too.
  await whole.click();
  await expect(compare(page).locator('tr[data-region="0"]')).toBeVisible();
});
