// A workbook's selected cell, tabs and copies, a deck presented full screen
// with its notes, and both printed. The print dialog itself is left out: the
// document it would be opened on is read.
import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { openSample } from "./samples.js";
import { storedZip } from "./zip.js";

failOnViolations();

const text = (s: string) => new TextEncoder().encode(s);
const S = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const RELS = "http://schemas.openxmlformats.org/package/2006/relationships";
const rel = (id: number, type: string, target: string) => `<Relationship Id="rId${id}" Type="${R}/${type}" Target="${target}"/>`;
const sheet = (before: string, rows: string, after = "") => text(`<worksheet xmlns="${S}">${before}<sheetData>${rows}</sheetData>${after}</worksheet>`);

/** Saved on "Sums", whose tab is red; "Old" is hidden. "Sums" prints A1:B80 across an A5 page, landscape, with a manual break after row 40. */
const BOOK = storedZip([
  ["[Content_Types].xml", text(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>`)],
  ["_rels/.rels", text(`<Relationships xmlns="${RELS}">${rel(1, "officeDocument", "xl/workbook.xml")}</Relationships>`)],
  [
    "xl/workbook.xml",
    text(
      `<workbook xmlns="${S}" xmlns:r="${R}"><bookViews><workbookView activeTab="2"/></bookViews><sheets><sheet name="First" sheetId="1" r:id="rId1"/><sheet name="Old" sheetId="2" state="hidden" r:id="rId2"/><sheet name="Sums" sheetId="3" r:id="rId3"/></sheets><definedNames><definedName name="_xlnm.Print_Area" localSheetId="2">Sums!$A$1:$B$80</definedName></definedNames></workbook>`,
    ),
  ],
  ["xl/_rels/workbook.xml.rels", text(`<Relationships xmlns="${RELS}">${[1, 2, 3].map((n) => rel(n, "worksheet", `worksheets/sheet${n}.xml`)).join("")}</Relationships>`)],
  ["xl/worksheets/sheet1.xml", sheet("", `<row r="1"><c r="A1"><v>1</v></c></row>`)],
  ["xl/worksheets/sheet2.xml", sheet("", `<row r="1"><c r="A1"><v>2</v></c></row>`)],
  [
    "xl/worksheets/sheet3.xml",
    sheet(
      `<sheetPr><tabColor rgb="FFFF0000"/></sheetPr>`,
      `<row r="1"><c r="A1"><v>2</v></c><c r="B1"><f>A1*21</f><v>42</v></c></row><row r="2"><c r="A2"><v>0.123456789012</v></c></row><row r="80"><c r="A80"><v>80</v></c></row>`,
      `<pageSetup paperSize="11" orientation="landscape"/><rowBreaks count="1" manualBreakCount="1"><brk id="40" max="16383" man="1"/></rowBreaks>`,
    ),
  ],
]);

/** Keeps the document to print in the page, its dialog never opened. */
const holdPrint = (page: Page) =>
  page.evaluate(() => {
    new MutationObserver(() => {
      const frame = document.querySelector<HTMLIFrameElement>("body > iframe[aria-hidden=true]");
      if (frame?.contentWindow) frame.contentWindow.print = () => {};
    }).observe(document.body, { childList: true });
  });
const printed = (page: Page) =>
  page.evaluate(() => {
    const doc = document.querySelector<HTMLIFrameElement>("body > iframe[aria-hidden=true]")?.contentDocument;
    return [...(doc?.body.querySelectorAll("div") ?? [])].map((d) => [parseFloat(d.style.width), parseFloat(d.style.height)].map(Math.round));
  });

for (const mode of ["sandbox", "page"] as const) {
  test.describe(mode, () => {
    const params = { ...(mode === "page" && { mode }) };
    const inside = (page: Page) => (mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox"));
    const ready = (page: Page) => expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready", { timeout: 60_000 });
    const openBook = async (page: Page) => {
      await page.goto(`./?${new URLSearchParams({ lang: "en", ...params })}`);
      await page.getByTestId("file-input").setInputFiles({ name: "sums.xlsx", mimeType: "", buffer: BOOK });
      await ready(page);
    };
    const bar = (page: Page) => page.locator(".exav-viewer-cell-bar");

    test("the bar above a sheet says where the selection is and what its cell holds", async ({ page }) => {
      await openBook(page);
      await expect(bar(page).locator("> *")).toHaveText(["A1", "2"]);
      const grid = inside(page).locator(".exav-viewer-sheet-scroller");
      await grid.press("ArrowRight");
      await expect(bar(page).locator("> *")).toHaveText(["B1", "=A1*21"]);
      await grid.press("ArrowLeft");
      await grid.press("ArrowDown");
      // The cell shows it rounded.
      await expect(bar(page).locator("> *")).toHaveText(["A2", "0.123456789012"]);
      await grid.press("ControlOrMeta+a");
      await expect(bar(page).locator("> *").first()).toHaveText(/^A1:[A-Z]+\d+$/);
      // The letters of the columns, B then A with Shift.
      const box = (await grid.boundingBox())!;
      await page.mouse.click(box.x + 46 + 90, box.y + 8);
      await expect(bar(page).locator("> *").first()).toHaveText("B:B");
      await page.keyboard.down("Shift");
      await page.mouse.click(box.x + 46 + 20, box.y + 8);
      await page.keyboard.up("Shift");
      await expect(bar(page).locator("> *").first()).toHaveText("A:B");
    });

    test("a workbook opens on the sheet it was saved on, its hidden sheet said to be so and its tab coloured", async ({ page }) => {
      await openBook(page);
      const tabs = page.getByRole("tab");
      await expect(tabs).toHaveText(["First", "Old (hidden)", "Sums"]);
      await expect(tabs.nth(2)).toHaveAttribute("aria-selected", "true");
      await expect(tabs.nth(2)).toHaveCSS("box-shadow", /rgb\(255, 0, 0\)/);
      await tabs.nth(1).click();
      await expect(bar(page).locator("> *")).toHaveText(["A1", "2"]);
      await expect(tabs.nth(1)).toHaveAttribute("aria-selected", "true");
    });

    test("the sheet shown is printed on the pages its settings make", async ({ page }) => {
      await openBook(page);
      await holdPrint(page);
      await page.getByRole("button", { name: "Print", exact: true }).click();
      // A5, landscape; the break after row 40 begins a page.
      await expect.poll(() => printed(page), { timeout: 30_000 }).not.toEqual([]);
      const pages = await printed(page);
      expect(pages.length).toBeGreaterThanOrEqual(2);
      for (const p of pages) expect(p).toEqual([595, 420]);
    });

    test("a deck prints a slide a page", async ({ page }) => {
      await openSample(page, "talk.pptx", params);
      await ready(page);
      await holdPrint(page);
      await page.getByRole("button", { name: "Print", exact: true }).click();
      await expect.poll(() => printed(page), { timeout: 30_000 }).toEqual([[907, 510], [907, 510]]);
    });

    test("the notes of a slide are below it, and the slide moves up to make room", async ({ page }) => {
      await openSample(page, "talk.pptx", params);
      await ready(page);
      const notes = page.locator(".exav-viewer-slide-notes");
      const slide = inside(page).locator(".exav-viewer-slides-slide");
      const before = (await slide.boundingBox())!;
      await notes.locator("summary").click();
      await expect(notes.locator("div")).toHaveText("Thank the roofer.\nThen the photos.", { useInnerText: true });
      await expect.poll(async () => (await slide.boundingBox())!.width).toBeLessThan(before.width);
      // The pager is over the slide's room, not over the notes.
      const pager = async () => (await page.locator(".exav-viewer-pager").boundingBox())!;
      await expect.poll(async () => (await pager()).y + (await pager()).height).toBeLessThanOrEqual((await notes.boundingBox())!.y);
      await inside(page).locator(".exav-viewer-slides").press("ArrowRight");
      await expect(page.getByText("Slide 2 / 2")).toBeVisible();
      await expect(notes).toHaveCount(0);
    });

    test("a deck is presented full screen, on black, and comes back on the slide it ended on", async ({ page }) => {
      await openSample(page, "talk.pptx", params);
      await ready(page);
      const present = page.getByRole("button", { name: "Present", exact: true });
      test.skip(!(await page.evaluate(() => document.fullscreenEnabled)), "this browser has no full screen here");
      await present.click();
      const screen = page.locator(".exav-viewer-present");
      await expect.poll(() => page.evaluate(() => document.fullscreenElement?.className)).toBe("exav-viewer-present");
      await expect(screen).toHaveCSS("background-color", "rgb(0, 0, 0)");
      /** How much of the canvas is dark ink on the slide's white: none before it is drawn. */
      const ink = () =>
        screen.locator("canvas").evaluate((c: HTMLCanvasElement) => {
          if (!c.width || !c.height) return 0;
          const data = c.getContext("2d")!.getImageData(0, 0, c.width, c.height).data;
          let dark = 0;
          for (let i = 0; i < data.length; i += 4) if (data[i]! < 100 && data[i + 3] === 255) dark++;
          return dark;
        });
      await expect.poll(ink).toBeGreaterThan(200);
      const first = await ink();
      await page.keyboard.press("Space");
      await expect(screen.locator("[aria-live]")).toHaveText("Slide 2 / 2");
      await expect.poll(ink).not.toBe(first);
      await page.evaluate(() => document.exitFullscreen());
      await expect(screen).toHaveCount(0);
      await expect(page.locator(".exav-viewer-pager")).toContainText("Slide 2 / 2");
    });
  });
}
