// Printing a PDF drawn by exav's engine: paper of each page's size, at 300 dpi
// in strips, with what the file means for paper. The print dialog itself is
// left out: the document it would be opened on is read.
import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { pdfOfObjects } from "./pdf-make.js";

failOnViolations();

const stream = (content: string) => `<< /Length ${content.length} >>\nstream\n${content}\nendstream`;
const square = (x: number, more = "") => `<< /Type /Annot /Subtype /Square /Rect [${x} 100 ${x + 40} 140] /IC [0 0 0] /C [0 0 0] ${more} >>`;

/** A page of 300 x 400 points and an A3 one. "Draft" shows on screen and does not print. */
const DOCUMENT = pdfOfObjects([
  "<< /Type /Catalog /Pages 2 0 R /OCProperties << /OCGs [7 0 R] /D << /AS [<< /Event /Print /Category [/Print] /OCGs [7 0 R] >>] >> >> >>",
  "<< /Type /Pages /Count 2 /Kids [3 0 R 5 0 R] >>",
  "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 4 0 R /Resources << /Properties << /D 7 0 R >> >> /Annots [8 0 R 9 0 R] >>",
  stream("0 g 20 20 40 40 re f /OC /D BDC 200 20 40 40 re f EMC"),
  "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 842 1191] /Contents 6 0 R >>",
  stream("0 g 0 0 842 100 re f"),
  "<< /Type /OCG /Name (Draft) /Usage << /Print << /PrintState /OFF >> >> >>",
  square(20, "/F 4"),
  square(100),
]);

test("prints each page on paper of its size, in strips, as the file means it for paper", async ({ page }) => {
  await page.goto("./headless.html?lang=en");
  await page.locator("input[type=file]").setInputFiles({ name: "print.pdf", mimeType: "", buffer: DOCUMENT });
  const print = page.getByTitle("Print", { exact: true });
  await expect(page.getByText("/ 2")).toBeVisible();
  // The dialog is never opened, and the print's document stays to be read.
  await page.evaluate(() => {
    new MutationObserver(() => {
      const frame = document.querySelector<HTMLIFrameElement>("iframe[aria-hidden=true]");
      if (frame?.contentWindow) frame.contentWindow.print = () => {};
    }).observe(document.body, { childList: true });
  });
  await print.click();
  const sheets = () => page.evaluate(() => document.querySelector<HTMLIFrameElement>("iframe[aria-hidden=true]")?.contentDocument?.querySelectorAll("img").length ?? 0);
  // One picture for the small page, two strips for the A3 one.
  await expect.poll(sheets, { timeout: 30_000 }).toBe(3);
  await expect.poll(() => page.evaluate(() => document.querySelector<HTMLIFrameElement>("iframe[aria-hidden=true]")!.contentDocument!.adoptedStyleSheets.length)).toBe(1);

  const printed = await page.evaluate(async () => {
    const doc = document.querySelector<HTMLIFrameElement>("iframe[aria-hidden=true]")!.contentDocument!;
    const images = [...doc.querySelectorAll("img")];
    await Promise.all(images.map((img) => img.decode()));
    const first = images[0]!;
    const canvas = document.createElement("canvas");
    canvas.width = first.naturalWidth;
    canvas.height = first.naturalHeight;
    const ctx = canvas.getContext("2d")!;
    ctx.drawImage(first, 0, 0);
    /** Whether the small page is black at (x, y) points from its top left. */
    const black = (x: number, y: number) => ctx.getImageData(Math.round((x * canvas.width) / 300), Math.round((y * canvas.height) / 400), 1, 1).data[0]! < 128;
    return {
      rules: [...doc.adoptedStyleSheets[0]!.cssRules].map((r) => r.cssText.replace(/\s+/g, " ")),
      paper: [...doc.body.querySelectorAll("div")].map((d) => [d.style.width, d.style.height]),
      pixels: images.map((img) => [img.naturalWidth, img.naturalHeight]),
      // The page's square, the layer that does not print, the annotation that prints and the one that does not.
      drawn: [black(40, 360), black(220, 360), black(40, 280), black(120, 280)],
    };
  });
  expect(printed.drawn).toEqual([true, false, true, false]);
  expect(printed.pixels).toEqual([
    [1250, 1667],
    [3508, 4561],
    [3508, 402],
  ]);
  expect(printed.paper).toEqual([
    ["300pt", "400pt"],
    ["842pt", "1191pt"],
  ]);
  // One rule without a name, then one a size.
  expect(printed.rules).toHaveLength(3);
  expect(printed.rules[1]).toMatch(/^@page paper0 \{.*size: 300pt 400pt;/);
  expect(printed.rules[2]).toMatch(/^@page paper1 \{.*size: 842pt 1191pt;/);
});
