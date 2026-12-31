// exav's PDF engine and the fonts a file names and does not hold: Japanese from
// the `@exav/fonts-cjk` package (here small test fonts served at /test-fonts/),
// alone or in a list with another package (at /other-fonts/), Russian and
// Polish from the viewer's Latin fonts, the device's own glyphs when the
// package is not there, and boxes where those are not asked for.
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { expect, test, type BrowserContext, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { sample } from "./samples.js";

failOnViolations();

const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), "../../exav-render/tests/fixtures/fonts");

/** The characters of `text` as codes of an Arial left out of the file, whose ToUnicode gives them back. */
function arial(text: string): { object: string; cmap: string; codes: string } {
  const chars = [...new Set(text)];
  const hex = (n: number) => n.toString(16).padStart(4, "0");
  const code = (c: string) => hex(1 + chars.indexOf(c));
  const cmap = `/CIDInit /ProcSet findresource begin 12 dict begin begincmap
1 begincodespacerange <0000> <ffff> endcodespacerange
${chars.length} beginbfchar
${chars.map((c) => `<${code(c)}> <${hex(c.codePointAt(0)!)}>`).join("\n")}
endbfchar endcmap end end`;
  return {
    object:
      "<< /Type /Font /Subtype /Type0 /BaseFont /Arial /Encoding /Identity-H /ToUnicode %CMAP% /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Arial " +
      "/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 600 /FontDescriptor << /Type /FontDescriptor /FontName /Arial /Flags 32 >> >>] >>",
    cmap,
    codes: [...text].map(code).join(""),
  };
}

/** One page of 300 x 300 points: Japanese at the top, then Russian and Polish, or `below`. */
function fontPdf(below = "Привет Zażółć"): Buffer {
  const latin = arial(below);
  const stream = (s: string) => `<< /Length ${Buffer.byteLength(s)} >>\nstream\n${s}\nendstream`;
  const content = `BT /J 80 Tf 10 200 Td <30423002 4E9C> Tj ET BT /L 36 Tf 10 100 Td <${latin.codes}> Tj ET`;
  const japanese =
    "<< /Type /Font /Subtype /Type0 /BaseFont /Unknown /Encoding /UniJIS-UCS2-H /DescendantFonts [<< /Type /Font /Subtype /CIDFontType0 /BaseFont /Unknown " +
    "/CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 6 >> /FontDescriptor << /Type /FontDescriptor /FontName /Unknown /Flags 4 >> >>] >>";
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R /Resources << /Font << /J 5 0 R /L 6 0 R >> >> >>",
    stream(content),
    japanese,
    latin.object.replace("%CMAP%", "7 0 R"),
    stream(latin.cmap),
  ];
  let out = "%PDF-1.7\n";
  const offsets = objects.map((body, i) => {
    const at = Buffer.byteLength(out);
    out += `${i + 1} 0 obj\n${body}\nendobj\n`;
    return at;
  });
  const xref = Buffer.byteLength(out);
  out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("")}`;
  out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(out);
}

/** Serves the test package, or 404 for all of it, and says what was asked. */
async function fontServer(context: BrowserContext, present: boolean) {
  const asked: string[] = [];
  const files = { "sans-jp.ttf": "Noto Sans JP", "sans-jp-rest.ttf": "Noto Sans JP" };
  const index = {
    fonts: Object.entries(files).map(([file, family]) => ({
      file,
      family,
      style: "normal",
      weight: 400,
      sha256: createHash("sha256").update(fs.readFileSync(path.join(FIXTURES, file))).digest("hex"),
    })),
  };
  await context.route("**/test-fonts/**", (route) => {
    const name = new URL(route.request().url()).pathname.split("/").at(-1)!;
    asked.push(name);
    const headers = { "access-control-allow-origin": "*" };
    if (!present) return route.fulfill({ status: 404, headers, body: "" });
    return route.fulfill({ headers, body: name === "fonts.json" ? JSON.stringify(index) : fs.readFileSync(path.join(FIXTURES, name)) });
  });
  return asked;
}

async function open(page: Page, params: Record<string, string> | string[][], buffer: Buffer) {
  await page.goto(`./?lang=en&${new URLSearchParams(params)}`);
  await page.getByTestId("file-input").setInputFiles([{ name: "fonts.pdf", mimeType: "", buffer }]);
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
}

/** Whether the point of the page, in points from its top left, is dark. */
const dark = (page: Page, frame: boolean, x: number, y: number) =>
  (frame ? page.frameLocator(".demo-frame iframe.exav-viewer-sandbox") : page.locator(".demo-frame"))
    .locator(".exav-viewer-pdf-bitmap")
    .first()
    .evaluate(
      (c: HTMLCanvasElement, [x, y]) => {
        if (!c.width) return null;
        const data = c.getContext("2d")!.getImageData(Math.round((x! * c.width) / 300), Math.round((y! * c.width) / 300), 1, 1).data;
        // A canvas not painted yet is transparent: neither.
        return data[3] ? data[0]! < 128 : null;
      },
      [x, y],
    );

/** The first character's stroke of あ in the test font, and the left edge of an empty box of its size. */
const GLYPH = [30, 70] as const;
const BOX = [14, 70] as const;

/** Dark pixels well inside the box the first character would be, which an empty one has none of. */
const inkInside = (page: Page, frame: boolean) =>
  (frame ? page.frameLocator(".demo-frame iframe.exav-viewer-sandbox") : page.locator(".demo-frame"))
    .locator(".exav-viewer-pdf-bitmap")
    .first()
    .evaluate((c: HTMLCanvasElement) => {
      if (!c.width) return 0;
      const k = c.width / 300;
      const data = c.getContext("2d")!.getImageData(Math.round(22 * k), Math.round(48 * k), Math.round(56 * k), Math.round(50 * k)).data;
      let dark = 0;
      for (let i = 0; i < data.length; i += 4) if (data[i + 3] && data[i]! < 128) dark++;
      return dark;
    });

/** The warning, which the host page shows for the frame too. */
const missing = (page: Page) => page.locator(".demo-frame").getByText("in a font that is missing");

for (const mode of ["page", "sandbox"] as const) {
  test(`${mode}: the package's Japanese and the viewer's Latin fonts are drawn, and no warning is left`, async ({ page, context }) => {
    const asked = await fontServer(context, true);
    const latin: string[] = [];
    context.on("request", (r) => r.url().endsWith(".woff2") && latin.push(r.url().split("/").at(-1)!));
    await open(page, { ...(mode === "page" && { mode }), pdfFonts: "/test-fonts/" }, fontPdf());
    await expect.poll(() => dark(page, mode === "sandbox", ...GLYPH), { timeout: 30_000 }).toBe(true);
    expect(await dark(page, mode === "sandbox", ...BOX)).toBe(false);
    await expect.poll(() => latin.length).toBeGreaterThan(0);
    await expect(missing(page)).toHaveCount(0);
    expect(asked.filter((n) => n === "fonts.json")).toHaveLength(1);
    expect(asked.filter((n) => n === "sans-jp.ttf")).toHaveLength(1);
  });
}

/** Serves a package that has one font of Thai, and says what was asked. */
async function otherFonts(context: BrowserContext) {
  const asked: string[] = [];
  const index = { fonts: [{ file: "thai.ttf", family: "Noto Sans Thai", style: "normal", weight: 400, ranges: [[0xe00, 0xe7f]] }] };
  await context.route("**/other-fonts/**", (route) => {
    const name = new URL(route.request().url()).pathname.split("/").at(-1)!;
    asked.push(name);
    const headers = { "access-control-allow-origin": "*" };
    return name === "fonts.json" ? route.fulfill({ headers, body: JSON.stringify(index) }) : route.fulfill({ status: 404, headers, body: "" });
  });
  return asked;
}

for (const mode of ["page", "sandbox"] as const) {
  test(`${mode}: of two packages, the Japanese file is asked of the one that has it`, async ({ page, context }) => {
    const [asked, other] = [await fontServer(context, true), await otherFonts(context)];
    await open(page, [["pdfFonts", "/other-fonts/"], ["pdfFonts", "/test-fonts/"], ...(mode === "page" ? [["mode", mode]] : [])], fontPdf());
    await expect.poll(() => dark(page, mode === "sandbox", ...GLYPH), { timeout: 30_000 }).toBe(true);
    await expect(missing(page)).toHaveCount(0);
    expect(other).toEqual(["fonts.json"]);
    expect(asked.filter((n) => n === "fonts.json")).toHaveLength(1);
    expect(asked.filter((n) => n === "sans-jp.ttf")).toHaveLength(1);
  });
}

test("with a package that has no Japanese, its index is asked once and the characters are the device's", async ({ page, context }) => {
  const other = await otherFonts(context);
  await open(page, { mode: "page", pdfFonts: "/other-fonts/" }, fontPdf());
  await expect.poll(() => inkInside(page, false), { timeout: 30_000 }).toBeGreaterThan(20);
  await expect(missing(page)).toHaveCount(0);
  expect(other).toEqual(["fonts.json"]);
});

for (const [name, params, present] of [
  ["without the package", {}, false],
  ["with a server that answers 404", { pdfFonts: "/test-fonts/" }, false],
] as const) {
  test(`${name}: the Japanese characters are the device's, and no warning is left`, async ({ page, context }) => {
    const asked = await fontServer(context, present);
    await open(page, { mode: "page", ...params }, fontPdf());
    await expect.poll(() => inkInside(page, false), { timeout: 30_000 }).toBeGreaterThan(20);
    await expect(missing(page)).toHaveCount(0);
    expect(asked).toEqual("pdfFonts" in params ? ["fonts.json"] : []);
  });
}

test("a character no font file has and the device is not asked for stays a box, and said so", async ({ page }) => {
  // Of private use: what it looks like is its own font's secret.
  await open(page, { mode: "page" }, fontPdf("\uE123"));
  await expect(missing(page).first()).toBeVisible({ timeout: 30_000 });
  // The left edge of the box of that character, on the second line, and its inside.
  await expect.poll(() => dark(page, false, 12, 188)).toBe(true);
  expect(await dark(page, false, 21, 188)).toBe(false);
});

test("a page that lacks no character fetches no font", async ({ page, context }) => {
  const asked = await fontServer(context, true);
  const fonts: string[] = [];
  context.on("request", (r) => /\.(woff2|ttf)$/.test(r.url()) && fonts.push(r.url()));
  await open(page, { mode: "page", pdfFonts: "/test-fonts/" }, sample("report.pdf"));
  await expect.poll(() => dark(page, false, 150, 150)).not.toBeNull();
  expect(asked).toEqual([]);
  expect(fonts).toEqual([]);
});
