// Text documents converted by exav-render's `docs` (exav_viewer_docs.wasm)
// when the page asks for `converter: "exav"` (`?converter=exav` in the demo),
// shown by the DOCX plugin, in the page and in the sandboxed frame: a Word 97
// file, an OpenDocument text, a flat one, an RTF and a Pages 5 one, with nothing of an
// external converter fetched.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { decodePng, find } from "./pixels.js";
import { storedZip } from "./zip.js";

/** exav-render's `docs` fixtures (see their README for where they come from). */
const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "exav-render", "tests", "fixtures", "office", "docs");

/**
 * A Pages 5 package of one paragraph, "Title" in bold 20 pt, built as
 * exav-render's tests build it (office_docs_formats.rs): a protocol buffer
 * archive of three objects in an IWA stream, one Snappy block of literals.
 */
function pagesPackage(): Buffer {
  const varint = (n: number): number[] => (n < 0x80 ? [n] : [(n & 0x7f) | 0x80, ...varint(n >>> 7)]);
  const uint = (field: number, v: number) => [...varint(field << 3), ...varint(v)];
  const bytes = (field: number, b: number[]) => [...varint((field << 3) | 2), ...varint(b.length), ...b];
  const float = (field: number, v: number) => [...varint((field << 3) | 5), ...new Uint8Array(new Float32Array([v]).buffer)];
  const text = [...new TextEncoder().encode("Title\nBody words here")];
  const objects: [number, number, number[]][] = [
    [1, 10000, [...bytes(4, uint(1, 2)), ...float(30, 595), ...float(31, 842), ...float(32, 72), ...float(33, 36), ...float(34, 72), ...float(35, 36)]],
    [2, 2001, [...bytes(3, text), ...bytes(5, [...bytes(1, [...uint(1, 0), ...bytes(2, uint(1, 3))]), ...bytes(1, [...uint(1, 6), ...bytes(2, uint(1, 4))])])]],
    [3, 2022, [...bytes(11, [...uint(1, 1), ...float(3, 20)]), ...bytes(12, uint(1, 2))]],
    [4, 2022, [...bytes(11, float(3, 12)), ...bytes(12, uint(1, 0))]],
  ];
  const raw = objects.flatMap(([id, type, message]) => {
    const info = [...uint(1, id), ...bytes(2, [...uint(1, type), ...uint(3, message.length)])];
    return [...varint(info.length), ...info, ...message];
  });
  const block = [...varint(raw.length)];
  for (let i = 0; i < raw.length; i += 60) {
    const chunk = raw.slice(i, i + 60);
    block.push((chunk.length - 1) << 2, ...chunk);
  }
  return storedZip([["Index/Document.iwa", Uint8Array.from([0, block.length & 255, (block.length >> 8) & 255, block.length >> 16, ...block])]]);
}

/** A Word file of one line, with a resolved comment on two of its words and a reply to it. */
function commented(on: boolean): Buffer {
  const types = "application/vnd.openxmlformats-officedocument.wordprocessingml";
  const rels = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
  const w = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml"';
  const run = (text: string) => `<w:r><w:t xml:space="preserve">${text}</w:t></w:r>`;
  const comment = (id: number, author: string, text: string) =>
    `<w:comment w:id="${id}" w:author="${author}" w:date="2026-01-02T10:00:00Z"><w:p w14:paraId="0000000${id}">${run(text)}</w:p></w:comment>`;
  const [start, end] = on ? ['<w:commentRangeStart w:id="1"/>', '<w:commentRangeEnd w:id="1"/><w:r><w:commentReference w:id="1"/></w:r>'] : ["", ""];
  const parts: [string, string][] = [
    [
      "[Content_Types].xml",
      `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="${types}.document.main+xml"/><Override PartName="/word/comments.xml" ContentType="${types}.comments+xml"/><Override PartName="/word/commentsExtended.xml" ContentType="${types}.commentsExtended+xml"/></Types>`,
    ],
    ["_rels/.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="${rels}/officeDocument" Target="word/document.xml"/></Relationships>`],
    [
      "word/_rels/document.xml.rels",
      `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="${rels}/comments" Target="comments.xml"/><Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2011/relationships/commentsExtended" Target="commentsExtended.xml"/></Relationships>`,
    ],
    ["word/document.xml", `<w:document ${w}><w:body><w:p>${run("The words before the ")}${start}${run("marked ones")}${end}${run(" and after.")}</w:p></w:body></w:document>`],
    ["word/comments.xml", `<w:comments ${w}>${on ? comment(1, "Ada", "Is this right?") + comment(2, "Bob", "It is.") : ""}</w:comments>`],
    [
      "word/commentsExtended.xml",
      `<w15:commentsEx xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml">${on ? '<w15:commentEx w15:paraId="00000001" w15:done="1"/><w15:commentEx w15:paraId="00000002" w15:paraIdParent="00000001" w15:done="0"/>' : ""}</w15:commentsEx>`,
    ],
  ];
  return storedZip(parts.map(([name, text]) => [name, Buffer.from(text)]));
}

failOnViolations();

const ink = (r: number, g: number, b: number) => r < 160 && g < 160 && b < 160;

for (const mode of ["sandbox", "page"] as const) {
  test.describe(mode, () => {
    /** Opens a fixture, or `buffer` under `name`; returns the URLs the page and its frames fetched for it. */
    async function open(page: Page, name: string, buffer?: Buffer): Promise<string[]> {
      const fetched: string[] = [];
      page.on("request", (r) => fetched.push(r.url()));
      await page.goto(`./?${new URLSearchParams({ lang: "en", converter: "exav", ...(mode === "page" && { mode }) })}`);
      fetched.length = 0;
      await page.getByTestId("file-input").setInputFiles({ name, mimeType: "", buffer: buffer ?? fs.readFileSync(path.join(FIXTURES, name)) });
      await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready", { timeout: 60_000 });
      return fetched;
    }

    /** Dark pixels on the surface: the page is drawn, not a blank canvas. */
    const drawn = async (page: Page) => {
      return find(decodePng(await page.locator(".demo-frame .exav-viewer-surface").screenshot()), ink).count;
    };

    const byExav = (fetched: string[]) => {
      expect(fetched.some((u) => /exav_viewer_docs_bg[^/]*\.wasm/.test(u))).toBe(true);
      expect(fetched.filter((u) => /converters\/|exav_office_/.test(u))).toEqual([]);
    };

    for (const name of ["sample.doc", "sample.odt", "sample.fodt", "sample.rtf"]) {
      test(`${name} is converted and its page drawn`, async ({ page }) => {
        byExav(await open(page, name));
        await expect.poll(() => drawn(page)).toBeGreaterThan(300);
      });
    }

    test("a Word file's comments are behind a button, which one without comments does not have", async ({ page, browserName }) => {
      test.skip(browserName !== "chromium", "what it checks is the same in the three engines");
      const button = page.locator(".demo-frame").getByRole("button", { name: "Show comments", exact: true });
      const list = page.locator(".demo-frame .exav-viewer-comments");
      const surface = mode === "sandbox" ? page.frameLocator(".demo-frame iframe") : page.locator(".demo-frame");
      await open(page, "plain.docx", commented(false));
      await expect.poll(() => drawn(page)).toBeGreaterThan(20);
      await expect(page.locator(".demo-frame .exav-viewer-tools")).toBeVisible();
      await expect(button).toHaveCount(0);

      await open(page, "commented.docx", commented(true));
      await expect(button).toHaveAttribute("aria-pressed", "false");
      await expect(list).toHaveCount(0);
      const mark = surface.locator(".exav-viewer-pdf-comment");
      await expect(mark).toHaveCount(0);
      await button.click();
      await expect(mark).toBeVisible();
      // Over the words, which start a third of the way into the line.
      const [on, sheet] = [await mark.boundingBox(), await surface.locator(".exav-viewer-pdf-page").boundingBox()];
      expect(on!.width).toBeGreaterThan(20);
      expect(on!.x - sheet!.x).toBeGreaterThan(sheet!.width * 0.1);
      expect(on!.height).toBeLessThan(sheet!.height * 0.1);
      await list.getByRole("button", { name: "Ada Is this right? Resolved" }).click();
      const box = surface.locator(".exav-viewer-comment-box");
      await expect(box).toContainText("Is this right?");
      await expect(box.locator(".exav-viewer-comment-resolved")).toHaveText("Resolved");
      await expect(box.locator(".exav-viewer-comment-reply")).toHaveText(/^Bob.*It is\.$/);
      await button.click();
      await expect(box).toHaveCount(0);
      await expect(mark).toBeHidden();
    });

    test("a Pages document (2013 and later) is converted and its page drawn", async ({ page }) => {
      byExav(await open(page, "notes.pages", pagesPackage()));
      await expect.poll(() => drawn(page)).toBeGreaterThan(300);
    });
  });
}
