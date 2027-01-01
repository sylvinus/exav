// What the specs of a PDF's find, password and page labels share: documents
// built here, and the axe check.
import fs from "node:fs";
import { createRequire } from "node:module";

import { expect, type Frame, type Page } from "@playwright/test";

/**
 * A document of 300 x 400 pt pages in Helvetica, each with its lines of text
 * (Latin-1) from the top down. `catalog`: more entries of the catalogue.
 * `annots`: per page, the dictionaries of its annotations; `$0` in one is the
 * object number of the first of its page.
 */
export function pdfOfLines(pages: readonly (readonly string[])[], catalog = "", annots: readonly (readonly string[])[] = []): Buffer {
  const objects = [`<< /Type /Catalog /Pages 2 0 R ${catalog} >>`, "", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"];
  const kids: string[] = [];
  for (const [page, lines] of pages.entries()) {
    const content = `BT /F 16 Tf 20 360 Td 20 TL\n${lines.map((line) => `(${line.replace(/[\\()]/g, "\\$&")}) Tj T*`).join("\n")}\nET\n`;
    kids.push(`${objects.length + 1} 0 R`);
    const own = annots[page] ?? [];
    // The page, its content, then its annotations.
    const first = objects.length + 3;
    const list = own.length ? `/Annots [${own.map((_, i) => `${first + i} 0 R`).join(" ")}]` : "";
    objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Resources << /Font << /F 3 0 R >> >> /Contents ${objects.length + 2} 0 R ${list} >>`);
    objects.push(`<< /Length ${content.length} >>\nstream\n${content}endstream`);
    for (const a of own) objects.push(a.replaceAll("$0", String(first)));
  }
  objects[1] = `<< /Type /Pages /Count ${pages.length} /Kids [${kids.join(" ")}] >>`;
  return pdfOfObjects(objects);
}

/** A document of these objects, numbered from 1; the first is the catalogue. */
export function pdfOfObjects(objects: readonly string[]): Buffer {
  let out = "%PDF-1.7\n";
  const offsets = objects.map((body, i) => {
    const at = out.length;
    out += `${i + 1} 0 obj\n${body}\nendobj\n`;
    return at;
  });
  const xref = out.length;
  out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("")}`;
  out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(out, "latin1");
}

const AXE = fs.readFileSync(createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");

/** No axe violation in what `selector` holds, in the page or a frame of it. */
export async function accessible(where: Page | Frame, selector: string): Promise<void> {
  await where.evaluate(AXE);
  const found = await where.evaluate(async (target) => {
    const axe = (window as unknown as { axe: { run(context: string, options: object): Promise<{ violations: { id: string; nodes: { target: string[] }[] }[] }> } }).axe;
    // `preload` would add stylesheets, which the frame's policy refuses.
    return (await axe.run(target, { preload: false })).violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
  }, selector);
  expect(found).toEqual([]);
}
