// The text of a tagged PDF drawn by exav's engine, as a screen reader finds it:
// the roles, the language and the reading order of the file's structure.
import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { accessible, pdfOfObjects } from "./pdf-make.js";

failOnViolations();

const stream = (content: string) => `<< /Length ${content.length} >>\nstream\n${content}\nendstream`;
const line = (tag: string, mcid: number, x: number, y: number, text: string) => `/${tag} << /MCID ${mcid} >> BDC BT /F 14 Tf ${x} ${y} Td (${text}) Tj ET EMC`;
const elem = (role: string, parent: number, more: string) => `<< /Type /StructElem /S /${role} /P ${parent} 0 R /Pg 3 0 R ${more} >>`;

/** A heading, a paragraph, a list, a table and a figure; a footer the tree does not name is drawn first. */
const DOCUMENT = pdfOfObjects([
  "<< /Type /Catalog /Pages 2 0 R /MarkInfo << /Marked true >> /StructTreeRoot 6 0 R /Lang (en) >>",
  "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
  "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 4 0 R /Resources << /Font << /F 5 0 R >> >> >>",
  stream(
    [
      "BT /F 14 Tf 20 20 Td (Page footer) Tj ET",
      line("P", 2, 20, 320, "The lamp was lit."),
      line("H1", 0, 20, 370, "Lighthouse"),
      line("H2", 1, 20, 345, "Logbook"),
      line("LBody", 3, 30, 290, "Trim the wick"),
      line("TH", 4, 20, 250, "Night"),
      line("TD", 5, 120, 250, "Calm"),
      "/Figure << /MCID 6 >> BDC 0 g 20 100 60 60 re f EMC",
    ].join("\n"),
  ),
  "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  "<< /Type /StructTreeRoot /K [7 0 R] >>",
  elem("Document", 6, "/K [8 0 R 9 0 R 10 0 R 11 0 R 13 0 R 17 0 R]"),
  elem("H1", 7, "/K 0"),
  elem("H2", 7, "/K 1"),
  elem("P", 7, "/K 2 /Lang (en-GB)"),
  elem("L", 7, "/K [12 0 R]"),
  elem("LI", 11, "/K 3"),
  elem("Table", 7, "/K [14 0 R]"),
  elem("TR", 13, "/K [15 0 R 16 0 R]"),
  elem("TH", 14, "/K 4"),
  elem("TD", 14, "/K 5"),
  elem("Figure", 7, "/K 6 /Alt (The tower at dusk)"),
]);

for (const mode of ["page", "sandbox"] as const) {
  test.describe(`in the ${mode}`, () => {
    test("has the roles, the language and the reading order of the file's structure", async ({ page }) => {
      await page.goto(`./?${new URLSearchParams({ lang: "en",...(mode === "page" && { mode }) })}`);
      await page.getByTestId("file-input").setInputFiles({ name: "tagged.pdf", mimeType: "", buffer: DOCUMENT });
      await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
      const inside = mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
      const text = inside.locator(".exav-viewer-pdf-text");
      await expect(text.getByRole("heading", { level: 1 })).toHaveText("Lighthouse");
      await expect(text.getByRole("heading", { level: 2 })).toHaveText("Logbook");
      await expect(text.getByRole("paragraph")).toHaveAttribute("lang", "en-GB");
      await expect(text.getByRole("listitem")).toHaveText("Trim the wick");
      await expect(text.getByRole("table").getByRole("columnheader")).toHaveText("Night");
      await expect(text.getByRole("table").getByRole("cell")).toHaveText("Calm");
      await expect(text.getByRole("img", { name: "The tower at dusk" })).toBeAttached();
      await expect(text).toHaveAttribute("lang", "en");
      // In the tree's order, what it does not name after.
      await expect(text).toHaveText(/Lighthouse\s*Logbook\s*The lamp was lit\.\s*Trim the wick\s*Night\s*Calm\s*Page footer/);
      // The words lie where they are drawn: a heading over its paragraph.
      const heading = await text.getByText("Lighthouse").boundingBox();
      const paragraph = await text.getByText("The lamp was lit.").boundingBox();
      expect(paragraph!.y).toBeGreaterThan(heading!.y + heading!.height);
      await accessible(mode === "page" ? page : page.frames().find((f) => f.url().includes("/frame/"))!, ".exav-viewer-pdf");
    });
  });
}
