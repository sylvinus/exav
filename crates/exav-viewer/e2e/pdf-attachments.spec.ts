// The files inside a PDF: listed in the side panel, shown in the viewer or
// saved.
import fs from "node:fs";
import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { accessible, pdfOfObjects } from "./pdf-make.js";

failOnViolations();

const INVOICE = fs.readFileSync(fileURLToPath(new URL("../demo/examples/files/invoice/studio-supplies.xml", import.meta.url))).toString("latin1");
const NOTE = "Kept with the invoice.";

const stream = (data: string) => `<< /Type /EmbeddedFile /Length ${data.length} >>\nstream\n${data}\nendstream`;

const spec = (name: string, at: number) => `<< /Type /Filespec /UF (${name}) /EF << /UF ${at} 0 R >> >>`;
const PAGE_TEXT = "BT /F 16 Tf 20 360 Td (The invoice is inside.) Tj ET";

/** An invoice's XML in the document's list, and a text attached to the page. */
const DOCUMENT = pdfOfObjects([
  "<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(factur-x.xml) 6 0 R] >> >> >>",
  "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
  "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Resources << /Font << /F 4 0 R >> >> /Contents 5 0 R /Annots [8 0 R] >>",
  "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  `<< /Length ${PAGE_TEXT.length} >>\nstream\n${PAGE_TEXT}\nendstream`,
  spec("factur-x.xml", 7),
  stream(INVOICE),
  "<< /Type /Annot /Subtype /FileAttachment /Rect [20 300 40 320] /FS 9 0 R >>",
  spec("note.txt", 10),
  stream(NOTE),
]);

for (const mode of ["page", "sandbox"]) {
  test(`${mode}: a file inside is shown, and another saved`, async ({ page }) => {
    await page.goto(`./?${new URLSearchParams({ lang: "en", ...(mode === "page" && { mode }) })}`);
    await page.getByTestId("file-input").setInputFiles({ name: "with-files.pdf", mimeType: "", buffer: DOCUMENT });
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    const inside = mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
    await page.getByRole("button", { name: "Attached files" }).click();
    const list = page.locator(".exav-viewer-attachments");
    await expect(list.getByRole("listitem")).toHaveCount(2);
    await accessible(page, ".demo-frame .exav-viewer-rails");

    await list.getByRole("button", { name: /^factur-x\.xml/ }).click();
    await expect(inside.getByText("Nordlicht Studio GmbH").first()).toBeVisible();
    await page.getByRole("button", { name: "Back to the document" }).click();
    await expect(inside.locator(".exav-viewer-pdf-page").first()).toBeVisible();

    page.on("dialog", (dialog) => void dialog.accept());
    const downloaded = page.waitForEvent("download");
    await page.getByRole("button", { name: "Download note.txt" }).click();
    const download = await downloaded;
    expect(download.suggestedFilename()).toBe("note.txt");
    expect(fs.readFileSync(await download.path(), "utf8")).toBe(NOTE);
  });
}
