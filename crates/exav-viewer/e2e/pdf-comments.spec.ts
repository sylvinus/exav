// The comments of a PDF drawn by exav's engine: their control and box on the
// page, and their list in the side panel.
import fs from "node:fs";
import path from "node:path";

import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { OUT } from "./delivery-setup.js";
import { accessible, pdfOfLines, pdfOfObjects } from "./pdf-make.js";

failOnViolations();

const comment = (rect: string, more: string) => `<< /Type /Annot /Rect [${rect}] ${more} >>`;

const DOCUMENT = pdfOfLines([["A lantern in the hall."], ["Nothing to see here."]], "", [
  [
    // A rectangle of no size: the icon drawn at its corner is what is clicked.
    comment("20 300 20 300", "/Subtype /Text /T (Ada) /Contents (Look <b>here</b>) /M (D:20260102100000Z)"),
    comment("20 300 20 300","/Subtype /Text /T (Bob) /Contents (Agreed) /IRT $0 0 R"),
    comment("20 355 180 375", "/Subtype /Highlight /QuadPoints [20 375 180 375 20 355 180 355] /T (Cy) /Contents (Why this)"),
  ],
  [comment("100 200 120 220", "/Subtype /Text /T (Dee) /Contents (On the second page)")],
]);

async function open(page: Page, mode: "page" | "sandbox") {
  await page.goto(`./?${new URLSearchParams({ lang: "en", ...(mode === "page" && { mode }) })}`);
  await page.getByTestId("file-input").setInputFiles({ name: "comments.pdf", mimeType: "", buffer: DOCUMENT });
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  return mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
}

/**
 * Twelve pages of 150 KB of content each, the page objects first. The one comment,
 * on page 6, lies between two contents, far from all that the open and the
 * first pages read.
 */
function farComment(): Buffer {
  const content = `BT /F 16 Tf 20 360 Td (Text.) Tj ET\n${"%".padEnd(150_000, " ")}\n`;
  const stream = `<< /Length ${content.length} >>\nstream\n${content}endstream`;
  // Objects 4 to 15 are the pages, 16 to 21 the first six contents, 22 the comment.
  const contentOf = (page: number) => (page < 6 ? 16 + page : 17 + page);
  const pages = Array.from(
    { length: 12 },
    (_, i) => `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Resources << /Font << /F 3 0 R >> >> /Contents ${contentOf(i)} 0 R ${i === 5 ? "/Annots [22 0 R]" : ""} >>`,
  );
  const streams = Array.from({ length: 6 }, () => stream);
  return pdfOfObjects([
    "<< /Type /Catalog /Pages 2 0 R >>",
    `<< /Type /Pages /Count 12 /Kids [${pages.map((_, i) => `${4 + i} 0 R`).join(" ")}] >>`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ...pages,
    ...streams,
    comment("20 300 20 300", "/Subtype /Text /T (Eve) /Contents (On page 6)"),
    ...streams,
  ]);
}

for (const mode of ["page", "sandbox"] as const) {
  test.describe(`in the ${mode}`, () => {
    test("of a file read in parts, are listed and downloaded only when asked for", async ({ page }) => {
      fs.mkdirSync(OUT, { recursive: true });
      fs.writeFileSync(path.join(OUT, "far-comments.pdf"), farComment());
      let requests = 0;
      page.on("request", (r) => void (r.url().endsWith("/e2e/far-comments.pdf") && requests++));
      /** The count once no request has come for a second. */
      const settled = async () => {
        for (let last = -1; last !== requests; ) {
          last = requests;
          await page.waitForTimeout(1000);
        }
        return requests;
      };
      await page.goto(`./?${new URLSearchParams({ lang: "en", url: "/e2e/far-comments.pdf", ...(mode === "page" && { mode }) })}`);
      await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
      const opened = await settled();
      expect(opened).toBeGreaterThan(0);
      await page.getByRole("button", { name: "Find in the document" }).click();
      const list = page.locator(".exav-viewer-comments");
      const show = list.getByRole("button", { name: "Show comments" });
      await expect(show).toBeVisible();
      expect(await settled()).toBe(opened);
      await show.click();
      await expect(list.getByRole("group", { name: "Page 6" })).toContainText("On page 6");
      expect(await settled()).toBeGreaterThan(opened);
    });

    test("open from their icon, with the keyboard or the mouse, and from the text of a highlight", async ({ page }) => {
      const inside = await open(page, mode);
      const ada = inside.getByRole("button", { name: "Comment by Ada" });
      const box = inside.locator(".exav-viewer-comment-box");
      await ada.click();
      await expect(box).toBeVisible();
      await expect(box).toContainText("Look <b>here</b>");
      await expect(box.locator(".exav-viewer-comment-reply")).toContainText("Agreed");
      await expect(ada).toHaveAttribute("aria-expanded", "true");
      await expect(box).toBeFocused();
      await page.keyboard.press("Escape");
      await expect(box).toHaveCount(0);
      await expect(ada).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(box).toBeVisible();
      await page.getByTestId("file-input").dispatchEvent("pointerdown");
      await inside.locator(".exav-viewer-pdf-page").first().click({ position: { x: 5, y: 5 } });
      await expect(box).toHaveCount(0);

      // Over its text a highlight takes no pointer of its own: the click finds it.
      const cy = await inside.getByRole("button", { name: "Comment by Cy" }).boundingBox();
      await page.mouse.click(cy!.x + cy!.width / 2, cy!.y + cy!.height / 2);
      await expect(box).toContainText("Why this");
    });

    test("are listed by page, and lead to their place", async ({ page }) => {
      const inside = await open(page, mode);
      await page.getByRole("button", { name: "Find in the document" }).click();
      const list = page.locator(".exav-viewer-comments");
      await expect(list.getByRole("button")).toHaveCount(3);
      await expect(list.getByRole("group", { name: "Page 2" })).toContainText("Dee On the second page");
      await accessible(page, ".demo-frame .exav-viewer-rails");
      await list.getByRole("button", { name: /Dee/ }).click();
      const box = inside.locator(".exav-viewer-comment-box");
      await expect(box).toContainText("On the second page");
      await expect(box).toBeInViewport();
      await expect(list.getByRole("button", { name: /Dee/ })).toHaveAttribute("aria-current", "true");
      // A press in the host page, outside the pages and the list.
      await page.getByTestId("file-input").dispatchEvent("pointerdown");
      await expect(box).toHaveCount(0);
    });
  });
}
