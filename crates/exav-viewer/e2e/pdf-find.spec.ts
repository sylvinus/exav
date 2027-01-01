// The find of a PDF drawn by exav's engine: the box of the side panel, the
// count, the view going to each match and the boxes over it.
import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { accessible, pdfOfLines } from "./pdf-make.js";

failOnViolations();

const DOCUMENT = pdfOfLines([
  ["A lantern in the hall."],
  ["Nothing to see here."],
  // A word cut by a hyphen, and a phrase over the end of a line.
  ["The keeper took the lan-", "tern and left by the", "garden door.", "\xc9lan vital."],
  ["The last Lantern."],
]);

async function open(page: Page, mode: "page" | "sandbox", buffer: Buffer) {
  await page.goto(`./?${new URLSearchParams({ lang: "en",...(mode === "page" && { mode }) })}`);
  await page.getByTestId("file-input").setInputFiles({ name: "find.pdf", mimeType: "", buffer });
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  const inside = mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
  // Without an outline the panel starts folded.
  await page.getByRole("button", { name: "Find in the document" }).click();
  return {
    input: page.getByRole("searchbox", { name: "Find in the document" }),
    status: page.locator(".exav-viewer-find-status"),
    boxes: inside.locator(".exav-viewer-find-box"),
    current: inside.locator(".exav-viewer-find-current .exav-viewer-find-box"),
  };
}

for (const mode of ["page", "sandbox"] as const) {
  test.describe(`in the ${mode}`, () => {
    test("counts, goes to each match with the mouse and the keyboard, and marks them", async ({ page }) => {
      const { input, status, boxes, current } = await open(page, mode, DOCUMENT);
      await input.fill("lantern");
      await expect(status).toHaveText("1 of 3");
      await expect(current).toBeInViewport();
      await page.getByRole("button", { name: "Next match" }).click();
      await expect(status).toHaveText("2 of 3");
      // The hyphenated word: a box on each of its two lines.
      await expect(current).toHaveCount(2);
      await input.press("Enter");
      await expect(status).toHaveText("3 of 3");
      await input.press("Shift+Enter");
      await expect(status).toHaveText("2 of 3");
      await page.getByRole("button", { name: "Previous match" }).click();
      await expect(status).toHaveText("1 of 3");

      // Case and accents do not count, and a phrase goes over a line end.
      await input.fill("elan");
      await expect(status).toHaveText("1 of 1");
      await input.fill("BY THE GARDEN");
      await expect(status).toHaveText("1 of 1");
      await input.fill("no such words");
      await expect(status).toHaveText("No match");
      await expect(boxes).toHaveCount(0);

      // Searched from the page the view is on by now.
      await input.fill("lantern");
      await expect(status).toHaveText(/ of 3$/);
      await accessible(page, ".demo-frame .exav-viewer-rails");
      await input.press("Escape");
      await expect(boxes).toHaveCount(0);

      // Closing the panel closes the search.
      await input.fill("lantern");
      await expect(boxes.first()).toBeAttached();
      await page.getByRole("button", { name: "Hide the panel" }).click();
      await expect(boxes).toHaveCount(0);
    });
  });
}

test("a document of 2,000 pages can be used while it is searched", async ({ page }) => {
  const { input, status } = await open(page, "page", pdfOfLines(Array.from({ length: 2000 }, (_, i) => [`Page of the ledger, number ${i + 1}.`])));
  await input.fill("ledger");
  await expect(status).toHaveText(/^1 of /);
  // Answered while pages are still being read: the count is not yet the whole.
  await input.press("Enter");
  await expect(status).toHaveText(/^2 of /);
  await expect(status).not.toHaveText("2 of 2,000");
  await page.getByRole("button", { name: "Zoom in" }).click();
  await expect(page.getByRole("button", { name: "Fit to the window" })).toBeVisible();
  await expect(status).toHaveText("2 of 2,000", { timeout: 60_000 });
});
