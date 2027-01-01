// Reading a PDF with the keyboard and its links: the page box, Ctrl+F, a
// mailto: link and a named action.
import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { pdfOfLines } from "./pdf-make.js";

failOnViolations();

const link = (rect: string, action: string) => `<< /Type /Annot /Subtype /Link /Rect [${rect}] /A << ${action} >> >>`;

const DOCUMENT = pdfOfLines([["One"], ["Two"], ["Three"]], "", [
  [link("20 200 200 240", "/S /Named /N /LastPage"), link("20 100 200 140", "/S /URI /URI (mailto:someone@example.org)")],
]);

async function open(page: Page, mode: "page" | "sandbox", more: Record<string, string> = {}) {
  await page.goto(`./?${new URLSearchParams({ lang: "en", ...(mode === "page" && { mode }), ...more })}`);
  await page.getByTestId("file-input").setInputFiles({ name: "keys.pdf", mimeType: "", buffer: DOCUMENT });
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  return mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
}

for (const mode of ["page", "sandbox"] as const) {
  test.describe(`in the ${mode}`, () => {
    test("goes to the page typed, and says what names none", async ({ page }) => {
      await open(page, mode);
      const box = page.locator(".exav-viewer-page-box");
      await expect(box).toHaveValue("1 of 3");
      await box.click();
      await box.fill("2");
      await box.press("Enter");
      await expect(box).toHaveValue("2 of 3");
      await box.click();
      await box.fill("900");
      await box.press("Enter");
      await expect(page.getByRole("status").filter({ hasText: "No page 900" })).toHaveCount(1);
      await expect(box).toHaveValue("2 of 3");
    });

    test("follows a named action among the pages", async ({ page }) => {
      const inside = await open(page, mode);
      await inside.locator(".exav-viewer-pdf-link").first().click();
      await expect(page.locator(".exav-viewer-page-box")).toHaveValue("3 of 3");
    });

    test("opens the find on Ctrl+F from the pages", async ({ page }) => {
      const inside = await open(page, mode);
      await inside.locator(".exav-viewer-pdf-page").first().click({ position: { x: 5, y: 5 } });
      await page.keyboard.press("Control+f");
      await expect(page.getByRole("searchbox", { name: "Find in the document" })).toBeFocused();
    });
  });
}

test("asks the host before a mailto: link of a sandboxed file", async ({ page }) => {
  const inside = await open(page, "sandbox");
  const asked = new Promise<string>((resolve) =>
    page.once("dialog", (dialog) => {
      resolve(dialog.message());
      void dialog.dismiss();
    }),
  );
  await inside.locator(".exav-viewer-pdf-link").nth(1).click();
  expect(await asked).toContain("mailto:someone@example.org");
});
