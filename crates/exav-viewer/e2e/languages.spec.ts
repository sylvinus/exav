// The languages that are a file each: fetched by the page for its UI and by the
// sandboxed frame for what it shows itself, and the UI laid out from the right.
import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { openSample } from "./samples.js";

failOnViolations();

const LOCKED = fileURLToPath(new URL("./fixtures/locked-aes256.pdf", import.meta.url));

for (const mode of ["sandbox", "page"] as const) {
  test.describe(mode, () => {
    test("a password is asked for in Italian", async ({ page }) => {
      await page.goto(`./?${new URLSearchParams({ lang: "it-IT", ...(mode === "page" && { mode }) })}`);
      await page.getByTestId("file-input").setInputFiles(LOCKED);
      const inside = mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
      await expect(inside.locator(".exav-viewer-password label")).toHaveText("Password");
      await expect(inside.locator(".exav-viewer-password button")).toHaveText("Apri");
    });

    test("a medical image's words are laid out from the right, not the picture", async ({ page }) => {
      await openSample(page, "phantom-ct.dcm", { lang: "ar", ...(mode === "page" && { mode }) });
      const inside = mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
      await expect(inside.locator(".exav-viewer-dicom-notice")).toHaveCSS("direction", "rtl");
      await expect(inside.locator(".exav-viewer-dicom-stage")).toHaveCSS("direction", "ltr");
    });

    test("in Arabic the buttons are on the left, and a sheet still scrolls and answers as it does", async ({ page }) => {
      await openSample(page, "book.xlsx", { lang: "ar", ...(mode === "page" && { mode }) });
      const body = page.locator(".demo-frame .exav-viewer-body");
      await expect(body).toHaveAttribute("data-phase", "ready");
      await expect(body).toHaveCSS("direction", "rtl");
      const [whole, tools, tabs, surface] = await Promise.all(
        [body, page.locator(".exav-viewer-tools"), page.getByRole("tab").first(), page.locator(".demo-frame .exav-viewer-surface")].map(async (l) => (await l.boundingBox())!),
      );
      expect(tools!.x - whole!.x).toBeLessThan(40);
      expect(tabs!.x).toBeGreaterThan(whole!.x + whole!.width / 2);
      // The first cell is at the left of the sheet, whose file is written from the left.
      await page.mouse.click(surface!.x + 80, surface!.y + 35);
      await expect(page.locator(".exav-viewer-cell-range")).toHaveText("A1");
      await page.mouse.click(surface!.x + 240, surface!.y + 35);
      await expect(page.locator(".exav-viewer-cell-range")).toHaveText("B1");
    });
  });
}
