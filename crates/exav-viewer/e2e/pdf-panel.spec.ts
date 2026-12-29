// A PDF's side panel in a `ViewerDialog`: what the person does with it holds
// for the next files.
import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { pdfOfLines } from "./pdf-make.js";

failOnViolations();

const lines = (name: string) => pdfOfLines([[`${name}, first page.`], [`${name}, second page.`]]);

for (const mode of ["page", "sandbox"] as const) {
  test(`a folded or opened panel holds for the next files until the dialog closes, in the ${mode}`, async ({ page }) => {
    await page.goto(`./?${new URLSearchParams({ lang: "en", dialog: "",...(mode === "page" && { mode }) })}`);
    await page.getByTestId("file-input").setInputFiles(["a", "b"].map((n) => ({ name: `${n}.pdf`, mimeType: "", buffer: lines(n) })));
    const dialog = page.locator("dialog.exav-viewer-dialog");
    const toggle = dialog.locator("button[aria-controls][aria-expanded]");
    const next = dialog.locator(".exav-viewer-dialog-foot").getByRole("button", { name: "Next", exact: true });
    const ready = () => expect(dialog.locator(".exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    await ready();
    // No table of contents: folded until the person says otherwise.
    await expect(toggle).toHaveAttribute("aria-expanded", "false");
    await toggle.click();
    await next.click();
    await ready();
    await expect(toggle).toHaveAttribute("aria-expanded", "true");
    await toggle.click();
    await next.click();
    await ready();
    await expect(toggle).toHaveAttribute("aria-expanded", "false");
    await toggle.click();
    await dialog.getByRole("button", { name: "Close" }).click();
    await expect(dialog).toBeHidden();
    await page.locator(".demo-side").getByRole("button", { name: "b.pdf" }).click();
    await ready();
    await expect(toggle).toHaveAttribute("aria-expanded", "false");
  });
}
