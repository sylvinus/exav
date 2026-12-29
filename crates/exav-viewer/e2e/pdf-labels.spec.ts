// A PDF that numbers its pages itself: the page box shows the label with the
// place, and takes either.
import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { accessible, pdfOfLines } from "./pdf-make.js";

failOnViolations();

// i, ii, 1, 2, A-3, A-4.
const LABELLED = pdfOfLines(
  Array.from({ length: 6 }, (_, i) => [`Sheet ${i + 1}`]),
  "/PageLabels << /Nums [0 << /S /r >> 2 << /S /D >> 4 << /S /D /P (A-) /St 3 >>] >>",
);

for (const mode of ["page", "sandbox"] as const) {
  test(`in the ${mode}, the page box takes a label or a place`, async ({ page }) => {
    await page.goto(`./?${new URLSearchParams({ lang: "en", ...(mode === "page" && { mode }) })}`);
    await page.getByTestId("file-input").setInputFiles({ name: "labels.pdf", mimeType: "", buffer: LABELLED });
    const box = page.getByRole("textbox", { name: "Page" });
    await expect(box).toHaveValue("i, 1 of 6");
    await accessible(page, ".demo-frame .exav-viewer-tools");

    // With the mouse, by a label.
    await box.click();
    await expect(box).toHaveValue("i");
    await box.pressSequentially("A-3");
    await box.press("Enter");
    await expect(box).toHaveValue("A-3, 5 of 6");

    // With the keyboard: a label that is also a number goes by the label.
    await box.focus();
    await box.pressSequentially("2");
    await box.press("Enter");
    await expect(box).toHaveValue("2, 4 of 6");

    // No page is labelled "3": the third place.
    await box.focus();
    await box.pressSequentially("3");
    await box.press("Enter");
    await expect(box).toHaveValue("1, 3 of 6");

    // Escape leaves the box as it was.
    await box.focus();
    await box.pressSequentially("ii");
    await box.press("Escape");
    await expect(box).toHaveValue("1, 3 of 6");
  });
}
