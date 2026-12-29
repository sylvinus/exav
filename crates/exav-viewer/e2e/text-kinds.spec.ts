// `text({ kinds, extensions })`, in the page and as `sandbox.options.text`:
// the host opens the kinds and extensions it chose, and what it did not choose
// is not text, at the top level and among the members of an archive.
import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { storedZip } from "./zip.js";

failOnViolations();

/** Plain text and Markdown, and of the plain kind `.txt` only. */
const OPTIONS = "textKinds=plain,markdown&textExtensions=.txt,.md";

for (const mode of ["page", "sandbox"] as const) {
  const query = `${mode === "page" ? "&mode=page" : ""}&${OPTIONS}`;
  const shown = (page: Page) => (mode === "page" ? page.locator(".demo-frame .exav-viewer-text") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox").locator(".exav-viewer-text"));

  test.describe(mode, () => {
    test("a file of the chosen kinds opens as text, another is not text", async ({ page }) => {
      await page.goto(`./?lang=en${query}`);
      await page.getByTestId("file-input").setInputFiles({ name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("some notes\n") });
      await expect(shown(page)).toContainText("some notes");
      for (const [name, mimeType] of [["data.json", "application/json"], ["run.py", "text/x-python"], ["a.log", "text/plain"]]) {
        // Afresh, or the error of the file before is still there to be found.
        await page.goto(`./?lang=en${query}`);
        await page.getByTestId("file-input").setInputFiles({ name: name!, mimeType, buffer: Buffer.from("{}\n") });
        await expect(page.locator(".demo-frame .exav-viewer-status-error"), name).toHaveCount(1);
        await expect(shown(page), name).toHaveCount(0);
      }
    });

    test("the members of an archive are told the same way", async ({ page }) => {
      await page.goto(`./?lang=en${query}`);
      const zip = storedZip([["notes.txt", Buffer.from("some notes\n")], ["data.json", Buffer.from("{}\n")]]);
      await page.getByTestId("file-input").setInputFiles({ name: "files.zip", mimeType: "application/zip", buffer: zip });
      const frame = page.locator(".demo-frame");
      await frame.getByRole("button", { name: /notes\.txt/ }).click();
      await expect(shown(page)).toContainText("some notes");
      await frame.getByRole("button", { name: "Back to the archive" }).click();
      await frame.getByRole("button", { name: /data\.json/ }).click();
      // The archive says it cannot show that member, and nothing is read as text.
      await expect(frame.getByText("This file cannot be shown here.")).toBeVisible();
      await expect(shown(page)).toHaveCount(0);
    });
  });
}

test("without the options every kind opens", async ({ page }) => {
  await page.goto("./?lang=en&mode=page");
  await page.getByTestId("file-input").setInputFiles({ name: "data.json", mimeType: "application/json", buffer: Buffer.from("{}\n") });
  await expect(page.locator(".demo-frame .exav-viewer-text")).toHaveCount(1);
});
