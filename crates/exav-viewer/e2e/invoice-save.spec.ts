// Save beside Open on a file attached to an invoice, in the sandboxed frame,
// which cannot download and hands the file to the page, and in the page.
import fs from "node:fs";
import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";

failOnViolations();

const INVOICE = fileURLToPath(new URL("../demo/examples/files/invoice/studio-supplies.xml", import.meta.url));

for (const mode of ["sandbox", "page"] as const) {
  test(`${mode}: an invoice's attached file is saved`, async ({ page }) => {
    await page.goto(`./?lang=en${mode === "page" ? "&mode=page" : ""}`);
    await page.getByTestId("file-input").setInputFiles(INVOICE);
    const frame = page.locator(".demo-frame");
    const invoice = mode === "sandbox" ? frame.frameLocator("iframe") : frame;
    // From the frame, the page asks first; in the page, the click is the answer.
    const asked: string[] = [];
    page.on("dialog", (dialog) => {
      asked.push(dialog.message());
      void dialog.accept();
    });
    const downloaded = page.waitForEvent("download");
    await invoice.getByRole("button", { name: "Save: hours.csv" }).click();
    const download = await downloaded;
    expect(asked).toHaveLength(mode === "sandbox" ? 1 : 0);
    if (mode === "sandbox") expect(asked[0]).toMatch(/^Save this file from the document \(\d+ byte\)\?\n\nhours\.csv$/);
    expect(download.suggestedFilename()).toBe("hours.csv");
    const attached = /filename="hours\.csv">([^<]+)</.exec(fs.readFileSync(INVOICE, "utf8"))![1]!;
    expect(fs.readFileSync(await download.path())).toEqual(Buffer.from(attached, "base64"));
  });
}
