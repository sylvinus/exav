// `invoice.xml.p7m` opens as the invoice it holds, told by its bytes, and the
// page says the signature was not checked. The fixture is the demo's FatturaPA
// signed by `openssl cms -sign -nodetach` with a throwaway certificate.
import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";

failOnViolations();

test("an invoice in a signed envelope opens as the invoice", async ({ page }) => {
  await page.goto("./?lang=en&mode=page");
  await page.getByTestId("file-input").setInputFiles(fileURLToPath(new URL("./fixtures/invoice.xml.p7m", import.meta.url)));
  const frame = page.locator(".demo-frame");
  await expect(frame.locator(".exav-viewer-invoice-page")).toContainText("The signature was not checked.");
  await expect(frame.locator(".exav-viewer-invoice-page h1")).toHaveText(/FatturaPA/);
});
