// An AVIF picture is drawn by the browser, told by its name. The fixture is an
// orange rectangle on black, made with `ffmpeg -c:v libaom-av1 -still-picture 1`.
import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { decodePng, find } from "./pixels.js";

failOnViolations();

for (const mode of ["sandbox", "page"] as const) {
  test(`${mode}: an AVIF picture is shown`, async ({ page }) => {
    await page.goto(`./?lang=en${mode === "page" ? "&mode=page" : ""}`);
    await page.getByTestId("file-input").setInputFiles(fileURLToPath(new URL("./fixtures/square.avif", import.meta.url)));
    const host = page.locator(".demo-frame");
    await expect.poll(async () => find(decodePng(await host.screenshot()), (r, g, b) => r > 220 && g > 130 && g < 200 && b < 70).count).toBeGreaterThan(500);
  });
}
