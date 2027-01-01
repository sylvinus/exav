// A Word, Excel or PowerPoint file with a password asks for it, as a PDF does,
// and opens with it. The fixtures are the demo's examples encrypted by
// msoffcrypto-tool with "s3cret".
import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";

failOnViolations();

const fixture = (name: string) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

const CASES = [
  { kind: "docx", mode: "page" },
  { kind: "xlsx", mode: "page" },
  { kind: "pptx", mode: "page" },
  { kind: "docx", mode: "sandbox" },
] as const;

for (const { kind, mode } of CASES) {
  test(`a ${kind} with a password opens with it, after a wrong one, in the ${mode}`, async ({ page }) => {
    await page.goto(`./?${new URLSearchParams({ lang: "en", ...(mode === "page" && { mode }) })}`);
    await page.getByTestId("file-input").setInputFiles(fixture(`locked.${kind}`));
    const body = page.locator(".demo-frame .exav-viewer-body");
    await expect(body).toHaveAttribute("data-phase", "password");
    const inside = mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
    const form = inside.locator(".exav-viewer-password");
    const input = form.getByLabel("Password");
    // A frame of another origin takes no focus by itself.
    if (mode === "sandbox") await input.click();
    await input.fill("not-it");
    await input.press("Enter");
    await expect(form.getByRole("alert")).toContainText("does not open");
    await input.fill("s3cret");
    await input.press("Enter");
    await expect(body).toHaveAttribute("data-phase", "ready");
    await expect(form).toHaveCount(0);
    await expect(inside.locator({ docx: ".exav-viewer-pdf-page canvas", xlsx: ".exav-viewer-sheet-cells", pptx: ".exav-viewer-slides-slide canvas" }[kind]).first()).toBeVisible();
  });
}
