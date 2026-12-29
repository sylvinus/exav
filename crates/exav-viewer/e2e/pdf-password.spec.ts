// An encrypted PDF asks for its password, in the page or inside the sandboxed
// frame. The fixtures, of qpdf, open with "lantern" (user) and "keeper"
// (owner): AES-256, and 128-bit RC4.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { accessible, pdfOfLines } from "./pdf-make.js";

failOnViolations();

const fixture = (name: string) => fileURLToPath(new URL(`./fixtures/${name}.pdf`, import.meta.url));

async function open(page: Page, mode: "page" | "sandbox", name: string) {
  const said: string[] = [];
  page.on("console", (message) => said.push(message.text()));
  await page.goto(`./?${new URLSearchParams({ lang: "en", ...(mode === "page" && { mode }) })}`);
  await page.getByTestId("file-input").setInputFiles(fixture(name));
  const body = page.locator(".demo-frame .exav-viewer-body");
  await expect(body).toHaveAttribute("data-phase", "password");
  const inside = mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
  const form = inside.locator(".exav-viewer-password");
  return { body, inside, form, input: form.getByLabel("Password"), said };
}

/** Where axe is run: the page, or the frame that asks. */
async function check(page: Page, mode: "page" | "sandbox") {
  if (mode === "page") return accessible(page, ".exav-viewer-password");
  const frame = await (await page.locator(".demo-frame iframe.exav-viewer-sandbox").elementHandle())!.contentFrame();
  await accessible(frame!, ".exav-viewer-password");
}

for (const mode of ["page", "sandbox"] as const) {
  test.describe(`in the ${mode}`, () => {
    test("a wrong password is said, and the right one opens the document", async ({ page }) => {
      const { body, inside, form, input, said } = await open(page, mode, "locked-aes256");
      // A frame of another origin takes no focus by itself.
      if (mode === "page") await expect(input).toBeFocused();
      else await input.click();
      await expect(input).toHaveAttribute("type", "password");
      await check(page, mode);
      // With the keyboard.
      await input.pressSequentially("not-it-at-all");
      await input.press("Enter");
      await expect(form.getByRole("alert")).toContainText("does not open");
      await expect(input).toHaveValue("");
      await check(page, mode);
      // With the mouse.
      await input.fill("lantern");
      await form.getByRole("button", { name: "Open" }).click();
      await expect(body).toHaveAttribute("data-phase", "ready");
      await expect(form).toHaveCount(0);
      await expect(inside.locator(".exav-viewer-pdf-text").first()).toContainText("The vault is open");
      expect(page.url()).not.toContain("lantern");
      expect(said.filter((line) => /lantern|not-it-at-all/.test(line))).toEqual([]);
    });

    test("a document put in place of one still asking for its password is shown, and the question goes", async ({ page }) => {
      const { body, inside, form, input } = await open(page, mode, "locked-aes256");
      if (mode === "page") await expect(input).toBeFocused();
      else await input.click();
      await input.fill("lantern");
      await input.press("Enter");
      await expect(body).toHaveAttribute("data-phase", "ready");
      const replace = (bytes: Buffer) =>
        page.evaluate(
          (bytes) => {
            const w = window as unknown as { exavDemo: { session(): { replace(f: unknown): Promise<boolean> } }; replaced?: Promise<boolean> };
            w.replaced = w.exavDemo.session().replace({ id: "next", name: "next.pdf", source: { bytes: new Uint8Array(bytes) } });
          },
          [...bytes],
        );
      await replace(readFileSync(fixture("locked-rc4")));
      await expect(body).toHaveAttribute("data-phase", "password");
      await expect(form).toBeVisible();
      await replace(pdfOfLines([["Nothing to unlock"]]));
      await expect(body).toHaveAttribute("data-phase", "ready");
      await expect(form).toHaveCount(0);
      expect(await page.evaluate(() => (window as unknown as { replaced: Promise<boolean> }).replaced)).toBe(true);
      await expect(inside.locator(".exav-viewer-pdf-text").first()).toContainText("Nothing to unlock");
    });

    test("the owner's password opens an RC4 document", async ({ page }) => {
      const { body, inside, input } = await open(page, mode, "locked-rc4");
      await input.fill("keeper");
      await input.press("Enter");
      await expect(body).toHaveAttribute("data-phase", "ready");
      await expect(inside.locator(".exav-viewer-pdf-text").first()).toContainText("The vault is open");
    });
  });
}
