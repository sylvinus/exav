// What an IFC file says of the element tapped, in the page and in the
// sandboxed frame, whose protocol it crosses: GlobalId, type, material and the
// property and quantity sets, drawn as text. props.ifc
// (fixtures/make-samples.mjs): the demo house, its ground slab (under the
// middle of the view from above) with a type, a layered material, a property
// set whose texts include markup and a bidirectional override, and a quantity set.
import { expect, test, type Locator, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { openSample } from "./samples.js";
import { needsWebGL } from "./webgl.js";

failOnViolations();
needsWebGL();

for (const mode of ["page", "sandbox"] as const) {
  const params = (more: Record<string, string> = {}) => ({ ...(mode === "page" && { mode }), ...more });
  const engine = (page: Page) => (mode === "sandbox" ? page.frameLocator(".demo-frame iframe.exav-viewer-sandbox") : page.locator(".demo-frame"));

  async function tapSlab(page: Page, more: Record<string, string> = {}): Promise<Locator> {
    await openSample(page, "props.ifc", params(more));
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    await engine(page).locator(".exav-viewer-model-canvas").click();
    const rail = page.locator(".exav-viewer-rail-section", { hasText: "Element" });
    await expect(rail.locator(".exav-viewer-strong").first()).toHaveText("Ground slab");
    return rail;
  }

  test.describe(`in the ${mode}`, () => {
    test("a tapped element has its GlobalId, type, material and its first set open", async ({ page }) => {
      const rail = await tapSlab(page);
      const text = async () => (await rail.innerText()).replace(/\s+/g, " ");
      await expect(rail).toContainText("Floor slab 300");
      const t = await text();
      expect(t).toContain("GlobalId");
      expect(t).toContain("Type Floor slab 300");
      expect(t).toContain("Material Screed, Concrete");
      // The first set is open, its entries with the project's units; the others are listed, closed.
      await expect(rail.locator("dt")).toHaveText(["FireRating", "IsExternal", "Thickness", "Note", "Report"]);
      expect(t).toContain("FireRating 2HR");
      expect(t).toContain("IsExternal false");
      expect(t).toContain("Thickness 0.3 m");
      expect(t).not.toContain("GrossArea");
      expect(t).toContain("Qto_SlabBaseQuantities");
      expect(t).toContain("Pset_SlabTypeCommon");
      // The type's own set is said to be its type's.
      expect(t).toContain("of the type");
    });

    test("opens a quantity set, and the type's set, on their buttons, with units where the file gives one", async ({ page }) => {
      const rail = await tapSlab(page);
      await rail.getByRole("button", { name: /Qto_SlabBaseQuantities/ }).click();
      const t = (await rail.innerText()).replace(/\s+/g, " ");
      expect(t).toContain("GrossArea 96 m²");
      expect(t).toContain("GrossVolume 28.8 m³");
      expect(t).toContain("Perimeter 40 m");
      // A count has no unit.
      expect(t).toMatch(/Openings 0(?! \w)/);
      await rail.getByRole("button", { name: /Pset_SlabTypeCommon/ }).click();
      expect((await rail.innerText()).replace(/\s+/g, " ")).toContain("Reference S-300");
    });

    test("draws the file's markup and bidirectional controls as text, and cuts a very long one", async ({ page }) => {
      const dialogs: string[] = [];
      page.on("dialog", (d) => {
        dialogs.push(d.message());
        void d.dismiss();
      });
      const rail = await tapSlab(page);
      const note = rail.locator("dd").nth(3);
      // The markup is there as text, not as an element, and nothing it names ran.
      await expect(note).toContainText("<img src=x onerror=alert(1)>");
      await expect(rail.locator("img")).toHaveCount(0);
      // The right-to-left override is replaced where it is, and is not in the page.
      const shown = (await note.innerText()).replace(/\s+/g, " ");
      expect(shown).toContain("\u{fffd}gnp.exe");
      expect(shown).not.toContain("\u{202e}");
      // 6,000 characters, cut to the limit for a text with an ellipsis.
      const report = (await rail.locator("dd").nth(4).textContent()) ?? "";
      expect(report.length).toBeLessThanOrEqual(1024);
      expect(report.endsWith("…")).toBe(true);
      expect(dialogs).toEqual([]);
    });

    test("is cut at the plugin's limit, and the panel says the lists are cut", async ({ page }) => {
      // The demo gives its model options to the engines in the page only.
      test.skip(mode === "sandbox", "the sandboxed frame is not given maxPropertyBytes by the demo");
      const rail = await tapSlab(page, { maxPropertyBytes: "400" });
      await expect(rail).toContainText("More than the limit allows: the lists are cut.");
      await expect(rail.locator("dt").first()).toHaveText("FireRating");
      await expect(rail.getByText("Report", { exact: true })).toHaveCount(0);
    });

    test("tapping where nothing is takes away what the file said of the element", async ({ page }) => {
      const rail = await tapSlab(page);
      await expect(rail).toContainText("Pset_SlabCommon");
      // Hidden, the slab is not tapped: the ray goes through to nothing.
      await page.locator(".exav-viewer-layer", { hasText: "IFCSLAB" }).getByRole("checkbox").uncheck();
      await engine(page).locator(".exav-viewer-model-canvas").click();
      await expect(rail.getByText("Tap an element to identify it.")).toBeVisible();
      await expect(rail).not.toContainText("Pset_SlabCommon");
    });
  });
}
