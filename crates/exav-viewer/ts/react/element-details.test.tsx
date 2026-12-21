import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";

import { MAX_TEXT } from "../core/names.js";
import type { ElementDetails, Selection } from "../core/types.js";
import { ViewerProvider } from "./context.js";
import { ElementDetailsView } from "./element-details.js";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const hosts: HTMLElement[] = [];

async function render(selection: Selection): Promise<HTMLElement> {
  const host = document.createElement("div");
  document.body.append(host);
  hosts.push(host);
  await act(async () =>
    createRoot(host).render(
      <ViewerProvider plugins={[]}>
        <ElementDetailsView selection={selection} />
      </ViewerProvider>,
    ),
  );
  return host;
}

afterEach(() => {
  for (const h of hosts.splice(0)) h.remove();
});

const text = (host: HTMLElement) => (host.textContent ?? "").replace(/\s+/g, " ");
const wall = { name: "Wall A", category: "IFCWALL" };
const details: ElementDetails = {
  type: { class: "IFCWALLTYPE", name: "Basic Wall" },
  materials: ["Concrete", "Plaster"],
  sets: [
    { name: "Pset_WallCommon", quantities: false, fromType: false, items: [{ name: "FireRating", value: "2HR", unit: "" }, { name: "Thickness", value: "200", unit: "mm" }] },
    { name: "Qto_WallBaseQuantities", quantities: true, fromType: false, items: [{ name: "NetVolume", value: "2.7", unit: "m³" }] },
    { name: "Pset_WallTypeCommon", quantities: false, fromType: true, items: [{ name: "Reference", value: "W-200", unit: "" }] },
  ],
  truncated: false,
};

describe("what the file says of the element tapped", () => {
  it("shows its GlobalId, type and materials, and the first set open with its entries and units", async () => {
    const host = await render({ ...wall, globalId: "2O2Fr$t4X7Zf8NOew3FLOH", details });
    const t = text(host);
    expect(t).toContain("GlobalId 2O2Fr$t4X7Zf8NOew3FLOH");
    expect(t).toContain("Type Basic Wall");
    expect(t).toContain("Material Concrete, Plaster");
    // Each set by its name and its count; the first open, with its entries and their units.
    const buttons = [...host.querySelectorAll("button")].map((b) => (b.textContent ?? "").replace(/^[^\w]+/, ""));
    expect(buttons).toEqual(["Pset_WallCommon2", "Qto_WallBaseQuantities1", "Pset_WallTypeCommon1"]);
    expect([...host.querySelectorAll("dt")].map((d) => d.textContent)).toEqual(["FireRating", "Thickness"]);
    expect([...host.querySelectorAll("dd")].map((d) => d.textContent)).toEqual(["2HR", "200 mm"]);
    // The others are closed: their entries are not in the page.
    expect(t).not.toContain("NetVolume");
    expect(t).toContain("of the type");
    expect(host.querySelectorAll("button[aria-expanded=true]")).toHaveLength(1);
  });

  it("opens and closes a set on its button", async () => {
    const host = await render({ ...wall, details });
    const second = host.querySelectorAll("button")[1]!;
    await act(async () => second.click());
    expect([...host.querySelectorAll("dd")].map((d) => d.textContent)).toContain("2.7 m³");
    expect(second.getAttribute("aria-expanded")).toBe("true");
    await act(async () => second.click());
    expect(text(host)).not.toContain("NetVolume");
  });

  it("says it is waiting, that it is not available, that the file says no more, and that the lists are cut", async () => {
    expect(text(await render({ ...wall, details: "waiting" }))).toContain("Reading what the file says…");
    expect(text(await render({ ...wall, details: "unavailable" }))).toContain("What the file says of this element is not available.");
    expect(text(await render({ ...wall, details: { type: null, materials: [], sets: [], truncated: false } }))).toContain("The file says nothing more of this element.");
    const cut = text(await render({ ...wall, details: { ...details, truncated: true } }));
    expect(cut).toContain("More than the limit allows: the lists are cut.");
    expect(text(await render({ ...wall, details }))).not.toContain("the lists are cut");
    // A selection that was never asked about says nothing of it.
    expect(text(await render(wall))).toBe("");
  });

  it("draws the file's markup as text, cuts what is very long, and opens no set it was not asked to", async () => {
    const markup = '<img src=x onerror="document.title=1"><script>1</script>';
    const long = "v".repeat(MAX_TEXT * 3);
    const host = await render({
      ...wall,
      globalId: markup,
      details: { type: { class: "IFCWALLTYPE", name: markup }, materials: [markup], sets: [{ name: markup, quantities: false, fromType: false, items: [{ name: markup, value: long, unit: markup }] }], truncated: false },
    });
    expect(host.querySelector("img, script")).toBeNull();
    expect(text(host)).toContain(markup);
    const cell = [...host.querySelectorAll("dd")][0]!;
    expect(cell.textContent!.length).toBeLessThan(MAX_TEXT + 200);
    expect(cell.textContent).toContain("…");
  });
});
