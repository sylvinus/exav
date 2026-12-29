import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";

import { writable } from "../core/store.js";
import { ViewerProvider } from "./context.js";
import { fileUnit, formatFigure, unitOf } from "./part-info.js";
import { Piece } from "./parts.js";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const hosts: HTMLElement[] = [];

/** The default rail of a part with `info`, as the text a reader sees. */
async function rail(info: Record<string, number>, format: string | null, locale = "en"): Promise<string> {
  const host = document.createElement("div");
  document.body.append(host);
  hosts.push(host);
  await act(async () =>
    createRoot(host).render(
      <ViewerProvider plugins={[]} locale={locale}>
        <Piece name="DrawingRail" props={{ info: writable(info), format }} />
      </ViewerProvider>,
    ),
  );
  return (host.textContent ?? "").replace(/\s+/g, " ");
}

afterEach(() => {
  for (const h of hosts.splice(0)) h.remove();
});

const CLOSED = { triangles: 12, sizeX: 2, sizeY: 3, sizeZ: 4, figures: 1, noArea: 0, vertices: 8, shells: 1, area: 52, volume: 24, openEdges: 0, nonManifoldEdges: 0, flippedEdges: 0, partial: 0 };

describe("the list of a model's kinds in the default rail", () => {
  it("is headed Parts for STEP and Categories for a building", async () => {
    const layers = {
      ...writable({ kind: "categories" as const, items: [{ id: "a", name: "Bolt", color: "#fff", visible: true }] }),
      setVisible: () => {},
      setAll: () => {},
    };
    const heading = async (format: string) => {
      const host = document.createElement("div");
      document.body.append(host);
      hosts.push(host);
      await act(async () =>
        createRoot(host).render(
          <ViewerProvider plugins={[]}>
            <Piece name="DrawingRail" props={{ layers, format }} />
          </ViewerProvider>,
        ),
      );
      return host.querySelector(".exav-viewer-rail-label")?.textContent;
    };
    expect(await heading("step")).toBe("Parts");
    expect(await heading("ifc")).toBe("Categories");
  });
});

describe("a part's figures in the default rail", () => {
  it("are in millimetres for an STL, with the convention said", async () => {
    const text = await rail(CLOSED, "stl");
    expect(text).toContain("2 × 3 × 4 mm");
    expect(text).toContain("52 mm²");
    expect(text).toContain("24 mm³");
    expect(text).toContain("Closed surface");
    expect(text).toContain("STL files state no unit");
  });

  it("are in metres for a glTF, which says so itself", async () => {
    const text = await rail(CLOSED, "gltf");
    expect(text).toContain("2 × 3 × 4 m");
    expect(text).toContain("24 m³");
    expect(text).not.toContain("states no unit");
    expect(text).not.toContain("mm");
  });

  it("are in the unit a 3MF states, which says no more of itself", async () => {
    const inches = await rail({ ...CLOSED, unit: 0.0254 }, "3mf");
    expect(inches).toContain("2 × 3 × 4 in");
    expect(inches).toContain("52 in²");
    expect(inches).toContain("24 in³");
    expect(inches).not.toContain("states no unit");
    expect(await rail({ ...CLOSED, unit: 1e-6 }, "3mf")).toContain("2 × 3 × 4 µm");
    // The file's unit wins over the format's: a unit that is not one a file may state is none, and said.
    const odd = await rail({ ...CLOSED, unit: 0.5 }, "3mf");
    expect(odd).toContain("This file states no unit");
    expect(odd).not.toMatch(/\d (mm|in|m)\b/);
  });

  it("have no unit for an OBJ or a PLY, and say so", async () => {
    for (const format of ["obj", "ply"]) {
      const text = await rail(CLOSED, format);
      expect(text).toContain("2 × 3 × 4");
      expect(text).not.toMatch(/\d m\b|mm/);
      expect(text).toContain("This file states no unit");
    }
  });

  it("give no volume for a surface that is not closed, and name what is wrong with it", async () => {
    const { volume: _volume, ...open } = CLOSED;
    const text = await rail({ ...open, openEdges: 3, nonManifoldEdges: 1, flippedEdges: 2 }, "stl");
    expect(text).toContain("Not given: the surface is not a closed solid.");
    expect(text).not.toContain("mm³");
    expect(text).toContain("3 open edges");
    expect(text).toContain("1 edge shared by more than two facets");
    expect(text).toContain("2 edges where the facets disagree");
    expect(text).not.toContain("Closed surface");
  });

  it("say the triangles are the ones drawn, and say so of the ones of no area when the file has some", async () => {
    const plain = await rail({ ...CLOSED, triangles: 25600 }, "3mf");
    // The terms and their figures are side by side in the page: no space between their texts.
    expect(plain).toContain("Triangles drawn25,600");
    expect(plain).not.toContain("no area");
    const slivers = await rail({ ...CLOSED, triangles: 25600, noArea: 92 }, "3mf");
    expect(slivers).toContain("Triangles drawn25,600");
    expect(slivers).toContain("92 triangles of no area are not drawn; the figures count them.");
    expect(slivers).toContain("Closed surface");
    expect(await rail({ ...CLOSED, noArea: 1 }, "3mf")).toContain("1 triangle of no area is not drawn");
    // Not before the figures are made: the count is theirs.
    const waiting = await rail({ triangles: 25600, sizeX: 2, sizeY: 3, sizeZ: 4, figures: 0, noArea: 92 }, "3mf");
    expect(waiting).not.toContain("no area");
  });

  it("give the points and the size of a point cloud, which has no triangles to count", async () => {
    const text = await rail({ triangles: 0, points: 53195, sizeX: 2, sizeY: 3, sizeZ: 4 }, "ply");
    expect(text).toContain("Points drawn53,195");
    expect(text).toContain("2 × 3 × 4");
    expect(text).not.toContain("Triangles");
    // A mesh has no points row.
    expect(await rail(CLOSED, "ply")).not.toContain("Points");
    expect(await rail({ triangles: 0, points: 7, sizeX: 1, sizeY: 1, sizeZ: 1 }, "ply", "fr")).toContain("Points dessinés7");
  });

  it("say they are those of the part read, when the file holds more", async () => {
    expect(await rail({ ...CLOSED, partial: 1 }, "stl")).toContain("Figures of the part read");
    expect(await rail(CLOSED, "stl")).not.toContain("Figures of the part read");
  });

  it("show the size at once and say the rest is being measured", async () => {
    const text = await rail({ triangles: 12, sizeX: 2, sizeY: 3, sizeZ: 4, figures: 0 }, "stl");
    expect(text).toContain("2 × 3 × 4 mm");
    expect(text).toContain("Measuring the part…");
    expect(text).not.toContain("Volume");
    expect(text).not.toContain("not available");
  });

  it("say when the figures are not available, and keep the size", async () => {
    const text = await rail({ triangles: 12, sizeX: 2, sizeY: 3, sizeZ: 4, figures: -1 }, "obj");
    expect(text).toContain("2 × 3 × 4");
    expect(text).toContain("The figures of the part are not available.");
    expect(text).not.toContain("Measuring");
    expect(text).not.toContain("Volume");
  });

  it("are written in the provider's locale", async () => {
    expect(await rail({ ...CLOSED, area: 1234567 }, "stl", "de")).toContain("1.234.567 mm²");
    expect(await rail({ ...CLOSED, sizeX: 1.5 }, "stl", "fr")).toContain("1,5");
    expect(await rail(CLOSED, "stl", "fr")).toContain("Dimensions");
  });
});

describe("the units and figures", () => {
  it("know the six units a file may state and no other size", () => {
    expect([1e-6, 1e-3, 1e-2, 0.0254, 0.3048, 1].map(fileUnit)).toEqual(["µm", "mm", "cm", "in", "ft", "m"]);
    for (const size of [0, 2e-3, 0.025, undefined]) expect(fileUnit(size)).toBeUndefined();
  });

  it("know their formats and no others", () => {
    expect(unitOf("stl")).toBe("mm");
    expect(unitOf("gltf")).toBe("m");
    for (const f of ["obj", "ply", "ifc", "constructor", "__proto__", "", null, undefined]) expect(unitOf(f)).toBeUndefined();
  });

  it("have four significant digits under a thousand and none after the point over it", () => {
    expect(formatFigure(0.123456, "en")).toBe("0.1235");
    expect(formatFigure(12.3456, "en")).toBe("12.35");
    expect(formatFigure(1234.56, "en")).toBe("1,235");
    // A tag the browser does not know is not an error.
    expect(formatFigure(1.5, "not_a_locale")).toMatch(/1[.,]5/);
  });
});
