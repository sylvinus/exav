// A model opens with the whole of it in view, and some floor around it: the
// camera is put where the bounding sphere fits the narrower of the view's two
// fields, with a margin, whatever the shape of the view; fitted again when
// the view changes shape until the camera is moved; and `0` goes back to it.
// The cubes are the 0.0.3 report's (a 100 mm STL cube cut at the bottom).
import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { sample } from "./samples.js";
import { needsWebGL } from "./webgl.js";

failOnViolations();
needsWebGL();

/** `FIT_MARGIN` of ts/model/camera.ts. */
const MARGIN = 1.15;

const CORNERS = [[0, 0, 0], [1, 0, 0], [1, 1, 0], [0, 1, 0], [0, 0, 1], [1, 0, 1], [1, 1, 1], [0, 1, 1]] as const;
const QUADS = [[0, 3, 2, 1], [4, 5, 6, 7], [0, 1, 5, 4], [1, 2, 6, 5], [2, 3, 7, 6], [3, 0, 4, 7]] as const;
const TRIANGLES = QUADS.flatMap(([a, b, c, d]) => [[a, b, c], [a, c, d]]);

const stl = (side: number) =>
  `solid cube\n${TRIANGLES.map(
    (t) => ` facet normal 0 0 0\n  outer loop\n${t.map((i) => `   vertex ${CORNERS[i]!.map((v) => v * side).join(" ")}\n`).join("")}  endloop\n endfacet\n`,
  ).join("")}endsolid cube\n`;
const obj = (side: number) => `${CORNERS.map((c) => `v ${c.map((v) => v * side).join(" ")}`).join("\n")}\n${TRIANGLES.map((t) => `f ${t.map((i) => i + 1).join(" ")}`).join("\n")}\n`;
const ply = (side: number) =>
  `ply\nformat ascii 1.0\nelement vertex 8\nproperty float x\nproperty float y\nproperty float z\nelement face 12\nproperty list uchar int vertex_indices\nend_header\n${CORNERS.map((c) => c.map((v) => v * side).join(" ")).join("\n")}\n${TRIANGLES.map((t) => `3 ${t.join(" ")}`).join("\n")}\n`;

/** [file, its bytes, the radius of the sphere around it]. */
const MODELS: [string, () => Buffer, number][] = [
  ["cube.stl", () => Buffer.from(stl(100)), (100 * Math.sqrt(3)) / 2],
  ["cube.obj", () => Buffer.from(obj(100)), (100 * Math.sqrt(3)) / 2],
  ["cube.ply", () => Buffer.from(ply(100)), (100 * Math.sqrt(3)) / 2],
  // colors.3mf (make-samples.mjs): a cube of 2 mm.
  ["colors.3mf", () => sample("colors.3mf"), Math.sqrt(3)],
];

interface Camera {
  position: number[];
  target: number[];
  projection: { fov: number };
  aspect: number;
}

const camera = (page: Page) =>
  page.evaluate(
    () =>
      (window as unknown as { exavDemo: { session(): { controllers: { get(): { viewport: { get(): { region: unknown } | null } } } } } }).exavDemo
        .session()
        .controllers.get()
        .viewport.get()?.region ?? null,
  ) as Promise<Camera | null>;

const distance = (c: Camera) => Math.hypot(...c.position.map((v, i) => v - c.target[i]!));

/** How many radii of the sphere the narrower field's edge is from the camera's line to the sphere's centre: 1 where the sphere just fits, `MARGIN` when it is fitted. */
function fit(c: Camera, radius: number): number {
  const half = (c.projection.fov * Math.PI) / 360;
  const narrow = Math.min(half, Math.atan(Math.tan(half) * c.aspect));
  return (distance(c) * Math.sin(narrow)) / radius;
}

for (const [file, bytes, radius] of MODELS) {
  test(`${file}: fitted to the narrower field with a margin, again when the view changes shape, until it is moved`, async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto("./?lang=en&mode=page");
    await page.getByTestId("file-input").setInputFiles({ name: file, mimeType: "", buffer: bytes() });
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    const canvas = page.locator(".demo-frame .exav-viewer-model-canvas");
    await expect(canvas).toHaveCount(1);
    const now = async () => (await camera(page))!;
    const fitted = async () => fit(await now(), radius);

    // A wide view: the vertical field decides.
    await expect.poll(fitted).toBeCloseTo(MARGIN, 2);
    expect((await now()).aspect).toBeGreaterThan(1);

    // A narrow one (a phone): the horizontal field does.
    await page.setViewportSize({ width: 420, height: 900 });
    await expect.poll(async () => (await now()).aspect).toBeLessThan(1);
    await expect.poll(fitted).toBeCloseTo(MARGIN, 2);

    // Where the user moved it, it stays, however the view changes.
    await canvas.focus();
    const before = distance(await now());
    await page.keyboard.press("+");
    // The viewport store follows the camera a moment later.
    await expect.poll(async () => distance(await now())).toBeLessThan(before - 1e-6);
    await page.waitForTimeout(300);
    const moved = distance(await now());
    await page.setViewportSize({ width: 1280, height: 800 });
    await expect.poll(async () => (await now()).aspect).toBeGreaterThan(1);
    await page.waitForTimeout(300);
    expect(distance(await now())).toBeCloseTo(moved, 6);

    // `0` fits it to the view as it is now.
    await page.keyboard.press("0");
    await expect.poll(fitted).toBeCloseTo(MARGIN, 2);
    // And it follows the view again.
    await page.setViewportSize({ width: 420, height: 900 });
    await expect.poll(fitted).toBeCloseTo(MARGIN, 2);
  });
}
