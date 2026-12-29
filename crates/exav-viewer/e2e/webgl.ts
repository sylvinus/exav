import { test, type Page } from "@playwright/test";

/** Whether the browser here makes a WebGL2 context (headless Firefox on Linux arm64 does not). */
export const hasWebGL = (page: Page): Promise<boolean> => page.evaluate(() => !!document.createElement("canvas").getContext("webgl2"));

/** Whether the viewer draws a file of this name with WebGL2: drawings and models. */
export const drawnWithWebGL = (name: string): boolean => /\.(dwg|dxf|ifc|stl|obj|ply|gltf|glb|3mf|step|stp|stpz)$/i.test(name);

/** Skips the test, in a browser with no WebGL2, when the file named is drawn with it. */
export async function skipWithoutWebGL(page: Page, name: string): Promise<void> {
  if (!drawnWithWebGL(name)) return;
  await page.goto("about:blank");
  test.skip(!(await hasWebGL(page)), "no WebGL2 in this browser");
}

/** Skips each test of the file in a browser with no WebGL2: the files these specs open are drawn with it. */
export function needsWebGL(): void {
  test.beforeEach(async ({ page }) => {
    await page.goto("about:blank");
    test.skip(!(await hasWebGL(page)), "no WebGL2 in this browser");
  });
}
