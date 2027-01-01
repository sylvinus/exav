// A frame published without the package's wasm/ modules (copied by hand, its
// second half forgotten): the file does not open, and the console says why.
import { expect, test } from "@playwright/test";

import { openSample } from "./samples.js";

for (const [how, answer] of [
  ["answers 404", { status: 404, contentType: "text/plain", body: "Not found" }],
  ["answers every address with its page", { status: 200, contentType: "text/html", body: "<!doctype html><p>app</p>" }],
] as const) {
  test(`a frame without its engines says which is missing, on a server that ${how}`, async ({ page, context }) => {
    const said: string[] = [];
    page.on("console", (m) => said.push(m.text()));
    await context.route(/\/frame\/exav_viewer_pdf\w*_bg\.wasm$/, (route) => route.fulfill({ ...answer, headers: { "access-control-allow-origin": "*" } }));
    await openSample(page, "report.pdf", { mode: "sandbox" });
    await expect.poll(() => said.filter((m) => /exav_viewer_pdf\w*_bg\.wasm is not served .*exav-viewer-assets --frame/.test(m)).length).toBeGreaterThan(0);
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "error");
  });
}
