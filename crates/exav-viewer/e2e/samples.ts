// The sample files the tests open (fixtures/make-samples.mjs writes them into
// e2e/.out/samples/ before the run) and the way they are opened: given to the
// demo as a person would, through its file input.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { expect, type Page } from "@playwright/test";

export const SAMPLES = path.join(path.dirname(fileURLToPath(import.meta.url)), ".out", "samples");

export const sample = (name: string): Buffer => fs.readFileSync(path.join(SAMPLES, name));

/** Gives the demo these files, as the user picks them; the first one is shown. */
export const pick = (page: Page, ...names: string[]) =>
  page.getByTestId("file-input").setInputFiles(names.map((name) => ({ name, mimeType: "", buffer: sample(name) })));

/** Opens the demo (relative, as it may be served under a base path) and gives it a sample. `params` are query parameters, such as `mode: "page"`. */
export async function openSample(page: Page, name: string, params: Record<string, string> = {}): Promise<void> {
  await page.goto(`./?${new URLSearchParams({ lang: "en", ...params })}`);
  await pick(page, name);
}

/** The samples a wide window shows beside an open panel: drawings, models, a PDF of several sections. */
const WITH_PANEL = /^(house|plan|report|stray)\./;

/**
 * Waits until the sample is open and laid out, in the default window. The panel may open after
 * `ready`, and narrows what is drawn: a place measured before it has moved.
 */
export async function laidOut(page: Page, name: string): Promise<void> {
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  if (!WITH_PANEL.test(name)) return;
  await expect(page.locator(".demo-frame .exav-viewer-rail")).toBeVisible();
  // The engine hears of its new size in the frame that lays it out, and draws in the next.
  for (const frame of page.frames()) await frame.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
}
