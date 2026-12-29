// The demo, driven as a person would. The expectations come from how the
// samples were made (fixtures/make-samples.mjs and make-plan.py), or
// from a second, independent path to the same picture: the browser's own PNG
// decoder for the TIFF, the DXF for the DWG the ODA File Converter made of it.
//
// Every test runs twice: with each file in the sandboxed frame (the demo's
// default, under the frame's policy) and with the engines in the page
// (`?mode=page`, under the page's).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import { expect, test, type Frame, type FrameLocator, type Locator, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { bands, decodePng, difference, find, type Pixels } from "./pixels.js";
import { openSample, pick, sample } from "./samples.js";
import { skipWithoutWebGL } from "./webgl.js";
import { ar, cpio, storedZip, tar } from "./zip.js";

/** exav-unpack's fixtures: real files of the formats the archive plugin opens, made by their own tools. */
const UNPACK_FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "exav-unpack", "tests", "fixtures");

/** The requests a page made, by URL. */
function recordRequests(page: Page): string[] {
  const urls: string[] = [];
  page.on("request", (r) => urls.push(r.url()));
  return urls;
}

/**
 * Runs `read` with the zoom buttons hidden: they sit over a corner of the
 * surface, which is not what the pixels are read for.
 * Hidden through the element's style, which the frame's policy has no say over
 * (a `style` given to the screenshot is an inline sheet it refuses).
 */
async function withoutTools<T>(page: Page, read: () => Promise<T>): Promise<T> {
  const set = (value: string) => page.locator(".exav-viewer-tools").evaluateAll((els, v) => els.forEach((e) => ((e as HTMLElement).style.visibility = v)), value);
  await set("hidden");
  try {
    return await read();
  } finally {
    await set("");
  }
}

async function shot(target: Locator): Promise<Pixels> {
  return withoutTools(target.page(), async () => decodePng(await target.screenshot({ animations: "disabled" })));
}

/** Waits for two screenshots in a row to agree: a canvas drawn over several frames has settled. */
async function settled(target: Locator): Promise<Pixels> {
  let last = await shot(target);
  for (let i = 0; i < 20; i++) {
    await target.page().waitForTimeout(150);
    const next = await shot(target);
    if (difference(last, next) === 0) return next;
    last = next;
  }
  return last;
}

/**
 * What copying the selection puts on the clipboard, as a person pastes it into
 * a field of the page around the viewer (a page can read the clipboard in
 * Chromium alone). The key comes after the frames that draw the selection.
 */
async function copied(page: Page, browserName: string): Promise<string> {
  for (const frame of page.frames()) await frame.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  // Ctrl+C copies no selected text in the WebKit Playwright ships for Linux: the command is given instead.
  if (browserName === "webkit") for (const frame of page.frames()) await frame.evaluate(() => document.execCommand("copy"));
  else await page.keyboard.press("ControlOrMeta+c");
  await page.evaluate(() => {
    const box = document.createElement("textarea");
    box.id = "paste";
    document.body.append(box);
    box.focus();
  });
  await page.keyboard.press("ControlOrMeta+v");
  return page.locator("#paste").inputValue();
}

failOnViolations();

const dark = (r: number, g: number, b: number) => r < 90 && g < 90 && b < 90;
const cyan = (r: number, g: number, b: number) => r < 120 && g > 160 && b > 160;
const ink = (r: number, g: number, b: number) => r < 160 && g < 160 && b < 160;

for (const mode of ["sandbox", "page"] as const) {
  const query = mode === "page" ? "&mode=page" : "";

  async function open(page: Page, name: string, lang = "en") {
    await skipWithoutWebGL(page, name);
    await openSample(page, name, { lang, ...(mode === "page" && { mode }) });
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  }

  /** What the engine put on screen: in the frame's document, or in the page's. */
  const engine = (page: Page, within = ".demo-frame"): FrameLocator | Locator =>
    mode === "sandbox" ? page.frameLocator(`${within} iframe.exav-viewer-sandbox`) : page.locator(within);

  test.describe(mode, () => {
    test.describe("DICOM", () => {
      test("a DICOM file shows its frames under the warning, patient data folded", async ({ page }) => {
        await openSample(page, "phantom-ct.dcm", { lang: "en", ...(mode === "page" && { mode }) });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        const dicom = engine(page);
        await expect(dicom.getByRole("note")).toHaveText(/Not for diagnosis/);
        const canvas = dicom.locator(".exav-viewer-dicom-stage canvas.exav-viewer-image-picture");
        await expect(canvas).toHaveAttribute("data-frame", "0");
        const first = await settled(dicom.locator(".exav-viewer-dicom-stage"));
        await dicom.getByRole("slider", { name: "Frame 1 of 6" }).fill("4");
        await expect(canvas).toHaveAttribute("data-frame", "3");
        expect(difference(first, await settled(dicom.locator(".exav-viewer-dicom-stage")))).toBeGreaterThan(0);

        // A drag changes the window, and "Reset window" brings the file's back.
        await expect(dicom.getByLabel("Window", { exact: true })).toHaveValue("400");
        const box = (await canvas.boundingBox())!;
        await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
        await page.mouse.down();
        await page.mouse.move(box.x + box.width / 2 + 60, box.y + box.height / 2, { steps: 5 });
        await page.mouse.up();
        await expect(dicom.getByLabel("Window", { exact: true })).not.toHaveValue("400");
        await dicom.getByRole("button", { name: "Reset window" }).click();
        await expect(dicom.getByLabel("Window", { exact: true })).toHaveValue("400");

        await dicom.getByRole("button", { name: "Data elements" }).click();
        const panel = dicom.locator(".exav-viewer-dicom-panel");
        await expect(panel).toContainText("Modality");
        await expect(panel).not.toContainText("Not A Patient");
        await panel.getByText("Everything else, which can identify the patient").click();
        await expect(panel).toContainText("Not A Patient");
      });

      test("an encapsulated PDF opens as a PDF, under the warning", async ({ page }) => {
        const element = (group: number, id: number, vr: string, value: Buffer) => {
          const padded = value.length % 2 ? Buffer.concat([value, Buffer.from([0])]) : value;
          const long = vr === "OB";
          const head = Buffer.alloc(long ? 12 : 8);
          head.writeUInt16LE(group, 0);
          head.writeUInt16LE(id, 2);
          head.write(vr, 4);
          if (long) head.writeUInt32LE(padded.length, 8);
          else head.writeUInt16LE(padded.length, 6);
          return Buffer.concat([head, padded]);
        };
        const file = Buffer.concat([
          Buffer.alloc(128),
          Buffer.from("DICM"),
          element(2, 0x10, "UI", Buffer.from("1.2.840.10008.1.2.1")),
          element(0x42, 0x11, "OB", sample("report.pdf")),
          element(0x42, 0x12, "LO", Buffer.from("application/pdf")),
        ]);
        await openSample(page, "phantom-ct.dcm", { lang: "en", ...(mode === "page" && { mode }) });
        await page.getByTestId("file-input").setInputFiles({ name: "report.dcm", mimeType: "application/dicom", buffer: file });
        const dicom = engine(page);
        await expect(dicom.locator(".exav-viewer-dicom-document canvas").first()).toBeVisible();
        await expect(dicom.getByRole("note")).toHaveText(/Not for diagnosis/);
      });
    });

    test.describe("invoices", () => {
      test("an electronic invoice is a page of the file's values, its XML and attachment one press away", async ({ page }) => {
        await openSample(page, "studio-supplies.xml", { lang: "en", ...(mode === "page" && { mode }) });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        const invoice = engine(page);
        await expect(invoice.getByRole("heading", { level: 1 })).toHaveText("Invoice");
        await expect(invoice.getByRole("table", { name: "Lines" })).toContainText("760.00 EUR");
        await expect(invoice.locator(".exav-viewer-invoice-page")).toContainText("Germany (DE)");
        await invoice.getByRole("button", { name: "Show the XML" }).click();
        await expect(invoice.locator(".exav-viewer-text")).toContainText("cbc:PayableAmount");
        await invoice.getByRole("button", { name: "Show the invoice" }).click();
        await invoice.getByRole("button", { name: "Open: hours.csv" }).click();
        const back = page.getByRole("button", { name: "Back to the invoice" });
        await expect(back).toBeVisible();
        await back.click();
        await expect(invoice.getByRole("heading", { level: 1 })).toBeVisible();
      });

      test("an amount in an invoice's table stays on one line, however long the description", async ({ page }) => {
        const xml = sample("studio-supplies.xml")
          .toString("utf8")
          .replaceAll(">760.00<", ">123456789012.00<")
          .replace("Design work", "Design work and more ".repeat(60));
        await openSample(page, "studio-supplies.xml", { lang: "en", ...(mode === "page" && { mode }) });
        await page.getByTestId("file-input").setInputFiles({ name: "long.xml", mimeType: "text/xml", buffer: Buffer.from(xml) });
        const lines = engine(page).getByRole("table", { name: "Lines" });
        await expect(lines).toContainText("123456789012.00 EUR");
        const rows = await lines.locator("td.exav-viewer-invoice-column-line-amount > div").evaluateAll((cells) =>
          cells.map((cell) => {
            const text = document.createRange();
            text.selectNodeContents(cell);
            return new Set([...text.getClientRects()].map((r) => Math.round(r.top))).size;
          }),
        );
        expect(rows).toEqual([1, 1]);
      });
    });

    test.describe("drawings", () => {
      test("a DWG plan is drawn whole, in its proportions, beside its rails", async ({ page }) => {
        await open(page, "plan.dwg");
        const canvas = engine(page).locator(".exav-viewer-cad-canvas");
        const p = await settled(canvas);
        // The outer walls are a 12 m by 8 m rectangle, black on the light ground:
        // the dark pixels' box is that rectangle.
        const walls = find(p, dark).box!;
        expect(walls.width / walls.height).toBeCloseTo(12 / 8, 1);
        // Fitted with a margin on every side, not cut by the rails that open
        // beside the canvas once the drawing is ready.
        expect(walls.minX).toBeGreaterThan(2);
        expect(walls.minY).toBeGreaterThan(2);
        expect(walls.maxX).toBeLessThan(p.width - 3);
        expect(walls.maxY).toBeLessThan(p.height - 3);
      });

      test("the layer rail lists the file's layer table, and a layer turned off is not drawn", async ({ page }) => {
        await open(page, "plan.dwg");
        const rows = page.locator(".exav-viewer-layer");
        await expect(rows).toHaveText(["0", "WALLS", "DOORS", "FURNITURE", "TEXT", "COLUMNS"]);
        const canvas = engine(page).locator(".exav-viewer-cad-canvas");
        // FURNITURE is colour 4, cyan, and the only cyan in the plan.
        expect(find(await settled(canvas), cyan).count).toBeGreaterThan(200);
        await rows.filter({ hasText: "FURNITURE" }).getByRole("checkbox").uncheck();
        await expect.poll(async () => find(await settled(canvas), cyan).count).toBe(0);
        await rows.filter({ hasText: "FURNITURE" }).getByRole("checkbox").check();
        await expect.poll(async () => find(await settled(canvas), cyan).count).toBeGreaterThan(200);
      });

      test("the DXF the DWG plan was converted from draws the same picture", async ({ page }) => {
        await open(page, "plan.dwg");
        const fromDwg = await settled(engine(page).locator(".exav-viewer-cad-canvas"));
        await open(page, "plan.dxf");
        const fromDxf = await settled(engine(page).locator(".exav-viewer-cad-canvas"));
        expect(find(fromDxf, dark).box).toEqual(find(fromDwg, dark).box);
        expect(difference(fromDwg, fromDxf)).toBeLessThan(1);
      });

      test("the thumbnail a drawing was saved with stands in for it until it is drawn", async ({ page }) => {
        await skipWithoutWebGL(page, "plan.dwg");
        // Each document (the page, the frame) logs its own events in the order
        // they happen: a thumbnail put up or taken down, and the viewer saying
        // the drawing is ready. No clock is read and the logs are never merged.
        // The viewer says ready as it sets its session's status, in the call
        // itself: a page-mode host (here the demo's `exavDemo`) hears it from the
        // status store, a frame sends it to the page as a message. The
        // `data-phase` attribute is no use, React sets it after the call returns.
        // Page mode: the page logs shown, gone, ready. Sandbox mode: the frame
        // logs shown, gone, ready (the message) and the page ready alone (the
        // session that mirrors the frame).
        await page.addInitScript(() => {
          const log: { event: string; width?: number; height?: number }[] = [];
          (window as unknown as { thumbnailLog: typeof log }).thumbnailLog = log;
          const thumbnail = (n: Node): n is HTMLImageElement => n instanceof HTMLImageElement && n.classList.contains("exav-viewer-cad-preview");
          const note = (records: MutationRecord[]) => {
            for (const r of records) {
              for (const n of r.addedNodes) if (thumbnail(n)) log.push({ event: "shown", width: n.naturalWidth, height: n.naturalHeight });
              for (const n of r.removedNodes) if (thumbnail(n)) log.push({ event: "gone" });
            }
          };
          const observer = new MutationObserver(note);
          observer.observe(document, { childList: true, subtree: true });
          // The observer reports in a microtask, ready is logged as it is said:
          // the changes that came before it are logged first.
          const ready = () => {
            note(observer.takeRecords());
            log.push({ event: "ready" });
          };
          const send = MessagePort.prototype.postMessage;
          MessagePort.prototype.postMessage = function (this: MessagePort, ...args: unknown[]) {
            const m = args[0] as { type?: unknown; status?: { phase?: unknown } } | null;
            if (m?.type === "status" && m.status?.phase === "ready") ready();
            return Reflect.apply(send, this, args);
          } as typeof send;
          type Demo = { session(): { status: { subscribe(listener: (status: { phase: string }) => void): unknown } } | null };
          let demo: Demo | undefined;
          const watched = new WeakSet<object>();
          Object.defineProperty(window, "exavDemo", {
            configurable: true,
            get: () => demo,
            set(value: Demo) {
              demo = value;
              const session = value.session();
              if (!session || watched.has(session)) return;
              watched.add(session);
              session.status.subscribe((status) => status.phase === "ready" && ready());
            },
          });
        });
        type Entry = { event: string; width?: number; height?: number };
        const logOf = (frame: Frame | undefined): Promise<Entry[]> =>
          frame ? frame.evaluate(() => (window as unknown as { thumbnailLog?: Entry[] }).thumbnailLog ?? []).catch(() => []) : Promise.resolve([]);
        const events = async (frame: Frame | undefined) => (await logOf(frame)).map((e) => e.event);
        /** The document with the thumbnail: the frame in sandbox mode, the page otherwise. */
        const holder = () => (mode === "sandbox" ? page.frames().find((f) => f !== page.mainFrame()) : page.mainFrame());
        // exav-unpack's fixture: the converter made the 4 by 2 bitmap its
        // script gave it the DWG's preview.
        const dwg = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "exav-unpack", "tests", "fixtures", "dwg", "preview", "R2018.dwg.gz");
        await page.goto(`./?lang=en${query}`);
        await page.getByTestId("file-input").setInputFiles({ name: "thumbnail.dwg", mimeType: "", buffer: zlib.gunzipSync(fs.readFileSync(dwg)) });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        await expect.poll(() => events(holder())).toEqual(["shown", "gone", "ready"]);
        if (mode === "sandbox") await expect.poll(() => events(page.mainFrame())).toEqual(["ready"]);
        const [shown] = await logOf(holder());
        expect([shown!.width, shown!.height]).toEqual([4, 2]);
        await expect(engine(page).locator(".exav-viewer-cad-preview")).toHaveCount(0);
        // A drawing saved without one shows none (in sandbox mode, in a frame
        // of its own, whose log starts empty): no document logs a shown after
        // the events it had logged before the file was picked.
        const before = new Map(await Promise.all(page.frames().map(async (f) => [f, (await logOf(f)).length] as const)));
        await pick(page, "plan.dwg");
        // The title and the body change together: the phase read next is the new file's.
        await expect(page.locator(".demo-title h1")).toHaveText("plan.dwg");
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        for (const f of page.frames()) expect((await events(f)).slice(before.get(f) ?? 0)).not.toContain("shown");
      });

      test("custom objects are drawn from their proxy graphics, and those saved without are counted", async ({ page }) => {
        await skipWithoutWebGL(page, "proxy.dwg");
        // exav-render's fixture: custom entities with streams its make.py
        // wrote, two with none to draw, as the converter's 2018 DWG.
        const dwg = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "exav-render", "tests", "fixtures", "cad", "proxy", "dwg", "R2018", "proxy.dwg.gz");
        await page.goto(`./?lang=en${query}`);
        await page.getByTestId("file-input").setInputFiles({ name: "proxy.dwg", mimeType: "", buffer: zlib.gunzipSync(fs.readFileSync(dwg)) });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        await expect(page.locator(".exav-viewer-warnings")).toHaveText(
          "2 custom objects were saved without their graphics: only the application that made them can show them.",
        );
        expect(find(await settled(engine(page).locator(".exav-viewer-cad-canvas")), ink).count).toBeGreaterThan(100);
        // The notice covers a corner of the drawing: it can be put away.
        await page.getByRole("button", { name: "Close" }).and(page.locator(".exav-viewer-warnings button")).click();
        await expect(page.locator(".exav-viewer-warnings")).toHaveCount(0);
      });

      test("a truncated drawing is an error the page survives", async ({ page }) => {
        await skipWithoutWebGL(page, "plan.dwg");
        await page.goto(`./?lang=en${query}`);
        await page.getByTestId("file-input").setInputFiles({ name: "broken.dwg", mimeType: "", buffer: sample("plan.dwg").subarray(0, 3000) });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "error");
        await expect(page.locator(".exav-viewer-status-error")).toHaveText("The drawing could not be shown.");
        // The next drawing opens.
        await pick(page, "plan.dwg");
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        await expect(page.locator(".exav-viewer-layer")).toHaveCount(6);
      });

      test("a drawing older than release 2.1 says so instead of failing to draw", async ({ page }) => {
        await skipWithoutWebGL(page, "plan.dwg");
        // exav-unpack's fixture: the converter's R12 DWG (AC1009) of an
        // ezdxf drawing, its version ID made one of release 1.
        const dwg = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "exav-unpack", "tests", "fixtures", "dwg", "pre-r13", "R12.dwg.gz");
        const old = zlib.gunzipSync(fs.readFileSync(dwg));
        old.write("AC1.50");
        await page.goto(`./?lang=en${query}`);
        await page.getByTestId("file-input").setInputFiles({ name: "r1.dwg", mimeType: "", buffer: old });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "error");
        await expect(page.locator(".exav-viewer-status-error")).toHaveText(
          "This drawing is saved in a format older than AutoCAD 2.1, which cannot be shown here.",
        );
        // The next drawing opens.
        await pick(page, "plan.dwg");
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
      });

      test("switching the ground keeps the view the user zoomed to", async ({ page }) => {
        await open(page, "plan.dwg");
        // The column alone, found as whatever differs from the ground.
        await page.getByRole("button", { name: "None" }).click();
        await page.locator(".exav-viewer-layer", { hasText: "COLUMNS" }).getByRole("checkbox").check();
        const canvas = engine(page).locator(".exav-viewer-cad-canvas");
        /** The column's box, and the ground's brightness. */
        const look = async () => {
          // Inside the canvas's edge, which the frame's border reaches.
          await settled(canvas);
          const b = (await canvas.boundingBox())!;
          const p = await withoutTools(page, async () => decodePng(await page.screenshot({ clip: { x: b.x + 3, y: b.y + 3, width: b.width - 6, height: b.height - 6 } })));
          // The ground is the most common colour.
          const counts = new Map<number, number>();
          for (let i = 0; i < p.data.length; i += 4 * 97) {
            const c = (p.data[i]! << 16) | (p.data[i + 1]! << 8) | p.data[i + 2]!;
            counts.set(c, (counts.get(c) ?? 0) + 1);
          }
          const ground = [...counts].sort((a, b) => b[1] - a[1])[0]![0];
          const [r0, g0, b0] = [ground >> 16, (ground >> 8) & 0xff, ground & 0xff];
          return { box: find(p, (r, g, b) => Math.abs(r - r0) + Math.abs(g - g0) + Math.abs(b - b0) > 60).box!, ground: r0 + g0 + b0 };
        };
        const column = async () => (await look()).box;
        // One column on screen: the layer toggles above have been drawn.
        await expect.poll(async () => (await column()).width).toBeLessThan(40);
        const fitted = await column();
        const at = (await canvas.boundingBox())!;
        // Near the column, off its centre, so the view moves as well as grows.
        await page.mouse.move(at.x + fitted.minX - 30, at.y + fitted.minY - 30);
        for (let i = 0; i < 2; i++) await page.mouse.wheel(0, -120);
        // Wheel events are dispatched without waiting for them to be handled.
        await page.waitForTimeout(500);
        const zoomed = await column();
        expect(zoomed.width).toBeGreaterThan(fitted.width * 2);
        await page.getByRole("button", { name: "Dark" }).click();
        await expect(page.getByRole("button", { name: "Dark" })).toHaveAttribute("aria-pressed", "true");
        // The dark ground drawn, then the column measured on it.
        await expect.poll(async () => (await look()).ground).toBeLessThan(300);
        const dark = await column();
        expect(Math.abs(dark.minX - zoomed.minX)).toBeLessThan(3);
        expect(Math.abs(dark.minY - zoomed.minY)).toBeLessThan(3);
        expect(Math.abs(dark.width - zoomed.width)).toBeLessThan(3);
      });
    });

    test.describe("images", () => {
      test("the same picture given again replaces the one shown, at the zoom it was at, in the page and in the frame", async ({ page }) => {
        await open(page, "landscape.png");
        const tools = page.locator(".demo-frame .exav-viewer-tools");
        const stage = engine(page).locator(".exav-viewer-image-stage");
        await settled(page.locator(".demo-frame .exav-viewer-surface"));
        for (let i = 0; i < 2; i++) await tools.getByRole("button", { name: "Zoom in" }).click();
        // Both clicks applied: the second reaches the surface a frame after the
        // first, and a read between them saw one step (`scale(1.25)`) on CI.
        await expect.poll(() => stage.evaluate((el) => el.style.transform)).toMatch(/scale\(1\.56/);
        const zoomed = await stage.evaluate((el) => el.style.transform);
        const picture = engine(page).locator(".exav-viewer-image-picture");
        const before = await picture.evaluate((el) => (el as HTMLImageElement).src);
        // The file again, as the user gives it: another object, the same name.
        await pick(page, "landscape.png");
        await expect.poll(async () => picture.evaluate((el) => (el as HTMLImageElement).src)).not.toBe(before);
        await settled(page.locator(".demo-frame .exav-viewer-surface"));
        const now = await stage.evaluate((el) => el.style.transform);
        expect(now).toBe(zoomed);
      });

      test("a TIFF, decoded in WebAssembly, looks as the same picture as a PNG the browser decodes", async ({ page }) => {
        const requests = recordRequests(page);
        await open(page, "landscape.png");
        const surface = page.locator(".demo-frame .exav-viewer-surface");
        const png = await settled(surface);
        expect(requests.some((u) => u.includes("exav_viewer_image"))).toBe(false);
        await open(page, "landscape.tif");
        const tif = await settled(surface);
        expect(requests.some((u) => /exav_viewer_image_bg.*\.wasm/.test(u))).toBe(true);
        expect(difference(png, tif)).toBeLessThan(1);
        // And it is the picture: the sun, (250, 200, 80), is there.
        expect(find(tif, (r, g, b) => r > 235 && g > 185 && g < 215 && b < 100).count).toBeGreaterThan(1000);
      });

      test("JPEG 2000, JBIG2 and JPEG XL files, decoded in WebAssembly, look as the PNGs they were encoded from", async ({ page }) => {
        // exav-render's fixtures, encoded losslessly by opj_compress, jbig2enc
        // and cjxl (crates/exav-render/tests/fixtures/images/make.py; the
        // JPEG XL ones with `cjxl x.png x.jxl -d 0 -e 7`).
        const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "exav-render", "tests", "fixtures", "images");
        const surface = page.locator(".demo-frame .exav-viewer-surface");
        const show = async (name: string) => {
          await page.getByTestId("file-input").setInputFiles({ name, mimeType: "", buffer: fs.readFileSync(path.join(fixtures, name)) });
          await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
          return settled(surface);
        };
        await page.goto(`./?lang=en${query}`);
        for (const [png, others] of [
          ["rgb.png", ["rgb.jp2", "rgb.j2k", "rgb.jxl"]],
          ["bilevel.png", ["generic.jb2"]],
        ] as const) {
          const want = await show(png);
          for (const name of others) expect(difference(await show(name), want), name).toBeLessThan(1);
        }
      });
    });

    test.describe("documents", () => {
      /** report.pdf, once its sections rail is open and the page fits the width the rail leaves. */
      async function openReport(page: Page) {
        await open(page, "report.pdf");
        await expect(page.locator(".exav-viewer-outline-entry")).toHaveText(["Scope", "Findings", "Actions"]);
        await settled(engine(page).locator(".exav-viewer-pdf-page").first());
      }

      test("a PDF zoomed with the buttons is moved by dragging the page, and selects text once the toggle says so", async ({ page }) => {
        await openReport(page);
        const tools = page.locator(".demo-frame .exav-viewer-tools");
        const hand = tools.getByRole("button", { name: "Move the page" });
        const text = tools.getByRole("button", { name: "Select text" });
        const scroller = engine(page).locator(".exav-viewer-pdf-scroller");
        const position = () => scroller.evaluate((el) => [el.scrollLeft, el.scrollTop]);
        const selection = () => scroller.evaluate((el) => el.ownerDocument.getSelection()?.toString() ?? "");
        // The page fits: nothing to choose, and the zoom buttons are there.
        await expect(tools.getByRole("button", { name: "Zoom in" })).toBeVisible();
        await expect(hand).toHaveCount(0);
        await expect(tools.getByRole("button", { name: "Zoom out" })).toBeEnabled();
        await expect(tools.getByRole("button", { name: "Fit to the window" })).toHaveCount(0);
        const zoomInAt = async () => (await tools.getByRole("button", { name: "Zoom in" }).boundingBox())!.x;
        const stable = await zoomInAt();
        for (let i = 0; i < 3; i++) await tools.getByRole("button", { name: "Zoom in" }).click();
        await expect(tools.getByRole("button", { name: "Fit to the window" })).toBeVisible();
        // The fit button came in on the left: the others did not move.
        expect(await zoomInAt()).toBe(stable);
        await expect(hand).toBeVisible();
        await expect(hand).toHaveAttribute("aria-pressed", "true");
        await expect(tools.getByRole("button", { name: "Zoom out" })).toBeEnabled();
        // A drag moves the page, and selects nothing.
        await settled(scroller);
        const r = (await scroller.boundingBox())!;
        const before = await position();
        await page.mouse.move(r.x + r.width / 2, r.y + r.height / 2);
        await page.mouse.down();
        await page.mouse.move(r.x + r.width / 2 - 120, r.y + r.height / 2 - 90, { steps: 6 });
        await page.mouse.up();
        const after = await position();
        expect(after[0]! - before[0]!).toBeGreaterThan(60);
        expect(after[1]! - before[1]!).toBeGreaterThan(40);
        expect(await selection()).toBe("");
        // Chosen to select, the same drag, across the first line, selects it and moves nothing.
        await text.click();
        await expect(text).toHaveAttribute("aria-pressed", "true");
        const run = engine(page).locator(".exav-viewer-pdf-text span", { hasText: "The north facade" });
        await run.scrollIntoViewIfNeeded();
        const a = (await run.boundingBox())!;
        const held = await position();
        // The part of the line in view: the page is wider than the viewer.
        const from = Math.max(a.x, r.x) + 4;
        const to = Math.min(a.x + a.width, r.x + r.width - 24) - 4;
        await page.mouse.move(from, a.y + a.height / 2);
        await page.mouse.down();
        await page.mouse.move(to, a.y + a.height / 2, { steps: 6 });
        await page.mouse.up();
        expect(await selection()).toContain("The north facade");
        expect(await position()).toEqual(held);
        // Fitted again, there is nothing to choose.
        await tools.getByRole("button", { name: "Fit to the window" }).click();
        await expect(hand).toHaveCount(0);
      });

      test("a PDF zooms out past the width to a whole page, where there is nothing to pan, and back", async ({ page }) => {
        await openReport(page);
        const tools = page.locator(".demo-frame .exav-viewer-tools");
        const scroller = engine(page).locator(".exav-viewer-pdf-scroller");
        const pageBox = engine(page).locator(".exav-viewer-pdf-page").first();
        const zoomOut = tools.getByRole("button", { name: "Zoom out" });
        const fitted = (await pageBox.boundingBox())!;
        const view = (await scroller.boundingBox())!;
        // The page at the width is taller than the viewer.
        expect(fitted.height).toBeGreaterThan(view.height);
        for (let i = 0; i < 4; i++) await zoomOut.click();
        await expect.poll(async () => (await pageBox.boundingBox())!.height).toBeLessThan(view.height);
        const small = (await pageBox.boundingBox())!;
        // Centred, in a viewer wider than it is.
        expect(Math.abs(small.x + small.width / 2 - (view.x + view.width / 2))).toBeLessThan(12);
        await expect(tools.getByRole("button", { name: "Move the page" })).toHaveCount(0);
        await tools.getByRole("button", { name: "Fit to the window" }).click();
        await expect.poll(async () => Math.round((await pageBox.boundingBox())!.width)).toBe(Math.round(fitted.width));
        await expect(tools.getByRole("button", { name: "Fit to the window" })).toHaveCount(0);
      });

      test("a Word document opens fitted to the width: the fit button comes with a zoom, goes with the fit, and survives a resize", async ({ page }) => {
        await open(page, "notes.docx");
        const tools = page.locator(".demo-frame .exav-viewer-tools");
        const fit = tools.getByRole("button", { name: "Fit to the window" });
        await expect(tools.getByRole("button", { name: "Zoom in" })).toBeVisible();
        await expect(fit).toHaveCount(0);
        // Resized while fitted, the page refits: still the fitted view.
        await page.setViewportSize({ width: 1000, height: 800 });
        await page.waitForTimeout(500);
        await expect(fit).toHaveCount(0);
        await tools.getByRole("button", { name: "Zoom in" }).click();
        await expect(fit).toBeVisible();
        // The zoom keeps its ratio to the fit across a resize.
        await page.setViewportSize({ width: 1280, height: 800 });
        await page.waitForTimeout(500);
        await expect(fit).toBeVisible();
        await fit.click();
        await expect(fit).toHaveCount(0);
      });

      test("the full screen button puts the viewer's box in full screen, frame and tools with it, and leaves it", async ({ page }) => {
        await open(page, "report.pdf");
        const tools = page.locator(".demo-frame .exav-viewer-tools");
        const inFullscreen = () => page.evaluate(() => document.fullscreenElement?.className ?? null);
        expect(await inFullscreen()).toBeNull();
        await tools.getByRole("button", { name: "Full screen" }).click();
        await expect.poll(inFullscreen).toContain("exav-viewer-body");
        // The viewer fills the window, and its tools are still there to leave it.
        // The window is the screen's size where there is a window manager to
        // make it so; a headed Firefox on a bare virtual display keeps its own.
        const filled = async () => {
          const inner = await page.evaluate(() => [0, 0, innerWidth, innerHeight]);
          const box = (await page.locator(".demo-frame .exav-viewer-body").boundingBox())!;
          return [box.x, box.y, box.width, box.height].join() === inner.join();
        };
        await expect.poll(filled).toBe(true);
        await tools.getByRole("button", { name: "Leave full screen" }).click();
        await expect.poll(inFullscreen).toBeNull();
        await expect(tools.getByRole("button", { name: "Full screen" })).toBeVisible();
      });

      test("the same file given again replaces the document: a zoomed PDF keeps its zoom and place, in the page and in the frame", async ({ page }) => {
        await open(page, "report.pdf");
        const tools = page.locator(".demo-frame .exav-viewer-tools");
        const pages = engine(page).locator(".exav-viewer-pdf-page");
        const scroller = engine(page).locator(".exav-viewer-pdf-scroller");
        const position = () => scroller.evaluate((el) => [el.scrollLeft, el.scrollTop]);
        await expect(pages).toHaveCount(3);
        for (let i = 0; i < 3; i++) await tools.getByRole("button", { name: "Zoom in" }).click();
        // The three zooms have all been laid out (in the frame they are commands still on their way): about 1.95 times as wide as the viewer.
        await expect.poll(() => scroller.evaluate((el) => el.scrollWidth / el.clientWidth)).toBeGreaterThan(1.85);
        await scroller.evaluate((el) => {
          el.scrollLeft = 60;
          el.scrollTop = 200;
        });
        await expect.poll(position).toEqual([60, 200]);
        // Another document, twelve pages, under the same name.
        const longer = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), ".out", "big.pdf"));
        await page.getByTestId("file-input").setInputFiles({ name: "report.pdf", mimeType: "", buffer: longer });
        await expect(pages).toHaveCount(12);
        await expect.poll(position).toEqual([60, 200]);
        await expect(tools.getByRole("button", { name: "Zoom out" })).toBeEnabled();
      });

      test("a PDF opens on its first page, and its outline goes to the page of each section", async ({ page }) => {
        await open(page, "report.pdf");
        const outline = page.locator(".exav-viewer-outline-entry");
        await expect(outline).toHaveText(["Scope", "Findings", "Actions"]);
        // Scope, Findings and Actions start pages 1, 2 and 3.
        const pages = engine(page).locator(".exav-viewer-pdf-page");
        await expect(pages).toHaveCount(3);
        await expect(pages.nth(0)).toBeInViewport({ ratio: 0.5 });
        await outline.filter({ hasText: "Actions" }).click();
        await expect(pages.nth(2)).toBeInViewport({ ratio: 0.5 });
        await outline.filter({ hasText: "Findings" }).click();
        await expect(pages.nth(1)).toBeInViewport({ ratio: 0.5 });
        await expect(pages.nth(2)).not.toBeInViewport({ ratio: 0.5 });
      });

      // Selecting it: selection.spec.ts, in each browser.
      test("a PDF's text lies over the drawn text, at any zoom", async ({ page }) => {
        await open(page, "report.pdf");
        const sentence = "The north facade, the roof and the stairwell were inspected.";
        const run = engine(page).locator(".exav-viewer-pdf-text span", { hasText: sentence });
        /** The drawn ink beside the run, in the run's band: it starts and ends where the run does. */
        const lined = async () => {
          let width = 0;
          // Until the page is drawn: a slow machine is still at it when the PDF is `ready`.
          await expect(async () => {
            const r = (await run.boundingBox())!;
            const margin = 40;
            const strip = await withoutTools(page, async () => decodePng(await page.screenshot({ clip: { x: r.x - margin, y: r.y, width: r.width + 2 * margin, height: r.height } })));
            const ink = find(strip, dark).box!;
            expect(Math.abs(ink.minX - margin), "the run starts where the ink does").toBeLessThan(4);
            expect(Math.abs(ink.maxX + 1 - (margin + r.width)), "the run ends where the ink does").toBeLessThan(6);
            width = r.width;
          }).toPass({ timeout: 15_000 });
          return width;
        };
        await expect(run).toHaveCount(1);
        await page.waitForTimeout(500);
        const before = await lined();
        // A trackpad pinch, as Chrome reports it: about one and a half times,
        // about the run's start, so that it grows to the right, on screen.
        const r = (await run.boundingBox())!;
        await page.mouse.move(r.x + 2, r.y + r.height / 2);
        await page.keyboard.down("Control");
        await page.mouse.wheel(0, -40);
        await page.keyboard.up("Control");
        await page.waitForTimeout(800);
        expect(await lined()).toBeGreaterThan(before * 1.2);
      });

      test("a PDF's links go to their place in it, or open their address as any link the document follows", async ({ page, context }) => {
        await context.route("https://example.com/**", (route) => route.fulfill({ contentType: "text/plain", body: "guide" }));
        await open(page, "report.pdf");
        const pages = engine(page).locator(".exav-viewer-pdf-page");
        const links = pages.nth(0).locator(".exav-viewer-pdf-link");
        await expect(links).toHaveCount(2);
        // "See 3. Actions": to the third page's heading.
        await links.nth(0).click();
        await expect(pages.nth(2)).toBeInViewport({ ratio: 0.5 });
        await page.locator(".exav-viewer-outline-entry", { hasText: "Scope" }).click();
        await expect(pages.nth(0)).toBeInViewport({ ratio: 0.5 });
        // The address: in the frame, the host asks first; in the page, it opens as any link would.
        const asked: string[] = [];
        page.on("dialog", (d) => {
          asked.push(d.message());
          void d.accept();
        });
        const popup = context.waitForEvent("page");
        await links.nth(1).click();
        const opened = await popup;
        expect(opened.url()).toBe("https://example.com/guide");
        expect(await opened.evaluate(() => window.opener)).toBeNull();
        expect(asked).toEqual(mode === "sandbox" ? ["The document links to https://example.com/guide. Open it in a new tab?"] : []);
        await opened.close();
      });

      test("a Word document shows the seven paragraphs of its first page", async ({ page }) => {
        await open(page, "notes.docx");
        // One band of ink per paragraph, title included (a row with one pixel counts: the descenders of a line are a few pixels there).
        // Polled: on a loaded machine two screenshots agree before the page is drawn.
        await expect.poll(async () => bands(await settled(page.locator(".demo-frame .exav-viewer-surface")), ink, 1).length).toBe(7);
      });

      // Selecting it: selection.spec.ts, in each browser.
      test("a Word document's text lies over the drawn text", async ({ page }) => {
        await open(page, "notes.docx");
        const run = engine(page).locator(".exav-viewer-pdf-text span", { hasText: /^1\. The schedule is confirmed for the spring\.$/ });
        await expect(run).toHaveCount(1);
        await settled(page.locator(".demo-frame .exav-viewer-surface"));
        const a = (await run.boundingBox())!;
        // The ink of the line, in its run's band: it starts and ends where the run does.
        const margin = 40;
        const strip = decodePng(await page.screenshot({ clip: { x: a.x - margin, y: a.y, width: a.width + 2 * margin, height: a.height } }));
        const line = find(strip, dark).box!;
        expect(Math.abs(line.minX - margin), "the run starts where the ink does").toBeLessThan(6);
        expect(Math.abs(line.maxX + 1 - (margin + a.width)), "the run ends where the ink does").toBeLessThan(6);
      });

      test("two paragraphs of a Word document copy as two lines", async ({ page, context, browserName }) => {
        if (browserName === "chromium") await context.grantPermissions(["clipboard-write"]);
        await open(page, "notes.docx");
        const runs = engine(page).locator(".exav-viewer-pdf-text span");
        const first = runs.filter({ hasText: /^1\. The schedule/ });
        await expect(first).toHaveCount(1);
        await settled(page.locator(".demo-frame .exav-viewer-surface"));
        const a = (await first.boundingBox())!;
        const b = (await runs.filter({ hasText: /expected next week\.$/ }).boundingBox())!;
        await page.mouse.move(a.x + 1, a.y + a.height / 2);
        await page.mouse.down();
        await page.mouse.move(b.x + b.width - 1, b.y + b.height / 2, { steps: 10 });
        await page.mouse.up();
        expect(await copied(page, browserName)).toBe("1. The schedule is confirmed for the spring.\n2. Samples of the facade render are expected next week.");
      });

      test("a Word document's links go to their place in it, or open their address as any link the document follows", async ({ page, context }) => {
        await context.route("https://example.com/**", (route) => route.fulfill({ contentType: "text/plain", body: "minutes" }));
        await open(page, "notes.docx");
        const pages = engine(page).locator(".exav-viewer-pdf-page");
        const links = pages.nth(0).locator(".exav-viewer-pdf-link");
        await expect(links).toHaveCount(2);
        // "See the actions on the next page": to the second page's heading.
        await links.nth(0).click();
        await expect(pages.nth(1)).toBeInViewport({ ratio: 0.5 });
        // The address: in the frame, the host asks first; in the page, it opens as any link would.
        const asked: string[] = [];
        page.on("dialog", (d) => {
          asked.push(d.message());
          void d.accept();
        });
        const popup = context.waitForEvent("page");
        await links.nth(1).click();
        const opened = await popup;
        expect(opened.url()).toBe("https://example.com/minutes");
        expect(await opened.evaluate(() => window.opener)).toBeNull();
        expect(asked).toEqual(mode === "sandbox" ? ["The document links to https://example.com/minutes. Open it in a new tab?"] : []);
        await opened.close();
      });

      test("a slide's text lies over the drawn text, and its two points copy as two lines", async ({ page, context, browserName }) => {
        if (browserName === "chromium") await context.grantPermissions(["clipboard-write"]);
        await open(page, "visit.pptx");
        const runs = engine(page).locator(".exav-viewer-pdf-text span");
        const first = runs.filter({ hasText: /^Roof inspected\.$/ });
        const second = runs.filter({ hasText: /^Gutter replaced\.$/ });
        await expect(first).toHaveCount(1);
        await settled(page.locator(".demo-frame .exav-viewer-surface"));
        const a = (await first.boundingBox())!;
        const b = (await second.boundingBox())!;
        // The ink of the first point, in its run's band: it starts and ends where the run does.
        const margin = 40;
        const strip = decodePng(await page.screenshot({ clip: { x: a.x - margin, y: a.y, width: a.width + 2 * margin, height: a.height } }));
        const line = find(strip, dark).box!;
        expect(Math.abs(line.minX - margin), "the run starts where the ink does").toBeLessThan(4);
        expect(Math.abs(line.maxX + 1 - (margin + a.width)), "the run ends where the ink does").toBeLessThan(6);
        // Both points, dragged across and copied.
        await page.mouse.move(a.x + 1, a.y + a.height / 2);
        await page.mouse.down();
        await page.mouse.move(b.x + b.width - 1, b.y + b.height / 2, { steps: 10 });
        await page.mouse.up();
        expect(await copied(page, browserName)).toBe("Roof inspected.\nGutter replaced.");
      });

      test("a deck with a byte after its end record still opens", async ({ page }) => {
        await page.goto(`./?lang=en${query}`);
        await page.getByTestId("file-input").setInputFiles({ name: "tail.pptx", mimeType: "", buffer: Buffer.concat([sample("visit.pptx"), Buffer.from("\n")]) });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        await expect(engine(page).locator(".exav-viewer-pdf-text span", { hasText: /^Roof inspected\.$/ })).toHaveCount(1);
      });

      test("a Word document with bytes after its end record still opens, its seven paragraphs drawn", async ({ page }) => {
        await page.goto(`./?lang=en${query}`);
        await page.getByTestId("file-input").setInputFiles({ name: "tail.docx", mimeType: "", buffer: Buffer.concat([sample("notes.docx"), Buffer.from("\n\0")]) });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        await expect.poll(async () => bands(await settled(page.locator(".demo-frame .exav-viewer-surface")), ink, 1).length).toBe(7);
      });

      test("a slide is shown whole, at its own proportions, centred on the surface, and fitted again when the view changes size", async ({ page }) => {
        await open(page, "visit.pptx");
        const slide = engine(page).locator(".exav-viewer-slides-slide");
        const surface = page.locator(".demo-frame .exav-viewer-surface");
        const check = async () => {
          const s = (await slide.boundingBox())!;
          const v = (await surface.boundingBox())!;
          // 32 by 18 cm, as visit.pptx says (make-samples.mjs).
          expect(s.width / s.height).toBeCloseTo(32 / 18, 1);
          // Centred across, the surface showing on every side.
          expect(Math.abs(s.x + s.width / 2 - (v.x + v.width / 2))).toBeLessThan(3);
          expect(s.x - v.x).toBeGreaterThan(14);
          expect(s.y - v.y).toBeGreaterThan(14);
          expect(v.x + v.width - (s.x + s.width)).toBeGreaterThan(14);
          expect(v.y + v.height - (s.y + s.height)).toBeGreaterThan(14);
          // Grey around it, not the slide's white.
          const around = decodePng(await page.screenshot({ clip: { x: v.x + 2, y: s.y + s.height / 2, width: 4, height: 4 } }));
          expect(around.data[0]).toBeLessThan(250);
        };
        await expect.poll(async () => (await slide.boundingBox())?.width ?? 0).toBeGreaterThan(100);
        await check();
        await page.setViewportSize({ width: 1000, height: 900 });
        await expect.poll(async () => (await slide.boundingBox())!.width).toBeLessThan((await surface.boundingBox())!.width - 28);
        await check();
      });

      test("a slide's links go to the slide they name, or open their address as any link the document follows", async ({ page, context }) => {
        await context.route("https://example.com/**", (route) => route.fulfill({ contentType: "text/plain", body: "photos" }));
        await open(page, "visit.pptx");
        const runs = engine(page).locator(".exav-viewer-pdf-text span");
        const links = engine(page).locator(".exav-viewer-pdf-link");
        await expect(links).toHaveCount(2);
        // The address first: the slide changes after the other.
        const asked: string[] = [];
        page.on("dialog", (d) => {
          asked.push(d.message());
          void d.accept();
        });
        const popup = context.waitForEvent("page");
        await engine(page).locator('.exav-viewer-pdf-link[href="https://example.com/photos"]').click();
        const opened = await popup;
        expect(opened.url()).toBe("https://example.com/photos");
        expect(await opened.evaluate(() => window.opener)).toBeNull();
        expect(asked).toEqual(mode === "sandbox" ? ["The document links to https://example.com/photos. Open it in a new tab?"] : []);
        await opened.close();
        // "See the actions": to the second slide.
        await engine(page).locator('.exav-viewer-pdf-link[href="#"]').click();
        await expect(page.getByText("Slide 2 / 2")).toBeVisible();
        await expect(runs.filter({ hasText: /^Actions$/ })).toHaveCount(1);
      });

      test("a spreadsheet and a semicolon CSV of the same quote both render", async ({ page }) => {
        await open(page, "quote.xlsx");
        expect(find(await settled(page.locator(".demo-frame .exav-viewer-surface")), ink).count).toBeGreaterThan(500);
        await open(page, "quote.csv");
        expect(find(await settled(page.locator(".demo-frame .exav-viewer-surface")), ink).count).toBeGreaterThan(500);
      });
    });

    test.describe("models and media", () => {
      test("an IFC model is drawn, lists its categories, and names what is tapped", async ({ page }) => {
        await open(page, "house.ifc");
        await expect(page.locator(".exav-viewer-layer")).toHaveText(["IFCSLAB", "IFCWALL"]);
        const canvas = engine(page).locator(".exav-viewer-model-canvas");
        // The house fills a good part of the view in its classes' greys (the
        // file gives no colour), framed whole: the ground shows on every
        // side. The ground and the grid are paler than any of it.
        const drawn = (r: number, g: number, b: number) => Math.min(r, g, b) < 200;
        const p = await settled(canvas);
        const house = find(p, drawn);
        expect(house.count).toBeGreaterThan(p.width * p.height * 0.1);
        expect(house.box!.minX).toBeGreaterThan(2);
        expect(house.box!.maxX).toBeLessThan(p.width - 3);
        expect(house.box!.minY).toBeGreaterThan(2);
        expect(house.box!.maxY).toBeLessThan(p.height - 3);
        // Seen from above the walls, the middle of the view is the slab's top.
        await canvas.click();
        const rail = page.locator(".exav-viewer-rail-section", { hasText: "Element" });
        await expect(rail.locator(".exav-viewer-strong")).toHaveText("Ground slab");
        // Its class, its storey, and its GlobalId, as the file writes it.
        await expect(rail.locator(".exav-viewer-muted")).toHaveText(["IFCSLAB", "Ground floor", /^GlobalId \S{22}$/]);
        // Hidden, the slab is not drawn and cannot be tapped: the ray goes
        // through to nothing.
        await page.locator(".exav-viewer-layer", { hasText: "IFCSLAB" }).getByRole("checkbox").uncheck();
        await canvas.click();
        await expect(rail.getByText("Tap an element to identify it.")).toBeVisible();
        // Everything hidden: only the grey floor grid is left.
        await page.locator(".exav-viewer-layer", { hasText: "IFCWALL" }).getByRole("checkbox").uncheck();
        expect(find(await settled(canvas), drawn).count).toBe(0);
      });

      test("a STEP assembly is drawn, lists its parts by their path, and a gzipped one opens too", async ({ page }) => {
        await open(page, "bracket.step");
        const parts = ["Knob / Ball", "Knob / Post", "Pin", "Plate"];
        await expect(page.locator(".exav-viewer-layer")).toHaveText(parts);
        const canvas = engine(page).locator(".exav-viewer-model-canvas");
        // The file's colours against the white ground and its pale grid.
        const drawn = (r: number, g: number, b: number) => Math.max(r, g, b) - Math.min(r, g, b) > 30;
        const p = await settled(canvas);
        expect(find(p, drawn).count).toBeGreaterThan(p.width * p.height * 0.05);
        await canvas.click();
        await expect(page.locator(".exav-viewer-rail-section .exav-viewer-strong")).toHaveText(/^(Ball|Post|Pin|Plate)$/);
        // With the plate hidden its blue and yellow are gone, the rest stays.
        // Not the selection's, which is far bluer.
        const blue = (r: number, g: number, b: number) => b - r > 25 && b - r < 90 && g - r > 8 && b - g > 8;
        const before = find(p, blue).count;
        expect(before).toBeGreaterThan(1000);
        await page.locator(".exav-viewer-layer", { hasText: "Plate" }).getByRole("checkbox").uncheck();
        const after = await settled(canvas);
        expect(find(after, blue).count).toBeLessThan(before / 10);
        expect(find(after, drawn).count).toBeGreaterThan(500);

        const step = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "demo", "examples", "files", "step", "bracket.step"));
        await page.getByTestId("file-input").setInputFiles({ name: "packed.stpz", mimeType: "", buffer: zlib.gzipSync(step) });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        await expect(page.locator(".exav-viewer-layer")).toHaveText(parts);
      });

      test("an IFC model with a beam left a kilometre away is framed on the house, and zooms where the pointer is", async ({ page }) => {
        await open(page, "stray.ifc");
        const canvas = engine(page).locator(".exav-viewer-model-canvas");
        const drawn = (r: number, g: number, b: number) => Math.min(r, g, b) < 200;
        // Framed as the house alone is (above): it fills a good part of the view, whole.
        const p = await settled(canvas);
        const house = find(p, drawn);
        expect(house.count).toBeGreaterThan(p.width * p.height * 0.1);
        expect(house.box!.minX).toBeGreaterThan(2);
        expect(house.box!.maxX).toBeLessThan(p.width - 3);
        // The wheel at the house's left edge: it grows about that edge, which
        // stays under the pointer. Measured by its top, which the view does
        // not cut (its right and bottom go past the view's edges).
        const at = (await canvas.boundingBox())!;
        const y = (house.box!.minY + house.box!.maxY) / 2;
        await page.mouse.move(at.x + house.box!.minX + 3, at.y + y);
        for (let i = 0; i < 4; i++) await page.mouse.wheel(0, -100);
        await page.waitForTimeout(500);
        const after = find(await settled(canvas), drawn);
        expect((y - after.box!.minY) / (y - house.box!.minY)).toBeGreaterThan(1.1);
        expect(Math.abs(after.box!.minX - house.box!.minX)).toBeLessThan(12);
      });

      test("an STL zooms where the pointer is, as an IFC model does", async ({ page }) => {
        await open(page, "house.stl");
        const canvas = engine(page).locator(".exav-viewer-model-canvas");
        // The grey of the surface (about 180 on its faces) against the light ground, which is 205 or more everywhere.
        const surface = (r: number) => r < 197;
        const first = find(await settled(canvas), (r) => surface(r));
        expect(first.count).toBeGreaterThan(10_000);
        // The wheel at the model's left edge: it grows about that edge, which stays under the pointer.
        const at = (await canvas.boundingBox())!;
        const y = (first.box!.minY + first.box!.maxY) / 2;
        await page.mouse.move(at.x + first.box!.minX + 3, at.y + y);
        for (let i = 0; i < 4; i++) await page.mouse.wheel(0, -100);
        // Wheel events are dispatched without waiting for them to be handled.
        await page.waitForTimeout(500);
        const after = find(await settled(canvas), (r) => surface(r));
        expect((y - after.box!.minY) / (y - first.box!.minY)).toBeGreaterThan(1.1);
        expect(Math.abs(after.box!.minX - first.box!.minX)).toBeLessThan(12);
      });

      test("an STL reports its triangle count through its info controller", async ({ page }) => {
        await open(page, "house.stl");
        // Two boxes of twelve, two gable ends, two roof slopes of two.
        await expect
          .poll(() => page.evaluate(() => (window as any).exavDemo.session()?.controllers.get().info?.get().triangles))
          .toBe(30);
      });

      test("a WAV plays for the two seconds it holds", async ({ page }) => {
        await open(page, "chime.wav");
        const duration = await engine(page)
          .locator("audio")
          .evaluate((a: HTMLAudioElement) => new Promise<number>((done) => (a.readyState >= 1 ? done(a.duration) : a.addEventListener("loadedmetadata", () => done(a.duration)))));
        expect(duration).toBeCloseTo(2, 2);
      });
    });

    test.describe("archives", () => {
      test("members open in place, an archive inside an archive too, with their own rails", async ({ page }) => {
        await open(page, "delivery.zip");
        const frame = page.locator(".demo-frame");
        await expect(frame.locator(".exav-viewer-archive-head")).toHaveText("4 files");
        const names = frame.locator(".exav-viewer-member-name > .exav-viewer-truncate:first-child");
        await expect(names).toHaveText(["report.pdf", "quote.csv", "plan.dwg", "photos.zip"]);
        await expect(frame.locator(".exav-viewer-member-folder")).toHaveText(["documents", "documents", "drawings"]);

        await frame.getByRole("button", { name: /report\.pdf/ }).click();
        // The member's outline goes to the rail, one level down.
        await expect(frame.locator(".exav-viewer-outline-entry")).toHaveText(["Scope", "Findings", "Actions"]);
        await frame.getByRole("button", { name: "Back to the archive" }).click();

        await frame.getByRole("button", { name: /photos\.zip/ }).click();
        await expect(names).toHaveText(["landscape.tif"]);
        await frame.getByRole("button", { name: /landscape\.tif/ }).click();
        const back = frame.getByRole("button", { name: "Back to the archive" });
        await expect(back).toHaveCount(2);
        // The sun of the landscape, drawn two archives down.
        await expect.poll(async () => find(await shot(frame.locator(".exav-viewer-stage")), (r, g, b) => r > 235 && g > 185 && g < 215 && b < 100).count).toBeGreaterThan(1000);
        await back.last().click();
        await expect(names).toHaveText(["landscape.tif"]);
        // Out of the inner archive, whose list fills the stage, by the outer bar.
        await back.click();
        await expect(names).toHaveCount(4);
      });

      test("a .tar.gz lists the files of its tar, and a .gz the file it holds, by its name", async ({ page }) => {
        await page.goto(`./?lang=en${query}`);
        const frame = page.locator(".demo-frame");
        const names = frame.locator(".exav-viewer-member-name > .exav-viewer-truncate:first-child");
        const tarball = zlib.gzipSync(tar([["documents/report.pdf", sample("report.pdf")], ["quote.csv", sample("quote.csv")]]));
        await page.getByTestId("file-input").setInputFiles({ name: "bundle.tar.gz", mimeType: "application/gzip", buffer: tarball });
        await expect(names).toHaveText(["report.pdf", "quote.csv"]);
        await expect(frame.locator(".exav-viewer-member-folder")).toHaveText(["documents"]);
        await frame.getByRole("button", { name: /report\.pdf/ }).click();
        await expect(frame.locator(".exav-viewer-outline-entry")).toHaveText(["Scope", "Findings", "Actions"]);

        await page.getByTestId("file-input").setInputFiles({ name: "quote.csv.gz", mimeType: "application/gzip", buffer: zlib.gzipSync(sample("quote.csv")) });
        await expect(names).toHaveText(["quote.csv"]);
        await frame.getByRole("button", { name: /quote\.csv/ }).click();
        await expect(frame.getByRole("button", { name: "Back to the archive" })).toBeVisible();
        await expect(frame.locator(".exav-viewer-body").last()).toHaveAttribute("data-phase", "ready");
      });

      // Each file is opened by its name alone, as a download folder has it: the
      // type is the one a browser gives a file it does not know.
      const OTHER_FORMATS: [file: string, members: string[]][] = [
        ["cab/mszip_lzx_qtm.cab", ["mszip.txt", "lzx.txt", "qtm.txt"]],
        ["sample.arj", ["payload.txt"]],
        ["wim/hard_LZX.wim", ["code.bin", "rand.bin"]],
        ["zoo/default.zoo", ["license"]],
        ["arc/microsoft_testdata.arc", ["TestFile.txt"]],
        ["egg/directories.egg", ["test.txt"]],
        ["dmg/hfs_plus_udzo.dmg", ["test.txt"]],
        // In the archive's table order.
        ["ishieldz/demo.z", ["hello.txt", "test.txt"]],
        // A compressed stream holds one file, which is named after the stream.
        ["lz4/one.lz4", ["one"]],
        ["lzip_simple.lz", ["lzip_simple"]],
        ["lzw/repetitive.b16.Z", ["repetitive.b16"]],
        ["xz/simple.xz", ["simple"]],
      ];
      for (const [file, members] of OTHER_FORMATS) {
        test(`${path.basename(file)} lists its files`, async ({ page }) => {
          await page.goto(`./?lang=en${query}`);
          const names = page.locator(".demo-frame .exav-viewer-member-name > .exav-viewer-truncate:first-child");
          await page.getByTestId("file-input").setInputFiles({ name: path.basename(file), mimeType: "", buffer: fs.readFileSync(path.join(UNPACK_FIXTURES, file)) });
          await expect(names).toHaveText(members);
        });
      }

      test("a .deb, a cpio and a .tar.zst list their files, and the tar inside the zstd is shown as a tar", async ({ page }) => {
        await page.goto(`./?lang=en${query}`);
        const frame = page.locator(".demo-frame");
        const names = frame.locator(".exav-viewer-member-name > .exav-viewer-truncate:first-child");
        const files: [string, Uint8Array][] = [["documents/report.pdf", sample("report.pdf")], ["quote.csv", sample("quote.csv")]];
        const give = (name: string, buffer: Buffer) => page.getByTestId("file-input").setInputFiles({ name, mimeType: "", buffer });

        await give("tool.deb", ar([["debian-binary", Buffer.from("2.0\n")], ["data.tar", tar(files)]]));
        await expect(names).toHaveText(["debian-binary", "data.tar"]);
        // A member that is an archive opens as one.
        await frame.getByRole("button", { name: /data\.tar/ }).click();
        await expect(names).toHaveText(["report.pdf", "quote.csv"]);

        await give("initrd.cpio", cpio(files));
        await expect(names).toHaveText(["report.pdf", "quote.csv"]);

        await give("bundle.tar.zst", zlib.zstdCompressSync(tar(files)));
        await expect(names).toHaveText(["report.pdf", "quote.csv"]);
        await frame.getByRole("button", { name: /report\.pdf/ }).click();
        await expect(frame.locator(".exav-viewer-outline-entry")).toHaveText(["Scope", "Findings", "Actions"]);
      });

      test("a member that cannot be shown leaves the way back to the archive open", async ({ page }) => {
        await skipWithoutWebGL(page, "plan.dxf");
        await page.goto(`./?lang=en${query}`);
        const zip = storedZip([
          ["broken.dwg", sample("plan.dwg").subarray(0, 3000)],
          ["plan.dxf", sample("plan.dxf")],
        ]);
        await page.getByTestId("file-input").setInputFiles({ name: "mixed.zip", mimeType: "application/zip", buffer: zip });
        const frame = page.locator(".demo-frame");
        await frame.getByRole("button", { name: /broken\.dwg/ }).click();
        await expect(frame.locator(".exav-viewer-status-error")).toHaveText("The drawing could not be shown.");
        await frame.getByRole("button", { name: "Back to the archive" }).click();
        await frame.getByRole("button", { name: /plan\.dxf/ }).click();
        await expect(frame.locator(".exav-viewer-layer")).toHaveCount(6);
      });

      test("a ZIP of as many members as the detection takes is listed", async ({ page }) => {
        await page.goto(`./?lang=en${query}`);
        // Past the 5,000 the archive view once took, within the 20,000 of the detection.
        const zip = storedZip(Array.from({ length: 6000 }, (_, i) => [`f${i}.txt`, Buffer.from("x")] as [string, Buffer]));
        await page.getByTestId("file-input").setInputFiles({ name: "many.zip", mimeType: "application/zip", buffer: zip });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        await expect(page.locator(".demo-frame .exav-viewer-archive-head")).toHaveText(/^6[,.  ]?000 files$/);
      });

      test("a document inside an archive, under a name that does not say so, opens as the document", async ({ page }) => {
        await page.goto(`./?lang=en${query}`);
        const zip = storedZip([["notes.zip", sample("notes.docx")]]);
        await page.getByTestId("file-input").setInputFiles({ name: "attachments.zip", mimeType: "application/zip", buffer: zip });
        const frame = page.locator(".demo-frame");
        await frame.getByRole("button", { name: /notes\.zip/ }).click();
        await expect(frame.locator(".exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        // A document, not the list of another archive.
        await expect(frame.locator(".exav-viewer-archive-head")).toHaveCount(0);
      });

      test("a member is shown as what its bytes are, whatever its name says", async ({ page }) => {
        await skipWithoutWebGL(page, "plan.dxf");
        await page.goto(`./?lang=en${query}`);
        const zip = storedZip([
          ["scan.png", sample("report.pdf")],
          ["notes.txt", sample("landscape.png")],
          ["plan.pdf", sample("plan.dxf")],
        ]);
        await page.getByTestId("file-input").setInputFiles({ name: "mislabelled.zip", mimeType: "application/zip", buffer: zip });
        const frame = page.locator(".demo-frame");
        await frame.getByRole("button", { name: /scan\.png/ }).click();
        await expect(frame.locator(".exav-viewer-outline-entry")).toHaveText(["Scope", "Findings", "Actions"]);
        await frame.getByRole("button", { name: "Back to the archive" }).click();
        await frame.getByRole("button", { name: /notes\.txt/ }).click();
        await expect(engine(page).locator(".exav-viewer-image-picture")).toHaveCount(1);
        await frame.getByRole("button", { name: "Back to the archive" }).click();
        await frame.getByRole("button", { name: /plan\.pdf/ }).click();
        await expect(frame.locator(".exav-viewer-layer")).toHaveCount(6);
      });
    });

    test.describe("what a file says it is", () => {
      test("a PDF named .png is shown as a PDF, in the page and in the sandboxed frame", async ({ page }) => {
        await page.goto(`./?lang=en${query}`);
        await page.getByTestId("file-input").setInputFiles({ name: "report.png", mimeType: "image/png", buffer: sample("report.pdf") });
        const frame = page.locator(".demo-frame");
        await expect(frame.locator(".exav-viewer-outline-entry")).toHaveText(["Scope", "Findings", "Actions"]);
        await expect(frame.locator(".exav-viewer-status-error")).toHaveCount(0);
      });

      test("a picture named .pdf is shown as a picture, in the page and in the sandboxed frame", async ({ page }) => {
        await page.goto(`./?lang=en${query}`);
        await page.getByTestId("file-input").setInputFiles({ name: "landscape.pdf", mimeType: "application/pdf", buffer: sample("landscape.png") });
        await expect(engine(page).locator(".exav-viewer-image-picture")).toHaveCount(1);
        await expect(page.locator(".demo-frame .exav-viewer-status-error")).toHaveCount(0);
      });

      // The server answers the range request for the first bytes, or ignores it and sends the whole file.
      for (const ranged of [true, false]) {
        test(`a PDF named .png given by its address is shown as a PDF, from a server that ${ranged ? "answers" : "ignores"} range requests`, async ({ page }) => {
          const pdf = sample("report.pdf");
          const asked: (string | undefined)[] = [];
          await page.route((url) => url.pathname === "/e2e/mislabelled.png", (route) => {
            asked.push(route.request().headers().range);
            const m = /^bytes=(\d+)-(\d+)$/.exec(route.request().headers().range ?? "");
            if (!ranged || !m) return route.fulfill({ body: pdf, contentType: "image/png" });
            const [from, to] = [Number(m[1]), Math.min(Number(m[2]), pdf.length - 1)];
            return route.fulfill({ status: 206, body: pdf.subarray(from, to + 1), contentType: "image/png", headers: { "content-range": `bytes ${from}-${to}/${pdf.length}` } });
          });
          await page.goto(`./?lang=en&url=/e2e/mislabelled.png${query}`);
          await expect(page.locator(".demo-frame .exav-viewer-outline-entry")).toHaveText(["Scope", "Findings", "Actions"]);
          await expect(page.locator(".demo-frame .exav-viewer-status-error")).toHaveCount(0);
          // The first request is for the first 64 KiB, in both cases.
          expect(asked[0]).toBe("bytes=0-65535");
        });
      }

      test("a package without its main part is reported as damaged, and text named .docx as the wrong type", async ({ page }) => {
        await page.goto(`./?lang=en${query}`);
        const broken = storedZip([["[Content_Types].xml", Buffer.from("<Types/>")], ["word/styles.xml", Buffer.from("<styles/>")]]);
        await page.getByTestId("file-input").setInputFiles({ name: "broken.docx", mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", buffer: broken });
        await expect(page.locator(".demo-frame .exav-viewer-status-error")).toHaveText("This file is damaged and cannot be shown.");
        await page.getByTestId("file-input").setInputFiles({ name: "notes.docx", mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", buffer: Buffer.from("just some text, no package\n") });
        await expect(page.locator(".demo-frame .exav-viewer-status-error")).toHaveText("This file is not of the type its name says, so it cannot be shown.");
      });

      for (const [name, main] of [["data.xlsx", "xl/workbook.xml"], ["notes.docx", "word/document.xml"], ["deck.pptx", "ppt/presentation.xml"]]) {
        test(`${name} cut short, with no ZIP directory left, is the viewer's own damaged error, in the host's language`, async ({ page }) => {
          await page.goto(`./?lang=fr${query}`);
          // A download that stopped before the directory. Large enough that the viewer's diagnosis of a file that failed (it reads the end of the file in 64 KiB rounds, 8 at most) cannot tell it is damaged.
          const whole = storedZip([["[Content_Types].xml", Buffer.from("<Types/>")], [main!, Buffer.from("<x/>")], ["media/big.bin", Buffer.alloc(700_000, 1)]]);
          const cut = whole.subarray(0, whole.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02])));
          expect(cut.length).toBeGreaterThan(700_000);
          await page.getByTestId("file-input").setInputFiles({ name: name!, mimeType: "", buffer: cut });
          // Not the engine's, in English, nor the generic "could not be shown".
          await expect(page.locator(".demo-frame .exav-viewer-status-error")).toHaveText("Ce fichier est endommagé et ne peut pas être affiché.");
          await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "error");
        });
      }
    });

    test("sniffBytes 0 tells the files inside an archive by their names, in the frame", async ({ page }) => {
      test.skip(mode === "page", "the demo sets the option on the sandboxed viewer only");
      await page.goto(`./?lang=en&sniffBytes=0${query}`);
      const zip = storedZip([["scan.png", sample("report.pdf")]]);
      await page.getByTestId("file-input").setInputFiles({ name: "mislabelled.zip", mimeType: "application/zip", buffer: zip });
      const frame = page.locator(".demo-frame");
      await frame.getByRole("button", { name: /scan\.png/ }).click();
      await expect(frame.locator(".exav-viewer-status-error")).toHaveCount(1);
      await expect(frame.locator(".exav-viewer-outline-entry")).toHaveCount(0);
    });

    test.describe("text", () => {
      const text = (page: Page) => engine(page).locator(".exav-viewer-text");
      /** The text shown is exactly this: whitespace counts, which `toHaveText` ignores. */
      const exactly = (page: Page, expected: string) => expect.poll(async () => await text(page).textContent()).toBe(expected);
      /** Requests to anywhere but the demo's own origin or an object URL. */
      const outside = (page: Page, requests: string[]) => {
        const origin = `${new URL(page.url()).origin}/`;
        return requests.filter((u) => !u.startsWith(origin) && !u.startsWith("blob:") && !u.startsWith("about:") && !u.startsWith("data:"));
      };

      test("a text file is shown as written, markup in it is only text, and its text selects", async ({ page }) => {
        await open(page, "notes.txt");
        const shown = "Site visit, north facade\n\tRender cracked above the windows.\n\nNext visit: Monday <b>not bold</b> & more";
        await exactly(page, shown);
        await expect(text(page).locator("b")).toHaveCount(0);
        // A drag across a line, then the whole text, as the browser's selection reads them.
        await text(page).locator(".exav-viewer-text-chunk").click({ clickCount: 3, position: { x: 40, y: 29 } });
        const line = (await text(page).evaluate(() => String(getSelection()))).trim();
        expect(line.length).toBeGreaterThan(0);
        expect(shown).toContain(line);
        const all = await text(page).evaluate((el) => {
          const selection = getSelection()!;
          selection.selectAllChildren(el);
          return String(selection);
        });
        expect(all.trim()).toBe(shown);
      });

      test("Markdown shows its headings, emphasis, lists, table and code, and a link with the address it goes to", async ({ page }) => {
        await open(page, "survey.md");
        await expect(text(page).locator("h1")).toHaveText("Site survey");
        await expect(text(page).locator("strong")).toHaveText("north facade");
        await expect(text(page).locator("em")).toHaveText("repointing");
        await expect(text(page).locator(".exav-viewer-text-link")).toHaveText("guide");
        await expect(text(page).locator(".exav-viewer-text-url")).toHaveText(" (https://example.com/guide)");
        await expect(text(page).locator("li")).toHaveText(["render", "gutter jointnorth-east corner", "north-east corner"]);
        await expect(text(page).locator("th")).toHaveText(["Item", "Qty"]);
        await expect(text(page).locator("td")).toHaveText(["Render", "120"]);
        await expect(text(page).locator("pre")).toHaveText("make survey");
        await expect(text(page).locator("a")).toHaveCount(0);
      });

      test("a text file is decoded by the text wasm module in a worker, fetched only when one is opened", async ({ page }) => {
        // Every document (the page, the frame) counts the modules it instantiates itself: a worker's are its own.
        await page.addInitScript(() => {
          const w = window as unknown as { wasmOnThread: number };
          w.wasmOnThread = 0;
          for (const name of ["instantiate", "instantiateStreaming"] as const) {
            const real = WebAssembly[name] as (...a: unknown[]) => Promise<unknown>;
            (WebAssembly as unknown as Record<string, unknown>)[name] = (...a: unknown[]) => (w.wasmOnThread++, real.apply(WebAssembly, a));
          }
        });
        const workers: string[] = [];
        page.on("worker", (worker) => workers.push(worker.url()));
        const requests = recordRequests(page);
        const textModule = () => requests.filter((u) => u.includes("exav_viewer_text_bg") && u.includes(".wasm")).length;
        expect(textModule()).toBe(0);
        await open(page, "notes.txt");
        await expect(text(page)).toContainText("Site visit");
        expect(textModule()).toBeGreaterThan(0);
        // The frame starts its workers from a blob; the page names them.
        if (mode === "page") expect(workers.filter((u) => u.includes("text.worker"))).not.toHaveLength(0);
        else expect(workers).not.toHaveLength(0);
        const onThread = await Promise.all(page.frames().map((f) => f.evaluate(() => (window as unknown as { wasmOnThread?: number }).wasmOnThread ?? 0).catch(() => 0)));
        expect(onThread.reduce((a, b) => a + b, 0)).toBe(0);
        await open(page, "survey.md");
        await expect(text(page).locator("h1")).toHaveText("Site survey");
        expect(outside(page, requests)).toEqual([]);
      });

      test("a Markdown link opens its address as any link the document follows", async ({ page, context }) => {
        await context.route("https://example.com/**", (route) => route.fulfill({ contentType: "text/plain", body: "guide" }));
        await open(page, "survey.md");
        // In the frame the host asks first; in the page it opens as any link would.
        const asked: string[] = [];
        page.on("dialog", (d) => {
          asked.push(d.message());
          void d.accept();
        });
        const popup = context.waitForEvent("page");
        await text(page).locator(".exav-viewer-text-link").click();
        const opened = await popup;
        expect(opened.url()).toBe("https://example.com/guide");
        expect(await opened.evaluate(() => window.opener)).toBeNull();
        expect(asked).toEqual(mode === "sandbox" ? ["The document links to https://example.com/guide. Open it in a new tab?"] : []);
        await opened.close();
        // The document itself did not navigate.
        await expect(text(page).locator("h1")).toHaveText("Site survey");
      });

      test("a hostile Markdown file runs nothing, loads nothing and links nowhere", async ({ page }) => {
        const requests = recordRequests(page);
        await open(page, "hostile.md");
        const body = text(page);
        await expect(body.locator("h1")).toContainText("<img src=x onerror=");
        await expect(body).toContainText("<script>document.title = 'pwned'</script>");
        await expect(body).toContainText("[tracker]");
        await expect(body.locator("a, img, script, iframe, svg, object, embed")).toHaveCount(0);
        // The label stays, the unsafe targets go: the only link is the safe one.
        await expect(body).toContainText("run and data and relative");
        await expect(body.locator(".exav-viewer-text-link")).toHaveText(["site"]);
        await page.waitForTimeout(300);
        expect(await page.title()).not.toContain("pwned");
        expect(requests.filter((u) => u.includes("evil.example"))).toEqual([]);
        expect(outside(page, requests)).toEqual([]);
      });

      test("JSON is indented with its numbers as they were written, and XML is indented as text", async ({ page }) => {
        await open(page, "data.json");
        await expect(text(page)).toContainText('"id": 12345678901234567890,');
        await expect(text(page)).toContainText('"price": 1.10,');
        await expect(text(page).locator(".exav-viewer-text-key")).toHaveCount(8);
        expect((await text(page).textContent())!.split("\n").slice(0, 3)).toEqual(["{", '  "id": 12345678901234567890,', '  "price": 1.10,']);
        await open(page, "feed.xml");
        await exactly(
          page,
          ['<?xml version="1.0"?>', "<feed>", '  <entry id="1">', "    <title>Render</title>", "    <summary>Cracked &amp; loose</summary>", "  </entry>", '  <entry id="2"/>', "</feed>"].join("\n"),
        );
      });

      test("a UTF-16 file is read by its mark", async ({ page }) => {
        await open(page, "utf16.txt");
        await exactly(page, "Zażółć gęślą jaźń\nsecond line");
      });

      test("a file that is not text is refused as such", async ({ page }) => {
        // Bytes no detection names; a picture named .txt is a picture, whatever its name says.
        await page.goto(`./?lang=en${query}`);
        const binary = Buffer.from(Array.from({ length: 600 }, (_, i) => (i % 2 === 0 ? 1 + (i % 50) : 0)));
        await page.getByTestId("file-input").setInputFiles({ name: "data.txt", mimeType: "text/plain", buffer: binary });
        await expect(page.locator(".demo-frame .exav-viewer-status-error")).toHaveText("This file is not text, so it cannot be shown here.");
        await expect(text(page)).toHaveCount(0);
      });

      test("a file past the size limit shows its beginning and says so", async ({ page }) => {
        await open(page, "huge.log");
        await expect(page.locator(".demo-frame .exav-viewer-warnings")).toHaveText("The file is too large to show whole: only its beginning is shown.");
        await expect(text(page).locator(".exav-viewer-text-chunk").first()).toContainText("line 1: inspection entry");
        // 2 MiB of 51-byte lines, 200 lines to a block: about 205 blocks, never the 600 of the whole file.
        await expect.poll(async () => await text(page).locator(".exav-viewer-text-chunk").count(), { timeout: 30_000 }).toBeGreaterThan(150);
        expect(await text(page).locator(".exav-viewer-text-chunk").count()).toBeLessThanOrEqual(250);
        await expect(text(page)).not.toContainText("line 120000:");
      });

      test("HTML is shown as its source and nothing in it runs or loads", async ({ page }) => {
        const requests = recordRequests(page);
        await open(page, "page.html");
        await expect(page.locator(".demo-frame .exav-viewer-warnings")).toHaveText("HTML is shown as source text, not as a page.");
        await expect(text(page)).toContainText('<script src="https://evil.example/x.js"></script>');
        await expect(text(page).locator("script, img, p, body")).toHaveCount(0);
        await page.waitForTimeout(300);
        expect(await page.title()).not.toContain("pwned");
        expect(requests.filter((u) => u.includes("evil.example"))).toEqual([]);
      });

      test("a diff colours its added and removed lines", async ({ page }) => {
        await open(page, "fix.patch");
        await expect(text(page).locator(".exav-viewer-text-add")).toHaveText("+repointed");
        await expect(text(page).locator(".exav-viewer-text-del")).toHaveText("-cracked");
        await expect(text(page).locator(".exav-viewer-text-hunk")).toHaveText("@@ -1,2 +1,2 @@");
      });

      test("text members of an archive open with the text viewer, and a binary one is refused", async ({ page }) => {
        await page.goto(`./?lang=en${query}`);
        const zip = storedZip([
          ["docs/notes.txt", sample("notes.txt")],
          ["data.json", sample("data.json")],
          // No signature the detector knows: only its name says what it is.
          ["fake.log", Uint8Array.from({ length: 400 }, (_, i) => (i * 37) % 256)],
        ]);
        await page.getByTestId("file-input").setInputFiles({ name: "texts.zip", mimeType: "application/zip", buffer: zip });
        const frame = page.locator(".demo-frame");
        await frame.getByRole("button", { name: /notes\.txt/ }).click();
        await expect(text(page)).toContainText("Render cracked above the windows.");
        await frame.getByRole("button", { name: "Back to the archive" }).click();
        await frame.getByRole("button", { name: /data\.json/ }).click();
        await expect(text(page)).toContainText('"price": 1.10,');
        await frame.getByRole("button", { name: "Back to the archive" }).click();
        await frame.getByRole("button", { name: /fake\.log/ }).click();
        await expect(frame.locator(".exav-viewer-status-error")).toHaveText("This file is not text, so it cannot be shown here.");
      });

      test("the French locale words the notices", async ({ page }) => {
        await open(page, "huge.log", "fr");
        await expect(page.locator(".demo-frame .exav-viewer-warnings")).toHaveText("Le fichier est trop grand pour être affiché en entier : seul son début est affiché.");
      });
    });

    test.describe("the page", () => {
      test("a file the user opens is viewed without being sent anywhere", async ({ page }) => {
        await skipWithoutWebGL(page, "mine.dxf");
        const requests = recordRequests(page);
        await page.goto(`./?lang=en${query}`);
        await page.getByTestId("file-input").setInputFiles({ name: "mine.dxf", mimeType: "", buffer: sample("plan.dxf") });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        await expect(page.getByRole("heading", { name: "Your files" })).toBeVisible();
        await expect(page.locator(".exav-viewer-layer")).toHaveCount(6);
        // Every request went to the demo's own origin, or to an object URL
        // the page or the frame made, and none carried the file.
        const origin = `${new URL(page.url()).origin}/`;
        expect(requests.filter((u) => !u.startsWith(origin) && !u.startsWith(`blob:${origin}`) && !u.startsWith("blob:null/"))).toEqual([]);
        expect(requests.filter((u) => u.includes("mine.dxf"))).toEqual([]);
      });

      test("each engine is fetched when its first file opens, not before", async ({ page }) => {
        await skipWithoutWebGL(page, "plan.dwg");
        // Script bodies, searched for a string only each engine's code holds:
        // chunk names are the bundler's to choose.
        const scripts: Promise<string>[] = [];
        page.on("response", (r) => {
          if (/javascript/.test(r.headers()["content-type"] ?? "")) scripts.push(r.text().catch(() => ""));
        });
        const loaded = async (marker: string) => (await Promise.all(scripts)).some((s) => s.includes(marker));
        const requests = recordRequests(page);
        await open(page, "report.pdf");
        for (const marker of ["exav-viewer-cad-canvas", "exav-viewer-model-canvas", "the archive worker stopped", "exav-viewer-slides-stage"]) expect(await loaded(marker), marker).toBe(false);
        // Every file's first bytes go through the detection, whatever its format.
        // The PDF's own: exav's module.
        expect(requests.filter((u) => /\.wasm$/.test(u) && !u.includes("exav_viewer_sniff") && !u.includes("exav_viewer_pdf"))).toEqual([]);
        await pick(page, "plan.dwg");
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        expect(await loaded("exav-viewer-cad-canvas")).toBe(true);
        expect(requests.some((u) => /exav_viewer_dwg_bg.*\.wasm/.test(u))).toBe(true);
        for (const marker of ["exav-viewer-model-canvas", "the archive worker stopped", "exav-viewer-slides-stage"]) expect(await loaded(marker), marker).toBe(false);
      });

      test("the CSV converter's module is fetched for a CSV, not for a PDF", async ({ page }) => {
        const requests = recordRequests(page);
        const table = () => requests.filter((u) => u.includes("exav_viewer_table_bg") && u.includes(".wasm")).length;
        await open(page, "report.pdf");
        expect(table()).toBe(0);
        await pick(page, "quote.csv");
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        await expect.poll(table).toBeGreaterThan(0);
      });

      test("the French locale translates the viewer's own strings", async ({ page }) => {
        await open(page, "plan.dwg", "fr");
        await expect(page.locator(".exav-viewer-rail-label", { hasText: "Calques" })).toBeVisible();
      });
    });
  });
}

test("the sidebar lists each sample of samples.json and each example of examples.json once, and each is served and credited", async ({ page, request }) => {
  const pub = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "demo", "public");
  const dir = path.join(pub, "showcase");
  const json = path.join(dir, "samples.json");
  expect(fs.existsSync(json), "no samples: run npm run demo:showcase").toBe(true);
  const samples = (JSON.parse(fs.readFileSync(json, "utf8")) as { samples: { file: string }[] }).samples.map((s) => s.file).sort();
  // Every file copied in is in the list, and nothing else is.
  expect(fs.readdirSync(dir).filter((f) => !f.startsWith(".") && f !== "samples.json").sort()).toEqual(samples);
  // The examples (npm run demo:examples), if they were copied in; one named like a sample replaces it.
  const exampleDir = path.join(pub, "examples");
  const exampleJson = path.join(exampleDir, "examples.json");
  const examples = fs.existsSync(exampleJson) ? (JSON.parse(fs.readFileSync(exampleJson, "utf8")) as { examples: { file: string }[] }).examples.map((e) => e.file) : [];
  expect(new Set(examples).size).toBe(examples.length);
  const shown = [...samples.filter((s) => !examples.includes(s)), ...examples].sort();
  await page.goto("./?lang=en");
  await expect(page.locator(".demo-side .demo-file")).toHaveCount(shown.length);
  const listed = (await page.locator(".demo-side .demo-file").allTextContents()).sort();
  expect(listed).toEqual(shown);
  const credits = await (await request.get("licenses/README.txt")).text();
  for (const [folder, root, names] of [["showcase", dir, samples], ["examples", exampleDir, examples]] as const) {
    for (const name of names) {
      const served = await request.get(`${folder}/${name}`);
      expect(served.ok(), name).toBe(true);
      // The preview server compresses some answers (Content-Encoding: gzip), and the request decodes them.
      if (served.headers()["content-encoding"] !== "gzip") expect((await served.body()).length, name).toBe(fs.statSync(path.join(root, name)).size);
      expect(credits, name).toContain(`\n${name}\n`);
    }
  }
});

test("the demo ships every notice its frame ships", async ({ request }) => {
  // The frame app bundles a subset of the demo's engines, so each licence
  // text it carries (scripts/build-frame.mjs) applies to the demo too.
  const frame = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "frame", "app", "licenses");
  const files = (fs.readdirSync(frame, { recursive: true }) as string[]).filter((f) => f !== "README.txt" && fs.statSync(path.join(frame, f)).isFile());
  expect(files.length).toBeGreaterThan(0);
  const missing: string[] = [];
  for (const f of files) {
    const served = await request.get(`licenses/${f.split(path.sep).join("/")}`);
    if (!(await served.body()).equals(fs.readFileSync(path.join(frame, f)))) missing.push(f);
  }
  expect(missing).toEqual([]);
});
