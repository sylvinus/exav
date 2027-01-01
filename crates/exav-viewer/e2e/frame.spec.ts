// The sandboxed frame's guarantees, asserted from inside it: what a hostile
// file's code would find if it ran there. Run in every browser Playwright has
// here (playwright.config.ts), with the frame served with its headers and
// again with its meta policy alone, as a static host without headers
// (GitHub Pages) serves it.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { expect, test, type Frame, type Page } from "@playwright/test";

import { LINK_QUIET_MS } from "../ts/frame/index.js";
import { failOnViolations, violations } from "./csp.js";
import { decodePng, difference, type Pixels } from "./pixels.js";
import { openSample, pick, sample } from "./samples.js";
import { storedZip } from "./zip.js";

const here = path.dirname(fileURLToPath(import.meta.url));

/** Another origin than the demo's: the same server under its other loopback name. */
function elsewhere(page: Page): string {
  const url = new URL(page.url());
  url.hostname = url.hostname === "127.0.0.1" ? "localhost" : "127.0.0.1";
  return url.origin;
}

failOnViolations();

async function open(page: Page, name: string): Promise<Frame> {
  await openSample(page, name);
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  return inside(page);
}

/** The document of the frame the demo shows. */
async function inside(page: Page): Promise<Frame> {
  const frame = await (await page.locator(".demo-frame iframe.exav-viewer-sandbox").elementHandle())!.contentFrame();
  if (!frame) throw new Error("no frame");
  return frame;
}

/**
 * Runs `f(arg)` in the frame, in a task of the frame's own (code evaluated by
 * the test driver is exempt from the policy's eval rules), and returns what
 * it threw, by name, or "ran".
 */
const attempt = (frame: Frame, f: (arg: string) => unknown, arg = "") =>
  frame.evaluate(
    `new Promise((done) => setTimeout(async () => { try { await (${f.toString()})(${JSON.stringify(arg)}); done("ran"); } catch (e) { done((e && e.name) || String(e)); } }, 0))`,
  ) as Promise<string>;

for (const served of ["headers", "meta"] as const) {
  test.describe(served === "headers" ? "served with its headers" : "served with its meta policy alone", () => {
    if (served === "meta") {
      test.beforeEach(async ({ page }) => {
        await page.route(/\/frame\//, async (route) => {
          try {
            const response = await route.fetch();
            const headers = response.headers();
            for (const h of ["content-security-policy", "permissions-policy", "referrer-policy"]) delete headers[h];
            await route.fulfill({ response, headers });
          } catch {
            // The frame went away while its file was in flight (a navigation
            // of the page): nothing is waiting for it.
          }
        });
      });
    }

    test("the frame is an iframe sandboxed to scripts, in an opaque origin", async ({ page }) => {
      const frame = await open(page, "report.pdf");
      const iframe = page.locator(".demo-frame iframe.exav-viewer-sandbox");
      await expect(iframe).toHaveAttribute("sandbox", "allow-scripts");
      await expect(iframe).toHaveAttribute("allow", "autoplay");
      await expect(iframe).toHaveAttribute("referrerpolicy", "no-referrer");
      expect(await frame.evaluate(() => [self.origin, document.referrer])).toEqual(["null", ""]);
    });

    test("it holds nothing of the page: no cookie, no storage, no access to its parent", async ({ page }) => {
      await page.goto("./?lang=en");
      await page.evaluate(() => {
        document.cookie = "session=secret; path=/";
        localStorage.setItem("token", "secret");
      });
      const frame = await open(page, "report.pdf");
      expect(await attempt(frame, () => document.cookie)).toBe("SecurityError");
      expect(await attempt(frame, () => localStorage.getItem("token"))).toBe("SecurityError");
      expect(await attempt(frame, () => sessionStorage.length)).toBe("SecurityError");
      expect(await attempt(frame, () => parent.document.title)).toBe("SecurityError");
      expect(await attempt(frame, () => parent.location.href)).toBe("SecurityError");
      expect(
        await attempt(
          frame,
          () =>
            new Promise((resolve, reject) => {
              const r = indexedDB.open("x");
              r.onsuccess = resolve;
              r.onerror = () => reject(r.error);
            }),
        ),
      ).not.toBe("ran");
    });

    test("it runs no code made of strings", async ({ page }) => {
      const frame = await open(page, "report.pdf");
      expect(await attempt(frame, () => eval("1"))).toBe("EvalError");
      expect(await attempt(frame, () => new Function("return 1")())).toBe("EvalError");
      expect(
        await attempt(frame, () => {
          const url: string = "data:text/javascript,export default 1";
          return import(url);
        }),
      ).not.toBe("ran");
      // Refused, by throwing (Trusted Types) or quietly (the policy alone).
      await attempt(frame, () => setTimeout("window.ranFromString = true", 0));
      await page.waitForTimeout(300);
      expect(await frame.evaluate(() => (window as unknown as { ranFromString?: boolean }).ranFromString ?? false)).toBe(false);
      // Refused, and reported: these violations are the test's own.
      const ours = violations(page).splice(0);
      expect(ours.filter((v) => !/script-src|eval|trusted-types-sink/.test(v))).toEqual([]);
    });

    test("Trusted Types let no markup or script URL into the frame's sinks", async ({ page }) => {
      const frame = await open(page, "report.pdf");
      expect(await attempt(frame, () => (document.body.innerHTML = '<img src="x" onerror="window.pwned = true">'))).toBe("TypeError");
      expect(await attempt(frame, () => document.body.insertAdjacentHTML("beforeend", "<b>x</b>"))).toBe("TypeError");
      expect(await attempt(frame, () => (document.createElement("script").src = "/x.js"))).toBe("TypeError");
      expect(await attempt(frame, () => new DOMParser().parseFromString("<b>x</b>", "text/html"))).toBe("TypeError");
      // A worker only from the frame's own scripts, through its policy.
      expect(await attempt(frame, () => new Worker("/e2e/big.pdf"))).toBe("TypeError");
      expect(await attempt(frame, () => new (Object.getPrototypeOf(Worker) as typeof Worker)("/frame/cad.worker.js"))).toBe("TypeError");
      // Not even to clear an element.
      expect(await attempt(frame, () => (document.createElement("div").innerHTML = ""))).toBe("TypeError");
      expect(await frame.evaluate(() => (window as unknown as { pwned?: boolean }).pwned ?? false)).toBe(false);
      const ours = violations(page).splice(0);
      expect(ours.filter((v) => !/trusted-types/.test(v))).toEqual([]);
    });

    test("nothing is fetched from another origin", async ({ page }) => {
      const frame = await open(page, "report.pdf");
      // Requests answered: one the policy blocks is reported as failed (and
      // Chromium reports it started). The URLs are the frame's own files,
      // served with CORS, under another host name: only the policy stands
      // between them and the frame.
      const other = elsewhere(page);
      const sent: string[] = [];
      page.on("requestfinished", (r) => r.url().startsWith(other) && sent.push(r.url()));
      const file = `${other}/frame/licenses/README.txt`;
      expect(await attempt(frame, (u) => fetch(u), file)).toBe("TypeError");
      expect(await attempt(frame, (u) => new Promise((resolve, reject) => Object.assign(new Image(), { onload: resolve, onerror: reject, src: u })), file)).not.toBe("ran");
      expect(await attempt(frame, (u) => new FontFace("x", `url(${u})`).load(), `${other}/frame/fonts/Arimo-wght.woff2`)).not.toBe("ran");
      expect(await attempt(frame, (u) => new Promise((resolve, reject) => Object.assign(new WebSocket(u), { onopen: resolve, onerror: reject })), other.replace("http", "ws"))).not.toBe("ran");
      // A beacon is queued and refused later, without a word to the caller.
      await attempt(frame, (u) => navigator.sendBeacon(u, "x"), file);
      await page.waitForTimeout(500);
      expect(sent).toEqual([]);
      const ours = violations(page).splice(0);
      expect(ours.filter((v) => !v.includes(new URL(other).host))).toEqual([]);
      expect(ours.length).toBeGreaterThan(0);
    });

    test("no popup, no navigation of the page, no download, no form", async ({ page, context }) => {
      const frame = await open(page, "report.pdf");
      const opened: string[] = [];
      context.on("page", (p) => opened.push(p.url()));
      const downloads: string[] = [];
      page.on("download", (d) => downloads.push(d.url()));
      const other = `${elsewhere(page)}/`;
      const before = page.url();
      expect(await attempt(frame, (u) => (top!.location.href = u), other)).toBe("SecurityError");
      // In a task of the frame's: WebKit navigates the frame to the
      // download's blob, and the frame is gone before an evaluation returns.
      await frame.evaluate((u) => {
        setTimeout(() => {
          const a = Object.assign(document.createElement("a"), { href: u, target: "_blank" });
          document.body.append(a);
          a.click();
          const form = Object.assign(document.createElement("form"), { action: u, method: "post", target: "_blank" });
          document.body.append(form);
          form.submit();
          const d = Object.assign(document.createElement("a"), { href: URL.createObjectURL(new Blob(["x"])), download: "x.txt" });
          document.body.append(d);
          d.click();
        }, 0);
      }, other);
      await page.waitForTimeout(1000);
      expect(opened).toEqual([]);
      expect(downloads).toEqual([]);
      expect(page.url()).toBe(before);
      // Refused by the policies too: the form by the frame's, and the
      // download, which Firefox and WebKit turn into a navigation of the
      // frame to its blob, by the page's (a frame that did navigate is
      // dropped by the host, as the next test shows).
      expect(violations(page).splice(0).filter((v) => !/form-action|frame-src blob/.test(v))).toEqual([]);
    });
  });
}

test.describe("the host", () => {
  test("runs no detection of its own: the frame tells a PDF named .png, from the frame's files alone", async ({ page }) => {
    const fetched: string[] = [];
    page.on("request", (r) => fetched.push(new URL(r.url()).pathname));
    await page.goto("./?lang=en");
    await page.getByTestId("file-input").setInputFiles({ name: "report.png", mimeType: "image/png", buffer: sample("report.pdf") });
    await expect(page.locator(".demo-frame .exav-viewer-outline-entry")).toHaveText(["Scope", "Findings", "Actions"]);
    const detection = fetched.filter((p) => /sniff/.test(p));
    expect(detection.length).toBeGreaterThan(0);
    expect(detection.filter((p) => !p.includes("/frame/"))).toEqual([]);
  });

  test("a link followed in a document is the host's to open, after asking", async ({ page, context }) => {
    const frame = await open(page, "report.pdf");
    const asked: string[] = [];
    let answer = false;
    page.on("dialog", (d) => {
      asked.push(d.message());
      void (answer ? d.accept() : d.dismiss());
    });
    // An engine opens a link: the frame asks the host.
    await frame.evaluate(() => window.open("https://example.com/a"));
    await expect.poll(() => asked).toEqual(["The document links to https://example.com/a. Open it in a new tab?"]);
    // Declined: nothing opened. Accepted: opened, without access back. The
    // host drops the frame's links for a while after each answer.
    answer = true;
    await page.waitForTimeout(LINK_QUIET_MS + 100);
    const popup = context.waitForEvent("page");
    await frame.evaluate(() => window.open("https://example.com/b"));
    const opened = await popup;
    expect(opened.url()).toBe("https://example.com/b");
    expect(await opened.evaluate(() => window.opener)).toBeNull();
    await opened.close();
    // Not http(s), relative, or sent around the port: never asked (once the host answers links again).
    await page.waitForTimeout(LINK_QUIET_MS + 100);
    await frame.evaluate(() => {
      window.open("javascript:alert(1)");
      window.open("/e2e/big.pdf");
      parent.postMessage({ type: "link", url: "https://example.com/c" }, "*");
    });
    await page.waitForTimeout(500);
    expect(asked).toHaveLength(2);
  });

  test("a frame that navigates itself away is dropped", async ({ page }) => {
    const frame = await open(page, "report.pdf");
    await frame.evaluate(() => (location.href = "/frame/licenses/README.txt"));
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "error");
  });

  // What keeps a frame from sending anything elsewhere by navigating itself
  // is the host page's own policy: the demo's has no `frame-src`, so
  // `default-src 'self'` applies to its frames.
  test("a frame that navigates to another origin is refused by the host page's policy, before a request is made", async ({ page }) => {
    const frame = await open(page, "report.pdf");
    const other = elsewhere(page);
    const requests: string[] = [];
    await page.route(`${other}/**`, (route) => {
      requests.push(route.request().url());
      return route.abort();
    });
    await frame.evaluate((to) => (location.href = `${to}/frame/licenses/README.txt`), other);
    await expect.poll(() => violations(page).some((v) => /frame-src|child-src/.test(v) && v.includes(other))).toBe(true);
    await page.waitForTimeout(500);
    expect(requests).toEqual([]);
    violations(page).splice(0);
  });

  // A page whose policy does not name the frame's origin: the browser refuses
  // the frame, and the host says so at once, with what to add.
  // The demo's policy sets every fetch directive but these three, so
  // `default-src 'none'` is what refuses the frame in the third case.
  for (const [directive, policy] of [
    ["frame-src", "default-src 'self'; frame-src 'none';"],
    ["child-src", "default-src 'self'; child-src 'none';"],
    ["default-src", "default-src 'none';"],
  ] as const) {
    test(`a page whose ${directive} refuses the frame fails the session at once, naming the origin to add`, async ({ page }) => {
      await page.route(/\/(\?.*)?$/, async (route) => {
        const response = await route.fetch();
        const html = (await response.text()).replace("default-src 'self';", policy);
        await route.fulfill({ response, body: html });
      });
      const warned = page.waitForEvent("console", (m) => m.type() === "warning" && m.text().includes("the sandboxed frame failed"));
      await openSample(page, "report.pdf");
      // Well before the 20 seconds the frame has to start.
      await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "error", { timeout: 5000 });
      const cause = await (await warned).args()[1]!.evaluate((e) => (e as Error).message);
      expect(cause).toBe(`the page's Content-Security-Policy blocks the frame: add ${new URL(page.url()).origin} to its frame-src (to its child-src or default-src when it has no frame-src)`);
      violations(page).splice(0);
    });
  }

  test("a frame that answers the host's pings stays", async ({ page }) => {
    await page.goto("./?lang=en&frameTimeoutMs=600");
    await pick(page, "report.pdf");
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    // A ping goes every 200 ms: one left unanswered for 600 ms would end the session.
    await page.waitForTimeout(1500);
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  });

  // A frame that hangs cannot be played here: the demo's frame shares the
  // page's process, and a loop in it would stop the page's timers as well.
  test("a frame that stops answering is dropped once a ping stays unanswered for frameTimeoutMs", async ({ page }) => {
    await page.addInitScript(() => {
      if (window === window.top) return;
      const post = MessagePort.prototype.postMessage as (this: MessagePort, ...a: unknown[]) => void;
      (MessagePort.prototype as unknown as { postMessage: unknown }).postMessage = function (this: MessagePort, ...args: unknown[]) {
        const m = args[0] as { type?: string } | null;
        if (m?.type === "pong" && (window as unknown as { muted?: boolean }).muted) return;
        post.apply(this, args);
      };
    });
    await page.goto("./?lang=en&frameTimeoutMs=600");
    await pick(page, "report.pdf");
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    const frame = await inside(page);
    await frame.evaluate(() => ((window as unknown as { muted: boolean }).muted = true));
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "error", { timeout: 5000 });
    await expect(page.locator(".demo-frame iframe")).toHaveCount(0);
  });

  test("one frame per file: the next file gets a new one, the last is gone", async ({ page }) => {
    await open(page, "report.pdf");
    const first = await inside(page);
    await pick(page, "landscape.tif");
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    await expect(page.locator("iframe.exav-viewer-sandbox")).toHaveCount(1);
    expect(first.isDetached()).toBe(true);
  });
});

test("an archive's member list past maxListItems is shown partial", async ({ page }) => {
  const files: [string, Uint8Array][] = [
    ["a.txt", Buffer.from("a")],
    ["b.txt", Buffer.from("b")],
  ];
  await page.goto("./?lang=en&maxListItems=1");
  await page.getByTestId("file-input").setInputFiles({ name: "two.zip", mimeType: "application/zip", buffer: storedZip(files) });
  await expect(page.locator(".demo-frame .exav-viewer-archive-head")).toHaveText("1 of 2 files listed");
  await expect(page.locator(".demo-frame .exav-viewer-member")).toHaveCount(1);
});

test.describe("formats", () => {
  // WebGL is not there in every headless browser (Firefox on arm64 Linux).
  const webgl = (page: Page) => page.evaluate(() => !!document.createElement("canvas").getContext("webgl2"));
  const SAMPLES = [
    ["report.pdf", false],
    ["landscape.tif", false],
    ["notes.docx", false],
    ["visit.pptx", false],
    ["quote.xlsx", false],
    ["quote.csv", false],
    ["chime.wav", false],
    ["delivery.zip", false],
    ["plan.dwg", true],
    ["plan.dxf", true],
    ["house.ifc", true],
    ["house.stl", true],
  ] as const;
  for (const [name, gl] of SAMPLES) {
    test(`${name} opens in the frame`, async ({ page }) => {
      await page.goto("./?lang=en");
      test.skip(gl && !(await webgl(page)), "no WebGL2 in this browser");
      await open(page, name);
    });
  }

  test("a PDF's JPEG 2000, JBIG2 and fax images draw in the frame as in the page", async ({ page }) => {
    const fixtures = path.join(here, "fixtures", "pdf-images");
    // The first page's bitmap, read off its canvas: what was drawn, before
    // any compositing (and without a screenshot, which in WebKit adds a
    // style to each frame that the frame's policy refuses).
    const draw = async (pdf: string, query: string, inFrame: boolean): Promise<Pixels> => {
      await page.goto(`./?lang=en${query}`);
      await page.getByTestId("file-input").setInputFiles({ name: pdf, mimeType: "application/pdf", buffer: fs.readFileSync(path.join(fixtures, pdf)) });
      await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
      const canvas = (inFrame ? page.frameLocator(".demo-frame iframe.exav-viewer-sandbox") : page.locator(".demo-frame")).locator(".exav-viewer-pdf-bitmap").first();
      const read = async () => decodePng(Buffer.from((await canvas.evaluate((c: HTMLCanvasElement) => c.toDataURL("image/png"))).split(",")[1]!, "base64"));
      // Sized once the engine has drawn into it: 300 x 150 is a new canvas's.
      await expect.poll(() => canvas.evaluate((c: HTMLCanvasElement) => `${c.width}x${c.height}`)).not.toBe("300x150");
      let last = await read();
      for (let i = 0; i < 20; i++) {
        await page.waitForTimeout(150);
        const next = await read();
        if (next.width > 1 && next.width === last.width && next.height === last.height && difference(last, next) === 0) return next;
        last = next;
      }
      return last;
    };
    for (const pdf of ["jpx-grey.pdf", "jbig2-generic.pdf", "ccitt-g4.pdf"]) {
      const framed = await draw(pdf, "", true);
      const inPage = await draw(pdf, "&mode=page", false);
      expect([framed.width, framed.height], pdf).toEqual([inPage.width, inPage.height]);
      expect(difference(framed, inPage), pdf).toBe(0);
    }
  });
});
