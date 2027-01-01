// The package as npm ships it, in hosts built by webpack and by Vite: each
// must build with no warning and show a PDF.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { expect, test } from "@playwright/test";
import { build, createLogger } from "vite";
import webpack from "webpack";

import { decodePng, find } from "./pixels.js";
import { SAMPLES } from "./samples.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const TYPES: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".wasm": "application/wasm", ".css": "text/css", ".pdf": "application/pdf" };

const MAIN = `import { createViewer } from "@exav/viewer";
import { pdf } from "@exav/viewer/pdf";
const viewer = createViewer({ plugins: [pdf()] });
const session = viewer.mount(document.getElementById("host"), { id: "report.pdf", name: "report.pdf", source: { url: "./report.pdf" } });
session.status.subscribe((s) => (document.body.dataset.phase = s.phase));
`;

const page_ = (script: string) => `<!doctype html><meta charset="utf-8"><div id="host" style="width:900px;height:700px;position:relative"></div>${script}`;

let packed: { dir: string; file: string };
const dirs: string[] = [];
const servers: http.Server[] = [];

test.beforeAll(() => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exav-viewer-bundlers-"));
  const file = execFileSync("npm", ["pack", "--ignore-scripts", "--silent", "--pack-destination", dir], { cwd: root, encoding: "utf8" }).trim().split("\n").pop()!;
  packed = { dir, file: path.join(dir, file) };
  dirs.push(dir);
});

test.afterAll(async () => {
  await Promise.all(servers.map((s) => new Promise((resolve) => s.close(resolve))));
  for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true });
});

/** A project with the package. */
function project(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exav-viewer-host-"));
  dirs.push(dir);
  const dependencies = { "@exav/viewer": `file:${packed.file}` };
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "host", private: true, type: "module", dependencies }));
  // All local: nothing is fetched.
  execFileSync("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", "--offline"], { cwd: dir, stdio: "ignore" });
  fs.writeFileSync(path.join(dir, "main.js"), MAIN);
  return dir;
}

/** Builds into `dist/`; what the build warned of. */
const BUNDLERS = {
  async webpack(dir: string): Promise<string[]> {
    const out = path.join(dir, "dist");
    const stats = await new Promise<webpack.Stats>((resolve, reject) =>
      webpack({ mode: "production", context: dir, entry: "./main.js", output: { path: out }, performance: { hints: false } }, (error, result) => (error || !result ? reject(error) : resolve(result))),
    );
    expect(stats.hasErrors(), stats.toString("errors-only")).toBe(false);
    fs.writeFileSync(path.join(out, "index.html"), page_(`<script src="main.js"></script>`));
    // What the Vite plugin does on its own.
    execFileSync(process.execPath, [path.join(dir, "node_modules", "@exav", "viewer", "dist", "vite", "cli.js"), path.join(out, "exav-viewer"), "--root", dir], { stdio: "ignore" });
    return stats.toJson({ all: false, warnings: true }).warnings!.map((w) => w.message);
  },
  async vite(dir: string): Promise<string[]> {
    fs.writeFileSync(path.join(dir, "index.html"), page_(`<script type="module" src="/main.js"></script>`));
    const warnings: string[] = [];
    const logger = createLogger("warn");
    logger.warn = logger.warnOnce = (message) => void warnings.push(message);
    const { exavViewer } = await import(pathToFileURL(path.join(dir, "node_modules", "@exav", "viewer", "dist", "vite", "index.js")).href);
    await build({ root: dir, configFile: false, customLogger: logger, plugins: [exavViewer()], build: { outDir: "dist", target: "es2022", chunkSizeWarningLimit: 10_000 } });
    return warnings;
  },
};

async function serve(out: string): Promise<string> {
  fs.copyFileSync(path.join(SAMPLES, "report.pdf"), path.join(out, "report.pdf"));
  const server = http.createServer((req, res) => {
    const file = path.join(out, decodeURIComponent((req.url ?? "/").split("?")[0]!).replace(/^\/$/, "/index.html"));
    if (!file.startsWith(out + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.statusCode = 404;
      res.end();
      return;
    }
    res.setHeader("Content-Type", TYPES[path.extname(file)] ?? "application/octet-stream");
    res.end(fs.readFileSync(file));
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
}

for (const bundler of ["webpack", "vite"] as const) {
  test(`${bundler}: builds with no warning and shows a PDF`, async ({ page }) => {
    test.setTimeout(180_000);
    const dir = project();
    expect(await BUNDLERS[bundler](dir)).toEqual([]);
    await page.goto(await serve(path.join(dir, "dist")));
    await expect(page.locator("body")).toHaveAttribute("data-phase", "ready");
    // Ink on the page: not an empty sheet.
    await expect.poll(async () => find(decodePng(await page.locator("#host canvas").first().screenshot()), (r, g, b) => r < 90 && g < 90 && b < 90).count).toBeGreaterThan(50);
  });
}
