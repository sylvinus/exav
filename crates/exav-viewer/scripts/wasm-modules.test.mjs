// scripts/wasm-modules.mjs is the one list of the modules. The places that
// cannot read it (Cargo.toml, the frame's engines, the workers' imports,
// build-wasm.sh) must agree with it.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { ENGINES } from "../ts/frame/engines.ts";
import { baseName, MODULES, SHIPPED, wasmFiles } from "./wasm-modules.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const read = (...p) => fs.readFileSync(path.join(root, ...p), "utf8");

/** The `.ts` and `.tsx` files of ts/ that are not tests. */
function sources(dir = path.join(root, "ts")) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const file = path.join(dir, e.name);
    if (e.isDirectory()) return sources(file);
    return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [file] : [];
  });
}

describe("the wasm modules", () => {
  it("are the features Cargo.toml builds", () => {
    const section = read("Cargo.toml").split(/^\[features\]$/m)[1].split(/^\[/m)[0];
    const features = [...section.matchAll(/^([a-z][a-z0-9-]*)\s*=/gm)].map((m) => m[1]).filter((f) => f !== "default");
    expect(features.sort()).toEqual(MODULES.map((m) => m.feature).sort());
  });

  it("are each opened by a worker of ts/, and by no other", () => {
    const imported = new Set();
    for (const file of sources()) for (const m of fs.readFileSync(file, "utf8").matchAll(/wasm\/(exav_viewer_[a-z0-9_]+)\.js"/g)) imported.add(m[1]);
    expect([...imported].sort()).toEqual(SHIPPED.map(baseName).sort());
  });

  it("are each in one engine of the frame", () => {
    for (const m of SHIPPED) {
      const file = `${baseName(m)}_bg.wasm`;
      expect(Object.entries(ENGINES).filter(([, e]) => (e.files ?? []).includes(file)).map(([id]) => id), file).toHaveLength(1);
    }
  });

  it("are embedded in a script when they are pdf.js's decoders, and only then", () => {
    for (const m of MODULES) expect(Boolean(m.fallback), m.feature).toBe(m.feature.startsWith("pdf-"));
    expect(read("scripts", "build-wasm.sh")).toContain("pdf-*)");
  });

  it("name each file of wasm/ once", () => {
    const files = wasmFiles();
    expect(new Set(files).size).toBe(files.length);
    // What is built here is what is listed.
    const dir = path.join(root, "wasm");
    if (!fs.existsSync(dir)) return;
    const built = fs.readdirSync(dir).filter((f) => /^exav_viewer_.*\.(js|wasm)$|_nowasm_fallback\.js$/.test(f) && !/\.d\.ts$/.test(f));
    expect(built.sort()).toEqual(files.sort());
  });
});
