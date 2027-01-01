import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { allPlugins } from "./all.js";
import { BUILTIN_ORDER } from "./core/formats.js";

const file = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "formats", "registry.json");
const registry: { formats: { viewer: string | null }[] } = JSON.parse(fs.readFileSync(file, "utf8"));

describe("allPlugins", () => {
  it("has every built-in format, in the order of BUILTIN_ORDER", () => {
    expect(allPlugins().map((p) => p.id)).toEqual(BUILTIN_ORDER);
  });

  it("opens every format the registry gives the viewer", () => {
    const ids = new Set<string>(allPlugins().map((p) => p.id));
    const missing = registry.formats.map((f) => f.viewer).filter((v) => v !== null && !ids.has(v));
    expect([...new Set(missing)]).toEqual([]);
  });

  it("hands `conversion` to the converted formats", () => {
    const conversion = { externalConverter: "https://converter.test/index.js" };
    const plugins = allPlugins({ conversion });
    for (const id of ["doc", "publisher"]) expect(plugins.find((p) => p.id === id)!.options, id).toBe(conversion);
  });
});
