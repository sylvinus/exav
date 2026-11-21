import { describe, expect, it } from "vitest";

import { createDetector } from "../core/detect.js";
import { MATCHERS, TEXT_KINDS } from "../core/formats.js";
import { sniffInWorker } from "../test/sniff.js";
import { text } from "./index.js";

const opened = (options?: Parameters<typeof text>[0]) => {
  const plugin = text(options);
  const detector = createDetector([{ id: plugin.id, match: plugin.match }], sniffInWorker);
  const file = (name: string, type = "") => detector.detect({ name, path: name, type, kind: "file" }) === "text";
  const member = async (name: string, content = "some text\n") => (await detector.detectBytes(name, new TextEncoder().encode(content))) === "text";
  return { file, member };
};

const sorted = (a: readonly string[] | undefined) => [...(a ?? [])].sort();

describe("text()", () => {
  it("claims every kind of the registry by default, as MATCHERS.text does", () => {
    const { match } = text();
    expect(sorted(match.types)).toEqual(sorted(MATCHERS.text.types));
    expect(sorted(match.extensions)).toEqual(sorted(MATCHERS.text.extensions));
    expect(match.extensionOverrides).toEqual(MATCHERS.text.extensionOverrides);
    const { file } = opened();
    for (const [name, type] of [["a.txt", "text/plain"], ["a.md", "text/markdown"], ["a.json", "application/json"], ["a.xml", "text/xml"], ["a.html", "text/html"], ["a.py", "text/x-python"], ["a.ts", "video/mp2t"]]) {
      expect(file(name!, type), name).toBe(true);
    }
  });

  it("takes the kinds of TEXT_KINDS, and claims their names and types only", async () => {
    const { file, member } = opened({ kinds: ["plain", "markdown"] });
    expect(file("notes.txt", "text/plain")).toBe(true);
    expect(file("README.md", "text/markdown")).toBe(true);
    expect(file("README", "text/markdown")).toBe(true);
    // Source code and logs are the plain kind's.
    expect(file("run.py", "text/x-python")).toBe(true);
    expect(file("a.log")).toBe(true);
    for (const [name, type] of [["a.json", "application/json"], ["a.xml", "text/xml"], ["a.html", "text/html"], ["a.diff", "text/x-diff"], ["a.json", ""], ["a.html", "text/plain"]]) {
      expect(file(name!, type), `${name} ${type}`).toBe(false);
    }
    // Inside an archive, by name.
    expect(await member("docs/notes.txt")).toBe(true);
    expect(await member("data/a.json", "{}")).toBe(false);
  });

  it("takes each kind alone", () => {
    for (const kind of Object.keys(TEXT_KINDS) as (keyof typeof TEXT_KINDS)[]) {
      const { match } = text({ kinds: [kind] });
      expect(sorted(match.extensions)).toEqual(sorted(TEXT_KINDS[kind].extensions));
      expect(sorted(match.types)).toEqual(sorted(TEXT_KINDS[kind].types));
    }
    expect(opened({ kinds: ["markdown"] }).file("notes.txt", "text/plain")).toBe(false);
  });

  it("with extensions, claims those names of the kinds, whatever type they come with", async () => {
    const { file, member } = opened({ kinds: ["plain", "markdown"], extensions: [".txt", ".md", ".markdown"] });
    for (const name of ["notes.txt", "NOTES.TXT", "a.md", "a.markdown", "dir/a.md"]) expect(file(name, "text/plain"), name).toBe(true);
    expect(file("a.md", "text/markdown")).toBe(true);
    // Not the plain kind's others, whatever type the browser gave.
    for (const [name, type] of [["a.log", "text/plain"], ["a.yaml", "application/x-yaml"], ["run.py", "text/x-python"], ["x.js", "text/javascript"], ["x.css", "text/css"], ["x.sh", "application/x-sh"], ["a.json", "application/json"]]) {
      expect(file(name!, type), `${name} ${type}`).toBe(false);
    }
    // A type does not say the extension.
    expect(file("README", "text/markdown")).toBe(false);
    expect(file("subs.vtt", "text/vtt")).toBe(false);
    expect(await member("docs/notes.txt")).toBe(true);
    expect(await member("docs/run.py")).toBe(false);
    expect(await member("docs/a.log")).toBe(false);
  });

  it("with extensions and no kinds, narrows every kind", () => {
    const { match } = text({ extensions: [".txt", ".json"] });
    expect(match.extensions).toEqual([".txt", ".json"]);
    expect(match.types).toEqual([]);
    expect(match.extensionOverrides).toContain("application/json");
  });

  it("refuses what it cannot make a matcher of, before a file is opened", () => {
    expect(() => text({ kinds: ["plain", "yaml" as never] })).toThrow(/kind "yaml" is not one of markdown, json, xml, html, diff, plain/);
    for (const bad of ["txt", ".", "..txt", ". txt", "a.txt", 3 as never]) expect(() => text({ extensions: [bad] }), String(bad)).toThrow(/extension .* is not a dot and a name/);
    expect(() => text({ kinds: ["plain"], extensions: [".json"] })).toThrow(/extension \.json is not one of the kinds' \(plain\)/);
  });

  it("takes an extension in upper case, and one with two dots", () => {
    expect(text({ kinds: ["json"], extensions: [".JSON"] }).match.extensions).toEqual([".json"]);
    expect(text({ kinds: ["plain"], extensions: [".txt"] }).match.extensions).toEqual([".txt"]);
  });

  it("keeps the options it was given, and the highlights", () => {
    const options = { kinds: ["plain"] } as const;
    expect(text(options).options).toBe(options);
    expect(text().options).toEqual({});
    expect(text().capabilities).toEqual(["highlights"]);
  });
});
