import vm from "node:vm";

import { describe, expect, it } from "vitest";

import { workerBoot } from "./workers.js";

describe("a worker's blob", () => {
  it("is a classic script that sets the script's URL and imports only it", () => {
    const calls: string[] = [];
    const self: Record<string, unknown> = { importScripts: (u: string) => calls.push(u) };
    vm.runInNewContext(workerBoot("https://frame.test/cad.worker.js"), { self, importScripts: self.importScripts });
    expect(self.EXAV_SCRIPT).toBe("https://frame.test/cad.worker.js");
    expect(calls).toEqual(["https://frame.test/cad.worker.js"]);
  });

  it("says in the console which engine is not served, and gives every answer back", async () => {
    const said: string[] = [];
    const answer = (ok: boolean, type: string) => ({ ok, status: ok ? 200 : 404, headers: { get: () => type } });
    const answers: Record<string, unknown> = {
      "https://f.test/a_bg.wasm": answer(true, "application/wasm"),
      "https://f.test/b_bg.wasm": answer(false, "text/plain"),
      "https://f.test/c_bg.wasm": answer(true, "text/html; charset=utf-8"),
      "https://f.test/file.pdf": answer(false, "text/html"),
    };
    const self: { fetch: (u: unknown) => Promise<unknown> } = { fetch: async (u) => answers[String(u)] };
    vm.runInNewContext(workerBoot("https://f.test/w.js"), { self, importScripts: () => {}, console: { error: (m: string) => said.push(m) } });
    for (const [url, response] of Object.entries(answers)) expect(await self.fetch(new URL(url))).toBe(response);
    expect(said.map((m) => /\S+_bg\.wasm/.exec(m)?.[0])).toEqual(["https://f.test/b_bg.wasm", "https://f.test/c_bg.wasm"]);
    expect(said[0]).toContain("exav-viewer-assets --frame");
  });

  it("quotes the URL as data, whatever it holds", () => {
    const url = 'https://frame.test/a.js"); importScripts("https://x.test/evil.js'; // eslint-disable-line
    const calls: string[] = [];
    const self: Record<string, unknown> = {};
    vm.runInNewContext(workerBoot(url), { self, importScripts: (u: string) => calls.push(u) });
    expect(calls).toEqual([url]);
  });

  it("goes through a policy that accepts that URL alone, where Trusted Types exist", () => {
    const made: { name: string; accepts: (u: string) => unknown }[] = [];
    const trustedTypes = {
      createPolicy: (name: string, rules: { createScriptURL: (u: string) => string }) => {
        made.push({ name, accepts: (u) => rules.createScriptURL(u) });
        return { createScriptURL: (u: string) => ({ trusted: rules.createScriptURL(u) }) };
      },
    };
    const calls: unknown[] = [];
    vm.runInNewContext(workerBoot("https://frame.test/w.js"), { self: { trustedTypes }, importScripts: (u: unknown) => calls.push(u) });
    expect(made.map((p) => p.name)).toEqual(["exav-worker"]);
    expect(calls).toEqual([{ trusted: "https://frame.test/w.js" }]);
    // A TypeError of the script's own realm.
    expect(() => made[0]!.accepts("https://frame.test/other.js")).toThrow("not this worker's script");
  });
});
