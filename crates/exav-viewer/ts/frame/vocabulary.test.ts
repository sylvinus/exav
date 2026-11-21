import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { errorKey, MESSAGES } from "../core/messages.js";
import { ARCHIVE_REFUSALS, ERROR_CODES, LOAD_STEPS, REGION_SPACES } from "../core/vocab.js";
import { checkCommand, checkFrameMessage, checkSnapshot, checkStatus, COMMAND_TARGETS, COMMANDS, CONTROLLER_KEYS, hostMessageType } from "./protocol.js";

const ts = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

/** The files of ts/ that are not tests. */
function sources(dir = ts): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const file = path.join(dir, e.name);
    if (e.isDirectory()) return e.name === "test" ? [] : sources(file);
    return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [file] : [];
  });
}

/**
 * The codes the rest of the package uses, found where they are written: a
 * wording (`error_<code>`) and a plugin's `error: { code: "<code>" }`. They
 * do not come from the table, so a code used and missing from it shows here.
 */
function codesInUse(): Set<string> {
  const found = new Set<string>(["pdf"]);
  for (const key of Object.keys(MESSAGES.en)) {
    const m = /^error_(\w+)$/.exec(key);
    if (m) found.add(m[1]!);
  }
  for (const file of sources()) {
    for (const m of fs.readFileSync(file, "utf8").matchAll(/error:\s*\{\s*code:\s*"(\w+)"/g)) found.add(m[1]!);
  }
  return found;
}

describe("the error codes", () => {
  it("are all the codes in use", () => {
    expect([...codesInUse()].sort()).toEqual([...ERROR_CODES].sort());
  });

  it("each pass the frame's status check, as an error status", () => {
    for (const code of codesInUse()) expect(checkStatus({ phase: "error", code }), code).toEqual({ phase: "error", code });
  });

  it("are refused by the status check when they are not in the table", () => {
    expect(checkStatus({ phase: "error", code: "not_a_code" })).toBeNull();
    expect(checkStatus({ phase: "error", code: "constructor" })).toBeNull();
  });

  it("are worded in every language", () => {
    for (const [lang, table] of Object.entries(MESSAGES)) {
      for (const code of ERROR_CODES) expect(table, `${lang} ${code}`).toHaveProperty(errorKey(code));
    }
  });
});

describe("the other words of the frame", () => {
  it("pass their checks", () => {
    for (const step of LOAD_STEPS) expect(checkStatus({ phase: "loading", step }), step).toEqual({ phase: "loading", step });
    for (const phase of ["loading", "converting", "ready", "empty"]) expect(checkStatus({ phase }), phase).toEqual({ phase });
    expect(checkStatus({ phase: "loading", step: "not_a_step" })).toBeNull();
    expect(checkStatus({ phase: "toString" })).toBeNull();
    for (const space of REGION_SPACES) expect(checkSnapshot("pictures", { count: 1, space }), space).toEqual({ count: 1, space });
    for (const key of ARCHIVE_REFUSALS) {
      const archive = checkSnapshot("archive", { members: [], opening: null, opened: null, refused: { key } });
      expect(archive?.refused, key).toEqual({ key });
      for (const [lang, table] of Object.entries(MESSAGES)) expect(table, `${lang} ${key}`).toHaveProperty(key);
    }
  });

  it("name each controller once, and each command's target is one", () => {
    expect(new Set(CONTROLLER_KEYS).size).toBe(CONTROLLER_KEYS.length);
    expect(CONTROLLER_KEYS).toContain("viewport");
    for (const target of COMMAND_TARGETS) {
      expect(CONTROLLER_KEYS, target).toContain(target);
      for (const action of COMMANDS[target]) {
        expect(checkCommand({ type: "command", call: 1, session: 0, target, action, args: [] }), `${target}.${action}`).not.toBeNull();
      }
    }
    expect(checkCommand({ type: "command", call: 1, session: 0, target: "toString", action: "x", args: [] })).toBeNull();
  });

  it("tell the messages of each side by their type only when it is one", () => {
    for (const type of ["open", "command", "bytes", "theme", "raster", "unraster", "replace", "watch", "unwatch", "ping", "sniff"]) expect(hostMessageType({ type }), type).toBe(type);
    for (const type of ["ready", "toString", "__proto__", "constructor", "", 1, null]) expect(hostMessageType({ type }), String(type)).toBeNull();
    expect(checkFrameMessage({ type: "pong" })).toEqual({ type: "pong" });
    for (const type of ["toString", "__proto__", "constructor", "open"]) expect(checkFrameMessage({ type }), type).toBeNull();
  });
});
