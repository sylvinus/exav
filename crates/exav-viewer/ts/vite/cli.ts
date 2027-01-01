#!/usr/bin/env node
/**
 * `exav-viewer-assets <dir> [--root <project>] [--external-converter
 * <package>] [--frame <frame dir>
 * [--format <format>]... [--frame-origin <origin>] [--media-origin
 * <origin>]... [--connect-origin <origin>]...]`: writes `manifest.json` into
 * `<dir>`, which the host serves as the viewer's `assetBase`, with the files of
 * an external converter, and with `--frame` the sandboxed frame app into
 * `<frame dir>`. `--format`: the formats the frame opens, only the
 * files of their engines then being copied (all by default); `--frame-origin`:
 * where it is served from, for Safari; `--media-origin`, `--connect-origin`:
 * what its policy allows besides (see `frameCsp`). `--external-converter`: the
 * name of an installed package that is an external converter, copied into
 * `<dir>` (and into the frame app). For bundlers other than Vite;
 * `@exav/viewer/vite` does the same on its own.
 */
import fs from "node:fs";
import path from "node:path";

import { frameCsp } from "../frame/policy.js";
import { collectAssets, frameFileBytes, frameFiles } from "./assets.js";
import { checkFrameFormats } from "./subset.js";

const USAGE =
  "usage: exav-viewer-assets <dir> [--root <project>] [--external-converter <package>] [--frame <frame dir> [--format <format>]... [--frame-origin <origin>] [--media-origin <origin>]... [--connect-origin <origin>]...]";
const REPEATED = ["--format", "--media-origin", "--connect-origin"];
const ONCE = ["--root", "--external-converter", "--frame", "--frame-origin"];

const args = process.argv.slice(2);
const flags = new Map<string, string[]>();
const positional: string[] = [];
let bad = false;
for (let i = 0; i < args.length; i++) {
  const a = args[i]!;
  if (!a.startsWith("--")) {
    positional.push(a);
    continue;
  }
  const value = args[++i];
  const seen = flags.get(a) ?? [];
  if (!value || (!REPEATED.includes(a) && !ONCE.includes(a)) || (ONCE.includes(a) && seen.length)) bad = true;
  flags.set(a, [...seen, value ?? ""]);
}
const one = (f: string) => flags.get(f)?.[0];
const root = one("--root") ?? process.cwd();
const externalConverter = one("--external-converter");
const frameDir = one("--frame");
const frameOrigin = one("--frame-origin");
const origins = { media: flags.get("--media-origin") ?? [], connect: flags.get("--connect-origin") ?? [] };
const out = positional[0];
const frameFormats = flags.get("--format");
const frameOnly = frameOrigin || origins.media.length || origins.connect.length || frameFormats;
if (bad || !out || positional.length > 1 || (frameOnly && !frameDir)) {
  console.error(USAGE);
  process.exit(2);
}
let policy = "";
try {
  policy = frameCsp(frameOrigin, origins);
} catch (error) {
  console.error(`${(error as Error).message} (scheme://host[:port], lower case, no path)`);
  process.exit(2);
}

let formats;
try {
  formats = frameFormats && checkFrameFormats(frameFormats);
} catch (error) {
  console.error((error as Error).message);
  process.exit(2);
}

const write = (to: string, bytes: Buffer) => {
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.writeFileSync(to, bytes);
};

const { assets, manifest } = collectAssets(root, { externalConverter });
for (const a of assets) write(path.join(out, a.path), a.bytes ?? fs.readFileSync(a.source));
write(path.join(out, "manifest.json"), Buffer.from(JSON.stringify(manifest)));
console.log(`${assets.length} files in ${out}`);
if (frameDir) {
  const files = frameFiles(root, externalConverter, formats);
  for (const f of files) write(path.join(frameDir, f.path), frameFileBytes(f, frameOrigin, origins));
  console.log(`${files.length} files of the frame app in ${frameDir}`);
  // The page carries the policy in a meta tag; headers must say the same.
  console.log(`The frame's Content-Security-Policy header: ${policy}; frame-ancestors <the host's origin>; sandbox allow-scripts`);
}
