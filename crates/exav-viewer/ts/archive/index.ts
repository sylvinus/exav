/**
 * `@exav/viewer/archive`: what is inside an archive, on `@exav/unpack-wasm`
 * (a peer dependency): zip, 7z, rar, tar and its compressions (gz, bz2, xz,
 * zst, lz4, lz, Z), cab, lzh, arj, ar and deb, cpio, xar and pkg, the packages
 * that are zips (jar, apk...), comic books, chm, `winmail.dat`, and the iso, dmg,
 * wim and virtual disk images. Members open with whatever plugin fits them, in the
 * same viewer, an archive inside an archive included.
 */
import { MATCHERS } from "../core/formats.js";
import type { BuiltinPlugin } from "../core/types.js";

export interface ArchiveOptions {
  /** Defaults: 512 MiB extracted, 20,000 members, as the viewer's limits on a ZIP's directory (`maxExtractedBytes`, `maxMembers`). */
  maxExtractedBytes?: number;
  maxMembers?: number;
}

export function archive(options: ArchiveOptions = {}): BuiltinPlugin<ArchiveOptions> {
  return {
    id: "archive",
    match: MATCHERS.archive,
    capabilities: ["nested"],
    options,
    load: () => import("./renderer.js").then((m) => m.renderer),
    prefetch: () => import("./renderer.js").then((m) => m.prefetch()),
  };
}

export { safeFileName } from "./names.js";
