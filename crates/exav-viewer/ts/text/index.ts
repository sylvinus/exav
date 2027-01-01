/**
 * `@exav/viewer/text`: plain text, Markdown, JSON, XML, and the text
 * formats that need nothing more than a monospace page (YAML, TOML, INI,
 * source code, subtitles, diffs). HTML is shown as its source, never
 * drawn. Written in TypeScript here with no dependency, except the readers
 * that run in WebAssembly in a worker (`exav_viewer_text.wasm`, loaded when a
 * text file is opened): exav-unpack's rule for whether bytes are text and in
 * which encoding (the browser's `TextDecoder` decodes), exav-render's
 * Markdown, and its JSON, XML and diff lines. What each name and type is
 * shown as is `TEXT_KINDS` in the core.
 *
 * The file is read up to 2 MiB and 50,000 lines (the rest is left out, and
 * the warning `text_truncated` says so); a file that is not text is refused
 * (`text_binary`).
 */
import { textMatcher, type TextKind } from "../core/formats.js";
import type { BuiltinPlugin } from "../core/types.js";

export type { TextKind };

export interface TextOptions {
  /**
   * The kinds of text the plugin claims, by the names of `TEXT_KINDS`:
   * "plain" (notes, logs, YAML, TOML, INI, subtitles and source code),
   * "markdown", "json", "xml", "html" and "diff". Default: all. A file of
   * another kind is left to the other plugins, or is a download, in an
   * archive too.
   */
  kinds?: readonly TextKind[];
  /**
   * Only the files with these extensions (".txt", with the dot), which must be
   * among those of `kinds`: for a host that wants `.txt` of the "plain" kind
   * and not its `.log`, `.yaml` or `.py`. The name alone decides then, as a
   * file's type does not say its extension. Default: every extension of
   * `kinds`, and its types.
   */
  extensions?: readonly string[];
}

/** Throws a `RangeError` for a kind or an extension that is not valid. */
export const text = (options: TextOptions = {}): BuiltinPlugin<TextOptions> => ({
  id: "text",
  match: textMatcher(options),
  capabilities: ["highlights"],
  options,
  load: () => import("./renderer.js").then((m) => m.renderer),
  prefetch: () => import("./renderer.js").then((m) => m.prefetch()),
});

export { MAX_BYTES, MAX_LINES, MAX_LINE } from "./decode.js";
